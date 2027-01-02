#!/usr/bin/python3 -IB
"""Node-scoped OpenSSH maintenance entry point. No interactive shell or command strings."""
import base64
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import worker
import recovery
import health
import network

KEYS = Path("/root/.ssh/authorized_keys")
GRANT = worker.ROOT / "maintenance.json"
PENDING = worker.ROOT / "upgrade.json"
RELEASES = "https://github.com/linshuboy/compute-worker/releases/download"
PROGRAM = "/usr/lib/compute-worker/maintenance.py"


def key_token(public):
    algo, data = public.split()
    raw = base64.b64decode(data, validate=True)
    if algo != "ssh-ed25519" or len(raw) != 51 or not raw.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"):
        raise RuntimeError("需要有效的 Ed25519 维护公钥")
    return hashlib.sha256(raw).hexdigest()


def key_line(public):
    token = key_token(public)
    command = f"/usr/bin/python3 -IB {PROGRAM} restricted {token}"
    return f'from="100.64.0.0/10",restrict,command="{command}" {public} compute-worker\n'.encode()


def store(path, content):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(json.dumps(content).encode())
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def edit_grant(grant, keys):
    # The key file and the enrollment can be updated independently. Until a
    # rotation is confirmed its two *restricted* keys are both usable.
    if KEYS.parent.is_symlink() or KEYS.is_symlink():
        raise RuntimeError("SSH 授权路径为符号链接，拒绝修改")
    if not KEYS.exists() and not keys:
        return
    KEYS.parent.mkdir(mode=0o700, exist_ok=True)
    owned = [key_line(k) for k in grant["keys"]]
    with os.fdopen(os.open(KEYS, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600), "r+b") as file:
        fcntl.flock(file.fileno(), fcntl.LOCK_EX)
        info = os.fstat(file.fileno())
        if info.st_uid != os.geteuid() or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022:
            raise RuntimeError("SSH 授权文件属主或访问权限不安全")
        before = file.read()
        untouched = [line for line in before.splitlines(keepends=True) if line not in owned]
        for k in grant["keys"]:
            if any(k.split()[1].encode() in line.split() for line in untouched):
                raise RuntimeError("维护公钥同时出现在其他授权中，拒绝接管")
        after = b"".join(untouched)
        if keys:
            if after and not after.endswith(b"\n"):
                after += b"\n"
            after += b"".join(key_line(key) for key in keys)
        elif grant["separator"] and hashlib.sha256(after[:-1]).hexdigest() == grant["prior"]:
            after = after[:-1]
        if before == after:
            return
        if not after and grant["createdFile"]:
            KEYS.unlink()
            return
        # Publish one complete file. Retain existing permissions and extended ACLs.
        with tempfile.NamedTemporaryFile(dir=KEYS.parent, delete=False) as out:
            try:
                out.write(after)
                out.flush()
                shutil.copystat(KEYS, out.name)
                os.fchown(out.fileno(), info.st_uid, info.st_gid)
                os.fsync(out.fileno())
                if not os.path.samestat(info, KEYS.stat()) or KEYS.read_bytes() != before:
                    raise RuntimeError("SSH 授权文件被并发修改，请重试")
                os.replace(out.name, KEYS)
            finally:
                Path(out.name).unlink(missing_ok=True)


def read_grant():
    return json.loads(GRANT.read_text())


def public_key(req):
    key = req["publicKey"]
    key_token(key)
    return " ".join(key.split())


def authorize(req):
    key = public_key(req)
    if GRANT.exists():
        grant = read_grant()
        if grant["keys"] != [key]:
            raise RuntimeError("已有其他维护密钥，请先完成轮换或撤销")
    else:
        if KEYS.is_symlink() or KEYS.parent.is_symlink():
            raise RuntimeError("SSH 授权路径为符号链接，拒绝修改")
        old = KEYS.read_bytes() if KEYS.exists() else b""
        if any(key.split()[1].encode() in entry.split() for entry in old.splitlines()):
            raise RuntimeError("维护公钥已存在，拒绝接管")
        grant = dict(keys=[key], createdDir=not KEYS.parent.exists(), createdFile=not KEYS.exists(),
                     separator=bool(old and not old.endswith(b"\n")), prior=hashlib.sha256(old).hexdigest())
        store(GRANT, grant)
    edit_grant(grant, [key])
    return {"authorized": True}


def rotate(req, token):
    grant = read_grant()
    keys = grant["keys"]
    if req["action"] == "beginRotation":
        new = public_key(req)
        if key_token(keys[0]) != token or new == keys[0] or (len(keys) == 2 and keys[1] != new):
            raise RuntimeError("已有另一笔维护密钥轮换")
        grant["keys"] = [keys[0], new]
        store(GRANT, grant)
        edit_grant(grant, grant["keys"])
    else:
        if key_token(keys[-1]) != token:
            raise RuntimeError("只能由新密钥确认轮换")
        edit_grant(grant, [keys[-1]])
        grant["keys"] = [keys[-1]]
        store(GRANT, grant)
    return {"authorized": True}


def revoke():
    if GRANT.exists():
        grant = read_grant()
        edit_grant(grant, [])
        if grant["createdDir"] and KEYS.parent.exists() and not any(KEYS.parent.iterdir()):
            KEYS.parent.rmdir()
        GRANT.unlink()
    return {"authorized": False}


def verify_release(req):
    version = req["version"]
    if not re.fullmatch(r"[0-9]{4}\.[0-9]{1,2}\.[0-9]{1,8}", version):
        raise RuntimeError("管理端发行版本格式错误")
    payload = base64.b64decode(req["deb"], validate=True)
    digest = hashlib.sha256(payload).hexdigest()
    if digest != req["sha256"]:
        raise RuntimeError("接入包摘要与管理端声明不一致")
    # A holder of the maintenance key cannot supply its own trusted digest.
    checksums = worker.run("curl", "-q", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
                           "--max-time", "25", "--max-filesize", "4096", f"{RELEASES}/v{version}/SHA256SUMS")
    if f"{digest}  compute-worker_{version}_amd64.deb" not in checksums.splitlines():
        raise RuntimeError("接入包未通过官方发行摘要核对")
    return payload


def upgrade(req):
    payload = verify_release(req)
    version = req["version"]
    recovery.verify_units(recovery.enrollment())
    current = worker.run("dpkg-query", "-W", "-f=${Version}", "compute-worker")
    if subprocess.run(["dpkg", "--compare-versions", version, "lt", current]).returncode == 0:
        raise RuntimeError("不允许原地降级接入包")
    with tempfile.TemporaryDirectory(dir="/run") as tmp:
        file = Path(tmp) / "compute-worker.deb"
        file.write_bytes(payload)
        if (worker.run("dpkg-deb", "-f", file, "Package") != "compute-worker"
                or worker.run("dpkg-deb", "-f", file, "Version") != version):
            raise RuntimeError("接入包名称或目标版本不一致")
        store(PENDING, {"version": version, "sha256": req["sha256"]})
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "COMPUTE_WORKER_UPGRADE": version}
        # dpkg owns the package transaction. Never delete the enrollment to bypass its guard.
        result = subprocess.run(["dpkg", "--install", file], env=env, capture_output=True,
                                stdin=subprocess.DEVNULL, timeout=90, umask=0o022)
        if result.returncode:
            raise RuntimeError(f"dpkg 安装失败，退出码 {result.returncode}，保留节点登记，可重新升级")
    # Always apply the just-installed unit definitions, not the old module in memory.
    return json.loads(worker.run("/usr/bin/python3", "-IB", PROGRAM, "finish", timeout=90))


def diagnose():
    report = recovery.diagnose()
    report["sha256"] = ""
    if PENDING.exists():
        target = json.loads(PENDING.read_text())["version"]
        report["checks"].append(dict(id="upgrade", label="接入包升级", status="error",
                                     message=f"升级至 {target} 未完成，请重新升级", repairable=False))
    elif worker.run("dpkg", "--verify", "compute-worker"):
        report["checks"].append(dict(id="upgrade", label="接入包完整性", status="error",
                                     message="安装文件与发行包不符，请重新升级", repairable=False))
    else:
        report["sha256"] = recovery.enrollment()["packageSHA256"]
    return report


def dispatch(req, token):
    worker.installed_worker(req)
    status = json.loads(worker.run("tailscale", "status", "--json"))["Self"]
    if status["ID"] != req["nodeId"] or req["nodeIP"] not in status["TailscaleIPs"]:
        raise RuntimeError("设备身份或 Tailscale 地址与登记不一致")
    action = req["action"]
    if action == "revoke":
        return revoke()
    if action in ("beginRotation", "commitRotation"):
        return rotate(req, token)
    if action == "upgrade":
        return upgrade(req)
    if action == "diagnose":
        return diagnose()
    if action == "repair":
        if PENDING.exists():
            raise RuntimeError("请先完成中断的接入包升级")
        return recovery.repair(req.get("drained") is True, req.get("systemPods", []))
    raise RuntimeError("维护密钥不允许该操作")


def restricted(token):
    if os.environ.get("SSH_ORIGINAL_COMMAND") != "compute-worker":
        raise RuntimeError("维护密钥仅允许 compute-worker")
    source = ipaddress.ip_address(os.environ["SSH_CONNECTION"].split()[0])
    cfg = json.loads((worker.ROOT / "network.json").read_text())
    if str(source) not in {remote for local, remote in network.peer_addresses(cfg) if local != remote}:
        raise RuntimeError("仅允许本集群常驻节点通过 Tailscale 维护")
    if token not in {key_token(key) for key in read_grant()["keys"]}:
        raise RuntimeError("维护授权已失效")
    data = sys.stdin.buffer.read(1536 * 1024)
    if len(data) == 1536 * 1024:
        raise RuntimeError("维护请求过大")
    return dispatch(json.loads(data), token)


def main():
    os.umask(0o077)
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    if os.geteuid() != 0:
        raise RuntimeError("需要工作机维护授权")
    if sys.argv[1:] == ["finish"]:
        transaction = json.loads(PENDING.read_text())
        if worker.run("dpkg-query", "-W", "-f=${Version}", "compute-worker") != transaction["version"]:
            raise RuntimeError("升级后的接入包版本不一致")
        recovery.rewrite_units()
        state = recovery.enrollment()
        health.apply_disk(state)
        recovery.restore_runtime()
        worker.run("systemctl", "start", *health.triggers(state))
        state["packageSHA256"] = transaction["sha256"]
        worker.save(state)
        PENDING.unlink()
        return diagnose()
    if len(sys.argv) != 3 or sys.argv[1] != "restricted":
        raise RuntimeError("未知工作机维护命令")
    lock = os.open("/run", os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return restricted(sys.argv[2])


if __name__ == "__main__":
    try:
        print(json.dumps(main(), ensure_ascii=False))
    except RuntimeError as error:
        sys.exit(str(error))
    except BlockingIOError:
        sys.exit("已有节点维护操作正在执行")
    except (ValueError, TypeError, KeyError, IndexError, OSError, subprocess.TimeoutExpired):
        sys.exit("维护输入、系统文件或操作时限异常")
