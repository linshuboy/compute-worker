#!/usr/bin/python3 -IB
"""Native Linux compute worker. Read one JSON request from stdin."""
import base64
import errno
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time

# Isolated Python excludes the script directory, including when run by systemd.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import network
import devices
if __name__ == "__main__":
    sys.modules["worker"] = sys.modules[__name__]
import recovery
import health

PACKAGE = Path("/usr/lib/compute-worker")
ROOT = Path("/var/lib/cluster-elastic")
RUN = Path("/run/cluster-elastic")
SYSTEM = Path("/etc/systemd/system")
PROXY = Path("/usr/lib/systemd/systemd-socket-proxyd")
CRI = f"{RUN}/containerd.sock"
NETWORK = "cluster-elastic-network.service"
PEER_PATH = "compute-worker-peers.path"
PEER_UNIT = "compute-worker-peers.service"
MOUNTS = "cluster-elastic-mounts.service"
RUNTIME = "cluster-elastic-containerd.service"
SOCKET = "cluster-elastic-api.socket"
API = "cluster-elastic-api.service"
KUBELET = "cluster-elastic-kubelet.service"
SLICE = "elasticworker.slice"
DNS = network.NET_DNS
# kubelet v1.36.8 setupKernelTunables, pkg/kubelet/cm/container_manager_linux.go.
TUNABLES = {
    "vm/overcommit_memory": "1", "vm/panic_on_oom": "0",
    "kernel/panic": "10", "kernel/panic_on_oops": "1",
    "kernel/keys/root_maxkeys": "1000000", "kernel/keys/root_maxbytes": "25000000",
}
KUBELETS = {
    "server": (
        "v1.36.8",
        "https://dl.k8s.io/release/v1.36.8/bin/linux/amd64/kubelet",
        "de833aea4f44b8d855aa240e7d7e66dca7c67a420ea600b213756b35c59935c1",
    ),
    "workstation": (
        "v1.36.8+workstation.1",
        "https://github.com/linshuboy/kubelet-workstation/releases/download/v1.36.8%2Bworkstation.1/kubelet-linux-amd64",
        "2c7d2bb73a20c781fc14917332b6908ce3a500129d97def1794b1a74768df173",
    ),
}
RELEASES = [
    ("https://github.com/kubernetes-sigs/cri-tools/releases/download/v1.36.0/crictl-v1.36.0-linux-amd64.tar.gz",
     "83855e114566a8a8c44c548d515670f51de3a5e1da8b2effb59870e2f10c25a3", {"crictl": "crictl"}),
    ("https://github.com/containerd/containerd/releases/download/v2.4.4/containerd-2.4.4-linux-amd64.tar.gz",
     "303459653ef8ca12ed05e636a7c0e320e5b801d71db10f66cb65e01add55c39b",
     {"bin/containerd": "containerd", "bin/containerd-shim-runc-v2": "containerd-shim-runc-v2", "bin/ctr": "ctr"}),
    ("https://github.com/opencontainers/runc/releases/download/v1.6.1/runc.amd64",
     "6365b6142b042ad76e8bee7e9d2e55713f6ff67e7a764590257fc70b1a63fac8", {"": "runc"}),
    ("https://github.com/containernetworking/plugins/releases/download/v1.10.0/cni-plugins-linux-amd64-v1.10.0.tgz",
     "ce8603d6a1bd448efba5bd6dc44f38dce349f821aa57e1bb354b52628ebf1853",
     {"./loopback": "loopback", "./portmap": "portmap", "./bandwidth": "bandwidth"}),
]


def run(*cmd, timeout=45):
    result = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"执行 {' '.join(str(arg) for arg in cmd[:3])} 失败，退出码 {result.returncode}")
    return result.stdout.decode().strip()


def write(path, value, mode=0o600):
    with path.open("x") as output:
        output.write(value)
    path.chmod(mode)


def download(directory, release):
    url, digest, members = release
    with tempfile.NamedTemporaryFile(dir=directory) as archive:
        run("curl", "-q", "-fsSL", "--proto", "=https", "--max-time", "300", "-o", archive.name, url, timeout=310)
        sha = hashlib.sha256()
        for block in iter(lambda: archive.read(1024 * 1024), b""):
            sha.update(block)
        if sha.hexdigest() != digest:
            raise RuntimeError(f"{url.rsplit('/', 1)[1]} SHA256 校验失败")
        archive.seek(0)
        if "" in members:
            shutil.copyfile(archive.name, directory / members[""])
        else:
            with tarfile.open(fileobj=archive, mode="r:gz") as package:
                for name, binary in members.items():
                    with package.extractfile(name) as source, (directory / binary).open("xb") as dest:
                        shutil.copyfileobj(source, dest)
        for name in members.values():
            (directory / name).chmod(0o755)


def hardware():
    mem = int(Path("/proc/meminfo").read_text().splitlines()[0].split()[1]) // 1024
    gpus = []
    if shutil.which("nvidia-smi"):
        gpus = run("nvidia-smi", "--query-gpu=name", "--format=csv,noheader").splitlines()
    return {"cpu": os.cpu_count(), "memoryMiB": mem, "gpus": gpus}


def kernel_changes(purpose):
    if purpose == "workstation":
        return {}
    previous = {}
    for key, required in TUNABLES.items():
        current = (Path("/proc/sys") / key).read_text().strip()
        if current != required:
            previous[key] = current
    return previous


def stage(root, purpose):
    binaries = root / "bin"
    binaries.mkdir()
    _, url, digest = KUBELETS[purpose]
    download(binaries, (url, digest, {"": "kubelet"}))
    for release in RELEASES:
        download(binaries, release)
    for plugin in ("loopback", "portmap", "bandwidth"):
        (binaries / plugin).rename(root / "cni" / plugin)


def preview(req):
    info = hardware()
    if ROOT.exists() or ROOT.is_symlink():
        return dict(info, changes=[], conflicts=["已有工作节点安装目录，请先从原集群完成退出"])
    conflicts = []
    if platform.machine() != "x86_64" or not Path("/etc/debian_version").exists():
        conflicts.append("需要 Debian/Ubuntu amd64")
    if not Path("/run/systemd/system").is_dir() or not PROXY.is_file():
        conflicts.append("需要 systemd 和 systemd-socket-proxyd")
    if not Path("/sys/fs/cgroup/system.slice/memory.swap.max").is_file():
        conflicts.append("需要启用 cgroup v2 和 swap 控制器")
    for tool in ["curl", "mount", "umount", "unshare", "nsenter", "systemctl", "ip", "modprobe"]:
        if not shutil.which(tool):
            conflicts.append(f"需要 {tool}")
    if shutil.disk_usage("/var/lib").free < 5 * 1024**3:
        conflicts.append("/var/lib 需要至少 5 GiB 可用空间")
    if req["cpu"] and not 1 <= req["cpu"] <= info["cpu"] - 1:
        conflicts.append("至少为宿主预留 1 核，工作负载至少 1 核")
    if req["memoryMiB"] and not 1024 <= req["memoryMiB"] <= info["memoryMiB"] - 2048:
        conflicts.append("至少为宿主预留 2048 MiB，工作负载至少 1024 MiB")
    if req["gpu"] and (not info["gpus"] or not Path("/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1").is_file()
                       or not os.access("/usr/bin/nvidia-cdi-hook", os.X_OK)):
        conflicts.append("GPU 需要 NVIDIA 驱动、NVML 和 /usr/bin/nvidia-cdi-hook")
    for path in [RUN, Path("/var/lib/kubelet"), Path("/etc/kubernetes"),
                 Path("/sys/fs/cgroup/elasticworker.slice"), Path("/run/cilium"),
                 Path("/var/lib/cilium"), Path("/var/lib/juicefs"), Path("/run/juicefs-csi")]:
        if path.is_symlink() or path.exists() and (not path.is_dir() or any(path.iterdir()) or path == RUN):
            conflicts.append(f"已有路径 {path}")
    for target in BINDINGS.values():
        path = Path(target)
        if path.resolve() != path or path.exists() and not path.is_dir():
            conflicts.append(f"挂载路径不是普通目录 {path}")
    for unit in [*units(req), "kubelet.service"]:
        if ((SYSTEM / unit).is_symlink() or run("systemctl", "show", "-p", "FragmentPath", "--value", unit)
                or run("systemctl", "show", "-p", "ActiveState", "--value", unit) != "inactive"):
            conflicts.append(f"已有 systemd 单元 {unit}")
    conflicts.extend(network.network_preview(req))
    changes = [
        f"在 {ROOT} 新建独立 kubelet {KUBELETS[req['purpose']][0]}、containerd 2.4.4、runc 1.6.1 和 CNI 1.10.0",
        "启用专用网络、挂载命名空间和 elasticworker.slice，localhost:7445 转发到 Kubernetes API",
        f"Pod 总配额 CPU {str(req['cpu']) + ' 核' if req['cpu'] else '不限'}、内存 {str(req['memoryMiB']) + ' MiB' if req['memoryMiB'] else '不限'}，最多 32 个 Pod，保留宿主 swap",
    ]
    if network.workstation(req):
        changes.append("在 Worker 与宿主之间增加独立网关网络命名空间 compute-gateway 和第二对虚拟网卡")
    changes.append(f"在专用挂载命名空间内将 /var/jfsCache 绑定到 {ROOT}/jfs-cache，保留宿主原有缓存")
    for key, old in kernel_changes(req["purpose"]).items():
        changes.append(f"kubelet 调整宿主 {key.replace('/', '.')} {old} → {TUNABLES[key]}")
    return dict(info, changes=changes, conflicts=conflicts)


def kubelet_config(req, info):
    reserved = {}
    if req["cpu"]:
        reserved["cpu"] = str(info["cpu"] - req["cpu"])
    if req["memoryMiB"]:
        reserved["memory"] = f"{info['memoryMiB'] - req['memoryMiB'] - 100}Mi"
    cfg = {
        "apiVersion": "kubelet.config.k8s.io/v1beta1", "kind": "KubeletConfiguration",
        "address": req["nodeIP"], "clusterDNS": [req["clusterDNS"]], "clusterDomain": req["clusterDomain"],
        "cgroupDriver": "systemd", "cgroupRoot": "/elasticworker",
        "containerRuntimeEndpoint": f"unix://{CRI}", "readOnlyPort": 0,
        "authentication": {"anonymous": {"enabled": False}, "webhook": {"enabled": True},
                           "x509": {"clientCAFile": str(ROOT / "ca.crt")}},
        "authorization": {"mode": "Webhook"}, "rotateCertificates": True, "serverTLSBootstrap": True,
        "failSwapOn": False, "memorySwap": {"swapBehavior": "NoSwap"},
        "maxPods": 32,
        "registerWithTaints": [{"key": "compute.cluster.io/elastic", "value": "true", "effect": "NoSchedule"}],
    }
    if reserved:
        cfg["systemReserved"] = reserved
    return cfg


def runtime_config():
    return f"""version = 3
root = "{ROOT}/runtime"
state = "{RUN}/state"
[grpc]
  address = "{CRI}"
[plugins."io.containerd.nri.v1.nri"]
  disable = true
[plugins."io.containerd.cri.v1.images".pinned_images]
  sandbox = "registry.k8s.io/pause:3.10.2"
[plugins."io.containerd.cri.v1.runtime"]
  netns_mounts_under_state_dir = true
  cdi_spec_dirs = ["{ROOT}/cdi"]
[plugins."io.containerd.cri.v1.runtime".containerd.runtimes.runc.options]
  SystemdCgroup = true
  BinaryName = "{ROOT}/bin/runc"
"""


# kubelet, the CRI and its shims must share CSI bidirectional mount propagation.
# A slave mount namespace imports host mounts without publishing pod mounts to PID 1.
BINDINGS = {
    "kubelet": "/var/lib/kubelet", "cni": "/opt/cni/bin", "cni-conf": "/etc/cni/net.d",
    "cni-state": "/var/lib/cni", "pods": "/var/log/pods", "logs": "/var/log/containers",
    "cilium": "/var/lib/cilium", "cilium-run": "/run/cilium", "juicefs": "/var/lib/juicefs", "fuse": "/run/juicefs-csi",
    "jfs-cache": "/var/jfsCache",
}


def prepare_targets():
    # Called by the mount unit on every boot, including after /run is recreated.
    state = json.loads((ROOT / "state.json").read_text())
    for target in [RUN, *BINDINGS.values()]:
        path = Path(target)
        if path.resolve() != path:
            raise RuntimeError(f"挂载路径包含符号链接 {path}")
        missing = []
        while not path.exists():
            missing.append(path)
            path = path.parent
        for parent in reversed(missing):
            parent.mkdir()
            # The administrative process uses umask 077. Only change new placeholders.
            parent.chmod(0o700 if parent == RUN else 0o755)
            state["dirs"][str(parent)] = directory_id(parent)
            save(state)
        if target == RUN and state["dirs"].get(str(RUN)) != directory_id(RUN):
            raise RuntimeError(f"专用运行目录已被占用 {RUN}")


def directory_id(path):
    stat = path.lstat()
    return [stat.st_dev, stat.st_ino]


def mountpoints():
    return [line.split()[4] for line in Path("/proc/self/mountinfo").read_text().splitlines()]


def unmount():
    # ExecStopPost also runs after a failed oneshot, including partial namespace setup.
    if not RUN.exists():
        return
    state = json.loads((ROOT / "state.json").read_text())
    if state["dirs"].get(str(RUN)) != directory_id(RUN):
        raise RuntimeError(f"专用运行目录已被替换 {RUN}")
    mounted = mountpoints()
    for path in (RUN / "mnt", RUN):
        if str(path) in mounted:
            run("umount", path)


def prepare_mounts():
    state = json.loads((ROOT / "state.json").read_text())
    if state["purpose"] == "workstation":
        devices.isolate(devices.boot_gpu(state["gpu"]), RUN)
    for relative, path in BINDINGS.items():
        run("mount", "--bind", ROOT / relative, path)
    run("mount", "--make-rshared", "/var/lib/kubelet")
    run("mount", "--make-rshared", "/var/lib/juicefs")
    # containerd checks the first /sys/fs/bpf entry in mountinfo. Remove the
    # inherited slave in this private namespace before creating a shared BPFFS.
    if os.path.ismount("/sys/fs/bpf"):
        run("umount", "/sys/fs/bpf")
    run("mount", "-t", "bpf", "bpf", "/sys/fs/bpf")
    run("mount", "--make-shared", "/sys/fs/bpf")
    run("mount", "--bind", DNS, "/etc/resolv.conf")
    run("mount", "-o", "remount,bind,ro", "/etc/resolv.conf")


def prepare_peer_events():
    # The unprivileged notifier can only write the request file. It cannot
    # replace files, create links or provide policy to the host.
    events = ROOT / "peer-events"
    events.mkdir()
    events.chmod(0o755)
    write(events / "request", "", 0o620)
    os.chown(events / "request", 0, 65532)
    write(events / "applied", "", 0o644)


def peer_units():
    return {
        PEER_PATH: f"""[Unit]
After={NETWORK}
PartOf={NETWORK}
[Path]
PathChanged={ROOT}/peer-events/request
[Install]
WantedBy={KUBELET}
""",
        PEER_UNIT: f"""[Unit]
Requires={NETWORK}
After={NETWORK}
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB {PACKAGE}/worker.py peers
""",
    }


def refresh_peers():
    # The notification carries no data or authority. The Job references this
    # ConfigMap so the Node authorizer permits a scoped read with kubelet TLS.
    state = json.loads((ROOT / "state.json").read_text())
    local = json.loads(run("tailscale", "status", "--json"))["Self"]
    if local["ID"] != state["nodeId"] or state["nodeIP"] not in local["TailscaleIPs"]:
        raise RuntimeError("工作节点的 Tailscale 身份或地址已变化")
    cert = ROOT / "pki/kubelet-client-current.pem"
    data = json.loads(run("ip", "netns", "exec", network.NS,
                          "curl", "-q", "-fsS", "--noproxy", "*", "--max-time", "12",
                          "--cert", cert, "--key", cert, "--cacert", ROOT / "ca.crt",
                          "https://127.0.0.1:7445/api/v1/namespaces/kube-system/configmaps/compute-worker-peers"))
    raw = data["data"]["nodes"]
    members = json.loads(raw)
    if members.get(state["nodeName"]) != state["nodeIP"]:
        raise RuntimeError("工作节点与集群成员清单不符")
    cfg = json.loads((ROOT / "network.json").read_text())
    peers = [p for p in cfg["peers"] if p["internalIP"] != p["tailnetIP"]]
    peers.extend(dict(internalIP=ip, tailnetIP=ip) for name, ip in members.items() if name != state["nodeName"])
    network.network_update_peers(dict(nodeIP=state["nodeIP"], peers=peers))
    # Never open a Pod-supplied path as root. Publish only the acknowledged digest.
    with tempfile.NamedTemporaryFile(dir=ROOT, delete=False) as ack:
        ack.write(hashlib.sha256(raw.encode()).hexdigest().encode())
    os.chmod(ack.name, 0o644)
    os.replace(ack.name, ROOT / "peer-events/applied")


def resource_limits(req):
    limits = ""
    if req["cpu"]:
        limits += f"CPUQuota={req['cpu'] * 100}%\n"
    if req["memoryMiB"]:
        limits += f"MemoryMax={req['memoryMiB']}M\n"
    return limits.strip()


def units(req):
    return service_units(req, resource_limits(req), f"{req['controlPlaneIP']}:{req['controlPlanePort']}")


def service_units(req, limits, endpoint):
    net = f"Requires={NETWORK}\nAfter={NETWORK}"
    ns = "NetworkNamespacePath=/run/netns/compute-worker"
    # NetworkNamespacePath creates a separate /run mount view on systemd.
    # Join both namespaces in one nsenter before it can hide the pinned mount.
    mount_ns = f"/usr/bin/nsenter --mount={RUN}/mnt --net=/run/netns/compute-worker"
    common = f"""[Service]
Environment=PATH={ROOT}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
Delegate=yes
Restart=on-failure
RestartSec=5
"""
    labels = "compute.cluster.io/elastic=true"
    if req["gpu"]:
        labels += ",compute.cluster.io/gpu=true"
    result = {
        **recovery.boot_units(req["gpu"]),
        **health.units(req["gpu"]),
        **peer_units(),
        **network.network_units(),
        SLICE: f"""[Unit]
Description=Elastic Kubernetes pods
[Slice]
{limits}
""",
        MOUNTS: f"""[Unit]
{net}
Requires={SLICE}
After={SLICE}
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 -I -B {PACKAGE}/worker.py targets
ExecStart=/usr/bin/mount --bind {RUN} {RUN}
ExecStart=/usr/bin/mount --make-private {RUN}
ExecStart=/usr/bin/touch {RUN}/mnt
ExecStart=/usr/bin/unshare --mount={RUN}/mnt --propagation slave /usr/bin/python3 -I -B {PACKAGE}/worker.py mounts
ExecStopPost=/usr/bin/python3 -I -B {PACKAGE}/worker.py unmount
""",
        SOCKET: f"""[Unit]
{net}
[Socket]
{ns}
ListenStream=127.0.0.1:7445
ListenStream=[::1]:7445
BindIPv6Only=ipv6-only
""",
        API: f"""[Unit]
{net}
[Service]
{ns}
ExecStart={PROXY} {endpoint}
""",
        RUNTIME: f"""[Unit]
Requires={MOUNTS}
After={MOUNTS}
{common}Type=notify
KillMode=process
ExecStart={mount_ns} {ROOT}/bin/containerd --config {ROOT}/runtime.toml
""",
        KUBELET: f"""[Unit]
Wants={" ".join(health.triggers(req))}
Requires={SOCKET} {RUNTIME}
After={SOCKET} {RUNTIME}
Requires={MOUNTS}
After={MOUNTS}
{common}ExecStartPre=/usr/bin/touch {ROOT}/kubelet-started
ExecStart={mount_ns} {ROOT}/bin/kubelet --config={ROOT}/kubelet.json --kubeconfig={ROOT}/kubeconfig --bootstrap-kubeconfig={ROOT}/bootstrap --cert-dir={ROOT}/pki --node-ip={req['nodeIP']} --hostname-override={req['nodeName']} --node-labels={labels}
[Install]
WantedBy=multi-user.target
""",
    }
    for name in (NETWORK, MOUNTS, SOCKET, RUNTIME, KUBELET):
        result[name] = result[name].replace("[Unit]\n", f"[Unit]\nOnFailure={recovery.SERVICE}\n", 1)
    return result


def bootstrap(req):
    cfg = json.loads(req["bootstrapKubeconfig"])
    cluster = cfg["clusters"][0]["cluster"]
    if cluster["server"] not in ("https://127.0.0.1:7445", "https://localhost:7445"):
        raise RuntimeError("引导连接必须经过本地 API 代理")
    ca = base64.b64decode(cluster["certificate-authority-data"], validate=True)
    if not ca.startswith(b"-----BEGIN CERTIFICATE-----"):
        raise RuntimeError("集群 CA 无效")
    return ca.decode()


def wait_certificate():
    for _ in range(90):
        if (ROOT / "pki/kubelet-client-current.pem").is_file():
            try:
                result = run("ip", "netns", "exec", "compute-worker", "curl", "-q", "-fsS", "--noproxy",
                             "*", "--max-time", "2", "http://127.0.0.1:10248/healthz", timeout=4)
                if result == "ok":
                    return
            except RuntimeError:
                # The certificate may be issued before the kubelet health server binds.
                pass
        time.sleep(1)
    raise RuntimeError("kubelet 客户端证书或健康检查未就绪，请检查 CSR 及 cluster-elastic-kubelet 日志")


def install(req, info):
    if info["conflicts"]:
        raise RuntimeError("；".join(info["conflicts"]))
    if Path(__file__).resolve() != PACKAGE / "worker.py":
        raise RuntimeError("安装必须使用已安装的 compute-worker 软件包")
    ca = bootstrap(req)
    digest = req.get("packageSHA256", "")
    if digest and not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise RuntimeError("接入包摘要格式无效")
    ROOT.mkdir(mode=0o700)
    state = {"packageSHA256": digest, "limits": resource_limits(req),
             "endpoint": f"{req['controlPlaneIP']}:{req['controlPlanePort']}",
             "clusterID": req["clusterID"], "nodeId": req["nodeId"], "nodeName": req["nodeName"], "nodeIP": req["nodeIP"],
             "purpose": req["purpose"], "gpu": req["gpu"], "units": {}, "dirs": {}, "kernel": {},
             "network": False, "starting": False}
    save(state)
    try:
        prepare_peer_events()
        for name in ["cdi", *BINDINGS]:
            (ROOT / name).mkdir()
        stage(ROOT, req["purpose"])
        write(ROOT / "ca.crt", ca)
        write(ROOT / "bootstrap", req["bootstrapKubeconfig"])
        health.install_config(req, kubelet_config(req, info))
        write(ROOT / "runtime.toml", runtime_config())
        for name, config in units(req).items():
            with tempfile.NamedTemporaryFile(dir=SYSTEM) as unit:
                unit.write(config.encode())
                unit.flush()
                os.fchmod(unit.fileno(), 0o644)
                state["units"][name] = [os.fstat(unit.fileno()).st_ino, hashlib.sha256(config.encode()).hexdigest()]
                save(state)
                os.link(unit.name, SYSTEM / name)
        state["network"] = True
        save(state)
        network.network_install(req)
        run("systemctl", "daemon-reload")
        state["kernel"] = kernel_changes(req["purpose"])
        state["starting"] = True
        save(state)
        run("systemctl", "enable", "--now", KUBELET, PEER_PATH)
        wait_certificate()
        (ROOT / "bootstrap").unlink()
        run("systemctl", "enable", "--now", recovery.TIMER, recovery.WATCH)
        run("systemctl", "start", "--no-block", health.SERVICE)
    except Exception as failure:
        (ROOT / "bootstrap").unlink(missing_ok=True)
        try:
            remove(req)
        except Exception as cleanup:
            raise RuntimeError(f"{failure}。退出清理未完成：{cleanup}") from cleanup
        raise
    return info


def save(state):
    tmp = ROOT / "state.tmp"
    tmp.write_text(json.dumps(state))
    tmp.replace(ROOT / "state.json")


def installed_worker(req):
    state = json.loads((ROOT / "state.json").read_text())
    if state.get("clusterID") != req["clusterID"]:
        raise RuntimeError("工作节点所属集群与退出请求不一致")
    if state.get("nodeId") != req["nodeId"] or state["nodeName"] != req["nodeName"] or state["nodeIP"] != req["nodeIP"]:
        raise RuntimeError("已安装的节点身份与退出请求不一致")
    return state


def remove(req):
    state = installed_worker(req)
    recovery.verify_units(state)
    installed = [name for name in state["units"] if (SYSTEM / name).exists()]
    if state["starting"]:
        for name in (recovery.TIMER, recovery.WATCH, PEER_PATH, KUBELET):
            if name in installed:
                run("systemctl", "disable", "--now", name)
    # ExecStartPre records the first possible admission, even if installation
    # was interrupted. A failed dependency cannot have launched a kubelet.
    if state["starting"] and ((ROOT / "kubelet-started").exists() or has_workloads()):
        if not (RUN / "containerd.sock").exists():
            raise RuntimeError("专用容器运行时不可用，拒绝删除运行目录")
        # Management has drained the node. Stop remaining DaemonSets via this worker's CRI.
        cri = [ROOT / "bin/crictl", "--runtime-endpoint", f"unix://{CRI}"]
        # CNI teardown needs the host-network agents until all pod networks are gone.
        pods = []
        host_pods = []
        for sandbox in run(*cri, "pods", "-q").splitlines():
            status = json.loads(run(*cri, "inspectp", "-o", "json", sandbox))["status"]
            mode = status["linux"]["namespaces"]["options"]["network"]
            if mode == "NODE":
                host_pods.append(sandbox)
            elif mode == "POD":
                pods.append(sandbox)
            else:
                raise RuntimeError("未知的 Pod 网络命名空间模式，拒绝清理")
        for sandbox in pods + host_pods:
            run(*cri, "stopp", sandbox, timeout=90)
            run(*cri, "rmp", sandbox)
        if run(ROOT / "bin/ctr", "--address", CRI, "--namespace", "k8s.io", "tasks", "list", "--quiet"):
            raise RuntimeError("仍有运行中的容器，拒绝删除运行目录")
    if state["starting"]:
        if installed:
            run("systemctl", "stop", *installed)
        # A start job may have created and registered targets while stop was queued.
        state = installed_worker(req)
        state["starting"] = False
        save(state)
    if state["network"]:
        network.network_remove(req)
        state["network"] = False
        save(state)
    if state["purpose"] == "server" and (ROOT / "kubelet-started").exists():
        for key, old in state["kernel"].items():
            path = Path("/proc/sys") / key
            if path.read_text().strip() == TUNABLES[key]:
                path.write_text(old)
    for name in installed:
        (SYSTEM / name).unlink(missing_ok=True)
    if state["units"]:
        run("systemctl", "daemon-reload")
        state["units"] = {}
        save(state)
    for name in reversed(state["dirs"]):
        path = Path(name)
        if path != RUN and path.resolve() == path and path.is_dir() and directory_id(path) == state["dirs"][name]:
            try:
                path.rmdir()
            except OSError as error:
                if error.errno != errno.ENOTEMPTY:
                    raise
    if str(RUN) in state["dirs"] and RUN.exists():
        unmount()
        erase_private(RUN)
    import maintenance
    maintenance.revoke()
    erase_private(ROOT)
    return {"changes": ["已移除独立 Linux worker"], "conflicts": []}


def has_workloads():
    for path in (ROOT / "kubelet/pods", ROOT / "runtime/io.containerd.grpc.v1.cri/sandboxes",
                 RUN / "state/io.containerd.runtime.v2.task/k8s.io"):
        if path.is_dir() and any(path.iterdir()):
            return True
    return False


def erase_private(path):
    if any(mount == str(path) or mount.startswith(str(path) + "/") for mount in mountpoints()):
        raise RuntimeError(f"{path} 仍有挂载，拒绝清理")
    if path == ROOT:
        # Retain the enrollment and the package guard if a deletion is interrupted.
        for item in path.iterdir():
            if item.name != "state.json":
                if item.is_dir() and not item.is_symlink():
                    shutil.rmtree(item)
                else:
                    item.unlink()
        (path / "state.json").unlink()
        path.rmdir()
    else:
        shutil.rmtree(path)


def worker(req):
    if not isinstance(req.get("clusterID"), str) or not req["clusterID"].strip():
        raise RuntimeError("缺少工作节点所属集群 ID")
    if not isinstance(req.get("nodeId"), str) or not req["nodeId"].strip():
        raise RuntimeError("缺少 Tailscale 设备 ID")
    # A Tailnet address can be reassigned. Check the stable device ID even
    # when a previous removal already erased the runtime and only Git remains.
    status = json.loads(run("tailscale", "status", "--json"))
    if status["Self"]["ID"] != req["nodeId"]:
        raise RuntimeError("本机 Tailscale 设备 ID 与请求不一致")
    if req["action"] in ("authorize", "revoke"):
        import maintenance
        installed_worker(req)
        return maintenance.authorize(req) if req["action"] == "authorize" else maintenance.revoke()
    if req["action"] == "previewRemove":
        installed = ROOT.exists()
        changes = []
        if installed:
            installed_worker(req)
            changes.extend([
                "停止 kubelet 和专用运行时中的剩余容器，包括 DaemonSet 容器，移除专用网络和服务",
                f"删除专属目录 {ROOT}、{RUN}，清除节点凭据、镜像缓存、Pod 日志和 emptyDir 临时数据",
            ])
        changes.extend([
            f"清理宿主后删除 Kubernetes Node {req['nodeName']}（如存在）和状态 Git 接入登记",
            "若退出中途失败，请核对宿主服务与目录、Kubernetes Node 和状态 Git 登记后再继续",
        ])
        return dict(hardware(), installed=installed, conflicts=[], changes=changes)
    if req["action"] == "remove":
        return remove(req)
    if req["action"] not in ("preview", "install"):
        raise RuntimeError("未知的 Linux worker 操作")
    if not isinstance(req.get("purpose"), str) or req["purpose"] not in KUBELETS:
        raise RuntimeError("需要指定用途 purpose 为 server 或 workstation")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", req["nodeName"]):
        raise RuntimeError("节点名无效")
    for key in ["nodeIP", "clusterDNS", "controlPlaneIP"]:
        if not isinstance(req[key], str):
            raise RuntimeError("节点、DNS 和控制面需要 IPv4 地址")
        ipaddress.IPv4Address(req[key])
    if type(req["controlPlanePort"]) is not int or not 1 <= req["controlPlanePort"] <= 65535:
        raise RuntimeError("控制面端口无效")
    if type(req["cpu"]) is not int or type(req["memoryMiB"]) is not int or type(req["gpu"]) is not bool:
        raise RuntimeError("工作负载资源参数无效")
    if req["action"] == "preview":
        return preview(req)
    return install(req, preview(req))


def main():
    os.environ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    os.umask(0o077)
    try:
        if os.geteuid() != 0:
            raise RuntimeError("Linux 工作节点操作需要 root 权限")
        if sys.argv[1:] == ["tunnel"]:
            recovery.check_tunnel(json.loads((ROOT / "state.json").read_text()))
        elif sys.argv[1:] == ["retry-budget"]:
            # ExecCondition runs before every attempt, even after systemd
            # killed a timed-out job. Skipping this job leaves the path armed.
            count = int(run("systemctl", "show", "-p", "NRestarts", "--value", recovery.SERVICE, timeout=5))
            if count >= recovery.ATTEMPTS:
                sys.exit(f"本轮恢复已尝试 {recovery.ATTEMPTS} 次，等待依赖变化或手动修复")
        elif sys.argv[1:] == ["recover"]:
            lock = os.open("/run", os.O_RDONLY | os.O_DIRECTORY)
            try:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    # Installation and in-place upgrade own their own start
                    # jobs. The boot timer can elapse while enabling it.
                    return
                recovery.recover()
            finally:
                os.close(lock)
        elif sys.argv[1:] == ["health"]:
            health.publish(recovery.enrollment())
        elif sys.argv[1:] == ["disk-policy"]:
            lock = os.open("/run", os.O_RDONLY | os.O_DIRECTORY)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            state = recovery.enrollment()
            if not network.workstation(state):
                raise RuntimeError("磁盘保护策略只适用于工作机")
            health.apply_disk(state)
            run("systemctl", "start", health.SERVICE)
        elif sys.argv[1:] == ["peers"]:
            refresh_peers()
        elif sys.argv[1:] == ["mounts"]:
            prepare_mounts()
        elif sys.argv[1:] == ["targets"]:
            prepare_targets()
        elif sys.argv[1:] == ["unmount"]:
            unmount()
        else:
            lock = os.open("/run", os.O_RDONLY | os.O_DIRECTORY)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print(json.dumps(worker(json.load(sys.stdin)), ensure_ascii=False))
    except RuntimeError as error:
        sys.exit(str(error))
    except OSError as error:
        sys.exit(f"Linux 工作节点操作失败：{error.strerror} {error.filename or ''}")
    except (KeyError, IndexError, TypeError, ValueError, subprocess.TimeoutExpired):
        sys.exit("Linux 工作节点输入、操作时限或系统配置无效")


if __name__ == "__main__":
    main()
