"""One-shot systemd recovery for the enrolled worker, under the enrollment lock."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile

import devices
import health
import network
import worker as w

SERVICE = "compute-worker-recovery.service"
TIMER = "compute-worker-recovery.timer"
WATCH = "compute-worker-recovery.path"
ATTEMPTS = 6
FAILURES = (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError)


def boot_units(gpu):
    # NVIDIA probes open and close the character devices for writing. Watch
    # actual udev module events so a health check cannot trigger itself.
    devices_watch = ("PathChanged=/run/udev/data/+module:nvidia\n"
                     "PathChanged=/run/udev/data/+module:nvidia_uvm\n") if gpu else ""
    return {
        SERVICE: f"""[Unit]
Description=Resume enrolled compute worker
After=network-online.target tailscaled.service
ConditionPathExists={w.ROOT}/state.json
ConditionPathExists=!{w.ROOT}/bootstrap
StartLimitIntervalSec=0
[Service]
Type=oneshot
ExecCondition=/usr/bin/python3 -IB {w.PACKAGE}/worker.py retry-budget
ExecStart=/usr/bin/python3 -IB {w.PACKAGE}/worker.py recover
TimeoutStartSec=100
Restart=on-failure
RestartSec=30
""",
        TIMER: f"""[Unit]
Description=Recheck compute worker after boot
[Timer]
OnBootSec=45s
Unit={SERVICE}
[Install]
WantedBy=timers.target
""",
        WATCH: f"""[Unit]
Description=React to compute worker dependencies
[Path]
PathChanged=/run/tailscale/tailscaled.sock
PathChanged=/etc/resolv.conf
{devices_watch}Unit={SERVICE}
[Install]
WantedBy=multi-user.target
""",
    }


def enrollment():
    state = json.loads((w.ROOT / "state.json").read_text())
    if not state["starting"] or not state["network"] or (w.ROOT / "bootstrap").exists():
        raise RuntimeError("接入未完成或正在退出，拒绝自动拉起")
    return state


def check_tunnel(state):
    status = json.loads(w.run("tailscale", "status", "--json", timeout=5))
    if status.get("BackendState") != "Running":
        raise RuntimeError("等待本机 Tailscale 登录并联网")
    if status["Self"]["ID"] != state["nodeId"] or state["nodeIP"] not in status["Self"]["TailscaleIPs"]:
        raise RuntimeError("本机 Tailscale 身份或地址已变化，拒绝接管")
    interfaces = json.loads(w.run("ip", "-j", "-4", "addr", "show", "dev", network.TUN, timeout=4))
    if not any(a["local"] == state["nodeIP"] for dev in interfaces for a in dev["addr_info"]):
        raise RuntimeError("等待 Tailscale 接口恢复登记的 IPv4")
    cfg = json.loads((w.ROOT / "network.json").read_text())
    if cfg["nodeIP"] != state["nodeIP"] or cfg["purpose"] != state["purpose"]:
        raise RuntimeError("专用网络配置与登记信息不一致")
    for local, remote in network.peer_addresses(cfg):
        if local != remote:
            route = json.loads(w.run("ip", "-j", "-4", "route", "get", remote, timeout=4))
            if not route or route[0].get("dev") != network.TUN:
                raise RuntimeError("等待永久节点的 Tailscale 路由")


def check_kernel():
    if not Path("/sys/fs/cgroup/system.slice/memory.swap.max").is_file():
        raise RuntimeError("缺少 cgroup v2 或 swap 控制器")
    if Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() != "1":
        raise RuntimeError("宿主未开启 IPv4 转发")
    if not network.net_resolvers():
        raise RuntimeError("缺少可用的上游 IPv4 DNS")


def check_network(state):
    active, handle = network.registered_table()
    if not active or handle is None:
        raise RuntimeError("专用防火墙表未就绪")
    for hook in network.HOOKS:
        w.run("iptables", "-w", "2", "-C", *hook, timeout=4)
    names = [network.NS]
    if network.workstation(state):
        names.append(network.NET_GATE)
    for name in names:
        path = Path("/run/netns") / name
        if (w.ROOT / f"active-{name}").read_text() != network.activation_id(path.stat().st_ino):
            raise RuntimeError("专用网络命名空间归属不一致")
    interfaces = json.loads(w.run("ip", "-j", "-n", network.NS, "-4", "addr", "show", "dev", network.PEER))
    if not any(a["local"] == state["nodeIP"] for dev in interfaces for a in dev["addr_info"]):
        raise RuntimeError("工作节点专用网卡地址无效")


def check_mounts(state):
    if state["dirs"].get(str(w.RUN)) != w.directory_id(w.RUN) or str(w.RUN / "mnt") not in w.mountpoints():
        raise RuntimeError("专用挂载命名空间未登记或未挂载")
    # Check actual bind sources, not just the unit's RemainAfterExit flag.
    probe = ["nsenter", f"--mount={w.RUN}/mnt", "stat", "-Lc", "%d:%i", *w.BINDINGS.values()]
    if state["gpu"] and network.workstation(state):
        try:
            devices.require_devices(True)
        except FAILURES:
            # The driver fault is reported independently. Rebuilding an
            # isolated /dev only helps once host devices are actually usable.
            pass
        else:
            probe.extend(("/dev/nvidiactl", "/dev/nvidia-uvm"))
    observed = w.run(*probe, timeout=5).splitlines()
    expected = [":".join(map(str, w.directory_id(w.ROOT / name))) for name in w.BINDINGS]
    if observed[:len(expected)] != expected:
        raise RuntimeError("工作节点实际挂载与专用目录不一致")


def check_cri():
    data = json.loads(w.run(w.ROOT / "bin/crictl", "--runtime-endpoint", f"unix://{w.CRI}",
                            "info", "-o", "json", timeout=5))
    if not any(item["type"] == "RuntimeReady" and item["status"] is True for item in data["status"]["conditions"]):
        raise RuntimeError("专用 CRI 未就绪")


def check_kubelet():
    if not (w.ROOT / "pki/kubelet-client-current.pem").is_file():
        raise RuntimeError("未找到原节点客户端证书，请核对证书状态")
    if w.run("ip", "netns", "exec", network.NS, "curl", "-q", "-fsS", "--noproxy", "*",
             "--max-time", "3", "http://127.0.0.1:10248/healthz", timeout=5) != "ok":
        raise RuntimeError("kubelet 健康检查未通过")


def active(unit):
    return w.run("systemctl", "show", "-p", "ActiveState", "--value", unit, timeout=5) == "active"


def check_volumes(system_pods):
    # A retired sandbox can still have live volume mounts. Kubelet mounts
    # service-account projections itself; they are not application storage.
    mounts = w.run("nsenter", f"--mount={w.RUN}/mnt", "findmnt", "--raw", "-rn", "-o", "TARGET", timeout=5)
    for target in mounts.splitlines():
        if target.startswith("/var/lib/kubelet/pods/"):
            uid, _, volume = target[len("/var/lib/kubelet/pods/"):].partition("/")
            if uid in system_pods and volume.startswith("volumes/kubernetes.io~projected/"):
                continue
            raise RuntimeError("仍有 Pod 挂载，请先完成卸载")
        if target.startswith("/var/lib/kubelet/plugins/kubernetes.io/csi/"):
            raise RuntimeError("仍有 CSI 卷挂载，请先完成卸载")


def system_sandboxes(system_pods):
    if not active(w.RUNTIME):
        if w.has_workloads():
            raise RuntimeError("专用运行时不可用且存在工作负载记录，无法确认排空")
        return []
    check_volumes(system_pods)
    cri = [w.ROOT / "bin/crictl", "--runtime-endpoint", f"unix://{w.CRI}"]
    sandboxes = []
    host_agents = []
    for sandbox in w.run(*cri, "pods", "-q", timeout=6).splitlines():
        status = json.loads(w.run(*cri, "inspectp", "-o", "json", sandbox, timeout=6))["status"]
        if status["metadata"]["uid"] not in system_pods:
            raise RuntimeError("仍有未确认归属的 Pod，拒绝中断")
        mode = status["linux"]["namespaces"]["options"]["network"]
        if mode == "NODE":
            host_agents.append(sandbox)
        elif mode == "POD":
            sandboxes.append(sandbox)
        else:
            raise RuntimeError("未知的 Pod 网络命名空间模式，拒绝清理")
    return sandboxes + host_agents


def stop_agents(system_pods):
    # Revalidate after stopping admission, and validate *all* sandboxes
    # before stopping the first agent. CNI agents with host networking go last.
    cri = [w.ROOT / "bin/crictl", "--runtime-endpoint", f"unix://{w.CRI}"]
    for sandbox in system_sandboxes(system_pods):
        w.run(*cri, "stopp", sandbox, timeout=45)
        w.run(*cri, "rmp", sandbox, timeout=10)
    if active(w.RUNTIME) and w.run(w.ROOT / "bin/ctr", "--address", w.CRI, "--namespace", "k8s.io",
                                   "tasks", "list", "--quiet", timeout=6):
        raise RuntimeError("仍有运行中的任务，拒绝重建工作节点")


def verify_units(state):
    for name, (inode, digest) in state["units"].items():
        path = w.SYSTEM / name
        if path.is_symlink() or path.exists() and (
                path.stat().st_ino != inode or hashlib.sha256(path.read_bytes()).hexdigest() != digest):
            raise RuntimeError(f"已登记的 systemd 单元 {name} 被修改，拒绝接管")


def desired_units(state):
    verify_units(state)
    if "endpoint" not in state or "limits" not in state:
        raise RuntimeError("请先通过升级事务登记控制面和资源配额")
    result = w.service_units(state, state["limits"], state["endpoint"])
    for name in result:
        path = w.SYSTEM / name
        if name not in state["units"] and (path.exists() or path.is_symlink()
                                           or w.run("systemctl", "show", "-p", "FragmentPath", "--value", name)):
            raise RuntimeError(f"已有其他 systemd 单元 {name}，拒绝接管")
    return result


def rewrite_units():
    state = enrollment()
    desired = desired_units(state)
    for name, config in desired.items():
        path = w.SYSTEM / name
        data = config.encode()
        if path.exists() and path.read_bytes() == data:
            continue
        with tempfile.NamedTemporaryFile(dir=w.SYSTEM, delete=False) as unit:
            unit.write(data)
            unit.flush()
            os.fchmod(unit.fileno(), 0o644)
            record = [os.fstat(unit.fileno()).st_ino, hashlib.sha256(data).hexdigest()]
        try:
            if name in state["units"]:
                os.replace(unit.name, path)
            else:
                os.link(unit.name, path)
            state["units"][name] = record
            w.save(state)
        finally:
            Path(unit.name).unlink(missing_ok=True)
    w.run("systemctl", "daemon-reload")
    w.run("systemctl", "enable", w.KUBELET, w.PEER_PATH, TIMER, WATCH)


def arm_recovery():
    # daemon-reload updates the unit definition, but a live path can still
    # hold the old inotify watches. Re-arm it only during explicit maintenance.
    w.run("systemctl", "reset-failed", SERVICE, WATCH)
    w.run("systemctl", "restart", WATCH)
    w.run("systemctl", "start", TIMER)


def restore_runtime():
    arm_recovery()
    start_worker()


def start_worker():
    # Starting a unit already active is a no-op. Pull in its dependencies
    # explicitly too, as a dependency job failure can leave kubelet inactive.
    w.run("systemctl", "start", network.DNS_PATH, w.NETWORK, w.SOCKET,
          w.MOUNTS, w.RUNTIME, w.KUBELET, w.PEER_PATH, timeout=60)


def recover():
    state = enrollment()
    verify_units(state)
    check_tunnel(state)
    check_kernel()
    start_worker()
    check_network(state)
    check_mounts(json.loads((w.ROOT / "state.json").read_text()))
    check_cri()
    check_kubelet()


def diagnose():
    state = enrollment()
    checks = []

    def probe(key, label, operation, repairable=False):
        try:
            operation()
            status = "ok"
            message = "正常"
        except FAILURES as error:
            status = "error"
            message = str(error) if isinstance(error, RuntimeError) else "检查失败，请核对系统依赖和服务日志"
        checks.append(dict(id=key, label=label, status=status, message=message[:180],
                           repairable=repairable and status == "error"))
        return status == "ok"

    def systemd():
        verify_units(state)
        absent = [name for name in (*state["units"], SERVICE, TIMER, WATCH) if not (w.SYSTEM / name).exists()]
        if absent:
            raise RuntimeError("缺少专用单元 " + "、".join(dict.fromkeys(absent)))
        for name, config in desired_units(state).items():
            if (w.SYSTEM / name).read_text() != config:
                raise RuntimeError(f"需要更新 {name}")
        for unit in (w.KUBELET, w.PEER_PATH, TIMER, WATCH):
            if w.run("systemctl", "is-enabled", unit, timeout=5) != "enabled":
                raise RuntimeError(f"{unit} 未启用")

    def services():
        monitored = (w.NETWORK, w.MOUNTS, w.SOCKET, w.RUNTIME, w.KUBELET, w.PEER_PATH, network.DNS_PATH, TIMER, WATCH,
                     *health.triggers(state))
        missing = [unit for unit in monitored if not (w.SYSTEM / unit).exists() or not active(unit)]
        if missing:
            raise RuntimeError("未启动 " + "、".join(missing))

    probe("systemd", "开机启动配置", systemd, True)
    probe("kernel", "运行内核、cgroup 和转发", check_kernel)
    probe("tailscale", "Tailscale 身份与路由", lambda: check_tunnel(state))
    if state["gpu"]:
        def check_gpu():
            status, kernel, library = health.gpu_status(state)
            if status == "version-mismatch":
                raise RuntimeError(f"NVIDIA 内核模块 {kernel} 与 NVML {library} 版本不一致")
            if status == "mount-required":
                raise RuntimeError("宿主 GPU 可用，专用设备挂载缺失，请先排空再修复")
            if status == "unavailable":
                raise RuntimeError("NVIDIA 设备、NVML 或 nvidia-smi 检查失败")
        probe("gpu", "NVIDIA 驱动与设备", check_gpu)
    probe("services", "专用服务", services, True)
    drain = False
    for key, label, unit, operation in (
        ("network", "专用网络", w.NETWORK, lambda: check_network(state)),
        ("mounts", "挂载命名空间", w.MOUNTS, lambda: check_mounts(state)),
        ("containerd", "容器运行时", w.RUNTIME, check_cri),
        ("kubelet", "kubelet 健康检查", w.KUBELET, check_kubelet),
    ):
        if not probe(key, label, operation, True) and active(unit):
            drain = True
    return dict(version=w.run("dpkg-query", "-W", "-f=${Version}", "compute-worker", timeout=5),
                kernel=platform.release(), bootId=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                checks=checks, needsDrain=drain)


def repair(drained, system_pods=()):
    report = diagnose()
    failed = {item["id"] for item in report["checks"] if item["status"] == "error"}
    if report["needsDrain"] and drained is not True:
        return report
    if "systemd" in failed:
        rewrite_units()
    if failed.intersection({"kernel", "tailscale"}):
        arm_recovery()
        return diagnose()
    if report["needsDrain"]:
        if not isinstance(system_pods, (list, tuple)) or any(not isinstance(uid, str) or not uid for uid in system_pods):
            raise RuntimeError("系统 Pod 身份清单无效")
        system_sandboxes(system_pods)
        try:
            w.run("systemctl", "stop", w.KUBELET)
            if failed.intersection({"network", "mounts", "containerd"}):
                stop_agents(system_pods)
            if "network" in failed:
                w.run("systemctl", "stop", w.NETWORK)
            elif "mounts" in failed:
                w.run("systemctl", "stop", w.MOUNTS)
            elif "containerd" in failed:
                w.run("systemctl", "stop", w.RUNTIME)
        finally:
            restore_runtime()
    elif failed - {"gpu"}:
        restore_runtime()
    else:
        arm_recovery()
    return diagnose()
