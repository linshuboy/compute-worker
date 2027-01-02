"""Workstation disk policy and event-driven health publication for the enrolled Node."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

import devices
import network
import worker as w

SERVICE = "compute-worker-health.service"
TIMER = "compute-worker-health.timer"
WATCH = "compute-worker-health.path"
NVML = Path("/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1")
MODULE = Path("/sys/module/nvidia/version")
BOOT = Path("/proc/sys/kernel/random/boot_id")
PREFIX = "compute.cluster.io/"
GIB = 1024**3
DEFAULT = {"warning": 40, "pause": 30, "hard": 20, "resume": 35}


def units(gpu):
    # Module and package changes are events. Neither a capacity crossing
    # nor a GPU that stops responding necessarily generates a file event.
    paths = f"""PathChanged={NVML}
PathChanged=/etc/ld.so.cache
PathChanged=/run/udev/data/+module:nvidia
PathChanged=/run/udev/data/+module:nvidia_uvm
""" if gpu else ""
    result = {
        SERVICE: f"""[Unit]
Description=Publish compute worker health
PartOf={w.KUBELET}
After={w.KUBELET}
ConditionPathExists={w.ROOT}/pki/kubelet-client-current.pem
ConditionPathExists=!{w.ROOT}/bootstrap
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -IB {w.PACKAGE}/worker.py health
TimeoutStartSec=30
""",
        TIMER: f"""[Unit]
PartOf={w.KUBELET}
[Timer]
OnActiveSec=10s
OnUnitInactiveSec=1min
AccuracySec=5s
Unit={SERVICE}
""",
    }
    if gpu:
        result[WATCH] = f"""[Unit]
PartOf={w.KUBELET}
[Path]
{paths}Unit={SERVICE}
"""
    return result


def triggers(state):
    return [TIMER, WATCH] if state["gpu"] else [TIMER]


def policy(capacity):
    path = w.ROOT / "disk-policy.json"
    if path.exists():
        data = json.loads(path.read_text())
        if not isinstance(data, dict) or set(data) != {key + "GiB" for key in DEFAULT}:
            raise RuntimeError("需要完整提供 warningGiB、pauseGiB、hardGiB、resumeGiB")
        if any(type(v) not in (int, float) or not 0 < v < capacity / GIB for v in data.values()):
            raise RuntimeError("磁盘阈值必须大于零并小于卷容量")
        limits = {key: int(data[key + "GiB"] * GIB) for key in DEFAULT}
        if not 0 < limits["hard"] < limits["pause"] < limits["resume"] < limits["warning"]:
            raise RuntimeError("磁盘阈值需要满足硬驱逐 < 暂停 < 恢复 < 预警")
        return limits
    # Use the displayed whole-GiB capacity for the reference volume.
    scale = min((capacity + GIB - 1) // GIB, 468)
    return {key: value * scale * GIB // 468 for key, value in DEFAULT.items()}


def disk_config(capacity, limits):
    # A lower hard eviction line must not delay normal unused image cleanup.
    high = min(85, 100 * (capacity - limits["warning"]) // capacity)
    if high < 2:
        raise RuntimeError("镜像回收阈值需要至少 2% 的已用空间")
    return {
        "mergeDefaultEvictionSettings": True,
        "evictionHard": {key: str(limits["hard"]) for key in ("nodefs.available", "imagefs.available")},
        "imageGCHighThresholdPercent": high,
        "imageGCLowThresholdPercent": min(80, high - 1),
    }


def volume():
    # The worker's bind sources, CRI image store and pod logs live together.
    fs = os.statvfs(w.ROOT)
    return fs.f_blocks * fs.f_frsize, fs.f_bavail * fs.f_frsize


def store_limits(limits):
    # Publish only applied thresholds. A partial edit must never strand GPU
    # reporting or advertise a new hard threshold before kubelet accepts it.
    with tempfile.NamedTemporaryFile(dir=w.ROOT, delete=False) as output:
        output.write(json.dumps(limits).encode())
    os.replace(output.name, w.ROOT / "disk-limits.json")


def install_config(state, config):
    if network.workstation(state):
        capacity, _ = volume()
        limits = policy(capacity)
        config.update(disk_config(capacity, limits))
        store_limits(limits)
    w.write(w.ROOT / "kubelet.json", json.dumps(config))


def apply_disk(state):
    if not network.workstation(state):
        return
    capacity, _ = volume()
    limits = policy(capacity)
    desired = disk_config(capacity, limits)
    config = w.ROOT / "kubelet.json"
    current = json.loads(config.read_text())
    pending = w.ROOT / "disk-reload"
    if any(current.get(key) != value for key, value in desired.items()):
        pending.touch()
        with tempfile.NamedTemporaryFile(dir=w.ROOT, delete=False) as output:
            output.write(json.dumps({**current, **desired}).encode())
            output.flush()
            os.fsync(output.fileno())
        os.replace(output.name, config)
    if pending.exists():
        w.run("systemctl", "try-restart", w.KUBELET, timeout=45)
        pending.unlink()
    store_limits(limits)


def disk_state(free, limits, previous, pressure):
    if free <= limits["hard"]:
        return "critical"
    if pressure or free <= limits["pause"] or (previous in ("paused", "critical") and free <= limits["resume"]):
        return "paused"
    return "warning" if free <= limits["warning"] else "normal"


def gpu_status(state):
    if not state["gpu"]:
        return "disabled", None, None
    try:
        kernel = MODULE.read_text().strip()
    except FileNotFoundError:
        kernel = None
    version = re.fullmatch(r"libnvidia-ml\.so\.([0-9.]+)", NVML.resolve().name)
    library = version.group(1) if version and version.group(1) != "1" else None
    if kernel and library and kernel != library:
        return "version-mismatch", kernel, library
    try:
        devices.require_devices(True)
    except (RuntimeError, OSError, subprocess.TimeoutExpired):
        return "unavailable", kernel, library
    if network.workstation(state):
        try:
            w.run("nsenter", f"--mount={w.RUN}/mnt", "stat", "-L", "/dev/nvidiactl", "/dev/nvidia-uvm",
                  *(path for path in Path("/dev").glob("nvidia[0-9]*") if path.name[6:].isdigit()), timeout=5)
        except (RuntimeError, OSError, subprocess.TimeoutExpired):
            return "mount-required", kernel, library
    return "ready", kernel, library


def node_request(name, patch=None):
    cert = w.ROOT / "pki/kubelet-client-current.pem"
    options = []
    if patch is not None:
        options = ["-X", "PATCH", "-H", "Content-Type: application/merge-patch+json", "--data-raw", json.dumps(patch)]
    data = w.run("ip", "netns", "exec", network.NS, "curl", "-q", "-fsS", "--noproxy", "*", "--max-time", "8",
                 "--cert", cert, "--key", cert, "--cacert", w.ROOT / "ca.crt", *options,
                 f"https://127.0.0.1:7445/api/v1/nodes/{name}", timeout=10)
    return json.loads(data)


def publish(state):
    name = state["nodeName"]
    node = node_request(name)
    meta = node["metadata"]
    addresses = node["status"]["addresses"]
    if meta["name"] != name or not any(a["type"] == "InternalIP" and a["address"] == state["nodeIP"] for a in addresses):
        raise RuntimeError("当前 Node 名称或地址与本机登记不符")
    pressure = any(c["type"] == "DiskPressure" and c["status"] != "False" for c in node["status"]["conditions"])
    labels, annotations = meta.get("labels", {}), meta.get("annotations", {})
    gpu, kernel, library = gpu_status(state)
    values = {"gpu-kernel-version": kernel, "gpu-library-version": library, "health-boot-id": BOOT.read_text().strip()}
    if network.workstation(state):
        _, free = volume()
        limits = json.loads((w.ROOT / "disk-limits.json").read_text())
        disk = disk_state(free, limits, labels.get(PREFIX + "disk-state"), pressure)
        values.update({f"disk-{key}-bytes": str(value) for key, value in limits.items()})
    else:
        disk = "paused" if pressure else "normal"
    states = {"gpu-state": gpu, "disk-state": disk}
    changes = {PREFIX + key: value for key, value in states.items() if labels.get(PREFIX + key) != value}
    details = {PREFIX + key: value for key, value in values.items() if annotations.get(PREFIX + key) != value}
    if changes or details:
        # Restrict the merge to this exact Node incarnation and own fields.
        node_request(name, {"metadata": {"uid": meta["uid"], "labels": changes, "annotations": details}})
