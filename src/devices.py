"""Build the workstation's /dev before containerd enumerates privileged devices."""
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import time

BASE = ("null", "zero", "full", "random", "urandom", "tty", "fuse", "net/tun")
NVIDIA = re.compile(r"nvidia(?:[0-9]+|ctl|-modeset|-uvm(?:-tools)?)|nvidia-caps/nvidia-cap[0-9]+")


def device_names(gpu, dev=Path("/dev"), drm=Path("/sys/class/drm")):
    yield from BASE
    if gpu:
        for pattern in ("nvidia*", "nvidia-caps/*"):
            for node in dev.glob(pattern):
                name = str(node.relative_to(dev))
                if NVIDIA.fullmatch(name):
                    yield name
        for node in (dev / "dri").glob("*"):
            if re.fullmatch(r"(?:card|renderD)[0-9]+", node.name):
                vendor = drm / node.name / "device/vendor"
                if vendor.exists() and vendor.read_text().strip() == "0x10de":
                    yield f"dri/{node.name}"


def require_devices(gpu, dev=Path("/dev")):
    if not gpu:
        return
    for name in ("nvidiactl", "nvidia-uvm"):
        if not (dev / name).is_char_device():
            raise RuntimeError(f"等待 NVIDIA 字符设备 {name}")
    if not any(node.is_char_device() for node in dev.glob("nvidia[0-9]*") if node.name[6:].isdigit()):
        raise RuntimeError("等待 NVIDIA GPU 设备")
    if not Path("/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1").is_file() or not os.access("/usr/bin/nvidia-cdi-hook", os.X_OK):
        raise RuntimeError("GPU 需要 NVML 和 NVIDIA CDI hook")
    probe = subprocess.run(["/usr/bin/nvidia-smi", "--query-gpu=index", "--format=csv,noheader"],
                           capture_output=True, timeout=5)
    if probe.returncode or not probe.stdout.strip():
        raise RuntimeError("nvidia-smi 无法枚举 GPU，请检查当前内核对应的 NVIDIA 驱动")


def boot_gpu(gpu):
    # Device isolation captures a snapshot. Let udev finish publishing nodes
    # before pinning it, but never tie CPU availability to the host driver.
    if not gpu:
        return False
    for delay in (0, 2, 4, 8):
        time.sleep(delay)
        try:
            require_devices(True)
            return True
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as error:
            print(f"GPU 未就绪：{error}", file=sys.stderr)
    print("本次只启动 CPU 工作负载，GPU 恢复后需修复专用挂载", file=sys.stderr)
    return False


def isolate(gpu, runtime):
    # Never cover PID 1's /dev, even if the internal command is run by hand.
    if os.path.samefile("/proc/self/ns/mnt", "/proc/1/ns/mnt"):
        raise RuntimeError("设备隔离需要独立挂载命名空间")
    dev = Path("/dev")
    nodes = {}
    for name in device_names(gpu):
        path = dev / name
        if path.exists():
            info = path.lstat()
            if not stat.S_ISCHR(info.st_mode):
                raise RuntimeError(f"需要字符设备 {path}")
            nodes[path] = info
    # Kubelet opens kmsg for its OOM watcher. Keep the real character device
    # outside the /dev tree that containerd enumerates for privileged pods.
    kmsg = runtime / "kmsg"
    kmsg.touch(mode=0o600, exist_ok=True)
    subprocess.run(["mount", "--bind", "/dev/kmsg", kmsg], check=True)
    subprocess.run(["mount", "-o", "remount,bind,ro", kmsg], check=True)
    # Private tmpfs contains no physical disks, input devices, host terminals
    # or shared-memory files. Device numbers come from the running kernel.
    subprocess.run(["mount", "-t", "tmpfs", "-o", "mode=755,nosuid,noexec", "tmpfs", dev], check=True)
    (dev / "kmsg").symlink_to(kmsg)
    for path, info in nodes.items():
        if path.parent != dev:
            path.parent.mkdir(exist_ok=True)
            path.parent.chmod(0o755)
        os.mknod(path, info.st_mode, info.st_rdev)
        os.chown(path, info.st_uid, info.st_gid)
        path.chmod(stat.S_IMODE(info.st_mode))
    for name, mode in (("pts", 0o755), ("shm", 0o1777)):
        (dev / name).mkdir()
        (dev / name).chmod(mode)
    subprocess.run(["mount", "-t", "devpts", "-o", "newinstance,ptmxmode=0666,mode=0620,gid=5",
                    "devpts", dev / "pts"], check=True)
    for name, target in (("ptmx", "pts/ptmx"), ("fd", "/proc/self/fd"), ("stdin", "fd/0"),
                         ("stdout", "fd/1"), ("stderr", "fd/2")):
        (dev / name).symlink_to(target)
