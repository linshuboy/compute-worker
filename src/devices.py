"""Build the workstation's /dev before containerd enumerates privileged devices."""
import os
from pathlib import Path
import re
import stat
import subprocess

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
