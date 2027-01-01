from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import devices


class WorkstationDevices(unittest.TestCase):
    def test_only_requested_gpu_and_its_drm_nodes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            dev, drm = root / "dev", root / "drm"
            for name in ["nvidia0", "nvidiactl", "nvidia-uvm", "nvidia-secret", "nvidia-caps/nvidia-cap1",
                         "dri/card1", "dri/card2", "dri/renderD128", "input/event0", "nvme0n1", "sda", "kmsg"]:
                (dev / name).parent.mkdir(exist_ok=True, parents=True)
                (dev / name).touch()
            for name, vendor in [("card1", "0x10de"), ("card2", "0x8086"), ("renderD128", "0x10de")]:
                path = drm / name / "device"
                path.mkdir(parents=True)
                (path / "vendor").write_text(vendor)
            self.assertEqual(set(devices.device_names(False, dev, drm)), set(devices.BASE))
            self.assertEqual(set(devices.device_names(True, dev, drm)), set(devices.BASE) | {
                "nvidia0", "nvidiactl", "nvidia-uvm", "nvidia-caps/nvidia-cap1", "dri/card1", "dri/renderD128"})

    def test_host_mount_namespace_rejected_before_device_changes(self):
        with patch("devices.os.path.samefile", return_value=True), patch("devices.subprocess.run") as mount:
            with self.assertRaisesRegex(RuntimeError, "命名空间"):
                devices.isolate(True)
            mount.assert_not_called()
