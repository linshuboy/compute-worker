"""No live GPU, Kubernetes, systemd or large filesystem allocations."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch, call

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import worker as w
import health as h
import maintenance as m
import recovery as r
from test_worker import request


class HealthTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        self.patch(w, "ROOT", root)
        self.patch(h, "BOOT", root / "boot-id").write_text("boot-1")
        self.patch(h, "MODULE", root / "version")
        self.patch(h, "NVML", root / "libnvidia-ml.so.1")
        self.run = self.patch(w, "run", return_value="")
        self.volume_original = h.volume
        self.volume = self.patch(h, "volume", return_value=(468 * h.GIB, 60 * h.GIB))
        self.req = dict(request(), purpose="workstation")
        self.meta = {"name": self.req["nodeName"], "uid": "abc", "labels": {"user": "untouched"},
                     "annotations": {"other": "value"}}
        self.node = {"metadata": self.meta, "status": {"conditions": [{"type": "DiskPressure", "status": "False"}],
                     "addresses": [{"type": "InternalIP", "address": self.req["nodeIP"]}]}}

    def patch(self, obj, name, replacement=None, **kw):
        op = patch.object(obj, name, replacement) if replacement is not None else patch.object(obj, name, **kw)
        self.addCleanup(op.stop)
        return op.start()

    def test_workstation_hysteresis_and_volume_scaling(self):
        limits = h.policy(468 * h.GIB)
        self.assertEqual(limits, {k: n * h.GIB for k, n in h.DEFAULT.items()})
        self.assertEqual(h.policy(936 * h.GIB), limits)
        self.assertEqual(h.policy(467 * h.GIB + 1), limits)
        self.assertEqual(h.disk_config(468 * h.GIB, {"warning": 100 * h.GIB, "hard": 20 * h.GIB})["imageGCHighThresholdPercent"], 78)
        self.assertEqual(h.policy(234 * h.GIB), {k: n // 2 for k, n in limits.items()})
        previous = None
        for free, pressure, expected in [(41, False, "normal"), (40, False, "warning"), (30, False, "paused"),
                                          (20, False, "critical"), (35, False, "paused"), (36, True, "paused"),
                                          (36, False, "warning"), (41, False, "normal")]:
            previous = h.disk_state(free * h.GIB, limits, previous, pressure)
            self.assertEqual(previous, expected)

    def test_bind_sources_and_reserved_blocks(self):
        with patch.object(h.os, "statvfs", return_value=type("FS", (), dict(f_blocks=120, f_frsize=4096,
                                                                          f_bavail=20, f_bfree=40))) as fs:
            self.assertEqual(self.volume_original(), (120 * 4096, 20 * 4096))
            fs.assert_called_once_with(w.ROOT)

    def test_no_server_policy_and_no_resource_change(self):
        host = dict(cpu=8)
        server = w.kubelet_config(request(), host)
        h.install_config(self.req, w.kubelet_config(self.req, host))
        personal = json.loads((w.ROOT / "kubelet.json").read_text())
        self.assertEqual({k:v for k,v in personal.items() if k not in h.disk_config(468*h.GIB, h.policy(468*h.GIB))}, server)
        self.assertTrue(personal["mergeDefaultEvictionSettings"])
        self.assertEqual(personal["evictionHard"], {key: str(20*h.GIB) for key in ("nodefs.available", "imagefs.available")})
        self.assertEqual((personal["imageGCHighThresholdPercent"], personal["imageGCLowThresholdPercent"]), (85, 80))
        self.assertNotIn("evictionSoft", personal)
        h.apply_disk(request())
        self.run.assert_not_called()

    def test_override_validation_and_interrupted_reload(self):
        config = w.ROOT / "kubelet.json"
        config.write_text(json.dumps({"maxPods": 32, "systemReserved":{"cpu":"1"}}))
        override = w.ROOT / "disk-policy.json"
        for bad in ({}, {"hardGiB": 9}, {"hardGiB": 25, "pauseGiB": 24, "resumeGiB": 26, "warningGiB": 30}):
            override.write_text(json.dumps(bad))
            with self.assertRaises(RuntimeError):
                h.apply_disk(self.req)
        self.run.assert_not_called()
        override.write_text(json.dumps({"hardGiB": 10, "pauseGiB": 20, "resumeGiB": 25, "warningGiB": 30}))
        self.run.side_effect = [RuntimeError("timeout"), ""]
        with self.assertRaisesRegex(RuntimeError, "timeout"):
            h.apply_disk(self.req)
        h.apply_disk(self.req)
        h.apply_disk(self.req)
        self.assertEqual(self.run.call_args_list, [call("systemctl", "try-restart", w.KUBELET, timeout=45)] * 2)
        actual = json.loads(config.read_text())
        self.assertEqual(actual["evictionHard"]["nodefs.available"], str(10*h.GIB))
        self.assertEqual(actual["systemReserved"], {"cpu":"1"})
        self.assertEqual(actual["maxPods"], 32)

    def test_driver_skew_failure_private_devices_and_recovery(self):
        h.MODULE.write_text("570.111.01\n")
        h.NVML.symlink_to("libnvidia-ml.so.570.111.02")
        probe = self.patch(h.devices, "require_devices")
        self.assertEqual(h.gpu_status(self.req), ("version-mismatch", "570.111.01", "570.111.02"))
        probe.assert_not_called()
        h.MODULE.write_text("570.111.02")
        probe.side_effect = [RuntimeError("no GPU"), subprocess.TimeoutExpired("nvidia-smi",5), None, None, None]
        self.run.side_effect = [RuntimeError("missing"), ""]
        for expected in ("unavailable", "unavailable", "mount-required", "ready"):
            self.assertEqual(h.gpu_status(self.req)[0], expected)
        self.assertEqual(h.gpu_status(request())[0], "ready")
        self.assertEqual(h.gpu_status(dict(self.req, gpu=False)), ("disabled", None, None))
        self.assertEqual([c.args[0] for c in self.run.call_args_list], ["nsenter", "nsenter"])

    def test_own_node_patch_and_zero_writes_on_unchanged_health(self):
        h.store_limits(h.policy(468*h.GIB))
        self.run.return_value = json.dumps(self.node)
        state = dict(self.req, gpu=False)
        h.publish(state)
        get, patch_call = (c.args for c in self.run.call_args_list)
        self.assertEqual(get[-1], f"https://127.0.0.1:7445/api/v1/nodes/{state['nodeName']}")
        self.assertEqual(patch_call[-1], get[-1])
        self.assertIn(w.ROOT / "pki/kubelet-client-current.pem", patch_call)
        self.assertIn(w.ROOT / "ca.crt", patch_call)
        self.assertIn("PATCH", patch_call)
        delta = json.loads(patch_call[-2])["metadata"]
        self.assertEqual(delta["uid"], "abc")
        self.assertEqual(delta["labels"], {h.PREFIX+"disk-state":"normal", h.PREFIX+"gpu-state":"disabled"})
        self.assertEqual(delta["annotations"][h.PREFIX+"health-boot-id"], "boot-1")
        self.assertEqual(delta["annotations"][h.PREFIX+"disk-hard-bytes"], str(20*h.GIB))
        self.assertNotIn("other", delta["annotations"])
        self.meta["labels"].update(delta["labels"])
        self.meta["annotations"].update(delta["annotations"])
        self.run.reset_mock()
        self.run.return_value = json.dumps(self.node)
        (w.ROOT / "disk-policy.json").write_text("{")
        h.publish(state)
        self.assertEqual(self.run.call_count, 1)

    def test_failed_patch_recomputes_instead_of_caching_success(self):
        h.store_limits(h.policy(468*h.GIB))
        api = self.patch(h, "node_request", side_effect=[self.node, RuntimeError("denied"), self.node, self.node])
        state = dict(self.req, gpu=False)
        with self.assertRaisesRegex(RuntimeError, "denied"):
            h.publish(state)
        h.publish(state)
        self.assertEqual(api.call_args_list[1], api.call_args_list[3])

    def test_reassigned_name_and_server_pressure(self):
        api = self.patch(h, "node_request", return_value=self.node)
        with self.assertRaises(RuntimeError):
            h.publish(dict(self.req, nodeIP="192.0.2.99"))
        self.assertEqual(api.call_count, 1)
        self.node["status"]["conditions"][0]["status"] = "True"
        h.publish(dict(request(), gpu=False))
        self.volume.assert_not_called()
        delta = api.call_args.args[1]["metadata"]
        self.assertEqual(delta["labels"][h.PREFIX+"disk-state"], "paused")
        self.assertEqual(set(delta["annotations"]), {h.PREFIX+"health-boot-id"})

    def test_event_sources_and_cleanup_ownership(self):
        units = w.units(self.req)
        self.assertIn("PartOf=" + w.KUBELET, units[h.TIMER])
        self.assertIn("OnUnitInactiveSec=1min", units[h.TIMER])
        self.assertIn("PathChanged=/etc/ld.so.cache", units[h.WATCH])
        self.assertNotIn("/dev/nvidia", units[h.WATCH])
        self.assertNotIn("PathExists=", units[h.WATCH])
        self.assertNotIn("Restart=", units[h.SERVICE])
        self.assertNotIn("recover", units[h.SERVICE])
        self.assertNotIn(h.WATCH, w.units(dict(self.req, gpu=False)))

    def test_new_finish_applies_policy_with_failed_driver_and_preserves_identity(self):
        pending = self.patch(m, "PENDING", w.ROOT / "pending")
        pending.write_text(json.dumps({"version":"2027.1.20", "sha256":"abc"}))
        self.patch(r, "rewrite_units")
        self.patch(r, "restore_runtime")
        self.patch(r, "enrollment", return_value=self.req)
        self.patch(m, "diagnose", return_value={"checks":[{"id":"gpu","status":"error"}]})
        self.patch(m.os, "geteuid", return_value=0)
        self.patch(m.os, "umask")
        self.patch(m.sys, "argv", ["maintenance.py", "finish"])
        self.patch(m.os, "environ", {})
        self.run.return_value = "2027.1.20"
        (w.ROOT / "kubelet.json").write_text("{}")
        self.assertEqual(m.main()["checks"][0]["status"], "error")
        self.assertEqual(json.loads((w.ROOT / "state.json").read_text())["nodeId"], self.req["nodeId"])
        self.assertFalse(pending.exists())
        self.assertNotIn(w.RUNTIME, [item for c in self.run.call_args_list for item in c.args])
