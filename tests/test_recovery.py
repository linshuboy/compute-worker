"""Offline recovery contracts. All service operations and device probes are stubbed."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import devices
import network
import recovery as r
import worker as w


class RecoveryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        for key in ("SYSTEM", "ROOT", "RUN"):
            path = base / key
            path.mkdir()
            self.patch(w, key, new=path)
        self.run = self.patch(w, "run", return_value="")
        self.state = dict(nodeName="node-a", nodeIP="100.70.1.1", nodeId="owned",
                          purpose="workstation", gpu=True, starting=True, network=True, units={}, dirs={},
                          limits="CPUQuota=200%\nMemoryMax=4096M", endpoint="192.0.2.1:6443")
        w.save(self.state)

    def patch(self, obj, key, **opts):
        p = patch.object(obj, key, **opts)
        self.addCleanup(p.stop)
        return p.start()

    def test_boot_is_event_driven_and_bounded(self):
        units = w.service_units(self.state, self.state["limits"], self.state["endpoint"])
        for name in (w.NETWORK, w.SOCKET, w.MOUNTS, w.RUNTIME, w.KUBELET):
            self.assertIn(f"OnFailure={r.SERVICE}", units[name])
        self.assertIn("worker.py tunnel", units[w.NETWORK])
        self.assertIn("Restart=on-failure", units[r.SERVICE])
        self.assertIn("StartLimitIntervalSec=0", units[r.SERVICE])
        self.assertIn("worker.py retry-budget", units[r.SERVICE])
        self.assertNotIn("StartLimitBurst", units[r.SERVICE])
        self.assertIn("OnBootSec=45s", units[r.TIMER])
        self.assertNotIn("OnUnitInactive", units[r.TIMER])
        self.assertIn("tailscaled.sock", units[r.WATCH])
        self.assertNotIn("/dev/nvidia", units[r.WATCH])
        self.assertIn("PathChanged=/run/udev/data/+module:nvidia\n", units[r.WATCH])
        self.assertIn("PathChanged=/run/udev/data/+module:nvidia_uvm\n", units[r.WATCH])
        self.assertNotIn("nvidia", r.boot_units(False)[r.WATCH])
        self.assertNotIn("sysctl", str(units))
        self.assertIn("CPUQuota=200%", units[w.SLICE])

    def test_start_only_never_stops_or_restarts_healthy_units(self):
        r.restore_runtime()
        args = self.run.call_args.args
        self.assertEqual(args[:2], ("systemctl", "start"))
        self.assertEqual(self.run.call_args_list[0].args, ("systemctl", "reset-failed", r.SERVICE, r.WATCH))
        self.assertEqual(self.run.call_args_list[1].args, ("systemctl", "restart", r.WATCH))
        self.assertEqual(self.run.call_args_list[2].args, ("systemctl", "start", r.TIMER))
        for name in (w.NETWORK, w.MOUNTS, w.RUNTIME, w.KUBELET, w.PEER_PATH):
            self.assertIn(name, args)
        self.assertNotIn("tailscaled.service", args)

    def test_tunnel_identity_and_permanent_peer_route_before_any_mutation(self):
        cfg = dict(self.state, peers=[dict(internalIP="192.0.2.1", tailnetIP="100.70.1.2")])
        (w.ROOT / "network.json").write_text(json.dumps(cfg))
        data = dict(BackendState="Running", Self=dict(ID="owned", TailscaleIPs=[cfg["nodeIP"]]))
        for state in ("Stopped", "Running"):
            self.run.return_value = json.dumps(dict(data, BackendState=state))
            with self.assertRaisesRegex(RuntimeError, "Tailscale"):
                r.check_tunnel(dict(cfg, nodeId="other"))
        interfaces = json.dumps([dict(addr_info=[dict(local=cfg["nodeIP"])])])
        for dev in ("eth0", network.TUN):
            self.run.side_effect = [json.dumps(data), interfaces, json.dumps([dict(dev=dev)])]
            if dev == network.TUN:
                r.check_tunnel(cfg)
            else:
                with self.assertRaisesRegex(RuntimeError, "路由"):
                    r.check_tunnel(cfg)
        self.assertFalse(any(c.args[0] == "systemctl" for c in self.run.call_args_list))

    def test_unenrolled_and_partially_installed_worker_never_resume(self):
        (w.ROOT / "bootstrap").touch()
        with self.assertRaisesRegex(RuntimeError, "拒绝自动"):
            r.recover()
        self.run.assert_not_called()

    def test_event_rechecks_native_health_and_runtime_without_replacing_driver(self):
        for name in ("check_kernel", "check_tunnel", "check_network", "check_mounts", "check_cri", "check_kubelet"):
            self.patch(r, name)
        self.patch(devices, "require_devices", side_effect=RuntimeError("driver"))
        r.check_tunnel.side_effect = [RuntimeError("offline"), None]
        with self.assertRaisesRegex(RuntimeError, "offline"):
            r.recover()
        self.run.assert_not_called()
        r.recover()
        r.check_network.assert_called_once()
        r.check_cri.assert_called_once()
        r.check_kubelet.assert_called_once()
        self.assertEqual(self.run.call_args.args[:2], ("systemctl", "start"))
        self.assertEqual(self.run.call_count, 1)
        self.assertNotIn(r.WATCH, self.run.call_args.args)
        self.assertNotIn(r.TIMER, self.run.call_args.args)

    def test_retry_budget_is_scoped_to_automatic_restarts_without_taking_lock(self):
        with patch.object(w.os, "geteuid", return_value=0), patch.object(w.os, "umask"), \
                patch.dict(w.os.environ), patch.object(w.sys, "argv", ["worker.py", "retry-budget"]), \
                patch.object(w.fcntl, "flock") as lock:
            for index in range(r.ATTEMPTS):
                self.run.return_value = str(index)
                w.main()
            self.run.return_value = str(r.ATTEMPTS)
            with self.assertRaisesRegex(SystemExit, "6 次"):
                w.main()
            self.run.return_value = "0"
            w.main()
            self.assertIn("NRestarts", self.run.call_args.args)
            lock.assert_not_called()

    def test_explicit_repair_rearms_the_path_without_touching_healthy_workloads(self):
        self.patch(r, "diagnose", return_value=dict(needsDrain=False, checks=[]))
        r.repair(False)
        self.assertEqual([c.args for c in self.run.call_args_list], [
            ("systemctl", "reset-failed", r.SERVICE, r.WATCH),
            ("systemctl", "restart", r.WATCH),
            ("systemctl", "start", r.TIMER)])


    def test_gpu_delayed_publication_is_bounded_and_cpu_survives_driver_loss(self):
        with patch.object(devices.time, "sleep") as sleep, patch.object(devices, "require_devices") as ready, \
                patch.object(devices.sys, "stderr"):
            ready.side_effect = [RuntimeError("slow"), None]
            self.assertTrue(devices.boot_gpu(True))
            self.assertEqual(sleep.call_args_list, [call(0), call(2)])
            ready.reset_mock()
            ready.side_effect = RuntimeError("absent")
            self.assertFalse(devices.boot_gpu(True))
            self.assertEqual(ready.call_count, 4)
            self.assertFalse(devices.boot_gpu(False))
            self.assertEqual(ready.call_count, 4)

    def test_unit_rewrite_is_idempotent_and_preserves_other_owners(self):
        original = w.ROOT / "kubeconfig"
        original.write_text("identity")
        r.rewrite_units()
        state = r.enrollment()
        records = state["units"].copy()
        self.assertIn(r.TIMER, records)
        self.assertEqual(state["nodeId"], self.state["nodeId"])
        self.assertEqual(original.read_text(), "identity")
        self.assertFalse(any("restart" in c.args for c in self.run.call_args_list))
        r.rewrite_units()
        self.assertEqual(r.enrollment()["units"], records)
        path = w.SYSTEM / w.KUBELET
        path.unlink()
        r.rewrite_units()
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), records[w.KUBELET][1])
        path.write_text("user edit")
        self.run.reset_mock()
        with self.assertRaisesRegex(RuntimeError, "拒绝接管"):
            r.rewrite_units()
        self.run.assert_not_called()
        self.assertEqual(path.read_text(), "user edit")

    def test_new_unit_collision_refuses_before_any_writes(self):
        (w.SYSTEM / r.TIMER).symlink_to(w.SYSTEM / "missing")
        with self.assertRaisesRegex(RuntimeError, "拒绝接管"):
            r.rewrite_units()
        self.assertEqual(list(w.SYSTEM.iterdir()), [w.SYSTEM / r.TIMER])

    def test_read_only_report_has_stable_fields_and_does_not_leak_raw_errors(self):
        for name in w.service_units(self.state, "", self.state["endpoint"]):
            (w.SYSTEM / name).touch()
        self.patch(r, "desired_units", return_value={})
        self.patch(r, "active", return_value=True)
        for name in ("check_kernel", "check_network", "check_mounts", "check_cri", "check_kubelet"):
            self.patch(r, name)
        self.patch(devices, "require_devices", side_effect=RuntimeError("gpu missing"))
        self.patch(r, "check_tunnel", side_effect=ValueError("never echo source data"))
        self.run.side_effect = lambda *cmd, **kwargs: "enabled" if cmd[0] == "systemctl" else "2.0"
        data = r.diagnose()
        self.assertEqual(set(data), {"kernel", "bootId", "version", "needsDrain", "checks"})
        self.assertFalse(data["needsDrain"])
        self.assertNotIn("never echo", str(data))
        self.assertTrue(all(set(item) == {"id", "label", "message", "repairable", "status"} for item in data["checks"]))
        self.assertEqual({item["id"] for item in data["checks"] if item["status"] == "error"}, {"gpu", "tailscale"})
        self.assertFalse(any("start" in c.args for c in self.run.call_args_list))
        (w.SYSTEM / r.SERVICE).unlink()
        report = r.diagnose()
        self.assertIn(r.SERVICE, report["checks"][0]["message"])

    def test_busy_maintenance_transaction_owns_its_own_start_jobs(self):
        with patch.object(w.os, "geteuid", return_value=0), patch.object(w.os, "umask"), \
                patch.dict(w.os.environ), patch.object(w.sys, "argv", ["worker.py", "recover"]), \
                patch.object(w.os, "open", return_value=99), patch.object(w.os, "close") as close, \
                patch.object(w.fcntl, "flock", side_effect=BlockingIOError), patch.object(r, "recover") as resume:
            w.main()
            close.assert_called_once_with(99)
            resume.assert_not_called()

    def test_no_disruptive_repair_without_confirmed_drain(self):
        self.patch(r, "diagnose", return_value=dict(needsDrain=True, checks=[dict(id="network", status="error")]))
        r.repair(False)
        self.run.assert_not_called()
        with patch.object(r, "system_sandboxes", side_effect=RuntimeError("业务 Pod")):
            with self.assertRaisesRegex(RuntimeError, "业务 Pod"):
                r.repair(True)
        self.run.assert_not_called()

    def test_stale_or_unregistered_pod_uid_blocks_every_agent_stop(self):
        self.patch(r, "active", return_value=True)
        self.patch(r, "check_volumes")
        def status(uid, mode):
            return json.dumps(dict(status=dict(metadata=dict(uid=uid),
                                  linux=dict(namespaces=dict(options=dict(network=mode))))))
        self.run.side_effect = ["host\napp", status("agent", "NODE"), status("business", "POD")]
        with self.assertRaisesRegex(RuntimeError, "未确认"):
            r.stop_agents(["agent"])
        self.assertFalse(any("stopp" in c.args for c in self.run.call_args_list))
        self.run.reset_mock()
        self.run.side_effect = ["host\nplugin", status("agent", "NODE"), status("device", "POD"), "", "", "", "", ""]
        r.stop_agents(["agent", "device"])
        self.assertEqual([c.args[-1] for c in self.run.call_args_list if "stopp" in c.args], ["plugin", "host"])

    def test_business_mount_blocks_teardown_even_after_pod_exit(self):
        self.run.return_value = "/var/lib/kubelet/pods/user/volumes/kubernetes.io~csi/data/mount"
        with self.assertRaisesRegex(RuntimeError, "挂载"):
            r.check_volumes(["agent"])
        self.run.return_value = "/var/lib/kubelet/pods/agent/volumes/kubernetes.io~projected/api"
        r.check_volumes(["agent"])

    def test_agent_set_rechecked_after_kubelet_stops_and_errors_restore_only_worker(self):
        self.patch(r, "diagnose", return_value=dict(needsDrain=True, checks=[dict(id="network", status="error")]))
        self.patch(r, "system_sandboxes", side_effect=[[], RuntimeError("late pod")])
        with self.assertRaisesRegex(RuntimeError, "late pod"):
            r.repair(True, ["ds"])
        self.assertEqual(self.run.call_args_list[0].args, ("systemctl", "stop", w.KUBELET))
        self.assertEqual(self.run.call_args_list[-1].args[:2], ("systemctl", "start"))
        self.assertEqual(self.run.call_count, 5)


if __name__ == "__main__":
    unittest.main()
