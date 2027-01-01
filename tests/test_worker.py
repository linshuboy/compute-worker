"""Offline worker contracts. No systemd, host configuration or network mutations."""
import base64
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import worker


def request():
    return dict(purpose="server", clusterID="example-cluster", nodeId="node-A", nodeName="linux-01", nodeIP="192.0.2.7", clusterDNS="10.96.0.10",
                clusterDomain="cluster.local", controlPlaneIP="192.0.2.1",
                controlPlanePort=6443, cpu=0, memoryMiB=0, gpu=True)


def sandbox_status(mode):
    return json.dumps({"status": {"linux": {"namespaces": {"options": {"network": mode}}}}})


class WorkerTest(unittest.TestCase):
    def test_stable_device_identity_checked_before_all_worker_actions(self):
        with patch.object(worker, "run", return_value=json.dumps({"Self": {"ID": "other"}})) as run, \
                patch.object(worker, "hardware") as hardware:
            for action in ("preview", "install", "previewRemove", "remove"):
                with self.assertRaisesRegex(RuntimeError, "设备 ID"):
                    worker.worker(dict(request(), action=action))
                with self.assertRaisesRegex(RuntimeError, "缺少 Tailscale"):
                    worker.worker(dict(request(), action=action, nodeId=""))
            self.assertEqual(run.call_count, 4)
            for call in run.call_args_list:
                self.assertEqual(call.args, ("tailscale", "status", "--json"))
            hardware.assert_not_called()

    def test_uninstall_preview_reports_only_applicable_local_and_cluster_effects(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(worker, "ROOT", Path(directory) / "worker"), \
                patch.object(worker, "hardware", return_value={}), \
                patch.object(worker, "run", return_value=json.dumps({"Self": {"ID": request()["nodeId"]}})):
            req = dict(request(), action="previewRemove")
            absent = worker.worker(req)
            self.assertFalse(absent["installed"])
            self.assertNotIn("停止 kubelet", str(absent["changes"]))
            worker.ROOT.mkdir()
            worker.save(request())
            present = worker.worker(req)
            self.assertTrue(present["installed"])
            for detail in ("停止 kubelet", "容器", str(worker.ROOT), str(worker.RUN), "emptyDir"):
                self.assertIn(detail, str(present["changes"]))
            for result in (absent, present):
                for detail in ("Kubernetes Node " + req["nodeName"], "状态 Git", "中途失败", "核对"):
                    self.assertIn(detail, str(result["changes"]))
            worker.save(dict(req, nodeId="other"))
            with self.assertRaisesRegex(RuntimeError, "节点身份"):
                worker.worker(req)

    def test_unlimited_native_registration(self):
        req = request()
        units = worker.units(req)
        cfg = worker.kubelet_config(req, dict(cpu=12, memoryMiB=24000))
        self.assertNotIn("systemReserved", cfg)
        self.assertNotIn("CPUQuota", units[worker.SLICE])
        self.assertNotIn("MemoryMax", units[worker.SLICE])
        self.assertEqual(cfg["registerWithTaints"], [
            dict(key="compute.cluster.io/elastic", value="true", effect="NoSchedule")])
        self.assertTrue(cfg["serverTLSBootstrap"])
        self.assertTrue(cfg["rotateCertificates"])
        self.assertFalse(cfg["failSwapOn"])
        self.assertEqual(cfg["memorySwap"]["swapBehavior"], "NoSwap")
        self.assertIn("--node-labels=compute.cluster.io/elastic=true,compute.cluster.io/gpu=true", units[worker.KUBELET])
        self.assertLessEqual(cfg["maxPods"], 32)

    def test_reserved_resources_and_isolation(self):
        req = dict(request(), cpu=2, memoryMiB=4096, gpu=False)
        units = worker.units(req)
        cfg = worker.kubelet_config(req, dict(cpu=6, memoryMiB=8192))
        self.assertEqual(cfg["systemReserved"], {"cpu": "4", "memory": "3996Mi"})
        self.assertIn("CPUQuota=200%", units[worker.SLICE])
        self.assertIn("MemoryMax=4096M", units[worker.SLICE])
        self.assertNotIn("compute.cluster.io/gpu", units[worker.KUBELET])
        self.assertEqual(cfg["containerRuntimeEndpoint"], "unix:///run/cluster-elastic/containerd.sock")
        self.assertNotIn("/run/containerd/", worker.runtime_config())
        self.assertNotIn("/var/lib/containerd", worker.runtime_config())
        self.assertIn("netns_mounts_under_state_dir = true", worker.runtime_config())
        self.assertIn("SystemdCgroup = true", worker.runtime_config())
        for unit in (worker.SOCKET, worker.API):
            self.assertIn("NetworkNamespacePath=/run/netns/compute-worker", units[unit])
        for unit in (worker.KUBELET, worker.RUNTIME):
            self.assertIn("--mount=/run/cluster-elastic/mnt --net=/run/netns/compute-worker", units[unit])
        self.assertIn("ListenStream=127.0.0.1:7445", units[worker.SOCKET])
        self.assertIn("ListenStream=[::1]:7445", units[worker.SOCKET])
        self.assertIn("192.0.2.1:6443", units[worker.API])
        self.assertNotIn("bootstrapKubeconfig", str(units))

    def test_checksum_mismatch_never_installs_binary(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(worker, "run"):
            with self.assertRaisesRegex(RuntimeError, "SHA256"):
                worker.download(Path(directory), worker.RELEASES[1])
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_bootstrap_requires_local_api_and_ca(self):
        ca = b"-----BEGIN CERTIFICATE-----\n"
        cluster = {"server": "https://127.0.0.1:7445", "certificate-authority-data": base64.b64encode(ca).decode()}
        def read():
            return worker.bootstrap({"bootstrapKubeconfig": json.dumps({"clusters": [{"cluster": cluster}]})})
        self.assertEqual(read(), ca.decode())
        cluster["server"] = "https://192.0.2.2:6443"
        with self.assertRaisesRegex(RuntimeError, "API"):
            read()

    def test_all_requests_require_a_cluster_identity_before_touching_the_host(self):
        with patch.object(worker, "run") as run, patch.object(worker, "hardware") as hardware:
            for action in ("preview", "install", "previewRemove", "remove"):
                for cluster in (None, "", " ", 42):
                    with self.assertRaisesRegex(RuntimeError, "集群 ID"):
                        worker.worker(dict(request(), action=action, clusterID=cluster))
            run.assert_not_called()
            hardware.assert_not_called()

    def test_preview_and_install_reject_existing_worker_even_for_the_same_owner(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(worker, "ROOT", Path(directory)), \
                patch.object(worker, "hardware", return_value={}), \
                patch.object(worker, "run", return_value=json.dumps({"Self": {"ID": request()["nodeId"]}})) as run:
            worker.save(request())
            for owner in (request()["clusterID"], "another-cluster"):
                req = dict(request(), clusterID=owner)
                self.assertTrue(worker.worker(dict(req, action="preview"))["conflicts"])
                with self.assertRaisesRegex(RuntimeError, "原集群"):
                    worker.worker(dict(req, action="install"))
            self.assertTrue(all(call.args == ("tailscale", "status", "--json") for call in run.call_args_list))

    def test_uninstall_requires_matching_persisted_cluster_even_for_identical_nodes(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(worker, "ROOT", Path(directory)), \
                patch.object(worker, "hardware", return_value={}), \
                patch.object(worker, "run", return_value=json.dumps({"Self": {"ID": request()["nodeId"]}})) as run:
            worker.save(request())
            self.assertTrue(worker.worker(dict(request(), action="previewRemove"))["installed"])
            for owner in ("another-cluster", None):
                worker.save(dict(request(), clusterID=owner))
                for action in ("previewRemove", "remove"):
                    with self.assertRaisesRegex(RuntimeError, "所属集群"):
                        worker.worker(dict(request(), action=action))
            self.assertTrue(all(call.args == ("tailscale", "status", "--json") for call in run.call_args_list))

    def test_first_install_persists_cluster_identity_before_downloading(self):
        mock_chown = patch.object(worker.os, "chown")
        mock_chown.start()
        self.addCleanup(mock_chown.stop)
        with tempfile.TemporaryDirectory() as directory, patch.object(worker, "ROOT", Path(directory) / "worker"), \
                patch.object(worker, "PACKAGE", Path(worker.__file__).parent), patch.object(worker, "bootstrap", return_value="test"), patch.object(worker, "remove"), \
                patch.object(worker, "download", side_effect=RuntimeError("offline")):
            with self.assertRaisesRegex(RuntimeError, "offline"):
                worker.install(request(), {"conflicts": []})
            state = json.loads((worker.ROOT / "state.json").read_text())
            self.assertEqual(state["clusterID"], request()["clusterID"])
            self.assertEqual(state["nodeId"], request()["nodeId"])

    def test_remove_rejects_other_node_and_protects_running_tasks(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(worker, "ROOT", Path(directory)), patch.object(worker, "RUN", Path(directory)), patch.object(worker, "run") as run:
            req = request()
            worker.save(dict(req, units={}, starting=True))
            (worker.ROOT / "kubelet-started").touch()
            with self.assertRaisesRegex(RuntimeError, "身份"):
                worker.remove(dict(req, nodeName="another"))
            run.assert_not_called()
            (worker.RUN / "containerd.sock").touch()
            run.side_effect = ["sandbox", sandbox_status("POD"), "", "", "running"]
            with self.assertRaisesRegex(RuntimeError, "仍有运行中的容器"):
                worker.remove(req)
            self.assertTrue((worker.ROOT / "state.json").exists())
            self.assertIn("stopp", run.call_args_list[2].args)
            self.assertIn("rmp", run.call_args_list[3].args)

    def test_no_implicit_or_unknown_purpose(self):
        with patch.object(worker, "run", return_value=json.dumps({"Self": {"ID": request()["nodeId"]}})), \
                patch.object(worker, "preview") as preview, patch.object(worker, "install") as install:
            for action in ("preview", "install"):
                for purpose in (None, "", "desktop", [], 1):
                    req = dict(request(), action=action)
                    if purpose is None:
                        del req["purpose"]
                    else:
                        req["purpose"] = purpose
                    with self.subTest(action=action, purpose=purpose), self.assertRaisesRegex(RuntimeError, "purpose"):
                        worker.worker(req)
            preview.assert_not_called()
            install.assert_not_called()

    def test_stage_downloads_only_one_kubelet_and_no_scripts(self):
        def fetch(directory, release):
            for name in release[2].values():
                (directory / name).touch()

        for purpose, url in (
            ("server", "https://dl.k8s.io/release/v1.36.8/bin/linux/amd64/kubelet"),
            ("workstation", "https://github.com/linshuboy/kubelet-workstation/releases/download/"
                            "v1.36.8%2Bworkstation.1/kubelet-linux-amd64"),
        ):
            with self.subTest(purpose=purpose), tempfile.TemporaryDirectory() as directory, \
                    patch.object(worker, "download", side_effect=fetch) as download:
                root = Path(directory)
                (root / "cni").mkdir()
                worker.stage(root, purpose)
                releases = [call.args[1] for call in download.call_args_list]
                self.assertEqual([item[0] for item in releases if "kubelet" in item[2].values()], [url])
                self.assertEqual(releases[1:], worker.RELEASES)
                for source, digest, _ in releases:
                    self.assertTrue(source.startswith("https://"))
                    self.assertRegex(digest, r"^[0-9a-f]{64}$")
                self.assertEqual(sorted(p.name for p in (root / "cni").iterdir()), ["bandwidth", "loopback", "portmap"])
                self.assertFalse(list(root.glob("*.py")))
                self.assertIn("/usr/lib/compute-worker/worker.py mounts", worker.units(request())[worker.MOUNTS])

    def test_preview_names_gateway_only_for_workstations(self):
        with patch.object(Path, "exists", return_value=False), patch.object(worker, "kernel_changes", return_value={}), \
                patch.object(worker, "hardware", return_value={}), patch.object(worker, "run", return_value=""), \
                patch.object(worker.network, "network_preview", return_value=[]):
            for purpose in ("workstation", "server"):
                plan = worker.preview(dict(request(), purpose=purpose, gpu=False))
                self.assertEqual(any("compute-gateway" in item for item in plan["changes"]), purpose == "workstation")

    def test_workstation_never_records_host_tunables(self):
        with patch.object(Path, "read_text", return_value="999") as read:
            self.assertEqual(worker.kernel_changes("workstation"), {})
            read.assert_not_called()
            self.assertEqual(worker.kernel_changes("server"), {key: "999" for key in worker.TUNABLES})

    def test_extracted_request_cannot_create_services(self):
        with patch.object(worker, "PACKAGE", Path("/missing/package")), patch.object(worker, "bootstrap") as bootstrap:
            with self.assertRaisesRegex(RuntimeError, "软件包"):
                worker.install(request(), {"conflicts": []})
            bootstrap.assert_not_called()

    def test_cri_required_before_deleting_runtime_data(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(worker, "ROOT", Path(directory)), \
                patch.object(worker, "RUN", Path(directory)), patch.object(worker, "run") as run:
            req = request()
            worker.save(dict(req, units={}, starting=True))
            (worker.ROOT / "kubelet-started").touch()
            with self.assertRaisesRegex(RuntimeError, "运行时不可用"):
                worker.remove(req)
            run.assert_not_called()
            (worker.RUN / "containerd.sock").touch()
            run.side_effect = RuntimeError("CRI offline")
            with self.assertRaisesRegex(RuntimeError, "CRI offline"):
                worker.remove(req)
            self.assertTrue((worker.ROOT / "state.json").is_file())

    def test_pod_network_sandboxes_are_removed_before_host_network_agents(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(worker, "ROOT", Path(directory) / "state"), \
                patch.object(worker, "RUN", Path(directory) / "runtime"), patch.object(worker, "run") as run:
            worker.ROOT.mkdir()
            worker.RUN.mkdir()
            (worker.RUN / "containerd.sock").touch()
            req = request()
            worker.save(dict(req, units={}, starting=True, network=False,
                             dirs={str(worker.RUN): worker.directory_id(worker.RUN)}, purpose="workstation"))
            (worker.ROOT / "kubelet-started").touch()
            run.side_effect = ["agent\npod", sandbox_status("NODE"), sandbox_status("POD"), "", "", "", "", ""]
            del req["purpose"]
            worker.remove(req)
            self.assertEqual([call.args[-2:] for call in run.call_args_list[3:7]], [
                ("stopp", "pod"), ("rmp", "pod"), ("stopp", "agent"), ("rmp", "agent")])
            self.assertFalse(worker.ROOT.exists())
            self.assertFalse(worker.RUN.exists())
            self.assertTrue(Path(worker.__file__).is_file())

    def test_mounts_are_private_and_use_pod_paths(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(worker, "run") as run, \
                patch.object(worker.devices, "boot_gpu", return_value=True), \
                patch.object(worker.devices, "isolate") as isolate, patch.object(worker, "ROOT", Path(directory)):
            worker.save(dict(request(), purpose="workstation"))
            worker.prepare_mounts()
            isolate.assert_called_once_with(True, worker.RUN)
            self.assertIn(("mount", "--make-rshared", "/var/lib/kubelet"), [call.args for call in run.call_args_list])
            self.assertIn(("mount", "-t", "bpf", "bpf", "/sys/fs/bpf"), [call.args for call in run.call_args_list])
            self.assertIn(("mount", "--bind", worker.DNS, "/etc/resolv.conf"), [call.args for call in run.call_args_list])
            self.assertIn(("mount", "--bind", worker.ROOT / "jfs-cache", "/var/jfsCache"),
                          [call.args for call in run.call_args_list])
            worker.save(request())
            worker.prepare_mounts()
            isolate.assert_called_once_with(True, worker.RUN)


class LifecycleTest(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        base = Path(sandbox.name)
        self.cache = base / "var/jfsCache"
        self.cache.mkdir(parents=True)
        self.cache.chmod(0o710)
        (self.cache / "existing").write_text("keep")
        self.target = base / "etc/cni/net.d"
        for key, value in dict(ROOT=base / "worker", RUN=base / "run", SYSTEM=base / "system",
                               PACKAGE=Path(worker.__file__).parent,
                               BINDINGS={"jfs-cache": str(self.cache), "cni-conf": str(self.target)}).items():
            setting = patch.object(worker, key, value)
            setting.start()
            self.addCleanup(setting.stop)
        worker.SYSTEM.mkdir()
        for module, name in [(worker, "run"), (worker, "stage"), (worker, "prepare_peer_events"),
                             (worker, "bootstrap"), (worker.network, "network_install"),
                             (worker.network, "network_remove")]:
            setting = patch.object(module, name, return_value="")
            setting.start()
            self.addCleanup(setting.stop)
        self.req = dict(request(), purpose="workstation", bootstrapKubeconfig="temporary")
        self.info = {"conflicts": [], "cpu": 12, "memoryMiB": 24000}

    def test_failed_start_preserves_cache_and_cleans_unit_files(self):
        def fail(*cmd):
            if cmd[:2] == ("systemctl", "enable"):
                old = os.umask(0o077)
                try:
                    worker.prepare_targets()
                finally:
                    os.umask(old)
                for path in [self.target, self.target.parent]:
                    self.assertEqual(path.stat().st_mode & 0o777, 0o755)
                self.assertEqual(worker.RUN.stat().st_mode & 0o777, 0o700)
                self.assertEqual(self.cache.stat().st_mode & 0o777, 0o710)
                raise RuntimeError("startup failed")
            self.assertEqual(cmd[0], "systemctl")
        worker.run.side_effect = fail
        with self.assertRaisesRegex(RuntimeError, "startup failed"):
            worker.install(self.req, self.info)
        worker.network.network_remove.assert_called_once()
        self.assertFalse(worker.ROOT.exists())
        self.assertFalse(worker.RUN.exists())
        self.assertFalse(self.target.parent.exists())
        self.assertEqual((self.cache / "existing").read_text(), "keep")
        self.assertEqual(list(worker.SYSTEM.iterdir()), [])

    def test_interrupted_install_can_retry_after_unit_ownership_conflict(self):
        def interrupt(*cmd):
            if cmd[:2] == ("systemctl", "enable"):
                worker.prepare_targets()
                raise KeyboardInterrupt()
        worker.run.side_effect = interrupt
        with self.assertRaises(KeyboardInterrupt):
            worker.install(self.req, self.info)
        worker.run.reset_mock(side_effect=True)
        unit = worker.SYSTEM / worker.RUNTIME
        original = unit.read_text()
        unit.write_text("user edits")
        with self.assertRaisesRegex(RuntimeError, "被修改"):
            worker.remove(self.req)
        worker.run.assert_not_called()
        self.assertEqual(unit.read_text(), "user edits")
        unit.write_text(original)
        (self.target / "user").touch()
        worker.remove(self.req)
        self.assertTrue((self.target / "user").exists())
        self.assertFalse(worker.ROOT.exists())
        self.assertFalse(worker.RUN.exists())

    def test_task_or_kubelet_data_blocks_offline_cleanup_without_marker(self):
        worker.ROOT.mkdir()
        worker.save(dict(self.req, units={}, starting=True))
        for directory in [worker.ROOT / "kubelet/pods", worker.RUN / "state/io.containerd.runtime.v2.task/k8s.io"]:
            directory.mkdir(parents=True)
            (directory / "owned").mkdir()
            with self.assertRaisesRegex(RuntimeError, "运行时不可用"):
                worker.remove(self.req)
            (directory / "owned").rmdir()

    def test_retry_after_runtime_stop_does_not_require_a_dead_socket(self):
        worker.ROOT.mkdir()
        worker.save(dict(self.req, dirs={}, units={}, starting=True, network=True))
        worker.prepare_targets()
        (worker.ROOT / "kubelet-started").touch()
        (worker.RUN / "containerd.sock").touch()
        worker.network.network_remove.side_effect = RuntimeError("network cleanup interrupted")
        with self.assertRaisesRegex(RuntimeError, "network cleanup interrupted"):
            worker.remove(self.req)
        (worker.RUN / "containerd.sock").unlink()
        worker.network.network_remove.reset_mock(side_effect=True)
        worker.run.reset_mock()
        worker.remove(self.req)
        worker.run.assert_not_called()
        worker.network.network_remove.assert_called_once()
        self.assertFalse(worker.ROOT.exists())

    def test_partial_namespace_creation_cleans_only_completed_mounts(self):
        worker.ROOT.mkdir()
        worker.save(dict(self.req, dirs={}))
        worker.prepare_targets()
        with patch.object(worker, "mountpoints", return_value=[str(worker.RUN)]):
            worker.unmount()
        worker.run.assert_called_once_with("umount", worker.RUN)

    def test_replaced_runtime_and_nested_mount_block_deletion(self):
        worker.ROOT.mkdir()
        worker.save(dict(self.req, dirs={}, units={}, starting=False, network=False))
        worker.prepare_targets()
        worker.RUN.rename(worker.RUN.with_name("previous"))
        worker.RUN.mkdir()
        (worker.RUN / "foreign").touch()
        with self.assertRaisesRegex(RuntimeError, "被替换"):
            worker.remove(self.req)
        self.assertTrue((worker.RUN / "foreign").is_file())
        worker.RUN.rename(worker.RUN.with_name("other"))
        worker.RUN.with_name("previous").rename(worker.RUN)
        with patch.object(worker, "mountpoints", return_value=[str(worker.ROOT / "nested")]):
            with self.assertRaisesRegex(RuntimeError, "仍有挂载"):
                worker.remove(self.req)
        self.assertTrue((worker.ROOT / "state.json").is_file())
        worker.remove(self.req)
        self.assertFalse(worker.ROOT.exists())

    def test_enrollment_marker_survives_an_interrupted_image_cleanup(self):
        worker.ROOT.mkdir()
        worker.save(dict(self.req, dirs={}, units={}, starting=False, network=False))
        (worker.ROOT / "runtime").mkdir()
        with patch.object(worker.shutil, "rmtree", side_effect=OSError("busy")):
            with self.assertRaisesRegex(OSError, "busy"):
                worker.remove(self.req)
        self.assertTrue((worker.ROOT / "state.json").is_file())
        worker.remove(self.req)
        self.assertFalse(worker.ROOT.exists())


if __name__ == "__main__":
    unittest.main()
