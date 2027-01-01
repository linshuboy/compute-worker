"""Offline worker contracts. No systemd, host configuration or network mutations."""
import base64
import json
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
            worker.save(dict(clusterID=req["clusterID"], nodeId=req["nodeId"], nodeIP=req["nodeIP"], nodeName=req["nodeName"], units=[worker.RUNTIME], runtime=True))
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
            worker.save(dict(req, units=[worker.RUNTIME], runtime=True))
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
            worker.save(dict(req, units=[], runtime=True, network=False, dirs=[], purpose="workstation"))
            run.side_effect = ["agent\npod", sandbox_status("NODE"), sandbox_status("POD"), "", "", "", "", ""]
            del req["purpose"]
            worker.remove(req)
            self.assertEqual([call.args[-2:] for call in run.call_args_list[3:7]], [
                ("stopp", "pod"), ("rmp", "pod"), ("stopp", "agent"), ("rmp", "agent")])
            self.assertFalse(worker.ROOT.exists())
            self.assertFalse(worker.RUN.exists())
            self.assertTrue(Path(worker.__file__).is_file())

    def test_mounts_are_private_and_use_pod_paths(self):
        with patch.object(worker, "run") as run:
            worker.prepare_mounts()
            self.assertIn(("mount", "--make-rshared", "/var/lib/kubelet"), [call.args for call in run.call_args_list])
            self.assertIn(("mount", "-t", "bpf", "bpf", "/sys/fs/bpf"), [call.args for call in run.call_args_list])
            self.assertIn(("mount", "--bind", worker.DNS, "/etc/resolv.conf"), [call.args for call in run.call_args_list])


if __name__ == "__main__":
    unittest.main()
