"""Peer admission uses live Kubernetes authority, not the notification file."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import worker


class PeerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for module, name in [(worker, "ROOT"), (worker.network, "NET_ROOT")]:
            handle = patch.object(module, name, root)
            handle.start()
            self.addCleanup(handle.stop)
        self.state = dict(purpose="workstation", nodeIP="100.64.0.4", nodeId="device", nodeName="worker")
        self.local = json.dumps({"Self": {"ID": "device", "TailscaleIPs": ["100.64.0.4"]}})
        self.base = dict(internalIP="192.0.2.5", tailnetIP="100.64.0.5")
        worker.save(self.state)
        with patch.object(worker.os, "chown"):
            worker.prepare_peer_events()
        self.events = root / "peer-events"
        self.path = root / "network.json"
        self.path.write_text(json.dumps(dict(purpose="workstation", nodeIP="100.64.0.4", peers=[self.base])))

    def test_only_authoritative_members_are_persisted_and_acknowledged(self):
        self.assertEqual((self.events / "request").stat().st_mode & 0o777, 0o620)
        self.assertEqual(self.events.stat().st_mode & 0o777, 0o755)
        (self.events / "request").write_text('{"attacker":"100.88.0.88"}')
        extra = dict(internalIP="100.64.0.9", tailnetIP="100.64.0.9")
        for additions, expected in [({"other":"100.64.0.9"},[self.base, extra]), ({},[self.base])]:
            raw = json.dumps(dict(worker="100.64.0.4", **additions))
            with patch.object(worker,"run",side_effect=[self.local,json.dumps({"data":{"nodes":raw}})]) as run:
                worker.refresh_peers()
                args = run.call_args.args
                self.assertIn("--cacert",args)
                self.assertIn("--cert",args)
                self.assertTrue(args[-1].startswith("https://127.0.0.1:7445/"))
            self.assertEqual(json.loads(self.path.read_text())["peers"],expected)
            self.assertEqual((self.events/"applied").read_text(),hashlib.sha256(raw.encode()).hexdigest())

    def test_changed_identity_and_wrong_cluster_record_never_ack(self):
        for responses in [[self.local.replace("device","other")],
                          [self.local,json.dumps({"data":{"nodes":"{}"}})],
                          [self.local,RuntimeError("denied")]]:
            with patch.object(worker,"run",side_effect=responses),self.assertRaises(RuntimeError):
                worker.refresh_peers()
            self.assertEqual((self.events/"applied").read_text(),"")
