"""Exercise node grants without touching system keys or a running worker."""
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import maintenance as m


def public():
    return "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + os.urandom(32)).decode()


class AccessTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.keys = self.root / ".ssh/authorized_keys"
        paths = patch.multiple(m, KEYS=self.keys, GRANT=self.root/"grant", PENDING=self.root/"pending")
        paths.start()
        self.addCleanup(paths.stop)
        self.key = public()

    def authorize(self):
        self.assertEqual(m.authorize({"publicKey": self.key}), {"authorized": True})

    def test_scoped_grant_and_revoke(self):
        self.authorize()
        self.authorize()
        self.assertEqual(self.keys.read_bytes(), m.key_line(self.key))
        self.assertIn(b'from="100.64.0.0/10",restrict,command=', self.keys.read_bytes())
        self.assertFalse(self.keys.stat().st_mode & 0o077)
        with self.assertRaises(RuntimeError):
            m.authorize({"publicKey": public()})
        m.revoke()
        m.revoke()
        self.assertFalse(self.keys.parent.exists())

    def test_rotation_requires_new_key_and_preserves_user_content(self):
        self.keys.parent.mkdir()
        old = b"# existing user settings without final newline"
        self.keys.write_bytes(old)
        self.keys.chmod(0o600)
        self.authorize()
        other = public()
        for _ in range(2):
            m.rotate({"action": "beginRotation", "publicKey": other}, m.key_token(self.key))
        self.assertIn(m.key_line(other), self.keys.read_bytes())
        with self.assertRaises(RuntimeError):
            m.rotate({"action": "commitRotation"}, m.key_token(self.key))
        self.assertIn(m.key_line(self.key), self.keys.read_bytes())
        for _ in range(2):
            m.rotate({"action": "commitRotation"}, m.key_token(other))
        self.assertNotIn(m.key_line(self.key), self.keys.read_bytes())
        m.revoke()
        self.assertEqual(old, self.keys.read_bytes())

    def test_revoke_both_pending_keys_only(self):
        self.authorize()
        m.rotate({"action": "beginRotation", "publicKey": public()}, m.key_token(self.key))
        unrelated = public().encode() + b"\n"
        with self.keys.open("ab") as f:
            f.write(unrelated)
        m.revoke()
        self.assertEqual(self.keys.read_bytes(), unrelated)

    def test_refuse_edited_key_and_foreign_authorization(self):
        self.authorize()
        self.keys.write_bytes(self.key.encode() + b"\n")
        with self.assertRaises(RuntimeError):
            m.revoke()
        self.assertTrue(m.GRANT.exists())
        with self.assertRaises((ValueError, RuntimeError)):
            m.authorize({"publicKey": self.key + "\n" + public()})

    def test_refuse_untrusted_command_and_source(self):
        with patch.dict(os.environ, SSH_ORIGINAL_COMMAND="other"):
            with self.assertRaisesRegex(RuntimeError, "compute-worker"):
                m.restricted("")
        net = {"nodeIP":"100.64.0.20", "peers":[{"internalIP":"192.0.2.10","tailnetIP":"100.64.0.3"}]}
        (self.root/"network.json").write_text(json.dumps(net))
        with patch.object(m.worker,"ROOT",self.root),patch.dict(os.environ,SSH_ORIGINAL_COMMAND="compute-worker",
                                                              SSH_CONNECTION="100.64.0.21 1 100.64.0.20 22"):
            with self.assertRaisesRegex(RuntimeError, "常驻节点"):
                m.restricted("")

    def test_maintenance_key_cannot_provide_its_own_release_digest(self):
        request = {"version":"2027.1.18","deb":"YWJj","sha256":hashlib.sha256(b"abc").hexdigest()}
        with patch.object(m.worker, "run", return_value=""):
            with self.assertRaisesRegex(RuntimeError,"发行摘要"):
                m.verify_release(request)

    def test_restricted_key_cannot_install_another_grant(self):
        req = dict(action="authorize", nodeId="T1", nodeIP="100.64.0.1", publicKey=self.key)
        with patch.object(m.worker,"installed_worker"), patch.object(m.worker,"run",return_value=json.dumps({
                "Self":{"ID":"T1","TailscaleIPs":["100.64.0.1"]}})):
            with self.assertRaisesRegex(RuntimeError,"不允许"):
                m.dispatch(req, "")
        self.assertFalse(m.GRANT.exists())
