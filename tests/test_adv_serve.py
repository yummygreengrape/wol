"""ADV-2: hostile SSH_ORIGINAL_COMMAND values and hostile push bodies are
rejected; nothing is executed (no subprocess, no packet), stdin is untouched
for non-push requests, and the inventory file stays byte-for-byte."""

import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from helpers import NOW, NODE_MINI, DEV_PC, entry, inventory, sample_inventory, wol

HOSTILE_REQUESTS = [
    None, "", " ", "id", "rm -rf /", "sh -c id", "internal-sftp", "/usr/libexec/sftp-server",
    "scp -f /etc/passwd", "scp -t /tmp", "wol/1 wake pc; id", "wol/1 wake pc && id", "wol/1 pull && id",
    "wol/1 pull | id", "wol/1 wake $(id)", "wol/1 wake `id`", "wol/1 wake pc\nid", "wol/1 pull\n",
    "wol/1 wake -x", "wol/1 wake --help", "wol/1 wake pc extra", "wol/1 push pc", "wol/1 wake",
    "WOL/1 pull", " wol/1 pull", "wol/1 pull ", "wol/1  pull", "wol/1\tpull", "wol/x pull", "wol/1 delete pc",
    "wol/1 wake " + "a" * 64, "wol/1 pull" + " " * 300, "wol/1 wake pc\x00", "wol/1 wake ../pc",
]


class HostileRequestTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "inventory.json")
        wol.save_inventory_file(self.path, wol.validate_inventory(sample_inventory(), NOW))
        with open(self.path, "rb") as fh:
            self.before = fh.read()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _serve(self, request, stdin):
        sent = []
        out = io.BytesIO()
        env = {} if request is None else {"SSH_ORIGINAL_COMMAND": request}
        boom = mock.Mock(side_effect=AssertionError("no process may be started"))
        with mock.patch.object(subprocess, "run", boom), mock.patch.object(subprocess, "Popen", boom), \
                mock.patch.object(os, "system", boom):
            status = wol.serve(env, stdin, out, self.path,
                               in_network_fn=lambda net: (True, "inside"),
                               send_fn=lambda *a: sent.append(a), now=NOW)
        return status, out.getvalue().decode("utf-8", "replace"), sent

    def test_hostile_requests_are_rejected_without_side_effects(self):
        for req in HOSTILE_REQUESTS:
            with self.subTest(request=req):
                stdin = mock.Mock()
                stdin.read.side_effect = AssertionError("stdin must not be read")
                status, out, sent = self._serve(req, stdin)
                self.assertEqual(status, wol.EXIT_USAGE, out)
                self.assertTrue(out.startswith("ERR bad-request"), out)
                self.assertEqual(sent, [])
                stdin.read.assert_not_called()
                with open(self.path, "rb") as fh:
                    self.assertEqual(fh.read(), self.before)

    def test_hostile_push_bodies_are_rejected(self):
        bodies = [
            json.dumps(inventory(entry("node", "evil", dict(NODE_MINI, ssh="-oProxyCommand=touch /tmp/x"), ts=NOW))).encode(),
            json.dumps(inventory(entry("node", "evil", dict(NODE_MINI, ssh="user@host\n"), ts=NOW))).encode(),
            json.dumps(inventory(entry("dev", "pc", dict(DEV_PC, check="tcp:$(id):22"), ts=NOW))).encode(),
            json.dumps(inventory(entry("dev", "pc", DEV_PC, ts=NOW + 10 * 24 * 3600 * 1000))).encode(),
            b"[" * 100000 + b"]" * 100000,
            b"\xff\xfe garbage",
        ]
        for body in bodies:
            with self.subTest(body=body[:40]):
                status, out, sent = self._serve("wol/1 push", io.BytesIO(body))
                self.assertNotEqual(status, wol.EXIT_OK, out)
                self.assertTrue(out.startswith("ERR "), out)
                self.assertEqual(sent, [])
                with open(self.path, "rb") as fh:
                    self.assertEqual(fh.read(), self.before)

    def test_wake_never_relays_even_when_outside(self):
        out = io.BytesIO()
        boom = mock.Mock(side_effect=AssertionError("serve must not contact other nodes"))
        with mock.patch.object(wol, "ssh_transport", boom), mock.patch.object(subprocess, "run", boom):
            status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 wake pc"}, mock.Mock(), out, self.path,
                               in_network_fn=lambda net: (False, "different MAC"), send_fn=lambda *a: None, now=NOW)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(out.getvalue().startswith(b"ERR not-in-network"))


if __name__ == "__main__":
    unittest.main()
