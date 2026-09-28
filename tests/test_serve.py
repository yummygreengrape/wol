"""QA-5: serve (what the restricted key runs) — only wake/pull/push, version
errors say what to update, rejected pushes leave the inventory file
byte-for-byte, stdin is read only for push."""

import io
import json
import os
import shutil
import tempfile
import unittest

from helpers import NET_HOME, DEV_PC, NOW, entry, inventory, sample_inventory, wol


class NoReadStdin:
    """Fails the test if serve reads stdin when it must not."""
    read_called = False

    def read(self, *a):
        NoReadStdin.read_called = True
        raise AssertionError("stdin must not be read for this request")


class ServeTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "inventory.json")
        wol.save_inventory_file(self.path, wol.validate_inventory(sample_inventory(), NOW))
        with open(self.path, "rb") as fh:
            self.before = fh.read()
        self.sent = []
        NoReadStdin.read_called = False

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def serve(self, request, stdin=None, inside=True):
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": request} if request is not None else {},
                           stdin if stdin is not None else NoReadStdin(), out, self.path,
                           in_network_fn=lambda net: (inside, "inside" if inside else "no ARP entry"),
                           send_fn=lambda mac, bc, port: self.sent.append((mac, bc, port)), now=NOW)
        first, _, body = out.getvalue().partition(b"\n")
        return status, first.decode(), body

    def unchanged(self):
        with open(self.path, "rb") as fh:
            return fh.read() == self.before

    def test_wake_inside_sends_and_does_not_read_stdin(self):
        status, first, _ = self.serve("wol/1 wake pc")
        self.assertEqual(status, 0)
        self.assertTrue(first.startswith("OK sent pc"))
        self.assertEqual(self.sent, [("00:00:5e:00:53:10", "192.0.2.255", 9)])
        self.assertFalse(NoReadStdin.read_called)

    def test_wake_outside_refuses_without_sending(self):
        status, first, _ = self.serve("wol/1 wake pc", inside=False)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(first.startswith("ERR not-in-network"))
        self.assertEqual(self.sent, [])

    def test_wake_unknown_device(self):
        status, first, _ = self.serve("wol/1 wake nope")
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertTrue(first.startswith("ERR unknown-device"))

    def test_pull_returns_the_inventory(self):
        status, first, body = self.serve("wol/1 pull")
        self.assertEqual((status, first), (0, "OK inventory"))
        self.assertEqual(wol.parse_inventory(body, NOW), wol.load_inventory_file(self.path, NOW))
        self.assertFalse(NoReadStdin.read_called)

    def test_push_valid_merges(self):
        newer = inventory(entry("net", "home", dict(NET_HOME, broadcast="192.0.2.127"), ts=NOW))
        status, first, _ = self.serve("wol/1 push", io.BytesIO(json.dumps(newer).encode()))
        self.assertEqual(status, 0, first)
        self.assertTrue(first.startswith("OK merged"))
        self.assertEqual(wol.load_inventory_file(self.path, NOW)["entries"]["net/home"]["data"]["broadcast"], "192.0.2.127")

    def test_push_invalid_is_rejected_and_file_unchanged(self):
        for body in [b"{not json", json.dumps(inventory(entry("dev", "pc", dict(DEV_PC, mac="zz")))).encode()]:
            status, first, _ = self.serve("wol/1 push", io.BytesIO(body))
            self.assertEqual(status, wol.EXIT_USAGE)
            self.assertTrue(first.startswith("ERR invalid"), first)
            self.assertTrue(self.unchanged())

    def test_push_other_format_version_says_update(self):
        other = sample_inventory()
        other["format"] = wol.FORMAT_VERSION + 1
        status, first, _ = self.serve("wol/1 push", io.BytesIO(json.dumps(other).encode()))
        self.assertEqual(status, wol.EXIT_VERSION)
        self.assertIn("update wol", first)
        self.assertTrue(self.unchanged())

    def test_request_protocol_mismatch_says_update(self):
        status, first, _ = self.serve("wol/2 pull")
        self.assertEqual(status, wol.EXIT_VERSION)
        self.assertTrue(first.startswith("ERR version"))
        self.assertIn("update wol", first)
        self.assertFalse(NoReadStdin.read_called)

    def test_push_too_large(self):
        big = io.BytesIO(b" " * (1024 * 1024 + 1))
        status, first, _ = self.serve("wol/1 push", big)
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertTrue(first.startswith("ERR too-large"))
        self.assertTrue(self.unchanged())

    def test_push_that_never_sends_times_out(self):
        import threading
        blocker = threading.Event()

        class Blocking:
            def read(self, n):
                blocker.wait(5)
                return b""
        old = wol.PUSH_READ_TIMEOUT
        wol.PUSH_READ_TIMEOUT = 0.2
        try:
            status, first, _ = self.serve("wol/1 push", Blocking())
        finally:
            wol.PUSH_READ_TIMEOUT = old
            blocker.set()
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(first.startswith("ERR timeout"))
        self.assertTrue(self.unchanged())

    def test_request_round_trip(self):
        self.assertEqual(wol.parse_request(wol.format_request("wake", "pc")), ("wake", "pc"))
        self.assertEqual(wol.parse_request(wol.format_request("pull")), ("pull", None))


if __name__ == "__main__":
    unittest.main()
