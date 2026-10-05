"""QA-5: serve (what the restricted key runs) — wake, pull and push (who,
shutdown and reboot are in test_power.py), nothing else; version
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


class ServeReviewFindingsTest(unittest.TestCase):
    """DEV-4 review 1: real-process push timeout, version-first parsing,
    lock contention and local I/O errors keep the OK/ERR contract."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "inventory.json")
        wol.save_inventory_file(self.path, wol.validate_inventory(sample_inventory(), NOW))

    def tearDown(self):
        os.chmod(self.tmp, 0o700)
        shutil.rmtree(self.tmp)

    def serve(self, request, stdin=b"", path=None):
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, io.BytesIO(stdin), out, path or self.path,
                           in_network_fn=lambda net: (True, "inside"), send_fn=lambda *a: None, now=NOW)
        return status, out.getvalue().decode("utf-8", "replace")

    def test_push_timeout_in_a_real_process_exits_cleanly(self):
        import subprocess
        import sys
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        code = ("import sys, os; sys.path.insert(0, %r); import wol; wol.PUSH_READ_TIMEOUT = 1.0; "
                "sys.exit(wol.serve({'SSH_ORIGINAL_COMMAND': 'wol/1 push'}, sys.stdin.buffer, sys.stdout.buffer, %r))"
                % (root, self.path))
        proc = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            import time as _t
            deadline = _t.monotonic() + 15
            while proc.poll() is None and _t.monotonic() < deadline:
                _t.sleep(0.1)                       # stdin stays open and silent
            self.assertIsNotNone(proc.poll(), "serve did not return after its read timeout")
            out, err = proc.stdout.read(), proc.stderr.read()
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.stdin.close()
            proc.stdout.close()
            proc.stderr.close()
        self.assertEqual(proc.returncode, wol.EXIT_FAIL, (out, err))
        self.assertTrue(out.startswith(b"ERR timeout"), out)
        self.assertNotIn(b"Fatal Python error", err)

    def test_version_is_checked_before_the_rest(self):
        for req in ["wol/2 status", "wol/2 wake pc x", "wol/2 wake some_new:name", "wol/2 pull"]:
            with self.subTest(req=req):
                status, out = self.serve(req)
                self.assertEqual(status, wol.EXIT_VERSION, out)
                self.assertTrue(out.startswith("ERR version"), out)

    def test_lock_contention_is_busy_not_invalid(self):
        body = json.dumps(sample_inventory()).encode()
        with wol.inventory_lock(self.path):
            old = wol.SERVE_LOCK_WAIT
            wol.SERVE_LOCK_WAIT = 0.2
            try:
                status, out = self.serve("wol/1 push", body)
            finally:
                wol.SERVE_LOCK_WAIT = old
        self.assertEqual(status, wol.EXIT_FAIL, out)
        self.assertTrue(out.startswith("ERR busy"), out)

    def test_local_io_errors_keep_the_contract(self):
        as_dir = os.path.join(self.tmp, "dir.json")
        os.mkdir(as_dir)
        status, out = self.serve("wol/1 pull", path=as_dir)
        self.assertEqual(status, wol.EXIT_FAIL, out)
        self.assertTrue(out.startswith("ERR local-io"), out)
        self.assertNotIn("Traceback", out)
        if os.name != "posix":                 # chmod cannot make a directory read-only on Windows
            return
        ro = os.path.join(self.tmp, "ro")
        os.mkdir(ro)
        ro_path = os.path.join(ro, "inventory.json")
        wol.save_inventory_file(ro_path, wol.validate_inventory(sample_inventory(), NOW))
        os.chmod(ro, 0o500)
        try:
            newer = inventory(entry("net", "home", dict(NET_HOME, broadcast="192.0.2.127"), ts=NOW))
            status, out = self.serve("wol/1 push", json.dumps(newer).encode(), path=ro_path)
        finally:
            os.chmod(ro, 0o700)
        self.assertEqual(status, wol.EXIT_FAIL, out)
        self.assertTrue(out.startswith("ERR local-io"), out)


if __name__ == "__main__":
    unittest.main()
