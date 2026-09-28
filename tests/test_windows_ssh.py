"""DEV-10 (measured on the desktop): OpenSSH for Windows 9.5 does not exit
after the remote command has ended while its stdout is a pipe; with stdout in
a file it exits at once (stderr may stay a pipe). Every ssh that talks to
another node therefore captures stdout through a temporary file on Windows
(run_captured)."""

import io
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from helpers import NODE_MINI, NOW, entry, inventory, wol

# Behaves like the measured Windows ssh: never exits while stdout is a pipe.
FAKE_SSH = ("import os, stat, sys, time\n"
            "if stat.S_ISFIFO(os.fstat(1).st_mode):\n"
            "    time.sleep(60)\n"
            "data = sys.stdin.buffer.read()\n"
            "sys.stdout.write('OK got %d\\n' % len(data)); sys.stderr.write('note\\n')\n")


class Proc:
    def __init__(self, rc=0, out=b"", err=b""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class RunCapturedTest(unittest.TestCase):
    def test_windows_capture_does_not_leave_stdout_a_pipe(self):
        started = time.time()
        proc = wol.run_captured([sys.executable, "-c", FAKE_SSH], b"abc", timeout=20, platform="win32")
        self.assertLess(time.time() - started, 15)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, b"OK got 3\n")
        self.assertEqual(proc.stderr, b"note\n")

    def test_the_fake_really_hangs_on_a_pipe(self):
        """Keeps the test above honest: with a pipe the fake does not finish."""
        with self.assertRaises(subprocess.TimeoutExpired):
            wol.run_captured([sys.executable, "-c", FAKE_SSH], b"", timeout=1, platform="darwin")


class RemoteSshUsesRunCapturedTest(unittest.TestCase):
    """The three places that run ssh against another node: requests, install, --trust."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp})
        self.env.start()
        self.calls = []

        def fake(argv, data=None, timeout=None, platform=None):
            self.calls.append((argv[0], timeout))
            if argv[0] == "ssh-keygen":
                return Proc(0, b"192.0.2.3 ED25519 SHA256:" + b"x" * 43 + b"\n")
            return Proc(0, b"OK 1\n{}\n")
        self.patch = mock.patch.object(wol, "run_captured", fake)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.env.stop()
        shutil.rmtree(self.tmp)

    def write_key(self):
        with open(wol.key_path(), "w") as fh:
            fh.write("private")

    def test_request_transport(self):
        self.write_key()
        status, first, _, _ = wol.ssh_transport("user@192.0.2.3", "wol/1 pull")
        self.assertEqual((status, first), (0, "OK 1"))
        self.assertEqual(self.calls, [("ssh", wol.SSH_REQUEST_TIMEOUT)])

    def test_install(self):
        status = wol.run_install(wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s"), out=io.StringIO())
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual([c[0] for c in self.calls], ["ssh", "scp", "ssh", "ssh"])

    def test_trust(self):
        self.write_key()
        wol.save_inventory_file(wol.inventory_path(), inventory(entry("node", "mini", NODE_MINI)))
        status = wol.admin_main(["--trust", "mini"], io.StringIO(), io.StringIO(), now=NOW)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual([c[0] for c in self.calls], ["ssh", "ssh-keygen"])


if __name__ == "__main__":
    unittest.main()
