"""DEV-10 (measured on the desktop): OpenSSH for Windows (9.5 inbox and 10.0)
reads and writes its standard handles with ReadFileEx/WriteFileEx, which need
handles opened for overlapped I/O. Given the anonymous pipes subprocess makes
(not overlapped), ssh never sent a body that was already waiting (a push timed
out) and did not exit after the remote command had ended while its stdout was
a pipe. On Windows run_captured therefore gives the child named pipes whose
child ends are opened for overlapped I/O (overlapped_pipe). These tests check
the plumbing with ordinary pipes on any OS, and the real pipes on Windows."""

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

# Writes a lot to stderr before it reads stdin, then echoes the size of stdin
# and writes a lot to stdout: a runner that does not drain both outputs while
# it feeds stdin deadlocks here.
CHILD = ("import sys\n"
         "n = int(sys.argv[1])\n"
         "sys.stderr.buffer.write(b'e' * n); sys.stderr.flush()\n"
         "data = sys.stdin.buffer.read()\n"
         "sys.stdout.buffer.write(b'%d\\n' % len(data) + b'o' * n)\n")


def posix_pipe(child_reads):
    """Stand-in for overlapped_pipe off Windows: (our fd, child fd)."""
    r, w = os.pipe()
    return (w, r) if child_reads else (r, w)


class Proc:
    def __init__(self, rc=0, out=b"", err=b""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class RunCapturedWindowsPathTest(unittest.TestCase):
    def setUp(self):
        self.made = []

        def recording_pipe(child_reads):
            self.made.append(child_reads)
            return posix_pipe(child_reads)
        self.patch = mock.patch.object(wol, "overlapped_pipe", recording_pipe)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def test_all_three_handles_come_from_the_overlapped_pipe(self):
        proc = wol.run_captured([sys.executable, "-c", CHILD, "5"], b"abc", timeout=20, platform="win32")
        self.assertEqual(self.made, [True, False, False])                  # stdin, stdout, stderr
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr), (0, b"3\nooooo", b"eeeee"))

    def test_without_a_body_stdin_is_still_the_overlapped_pipe(self):
        proc = wol.run_captured([sys.executable, "-c", CHILD, "0"], None, timeout=20, platform="win32")
        self.assertEqual(self.made, [True, False, False])
        self.assertEqual(proc.stdout, b"0\n")

    def test_large_body_and_outputs_do_not_deadlock(self):
        body = b"x" * 300000
        started = time.time()
        proc = wol.run_captured([sys.executable, "-c", CHILD, "300000"], body, timeout=20, platform="win32")
        self.assertLess(time.time() - started, 15)
        self.assertEqual(proc.stdout, b"300000\n" + b"o" * 300000)
        self.assertEqual(len(proc.stderr), 300000)

    def test_timeout_kills_the_child_and_raises(self):
        tmp = tempfile.mkdtemp()
        try:
            marker = os.path.join(tmp, "still-running")
            child = "import time; time.sleep(3); open(%r, 'w').close()" % marker
            started = time.time()
            with self.assertRaises(subprocess.TimeoutExpired):
                wol.run_captured([sys.executable, "-c", child], b"x", timeout=1, platform="win32")
            self.assertLess(time.time() - started, 10)
            time.sleep(4)
            self.assertFalse(os.path.exists(marker), "the child was left running")
        finally:
            shutil.rmtree(tmp)

    def test_a_child_that_never_reads_its_body_is_not_an_error(self):
        import threading
        seen = []
        with mock.patch.object(threading, "excepthook", lambda args: seen.append(args.exc_type)):
            proc = wol.run_captured([sys.executable, "-c", "import sys; sys.exit(7)"], b"x" * 1000000, timeout=20,
                                    platform="win32")
        self.assertEqual(proc.returncode, 7)
        self.assertEqual(seen, [])                                         # no traceback from the feeding thread

    def test_off_windows_it_is_plain_subprocess_run(self):
        proc = wol.run_captured([sys.executable, "-c", CHILD, "2"], b"ab", timeout=20, platform="darwin")
        self.assertEqual(self.made, [])
        self.assertEqual(proc.stdout, b"2\noo")


class OverlappedPipeArgumentsTest(unittest.TestCase):
    """The point of the fix: the child end is opened with FILE_FLAG_OVERLAPPED,
    our end is not; one instance, first instance only, local clients only.
    Checked with stand-ins for _winapi and msvcrt, so it runs on any OS."""

    def make(self, child_reads):
        calls = {}

        class FakeWinapi:
            FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED = 0x00080000, 0x40000000
            PIPE_WAIT, GENERIC_READ, GENERIC_WRITE, OPEN_EXISTING, NULL = 0, 0x80000000, 0x40000000, 3, 0

            @staticmethod
            def CreateNamedPipe(name, open_mode, pipe_mode, max_instances, out_size, in_size, timeout, sa):
                calls["pipe"] = dict(name=name, open_mode=open_mode, pipe_mode=pipe_mode, max_instances=max_instances)
                return 101

            @staticmethod
            def CreateFile(name, access, share, sa, disposition, flags, template):
                calls["file"] = dict(name=name, access=access, share=share, disposition=disposition, flags=flags)
                return 202

            @staticmethod
            def CloseHandle(handle):
                calls.setdefault("closed", []).append(handle)

        class FakeMsvcrt:
            @staticmethod
            def open_osfhandle(handle, flags):
                calls.setdefault("fds", []).append((handle, flags))
                return handle + 1000

        with mock.patch.dict(sys.modules, {"_winapi": FakeWinapi, "msvcrt": FakeMsvcrt}):
            fds = wol.overlapped_pipe(child_reads)
        return fds, calls, FakeWinapi

    def test_child_end_is_overlapped_and_ours_is_not(self):
        for child_reads in (True, False):
            fds, calls, w = self.make(child_reads)
            self.assertEqual(fds, (1101, 1202))                            # (ours, child)
            self.assertEqual(calls["file"]["flags"], w.FILE_FLAG_OVERLAPPED)
            self.assertFalse(calls["pipe"]["open_mode"] & w.FILE_FLAG_OVERLAPPED)
            self.assertTrue(calls["pipe"]["open_mode"] & w.FILE_FLAG_FIRST_PIPE_INSTANCE)
            self.assertEqual(calls["pipe"]["max_instances"], 1)
            self.assertTrue(calls["pipe"]["pipe_mode"] & 0x8)              # PIPE_REJECT_REMOTE_CLIENTS
            self.assertEqual(calls["file"]["share"], 0)
            self.assertEqual(calls["file"]["name"], calls["pipe"]["name"])
            self.assertRegex(calls["pipe"]["name"], r"^\\\\\.\\pipe\\wol-[0-9]+-[0-9a-f]{16}$")

    def test_direction(self):
        _, calls, w = self.make(True)                                      # the child reads: we write
        self.assertEqual(calls["pipe"]["open_mode"] & 0x3, 0x2)            # PIPE_ACCESS_OUTBOUND
        self.assertEqual(calls["file"]["access"], w.GENERIC_READ)
        self.assertEqual(calls["fds"], [(101, os.O_WRONLY), (202, os.O_RDONLY)])
        _, calls, w = self.make(False)                                     # the child writes: we read
        self.assertEqual(calls["pipe"]["open_mode"] & 0x3, 0x1)            # PIPE_ACCESS_INBOUND
        self.assertEqual(calls["file"]["access"], w.GENERIC_WRITE)
        self.assertEqual(calls["fds"], [(101, os.O_RDONLY), (202, os.O_WRONLY)])

    def test_our_end_is_closed_when_the_child_end_cannot_be_opened(self):
        class Failing:
            FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED = 0x00080000, 0x40000000
            PIPE_WAIT, GENERIC_READ, GENERIC_WRITE, OPEN_EXISTING, NULL = 0, 0x80000000, 0x40000000, 3, 0
            closed = []
            CreateNamedPipe = staticmethod(lambda *a: 101)
            CloseHandle = staticmethod(lambda h: Failing.closed.append(h))

            @staticmethod
            def CreateFile(*a):
                raise OSError("someone else took the pipe")
        with mock.patch.dict(sys.modules, {"_winapi": Failing, "msvcrt": mock.Mock()}):
            with self.assertRaises(OSError):
                wol.overlapped_pipe(True)
        self.assertEqual(Failing.closed, [101])


@unittest.skipUnless(sys.platform.startswith("win"), "real named pipes need Windows")
class RealOverlappedPipeTest(unittest.TestCase):
    def test_timeout_with_the_real_pipes(self):
        started = time.time()
        with self.assertRaises(subprocess.TimeoutExpired):
            wol.run_captured([sys.executable, "-c", "import time; time.sleep(60)"], b"x" * 200000, timeout=1)
        self.assertLess(time.time() - started, 10)

    def test_a_child_reads_and_writes_through_the_real_pipes(self):
        body = b"x" * 200000
        proc = wol.run_captured([sys.executable, "-c", CHILD, "200000"], body, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr[-300:])
        self.assertEqual(proc.stdout, b"200000\n" + b"o" * 200000)
        self.assertEqual(len(proc.stderr), 200000)


class RemoteSshUsesRunCapturedTest(unittest.TestCase):
    """The three places that run ssh against another node: requests, install, trust."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp})
        self.env.start()
        self.calls = []

        def fake(argv, data=None, timeout=None, platform=None):
            self.calls.append((argv[0], timeout))
            if argv[0] == "ssh-keygen":
                return Proc(0, b"192.0.2.3 ED25519 SHA256:" + b"x" * 43 + b"\n")
            if argv[-1].endswith("--version"):
                return Proc(0, ("wol %s (inventory format 1, protocol 1)\n" % wol.VERSION).encode())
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
        self.assertEqual([c[0] for c in self.calls], ["ssh", "ssh", "scp", "ssh", "ssh", "ssh"])

    def test_trust(self):
        self.write_key()
        wol.save_inventory_file(wol.inventory_path(), inventory(entry("node", "mini", NODE_MINI)))
        status = wol.admin_main(["trust", "mini"], io.StringIO(), io.StringIO(), now=NOW)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual([c[0] for c in self.calls], ["ssh-keygen", "ssh", "ssh-keygen"])


if __name__ == "__main__":
    unittest.main()
