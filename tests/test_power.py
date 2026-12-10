"""QA-9 and QA-10, with the password of a macOS node (a Linux node is not in
this version).

QA-13: shutdown and reboot are answered only by a node on which they were
turned on by a command run as that node's own account (`wol setup power on`).

QA-9: the requests who, shutdown and reboot on the node that receives them.
Every program serve starts for these three is started by its absolute path
with an environment made by serve (nothing from the session; wake's lookup
of the gateway with arp or ip is older and not part of this); who answers with names
and kinds of session (and whether the node takes shutdown and reboot); "nobody is logged in" is said only when the
program said so in the known form; Windows shuts down or restarts without a
password; a macOS node takes the password of its account as the body of the
request, hands it to sudo and to nothing else, and counts the attempts; a
Linux node refuses shutdown and reboot in this version without running
anything or reading its standard input.

QA-10: `wol shutdown|reboot <name>` on the node that asks. Only a machine
that is both a node and a device, never this node; who is logged in is shown
first and nothing goes on without that answer; then Y/n (an empty answer
is yes); with anyone listed there the name has to be typed as well; for a Mac
its password is asked for last, without being shown, and goes into the body
of the one request and nowhere else; a Linux node is not asked anything about
it (the sync of the list at the start of every command is not part of this);
then it waits until the machine is down (and, for reboot, up again)."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from helpers import NET_HOME, DEV_PC, NODE_LAPTOP, NODE_MINI, NODE_WIN, NOW, entry, inventory, wol

# macOS `who` (LC_ALL=C): the console line is real output of this project's MacBook with the name replaced; the
# other lines are made up from who(1) ("login name, tty name, date and time of login and remote hostname if not
# local"), not taken from a machine.
WHO_MAC = ("alice            console      Oct  1 22:49 \n"
           "alice            ttys003      Oct  5 10:01 \n"
           "bob              ttys004      Oct  5 10:02 (192.0.2.50)\n")
WHO_LINUX = ("alice    tty7         2026-10-05 09:00 (:0)\n"            # made up from who(1) of GNU coreutils
             "alice    pts/0        2026-10-05 09:01 (:0)\n"
             "bob      pts/1        2026-10-05 09:02 (198.51.100.7)\n")
# Windows `quser` with nobody logged in: what the project's desktop gave (POC-2, and again on 2026-10-06 with the
# environment serve makes): exit 1, nothing on standard output, this on standard error.
QUSER_NOBODY = (1, b"", b"No User exists for *\r\n")
# With users: NOT real output. Made up from the columns Microsoft Learn lists for `query user` (user name, session
# name, ID, state, idle time, logon time; ">" before the current session); a disconnected session has no session name.
QUSER_USERS = (" USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n"
               ">alice                 console             1  Active      none   10/5/2026 9:12 AM\r\n"
               " bob                   rdp-tcp#0           2  Active          .  10/5/2026 9:30 AM\r\n"
               " carol                                     3  Disc         1:05  10/4/2026 8:00 PM\r\n")
WIN_VALUES = ("C:\\Windows\\System32", "C:\\Windows", "PC1")

# The switch for shutdown and reboot (`wol setup power on`) is a file in the account's real home. No test may read,
# make or remove that one: for this whole module the home is a temporary folder, with the switch turned on.
_HOME = {}
REAL_RUN_SUDO = wol.run_sudo                        # (only given stand-in programs, never sudo itself)
REAL_ASK_SECRET = wol.ask_secret                    # (only with getpass replaced, or in a process without a terminal)


def _no_real_prompt(prompt):
    raise AssertionError("a test reached the real password prompt: %r" % (prompt,))


def _no_real_sudo(argv, env, password_line, timeout=None):
    raise AssertionError("a test reached the real sudo: %r" % (argv[:1],))



def setUpModule():
    _HOME["folder"] = tempfile.mkdtemp()
    _HOME["patch"] = mock.patch.object(wol, "account_home", lambda: _HOME["folder"])
    # ... and every other way a changed wol.py might look for a home lands in the temporary folder too.
    _HOME["env"] = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": os.path.join(_HOME["folder"], "env-config"),
                                                "HOME": os.path.join(_HOME["folder"], "env-home"),
                                                "USERPROFILE": os.path.join(_HOME["folder"], "env-profile")})
    _HOME["env"].start()
    _HOME["patch"].start()
    _HOME["sudo"] = mock.patch.object(wol, "run_sudo", _no_real_sudo)        # no test may reach the real sudo
    _HOME["sudo"].start()
    _HOME["prompt"] = mock.patch.object(wol, "ask_secret", _no_real_prompt)  # nor wait for someone to type a password
    _HOME["prompt"].start()
    set_switch(True)


def tearDownModule():
    _HOME["prompt"].stop()
    _HOME["sudo"].stop()
    _HOME["patch"].stop()
    _HOME["env"].stop()
    shutil.rmtree(_HOME["folder"], True)


def safe_switch_path():
    """The path wol would use, after checking that it is under the temporary home (never the real one)."""
    path = wol.power_flag_path()
    assert path.startswith(_HOME["folder"] + os.sep), "the switch path is not under the temporary home: %r" % path
    return path


def set_switch(on):
    path = safe_switch_path()
    if os.path.lexists(path):
        shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.remove(path)
    if on:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write("on\n")
    return path
TRAPS = {"PATH": "/trap/bin", "SystemRoot": "C:\\trap", "windir": "C:\\trap", "COMPUTERNAME": "TRAP", "LC_ALL": "xx_XX",
         "IFS": "trap-ifs", "LD_PRELOAD": "/trap/lib.so", "DYLD_INSERT_LIBRARIES": "/trap/lib.dylib"}


class NoReadStdin:
    def read(self, *a):
        raise AssertionError("standard input must not be read for this request")

    def fileno(self):
        raise AssertionError("standard input must not be touched for this request")


class _Base(unittest.TestCase):
    def setUp(self):
        self.calls = []                           # (which runner, argv, environment given to the program)
        self.query_answer = (0, WHO_MAC.encode(), b"")
        self.power_answer = 0

    def query(self, argv, env):
        self.calls.append(("query", list(argv), dict(env)))
        if isinstance(self.query_answer, Exception):
            raise self.query_answer
        return self.query_answer

    def power(self, argv, env):
        self.calls.append(("power", list(argv), dict(env)))
        return self.power_answer

    def serve(self, request, os_name="macos", session=None, win_values=WIN_VALUES):
        out = io.BytesIO()
        env = dict(session or {}, SSH_ORIGINAL_COMMAND=request)
        with mock.patch.object(wol, "_win_values", lambda: win_values):
            status = wol.serve(env, NoReadStdin(), out, os.path.join(os.sep, "nonexistent", "inventory.json"), now=NOW,
                               os_name=os_name, query=self.query, power=self.power)
        first, _, body = out.getvalue().partition(b"\n")
        return status, first.decode(), body.decode()


class RequestFormTest(unittest.TestCase):
    def test_the_three_new_kinds_take_no_argument_and_the_version_is_still_one(self):
        self.assertEqual(wol.PROTOCOL_VERSION, 1)
        for op in ("who", "shutdown", "reboot"):
            self.assertEqual(wol.parse_request("wol/1 %s" % op), (op, None))
            self.assertEqual(wol.format_request(op), "wol/1 %s" % op)
            with self.assertRaises(wol.RequestError):
                wol.parse_request("wol/1 %s pc" % op)
        self.assertEqual(wol.parse_request("wol/1 wake pc"), ("wake", "pc"))     # the old three are as they were
        self.assertEqual(wol.parse_request("wol/1 pull"), ("pull", None))
        self.assertEqual(wol.parse_request("wol/1 push"), ("push", None))
        self.assertEqual(wol.format_request("wake", "pc"), "wol/1 wake pc")


class WhoTest(_Base):
    def test_macos_answers_with_names_kinds_and_the_switch_only(self):
        status, first, body = self.serve("wol/1 who")
        self.assertEqual((status, first), (wol.EXIT_OK, "OK who users 3 unparsed 0 power on"))
        self.assertEqual(body, "user alice console\nuser alice terminal\nuser bob remote\n")
        for leaked in ("192.0.2.50", "Oct", "22:49", "ttys003"):                  # no address, no time, no tty name
            self.assertNotIn(leaked, first + body)

    def test_linux_lines(self):
        self.query_answer = (0, WHO_LINUX.encode(), b"")
        status, first, body = self.serve("wol/1 who", os_name="linux")
        self.assertEqual(body, "user alice console\nuser alice terminal\nuser bob remote\n")
        self.assertNotIn("198.51.100.7", body)

    def test_nobody_on_macos_is_exit_0_with_nothing_printed_and_a_failed_who_is_an_error(self):
        self.query_answer = (0, b"", b"")
        self.assertEqual(self.serve("wol/1 who")[:2], (wol.EXIT_OK, "OK who users 0 unparsed 0 power on"))
        self.query_answer = (1, b"", b"who: /var/run/utmpx: No such file or directory\n")     # made up, not real output
        status, first, body = self.serve("wol/1 who")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(first.startswith("ERR query-failed"), first)
        self.assertNotIn("utmpx", first + body)                                 # what the program wrote is not passed on

    def test_windows_nobody_only_in_the_form_that_was_measured(self):
        self.query_answer = QUSER_NOBODY
        self.assertEqual(self.serve("wol/1 who", "windows")[:2], (wol.EXIT_OK, "OK who users 0 unparsed 0 power on"))
        for odd in ((0, b"", b""), (1, b"", b""), (1, b"", b"Error 5 getting session names\r\n"),
                    (0, b"", b"No User exists for *\r\n"), (2, b"  \r\n", b"No User exists for *\r\n"),
                    (0, b" USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\r\n", b"")):
            self.query_answer = odd
            status, first, body = self.serve("wol/1 who", "windows")
            self.assertEqual(status, wol.EXIT_FAIL, odd)                        # cannot tell is not "nobody"
            self.assertTrue(first.startswith("ERR query-failed"), first)

    def test_windows_users(self):
        self.query_answer = (0, QUSER_USERS.encode(), b"")
        status, first, body = self.serve("wol/1 who", "windows")
        self.assertEqual((status, first), (wol.EXIT_OK, "OK who users 3 unparsed 0 power on"))
        self.assertEqual(body, "user alice console\nuser bob remote\nuser carol disconnected\n")
        for leaked in ("9:12", "10/5/2026", "rdp-tcp#0", "Active", ">"):
            self.assertNotIn(leaked, body)
        self.query_answer = (1, QUSER_USERS.encode(), b"")                      # rows are read whatever the exit status
        self.assertEqual(self.serve("wol/1 who", "windows")[1], "OK who users 3 unparsed 0 power on")
        self.query_answer = (1, QUSER_USERS.encode(), b"No User exists for *\r\n")    # ... and whatever standard error says:
        self.assertEqual(self.serve("wol/1 who", "windows")[1], "OK who users 3 unparsed 0 power on")    # rows on stdout are not "nobody"

    def test_a_session_that_cannot_be_read_is_counted_never_dropped(self):
        rows = QUSER_USERS + (" john doe              console             4  Active      none   10/5/2026 9:40 AM\r\n"    # a blank
                              " \ud55c\uae00                  console             5  Active      none   10/5/2026\r\n"
                              " services                                  x\r\n")
        self.query_answer = (0, rows.encode("cp949", "replace"), b"")           # as an OEM code page would send it
        status, first, body = self.serve("wol/1 who", "windows")
        self.assertEqual((status, first), (wol.EXIT_OK, "OK who users 3 unparsed 3 power on"))
        self.assertEqual(body.count("\n"), 3)
        self.query_answer = (0, b"  leading blank line  console  Oct  1 22:49\nx\n" + b"n" * 65 + b" console Oct  1 22:49\n", b"")
        self.assertEqual(self.serve("wol/1 who")[1], "OK who users 0 unparsed 3 power on")    # macOS: odd line, short line, long name
        self.query_answer = (0, b"n" * 64 + b" console Oct  1 22:49\n", b"")
        self.assertEqual(self.serve("wol/1 who")[1:], ("OK who users 1 unparsed 0 power on", "user %s console\n" % ("n" * 64)))    # 64 is still a name

    def test_who_cannot_be_run(self):
        self.query_answer = wol.RequestError("query-failed", "cannot run quser.exe (FileNotFoundError)", wol.EXIT_FAIL)
        status, first, body = self.serve("wol/1 who", "windows")                # e.g. a Windows edition without quser
        self.assertEqual((status, body), (wol.EXIT_FAIL, ""))
        self.assertIn("cannot run quser.exe", first)


class ProgramsTest(_Base):
    def test_absolute_paths_and_an_environment_that_is_not_the_sessions(self):
        with mock.patch.dict(os.environ, TRAPS):
            for os_name, request, runner, program in (("macos", "wol/1 who", "query", "/usr/bin/who"),
                                                      ("linux", "wol/1 who", "query", "/usr/bin/who"),
                                                      ("windows", "wol/1 who", "query", "C:\\Windows\\System32\\quser.exe"),
                                                      ("windows", "wol/1 shutdown", "power", "C:\\Windows\\System32\\shutdown.exe"),
                                                      ("windows", "wol/1 reboot", "power", "C:\\Windows\\System32\\shutdown.exe")):
                self.calls.clear()
                self.query_answer = QUSER_NOBODY if os_name == "windows" else (0, b"", b"")
                plain = self.serve(request, os_name)
                trapped = self.serve(request, os_name, session=TRAPS)           # the same whatever the session says
                self.assertEqual(plain, trapped)
                self.assertEqual(len(self.calls), 2, request)
                self.assertEqual(self.calls[0], self.calls[1])
                which, argv, env = self.calls[0]
                self.assertEqual((which, argv[0]), (runner, program))
                expected = ({"SystemRoot": "C:\\Windows", "windir": "C:\\Windows", "PATH": "C:\\Windows\\System32",
                             "COMPUTERNAME": "PC1"} if os_name == "windows" else
                            {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})
                self.assertEqual(env, expected)                                 # exactly this, nothing inherited
                for value in TRAPS.values():
                    self.assertNotIn(value, " ".join(argv) + " ".join(env.values()))

    def test_windows_values_that_the_api_does_not_give_mean_nothing_is_run(self):
        for values in (("", "C:\\Windows", "PC1"), ("C:\\Windows\\System32", "", "PC1"), ("C:\\Windows\\System32", "C:\\Windows", "")):
            for request in ("wol/1 who", "wol/1 shutdown", "wol/1 reboot"):
                status, first, body = self.serve(request, "windows", win_values=values)
                self.assertEqual(status, wol.EXIT_FAIL)
                self.assertTrue(first.startswith("ERR local-setup"), first)
        self.assertEqual(self.calls, [])


class PowerTest(_Base):
    def test_windows_shutdown_and_reboot(self):
        for request, flag in (("wol/1 shutdown", "/s"), ("wol/1 reboot", "/r")):
            self.calls.clear()
            status, first, body = self.serve(request, "windows")
            self.assertEqual((status, body), (wol.EXIT_OK, ""))
            self.assertEqual(first, "OK %s in 5 seconds" % request.split()[1])
            which, argv, env = self.calls[0]
            self.assertEqual(len(self.calls), 1)
            self.assertEqual((which, argv[:4]), ("power", ["C:\\Windows\\System32\\shutdown.exe", flag, "/t", "5"]))
            self.assertEqual(argv[4], "/c")
            self.assertIn(request.split()[1], argv[5])
            self.assertEqual(len(argv), 6)                                      # nothing else (no /m: only this machine)

    def test_a_program_that_fails_or_does_not_come_back(self):
        for code, meaning in ((1190, " (as a Windows error code: a shutdown has already been scheduled)"),
                              (1115, " (as a Windows error code: a shutdown is in progress)"),
                              (5, "")):                                         # any other code: the number, nothing added
            self.power_answer = code
            status, first, body = self.serve("wol/1 shutdown", "windows")
            self.assertEqual(status, wol.EXIT_FAIL)
            self.assertEqual(first, "ERR power-failed shutdown.exe exited %d%s; it did not report that the shutdown "
                                    "was scheduled" % (code, meaning))
        self.power_answer = 5
        self.assertIn("did not report that the reboot was scheduled", self.serve("wol/1 reboot", "windows")[1])
        self.power_answer = None                                                # not ended in time: neither yes nor no
        status, first, body = self.serve("wol/1 reboot", "windows")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(first.startswith("ERR power-unknown"), first)
        self.assertIn("not known", first)

    def test_linux_refuses_without_running_anything_or_reading_standard_input(self):
        for os_name in ("linux",):                                              # (macOS: MacPowerTest)
            for request in ("wol/1 shutdown", "wol/1 reboot"):
                status, first, body = self.serve(request, os_name)              # (NoReadStdin fails the test if it is read)
                self.assertEqual((status, body), (wol.EXIT_FAIL, ""))
                self.assertTrue(first.startswith("ERR unsupported"), first)
                self.assertNotEqual(first, "ERR bad-request not a wol request")  # not what an older wol answers
        self.assertEqual(self.calls, [])


class RunnersTest(unittest.TestCase):
    """The two ways serve starts a program for who, shutdown and reboot, with real processes."""

    def env(self):
        keep = ("SystemRoot", "SYSTEMROOT", "PATH") if os.name == "nt" else ()
        return dict({k: os.environ[k] for k in keep if k in os.environ}, WOL_TEST_MARK="given")

    def test_query_returns_what_the_program_wrote_and_gives_it_only_the_environment_passed(self):
        code = "import os, sys; sys.stdout.write(os.environ.get('WOL_TEST_MARK', '') + '|' + os.environ.get('WOL_TEST_TRAP', '-')); sys.stderr.write('e'); sys.exit(3)"
        with mock.patch.dict(os.environ, {"WOL_TEST_TRAP": "inherited"}):
            status, out, err = wol.run_query([sys.executable, "-c", code], self.env())
        self.assertEqual((status, out, err), (3, b"given|-", b"e"))

    def test_query_kills_a_program_that_does_not_end_in_time(self):
        beat = os.path.join(tempfile.mkdtemp(), "beat")
        self.addCleanup(shutil.rmtree, os.path.dirname(beat), True)
        code = ("import sys, time\nwhile True:\n    open(sys.argv[1], 'a').write('.')\n    time.sleep(0.05)\n")
        started = time.monotonic()
        with self.assertRaises(wol.RequestError) as caught:
            wol.run_query([sys.executable, "-c", code, beat], self.env(), timeout=3)
        self.assertLess(time.monotonic() - started, 12)
        self.assertEqual((caught.exception.code, caught.exception.status), ("query-failed", wol.EXIT_FAIL))
        time.sleep(0.3)
        size = os.path.getsize(beat)
        self.assertGreater(size, 0)                                             # it had started ...
        time.sleep(0.6)
        self.assertEqual(os.path.getsize(beat), size)                           # ... and it is not running any more
        with self.assertRaises(wol.RequestError) as caught:
            wol.run_query([os.path.join(os.sep, "nonexistent", "who")], {})
        self.assertIn("cannot run who", str(caught.exception))

    def test_power_gives_the_program_only_the_environment_passed(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        seen = os.path.join(folder, "seen")
        code = ("import os, sys; open(sys.argv[1], 'w').write(os.environ.get('WOL_TEST_MARK', '') + '|' + "
                "os.environ.get('WOL_TEST_TRAP', '-'))")
        with mock.patch.dict(os.environ, {"WOL_TEST_TRAP": "inherited"}):
            self.assertEqual(wol.run_power([sys.executable, "-c", code, seen], self.env()), 0)
        with open(seen) as fh:
            self.assertEqual(fh.read(), "given|-")                              # nothing of this process's environment

    @unittest.skipIf(os.name == "nt", "replaces file descriptor 0 of this process")
    def test_neither_runner_lets_the_program_read_this_process_standard_input(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        seen = os.path.join(folder, "seen")
        read_end, write_end = os.pipe()
        os.write(write_end, b"a line someone sent on standard input\n")
        os.close(write_end)
        saved = os.dup(0)
        os.dup2(read_end, 0)                                                    # what a child would inherit as its input
        try:
            status, out, err = wol.run_query([sys.executable, "-c", "import sys; sys.stdout.write(str(len(sys.stdin.read())))"],
                                             self.env())
            wol.run_power([sys.executable, "-c", "import sys; open(sys.argv[1], 'w').write(str(len(sys.stdin.read())))", seen],
                          self.env())
        finally:
            os.dup2(saved, 0)
            os.close(saved)
            os.close(read_end)
        self.assertEqual((status, out), (0, b"0"))
        with open(seen) as fh:
            self.assertEqual(fh.read(), "0")

    @unittest.skipIf(os.name == "nt", "replaces file descriptors 1 and 2 of this process")
    def test_what_the_shutdown_program_writes_goes_nowhere(self):
        # serve answers on this process's standard output: a program that inherited it would write into the answer.
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        caught = [os.open(os.path.join(folder, name), os.O_CREAT | os.O_RDWR) for name in ("out", "err")]
        sys.stdout.flush()
        sys.stderr.flush()
        saved = [os.dup(1), os.dup(2)]
        os.dup2(caught[0], 1)
        os.dup2(caught[1], 2)
        try:
            code = "import sys; sys.stdout.write('PROGRAM-OUTPUT'); sys.stderr.write('PROGRAM-ERROR')"
            status = wol.run_power([sys.executable, "-c", code], self.env())
        finally:
            os.dup2(saved[0], 1)
            os.dup2(saved[1], 2)
            for fd in saved + caught:
                os.close(fd)
        self.assertEqual(status, 0)
        for name in ("out", "err"):                                             # (this process's own warnings may land there)
            with open(os.path.join(folder, name), "rb") as fh:
                self.assertNotIn(b"PROGRAM-", fh.read(), name)

    @unittest.skipUnless(sys.platform.startswith("win"), "the computer name API is Windows")
    def test_the_computer_name_does_not_follow_the_environment(self):
        # GetComputerNameW answers with the value of this variable when it is set (measured); the name that goes
        # into the environment of shutdown.exe must not be something a session could choose.
        real = wol._win_values()[2]
        code = ("import ctypes, sys; sys.path.insert(0, sys.argv[1]); import wol\n"
                "buf, size = ctypes.create_unicode_buffer(64), ctypes.c_uint32(64)\n"
                "ctypes.WinDLL('kernel32').GetComputerNameW(buf, ctypes.byref(size))\n"
                "print(buf.value); print(wol._win_values()[2])")
        root = os.path.dirname(os.path.abspath(wol.__file__))
        proc = subprocess.run([sys.executable, "-c", code, root], env=dict(os.environ, _CLUSTER_NETWORK_NAME_="TRAPNAME"),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        plain, ours = proc.stdout.decode().split()
        self.assertEqual(ours, real)                                            # the same as without the variable
        self.assertNotEqual(ours, "TRAPNAME")
        if plain != "TRAPNAME":
            self.skipTest("here the variable does not change GetComputerNameW either: the two cannot be told apart")

    def test_power_returns_the_exit_status_and_does_not_wait_for_what_the_program_leaves_behind(self):
        self.assertEqual(wol.run_power([sys.executable, "-c", "import sys; sys.exit(7)"], self.env()), 7)
        self.assertIsNone(wol.run_power([sys.executable, "-c", "import time; time.sleep(5)"], self.env(), timeout=0.3))
        with self.assertRaises(wol.RequestError) as caught:
            wol.run_power([os.path.join(os.sep, "nonexistent", "shutdown")], {})
        self.assertEqual(caught.exception.code, "power-failed")

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_power_comes_back_although_a_child_keeps_the_output_open(self):
        started = time.monotonic()                                              # the child inherits stdout and stderr
        self.assertEqual(wol.run_power(["/bin/sh", "-c", "sleep 30 & exit 0"], {"PATH": "/usr/bin:/bin"}), 0)
        self.assertLess(time.monotonic() - started, 2)

    @unittest.skipUnless(sys.platform.startswith("win"), "the real values need Windows")
    def test_the_real_windows_values_and_a_real_question(self):
        system, windows, computer = wol._win_values()
        self.assertTrue(os.path.isdir(system) and os.path.isdir(windows) and computer)
        paths, env = wol.system_programs("windows")
        self.assertTrue(os.path.isfile(paths["power"]))
        self.assertEqual(sorted(env), ["COMPUTERNAME", "PATH", "SystemRoot", "windir"])
        if not os.path.isfile(paths["who"]):
            self.skipTest("this Windows edition has no quser.exe")
        users, unparsed = wol.who_here()                                        # reads only; with the environment serve makes
        self.assertTrue(all(kind in wol.WHO_KINDS for name, kind in users))
        self.assertGreaterEqual(unparsed, 0)

    @unittest.skipIf(sys.platform.startswith("win"), "who is at /usr/bin/who on macOS and Linux")
    def test_a_real_question_here(self):
        if not os.path.isfile("/usr/bin/who"):
            self.skipTest("no /usr/bin/who")
        users, unparsed = wol.who_here()
        self.assertTrue(all(kind in wol.WHO_KINDS for name, kind in users))


def dev(n, check=True):
    return dict(DEV_PC, mac="00:00:5e:00:53:%02x" % n, check="tcp:192.0.2.%d:22" % n if check else "")


class CommandTest(unittest.TestCase):
    """`wol shutdown|reboot <name>` through main(), with a stand-in for the wol-key connection."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.patches = [mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp}),
                        mock.patch.object(wol, "ssh_transport", self.transport)]
        for p in self.patches:
            p.start()
        with open(os.path.join(self.tmp, "node"), "w") as fh:
            fh.write("laptop\n")
        win = dict(NODE_WIN)
        wol.save_inventory_file(wol.inventory_path(), wol.validate_inventory(inventory(
            entry("net", "home", NET_HOME),
            entry("dev", "pc", dev(0x10)), entry("node", "pc", win),                                    # Windows, node and device
            entry("dev", "mini", dev(0x11)), entry("node", "mini", NODE_MINI),                          # macOS, node and device
            entry("dev", "tux", dev(0x12)), entry("node", "tux", dict(NODE_MINI, ssh="user@192.0.2.6", os="linux")),
            entry("dev", "laptop", dev(0x13)), entry("node", "laptop", NODE_LAPTOP),                    # this node
            entry("dev", "nas", dev(0x14)),                                                             # only a device
            entry("node", "relay", dict(win, ssh="User@192.0.2.20")),                                   # only a node
            entry("dev", "quiet", dev(0x15, check=False)), entry("node", "quiet", dict(win, ssh="User@192.0.2.21")),
            entry("dev", "deaf", dev(0x16)), entry("node", "deaf", dict(win, ssh="User@192.0.2.22", accept=False)),
            entry("dev", "deafmac", dev(0x18)), entry("node", "deafmac", dict(NODE_MINI, ssh="user@192.0.2.24", accept=False)),
            entry("dev", "gone", dev(0x17)), entry("node", "gone", dict(win, ssh="User@192.0.2.23"), deleted=True)), NOW))
        self.sent, self.prompts, self.events, self.shown_when_asked = [], [], [], []
        self.secret_prompts, self.shown_when_secret, self.secret_prompts_before = [], [], 0
        self.environments = []
        self.who = (0, "OK who users 0 unparsed 0 power on", b"", "")
        self.answer = None                        # what the node says to shutdown / reboot (default: OK)
        self.states = []                          # what the check says, call by call; the last one repeats

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        shutil.rmtree(self.tmp)

    def transport(self, dest, request, stdin_bytes=b"", **kw):
        self.sent.append((dest, request, stdin_bytes))
        self.events.append(request)
        self.environments.append("\n".join(list(os.environ) + list(os.environ.values())))    # what ssh would inherit
        if request == "wol/1 who":
            return self.who
        return self.answer or (0, "OK %s in 5 seconds" % request.split()[1], b"", "")

    def check_fn(self, check):
        self.events.append("check")
        return self.states.pop(0) if len(self.states) > 1 else self.states[0]

    def sync_fn(self):
        self.events.append("sync")
        return []

    def run_cli(self, argv, answers=(), wait_seconds=30, secrets=None):
        answers = list(answers)
        given = [secret for secret in secrets or () if isinstance(secret, str) and secret]
        sent_before = len(self.sent)
        out, err = io.StringIO(), io.StringIO()
        t = {"now": 0.0}
        self.sleeps = []

        def secret(prompt):                       # (secrets=None: asking for a password at all fails the test)
            self.assertIsNotNone(secrets, "a password was asked for: %r" % prompt)
            self.secret_prompts.append(prompt)
            self.shown_when_secret.append(out.getvalue())
            self.events.append("secret")
            if not secrets:
                raise EOFError
            answer = secrets.pop(0)
            if isinstance(answer, BaseException):
                raise answer
            return answer

        def sleep(seconds):
            self.sleeps.append(seconds)
            t["now"] += seconds

        def ask(prompt):
            self.prompts.append(prompt)
            self.shown_when_asked.append(out.getvalue())                        # what was on the screen at that moment
            self.events.append("ask")
            if not answers:
                raise EOFError
            return answers.pop(0)
        real_out, real_err = io.StringIO(), io.StringIO()                       # (nothing may go around out and err)
        with contextlib.redirect_stdout(real_out), contextlib.redirect_stderr(real_err):
            status = wol.main(list(argv), stdout=out, stderr=err, sync_fn=self.sync_fn, ask_fn=ask, check_fn=self.check_fn,
                              sleep_fn=sleep, clock=lambda: t["now"], secret_fn=secret,
                              wait_seconds=wait_seconds, wake_fn=lambda *a: self.fail("woke something"))
        self.left = answers
        # Whatever happened, a password that was typed is in at most one request body and nowhere else: not on the
        # screen, in a question, in a request line, in the environment or in a file of the configuration folder.
        with_body = [body for dest, request, body in self.sent[sent_before:] if body]
        self.assertLessEqual(len(with_body), 1, "a body was sent more than once")
        self.assertLessEqual(len(self.secret_prompts) - self.secret_prompts_before, 1, "asked for a password twice")
        self.secret_prompts_before = len(self.secret_prompts)
        for secret in given + [secret[:9] for secret in given if secret.startswith("MARK-")]:    # (and in no other spelling)
            for where, text in (("standard output", out.getvalue()), ("standard error", err.getvalue()),
                                ("this process's own standard output", real_out.getvalue()),
                                ("this process's own standard error", real_err.getvalue()),
                                ("a question", "\n".join(self.prompts + self.secret_prompts)),
                                ("a request line", "\n".join(self.requests())),
                                ("the environment when a request went out", "\n".join(self.environments)),
                                ("the environment", "\n".join(list(os.environ) + list(os.environ.values())))):
                self.assertNotIn(secret, text, where)
            self.assertNotIn(secret.encode("utf-8", "surrogatepass"), self.files_under_config(), "a file")
        return status, out.getvalue(), err.getvalue()

    def requests(self):
        return [request for dest, request, body in self.sent]

    def test_only_a_machine_that_is_both_a_node_and_a_device_and_never_this_node(self):
        for name, why in (("nas", "only a device"), ("relay", "only a node"), ("ghost", "not in the inventory"),
                          ("gone", "only a device"),                             # its node entry is marked deleted
                          ("laptop", "is this node")):
            for op in ("shutdown", "reboot"):
                status, out, err = self.run_cli([op, name], ["y", name])
                self.assertEqual(status, wol.EXIT_USAGE, name)
                self.assertIn(why, err)
        self.assertEqual((self.sent, self.prompts), ([], []))                   # nothing was sent, nothing was asked

    def test_a_linux_node_is_not_asked_anything_in_this_version(self):
        for op in ("shutdown", "reboot"):                                       # (a Mac: the tests further down)
            status, out, err = self.run_cli([op, "tux"], ["y", "tux"], secrets=[MAC_PASSWORD])
            self.assertEqual(status, wol.EXIT_FAIL)
            self.assertIn("%s of a linux node is not in this version of wol" % op, err)
            self.assertIn("tux was not asked anything about it", err)
        self.assertEqual((self.sent, self.prompts, self.secret_prompts), ([], [], []))   # not even who is logged in

    def test_a_node_that_accepts_no_requests_is_not_asked(self):
        status, out, err = self.run_cli(["shutdown", "deaf"], ["y"])
        self.assertEqual((status, self.sent), (wol.EXIT_FAIL, []))
        self.assertIn("does not accept requests", err)
        status, out, err = self.run_cli(["shutdown", "deafmac"], ["y"], secrets=[MAC_PASSWORD])     # a Mac: no password either
        self.assertEqual((status, self.sent, self.prompts, self.secret_prompts), (wol.EXIT_FAIL, [], [], []))
        self.assertIn("does not accept requests", err)

    def test_shutdown_with_nobody_logged_in(self):
        self.states = [True, True, False, False]                                # before the request; then 5 s, 8 s, 11 s after it
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertEqual((status, err, self.left), (wol.EXIT_OK, "", []))
        self.assertEqual(self.sent, [("User@192.0.2.10", "wol/1 who", b""), ("User@192.0.2.10", "wol/1 shutdown", b"")])
        self.assertEqual(self.events[:5], ["sync", "wol/1 who", "ask", "check", "wol/1 shutdown"])
        self.assertEqual(len(self.shown_when_asked), 1)                         # nobody there: no second question
        self.assertIn("nobody is logged in on pc", self.shown_when_asked[0])    # shown before the first question
        self.assertLess(out.index("nobody is logged in on pc"), out.index("pc: shutdown in 5 seconds"))
        self.assertIn("Shutdown pc? [Y/n]", self.prompts[0])
        self.assertIn("pc is down (11s after it was asked).", out)              # two failed checks in a row, the second at 11 s
        self.assertNotIn("up again", out)
        self.assertEqual(self.events.count("sync"), 1)

    def test_reboot_waits_until_it_is_down_and_up_again_then_syncs(self):
        self.states = [True, False, False, False, True]
        status, out, err = self.run_cli(["reboot", "pc"], ["y"])
        self.assertEqual((status, err), (wol.EXIT_OK, ""))
        self.assertEqual(self.requests(), ["wol/1 who", "wol/1 reboot"])
        self.assertLess(out.index("pc is down (8s after it was asked)."), out.index("pc is up again (3s after it was down)."))
        self.assertEqual(self.events[-1], "sync")                               # the node that was off catches up
        self.assertEqual(self.events.count("sync"), 2)

    def test_one_failed_check_is_not_down(self):
        self.states = [True, False, True, False, True]                          # blips, never twice in a row
        for op in ("shutdown", "reboot"):
            status, out, err = self.run_cli([op, "pc"], ["y"], wait_seconds=12)
            self.assertEqual(status, wol.EXIT_TIMEOUT, op)
            self.assertIn("pc was still answering after 12s", err)
            self.assertNotIn("is down", out)
            self.assertNotIn("up again", out)                                   # a restart nobody saw is not reported
            self.assertEqual(self.events.count("sync"), 1 if op == "shutdown" else 2)     # (one sync per command, none after)
            self.states = [True, False, True, False, True]

    def test_a_check_that_fails_before_the_machine_can_be_down_does_not_count(self):
        # The request is answered at 0 s and the machine goes down 5 s later at the earliest: nothing is looked at before.
        self.states = [True, False, False]
        slept = []
        out, err = io.StringIO(), io.StringIO()
        t = {"now": 0.0}

        def sleep(seconds):
            slept.append(seconds)
            t["now"] += seconds
        status = wol.main(["shutdown", "pc"], stdout=out, stderr=err, sync_fn=self.sync_fn, ask_fn=lambda p: "y",
                          check_fn=self.check_fn, sleep_fn=sleep, clock=lambda: t["now"], wait_seconds=30)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(slept[0], wol.POWER_DELAY)                             # first the 5 seconds, then the first look
        self.assertEqual(self.events.index("wol/1 shutdown") + 1, self.events.index("check", self.events.index("wol/1 shutdown")))
        self.assertIn("pc is down (8s after it was asked).", out.getvalue())

    def test_a_machine_that_did_not_answer_its_check_beforehand_is_not_watched(self):
        self.states = [False]
        for op in ("shutdown", "reboot"):
            self.events.clear()
            status, out, err = self.run_cli([op, "pc"], ["y"])
            self.assertEqual((status, err), (wol.EXIT_OK, ""))
            self.assertIn("pc: %s in 5 seconds" % op, out)                      # it was asked ...
            self.assertIn("cannot be watched going down; not waiting", out)     # ... and that is all that is known
            self.assertNotIn("is down", out)
            self.assertNotIn("up again", out)
            self.assertEqual(self.events.count("check"), 1)                     # the one look before the request
            self.assertEqual(self.events.count("sync"), 1)

    def test_the_wait_ends_at_its_limit(self):
        self.states = [True]
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"], wait_seconds=9)
        self.assertEqual(status, wol.EXIT_TIMEOUT)
        self.assertEqual(self.events.count("check"), 1 + 3)                     # before the request, then at 5, 8 and 11 s
        self.states = [True, False, False]                                      # reboot: each of the two waits has its own limit
        self.events.clear()
        status, out, err = self.run_cli(["reboot", "pc"], ["y"], wait_seconds=9)
        self.assertEqual(status, wol.EXIT_TIMEOUT)
        self.assertEqual(self.events.count("check"), 1 + 2 + 3)

    def test_the_first_question_is_yes_or_no_with_yes_as_the_default(self):
        for answers, goes_on in (([""], True), (["y"], True), (["Y"], True), (["yes"], True), (["  y "], True),
                                 ([], False), (["n"], False), (["no"], False), (["pc"], False), (["x"], False)):
            self.sent.clear()
            self.prompts.clear()
            self.states = [False]
            status, out, err = self.run_cli(["shutdown", "pc"], answers)
            self.assertEqual(status, wol.EXIT_OK, answers)                      # cancelled is not an error either
            self.assertEqual("wol/1 shutdown" in self.requests(), goes_on, answers)
            self.assertEqual(len(self.prompts), 1, answers)                     # nobody there: no name to type
            self.assertIn("Shutdown pc? [Y/n]", self.prompts[0])
            if not goes_on:
                self.assertIn("cancelled; nothing was sent", out)
                self.assertEqual(self.requests(), ["wol/1 who"], answers)       # only the question was sent

    def test_someone_logged_in_means_the_name_has_to_be_typed_as_well(self):
        self.who = (0, "OK who users 2 unparsed 0 power on", b"user alice console\nuser bob disconnected\n", "")
        for answers, goes_on, asked in ((["y", "pc"], True, 2), (["", "pc"], True, 2), (["y", " pc "], True, 2),
                                        (["n"], False, 1), (["y"], False, 2), (["y", ""], False, 2), (["y", "y"], False, 2),
                                        (["y", "yes"], False, 2), (["y", "PC"], False, 2), (["y", "pc2"], False, 2),
                                        (["y", "p"], False, 2), (["y", "pc pc"], False, 2)):
            self.sent.clear()
            self.prompts.clear()
            self.states = [False]
            status, out, err = self.run_cli(["reboot", "pc"], answers, wait_seconds=3)
            self.assertIn("logged in on pc: alice (console), bob (disconnected)", out)
            self.assertIn("logged in on pc: alice (console), bob (disconnected)", self.shown_when_asked[0])
            self.assertEqual("wol/1 reboot" in self.requests(), goes_on, answers)
            self.assertEqual(len(self.prompts), asked, answers)
            self.assertIn("[Y/n]", self.prompts[0])
            if asked == 2:
                self.assertIn("unsaved work is lost", self.prompts[1])          # what going on means for whoever is there
                self.assertIn("Type the name of the machine to reboot (pc)", self.prompts[1])
            if not goes_on:
                self.assertEqual(status, wol.EXIT_OK)
                self.assertIn("cancelled; nothing was sent", out)

    def test_sessions_that_could_not_be_read_count_as_someone_being_there(self):
        self.who = (0, "OK who users 0 unparsed 2 power on", b"", "")
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertIn("logged in on pc: 2 session(s) wol could not read", out)
        self.assertEqual((len(self.prompts), self.requests()), (2, ["wol/1 who"]))

    def test_without_an_answer_to_who_nothing_goes_on(self):
        old = "ERR bad-request not a wol request"
        for who, text, exit_of_ssh in (((2, old, b"", ""), "older version", None),
                                       ((3, "ERR query-failed quser listed nothing and did not say that nobody is logged in (exit 0)", b"", ""),
                                        "pc refused: query-failed", None),
                                       ((255, "", b"", "ssh: connect to host 192.0.2.10 port 22: Operation timed out"), "cannot be reached", 255),
                                       ((0, "OK inventory", b"{}", ""), "not an answer to this request", None),
                                       ((0, "OK who users 1 unparsed 0 power on", b"", ""), "not an answer to this request", None),
                                       ((0, "OK who users 0 unparsed 0 power on", b"user alice console\n", ""), "not an answer", None),
                                       ((0, "OK who users 1 unparsed 0 power on", b"user alice console extra\n", ""), "not an answer", None),
                                       ((0, "OK who users 1 unparsed 0 power on", b"user alice root\n", ""), "not an answer", None),
                                       ((0, "OK who users 1 unparsed 0 power on", b"user ali\x1b[31mce console\n", ""), "not an answer", None),
                                       ((0, "OK who users 0 unparsed 0 ", b"", ""), "not an answer", None),
                                       ((0, "OK who users 0 unparsed x", b"", ""), "not an answer", None),
                                       ((3, "OK who users 0 unparsed 0 power on", b"", ""), "cannot be reached", 3)):
            self.sent.clear()
            self.prompts.clear()
            self.who = who
            status, out, err = self.run_cli(["shutdown", "pc"], ["y", "pc"])
            self.assertEqual(status, wol.EXIT_FAIL, who)
            self.assertEqual((self.requests(), self.prompts), (["wol/1 who"], []), who)     # no question, no second request
            self.assertIn("could not find out who is logged in on pc", err)
            self.assertIn(text, err)
            self.assertIn("nothing was sent to shutdown it", err)
            self.assertNotIn("nobody is logged in", out)
            self.assertEqual("older version" in err, who[1] == old)

    def test_what_the_node_answers_is_cleaned_before_it_is_shown(self):
        self.who = (3, "ERR query-failed \x1b[2Jboo\x07", b"", "")
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertNotIn("\x1b", out + err)
        self.assertNotIn("\x07", out + err)
        self.who = (255, "", b"", "warning\n\x1b]0;title\x07 Permission denied (publickey).")
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertNotIn("\x1b", out + err)
        self.assertIn("Permission denied", err)
        self.who = (0, "OK who users 0 unparsed 0 power on", b"", "")
        self.answer = (0, "OK shutdown \x1b[31min 5 seconds", b"", "")
        self.states = [False]
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertNotIn("\x1b", out + err)

    def test_a_node_that_did_not_do_it_or_does_not_know(self):
        old = "ERR bad-request not a wol request"
        for answer, text, unknown in (((3, "ERR power-failed shutdown.exe exited 1190 (as a Windows error code: a shutdown has already been scheduled); it did not report that the shutdown was scheduled", b"", ""), "pc refused: power-failed", False),
                                      ((3, "ERR power-unknown shutdown.exe had not ended after 10s; whether the shutdown is going to happen is not known", b"", ""),
                                       "power-unknown", True),
                                      ((255, "", b"", "Connection to 192.0.2.10 closed by remote host."), "cannot be reached", True),
                                      ((0, "", b"", ""), "not an answer to this request", True),
                                      ((0, "OK inventory", b"{}", ""), "not an answer to this request", True),      # another request's answer
                                      ((0, "OK reboot in 5 seconds", b"", ""), "not an answer to this request", True),
                                      ((3, "OK shutdown in 5 seconds", b"", ""), "cannot be reached", True),         # ssh did not end well
                                      ((2, "ERR bad-request wake needs exactly one device name; the other requests take none", b"", ""),
                                       "pc refused: bad-request", False),
                                      ((2, old, b"", ""), "older version", False)):
            self.answer, self.states = answer, [True]
            self.events.clear()
            status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
            self.assertEqual(status, wol.EXIT_FAIL, answer)
            self.assertIn(text, err)
            self.assertEqual("it is not known whether pc is going down" in err, unknown, answer)
            self.assertEqual("older version" in err, answer[1] == old, answer)     # the hint only for that very answer
            self.assertEqual("pc was not asked to go down" in err, answer[1] == old, answer)
            self.assertEqual(self.events.count("check"), 1)                     # the look before the request, no waiting after
            self.assertNotIn("Waiting", out)
            self.assertNotIn("is down", out)

    def test_a_machine_without_a_check_is_asked_and_not_waited_for(self):
        self.states = [True]
        status, out, err = self.run_cli(["reboot", "quiet"], ["y"])
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(self.requests(), ["wol/1 who", "wol/1 reboot"])
        self.assertIn("quiet: reboot in 5 seconds", out)
        self.assertIn("(no check for quiet; not waiting)", out)
        self.assertNotIn("check", self.events)

    def test_a_machine_that_never_goes_down_or_never_comes_back(self):
        self.states = [True]                                                    # still answering after the whole wait
        for op, word in (("shutdown", "went down"), ("reboot", "restarted")):
            status, out, err = self.run_cli([op, "pc"], ["y"], wait_seconds=9)
            self.assertEqual(status, wol.EXIT_TIMEOUT)
            self.assertIn("pc was still answering after 9s; whether it %s is not known" % word, err)
            self.assertNotIn("is down", out)
            self.assertNotIn("up again", out + err)                             # never seen down: no word about a restart
        self.states = [True, False]                                             # down, and stays down
        self.events.clear()
        status, out, err = self.run_cli(["reboot", "pc"], ["y"], wait_seconds=9)
        self.assertEqual(status, wol.EXIT_TIMEOUT)
        self.assertIn("pc is down (8s after it was asked).", out)
        self.assertIn("pc went down and did not come back within 9s", err)
        self.assertNotIn("up again", out)
        self.assertEqual(self.events.count("sync"), 1)                          # no sync with a node that is not there

    def test_this_node_without_a_name_does_not_ask_anyone(self):
        os.remove(os.path.join(self.tmp, "node"))
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertEqual((status, self.sent), (wol.EXIT_FAIL, []))
        self.assertIn("this node has no name yet", err)

    def test_the_request_goes_out_with_the_wol_key_and_nothing_on_standard_input(self):
        for p in reversed(self.patches[1:]):                                    # the real ssh_transport, a stand-in for ssh
            p.stop()
        self.patches = self.patches[:1]
        with open(wol.key_path(), "w") as fh:
            fh.write("stand-in\n")
        ran = []

        class Proc:
            returncode, stderr = 0, b""

            def __init__(self, stdout):
                self.stdout = stdout

        def run_captured(argv, data=None, timeout=None, platform=None):
            ran.append((argv, data))
            return Proc(b"OK who users 0 unparsed 0 power on\n" if argv[-1] == "wol/1 who" else b"OK shutdown in 5 seconds\n")
        self.states = [False]
        with mock.patch.object(wol, "run_captured", run_captured):
            status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertEqual([argv[-1] for argv, data in ran], ["wol/1 who", "wol/1 shutdown"])
        for argv, data in ran:
            self.assertEqual(argv[argv.index("-i") + 1], wol.key_path())        # the wol key and only it
            self.assertIn("IdentitiesOnly=yes", argv)
            self.assertIn("BatchMode=yes", argv)
            self.assertEqual(argv[-3:-1], ["--", "User@192.0.2.10"])
            self.assertEqual(data, b"")                                         # no body: Windows takes no password

    # -- the asking side when the machine has shutdown and reboot turned off (QA-13) --

    def test_a_machine_with_them_turned_off_is_told_before_anything_is_asked_for(self):
        self.who = (0, "OK who users 1 unparsed 0 power off", b"user alice console\n", "")
        for op in ("shutdown", "reboot"):
            self.sent.clear()
            status, out, err = self.run_cli([op, "pc"], ["y", "pc"])
            self.assertEqual(status, wol.EXIT_FAIL)
            self.assertIn("logged in on pc: alice (console)", out)              # who is there is still shown
            self.assertIn("pc has shutdown and reboot turned off", err)
            self.assertIn("run on pc: wol setup power on", err)
            self.assertIn("pc was not asked to %s" % op, err)
            self.assertEqual((self.requests(), self.prompts), (["wol/1 who"], []))      # no question, no request

    def test_turned_off_between_the_question_and_the_request(self):
        self.answer = (3, "ERR power-off shutdown and reboot are turned off on this node (on that node: wol setup power on)", b"", "")
        self.states = [True]
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("pc refused: power-off", err)
        self.assertIn("pc did nothing; shutdown and reboot have to be turned on there first", err)
        self.assertNotIn("not known", err)
        self.assertNotIn("older version", err)
        self.assertNotIn("Waiting", out)

    def test_what_the_receiving_side_really_says_is_what_the_asking_side_reads(self):
        for on in (True, False):
            set_switch(on)
            self.addCleanup(set_switch, True)
            out = io.BytesIO()
            with mock.patch.object(wol, "_win_values", lambda: WIN_VALUES):
                wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 who"}, None, out, "x", now=NOW, os_name="windows",
                          query=lambda argv, env: QUSER_NOBODY)
            first, _, body = out.getvalue().partition(b"\n")
            self.who = (0, first.decode(), body, "")
            self.sent.clear()
            self.states = [False]
            status, out_text, err = self.run_cli(["shutdown", "pc"], ["y"])
            self.assertEqual("wol/1 shutdown" in self.requests(), on)
            self.assertEqual("turned off" in err, not on)

    # -- a Mac: its password is asked for without being shown and goes into the body of the one request (QA-10) --

    MAC_OK = (0, "OK shutdown in 1 minute", b"", "")

    def files_under_config(self):
        found = b""
        for folder, _, names in os.walk(self.tmp):
            for name in names:
                with open(os.path.join(folder, name), "rb") as fh:
                    found += fh.read()
        return found

    def test_a_mac_is_asked_for_its_password_last_and_it_goes_only_into_the_body(self):
        self.who = (0, "OK who users 1 unparsed 0 power on", b"user alice console\n", "")
        self.answer, self.states = self.MAC_OK, [True, False, False]            # up before it is asked, then down twice
        status, out, err = self.run_cli(["shutdown", "mini"], ["y", "mini"], secrets=[MAC_PASSWORD])
        self.assertEqual((status, err), (wol.EXIT_OK, ""))
        dest = NODE_MINI["ssh"]
        self.assertEqual(self.sent, [(dest, "wol/1 who", b""), (dest, "wol/1 shutdown", MAC_PASSWORD.encode() + b"\n")])
        self.assertEqual(self.events[:6], ["sync", "wol/1 who", "ask", "ask", "secret", "check"])    # asked for last
        self.assertEqual(self.events[6], "wol/1 shutdown")
        self.assertEqual(len(self.secret_prompts), 1)
        self.assertIn("Password of %s on mini (not shown" % dest.split("@")[0], self.secret_prompts[0])
        self.assertIn("One that is not accepted is counted there", self.shown_when_secret[0])       # said before it is typed
        for text in (out, err, " ".join(self.prompts + self.secret_prompts), " ".join(self.requests())):
            self.assertNotIn("MARK-7c1e", text)
        self.assertNotIn(b"MARK-7c1e", self.files_under_config())
        self.assertIn("mini: shutdown in 1 minute", out)
        self.assertEqual(self.sleeps[0], 60)                                    # not looked at before it can be down
        self.assertIn("mini is down (63s after it was asked).", out)

    def test_a_check_that_fails_within_the_minute_is_not_the_mac_going_down(self):
        self.answer, self.states = (0, "OK reboot in 1 minute", b"", ""), [True, True]
        status, out, err = self.run_cli(["reboot", "mini"], ["y"], secrets=[MAC_PASSWORD], wait_seconds=9)
        self.assertEqual(status, wol.EXIT_TIMEOUT)
        self.assertEqual(self.sleeps[0], 60)                                    # the check is not even made in that minute
        self.assertEqual(self.events[self.events.index("wol/1 reboot") + 1:].count("check"), 3)      # 9 s: at 0, 3 and 6
        self.assertIn("mini was still answering after 9s; whether it restarted is not known", err)

    def test_no_password_is_asked_for_when_it_would_not_be_sent(self):
        asked = []
        for who, answers, secrets, words in (
                ((0, "OK who users 0 unparsed 0 power off", b"", ""), ["mini"], [MAC_PASSWORD], "turned off"),
                ((0, "OK who users 0 unparsed 0 power on", b"", ""), ["n"], [MAC_PASSWORD], "cancelled; nothing was sent"),
                ((0, "OK who users 0 unparsed 0 power on", b"", ""), [], [MAC_PASSWORD], "cancelled; nothing was sent"),
                ((0, "OK who users 1 unparsed 0 power on", b"user bob remote\n", ""), ["y", "minii"], [MAC_PASSWORD], "cancelled"),
                ((0, "OK who users 0 unparsed 1 power on", b"", ""), ["y", ""], [MAC_PASSWORD], "cancelled"),
                ((3, "ERR query-failed who exited 1", b"", ""), ["mini"], [MAC_PASSWORD], "could not find out who"),
                ((255, "", b"", "timed out"), ["mini"], [MAC_PASSWORD], "could not find out who")):
            self.who = who
            self.sent.clear()
            status, out, err = self.run_cli(["shutdown", "mini"], answers, secrets=secrets)
            self.assertIn(words, out + err)
            self.assertEqual(self.requests(), ["wol/1 who"], who)
            asked.append(len(self.secret_prompts))
        self.assertEqual(asked, [0] * 7)

    def test_an_empty_password_or_no_terminal_sends_nothing(self):
        for secrets, status_wanted, words in (([""], wol.EXIT_OK, "cancelled; nothing was sent"),
                                              ([], wol.EXIT_OK, "cancelled; nothing was sent"),           # end of input
                                              ([wol.NoHiddenInput("it cannot be typed unseen here")], wol.EXIT_FAIL,
                                               "wol: it cannot be typed unseen here; nothing was sent"),
                                              ([wol.NoHiddenInput()], wol.EXIT_FAIL, "cannot be typed here without being shown")):
            self.sent.clear()
            status, out, err = self.run_cli(["shutdown", "mini"], ["y"], secrets=secrets)
            self.assertEqual(status, status_wanted)
            self.assertIn(words, out + err)
            self.assertEqual(self.requests(), ["wol/1 who"])
            self.assertNotIn("check", self.events)

    def test_a_password_that_could_not_be_one_line_of_the_body_is_not_sent(self):
        for secret in ("x" * 1024, "MARK\nb", "MARK\rb", "MARK\x00b", "é" * 512,
                       "MARK" + chr(0xd83d), "MARK" + chr(0xde00) + chr(0xd83d)):   # halves of a character that do not pair
            self.sent.clear()
            status, out, err = self.run_cli(["shutdown", "mini"], ["y"], secrets=[secret])
            self.assertEqual(status, wol.EXIT_FAIL, repr(secret[:5]))
            self.assertEqual(err, "wol: a password of more than 1023 bytes, with a line break in it or with characters "
                                  "that cannot be encoded cannot be sent; nothing was sent\n")   # (nothing about this one)
            self.assertEqual(self.requests(), ["wol/1 who"])
            self.assertNotIn("check", self.events)
        self.answer, self.states = self.MAC_OK, [False]
        for secret, body in (("x" * 1023, None), ("é" * 511, None), (" MARK lead and trail ", None), ("MARK pass word", None),
                             ("MARK" + chr(0xd83d) + chr(0xde00), "MARK\U0001f600".encode("utf-8")),   # typed in two halves
                             ("MARK" + chr(0xdce9), b"MARK\xe9")):                 # a byte the terminal could not decode
            self.sent.clear()
            status, out, err = self.run_cli(["shutdown", "mini"], ["y"], secrets=[secret])
            self.assertEqual(status, wol.EXIT_OK, err)
            self.assertEqual(self.sent[-1][2], (body or secret.encode("utf-8")) + b"\n")   # as typed, blanks included

    def test_what_a_mac_can_answer_and_what_is_said_about_it(self):
        hint = "remove ~/.config/wol/power-lock.json on that node"
        cases = (
            ("ERR locked 1920 seconds until the next attempt", ["mini refused: locked 1920 seconds until the next attempt",
                                                                "the password was not tried: mini counts the attempts made "
                                                                "before and takes the next one only after that time"]),
            # (the list says the machine is a Mac, a Windows node answers: nothing is counted there)
            ("ERR power-failed shutdown.exe exited 5; it did not report that the shutdown was scheduled",
             ["mini refused: power-failed shutdown.exe exited 5"]),
            ("ERR locked-out 100 password attempts in a row were not accepted; %s to reset" % hint,
             [hint + " to reset", "the password was not tried"]),
            ("ERR lock-record the record of password attempts is not in the form wol writes; %s" % hint,
             [hint, "the password was not tried"]),
            ("ERR lock-record the record of password attempts cannot be written (PermissionError); nothing was tried",
             ["nothing was tried", "the password was not tried"]),
            ("ERR power-denied sudo exited 1; next attempt in 60 seconds",
             ["next attempt in 60 seconds", "the password was not the right one, or sudo there could not run the command",
              "The attempt is counted"]),
            ("ERR power-denied sudo exited 1; that was attempt 100 in a row, no more are taken; %s to reset" % hint,
             ["no more are taken; " + hint, "or sudo there could not run the command"]),
            ("ERR power-unknown sudo had not ended after 10s; whether the shutdown is going to happen is not known; "
             "next attempt in 30 seconds", ["next attempt in 30 seconds", "it is not known whether mini is going down"]),
            ("ERR power-failed cannot run sudo (FileNotFoundError); next attempt in 30 seconds",
             ["mini refused: power-failed cannot run sudo (FileNotFoundError); next attempt in 30 seconds",
              "No password was tried there, but the attempt is counted"]),
            ("ERR power-failed cannot run sudo (FileNotFoundError); that was attempt 100 in a row, no more are taken; "
             "%s to reset" % hint, ["No password was tried there, but the attempt is counted"]),
            ("ERR power-unknown", ["it is not known whether mini is going down"]),                 # the code alone
            ("ERR bad-body the request body is the password on exactly one line", ["mini did nothing and the attempt is not counted"]),
            ("ERR power-off shutdown and reboot are turned off on this node (on that node: wol setup power on)",
             ["mini did nothing; shutdown and reboot have to be turned on there first"]),
            ("ERR unsupported shutdown of a linux node is not in this version of wol", ["mini refused: unsupported"]))
        for first, wanted in cases:
            self.answer, self.states = (2 if "bad-body" in first else 3, first, b"", ""), [True]
            self.sent.clear()
            del self.secret_prompts[:]
            status, out, err = self.run_cli(["shutdown", "mini"], ["y"], secrets=[MAC_PASSWORD, MAC_PASSWORD])
            self.assertEqual(status, wol.EXIT_FAIL, first)
            for words in wanted:
                self.assertIn(words, err, first)
            self.assertEqual((self.requests(), len(self.secret_prompts)), (["wol/1 who", "wol/1 shutdown"], 1), first)
            self.assertEqual("not known whether" in err, first.startswith("ERR power-unknown"), first)
            self.assertEqual("was not tried" in err, first.split()[1] in ("locked", "locked-out", "lock-record"), first)
            self.assertEqual("is counted" in err, first.split()[1] == "power-denied" or "cannot run sudo" in first, first)
            if first == "ERR power-denied sudo exited 1; next attempt in 60 seconds":        # all of it, word for word
                self.assertEqual(err, "wol: mini refused: power-denied sudo exited 1; next attempt in 60 seconds\n"
                                      "     mini did not shutdown: the password was not the right one, or sudo there could "
                                      "not run the command (is the account an administrator?). The attempt is counted.\n")
            for never in ("wrong password", "password was wrong", "password is wrong", "MARK-7c1e", "Waiting", "is down",
                          "were not accepted, and"):
                self.assertNotIn(never, out + err, first)                       # sudo says 1 for more than a wrong password

    def test_a_mac_that_gives_no_answer_after_the_password_went_out(self):
        for answer in ((255, "", b"", "Connection to 192.0.2.3 closed by remote host."), (255, "", b"", "timed out after 30s"),
                       (0, "", b"", ""), (0, "OK inventory", b"{}", ""), (3, "OK shutdown in 1 minute", b"", "")):
            self.answer, self.states = answer, [True]
            self.sent.clear()
            del self.secret_prompts[:]
            self.secret_prompts_before = 0
            status, out, err = self.run_cli(["shutdown", "mini"], ["y"], secrets=[MAC_PASSWORD, MAC_PASSWORD])
            self.assertEqual(status, wol.EXIT_FAIL, answer)
            self.assertIn("it is not known whether mini is going down", err)
            self.assertIn("if the request got to mini, the password attempt may be counted there", err)
            self.assertNotIn("is counted", err)                                 # (a Mac in a wait does not count it)
            self.assertEqual((self.requests(), len(self.secret_prompts)), (["wol/1 who", "wol/1 shutdown"], 1), answer)
            self.assertNotIn("Waiting", out)
        self.answer = (255, "", b"", "Connection closed")                       # a Windows node: there is no attempt to count
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertNotIn("counted", err)

    def test_terminal_escapes_in_a_macs_answer_are_cleaned(self):
        self.answer = (3, "ERR lock-record \x1b[2J\x1b]0;t\x07 remove ~/.config/wol/power-lock.json on that node", b"", "")
        self.states = [True]
        status, out, err = self.run_cli(["shutdown", "mini"], ["y"], secrets=[MAC_PASSWORD])
        self.assertNotIn("\x1b", out + err)
        self.assertNotIn("\x07", out + err)

    def test_a_windows_node_is_never_asked_for_a_password_and_gets_no_body(self):
        self.states = [False]
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])             # (secrets=None: asking fails the test)
        self.assertEqual((status, self.sent[-1]), (wol.EXIT_OK, (NODE_WIN["ssh"], "wol/1 shutdown", b"")))
        self.assertNotIn("password", (out + err).lower())
        self.states = [True, False, False]                                      # watched going down: 5 seconds, no minute
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertEqual((status, self.sleeps[0]), (wol.EXIT_OK, 5))
        self.assertIn("pc is down (8s after it was asked).", out)
        self.assertNotIn("starts going down", out)                              # (the line about a Mac's minute)
        self.answer = (3, "ERR power-failed shutdown.exe exited 5; it did not report that the shutdown was scheduled", b"", "")
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertNotIn("counted", err)                                        # nothing is counted on a Windows node
        self.answer = (2, "ERR bad-body the request body is the password on exactly one line", b"", "")
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])             # the list says Windows, the machine is a Mac
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("if the list has the wrong OS for pc, correct it (wol edit)", err)

    def test_the_password_goes_to_ssh_on_standard_input_and_is_in_no_argument(self):
        for p in reversed(self.patches[1:]):                                    # the real ssh_transport, a stand-in for ssh
            p.stop()
        self.patches = self.patches[:1]
        with open(wol.key_path(), "w") as fh:
            fh.write("stand-in\n")
        ran = []

        class Proc:
            returncode, stderr = 0, b""

            def __init__(self, stdout):
                self.stdout = stdout

        def run_captured(argv, data=None, timeout=None, platform=None):
            ran.append((argv, data))
            return Proc(b"OK who users 0 unparsed 0 power on\n" if argv[-1] == "wol/1 who" else b"OK reboot in 1 minute\n")
        self.states = [False]
        with mock.patch.object(wol, "run_captured", run_captured):
            status, out, err = self.run_cli(["reboot", "mini"], ["y"], secrets=[MAC_PASSWORD])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertEqual([(argv[-1], data) for argv, data in ran],
                         [("wol/1 who", b""), ("wol/1 reboot", MAC_PASSWORD.encode() + b"\n")])
        for argv, data in ran:
            self.assertNotIn("MARK-7c1e", " ".join(argv))
            self.assertEqual(argv[argv.index("-i") + 1], wol.key_path())
            self.assertEqual(argv[-3:-1], ["--", NODE_MINI["ssh"]])
        self.assertNotIn(b"MARK-7c1e", self.files_under_config())

    def test_what_a_receiving_mac_really_says_is_what_the_asking_side_reads(self):
        # The transport is the receiving side's own serve (macOS, a stand-in for sudo): no answer is written by hand.
        lock = wol.power_lock_path()
        self.assertTrue(lock.startswith(_HOME["folder"] + os.sep))
        self.addCleanup(lambda: os.path.exists(lock) and os.remove(lock))
        now, sudo_calls = {"t": 5_000_000.0}, []

        def sudo(argv, env, line, timeout=None):
            sudo_calls.append((argv, line))
            return 0 if line == b"MARK-right-1\n" else 1

        def through_serve(dest, request, stdin_bytes=b"", **kw):
            self.sent.append((dest, request, stdin_bytes))
            out = io.BytesIO()
            status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, io.BytesIO(stdin_bytes), out, "x", now=NOW, os_name="macos",
                               query=lambda argv, env: (0, b"", b""), sudo=sudo, clock=lambda: now["t"])
            first, _, body = out.getvalue().partition(b"\n")
            return status, first.decode(), body, ""
        self.patches.append(mock.patch.object(wol, "ssh_transport", through_serve))
        self.patches[-1].start()
        self.states = [True]

        status, out, err = self.run_cli(["shutdown", "mini"], ["y"], secrets=["MARK-guess-1"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("mini refused: power-denied sudo exited 1; next attempt in 30 seconds", err)
        self.assertIn("or sudo there could not run the command", err)

        status, out, err = self.run_cli(["shutdown", "mini"], ["y"], secrets=["MARK-right-1"])     # too early
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("mini refused: locked 30 seconds until the next attempt", err)
        self.assertIn("the password was not tried", err)
        self.assertEqual(len(sudo_calls), 1)

        now["t"] += 30
        self.states = [True, False, False]
        status, out, err = self.run_cli(["shutdown", "mini"], ["y"], secrets=["MARK-right-1"])
        self.assertEqual((status, err), (wol.EXIT_OK, ""))
        self.assertIn("mini: shutdown in 1 minute", out)
        self.assertIn("mini is down (63s after it was asked).", out)
        self.assertEqual(sudo_calls[-1], (["/usr/bin/sudo", "-k", "-S", "-p", "", "/sbin/shutdown", "-h", "+1"],
                                          b"MARK-right-1\n"))
        self.assertFalse(os.path.exists(lock))

        set_switch(False)                                                       # turned off on the Mac: no password asked
        self.addCleanup(set_switch, True)
        status, out, err = self.run_cli(["shutdown", "mini"], ["y"])         # (secrets=None: asking fails the test)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("mini has shutdown and reboot turned off", err)
        self.assertEqual(len(sudo_calls), 2)

    def test_without_a_stand_in_the_password_is_asked_through_ask_secret(self):
        self.answer, self.states = self.MAC_OK, [False]
        out, err, asked = io.StringIO(), io.StringIO(), []
        with mock.patch.object(wol, "ask_secret", lambda prompt: asked.append(prompt) or MAC_PASSWORD):
            status = wol.main(["shutdown", "mini"], stdout=out, stderr=err, sync_fn=self.sync_fn, ask_fn=lambda p: "y",
                              check_fn=self.check_fn, sleep_fn=lambda s: None, clock=lambda: 0.0)
        self.assertEqual((status, len(asked)), (wol.EXIT_OK, 1))
        self.assertEqual(self.sent[-1][2], MAC_PASSWORD.encode() + b"\n")


class AskSecretTest(unittest.TestCase):
    def setUp(self):
        # The tests that put a stand-in in getpass's place are about what ask_secret does with what getpass does:
        # standard input looks like a terminal for them, so that on Windows the stand-in is reached at all (the
        # test run itself may have a pipe or nothing there).
        class Terminal:
            def isatty(self):
                return True
        patch = mock.patch.object(sys, "stdin", Terminal())
        patch.start()
        self.addCleanup(patch.stop)

    def test_what_getpass_returns_is_returned(self):
        import getpass
        with mock.patch.object(getpass, "getpass", lambda prompt: "typed " + prompt):
            self.assertEqual(REAL_ASK_SECRET("p: "), "typed p: ")

    def test_where_the_typing_would_be_shown_nothing_is_read(self):
        import getpass
        import warnings
        read = []

        def would_echo(prompt):                   # what getpass does without a terminal it can control: warn, then read
            warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning)
            read.append(1)
            return "shown while typed"
        with mock.patch.object(getpass, "getpass", would_echo):
            with self.assertRaises(wol.NoHiddenInput):
                REAL_ASK_SECRET("p: ")
        self.assertEqual(read, [])

    def test_the_end_of_input_and_an_interrupt_are_not_turned_into_something_else(self):
        import getpass                            # (the end of input cancels, see CommandTest; an interrupt interrupts)
        for kind in (EOFError, KeyboardInterrupt):
            def raising(prompt, kind=kind):
                raise kind()
            with mock.patch.object(getpass, "getpass", raising):
                with self.assertRaises(kind):
                    REAL_ASK_SECRET("p: ")

    def test_what_cannot_be_read_as_text_is_not_shown_in_an_error(self):
        import getpass

        def undecodable(prompt):                  # what the real one raises when the terminal sends other bytes
            raise UnicodeDecodeError("utf-8", b"MARK-typed\xe9", 10, 11, "invalid continuation byte")
        with mock.patch.object(getpass, "getpass", undecodable):
            with self.assertRaises(wol.NoHiddenInput) as caught:
                REAL_ASK_SECRET("p: ")
        self.assertEqual(str(caught.exception), "what was typed cannot be read in this terminal's character encoding")
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)                  # (its text names a byte of what was typed)

    @unittest.skipIf(os.name == "nt", "POSIX: a pseudo-terminal")
    def test_at_a_terminal_what_is_typed_is_not_shown(self):
        # A child process gets a pseudo-terminal as its controlling terminal and asks; this side types and reads
        # everything the terminal shows.
        code = ("import os, pty, select, sys, time\n"
                "try:\n    pid, fd = pty.fork()\n"
                "except OSError as exc:\n    print('no pty:', type(exc).__name__); sys.exit(0)\n"
                "if pid == 0:\n"
                "    import wol\n"
                "    typed = wol.ask_secret('Password: ')\n"
                "    os.write(1, ('child got it: %s\\n' % (typed == 'MARK-typed pass word')).encode())\n"
                "    os._exit(0)\n"
                "shown = b''\n"
                "def read_for(seconds):\n"
                "    global shown\n"
                "    end = time.time() + seconds\n"
                "    while time.time() < end:\n"
                "        if select.select([fd], [], [], 0.1)[0]:\n"
                "            try:\n                shown += os.read(fd, 1024)\n"
                "            except OSError:\n                return\n"
                "        if b'child got it' in shown and shown.endswith(b'\\n'):\n            return\n"
                "        if seconds < 10 and b'Password: ' in shown:\n            return\n"
                "read_for(5)\n"
                "os.write(fd, b'MARK-typed pass word\\n')\n"
                "read_for(15)\n"
                "os.waitpid(pid, 0)\n"
                "sys.stdout.write(shown.decode('utf-8', 'replace'))\n")
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True, timeout=60, stdin=subprocess.DEVNULL,
                              cwd=os.path.dirname(os.path.abspath(wol.__file__)))
        shown = proc.stdout.decode()
        if shown.startswith("no pty:"):
            self.skipTest("no pseudo-terminal can be made here (%s)" % shown.strip())
        self.assertIn("Password: ", shown, proc.stderr.decode())
        self.assertIn("child got it: True", shown, proc.stderr.decode())
        self.assertNotIn("MARK-typed", shown)

    def test_the_real_getpass_without_a_terminal(self):
        # A process with a pipe as standard input: on POSIX also without a controlling terminal (a new session).
        # On Windows getpass reads the console keyboard whatever standard input is, and in an ssh session without
        # a terminal that waited forever (measured on a Windows node): there the prompt must not be started at all.
        code = ("import sys, wol\n"
                "try:\n    print('got', repr(wol.ask_secret('p: ')))\n"
                "except wol.NoHiddenInput:\n    print('no hidden input')\n"
                "print('left on standard input:', repr(sys.stdin.readline()))\n")
        try:
            proc = subprocess.run([sys.executable, "-c", code], input=b"MARK-on-stdin\n", capture_output=True, timeout=20,
                                  cwd=os.path.dirname(os.path.abspath(wol.__file__)),
                                  **({} if os.name == "nt" else {"start_new_session": True}))
        except subprocess.TimeoutExpired:
            self.fail("the prompt waited although nothing can be typed here")
        self.assertEqual(proc.stdout.decode().splitlines(), ["no hidden input", "left on standard input: 'MARK-on-stdin\\n'"],
                         proc.stderr.decode())

    def test_on_windows_the_prompt_is_not_started_unless_standard_input_is_a_terminal(self):
        import getpass
        started = []

        class Stdin:
            def __init__(self, terminal):
                self.terminal = terminal

            def isatty(self):
                if isinstance(self.terminal, Exception):
                    raise self.terminal
                return self.terminal
        with mock.patch.object(getpass, "getpass", lambda prompt: started.append(prompt) or "typed"), \
                mock.patch.object(wol, "this_os", lambda *a: "windows"):
            for stdin in (Stdin(False), Stdin(ValueError("closed")), Stdin(OSError("bad handle")), None):
                with mock.patch.object(sys, "stdin", stdin):
                    with self.assertRaises(wol.NoHiddenInput) as caught:
                        REAL_ASK_SECRET("p: ")
                self.assertIn("no terminal", str(caught.exception))
            with mock.patch.object(sys, "stdin", Stdin(RuntimeError("something else"))):
                with self.assertRaises(RuntimeError):                           # (not every error means "no terminal")
                    REAL_ASK_SECRET("p: ")
            self.assertEqual(started, [])                                       # (it would wait for a keyboard that is not there)
            with mock.patch.object(sys, "stdin", Stdin(True)):
                self.assertEqual(REAL_ASK_SECRET("p: "), "typed")
        for elsewhere in ("macos", "linux"):                                    # there getpass decides (it warns)
            with mock.patch.object(getpass, "getpass", lambda prompt: "typed"), \
                    mock.patch.object(sys, "stdin", Stdin(False)), mock.patch.object(wol, "this_os", lambda *a: elsewhere):
                self.assertEqual(REAL_ASK_SECRET("p: "), "typed", elsewhere)


class WhoAnswerTest(unittest.TestCase):
    def test_exactly_the_form(self):
        self.assertEqual(wol.parse_who_answer("OK who users 0 unparsed 0 power on", b""), ([], 0, True))
        self.assertEqual(wol.parse_who_answer("OK who users 0 unparsed 0 power off", b""), ([], 0, False))
        self.assertEqual(wol.parse_who_answer("OK who users 2 unparsed 1 power on", b"user a console\nuser b.c-d other\n"),
                         ([("a", "console"), ("b.c-d", "other")], 1, True))
        for first, body in (("OK who", b""), ("OK who users 0 unparsed", b""), ("ERR who users 0 unparsed 0", b""),
                            ("OK who users 0 unparsed 0", b""),                 # the answer of the version before the switch
                            ("OK who users 0 unparsed 0 power", b""), ("OK who users 0 unparsed 0 power yes", b""),
                            ("OK who users 0 unparsed 0 power ON", b""), ("OK who users 0 unparsed 0 power on ", b""),
                            ("OK who users 0 unparsed 0 power on off", b""), ("OK who users 0 unparsed 0 power  on", b""),
                            ("OK who users 0 unparsed x power on", b""), ("OK who users x unparsed 0 power on", b""),
                            ("OK who users 1 unparsed 0 power on", b"user a console"[:-1] + b"\n"), ("OK who users 1 unparsed 0 power on", b"user a console\n\n"),
                            ("OK who users 1 unparsed 0 power on", b" user a console\n"), ("OK who users 1 unparsed 0 power on", b"user a console\r\n"),
                            ("OK who users 1 unparsed 0 power on", b"user  console\n"), ("OK who users 1 unparsed 0 power on", b"user a\tb console\n"),
                            ("OK who users 1 unparsed 0 power on", b"user " + b"n" * 65 + b" console\n"),
                            ("OK who users 1 unparsed 0 power on", b"user \xff\xfe console\n"), ("OK who users 100000 unparsed 0 power on", b"")):
            with self.assertRaises(ValueError, msg=(first, body)):
                wol.parse_who_answer(first, body)

    def test_what_serve_writes_is_what_the_asking_side_reads(self):
        for os_name, answer in (("macos", (0, WHO_MAC.encode(), b"")), ("windows", (0, QUSER_USERS.encode(), b"")),
                                ("windows", QUSER_NOBODY), ("linux", (0, WHO_LINUX.encode(), b""))):
            out = io.BytesIO()
            with mock.patch.object(wol, "_win_values", lambda: WIN_VALUES):
                wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 who"}, None, out, "x", now=NOW, os_name=os_name,
                          query=lambda argv, env: answer)
            first, _, body = out.getvalue().partition(b"\n")
            users, unparsed, takes_it = wol.parse_who_answer(first.decode(), body)
            self.assertEqual(len(users), int(first.split()[3]))
            self.assertTrue(takes_it)                                           # the module's switch is on


MAC_PASSWORD = "MARK-7c1e pass $(id);'\"\\ word"          # what the asking side's tests type for a Mac

PASSWORD = "MARK-9f3c-pass word $(id);'\"\\ x"            # a marker that must turn up nowhere but on sudo's standard input


class NoStdin:
    def read(self, *a):
        raise AssertionError("standard input must not be read")

    def fileno(self):
        raise AssertionError("standard input must not be touched")


class MacPowerTest(unittest.TestCase):
    """QA-9/QA-10 (receiving side), macOS: the request body is the password on one line and goes to sudo's standard
    input only; every attempt is written down before sudo is called; after the n-th attempt in a row the node
    refuses for min(30 * 2**(n-1), 3600) seconds, the right password included."""

    def setUp(self):
        set_switch(True)
        self.lock = wol.power_lock_path()
        self.assertTrue(self.lock.startswith(_HOME["folder"] + os.sep))
        self.clear()
        self.addCleanup(self.clear)
        self.now = 1_000_000.0
        self.status = 0                           # what sudo ends with (None: it does not end)
        self.calls = []                           # (argv, env, line, the record as it was when sudo was called)

    def clear(self):
        for path in (self.lock, self.lock + ".lock"):
            if os.path.lexists(path):
                shutil.rmtree(path) if os.path.isdir(path) and not os.path.islink(path) else os.remove(path)

    def record(self):
        if not os.path.exists(self.lock):
            return None
        with open(self.lock) as fh:
            data = json.load(fh)
        return data["tries"], data["at"]

    def put(self, tries, at=None, raw=None):
        os.makedirs(os.path.dirname(self.lock), exist_ok=True)
        with open(self.lock, "wb") as fh:
            fh.write(raw if raw is not None else json.dumps({"tries": tries, "at": self.now if at is None else at}).encode())

    def sudo(self, argv, env, line, timeout=None):
        self.calls.append((list(argv), dict(env), line, self.record()))
        return self.status

    def serve(self, request="wol/1 shutdown", body=None, os_name="macos", session=None, stdin=None):
        out = io.BytesIO()
        if stdin is None:
            stdin = io.BytesIO((PASSWORD + "\n").encode() if body is None else body)
        status = wol.serve(dict(session or {}, SSH_ORIGINAL_COMMAND=request), stdin, out,
                           os.path.join(os.sep, "nonexistent", "inventory.json"), now=NOW, os_name=os_name,
                           query=lambda argv, env: (0, b"", b""), power=lambda argv, env: self.fail("the Windows runner"),
                           sudo=self.sudo, clock=lambda: self.now)
        first, _, rest = out.getvalue().partition(b"\n")
        return status, first.decode(), rest.decode()

    def test_the_right_password_shuts_down_or_restarts_and_leaves_no_record(self):
        for request, flag in (("wol/1 shutdown", "-h"), ("wol/1 reboot", "-r")):
            self.calls.clear()
            status, first, body = self.serve(request)
            self.assertEqual((status, first, body), (wol.EXIT_OK, "OK %s in 1 minute" % request.split()[1], ""))
            argv, env, line, seen = self.calls[0]
            self.assertEqual(argv, ["/usr/bin/sudo", "-k", "-S", "-p", "", "/sbin/shutdown", flag, "+1"])
            self.assertEqual(env, {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})     # nothing of the session
            self.assertEqual(line, (PASSWORD + "\n").encode())                  # byte for byte, shell characters and all
            self.assertEqual(seen, (1, self.now))                               # written down before sudo was called
            self.assertEqual(len(self.calls), 1)
            self.assertIsNone(self.record())                                    # accepted: forgotten

    def test_the_password_is_on_sudos_standard_input_and_nowhere_else(self):
        traps = {"PATH": "/trap", "HOME": "/trap-home", "SUDO_ASKPASS": "/trap/askpass", "LC_ALL": "xx"}
        for status in (0, 1, None):
            self.clear()
            self.status = status
            with mock.patch.dict(os.environ, traps):
                code, first, body = self.serve(session=traps)
            argv, env, line, seen = self.calls[-1]
            self.assertNotIn("MARK-9f3c", " ".join(argv) + " ".join(env) + " ".join(env.values()) + first + body)
            for value in traps.values():
                self.assertNotIn(value, " ".join(argv) + " ".join(env.values()))
            for folder, _, names in os.walk(_HOME["folder"]):                   # the record and anything else written
                for name in names:
                    with open(os.path.join(folder, name), "rb") as fh:
                        self.assertNotIn(b"MARK-9f3c", fh.read(), name)
        with open(self.lock) as fh:
            self.assertEqual(sorted(json.load(fh)), ["at", "tries"])            # the record: a count and a time

    def test_a_password_that_is_not_accepted_is_counted_and_the_node_refuses_for_a_while(self):
        self.status = 1
        status, first, body = self.serve()
        self.assertEqual((status, first), (wol.EXIT_FAIL, "ERR power-denied sudo exited 1; next attempt in 30 seconds"))
        self.assertEqual((len(self.calls), self.record()), (1, (1, self.now)))  # that one sudo and no more
        self.status = 0                                                         # from here on the password would be right
        for later, left in ((0, 30), (1, 29), (29, 1), (29.5, 1)):
            self.now = 1_000_000.0 + later
            status, first, body = self.serve(stdin=NoStdin())                   # (fails the test if the body is read)
            self.assertEqual((status, first), (wol.EXIT_FAIL, "ERR locked %d seconds until the next attempt" % left))
        self.assertEqual((len(self.calls), self.record()), (1, (1, 1_000_000.0)))       # refusals are not attempts
        self.now = 1_000_030.0                                                  # the moment the wait is over
        self.assertEqual(self.serve()[1], "OK shutdown in 1 minute")
        self.assertIsNone(self.record())
        self.status = 1                                                         # after a success it starts at 30 s again
        self.assertEqual(self.serve()[1], "ERR power-denied sudo exited 1; next attempt in 30 seconds")

    def test_the_wait_doubles_up_to_an_hour(self):
        self.status = 1
        waits = {}
        for n in range(1, 11):
            status, first, body = self.serve()
            self.assertTrue(first.startswith("ERR power-denied"), first)
            waits[n] = int(first.split()[-2])
            self.assertEqual(self.record()[0], n)
            self.now += waits[n] - 1
            self.assertTrue(self.serve(stdin=NoStdin())[1].startswith("ERR locked 1 seconds"), n)      # not a second early
            self.now += 1
        self.assertEqual([waits[n] for n in (1, 2, 3, 7, 8, 9, 10)], [30, 60, 120, 1920, 3600, 3600, 3600])
        self.assertEqual(len(self.calls), 10)

    def test_after_the_hundredth_it_stays_refused_until_the_record_is_removed(self):
        self.status = 1
        self.put(98)
        self.now += 3600
        self.assertEqual(self.serve()[1], "ERR power-denied sudo exited 1; next attempt in 3600 seconds")     # the 99th
        self.now += 3600
        self.assertEqual(self.record()[0], 99)
        self.assertEqual(self.serve()[1], "ERR power-denied sudo exited 1; that was attempt 100 in a row, no more are "
                                          "taken; remove ~/.config/wol/power-lock.json on that node to reset")
        self.assertEqual(self.record()[0], 100)
        for later in (3600, 86400, 10 * 365 * 86400):
            self.now += later
            status, first, body = self.serve(stdin=NoStdin())
            self.assertEqual(status, wol.EXIT_FAIL)
            self.assertEqual(first, "ERR locked-out 100 password attempts in a row were not accepted; "
                                    "remove ~/.config/wol/power-lock.json on that node to reset")
        self.assertEqual(len(self.calls), 2)
        os.remove(self.lock)                                                    # by hand, on that node
        self.status = 0
        self.assertEqual(self.serve()[1], "OK shutdown in 1 minute")

    def test_every_way_sudo_can_end_other_than_zero_leaves_the_attempt_counted(self):
        for status, start in ((1, "ERR power-denied sudo exited 1; next attempt in 30 seconds"),
                              (2, "ERR power-denied sudo exited 2;"), (-15, "ERR power-denied sudo exited -15;"),
                              (None, "ERR power-unknown sudo had not ended after 10s; whether the shutdown is going to happen "
                                     "is not known; next attempt in 30 seconds")):
            self.clear()
            self.status = status
            code, first, body = self.serve()
            self.assertEqual(code, wol.EXIT_FAIL)
            self.assertTrue(first.startswith(start), first)
            self.assertEqual(self.record(), (1, self.now), status)
            self.assertTrue(self.serve(stdin=NoStdin())[1].startswith("ERR locked 30 "), status)

    def test_a_body_that_is_not_one_line_is_refused_and_is_not_an_attempt(self):
        for body in (b"", b"\n", b"wrong\nright\n", b"a\nb", b"pw\r\n", b"p\x00w\n", b"\npw\n", b"x" * 1025, b"x" * 1024 + b"\n",
                     b"x" * 1024):                                               # sudo takes 1023 bytes (man sudo_plugin)
            status, first, rest = self.serve(body=body)
            self.assertEqual(status, wol.EXIT_USAGE, body[:12])
            self.assertTrue(first.startswith("ERR bad-body"), first)
        self.assertEqual((self.calls, self.record()), ([], None))
        self.assertEqual(self.serve(body=b"no newline at the end")[1], "OK shutdown in 1 minute")
        self.assertEqual(self.calls[-1][2], b"no newline at the end\n")         # sudo gets a whole line
        self.assertEqual(self.serve(body=b"x" * 1023 + b"\n")[1], "OK shutdown in 1 minute")
        self.assertEqual(self.serve(body=b"x" * 1023)[1], "OK shutdown in 1 minute")
        self.assertEqual(self.calls[-1][2], b"x" * 1023 + b"\n")

    def test_the_shortest_wait_is_longer_than_sudo_is_given(self):
        # Otherwise a second attempt could be written down while the first one's sudo may still end with 0 and
        # remove the record.
        self.assertGreater(wol.lock_wait(1), wol.POWER_RUN_TIMEOUT)
        self.assertEqual([wol.lock_wait(n) for n in (1, 2, 8, 100)], [30, 60, 3600, 3600])

    def test_a_folder_that_cannot_hold_the_lock_file_means_sudo_is_not_called(self):
        with mock.patch.object(wol, "record_lock", side_effect=PermissionError("no")):
            status, first, body = self.serve()
        self.assertEqual((status, first[:16], self.calls, self.record()), (wol.EXIT_FAIL, "ERR lock-record ", [], None))
        self.assertIn("nothing was tried", first)
        if os.name != "nt":                       # for real: something that is not a file where the lock file goes
            for make in (lambda path: os.mkdir(path), lambda path: os.symlink(path + ".elsewhere", path)):
                self.clear()
                make(self.lock + ".lock")
                status, first, body = self.serve()
                self.assertEqual((status, self.calls, self.record()), (wol.EXIT_FAIL, [], None), first)
                self.assertRegex(first, r"^ERR lock-record the record of password attempts cannot be written "
                                        r"\([A-Za-z]+\); nothing was tried$")
                self.assertFalse(os.path.exists(self.lock + ".lock.elsewhere"))  # the link was not followed

    def test_a_record_that_cannot_be_written_means_sudo_is_not_called(self):
        with mock.patch.object(wol.os, "replace", side_effect=PermissionError("read-only")):
            status, first, body = self.serve()
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(first, "ERR lock-record the record of password attempts cannot be written (PermissionError); "
                                "nothing was tried")
        self.assertEqual(self.calls, [])
        self.assertEqual([n for n in os.listdir(os.path.dirname(self.lock)) if n.startswith(".power-lock-")], [])

    def test_the_switch_comes_first_whatever_the_record_says(self):
        set_switch(False)
        for raw in (None, json.dumps({"tries": 1, "at": self.now}).encode(), json.dumps({"tries": 100, "at": 0}).encode(),
                    b"not json", b""):
            self.clear()
            if raw is not None:
                self.put(0, raw=raw)
            for request in ("wol/1 shutdown", "wol/1 reboot"):
                status, first, body = self.serve(request, stdin=NoStdin())
                self.assertEqual(status, wol.EXIT_FAIL)
                self.assertTrue(first.startswith("ERR power-off "), first)
            if raw is None:
                self.assertFalse(os.path.exists(self.lock))
            else:
                with open(self.lock, "rb") as fh:
                    self.assertEqual(fh.read(), raw)                            # not read into anything, not rewritten
        self.assertEqual(self.calls, [])

    def test_the_record_does_not_touch_the_other_requests_or_other_systems(self):
        self.put(100, at=0)
        self.assertEqual(self.serve("wol/1 who")[:2], (wol.EXIT_OK, "OK who users 0 unparsed 0 power on"))
        folder = tempfile.mkdtemp()                                             # wake, pull and push with a real list
        self.addCleanup(shutil.rmtree, folder, True)
        inv_path = os.path.join(folder, "inventory.json")
        wol.save_inventory_file(inv_path, wol.validate_inventory(inventory(entry("net", "home", NET_HOME),
                                                                           entry("dev", "pc", DEV_PC)), NOW))
        with open(inv_path, "rb") as fh:
            listed = fh.read()
        woken = []
        for request, body, wanted in (("wol/1 pull", b"", "OK inventory"), ("wol/1 push", listed, "OK merged 2 entries"),
                                      ("wol/1 wake pc", b"", "OK sent pc ")):
            out = io.BytesIO()
            status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, io.BytesIO(body), out, inv_path, now=NOW, os_name="macos",
                               in_network_fn=lambda net: (True, "inside"), send_fn=lambda *a: woken.append(a),
                               sudo=self.sudo, clock=lambda: self.now)
            self.assertEqual(status, wol.EXIT_OK, out.getvalue()[:80])
            self.assertTrue(out.getvalue().decode().startswith(wanted), out.getvalue()[:80])
        self.assertEqual(len(woken), 1)
        ran = []
        out = io.BytesIO()
        with mock.patch.object(wol, "_win_values", lambda: WIN_VALUES):
            wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 shutdown"}, NoStdin(), out, "x", now=NOW, os_name="windows",
                      power=lambda argv, env: ran.append(argv) or 0, sudo=self.sudo, clock=lambda: self.now)
        self.assertTrue(out.getvalue().startswith(b"OK shutdown in 5 seconds"))  # Windows: no password, no record
        self.assertEqual(self.serve("wol/1 reboot", os_name="linux", stdin=NoStdin())[1][:15], "ERR unsupported")
        self.assertEqual((len(ran), self.calls, self.record()), (1, [], (100, 0)))

    def test_the_record_is_in_the_accounts_home_whatever_the_environment_says(self):
        self.status = 1
        traps = {"HOME": os.path.join(_HOME["folder"], "trap-home"), "WOL_CONFIG_DIR": os.path.join(_HOME["folder"], "trap-conf")}
        with mock.patch.dict(os.environ, traps):
            self.serve(session=traps)
        self.assertEqual(self.lock, os.path.join(_HOME["folder"], ".config", "wol", "power-lock.json"))
        self.assertEqual(self.record()[0], 1)
        for trap in traps.values():
            self.assertFalse(os.path.exists(trap))

    def test_what_turning_the_switch_on_says_depends_on_the_system(self):
        set_switch(False)
        for os_name, words in (("macos", "by sending this account's password (the account has to be an administrator), and can try passwords "
                                         "(each attempt is followed by a growing wait)"),
                               ("windows", "Windows asks for no password"),
                               ("linux", "does not shut down or restart a Linux node")):
            set_switch(False)
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(wol, "this_os", lambda *a: os_name):
                status = wol.main(["setup", "power", "on"], stdout=out, stderr=err, sync_fn=lambda: self.fail("synced"))
            self.assertEqual(status, wol.EXIT_OK, err.getvalue())
            self.assertIn(words, out.getvalue())


class SudoRunnerTest(unittest.TestCase):
    """run_sudo with a stand-in program (never sudo itself): the line reaches the program's standard input, the
    program gets only the environment passed, and a program that does not end is left alone."""

    def env(self):
        keep = ("SystemRoot", "SYSTEMROOT", "PATH") if os.name == "nt" else ()
        return dict({k: os.environ[k] for k in keep if k in os.environ}, WOL_TEST_MARK="given")

    def test_the_line_goes_in_on_standard_input_and_the_exit_status_comes_back(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        seen = os.path.join(folder, "seen")
        code = ("import os, sys; data = sys.stdin.buffer.read(); "
                "open(sys.argv[1], 'wb').write(data + b'|' + os.environ.get('WOL_TEST_MARK', '').encode() + b'|' + "
                "os.environ.get('WOL_TEST_TRAP', '-').encode() + b'|' + ' '.join(sys.argv[2:]).encode()); sys.exit(7)")
        with mock.patch.dict(os.environ, {"WOL_TEST_TRAP": "inherited"}):
            status = REAL_RUN_SUDO([sys.executable, "-c", code, seen, "-k"], self.env(), b"the line\n")
        self.assertEqual(status, 7)
        with open(seen, "rb") as fh:
            self.assertEqual(fh.read(), b"the line\n|given|-|-k")              # the line on stdin; not in argv or env

    def test_what_the_program_writes_goes_nowhere(self):
        # sudo's own words ("Sorry, try again.") and what shutdown prints must not land in serve's answer, which is
        # this process's standard output.
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        caught = [os.open(os.path.join(folder, name), os.O_CREAT | os.O_RDWR) for name in ("out", "err")]
        sys.stdout.flush()
        sys.stderr.flush()
        saved = [os.dup(1), os.dup(2)]
        os.dup2(caught[0], 1)
        os.dup2(caught[1], 2)
        try:
            code = "import sys; sys.stdout.write('PROGRAM-OUTPUT'); sys.stderr.write('PROGRAM-ERROR')"
            status = REAL_RUN_SUDO([sys.executable, "-c", code], self.env(), b"x\n")
        finally:
            os.dup2(saved[0], 1)
            os.dup2(saved[1], 2)
            for fd in saved + caught:
                os.close(fd)
        self.assertEqual(status, 0)
        for name in ("out", "err"):                                             # (this process's own warnings may land there)
            with open(os.path.join(folder, name), "rb") as fh:
                self.assertNotIn(b"PROGRAM-", fh.read(), name)

    def test_a_program_that_does_not_end_gives_none_and_one_that_cannot_start_is_an_error(self):
        started = []
        real_popen = subprocess.Popen

        def popen(*args, **kwargs):
            started.append(real_popen(*args, **kwargs))
            return started[-1]
        with mock.patch.object(wol.subprocess, "Popen", popen):
            self.assertIsNone(REAL_RUN_SUDO([sys.executable, "-c", "import time; time.sleep(30)"], self.env(), b"x\n", timeout=0.3))
        time.sleep(0.5)
        self.assertIsNone(started[0].poll())                                    # left alone: it may already have done it
        started[0].kill()                                                       # (the test's own tidying up)
        started[0].wait(10)
        with self.assertRaises(wol.RequestError) as caught:
            REAL_RUN_SUDO([os.path.join(os.sep, "nonexistent", "sudo")], {}, b"x\n")
        self.assertEqual(caught.exception.code, "power-failed")
        self.assertNotIn("x", str(caught.exception).replace("exec", "").replace("nonexistent", ""))


class SwitchTest(unittest.TestCase):
    """QA-13: shutdown and reboot are answered only by a node on which they were turned on (`wol setup power on`)."""

    def setUp(self):
        self.addCleanup(set_switch, True)                                       # as the rest of the module expects it
        self.path = set_switch(False)
        self.ran = []

    def serve(self, request, os_name="windows", session=None):
        out = io.BytesIO()

        class NoStdin:
            def read(self, *a):
                raise AssertionError("standard input must not be read")

            def fileno(self):
                raise AssertionError("standard input must not be touched")
        with mock.patch.object(wol, "_win_values", lambda: WIN_VALUES):
            status = wol.serve(dict(session or {}, SSH_ORIGINAL_COMMAND=request), NoStdin(), out,
                               os.path.join(os.sep, "nonexistent", "inventory.json"), now=NOW, os_name=os_name,
                               query=lambda argv, env: QUSER_NOBODY if os_name == "windows" else (0, b"", b""),
                               power=lambda argv, env: self.ran.append(argv) or 0)
        first, _, body = out.getvalue().partition(b"\n")
        return status, first.decode(), body.decode()

    def setup_power(self, *words):
        if wol.account_home():                                                  # (one test makes it unknown on purpose)
            safe_switch_path()
        self.assertTrue(wol.config_dir().startswith(_HOME["folder"]), wol.config_dir())
        out, err = io.StringIO(), io.StringIO()
        status = wol.main(["setup", "power"] + list(words), stdout=out, stderr=err, sync_fn=lambda: self.fail("synced"))
        return status, out.getvalue(), err.getvalue()

    def test_off_means_nothing_is_run_and_nothing_is_read_on_any_os(self):
        for os_name in ("windows", "macos", "linux"):
            for request in ("wol/1 shutdown", "wol/1 reboot"):
                status, first, body = self.serve(request, os_name)              # (NoStdin fails the test if it is read)
                self.assertEqual((status, body), (wol.EXIT_FAIL, ""))
                self.assertEqual(first, "ERR power-off shutdown and reboot are turned off on this node "
                                        "(on that node: wol setup power on)")
                self.assertFalse(first.startswith(("ERR unsupported", "ERR bad-request")))
            status, first, body = self.serve("wol/1 who", os_name)              # who is answered all the same
            self.assertEqual((status, first), (wol.EXIT_OK, "OK who users 0 unparsed 0 power off"))
        self.assertEqual(self.ran, [])

    def test_on_means_what_it_meant_before(self):
        set_switch(True)
        self.assertEqual(self.serve("wol/1 shutdown")[:2], (wol.EXIT_OK, "OK shutdown in 5 seconds"))
        self.assertEqual(len(self.ran), 1)
        self.assertEqual(self.serve("wol/1 who")[1], "OK who users 0 unparsed 0 power on")
        self.assertTrue(self.serve("wol/1 reboot", "linux")[1].startswith("ERR unsupported"))
        self.assertEqual(len(self.ran), 1)

    def test_the_command_and_serve_mean_the_same_file_whatever_the_environment_says(self):
        traps = {"WOL_CONFIG_DIR": os.path.join(_HOME["folder"], "trap-config"), "HOME": os.path.join(_HOME["folder"], "trap-home"),
                 "USERPROFILE": os.path.join(_HOME["folder"], "trap-profile"), "HOMEDRIVE": "T:", "HOMEPATH": "\\trap"}
        with mock.patch.dict(os.environ, traps), mock.patch.object(wol, "this_os", return_value="windows"):
            status, out, err = self.setup_power("on")
            self.assertEqual((status, err), (wol.EXIT_OK, ""))
            self.assertIn("shutdown and reboot requests: on (this account's switch: %s)" % self.path, out)
            self.assertIn("can now shut this machine down or restart it", out)  # what turning it on means
            self.assertEqual(self.serve("wol/1 who", session=traps)[1], "OK who users 0 unparsed 0 power on")
            self.assertEqual(self.serve("wol/1 shutdown", session=traps)[1], "OK shutdown in 5 seconds")
            made = os.lstat(self.path)
            self.assertIn("already on", self.setup_power("on")[1])
            again = os.lstat(self.path)
            self.assertEqual((again.st_ino, again.st_mtime_ns), (made.st_ino, made.st_mtime_ns))   # left as it was
            self.assertEqual(self.setup_power()[1], "shutdown and reboot requests: on (this account's switch: %s)\n" % self.path)
            status, out, err = self.setup_power("off")
            self.assertEqual((status, out), (wol.EXIT_OK, "shutdown and reboot requests: off (this account's switch: %s)\n" % self.path))
            self.assertTrue(self.serve("wol/1 shutdown", session=traps)[1].startswith("ERR power-off"))
            self.assertEqual(self.serve("wol/1 who", session=traps)[1], "OK who users 0 unparsed 0 power off")
            self.assertIn("; already)", self.setup_power("off")[1])
            self.assertEqual(self.setup_power()[1], "shutdown and reboot requests: off (this account's switch: %s)\n" % self.path)
        self.assertEqual(os.path.dirname(self.path), os.path.join(_HOME["folder"], ".config", "wol"))
        for trap in ("trap-config", "trap-home", "trap-profile"):
            self.assertFalse(os.path.exists(os.path.join(_HOME["folder"], trap)), trap)     # nothing was put where they point
        self.assertEqual(len(self.ran), 1)

    def test_usage(self):
        for words in (["on", "off"], ["yes"], ["ON"], ["--on"], ["on", "now"], [""]):
            status, out, err = self.setup_power(*words)
            self.assertEqual((status, out), (wol.EXIT_USAGE, ""), words)
        self.assertFalse(os.path.lexists(self.path))

    def odd_things(self):
        def link():
            target = os.path.join(_HOME["folder"], "real-file")
            with open(target, "w") as fh:
                fh.write("on\n")
            os.symlink(target, self.path)

        def folder():
            os.makedirs(self.path)

        def fifo():
            os.mkfifo(self.path)
        return [("a folder", folder)] + ([("a symbolic link", link), ("a fifo", fifo)] if os.name == "posix" else [])

    def test_something_else_in_its_place_is_off_and_is_left_alone(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        for what, make in self.odd_things():
            set_switch(False)
            make()
            before = os.lstat(self.path)
            self.assertTrue(self.serve("wol/1 shutdown")[1].startswith("ERR power-off"), what)
            self.assertEqual(self.serve("wol/1 who")[1], "OK who users 0 unparsed 0 power off", what)
            status, out, err = self.setup_power()
            self.assertEqual(status, wol.EXIT_OK)
            self.assertIn("shutdown and reboot requests: off (this account's switch: %s; " % self.path, out)
            self.assertIn("is not a plain file", out)
            status, out, err = self.setup_power("on")
            self.assertEqual((status, out), (wol.EXIT_FAIL, ""), what)          # not overwritten, not called on
            self.assertIn("stay off", err)
            status, out, err = self.setup_power("off")
            self.assertEqual(status, wol.EXIT_OK)
            self.assertIn("off as far as wol goes", out)
            self.assertIn("by hand", out)
            after = os.lstat(self.path)
            self.assertEqual((after.st_mode, after.st_ino), (before.st_mode, before.st_ino), what)      # still that thing
        self.assertEqual(self.ran, [])

    def test_a_look_that_fails_is_off(self):
        set_switch(True)
        with mock.patch.object(wol.os, "lstat", side_effect=PermissionError("no")):
            self.assertTrue(self.serve("wol/1 shutdown")[1].startswith("ERR power-off"))
            self.assertEqual(self.serve("wol/1 who")[1], "OK who users 0 unparsed 0 power off")
            self.assertIn("cannot be looked at", self.setup_power()[1])
            for word in ("on", "off"):                                          # what is there is not known: neither is claimed
                status, out, err = self.setup_power(word)
                self.assertEqual((status, out), (wol.EXIT_FAIL, ""), word)
                self.assertIn("cannot tell whether shutdown and reboot are on", err)
                self.assertNotIn("clear that away", out + err)
        self.assertTrue(os.path.isfile(self.path))                              # ... and the file was not touched
        with mock.patch.object(wol, "account_home", lambda: ""):                 # the home folder cannot be told
            self.assertTrue(self.serve("wol/1 reboot")[1].startswith("ERR power-off"))
            self.assertIn("off (no switch: the home folder of this account could not be found)", self.setup_power()[1])
            for word in ("on", "off"):
                status, out, err = self.setup_power(word)
                self.assertEqual((status, out), (wol.EXIT_FAIL, ""), word)
                self.assertIn("home folder of this account could not be found", err)
                self.assertNotIn("clear that away", err)
        self.assertEqual(self.ran, [])

    def test_the_switch_is_the_accounts_own_and_the_command_says_whose_it_looked_at(self):
        first = _HOME["folder"]
        other = os.path.join(first, "another-account")                          # another account's home
        os.makedirs(other)
        self.assertEqual(self.setup_power("on")[0], wol.EXIT_OK)                # the account that serves turns it on
        with mock.patch.object(wol, "account_home", lambda: other):
            path = os.path.join(other, ".config", "wol", "power")
            status, out, err = self.setup_power()
            self.assertEqual(out, "shutdown and reboot requests: off (this account's switch: %s)\n" % path)
            status, out, err = self.setup_power("off")                          # (e.g. run with sudo, or as another administrator)
            self.assertEqual(status, wol.EXIT_OK)
            self.assertIn(path, out)                                            # it says which switch it means: not the first one
            self.assertNotIn(self.path, out)
        self.assertEqual(self.serve("wol/1 shutdown")[1], "OK shutdown in 5 seconds")       # the first account still takes it

    @unittest.skipUnless(os.name == "posix", "root is a POSIX account")
    def test_run_as_root_it_says_that_this_is_roots_switch(self):
        with mock.patch.object(wol.os, "getuid", lambda: 0):
            for words in ([], ["on"], ["off"]):
                status, out, err = self.setup_power(*words)
                self.assertIn("this is the switch of root", err)
                self.assertIn("without sudo", err)
        self.assertNotIn("switch of root", self.setup_power()[2])

    def test_the_wol_key_cannot_turn_it_on(self):
        for request in ("wol setup power on", "setup power on", "wol/1 power on", "wol/1 power", "wol/1 setup power on",
                        "wol/1 shutdown on", "wol/1 who power on", "power on"):
            status, first, body = self.serve(request)
            self.assertEqual(status, wol.EXIT_USAGE, request)
            self.assertTrue(first.startswith("ERR bad-request"), first)
        self.assertFalse(os.path.lexists(self.path))
        self.assertEqual(self.ran, [])

    def test_the_other_requests_do_not_look_at_it(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        inv = os.path.join(tmp, "inventory.json")
        wol.save_inventory_file(inv, wol.validate_inventory(inventory(entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC)), NOW))
        sent = []
        with open(inv, "rb") as fh:
            body = fh.read()
        for request in ("wol/1 wake pc", "wol/1 pull", "wol/1 push"):
            out = io.BytesIO()
            with mock.patch.object(wol, "power_enabled", side_effect=AssertionError("looked at the switch")), \
                    mock.patch.object(wol, "power_look", side_effect=AssertionError("looked at the switch")):
                status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, io.BytesIO(body), out, inv,
                                   in_network_fn=lambda net: (True, ""), send_fn=lambda *a: sent.append(a), now=NOW)
            self.assertEqual(status, wol.EXIT_OK, out.getvalue())               # with the switch off (setUp) all three work
        self.assertEqual(len(sent), 1)

    def test_the_real_home_is_asked_of_the_system_not_of_the_environment(self):
        _HOME["patch"].stop()                                                   # the real function, read only
        try:
            real = wol.account_home()
            with mock.patch.dict(os.environ, {"HOME": "/trap-home", "USERPROFILE": "T:\\trap", "HOMEDRIVE": "T:",
                                              "HOMEPATH": "\\trap", "WOL_CONFIG_DIR": "/trap-config"}):
                self.assertEqual(wol.account_home(), real)
                self.assertNotIn("trap", wol.power_flag_path())
            self.assertTrue(real and os.path.isdir(real))
        finally:
            _HOME["patch"].start()


if __name__ == "__main__":
    unittest.main()
