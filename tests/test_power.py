"""QA-9 and QA-10. (What macOS and Linux do with the sudo rule of wol setup
power on, on both sides: tests/test_sudoers_power.py.)

QA-13: shutdown and reboot are answered only by a node on which they were
turned on by a command run as that node's own account (`wol setup power on`).

QA-9: the requests who, shutdown and reboot on the node that receives them.
Every program serve starts for these three is started by its absolute path
with an environment made by serve (nothing from the session; wake's lookup
of the gateway with arp or ip is older and not part of this); who answers with names
and kinds of session (and whether the node takes shutdown and reboot); "nobody is logged in" is said only when the
program said so in the known form; Windows shuts down or restarts without a
password.

QA-10: `wol shutdown|reboot <name>` on the node that asks. Only a machine
that is both a node and a device, never this node; who is logged in is shown
first and nothing goes on without that answer; then Y/n (an empty answer
is yes); with anyone listed there the name has to be typed as well; no
request has a body (the sync of the list at the start of every command is
not part of this); then it waits until the machine is down (and, for reboot,
up again)."""

import contextlib
import io
import threading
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


def _no_real_sudo(*a, **kw):
    raise AssertionError("a test reached the real sudo: %r" % (a[:1],))



def setUpModule():
    _HOME["folder"] = tempfile.mkdtemp()
    _HOME["patch"] = mock.patch.object(wol, "account_home", lambda: _HOME["folder"])
    # ... and every other way a changed wol.py might look for a home lands in the temporary folder too.
    _HOME["env"] = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": os.path.join(_HOME["folder"], "env-config"),
                                                "HOME": os.path.join(_HOME["folder"], "env-home"),
                                                "USERPROFILE": os.path.join(_HOME["folder"], "env-profile")})
    _HOME["env"].start()
    _HOME["patch"].start()
    _HOME["sudo"] = [mock.patch.object(wol, name, _no_real_sudo)              # no test may reach the real sudo
                     for name in ("run_sudo_power", "run_on_terminal", "sudo_rules")]
    for p in _HOME["sudo"]:
        p.start()
    set_switch(True)


def tearDownModule():
    for p in _HOME["sudo"]:
        p.stop()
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
        if isinstance(self.power_answer, list):   # one answer per run, in order
            return self.power_answer.pop(0)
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
            self.assertEqual(first, "OK %s in 1 minute" % request.split()[1])
            which, argv, env = self.calls[0]
            self.assertEqual(len(self.calls), 1)
            self.assertEqual((which, argv[:4]), ("power", ["C:\\Windows\\System32\\shutdown.exe", flag, "/t", "60"]))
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

    def test_windows_cancel(self):
        abort = ["C:\\Windows\\System32\\shutdown.exe", "/a"]
        for answer, first in ((0, "OK cancelled the scheduled shutdown or restart"),
                              (1116, "OK nothing was scheduled")):              # 1116: nothing was scheduled (measured)
            self.calls.clear()
            self.power_answer = answer
            self.assertEqual(self.serve("wol/1 cancel", "windows")[:2], (wol.EXIT_OK, first))
            self.assertEqual([argv for _, argv, _ in self.calls], [abort])
        self.power_answer = 5
        status, first, _ = self.serve("wol/1 cancel", "windows")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(first.startswith("ERR power-failed shutdown.exe /a exited 5"), first)

    def test_windows_now_only_while_one_is_scheduled(self):
        program = "C:\\Windows\\System32\\shutdown.exe"
        for request, flag in (("wol/1 shutdown-now", "/s"), ("wol/1 reboot-now", "/r")):
            self.calls.clear()
            self.power_answer = [0, 0]                # /a: there was one; then the same with no delay
            status, first, _ = self.serve(request, "windows")
            self.assertEqual((status, first), (wol.EXIT_OK, "OK %s now" % request.split()[1][:-4]))
            self.assertEqual([argv[:4] for _, argv, _ in self.calls], [[program, "/a"], [program, flag, "/t", "0"]])
        self.calls.clear()
        self.power_answer = [1116]                    # nothing scheduled: nothing happens at once
        status, first, _ = self.serve("wol/1 shutdown-now", "windows")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(first.startswith("ERR nothing-pending no shutdown or restart is scheduled here"), first)
        self.assertEqual([argv for _, argv, _ in self.calls], [[program, "/a"]])

    def test_now_and_cancel_when_turned_off(self):
        set_switch(False)
        try:
            for request in ("wol/1 shutdown-now", "wol/1 reboot-now", "wol/1 cancel"):
                status, first, _ = self.serve(request, "windows")
                self.assertTrue(first.startswith("ERR power-off"), (request, first))
            self.assertEqual(self.calls, [])
        finally:
            set_switch(True)


class HeldProcessTest(unittest.TestCase):
    """SshHold with a real process standing in for ssh and the node: the pipes stay open for the minute."""

    NODE = ("import sys\n"
            "sys.stdout.write(%r); sys.stdout.flush()\n"
            "line = sys.stdin.readline().strip()\n"
            "answer = %r.get(line)\n"
            "if answer: sys.stdout.write(answer + '\\n'); sys.stdout.flush()\n"
            "sys.exit(%d)\n")

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.key = os.path.join(self.tmp, "key")
        open(self.key, "w").close()

    def held(self, first, answers=None, code=0):
        script = self.NODE % (first, answers or {}, code)
        return wol.SshHold("user@192.0.2.6", "wol/1 reboot hold", key=self.key,
                           spawn=lambda argv: wol._spawn_piped([sys.executable, "-c", script]))

    def test_the_answer_then_the_choice_on_the_same_connection(self):
        held = self.held("OK reboot in 1 minute\n", {"now": "OK reboot now", "cancel": "OK cancelled it"})
        self.assertEqual(held.answer, (wol.EXIT_OK, "OK reboot in 1 minute", b"", ""))
        self.assertEqual(held.transport("user@192.0.2.6", "wol/1 reboot-now")[:2], (wol.EXIT_OK, "OK reboot now"))
        held.close()
        held = self.held("OK reboot in 1 minute\n", {"cancel": "OK cancelled it"})
        self.assertEqual(held.transport("user@192.0.2.6", "wol/1 cancel")[:2], (wol.EXIT_OK, "OK cancelled it"))
        held = self.held("OK reboot in 1 minute\n", {"cancel": "ERR no-sudo-rule x"})
        self.assertEqual(held.transport("user@192.0.2.6", "wol/1 cancel")[:2], (wol.EXIT_FAIL, "ERR no-sudo-rule x"))

    def test_a_refusal_ends_it_with_the_exit_status(self):
        held = self.held("ERR power-off shutdown and reboot are turned off\n", code=3)
        self.assertEqual(held.answer[:2], (3, "ERR power-off shutdown and reboot are turned off"))

    def test_no_answer_to_now_is_not_a_new_connection(self):
        held = self.held("OK reboot in 1 minute\n")                             # it reads the line and ends: gone down
        with mock.patch.object(wol, "ssh_transport", lambda *a: self.fail("a new connection")):
            self.assertEqual(held.transport("user@192.0.2.6", "wol/1 reboot-now")[0], 255)

    def test_a_cancel_after_the_connection_ended_goes_as_a_request_of_its_own(self):
        held = self.held("OK reboot in 1 minute\n", code=0)
        held.stdin.write(b"x\n")                                                # the stand-in ends after one line
        held.stdin.flush()
        held.proc.wait(10)
        sent = []
        with mock.patch.object(wol, "ssh_transport", lambda dest, request: sent.append(request) or (0, "OK x", b"", "")):
            self.assertEqual(held.transport("user@192.0.2.6", "wol/1 cancel")[:2], (0, "OK x"))
        self.assertEqual(sent, ["wol/1 cancel"])

    @unittest.skipUnless(os.name == "posix", "process groups and SIGINT")
    def test_ctrl_c_at_the_terminal_does_not_end_the_held_connection(self):
        # Ctrl-C at a terminal goes to its whole foreground process group: ssh must not be in it, or the held
        # connection ends before "cancel" can go on it.
        # (Not sent here: a SIGINT to this group would reach whatever ran the tests too.)
        held = self.held("OK reboot in 1 minute\n", {"cancel": "OK cancelled it"})
        self.assertNotEqual(os.getpgid(held.proc.pid), os.getpgid(0))           # outside the group Ctrl-C goes to
        with mock.patch.object(wol, "ssh_transport", lambda *a: self.fail("a new connection")):
            self.assertEqual(held.transport("user@192.0.2.6", "wol/1 cancel")[:2], (wol.EXIT_OK, "OK cancelled it"))

    def test_without_the_key_nothing_is_started(self):
        held = wol.SshHold("user@192.0.2.6", "wol/1 reboot hold", key=os.path.join(self.tmp, "none"),
                           spawn=lambda argv: self.fail("started"))
        self.assertEqual(held.answer[0], 255)
        held.close()


class HeldRequestFormTest(unittest.TestCase):
    def test_hold_only_on_shutdown_reboot_and_boot(self):
        self.assertEqual(wol.parse_request_full("wol/1 reboot hold"), ("reboot", None, True))
        self.assertEqual(wol.parse_request_full("wol/1 boot pc hold"), ("boot", "pc", True))
        self.assertEqual(wol.parse_request_full("wol/1 boot hold"), ("boot", "hold", False))     # the device hold
        self.assertEqual(wol.parse_request_full("wol/1 boot hold hold"), ("boot", "hold", True))
        self.assertEqual(wol.format_request("boot", "hold", hold=True), "wol/1 boot hold hold")
        self.assertEqual(wol.parse_request("wol/1 shutdown hold"), ("shutdown", None))
        for text in ("wol/1 who hold", "wol/1 wake pc hold", "wol/1 cancel hold", "wol/1 reboot-now hold",
                     "wol/1 reboot hold hold", "wol/1 reboot  hold"):
            with self.assertRaises(wol.RequestError, msg=text):
                wol.parse_request_full(text)

    def test_the_node_reads_one_line_after_its_answer(self):
        set_switch(True)
        for body, lines in ((b"", 1), (b"other\n", 1), (b"now", 1), (b"cancel\n", 2), (b"now\n", 2)):
            out, ran = io.BytesIO(), []
            with mock.patch.object(wol, "_win_values", lambda: WIN_VALUES):
                status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 shutdown hold"}, io.BytesIO(body), out, "x", now=NOW,
                                   os_name="windows", power=lambda argv, env: ran.append(argv[1:4]) or 0)
            self.assertEqual(status, wol.EXIT_OK, body)
            got = out.getvalue().decode().splitlines()
            self.assertEqual(len(got), lines, (body, got))
            self.assertEqual(got[0], "OK shutdown in 1 minute")
            self.assertEqual(ran[0], ["/s", "/t", "60"])
            if body == b"cancel\n":
                self.assertEqual(ran[1:], [["/a"]])
            if body == b"now\n":
                self.assertEqual(ran[1:], [["/a"], ["/s", "/t", "0"]])

    def test_a_held_request_reads_no_password_first(self):
        # The old check (a body means an older wol sending a password) is for the plain request; a held one reads
        # nothing before its answer.
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 reboot hold"}, io.BytesIO(b"MARK-password\n"), out, "x",
                           now=NOW, os_name="macos", sudo=lambda argv, env: (0, b""), query=lambda argv, env: (1, b"", b""))
        self.assertEqual(out.getvalue().decode().splitlines(), ["OK reboot in 1 minute"])     # MARK... is not a word
        self.assertEqual(status, wol.EXIT_OK)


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


class FakeWindow:
    """The minute after the answer: what the person did within it."""

    def __init__(self, choice, interactive=True):
        self.choice, self.interactive, self.calls = choice, interactive, []

    def __call__(self, seconds, what):
        self.calls.append((seconds, what))
        return self.choice


@unittest.skipUnless(os.name == "posix", "reads the keyboard with select on a pipe")
class WindowTest(unittest.TestCase):
    """The countdown itself: Enter, Ctrl-C, the minute running out."""

    def window(self, typed=None, interrupt_after=None):
        read_end, write_end = os.pipe()
        self.addCleanup(os.close, write_end)
        stdin = os.fdopen(read_end, "r")
        self.addCleanup(stdin.close)
        if typed is not None:
            os.write(write_end, typed)
        t = {"now": 0.0, "calls": 0}

        def clock():
            t["calls"] += 1
            if interrupt_after is not None and t["calls"] == interrupt_after + 1:
                raise KeyboardInterrupt                                         # once; then the minute runs out
            t["now"] += 100 if interrupt_after is not None and t["calls"] > interrupt_after else 0.5
            return t["now"]
        out = io.StringIO()
        return wol.Window(True, out, clock=clock, stdin=stdin), out

    def test_enter_ctrl_c_and_the_end_of_the_minute(self):
        window, out = self.window(b"\n")
        self.assertEqual(window(60, "Shutdown of pc"), "now")
        self.assertIn("Shutdown of pc in 60s. Press Enter to do it now, Ctrl-C to cancel it.", out.getvalue())
        window, _ = self.window(interrupt_after=3)
        self.assertEqual(window(60, "Shutdown of pc"), "cancel")
        window, out = self.window()
        self.assertEqual(window(2, "Shutdown of pc"), "elapsed")               # select waits for real: 2 x up to 1s

    def test_what_was_typed_before_the_countdown_is_thrown_away(self):
        import termios
        window, _ = self.window(b"\n")
        flushed = []
        with mock.patch.object(termios, "tcflush", lambda fd, which: flushed.append(which)):
            window(2, "Shutdown of pc")
        self.assertEqual(flushed, [termios.TCIFLUSH])

    def test_without_a_terminal_it_only_sleeps(self):
        slept = []
        self.assertEqual(wol.Window(False, io.StringIO(), slept.append)(60, "x"), "elapsed")
        self.assertEqual(slept, [60])


class CommandTest(unittest.TestCase):
    """`wol shutdown|reboot <name>` through main(), with a stand-in for the wol-key connection."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.patches = [mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp}),
                        mock.patch.object(wol, "ssh_transport", self.transport)]
        for p in self.patches:
            p.start()
        plain = mock.patch.object(wol, "ssh_hold", None)                       # one request each (HeldTest: held)
        plain.start()
        self.addCleanup(plain.stop)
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
        self.environments = []
        self.who = (0, "OK who users 0 unparsed 0 power on", b"", "")
        self.answer = None                        # what the node says to shutdown / reboot (default: OK)
        self.states = []                          # what the check says, call by call; the last one repeats
        self.transport_answers = {}               # answers to particular requests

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
        if request in self.transport_answers:
            return self.transport_answers[request]
        if request == "wol/1 cancel":
            return 0, "OK cancelled the scheduled shutdown or restart", b"", ""
        return self.answer or (0, "OK %s in 1 minute" % request.split()[1], b"", "")

    def check_fn(self, check):
        self.events.append("check")
        return self.states.pop(0) if len(self.states) > 1 else self.states[0]

    def sync_fn(self):
        self.events.append("sync")
        return []

    def run_cli(self, argv, answers=(), wait_seconds=30, window=None):
        answers = list(answers)
        out, err = io.StringIO(), io.StringIO()
        t = {"now": 0.0}
        self.sleeps = []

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
                              sleep_fn=sleep, clock=lambda: t["now"], window_fn=window,
                              wait_seconds=wait_seconds, wake_fn=lambda *a: self.fail("woke something"))
        self.left = answers
        self.assertEqual([body for dest, request, body in self.sent if body], [])      # no request carries a body
        self.assertNotIn("password", "".join(self.prompts).lower())                    # nobody is asked for one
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

    def test_a_mac_or_linux_node_is_asked_like_any_other_and_goes_down_a_minute_later(self):
        for name in ("mini", "tux"):
            for op in ("shutdown", "reboot"):
                self.sent.clear()
                self.answer = (0, "OK %s in 1 minute" % op, b"", "")
                self.states = [True, False, False, True] if op == "reboot" else [True, False, False]
                status, out, err = self.run_cli([op, name], ["y"])               # (run_cli: no body, no password)
                self.assertEqual((status, err), (wol.EXIT_OK, ""), name)
                self.assertEqual(self.requests(), ["wol/1 who", "wol/1 " + op])
                self.assertEqual(self.sleeps[0], 60)                            # nothing is looked at within the minute
                self.assertIn("(%s starts going down 60 seconds from now)" % name, out)
                self.assertIn("%s: %s in 1 minute" % (name, op), out)

    def test_within_the_minute_ctrl_c_cancels_it(self):
        for name in ("pc", "tux"):
            self.sent.clear()
            self.states = [True]
            window = FakeWindow("cancel")
            self.answer = None
            status, out, err = self.run_cli(["shutdown", name], ["y"], window=window)
            self.assertEqual((status, err), (wol.EXIT_OK, ""), name)
            self.assertEqual(self.requests(), ["wol/1 who", "wol/1 shutdown", "wol/1 cancel"])
            self.assertEqual(window.calls, [(60, "Shutdown of %s" % name)])
            self.assertIn("%s: cancelled the scheduled shutdown or restart" % name, out)
            self.assertNotIn("Waiting", out)

    def test_a_cancel_that_does_not_work_says_so(self):
        answers = {"wol/1 cancel": (3, "ERR no-sudo-rule sudo would need a password for it here", b"", "")}
        self.transport_answers = answers
        self.states = [True]
        status, _, err = self.run_cli(["reboot", "mini"], ["y"], window=FakeWindow("cancel"))
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("mini refused: no-sudo-rule", err)
        self.assertIn("run there: wol setup power on", err)
        self.assertIn("may still happen", err)

    def test_within_the_minute_enter_does_it_at_once(self):
        self.states = [True, False, False]
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"], window=FakeWindow("now"))
        self.assertEqual((status, err), (wol.EXIT_OK, ""))
        self.assertEqual(self.requests(), ["wol/1 who", "wol/1 shutdown", "wol/1 shutdown-now"])
        self.assertIn("pc is down", out)
        self.assertEqual(self.sleeps, [3])                                      # no minute: watched at once
        self.transport_answers = {"wol/1 reboot-now": (255, "", b"", "Connection closed by remote host")}
        self.sent.clear()
        self.states = [True, False, False, True]
        status, out, err = self.run_cli(["reboot", "tux"], ["y"], window=FakeWindow("now"))
        self.assertEqual((status, err), (wol.EXIT_OK, ""))                      # it went down before it could answer
        self.assertIn("(no answer from tux: it may be going down now)", out)
        self.transport_answers = {"wol/1 shutdown-now": (3, "ERR nothing-pending no shutdown or restart is scheduled "
                                                            "here, so nothing was done at once", b"", "")}
        self.sent.clear()
        self.states = [True]
        status, _, err = self.run_cli(["shutdown", "pc"], ["y"], window=FakeWindow("now"))
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("pc refused: nothing-pending", err)

    def test_at_a_terminal_the_minute_is_offered_even_when_it_cannot_be_watched(self):
        window = FakeWindow("elapsed")
        status, out, _ = self.run_cli(["shutdown", "quiet"], ["y"], window=window)      # quiet: no check
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(window.calls, [(60, "Shutdown of quiet")])
        self.assertIn("(no check for quiet; not waiting)", out)
        window = FakeWindow("elapsed", interactive=False)                      # no terminal: as before, no minute
        status, out, _ = self.run_cli(["shutdown", "quiet"], ["y"], window=window)
        self.assertEqual(window.calls, [])
        self.assertIn("(no check for quiet; not waiting)", out)

    def test_ctrl_c_while_sleeping_the_minute_away_cancels_it(self):
        def interrupted(seconds):
            raise KeyboardInterrupt
        self.states = [True]
        out = io.StringIO()
        window = wol.Window(False, out, interrupted)
        status, _, _ = self.run_cli(["shutdown", "pc"], ["y"], window=window)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(self.requests()[-1], "wol/1 cancel")

    def test_wol_cancel(self):
        status, out, err = self.run_cli(["cancel", "pc"])
        self.assertEqual((status, err), (wol.EXIT_OK, ""))
        self.assertEqual(self.requests(), ["wol/1 cancel"])
        self.assertEqual(self.prompts, [])                                      # nothing is asked
        for name, code, words in (("nas", wol.EXIT_USAGE, "only a device"), ("ghost", wol.EXIT_USAGE, "not in the inventory"),
                                  ("laptop", wol.EXIT_USAGE, "is this node"), ("deaf", wol.EXIT_FAIL, "does not accept")):
            self.sent.clear()
            status, _, err = self.run_cli(["cancel", name])
            self.assertEqual(status, code, name)
            self.assertIn(words, err)
            self.assertEqual(self.sent, [])
        self.transport_answers = {"wol/1 cancel": (3, wol.OLD_VERSION_ANSWER, b"", "")}
        status, _, err = self.run_cli(["cancel", "pc"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("older version", err)

    def held_through_serve(self, os_name, scheduled_text="MODE=reboot\n"):
        """ssh_hold that runs the receiving node's own serve in a thread, with pipes for the held connection."""
        ran = []
        key = os.path.join(self.tmp, "key")
        open(key, "w").close()
        sched = os.path.join(self.tmp, "scheduled")
        with open(sched, "w") as fh:
            fh.write(scheduled_text)
        patch = mock.patch.object(wol, "SYSTEMD_SCHEDULED", sched)
        patch.start()
        self.addCleanup(patch.stop)

        class ThreadProc:
            def __init__(self, thread):
                self.thread = thread

            def poll(self):
                return None if self.thread.is_alive() else 0

            def wait(self, timeout=None):
                self.thread.join(timeout)
                if self.thread.is_alive():
                    raise subprocess.TimeoutExpired("serve", timeout)
                return 0

            def kill(self):
                pass

        def hold(dest, request):
            self.sent.append((dest, request, b""))

            def spawn(argv):
                r_in, w_in = os.pipe()
                r_out, w_out = os.pipe()
                r_err, w_err = os.pipe()

                def run():
                    with os.fdopen(r_in, "rb") as stdin, os.fdopen(w_out, "wb") as stdout:
                        wol.serve({"SSH_ORIGINAL_COMMAND": request}, stdin, stdout, "x", now=NOW, os_name=os_name,
                                  query=lambda argv, env: (0, b"", b""),
                                  sudo=lambda argv, env: ran.append(argv) or (0, b""),
                                  power=lambda argv, env: ran.append(argv) or 0)
                    os.close(w_err)
                t = threading.Thread(target=run, daemon=True)
                t.start()
                return ThreadProc(t), os.fdopen(w_in, "wb", buffering=0), r_out, r_err
            return wol.SshHold(dest, request, key=key, spawn=spawn)
        patch = mock.patch.object(wol, "ssh_hold", hold)
        patch.start()
        self.addCleanup(patch.stop)
        return ran

    def test_held_the_choice_goes_on_the_connection_that_scheduled_it(self):
        # A Mac or Linux node takes no new logins once a shutdown is scheduled: Enter and Ctrl-C use the same connection.
        for choice, last, said in (("now", ["/usr/bin/sudo", "-n", "/usr/sbin/shutdown", "-r", "now"], "tux: reboot now"),
                                   ("cancel", ["/usr/bin/sudo", "-n", "/usr/sbin/shutdown", "-c"],
                                    "tux: cancelled the scheduled shutdown or restart")):
            self.sent.clear()
            ran = self.held_through_serve("linux")
            self.states = [True, False, False, True]
            status, out, err = self.run_cli(["reboot", "tux"], ["y"], window=FakeWindow(choice))
            self.assertEqual((status, err), (wol.EXIT_OK, ""), choice)
            self.assertEqual(self.requests(), ["wol/1 who", "wol/1 reboot hold"])        # nothing on a new connection
            self.assertEqual(ran, [["/usr/bin/sudo", "-n", "/usr/sbin/shutdown", "-r", "+1"], last])
            self.assertIn(said, out)

    def test_held_on_windows_and_when_the_minute_runs_out(self):
        ran = self.held_through_serve("windows")
        with mock.patch.object(wol, "_win_values", lambda: ("C:\\Windows\\System32", "C:\\Windows", "PC1")):
            self.states = [True, False, False]
            status, out, err = self.run_cli(["shutdown", "pc"], ["y"], window=FakeWindow("now"))
            self.assertEqual((status, err), (wol.EXIT_OK, ""))
            self.assertEqual([argv[1:4] for argv in ran], [["/s", "/t", "60"], ["/a"], ["/s", "/t", "0"]])
            ran.clear()
            self.states = [True, False, False]
            status, out, err = self.run_cli(["shutdown", "pc"], ["y"], window=FakeWindow("elapsed"))
            self.assertEqual((status, err), (wol.EXIT_OK, ""))
            self.assertEqual([argv[1:4] for argv in ran], [["/s", "/t", "60"]])          # the end of the connection: as asked

    def test_a_node_with_an_older_wol_gets_the_plain_request(self):
        def hold(dest, request):
            self.sent.append((dest, request, b""))
            return wol.PlainHold(lambda d, r: (3, "ERR bad-request wake and boot need exactly one device name; the "
                                                  "other requests take none", b"", ""), dest, request)
        with mock.patch.object(wol, "ssh_hold", hold):
            self.states = [True, False, False]
            status, out, err = self.run_cli(["shutdown", "pc"], ["y"], window=FakeWindow("elapsed"))
        self.assertEqual((status, err), (wol.EXIT_OK, ""))
        self.assertEqual(self.requests(), ["wol/1 who", "wol/1 shutdown hold", "wol/1 shutdown"])

    def test_a_check_that_fails_within_the_minute_is_not_the_node_going_down(self):
        self.answer, self.states = (0, "OK reboot in 1 minute", b"", ""), [True, True]
        status, out, err = self.run_cli(["reboot", "tux"], ["y"], wait_seconds=9)
        self.assertEqual(status, wol.EXIT_TIMEOUT)
        self.assertEqual(self.sleeps[0], 60)
        self.assertEqual(self.events[self.events.index("wol/1 reboot") + 1:].count("check"), 3)      # 9 s: at 0, 3 and 6
        self.assertIn("tux was still answering after 9s; whether it restarted is not known", err)

    def test_what_a_node_without_the_sudo_rule_or_with_an_older_wol_says(self):
        for name, answer, words in (
                ("mini", "ERR no-sudo-rule sudo would need a password for it here, so nothing happened (on that node, "
                         "as the account wol logs in as: wol setup power on)",
                 "mini did nothing: sudo there has no rule from wol setup power on"),
                ("mini", "ERR bad-body the request body is the password on exactly one line",        # a Mac with 0.4
                 "mini did nothing: its wol is older and wants a password. Install this version of wol there"),
                ("tux", "ERR unsupported shutdown of a linux node is not in this version of wol",    # Linux with 0.4
                 "tux did nothing: its wol is older. Install this version of wol there"),
                ("pc", "ERR bad-request not a wol request", "pc was not asked to go down")):
            self.answer, self.states = (3, answer, b"", ""), [True]
            status, out, err = self.run_cli(["shutdown", name], ["y"])
            self.assertEqual(status, wol.EXIT_FAIL, name)
            self.assertIn(words, err)
            self.assertNotIn("not known", err)
            self.assertNotIn("Waiting", out)

    def test_terminal_escapes_in_an_answer_are_cleaned(self):
        self.answer = (3, "ERR power-failed \x1b[2J\x1b]0;t\x07 sudo exited 1", b"", "")
        self.states = [True]
        status, out, err = self.run_cli(["shutdown", "mini"], ["y"])
        self.assertNotIn("\x1b", out + err)
        self.assertNotIn("\x07", out + err)

    def test_what_a_receiving_mac_or_linux_really_says_is_what_the_asking_side_reads(self):
        # The transport is the receiving side's own serve (a stand-in for sudo): no answer is written by hand.
        ran = []

        def through_serve(dest, request, stdin_bytes=b"", **kw):
            self.sent.append((dest, request, stdin_bytes))
            out = io.BytesIO()
            os_name = "linux" if dest.endswith(".6") else "macos"
            status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, io.BytesIO(stdin_bytes), out, "x", now=NOW,
                               os_name=os_name, query=lambda argv, env: (0, b"", b""),
                               sudo=lambda argv, env: ran.append(argv) or self.sudo_answer)
            first, _, body = out.getvalue().partition(b"\n")
            return status, first.decode(), body, ""
        self.patches.append(mock.patch.object(wol, "ssh_transport", through_serve))
        self.patches[-1].start()
        for name, program in (("mini", "/sbin/shutdown"), ("tux", "/usr/sbin/shutdown")):
            self.sudo_answer, self.states = (0, b""), [True, False, False]
            status, out, err = self.run_cli(["shutdown", name], ["y"])
            self.assertEqual((status, err), (wol.EXIT_OK, ""))
            self.assertIn("%s: shutdown in 1 minute" % name, out)
            self.assertIn("%s is down (63s after it was asked)." % name, out)
            self.assertEqual(ran[-1], ["/usr/bin/sudo", "-n", program, "-h", "+1"])
            self.sudo_answer, self.states = (1, b"sudo: a password is required\n"), [True]
            status, out, err = self.run_cli(["shutdown", name], ["y"])
            self.assertEqual(status, wol.EXIT_FAIL)
            self.assertIn("%s refused: no-sudo-rule" % name, err)
            self.assertIn("Run there: wol setup power on", err)
        set_switch(False)                                                       # turned off there: not even asked
        self.addCleanup(set_switch, True)
        count = len(ran)
        status, out, err = self.run_cli(["shutdown", "mini"], ["y"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("mini has shutdown and reboot turned off", err)
        self.assertEqual(len(ran), count)

    def test_a_node_that_accepts_no_requests_is_not_asked(self):
        status, out, err = self.run_cli(["shutdown", "deaf"], ["y"])
        self.assertEqual((status, self.sent), (wol.EXIT_FAIL, []))
        self.assertIn("does not accept requests", err)
        status, out, err = self.run_cli(["shutdown", "deafmac"], ["y"])
        self.assertEqual((status, self.sent, self.prompts), (wol.EXIT_FAIL, [], []))
        self.assertIn("does not accept requests", err)

    def test_shutdown_with_nobody_logged_in(self):
        self.states = [True, True, False, False]                                # before the request; then 60 s, 63 s, 66 s after it
        status, out, err = self.run_cli(["shutdown", "pc"], ["y"])
        self.assertEqual((status, err, self.left), (wol.EXIT_OK, "", []))
        self.assertEqual(self.sent, [("User@192.0.2.10", "wol/1 who", b""), ("User@192.0.2.10", "wol/1 shutdown", b"")])
        self.assertEqual(self.events[:5], ["sync", "wol/1 who", "ask", "check", "wol/1 shutdown"])
        self.assertEqual(len(self.shown_when_asked), 1)                         # nobody there: no second question
        self.assertIn("nobody is logged in on pc", self.shown_when_asked[0])    # shown before the first question
        self.assertLess(out.index("nobody is logged in on pc"), out.index("pc: shutdown in 1 minute"))
        self.assertIn("Shutdown pc? [Y/n]", self.prompts[0])
        self.assertIn("pc is down (66s after it was asked).", out)              # two failed checks in a row, the second at 66 s
        self.assertEqual(self.sleeps[0], 60)                                    # Windows too: nothing is looked at within the minute
        self.assertIn("(pc starts going down 60 seconds from now)", out)
        self.assertNotIn("up again", out)
        self.assertEqual(self.events.count("sync"), 1)

    def test_reboot_waits_until_it_is_down_and_up_again_then_syncs(self):
        self.states = [True, False, False, False, True]
        status, out, err = self.run_cli(["reboot", "pc"], ["y"])
        self.assertEqual((status, err), (wol.EXIT_OK, ""))
        self.assertEqual(self.requests(), ["wol/1 who", "wol/1 reboot"])
        self.assertLess(out.index("pc is down (63s after it was asked)."), out.index("pc is up again (3s after it was down)."))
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
        self.assertEqual(slept[0], wol.POWER_DELAY)                             # first the minute, then the first look
        self.assertEqual(self.events.index("wol/1 shutdown") + 1, self.events.index("check", self.events.index("wol/1 shutdown")))
        self.assertIn("pc is down (63s after it was asked).", out.getvalue())

    def test_a_machine_that_did_not_answer_its_check_beforehand_is_not_watched(self):
        self.states = [False]
        for op in ("shutdown", "reboot"):
            self.events.clear()
            status, out, err = self.run_cli([op, "pc"], ["y"])
            self.assertEqual((status, err), (wol.EXIT_OK, ""))
            self.assertIn("pc: %s in 1 minute" % op, out)                      # it was asked ...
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
        self.answer = (0, "OK shutdown \x1b[31min 1 minute", b"", "")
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
                                      ((0, "OK reboot in 1 minute", b"", ""), "not an answer to this request", True),
                                      ((3, "OK shutdown in 1 minute", b"", ""), "cannot be reached", True),         # ssh did not end well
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
        self.assertIn("quiet: reboot in 1 minute", out)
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
        self.assertIn("pc is down (63s after it was asked).", out)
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
            return Proc(b"OK who users 0 unparsed 0 power on\n" if argv[-1] == "wol/1 who" else b"OK shutdown in 1 minute\n")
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


class SwitchTest(unittest.TestCase):
    """QA-13: shutdown and reboot are answered only by a node on which they were turned on (`wol setup power on`)."""

    def setUp(self):
        self.addCleanup(set_switch, True)                                       # as the rest of the module expects it
        self.path = set_switch(False)
        self.ran, self.sudoers = [], []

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
        # On macOS and Linux the sudo rule comes with the switch (tests/test_sudoers_power.py): stand-ins here.
        with mock.patch.object(wol, "power_sudoers_on", lambda out_, os_name: self.sudoers.append("on")), \
                mock.patch.object(wol, "power_sudoers_off", lambda out_, err_: self.sudoers.append("off") or True), \
                mock.patch.object(wol, "power_sudoers_status", lambda out_, os_name: self.sudoers.append("status")):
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
        self.assertEqual(self.serve("wol/1 shutdown")[:2], (wol.EXIT_OK, "OK shutdown in 1 minute"))
        self.assertEqual(len(self.ran), 1)
        self.assertEqual(self.serve("wol/1 who")[1], "OK who users 0 unparsed 0 power on")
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
            self.assertEqual(self.serve("wol/1 shutdown", session=traps)[1], "OK shutdown in 1 minute")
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
        self.assertEqual(self.serve("wol/1 shutdown")[1], "OK shutdown in 1 minute")       # the first account still takes it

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
