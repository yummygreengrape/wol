"""Shutdown and reboot of a macOS or Linux node through a sudo rule (0.5; 0.6: now and cancel).

`wol setup power on` puts one file into /etc/sudoers.d - through sudo, which
asks for the password itself - that lets that account, and no other, run
exactly five commands without a password (shutdown and reboot in a minute and
at once, cancel); it replaces the two-command file of 0.5. `off` takes it away
again, but only while it is exactly what wol writes (or wrote in 0.5). serve runs the command with sudo -n and
reads, sends and keeps no password; a body (what a wol before 0.5 sent a Mac)
is refused and nothing is run. No test here reaches the real sudo, visudo or
/etc/sudoers.d: the folder is a temporary one and the programs are stand-ins
(tests/helpers.py refuses the real runners everywhere else)."""

import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from helpers import NOW, REAL, wol

_HOME = {}


def setUpModule():                                 # (see tests/test_power.py: never the switch in the real home)
    _HOME["folder"] = tempfile.mkdtemp()
    _HOME["patches"] = [mock.patch.object(wol, "account_home", lambda: _HOME["folder"]),
                        mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": os.path.join(_HOME["folder"], "env-config"),
                                                     "HOME": os.path.join(_HOME["folder"], "env-home")})]
    for p in _HOME["patches"]:
        p.start()


def tearDownModule():
    for p in reversed(_HOME["patches"]):
        p.stop()
    shutil.rmtree(_HOME["folder"], True)


def set_switch(on):
    path = wol.power_flag_path()
    assert path.startswith(_HOME["folder"] + os.sep), path
    if os.path.lexists(path):
        os.remove(path)
    if on:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as fh:
            fh.write("on\n")
    return path


MAC_FILE = (b"# wol: lets alice shut this machine down or restart it without a password. Put here by wol setup power on;\n"
            b"# wol setup power off removes it (only while it is exactly this).\n"
            b"alice ALL=(root) NOPASSWD: /sbin/shutdown -h +1, /sbin/shutdown -r +1, /sbin/shutdown -h now, "
            b"/sbin/shutdown -r now, /usr/bin/pkill -x shutdown\n")
# What wol 0.5 put there, byte for byte: replaced by setup power on, removed by off.
MAC_FILE_05 = (b"# wol: lets alice shut this machine down or restart it without a password. Put here by wol setup power on;\n"
               b"# wol setup power off removes it (only while it is exactly this).\n"
               b"alice ALL=(root) NOPASSWD: /sbin/shutdown -h +1, /sbin/shutdown -r +1\n")


class RuleTest(unittest.TestCase):
    def test_the_file_allows_exactly_the_five_commands_for_that_account(self):
        self.assertEqual(wol.power_sudoers_text("macos", "alice"), MAC_FILE)
        self.assertEqual(wol.power_sudoers_text("macos", "alice", wol.RULE_OPS_05), MAC_FILE_05)
        self.assertEqual(wol.power_sudoers_text("linux", "bob").splitlines()[-1],
                         b"bob ALL=(root) NOPASSWD: /usr/sbin/shutdown -h +1, /usr/sbin/shutdown -r +1, "
                         b"/usr/sbin/shutdown -h now, /usr/sbin/shutdown -r now, /usr/sbin/shutdown -c")
        self.assertEqual(wol.power_sudoers_path("alice"), "/etc/sudoers.d/wol-power-alice")
        for os_name in ("macos", "linux"):                                      # what serve runs is what the file allows
            for op in wol.RULE_OPS:
                self.assertIn(" ".join(wol.posix_power_argv(os_name, op)), wol.power_sudoers_rule(os_name))

    def test_a_name_that_cannot_go_into_the_file_as_it_is(self):
        for name in ("alice", "a_b-c", "Bob9", "_x", "Admin", "aLL", "all", "A-B", "defaults", "9", "ADMIn"):
            self.assertEqual(wol.sudoers_user(name), name)
        for name in ("a.b", "", "-x", "a b", "a,b", "a:b", "ALL ", "x" * 33, "%admin", "a=b", "a\\b", "a\nb", "é",
                     "ALL", "ADMIN", "A", "WOL_1", "X9", "Defaults", "User_Alias", "Runas_Alias", "Host_Alias",
                     "Cmnd_Alias", "Cmd_Alias"):
            # (a dot: sudo does not read such a file name; ALL: every account; capitals only: an alias)
            self.assertIsNone(wol.sudoers_user(name), repr(name))


class ReceivingTest(unittest.TestCase):
    """serve on macOS and Linux: sudo -n with the fixed command, no password, no body."""

    def setUp(self):
        set_switch(True)
        self.addCleanup(set_switch, True)
        self.ran, self.answer = [], (0, b"")

    def sudo(self, argv, env):
        self.ran.append((list(argv), dict(env)))
        return self.answer

    def serve(self, request, os_name, stdin=None, query=None):
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, io.BytesIO(b"") if stdin is None else stdin, out,
                           os.path.join(os.sep, "nonexistent", "inventory.json"), now=NOW, os_name=os_name,
                           power=lambda *a: self.fail("the Windows runner"), sudo=self.sudo, query=query,
                           clear_next=lambda *a: self.fail("the next start was looked at with boot off"))
        return status, out.getvalue().decode()

    def scheduled(self, text):
        """The file logind keeps while a shutdown is scheduled (None: not there)."""
        path = os.path.join(_HOME["folder"], "scheduled")
        if os.path.exists(path):
            os.remove(path)
        if text is not None:
            with open(path, "w") as fh:
                fh.write(text)
        p = mock.patch.object(wol, "SYSTEMD_SCHEDULED", path)
        p.start()
        self.addCleanup(p.stop)

    def test_now_only_while_one_is_scheduled(self):
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}
        for pgrep, done in ((0, True), (1, False)):                             # macOS: a shutdown process waits, or not
            self.ran.clear()
            asked = []
            status, out = self.serve("wol/1 reboot-now", "macos",
                                     query=lambda argv, e: asked.append(argv) or (pgrep, b"", b""))
            self.assertEqual(asked, [["/usr/bin/pgrep", "-x", "shutdown"]])
            if done:
                self.assertEqual((status, out), (wol.EXIT_OK, "OK reboot now\n"))
                self.assertEqual(self.ran, [(["/usr/bin/sudo", "-n", "/sbin/shutdown", "-r", "now"], env)])
            else:
                self.assertTrue(out.startswith("ERR nothing-pending"), out)
                self.assertEqual(self.ran, [])
        for text, request, done in (("USEC=1\nWARN_WALL=1\nMODE=poweroff\n", "wol/1 shutdown-now", True),
                                    ("USEC=1\nMODE=reboot\n", "wol/1 reboot-now", True),
                                    ("USEC=1\nMODE=reboot\n", "wol/1 shutdown-now", False),   # not what is scheduled
                                    ("USEC=1\n", "wol/1 shutdown-now", True),                 # kind not told: it is one
                                    (None, "wol/1 reboot-now", False)):                       # Linux: nothing scheduled
            self.ran.clear()
            self.scheduled(text)
            status, out = self.serve(request, "linux")
            self.assertEqual(status == wol.EXIT_OK, done, (text, request, out))
            op = request.split()[1][:-4]
            self.assertEqual(self.ran, [(["/usr/bin/sudo", "-n", "/usr/sbin/shutdown", "-h" if op == "shutdown" else "-r",
                                          "now"], env)] if done else [])
            if not done:
                self.assertTrue(out.startswith("ERR nothing-pending"), out)

    def test_cancel(self):
        for os_name, answer, text, first in (
                ("macos", (0, b""), None, "OK cancelled the scheduled shutdown or restart\n"),
                ("macos", (1, b""), None, "OK nothing was scheduled\n"),                 # pkill: no process matched
                ("linux", (0, b""), "MODE=reboot\n", "OK cancelled the scheduled shutdown or restart\n"),
                ("linux", (0, b""), None, "OK nothing was scheduled\n")):                # shutdown -c: 0 either way
            self.ran.clear()
            self.answer = answer
            self.scheduled(text)
            self.assertEqual(self.serve("wol/1 cancel", os_name), (wol.EXIT_OK, first))
            self.assertEqual([argv for argv, _ in self.ran],
                             [["/usr/bin/sudo", "-n"] + (["/usr/bin/pkill", "-x", "shutdown"] if os_name == "macos" else
                                                         ["/usr/sbin/shutdown", "-c"])])
        for os_name in ("macos", "linux"):                                      # the rule of 0.5 has no cancel
            self.answer = (1, b"sudo: a password is required\n")
            status, out = self.serve("wol/1 cancel", os_name)
            self.assertEqual(status, wol.EXIT_FAIL)
            self.assertTrue(out.startswith("ERR no-sudo-rule "), out)
            self.assertIn("a rule from an older wol has no cancel", out)
        self.answer = (0, b"")                                                  # the schedule cannot be read: cancelled all
        self.ran.clear()                                                        # the same
        with mock.patch.object(wol, "posix_pending", mock.Mock(side_effect=wol.RequestError("query-failed", "x"))):
            self.assertEqual(self.serve("wol/1 cancel", "linux"), (wol.EXIT_OK, "OK cancelled whatever shutdown or "
                             "restart was scheduled (whether one was could not be read)\n"))
        self.assertEqual([argv for argv, _ in self.ran], [["/usr/bin/sudo", "-n", "/usr/sbin/shutdown", "-c"]])
        self.answer = (1, b"sudo: unable to resolve host\n")                    # sudo itself, not pkill: not "nothing"
        self.assertTrue(self.serve("wol/1 cancel", "macos")[1].startswith("ERR power-failed"))
        set_switch(False)
        self.ran.clear()
        status, out = self.serve("wol/1 cancel", "linux")
        self.assertTrue(out.startswith("ERR power-off"), out)
        self.assertEqual(self.ran, [])

    def test_the_command_goes_to_sudo_without_a_password(self):
        for os_name, program in (("macos", "/sbin/shutdown"), ("linux", "/usr/sbin/shutdown")):
            for op, flag in (("shutdown", "-h"), ("reboot", "-r")):
                self.ran.clear()
                status, out = self.serve("wol/1 " + op, os_name)
                self.assertEqual((status, out), (wol.EXIT_OK, "OK %s in 1 minute\n" % op))
                self.assertEqual(self.ran, [(["/usr/bin/sudo", "-n", program, flag, "+1"],
                                             {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"})])

    def test_a_body_is_refused_and_nothing_is_run(self):
        for body in (b"MARK-old-client-password\n", b"x", b"\n", b"\x00", b"a" * 5000):
            status, out = self.serve("wol/1 shutdown", "macos", io.BytesIO(body))
            self.assertEqual(status, wol.EXIT_FAIL)
            self.assertTrue(out.startswith("ERR password-not-taken this version of wol takes no password and ran "
                                           "nothing; update wol on the node that asked"), out)
            self.assertNotIn("MARK", out)
        self.assertEqual(self.ran, [])

    def test_a_body_that_never_ends_is_refused_and_nothing_is_run(self):
        read_end, write_end = os.pipe()
        stdin = os.fdopen(read_end, "rb")
        started = time.monotonic()
        try:
            with mock.patch.object(wol, "POWER_BODY_TIMEOUT", 0.3):
                status, out = self.serve("wol/1 reboot", "linux", stdin)
        finally:
            # The write end first: the reading thread is still in os.read, and on Windows closing the read end under it
            # waits for that read to end.
            os.close(write_end)
            stdin.close()
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(out.startswith("ERR password-not-taken"), out)
        self.assertEqual(self.ran, [])

    def test_what_sudo_ends_with(self):
        for answer, code, words in (
                ((1, b"sudo: a password is required\n"), "no-sudo-rule", "on that node, as the account wol logs in as: "
                                                                          "wol setup power on"),
                ((1, b"sudo: unable to resolve host\n"), "power-failed", "sudo exited 1; it did not report that the "
                                                                          "shutdown was scheduled"),
                ((2, b""), "power-failed", "sudo exited 2"),
                ((None, b""), "power-unknown", "whether the shutdown is going to happen is not known")):
            self.answer = answer
            status, out = self.serve("wol/1 shutdown", "macos")
            self.assertEqual(status, wol.EXIT_FAIL)
            self.assertTrue(out.startswith("ERR %s " % code), out)
            self.assertIn(words, out)
            self.assertNotIn("resolve host", out)                               # sudo's own words are not passed on

    def test_turned_off_nothing_is_read_or_run(self):
        set_switch(False)

        class NoStdin:
            def read(self, *a):
                raise AssertionError("read")

            def fileno(self):
                raise AssertionError("read")
        for os_name in ("macos", "linux"):
            status, out = self.serve("wol/1 shutdown", os_name, NoStdin())
            self.assertTrue(out.startswith("ERR power-off"), out)
        self.assertEqual(self.ran, [])


class OwnSessionTest(unittest.TestCase):
    """Linux `who` lists the ssh session a request comes in on (Fedora 45, 2026-12-11): it is left out, once."""

    def who(self, text, os_name="linux", asking="198.51.100.7 51515 192.0.2.6 22", me="alice"):
        return wol.who_here(os_name, query=lambda argv, env: (0, text.encode(), b""),
                            programs=lambda o: ({"who": "/usr/bin/who"}, {}), asking=asking, me=me)

    def test_the_line_of_the_request_itself_is_left_out(self):
        own = "alice    sshd         Dec 11 04:12 (198.51.100.7)\n"
        self.assertEqual(self.who(own), ([], 0))
        self.assertEqual(self.who(own + "bob      tty2         Dec 11 03:00 (tty2)\n"), ([("bob", "console")], 0))

    def test_the_graphical_seat_is_the_screen(self):
        # Fedora 45, someone logged in at the screen (2026-12-11, names replaced): listed as seat0 and tty2.
        rows = ("alice    sshd         Dec 11 11:32 (198.51.100.7)\n"
                "alice    seat0        Dec 11 11:31\n"
                "alice    tty2         Dec 11 11:31\n")
        self.assertEqual(self.who(rows), ([("alice", "console"), ("alice", "console")], 0))

    def test_only_one_line_and_only_that_one(self):
        own = "alice    sshd         Dec 11 04:12 (198.51.100.7)\n"
        self.assertEqual(self.who(own * 2), ([("alice", "remote")], 0))        # one of them is another session
        for other in ("bob      sshd         Dec 11 04:12 (198.51.100.7)\n",     # another account
                      "alice    sshd         Dec 11 04:12 (198.51.100.8)\n",     # another address
                      "alice    pts/0        Dec 11 04:12 (198.51.100.7)\n"):    # a session with a terminal
            self.assertEqual(len(self.who(other)[0]), 1, other)
        self.assertEqual(len(self.who(own, os_name="macos")[0]), 1)            # (on a Mac it is not listed at all)
        self.assertEqual(len(self.who(own, asking=None)[0]), 1)


class RunnerTest(unittest.TestCase):
    """run_sudo_power with stand-in programs (never sudo itself)."""

    def env(self):
        keep = ("SystemRoot", "SYSTEMROOT", "PATH") if os.name == "nt" else ()
        return dict({k: os.environ[k] for k in keep if k in os.environ}, WOL_TEST_MARK="given")

    def test_status_and_what_it_wrote_to_standard_error_come_back_and_nothing_else_goes_anywhere(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        caught = os.open(os.path.join(folder, "out"), os.O_CREAT | os.O_RDWR)
        sys.stdout.flush()
        saved = os.dup(1)
        os.dup2(caught, 1)
        try:
            code = ("import os, sys; sys.stdout.write('PROGRAM-OUTPUT'); sys.stderr.write('said ' + "
                    "os.environ.get('WOL_TEST_MARK', '') + os.environ.get('WOL_TEST_TRAP', '')); "
                    "sys.exit(0 if sys.stdin.read() == '' else 9)")
            with mock.patch.dict(os.environ, {"WOL_TEST_TRAP": "-inherited"}):
                status, err = REAL["run_sudo_power"]([sys.executable, "-c", code], self.env())
        finally:
            os.dup2(saved, 1)
            os.close(saved)
            os.close(caught)
        self.assertEqual((status, err), (0, b"said given"))                    # nothing on stdin; only the env given
        with open(os.path.join(folder, "out"), "rb") as fh:
            self.assertNotIn(b"PROGRAM-", fh.read())                            # not into serve's answer

    def test_a_program_that_does_not_end_gives_none_and_one_that_cannot_start_is_an_error(self):
        started, real_popen = [], subprocess.Popen

        def popen(*args, **kwargs):
            started.append(real_popen(*args, **kwargs))
            return started[-1]
        with mock.patch.object(wol.subprocess, "Popen", popen):
            status, err = REAL["run_sudo_power"]([sys.executable, "-c", "import time; time.sleep(30)"], self.env(),
                                                 timeout=0.3)
        self.assertIsNone(status)
        self.assertIsNone(started[0].poll())                                    # left alone: it may already have done it
        started[0].kill()
        started[0].wait(10)
        with self.assertRaises(wol.RequestError) as caught:
            REAL["run_sudo_power"]([os.path.join(os.sep, "nonexistent", "sudo")], {})
        self.assertEqual(caught.exception.code, "power-failed")

    def test_a_child_that_keeps_standard_error_open_does_not_keep_it_waiting(self):
        code = ("import subprocess, sys; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)']); "
                "sys.stderr.write('scheduled')")
        started = time.monotonic()
        status, err = REAL["run_sudo_power"]([sys.executable, "-c", code], self.env())
        self.assertEqual((status, err), (0, b"scheduled"))
        self.assertLess(time.monotonic() - started, 4)


@unittest.skipIf(os.name == "nt", "the file is put in place on macOS and Linux only")
class RootStepTest(unittest.TestCase):
    """`wol setup power-sudoers on|off` as root (here: a temporary folder, chown left out, visudo a stand-in)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        import pwd
        self.user = pwd.getpwuid(os.getuid()).pw_name
        if wol.sudoers_user(self.user) is None:
            self.skipTest("this account's name cannot go into a sudoers file")
        self.path = os.path.join(self.dir, "wol-power-" + self.user)
        self.checks, self.check_answers = [], {}
        for p in (mock.patch.object(wol, "SUDOERS_DIR", self.dir), mock.patch.object(os, "fchown", lambda *a: None)):
            p.start()
            self.addCleanup(p.stop)

    def check(self, argv):
        self.checks.append((argv, sorted(os.listdir(self.dir))))
        return self.check_answers.get(len(argv), 0)                             # 5: the one file, 3: the whole

    def step(self, action, os_name="macos", uid=0, environ=None):
        out = io.StringIO()
        status = wol.power_sudoers_root([action], out, os_name, uid,
                                        {"SUDO_UID": str(os.getuid())} if environ is None else environ, self.check)
        return status, out.getvalue()

    def want(self, os_name="macos"):
        return wol.power_sudoers_text(os_name, self.user)

    def test_put_in_place_checked_and_never_where_sudo_reads_before_that(self):
        self.assertEqual(self.step("on"), (wol.EXIT_OK, "placed\n"))
        with open(self.path, "rb") as fh:
            self.assertEqual(fh.read(), self.want())
        self.assertEqual(stat.S_IMODE(os.lstat(self.path).st_mode), 0o440)
        self.assertEqual(sorted(os.listdir(self.dir)), ["wol-power-" + self.user])     # nothing left beside it
        (first, there_then), (whole, there_after) = self.checks
        self.assertEqual(first[:4], ["/usr/sbin/visudo", "-c", "-q", "-f"])
        self.assertTrue(os.path.basename(first[4]).startswith(".wol-power-new-"))     # a dot: sudo does not read it
        self.assertEqual(there_then, [os.path.basename(first[4])])               # not under its name before the check
        self.assertEqual(whole, ["/usr/sbin/visudo", "-c", "-q"])
        self.assertEqual(self.step("on"), (wol.EXIT_OK, "already\n"))

    def test_the_file_of_05_is_replaced_by_on_and_removed_by_off(self):
        old = wol.power_sudoers_text("macos", self.user, wol.RULE_OPS_05)
        with open(self.path, "wb") as fh:
            fh.write(old)
        self.assertEqual(self.step("on"), (wol.EXIT_OK, "replaced\n"))
        with open(self.path, "rb") as fh:
            self.assertEqual(fh.read(), self.want())
        self.assertEqual(stat.S_IMODE(os.lstat(self.path).st_mode), 0o440)
        self.assertEqual(sorted(os.listdir(self.dir)), ["wol-power-" + self.user])
        os.remove(self.path)                                                    # (0440: written anew, not over it)
        with open(self.path, "wb") as fh:
            fh.write(old)
        self.assertEqual(self.step("off"), (wol.EXIT_OK, "removed\n"))
        self.assertEqual(os.listdir(self.dir), [])

    def test_a_replacement_that_visudo_does_not_accept_puts_the_05_file_back(self):
        old = wol.power_sudoers_text("macos", self.user, wol.RULE_OPS_05)
        for answers in ({5: 1}, {3: 1}):                                        # the file, or the whole configuration
            if os.path.exists(self.path):
                os.remove(self.path)
            with open(self.path, "wb") as fh:
                fh.write(old)
            self.check_answers = answers
            self.assertEqual(self.step("on"), (wol.EXIT_OK, "kept\n"))
            with open(self.path, "rb") as fh:
                self.assertEqual(fh.read(), old)                                # shutdown and reboot keep working
            self.assertEqual(sorted(os.listdir(self.dir)), ["wol-power-" + self.user])

    def test_linux_has_its_own_program_path(self):
        self.step("on", "linux")
        with open(self.path, "rb") as fh:
            self.assertEqual(fh.read(), self.want("linux"))

    def test_a_file_that_is_not_exactly_wols_is_left_alone(self):
        for content in (b"", self.want()[:-1], self.want() + b"\n", self.want("linux"),
                        b"%s ALL=(ALL) NOPASSWD: ALL\n" % self.user.encode()):
            with open(self.path, "wb") as fh:
                fh.write(content)
            for action in ("on", "off"):
                self.assertEqual(self.step(action), (wol.EXIT_OK, "different\n"))
                with open(self.path, "rb") as fh:
                    self.assertEqual(fh.read(), content)
        os.remove(self.path)
        os.symlink(os.path.join(self.dir, "elsewhere"), self.path)               # not followed, not replaced
        self.assertEqual(self.step("on"), (wol.EXIT_OK, "different\n"))
        self.assertEqual(self.step("off"), (wol.EXIT_OK, "different\n"))
        self.assertTrue(os.path.islink(self.path))
        self.assertFalse(os.path.exists(os.path.join(self.dir, "elsewhere")))
        self.assertEqual(self.checks, [])

    def test_what_visudo_does_not_accept_is_not_left_anywhere(self):
        self.check_answers = {5: 1}
        self.assertEqual(self.step("on"), (wol.EXIT_OK, "invalid\n"))
        self.assertEqual(os.listdir(self.dir), [])
        self.check_answers = {3: 1}                                             # the whole configuration
        self.assertEqual(self.step("on"), (wol.EXIT_OK, "invalid\n"))
        self.assertEqual(os.listdir(self.dir), [])
        for failure in (wol.RequestError("query-failed", "visudo did not end"), OSError("cannot start")):
            def check(argv, failure=failure):
                if len(argv) == 3:                                              # the whole check: not started / not ended
                    raise failure
                return 0
            self.check = check
            self.assertEqual(self.step("on"), (wol.EXIT_OK, "invalid\n"))
            self.assertEqual(os.listdir(self.dir), [])

    def test_off_takes_away_only_wols_own_file(self):
        self.assertEqual(self.step("off"), (wol.EXIT_OK, "absent\n"))
        self.step("on")
        other = os.path.join(self.dir, "wol-power-someone")
        with open(other, "wb") as fh:
            fh.write(wol.power_sudoers_text("macos", "someone"))
        self.assertEqual(self.step("off"), (wol.EXIT_OK, "removed\n"))
        self.assertEqual(os.listdir(self.dir), ["wol-power-someone"])           # another account's file stays

    def test_only_as_root_through_sudo(self):
        for uid, environ in ((os.getuid() or 1, None), (0, {}), (0, {"SUDO_UID": "x"})):
            with self.assertRaises(wol.InventoryError):
                self.step("on", uid=uid, environ=environ)
        with self.assertRaises(wol.InventoryError):
            self.step("on", os_name="windows")
        with self.assertRaises(wol.InventoryError):
            wol.power_sudoers_root(["on", "alice"], io.StringIO(), "macos", 0, {"SUDO_UID": str(os.getuid())}, self.check)
        self.assertEqual(os.listdir(self.dir), [])


@unittest.skipIf(os.name == "nt", "the file is looked at on macOS and Linux only")
class FileLookTest(unittest.TestCase):
    """What wol setup power off|power sees of the file before it asks sudo (off asks only when it may be there)."""

    def test_absent_present_and_unknown(self):
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        path = os.path.join(folder, "wol-power-alice")
        self.assertEqual(wol._sudoers_file_look(path), "absent")
        for make in (lambda: open(path, "w").close(), lambda: os.symlink(os.path.join(folder, "nowhere"), path)):
            make()
            self.assertEqual(wol._sudoers_file_look(path), "present")             # (a link, even a broken one, too)
            os.remove(path)
        if os.geteuid() != 0:                                                   # (root reads it anyway)
            os.chmod(folder, 0)
            self.addCleanup(os.chmod, folder, 0o700)
            self.assertEqual(wol._sudoers_file_look(path), "unknown")


class AccountStepTest(unittest.TestCase):
    """What `wol setup power on|off` does as the account (sudo and its listing are stand-ins)."""

    def setUp(self):
        self.ran, self.words, self.rules = [], {"on": "placed", "off": "removed"}, None
        for p in (mock.patch.object(wol, "account_user", lambda: "alice"),):
            p.start()
            self.addCleanup(p.stop)

    def terminal(self, argv):
        self.ran.append(argv)
        word = self.words[argv[-1]]
        return (0, word + "\n") if word else (1, "")

    def on(self, os_name="macos", exists=lambda path: True):
        out = io.StringIO()
        wol.power_sudoers_on(out, os_name, self.terminal, lambda: self.rules, exists)
        return out.getvalue()

    def listing(self, os_name="macos"):
        return ("User alice may run the following commands on host:\n    (ALL) ALL\n    %s\n"
                % wol.power_sudoers_rule(os_name))

    def test_placed_and_seen_by_sudo(self):
        self.rules = self.listing()
        out = self.on()
        self.assertEqual(self.ran, [["/usr/bin/sudo", sys.executable, "-I", os.path.abspath(wol.__file__), "setup",
                                     "power-sudoers", "on"]])
        self.assertIn("alice ALL=(root) NOPASSWD: /sbin/shutdown -h +1, /sbin/shutdown -r +1", out)
        self.assertIn("wol does not see it", out)
        self.assertIn("sudo rule: in place (/etc/sudoers.d/wol-power-alice)", out)

    def test_placed_but_not_seen_by_sudo_is_taken_away_again(self):
        for rules in (None, "User alice may run the following commands on host:\n    (ALL) ALL\n",
                      self.listing("linux")):
            self.ran.clear()
            self.rules = rules
            with self.assertRaises(wol.LocalConfigError) as caught:
                self.on()
            self.assertIn("cannot tell whether sudo applies" if rules is None else "sudo does not apply",
                          str(caught.exception))
            self.assertEqual("includedir" in str(caught.exception), rules is not None)   # a cause only when it is known
            self.assertIn("it was taken away again", str(caught.exception))
            self.assertEqual([argv[-1] for argv in self.ran], ["on", "off"])
        for word in (None, "different"):                                       # ... and when that does not work, it says so
            self.words["off"] = word
            with self.assertRaises(wol.LocalConfigError) as caught:
                self.on()
            self.assertNotIn("; it was taken away again", str(caught.exception))
            self.assertIn("it could not be taken away again", str(caught.exception))
            self.assertIn("sudo rm /etc/sudoers.d/wol-power-alice", str(caught.exception))

    def test_already_there_is_not_taken_away_when_sudo_does_not_apply_it(self):
        self.words["on"] = "already"
        with self.assertRaises(wol.LocalConfigError):
            self.on()
        self.assertEqual([argv[-1] for argv in self.ran], ["on"])

    def test_what_stops_it_before_or_at_sudo(self):
        for word, text in ((None, "sudo did not put"), ("different", "with something else in it"),
                           ("invalid", "visudo did not accept the rule")):
            self.words["on"] = word
            with self.assertRaises(wol.LocalConfigError) as caught:
                self.on()
            self.assertIn(text, str(caught.exception))
            self.assertIn("shutdown and reboot stay off", str(caught.exception))
        self.ran.clear()
        with self.assertRaises(wol.LocalConfigError) as caught:
            self.on(exists=lambda path: path != "/usr/sbin/visudo")
        self.assertIn("/usr/sbin/visudo is not there", str(caught.exception))
        with mock.patch.object(wol, "account_user", lambda: "al.ice"):
            with self.assertRaises(wol.LocalConfigError) as caught:
                self.on()
        self.assertIn("cannot go into a sudoers file", str(caught.exception))
        self.assertEqual(self.ran, [])

    def test_off(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wol, "_sudoers_file_look", lambda path: "absent"):
            self.assertTrue(wol.power_sudoers_off(out, err, self.terminal))
        self.assertEqual(self.ran, [])                                          # not there: sudo is not even asked
        for look in ("present", "unknown"):
            with mock.patch.object(wol, "_sudoers_file_look", lambda path: look):
                self.assertTrue(wol.power_sudoers_off(out, err, self.terminal))
        self.assertEqual([argv[-1] for argv in self.ran], ["off", "off"])
        self.assertIn("sudo rule: removed (/etc/sudoers.d/wol-power-alice)", out.getvalue())
        for word, text in (("different", "it has something else in it"), (None, "sudo did not run to the end")):
            self.words["off"], err = word, io.StringIO()
            with mock.patch.object(wol, "_sudoers_file_look", lambda path: "present"):
                self.assertFalse(wol.power_sudoers_off(io.StringIO(), err, self.terminal))
            self.assertIn(text, err.getvalue())
            self.assertIn("Remove it by hand: sudo rm /etc/sudoers.d/wol-power-alice", err.getvalue())

    def test_status(self):
        for os_name, rules, words in (("macos", self.listing(), "lets this account run the commands"),
                                      ("macos", "User alice may run:\n    (ALL) ALL\n", "does not let"),
                                      ("macos", None, "cannot be asked without a password"),
                                      ("linux", self.listing("linux") + "    (root) NOPASSWD: /usr/bin/systemctl reboot\n",
                                       "/usr/bin/systemctl reboot, /usr/sbin/shutdown -r +1 and /usr/sbin/shutdown -c "
                                       "without a password whatever this switch says; sudo lists the systemctl reboot "
                                       "line now")):
            out = io.StringIO()
            with mock.patch.object(wol, "_sudoers_file_look", lambda path: "unknown"):
                wol.power_sudoers_status(out, os_name, lambda: rules)
            self.assertIn("sudo rule: /etc/sudoers.d/wol-power-alice cannot be looked at as this account; sudo "
                          + words if os_name == "macos" else words, out.getvalue())
            self.assertNotIn(" is cannot ", out.getvalue())
            self.assertEqual("wol setup boot" in out.getvalue(), os_name == "linux")
        for look, words in (("present", "wol-power-alice is there; sudo"), ("absent", "wol-power-alice is not there; sudo")):
            out = io.StringIO()
            with mock.patch.object(wol, "_sudoers_file_look", lambda path: look):
                wol.power_sudoers_status(out, "macos", lambda: None)
            self.assertIn(words, out.getvalue())


    def test_status_names_the_rule_of_05(self):
        old = "User alice may run:\n    (root) NOPASSWD: /sbin/shutdown -h +1, /sbin/shutdown -r +1\n"
        out = io.StringIO()
        with mock.patch.object(wol, "_sudoers_file_look", lambda path: "unknown"):
            wol.power_sudoers_status(out, "macos", lambda: old)
        self.assertIn("does not let this account run them", out.getvalue())
        self.assertIn("the rule of wol 0.5", out.getvalue())
        self.assertIn("wol setup power on is run again here", out.getvalue())

    def test_a_05_rule_that_was_kept_is_said_so(self):
        self.words["on"] = "kept"
        with self.assertRaises(wol.OldRuleKept) as cm:
            self.on()
        self.assertIn("the rule of wol 0.5 is in /etc/sudoers.d/wol-power-alice as before", str(cm.exception))

    def test_a_broad_rule_lets_the_commands_too(self):
        for listing in ("User alice may run:\n    (ALL) NOPASSWD: ALL\n", "User alice may run:\n    (ALL : ALL) NOPASSWD: ALL\n"):
            self.assertTrue(wol.power_rule_applies("linux", listing), listing)
        self.assertFalse(wol.power_rule_applies("linux", "User alice may run:\n    (ALL) ALL\n"))     # with a password
        self.assertFalse(wol.power_rule_applies("linux", "User alice may run:\n    (bob) NOPASSWD: ALL\n"))

    def test_the_rule_of_05_is_replaced(self):
        self.words["on"] = "replaced"
        self.rules = self.listing()
        self.assertIn("sudo rule: in place (the rule of wol 0.5 was replaced)", self.on())


class SetupCommandTest(unittest.TestCase):
    """wol setup power on|off on macOS and Linux: the rule comes first, the switch only after it."""

    def setUp(self):
        self.path = set_switch(False)
        self.addCleanup(set_switch, False)
        self.calls = []

    def setup(self, *words, os_name="macos", on=None):
        def sudoers_on(out, os_name_):
            self.calls.append(("on", os.path.exists(self.path)))
            if on:
                raise on
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wol, "this_os", lambda *a: os_name), \
                mock.patch.object(wol, "power_sudoers_on", sudoers_on), \
                mock.patch.object(wol, "power_sudoers_off",
                                  lambda o, e: self.calls.append(("off", os.path.exists(self.path))) or self.off_ok), \
                mock.patch.object(wol, "power_sudoers_status", lambda o, n: self.calls.append(("status", None))):
            status = wol.main(["setup", "power"] + list(words), stdout=out, stderr=err)
        return status, out.getvalue(), err.getvalue()

    def test_the_switch_is_turned_on_only_after_the_rule(self):
        self.off_ok = True
        for os_name in ("macos", "linux"):
            set_switch(False)
            self.calls.clear()
            status, out, err = self.setup("on", os_name=os_name)
            self.assertEqual(status, wol.EXIT_OK, err)
            self.assertEqual(self.calls, [("on", False)])                       # the rule while the switch was still off
            self.assertTrue(os.path.exists(self.path))
            self.assertIn("one minute after asking, and within that minute have it done at once or cancel it", out)
            self.assertIn("no password is sent", out)
            self.assertIn("also from a shell of this account without wol", out)
            self.assertEqual(self.setup("on", os_name=os_name)[0], wol.EXIT_OK)    # again: the rule is looked at again
            self.assertEqual(self.calls[-1], ("on", True))

    def test_no_rule_means_the_switch_stays_off(self):
        status, out, err = self.setup("on", on=wol.LocalConfigError("sudo did not put it in place; shutdown and reboot "
                                                                    "stay off"))
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("stay off", err)
        self.assertFalse(os.path.exists(self.path))

    def test_no_rule_with_the_switch_already_on_says_that_it_stays_on(self):
        set_switch(True)                                                        # as an older wol left it
        status, out, err = self.setup("on", on=wol.LocalConfigError("sudo did not put it in place; shutdown and reboot "
                                                                    "stay off"))
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertNotIn("stay off", err)
        self.assertIn("the switch was already on and stays on, but shutdown and reboot requests are refused "
                      "(no-sudo-rule) until the rule is in place", err)
        self.assertTrue(os.path.exists(self.path))

    def test_off_turns_the_switch_off_first_and_says_when_the_rule_may_still_be_there(self):
        set_switch(True)
        self.off_ok = False
        status, out, err = self.setup("off")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(self.calls, [("off", False)])                          # the switch was already gone
        self.assertFalse(os.path.exists(self.path))
        self.off_ok = True
        self.assertEqual(self.setup("off")[0], wol.EXIT_OK)                     # (already off: the rule is looked at too)

    def test_windows_and_the_status(self):
        self.off_ok = True
        status, out, err = self.setup("on", os_name="windows")
        self.assertEqual((status, self.calls), (wol.EXIT_OK, []))
        self.assertIn("Windows asks for no password", out)
        self.setup(os_name="linux")
        self.assertEqual(self.calls, [("status", None)])

    def test_root_puts_no_rule_in_place(self):
        if os.name == "nt":
            self.skipTest("posix only")
        self.off_ok = True
        with mock.patch.object(os, "getuid", lambda: 0):
            status, out, err = self.setup("on")
        self.assertEqual((status, self.calls), (wol.EXIT_OK, []))
        self.assertIn("this is the switch of root", err)


if __name__ == "__main__":
    unittest.main()
