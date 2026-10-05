"""QA-9: the requests who, shutdown and reboot on the node that receives them.
Every program serve starts is started by its absolute path with an
environment made by serve (nothing from the session); who answers with names
and kinds of session only; "nobody is logged in" is said only when the
program said so in the known form; Windows shuts down or restarts without a
password; a macOS or Linux node refuses shutdown and reboot in this version
without running anything or reading its standard input."""

import io
import os
import sys
import time
import unittest
from unittest import mock

from helpers import NOW, sample_inventory, wol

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
    def test_macos_answers_with_names_and_kinds_only(self):
        status, first, body = self.serve("wol/1 who")
        self.assertEqual((status, first), (wol.EXIT_OK, "OK who users 3 unparsed 0"))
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
        self.assertEqual(self.serve("wol/1 who")[:2], (wol.EXIT_OK, "OK who users 0 unparsed 0"))
        self.query_answer = (1, b"", b"who: /var/run/utmpx: No such file or directory\n")
        status, first, body = self.serve("wol/1 who")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(first.startswith("ERR query-failed"), first)
        self.assertNotIn("utmpx", first + body)                                 # what the program wrote is not passed on

    def test_windows_nobody_only_in_the_form_that_was_measured(self):
        self.query_answer = QUSER_NOBODY
        self.assertEqual(self.serve("wol/1 who", "windows")[:2], (wol.EXIT_OK, "OK who users 0 unparsed 0"))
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
        self.assertEqual((status, first), (wol.EXIT_OK, "OK who users 3 unparsed 0"))
        self.assertEqual(body, "user alice console\nuser bob remote\nuser carol disconnected\n")
        for leaked in ("9:12", "10/5/2026", "rdp-tcp#0", "Active", ">"):
            self.assertNotIn(leaked, body)
        self.query_answer = (1, QUSER_USERS.encode(), b"")                      # rows are read whatever the exit status
        self.assertEqual(self.serve("wol/1 who", "windows")[1], "OK who users 3 unparsed 0")

    def test_a_session_that_cannot_be_read_is_counted_never_dropped(self):
        rows = QUSER_USERS + (" john doe              console             4  Active      none   10/5/2026 9:40 AM\r\n"    # a blank
                              " \ud55c\uae00                  console             5  Active      none   10/5/2026\r\n"
                              " services                                  x\r\n")
        self.query_answer = (0, rows.encode("cp949", "replace"), b"")           # as an OEM code page would send it
        status, first, body = self.serve("wol/1 who", "windows")
        self.assertEqual((status, first), (wol.EXIT_OK, "OK who users 3 unparsed 3"))
        self.assertEqual(body.count("\n"), 3)
        self.query_answer = (0, b"  leading blank line  console  Oct  1 22:49\nx\n" + b"n" * 65 + b" console Oct  1 22:49\n", b"")
        self.assertEqual(self.serve("wol/1 who")[1], "OK who users 0 unparsed 3")    # macOS: odd line, short line, long name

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
        self.power_answer = 1190                                                # e.g. a shutdown is already scheduled
        status, first, body = self.serve("wol/1 shutdown", "windows")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(first.startswith("ERR power-failed shutdown.exe exited 1190"), first)
        self.power_answer = None                                                # not ended in time: neither yes nor no
        status, first, body = self.serve("wol/1 reboot", "windows")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(first.startswith("ERR power-unknown"), first)
        self.assertIn("not known", first)

    def test_macos_and_linux_refuse_without_running_anything_or_reading_standard_input(self):
        for os_name in ("macos", "linux"):
            for request in ("wol/1 shutdown", "wol/1 reboot"):
                status, first, body = self.serve(request, os_name)              # (NoReadStdin fails the test if it is read)
                self.assertEqual((status, body), (wol.EXIT_FAIL, ""))
                self.assertTrue(first.startswith("ERR unsupported"), first)
                self.assertNotEqual(first, "ERR bad-request not a wol request")  # not what an older wol answers
        self.assertEqual(self.calls, [])


class RunnersTest(unittest.TestCase):
    """The two ways serve starts a program, with real processes."""

    def env(self):
        keep = ("SystemRoot", "SYSTEMROOT", "PATH") if os.name == "nt" else ()
        return dict({k: os.environ[k] for k in keep if k in os.environ}, WOL_TEST_MARK="given")

    def test_query_returns_what_the_program_wrote_and_gives_it_only_the_environment_passed(self):
        code = "import os, sys; sys.stdout.write(os.environ.get('WOL_TEST_MARK', '') + '|' + os.environ.get('WOL_TEST_TRAP', '-')); sys.stderr.write('e'); sys.exit(3)"
        with mock.patch.dict(os.environ, {"WOL_TEST_TRAP": "inherited"}):
            status, out, err = wol.run_query([sys.executable, "-c", code], self.env())
        self.assertEqual((status, out, err), (3, b"given|-", b"e"))

    def test_query_kills_a_program_that_does_not_end_in_time(self):
        started = time.monotonic()
        with self.assertRaises(wol.RequestError) as caught:
            wol.run_query([sys.executable, "-c", "import time; time.sleep(30)"], self.env(), timeout=0.5)
        self.assertLess(time.monotonic() - started, 10)
        self.assertEqual((caught.exception.code, caught.exception.status), ("query-failed", wol.EXIT_FAIL))
        with self.assertRaises(wol.RequestError) as caught:
            wol.run_query([os.path.join(os.sep, "nonexistent", "who")], {})
        self.assertIn("cannot run who", str(caught.exception))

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


if __name__ == "__main__":
    unittest.main()
