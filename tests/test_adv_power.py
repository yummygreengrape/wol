"""ADV-1: hostile forms of the requests who, shutdown and reboot are refused
before any program is started; what a program prints never reaches the answer
except as checked names and fixed words; on macOS the holder of a wol key
gets one password attempt per wait, however the requests are sent and
whatever the record of attempts has been turned into."""

import io
import json
import os
import subprocess
import threading
import time
import unittest
from unittest import mock

from helpers import NOW, wol

_HOME = {}
REAL_RUN_SUDO = wol.run_sudo                        # (only given stand-in programs, never sudo itself)


def _no_real_sudo(argv, env, password_line, timeout=None):
    raise AssertionError("a test reached the real sudo: %r" % (argv[:1],))



def setUpModule():                                 # (see tests/test_power.py: never the switch in the real home)
    import shutil
    import tempfile
    _HOME["folder"] = tempfile.mkdtemp()
    _HOME["patch"] = mock.patch.object(wol, "account_home", lambda: _HOME["folder"])
    _HOME["env"] = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": os.path.join(_HOME["folder"], "env-config"),
                                                "HOME": os.path.join(_HOME["folder"], "env-home"),
                                                "USERPROFILE": os.path.join(_HOME["folder"], "env-profile")})
    _HOME["env"].start()
    _HOME["patch"].start()
    _HOME["sudo"] = mock.patch.object(wol, "run_sudo", _no_real_sudo)        # no test may reach the real sudo
    _HOME["sudo"].start()
    path = wol.power_flag_path()
    assert path.startswith(_HOME["folder"] + os.sep), "the switch path is not under the temporary home: %r" % path
    os.makedirs(os.path.dirname(path))
    with open(path, "w") as fh:
        fh.write("on\n")
    _HOME["cleanup"] = lambda: shutil.rmtree(_HOME["folder"], True)


def tearDownModule():
    _HOME["sudo"].stop()
    _HOME["patch"].stop()
    _HOME["env"].stop()
    _HOME["cleanup"]()


HOSTILE = [
    "wol/1 shutdown x", "wol/1 shutdown; id", "wol/1 reboot && id", "wol/1 shutdown\n", "wol/1 shutdown\nwol/1 reboot",
    "wol/1 who -a", "wol/1 who am i", "wol/1 who|id", "wol/1 reboot now", "wol/1 shutdown -h now", "wol/1 shutdown /s",
    "wol/2 shutdown", "wol/2 who", "wol/01 reboot x", "WOL/1 shutdown", "wol/1 Shutdown", "wol/1 shutdown ", " wol/1 reboot",
    "wol/1 shutdown" + " " * 300, "wol/1 who " + "a" * 300, "wol/1 poweroff", "wol/1 halt", "wol/1 shutdown\x00",
    "wol/1 reboot $(id)", "wol/1 reboot `id`", "wol/1 who\twho", "shutdown", "sudo shutdown -h now", "shutdown /s /t 0",
]


class HostilePowerRequestTest(unittest.TestCase):
    def serve(self, request, os_name, query=None, power=None):
        out = io.BytesIO()
        boom = mock.Mock(side_effect=AssertionError("no process may be started"))

        class NoStdin:
            def read(self, *a):
                raise AssertionError("standard input must not be read")
        with mock.patch.object(subprocess, "run", boom), mock.patch.object(subprocess, "Popen", boom), \
                mock.patch.object(os, "system", boom), mock.patch.object(wol, "_win_values", lambda: ("C:\\W\\System32", "C:\\W", "PC")):
            status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, NoStdin(), out, os.path.join(os.sep, "nonexistent", "inv.json"),
                               now=NOW, os_name=os_name, query=query or boom, power=power or boom)
        first, _, body = out.getvalue().partition(b"\n")
        return status, first.decode("utf-8", "replace"), body.decode("utf-8", "replace")

    def test_hostile_forms_run_nothing_on_any_os(self):
        for os_name in ("windows", "macos", "linux"):
            for request in HOSTILE:
                status, first, body = self.serve(request, os_name)              # (boom fails the test if anything runs)
                self.assertNotEqual(status, wol.EXIT_OK, repr(request))
                self.assertTrue(first.startswith("ERR "), (request, first))
                self.assertEqual(body, "")
                if request.startswith("wol/2") or request.startswith("wol/01"):
                    self.assertEqual(status, wol.EXIT_VERSION if request.startswith("wol/2") else wol.EXIT_USAGE, request)
                else:
                    self.assertEqual((status, first), (wol.EXIT_USAGE, "ERR bad-request " + first[len("ERR bad-request "):]), request)

    def test_what_the_programs_print_is_not_passed_on(self):
        escapes = b"\x1b[2J\x1b]0;title\x07"
        rows = (b"evil\x1b[31m console Oct  1 22:49 \n"                           # a control character in a name
                b"ok console Oct  1 22:49 \n"
                b"a;id ttys001 Oct  1 22:50 (host$(id))\n"                        # shell characters are just characters
                + escapes + b"\n")
        status, first, body = self.serve("wol/1 who", "macos", query=lambda argv, env: (0, rows, escapes + b"who: warning\n"))
        self.assertEqual((status, first), (wol.EXIT_OK, "OK who users 2 unparsed 2 power on"))
        self.assertEqual(body, "user ok console\nuser a;id remote\n")            # printable, without blanks: passed as text
        self.assertNotIn("\x1b", first + body)
        self.assertNotIn("host$(id)", body)
        status, first, body = self.serve("wol/1 who", "macos", query=lambda argv, env: (2, b"", escapes + b"secret path /x/y\n"))
        self.assertEqual(first, "ERR query-failed who exited 2")                # the program's own words are not repeated
        status, first, body = self.serve("wol/1 who", "windows", query=lambda argv, env: (1, b"", escapes + b"Error 5\r\n"))
        self.assertNotIn("\x1b", first)
        self.assertNotIn("Error 5", first)

    def test_a_flood_of_sessions_is_cut_off(self):
        rows = b"".join(b"user%d console Oct  1 22:49 \n" % i for i in range(100000))
        status, first, body = self.serve("wol/1 who", "macos", query=lambda argv, env: (0, rows[:65536], b""))
        self.assertEqual(status, wol.EXIT_OK)
        self.assertLess(len(body), 100000)

    def test_the_real_runner_returns_a_bounded_amount(self):
        # (all of the output is read, which costs memory; what is passed on is cut. The programs are who and quser.)
        import sys
        keep = {k: os.environ[k] for k in ("SystemRoot", "SYSTEMROOT", "PATH") if os.name == "nt" and k in os.environ}
        status, out, err = wol.run_query([sys.executable, "-c", "import sys; sys.stdout.write('x' * 300000); sys.stderr.write('e' * 300000)"], keep)
        self.assertEqual((status, len(out), len(err)), (0, 65536, 4096))


class NoStdin:
    def read(self, *a):
        raise AssertionError("standard input must not be read")

    def fileno(self):
        raise AssertionError("standard input must not be touched")


class MacPasswordAttackTest(unittest.TestCase):
    def setUp(self):
        self.lock = wol.power_lock_path()
        self.assertTrue(self.lock.startswith(_HOME["folder"] + os.sep))
        self.clear()
        self.addCleanup(self.clear)
        self.now = 2_000_000.0
        self.status = 1
        self.calls = []

    def clear(self):
        import shutil
        for path in (self.lock, self.lock + ".lock"):
            if os.path.islink(path) or os.path.isfile(path):
                os.chmod(path, 0o600) if not os.path.islink(path) else None
                os.remove(path)
            elif os.path.isdir(path):
                shutil.rmtree(path)

    def put(self, raw):
        with open(self.lock, "wb") as fh:
            fh.write(raw if isinstance(raw, bytes) else json.dumps(raw).encode())

    def raw(self):
        with open(self.lock, "rb") as fh:
            return fh.read()

    def sudo(self, argv, env, line, timeout=None):
        self.calls.append((list(argv), dict(env), line))
        return self.status

    def serve(self, request="wol/1 shutdown", body=b"guess\n", stdin=None, sudo=None):
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, io.BytesIO(body) if stdin is None else stdin, out,
                           os.path.join(os.sep, "nonexistent", "inv.json"), now=NOW, os_name="macos",
                           sudo=sudo or self.sudo, clock=lambda: self.now)
        return status, out.getvalue().partition(b"\n")[0].decode()

    @unittest.skipIf(os.name == "nt", "the macOS path under contention. On Windows the exclusive create of the lock file "
                                      "fails with PermissionError while another thread is deleting it (measured), and "
                                      "the answer is then 'nothing was tried' instead of 'locked'")
    def test_requests_that_arrive_together_get_one_attempt_between_them(self):
        entered, release, answers = threading.Event(), threading.Event(), []

        def slow_sudo(argv, env, line, timeout=None):
            self.calls.append(line)
            entered.set()
            release.wait(20)
            return 1

        def one(n):
            answers.append(self.serve(body=b"guess-%d\n" % n, sudo=slow_sudo)[1])
        threads = [threading.Thread(target=one, args=(n,)) for n in range(12)]
        for t in threads:
            t.start()
        self.assertTrue(entered.wait(10))
        deadline = time.time() + 10
        while len(answers) < 11 and time.time() < deadline:                    # the other eleven are answered while
            time.sleep(0.02)                                                    # that one sudo has not ended
        self.assertEqual((len(answers), len(self.calls)), (11, 1))
        for first in answers:
            self.assertEqual(first, "ERR locked 30 seconds until the next attempt")
        self.assertEqual(json.loads(self.raw())["tries"], 1)
        self.assertEqual(self.serve(body=b"the right one\n", stdin=NoStdin())[1][:11], "ERR locked ")    # and so is this
        release.set()
        for t in threads:
            t.join(10)
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(sorted(a[:16] for a in answers)[-1], "ERR power-denied")
        self.assertEqual(json.loads(self.raw())["tries"], 1)

    def test_a_sudo_that_cannot_be_started_is_counted_and_the_answer_says_how_long(self):
        programs = lambda os_name: ({"who": "/usr/bin/who", "sudo": os.path.join(os.sep, "nonexistent", "sudo"),
                                     "power": "/sbin/shutdown"}, dict(wol.POSIX_PROGRAM_ENV))
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 shutdown"}, io.BytesIO(b"guess\n"), out, "x", now=NOW,
                           os_name="macos", programs=programs, sudo=REAL_RUN_SUDO, clock=lambda: self.now)
        first = out.getvalue().decode().strip()
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(first.startswith("ERR power-failed cannot run sudo ("), first)
        self.assertTrue(first.endswith("; next attempt in 30 seconds"), first)
        self.assertEqual(json.loads(self.raw()), {"tries": 1, "at": self.now})
        self.assertEqual(self.serve(stdin=NoStdin())[1], "ERR locked 30 seconds until the next attempt")

    def test_the_time_written_down_is_the_moment_of_writing_not_of_arrival(self):
        times = [self.now, self.now + 9, self.now + 9]                          # the look, the look under the lock, the write

        out = io.BytesIO()
        wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 shutdown"}, io.BytesIO(b"guess\n"), out, "x", now=NOW, os_name="macos",
                  sudo=self.sudo, clock=lambda: times.pop(0) if len(times) > 1 else times[0])
        self.assertEqual(json.loads(self.raw()), {"tries": 1, "at": self.now + 9})     # (a body that came in slowly)

    def test_a_serve_that_dies_inside_sudo_has_still_used_its_attempt(self):
        def dying_sudo(argv, env, line, timeout=None):
            raise KeyboardInterrupt                                             # (stands for the process being killed)
        with self.assertRaises(KeyboardInterrupt):
            self.serve(sudo=dying_sudo)
        self.assertEqual(json.loads(self.raw()), {"tries": 1, "at": self.now})
        self.assertEqual(self.serve(stdin=NoStdin())[1], "ERR locked 30 seconds until the next attempt")

    def test_a_record_that_is_not_what_wol_writes_is_never_no_attempts(self):
        ok = {"tries": 1, "at": 0}
        shapes = [b"", b" ", b"not json", b"[]", b"null", b"0", b'"x"', b"{}", b'{"tries": 1}', b'{"at": 0}',
                  dict(ok, extra=1), dict(ok, tries=0), dict(ok, tries=-1), dict(ok, tries=101), dict(ok, tries=10 ** 30),
                  dict(ok, tries=1.0), dict(ok, tries="1"), dict(ok, tries=True), dict(ok, tries=None), dict(ok, tries=[1]),
                  dict(ok, at="0"), dict(ok, at=None), dict(ok, at=True), dict(ok, at=[0]),
                  b'{"tries": 1, "at": NaN}', b'{"tries": 1, "at": Infinity}', b'{"tries": 1, "at": -Infinity}',
                  b'{"tries": 1, "at": 1e999}', b'{"tries": 1, "at": 1' + b"0" * 400 + b"}",
                  b'{"tries": 1, "at": 0, "tries": 0}', b'{"tries": 1, "at": 0}' + b" " * 4096,
                  b"[" * 3000 + b"]" * 3000, b'\xff\xfe{"tries": 1, "at": 0}', b'{"tries": 1, "at": 0}\x00']
        for shape in shapes:
            self.put(shape)
            before = self.raw()
            for request in ("wol/1 shutdown", "wol/1 reboot"):
                status, first = self.serve(request, stdin=NoStdin())
                self.assertEqual(status, wol.EXIT_FAIL, before[:40])
                self.assertTrue(first.startswith("ERR lock-record the record of password attempts "), (before[:40], first))
                self.assertTrue(first.endswith("; remove ~/.config/wol/power-lock.json on that node"), first)
            self.assertEqual(self.raw(), before)                                # left for a person to look at
        self.assertEqual(self.calls, [])
        self.assertNotIn(_HOME["folder"], first)                                # no absolute path, no account name

    def test_a_record_that_is_not_a_plain_file_is_never_no_attempts(self):
        os.mkdir(self.lock)
        self.assertTrue(self.serve(stdin=NoStdin())[1].startswith("ERR lock-record "))
        os.rmdir(self.lock)
        if os.name != "nt":
            target = self.lock + ".elsewhere"
            self.addCleanup(lambda: os.path.exists(target) and os.remove(target))
            for content in ('{"tries": 1, "at": 0}', None):                     # a link to a good record, a dangling link
                if content:
                    with open(target, "w") as fh:
                        fh.write(content)
                elif os.path.exists(target):
                    os.remove(target)
                os.symlink(target, self.lock)
                self.assertTrue(self.serve(stdin=NoStdin())[1].startswith("ERR lock-record "), content)
                self.assertTrue(os.path.islink(self.lock))
                os.remove(self.lock)
            if os.geteuid() != 0:
                self.put({"tries": 1, "at": 0})
                os.chmod(self.lock, 0)
                self.assertTrue(self.serve(stdin=NoStdin())[1].startswith("ERR lock-record "))
        self.assertEqual(self.calls, [])

    def test_a_record_from_the_future_refuses_and_its_wait_starts_now(self):
        for tries, wait in ((1, 30), (3, 120), (99, 3600)):
            self.clear()
            self.now = 2_000_000.0
            self.put({"tries": tries, "at": self.now + 10 ** 9})                # the clock was set back, or it was edited
            self.assertEqual(self.serve(stdin=NoStdin())[1], "ERR locked %d seconds until the next attempt" % wait)
            self.assertEqual(json.loads(self.raw()), {"tries": tries, "at": self.now})          # not for 30 years
            self.now += wait - 1
            self.assertEqual(self.serve(stdin=NoStdin())[1], "ERR locked 1 seconds until the next attempt")
            self.assertEqual(self.calls, [])
            self.now += 1
            self.assertTrue(self.serve()[1].startswith("ERR power-denied"))
            self.assertEqual(json.loads(self.raw())["tries"], tries + 1)
            self.calls.clear()
        self.put({"tries": 100, "at": self.now + 10 ** 9})                      # locked out stays locked out
        before = self.raw()
        self.assertTrue(self.serve(stdin=NoStdin())[1].startswith("ERR locked-out 100 "))
        self.assertEqual(self.raw(), before)

    def test_an_old_record_still_counts_the_attempts_in_a_row(self):
        self.put({"tries": 7, "at": -5.5})                                      # long ago: no wait left,
        self.assertEqual(self.serve()[1], "ERR power-denied sudo exited 1; next attempt in 3600 seconds")     # but the 8th
        self.assertEqual(json.loads(self.raw()), {"tries": 8, "at": self.now})

    def test_refusals_and_bad_bodies_never_add_to_the_count_or_reach_sudo(self):
        self.serve()                                                            # one attempt
        before = self.raw()
        for body in (b"", b"a\nb\n", b"x" * 5000, b"right\n"):
            for _ in range(50):
                self.assertTrue(self.serve(body=body)[1].startswith("ERR locked 30 "))
        self.assertEqual((self.raw(), len(self.calls)), (before, 1))
        self.now += 30
        for body in (b"", b"\n", b"a\nb\n", b"a\rb\n", b"x" * 5000, b"\x00\n"):
            self.assertTrue(self.serve(body=body)[1].startswith("ERR bad-body "), body[:8])
        self.assertEqual((self.raw(), len(self.calls)), (before, 1))

    def test_whatever_the_body_is_only_the_fixed_command_is_run(self):
        self.status = 0
        for body in (b"-h now\n", b"$(reboot)\n", b"`id`; /sbin/reboot\n", b"x' /sbin/shutdown -h now '\n", b"\xff\xfe\x80\n",
                     b"--\n", b" \n", b"\t-S\n", "암호 🔑\n".encode()):
            status, first = self.serve("wol/1 reboot", body=body)
            self.assertEqual((status, first), (wol.EXIT_OK, "OK reboot in 1 minute"))
            argv, env, line = self.calls[-1]
            self.assertEqual(argv, ["/usr/bin/sudo", "-k", "-S", "-p", "", "/sbin/shutdown", "-r", "+1"])
            self.assertEqual((env, line), ({"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}, body))

    def test_a_body_that_never_comes_is_refused_and_is_not_an_attempt(self):
        r, w = os.pipe()
        stdin = os.fdopen(r, "rb", buffering=0)
        # Tidying up, in this order: first the end of input, which lets the thread that is still reading end, and
        # only then the reading side. (With the other order this test hung once on Windows, in 1 of 5 runs; closing
        # the reading side under a read that is still waiting is the likely cause, it was not reproduced.)
        self.addCleanup(stdin.close)
        self.addCleanup(os.close, w)
        os.write(w, b"half a li")
        started = time.monotonic()                # (not the wall clock: the machine may sleep in between)
        with mock.patch.object(wol, "POWER_BODY_TIMEOUT", 0.3):
            status, first = self.serve(stdin=stdin)
        self.assertEqual((status, first), (wol.EXIT_FAIL, "ERR bad-body the request body is the password on one line of at "
                                                          "most 1023 bytes (timeout)"))        # 3, not 2: nothing was wrong with its form
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual((self.calls, os.path.exists(self.lock)), ([], False))

    @unittest.skipIf(os.name == "nt", "the lock that is let go of when its holder dies is POSIX (fcntl); the macOS path "
                                      "is not reached on Windows")
    def test_a_lock_file_left_behind_lets_one_request_through_and_only_one(self):
        # A file left by a serve that died is not a lock that anyone holds. (It used to be taken over when it was
        # older than a minute, and requests that arrived together then each took it over from the other.)
        for age in (0, 3600):
            for round_ in range(15):
                self.clear()
                del self.calls[:]
                with open(self.lock + ".lock", "w") as fh:
                    fh.write("left behind\n")
                os.utime(self.lock + ".lock", (time.time() - age, time.time() - age))
                answers = []
                threads = [threading.Thread(target=lambda: answers.append(self.serve()[1])) for _ in range(12)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(20)
                self.assertEqual((len(self.calls), json.loads(self.raw())["tries"]), (1, 1), (age, round_, sorted(answers)))
                self.assertEqual(sorted(a[:16] for a in answers), ["ERR locked 30 se"] * 11 + ["ERR power-denied"])

    @unittest.skipIf(os.name == "nt", "the lock that is let go of when its holder dies is POSIX (fcntl)")
    def test_a_lock_held_by_another_process_means_nothing_is_tried_until_that_process_is_gone(self):
        import sys
        os.makedirs(os.path.dirname(self.lock), exist_ok=True)
        code = ("import fcntl, os, sys, time\n"
                "fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)\n"
                "fcntl.flock(fd, fcntl.LOCK_EX)\n"
                "print('held', flush=True)\n"
                "time.sleep(60)\n")
        holder = subprocess.Popen([sys.executable, "-c", code, self.lock + ".lock"], stdout=subprocess.PIPE)
        self.addCleanup(lambda: (holder.kill(), holder.wait(10), holder.stdout.close()))
        self.assertEqual(holder.stdout.readline(), b"held\n")
        with mock.patch.object(wol, "SERVE_LOCK_WAIT", 0.2):
            status, first = self.serve()
            self.assertEqual((status, first), (wol.EXIT_FAIL, "ERR lock-record the record of password attempts is in use by "
                                                              "another request; nothing was tried"))
            self.assertEqual((self.calls, os.path.exists(self.lock)), ([], False))
            holder.kill()                                                       # it dies holding the lock
            holder.wait(10)
            self.assertTrue(self.serve()[1].startswith("ERR power-denied"))     # nobody has to clear anything away
        self.assertEqual((len(self.calls), json.loads(self.raw())["tries"]), (1, 1))

    @unittest.skipIf(os.name == "nt", "POSIX file modes")
    def test_the_record_and_its_lock_file_are_this_accounts_only(self):
        # Another local account that could open the lock file could hold the lock and keep every request refused.
        old = os.umask(0)
        self.addCleanup(os.umask, old)
        self.serve()
        for path in (self.lock, self.lock + ".lock"):
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600, path)

    @unittest.skipUnless(os.name == "nt", "where there is no fcntl (not a Mac) the lock is a file that exists")
    def test_a_lock_file_that_stays_means_nothing_is_tried(self):
        with open(self.lock + ".lock", "w") as fh:
            fh.write("held\n")
        with mock.patch.object(wol, "SERVE_LOCK_WAIT", 0.2):
            status, first = self.serve()
            self.assertEqual((status, first), (wol.EXIT_FAIL, "ERR lock-record the record of password attempts is in use by "
                                                              "another request; nothing was tried"))
            self.assertEqual((self.calls, os.path.exists(self.lock)), ([], False))
            self.put({"tries": 2, "at": self.now})                              # and a refusal does not need the lock
            self.assertEqual(self.serve(stdin=NoStdin())[1], "ERR locked 60 seconds until the next attempt")


if __name__ == "__main__":
    unittest.main()
