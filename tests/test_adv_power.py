"""ADV-1: hostile forms of the requests who, shutdown and reboot are refused
before any program is started; what a program prints never reaches the answer
except as checked names and fixed words. (What a macOS or Linux node does with
a request body: tests/test_sudoers_power.py.)"""

import io
import os
import subprocess
import unittest
from unittest import mock

from helpers import NOW, wol

_HOME = {}


def _no_real_sudo(argv, env, timeout=None):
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
    _HOME["sudo"] = mock.patch.object(wol, "run_sudo_power", _no_real_sudo)        # no test may reach the real sudo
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



if __name__ == "__main__":
    unittest.main()
