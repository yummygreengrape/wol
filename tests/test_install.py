"""QA-10: installing on another node uses the user's normal ssh (never the
wol key), puts the program at a fixed path and a launcher under the chosen
name (wol / wol-next), and reports failures."""

import io
import unittest

from helpers import wol


class Proc:
    def __init__(self, rc=0, out=b"", err=b""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class InstallTest(unittest.TestCase):
    def test_macos_steps(self):
        steps = wol.install_steps("user@192.0.2.3", "macos", "wol-next", source="/src/wol.py")
        flat = [s[2] if isinstance(s, tuple) else s for s in steps]
        for argv in flat:
            self.assertNotIn("-i", argv)                       # never the wol key
            self.assertNotIn(wol.key_path(), argv)
            self.assertIn(argv[0], ("ssh", "scp"))
        self.assertIn("user@192.0.2.3:.local/share/wol/wol.py", flat[1])
        launcher_text, launcher_cmd = steps[2][1], steps[2][2]
        self.assertIn('/usr/bin/python3 "$HOME/.local/share/wol/wol.py"', launcher_text)
        self.assertIn("~/.local/bin/wol-next", launcher_cmd[-1])
        self.assertEqual(flat[-1][-1], "~/.local/bin/wol-next --version")

    def test_windows_steps(self):
        steps = wol.install_steps("User@192.0.2.10", "windows", "wol", source="/src/wol.py")
        launcher_text, launcher_cmd = steps[2][1], steps[2][2]
        self.assertEqual(launcher_text, '@python "%USERPROFILE%\\.local\\share\\wol\\wol.py" %*\r\n')
        self.assertIn("wol.cmd", launcher_cmd[-1])
        self.assertIn("User@192.0.2.10:.local/share/wol/wol.py", steps[1])

    def test_body_path_does_not_depend_on_the_name(self):
        a = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s")[1]
        b = wol.install_steps("user@192.0.2.3", "macos", "wol-next", source="/s")[1]
        self.assertEqual(a, b)

    def test_bad_arguments(self):
        for dest, os_name, name in [("-oProxyCommand=x", "macos", "wol"), ("user@192.0.2.3", "beos", "wol"),
                                    ("user@192.0.2.3", "macos", "other"), ("al;ias", "macos", "wol")]:
            with self.assertRaises(wol.InventoryError):
                wol.install_steps(dest, os_name, name, source="/s")
        self.assertTrue(wol.install_steps("mini-alias", "macos", "wol", source="/s"))     # plain ssh alias is fine

    def test_run_install_feeds_launcher_on_stdin_and_reports(self):
        calls = []

        def runner(argv, data):
            calls.append((argv, data))
            return Proc(0, b"wol 0.1.0 (inventory format 1, protocol 1)\n")
        out = io.StringIO()
        status = wol.run_install(wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s"), runner, out)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(len(calls), 4)
        self.assertIsNotNone(calls[2][1])
        self.assertIn(b"#!/bin/sh", calls[2][1])
        self.assertIn("installed: wol 0.1.0", out.getvalue())

    def test_run_install_stops_at_first_failure(self):
        calls = []

        def runner(argv, data):
            calls.append(argv)
            return Proc(1, b"", b"scp: permission denied\x1b[31m\n") if argv[0] == "scp" else Proc(0)
        out = io.StringIO()
        status = wol.run_install(wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s"), runner, out)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(len(calls), 2)
        self.assertIn("permission denied", out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())


if __name__ == "__main__":
    unittest.main()
