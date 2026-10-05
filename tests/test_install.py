"""QA-10: installing on another node uses the user's normal ssh (never the
wol key), puts the program at a fixed path and a launcher under the chosen
name (wol / wol-next), and reports failures."""

import io
import os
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
        self.assertIn('"$HOME/.local/bin/wol-next"', launcher_cmd[-1])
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


class InstallReviewFindingsTest(unittest.TestCase):
    """DEV-8 review 1: never the wol key on any OS or in any form; destination
    checks; an existing non-wol launcher (the bash version) is never
    overwritten silently; timeouts are exit 3."""

    def flat(self, steps):
        return [s[2] if isinstance(s, tuple) else s for s in steps]

    def test_no_wol_key_in_any_form_on_any_os(self):
        for os_name in ("macos", "windows", "linux"):
            for argv in self.flat(wol.install_steps("user@192.0.2.3", os_name, "wol", source="/s")):
                joined = " ".join(argv)
                self.assertNotIn("-i", argv, os_name)
                self.assertNotIn("IdentityFile", joined, os_name)
                self.assertNotIn(wol.key_path(), joined, os_name)

    def test_destination_with_at_sign_is_checked(self):
        for dest in ["-oProxyCommand=x@h", "user@-h", "us er@h", "user@h;id"]:
            with self.assertRaises(wol.InventoryError):
                wol.install_steps(dest, "macos", "wol", source="/s")

    def test_scp_has_end_of_options(self):
        for os_name in ("macos", "windows"):
            scp = [a for a in self.flat(wol.install_steps("user@192.0.2.3", os_name, "wol", source="/s")) if a[0] == "scp"][0]
            self.assertIn("--", scp)
            self.assertLess(scp.index("--"), scp.index("/s"))

    def test_existing_non_wol_launcher_is_refused_unless_replace(self):
        cmd = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s")[2][2][-1]
        self.assertIn("share/wol/wol.py", cmd)             # checks that an existing file is a wol launcher
        self.assertIn("exit 3", cmd)
        self.assertNotIn(".bash-bak", cmd)
        cmd = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s", replace=True)[2][2][-1]
        self.assertIn(".bash-bak", cmd)                    # keeps the old one as a backup
        win = wol.install_steps("User@192.0.2.10", "windows", "wol", source="/s")[2][2][-1]
        self.assertIn("share\\wol\\wol.py", win)

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_existing_launcher_check_really_works_in_sh(self):
        import os, subprocess, tempfile, shutil
        home = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(home, ".local", "bin"))
            target = os.path.join(home, ".local", "bin", "wol")
            with open(target, "w") as fh:
                fh.write("#!/bin/bash\n# the old bash version\n")
            step = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s")[2]
            env = dict(os.environ, HOME=home)
            r = subprocess.run(["/bin/sh", "-c", step[2][-1]], input=step[1].encode(), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(r.returncode, 3)
            with open(target) as fh:
                self.assertIn("old bash version", fh.read())
            step = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s", replace=True)[2]
            r = subprocess.run(["/bin/sh", "-c", step[2][-1]], input=step[1].encode(), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(target + ".bash-bak") as fh:
                self.assertIn("old bash version", fh.read())
            with open(target) as fh:
                self.assertIn("share/wol/wol.py", fh.read())
            r = subprocess.run(["/bin/sh", "-c", step[2][-1]], input=step[1].encode(), env=env,  # again: already ours
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(target + ".bash-bak") as fh:
                self.assertIn("old bash version", fh.read())                                   # backup not clobbered
            # a different non-wol file appears while a backup already exists: refuse, keep both
            with open(target, "w") as fh:
                fh.write("#!/bin/bash\n# another script\n")
            r = subprocess.run(["/bin/sh", "-c", step[2][-1]], input=step[1].encode(), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(r.returncode, 3)
            with open(target + ".bash-bak") as fh:
                self.assertIn("old bash version", fh.read())
            with open(target) as fh:
                self.assertIn("another script", fh.read())
        finally:
            shutil.rmtree(home)

    def test_install_timeout_is_exit_3(self):
        import subprocess

        def slow(argv, data):
            raise subprocess.TimeoutExpired(argv, 60)
        out, err = io.StringIO(), io.StringIO()
        status = wol.admin_main(["install", "user@192.0.2.3", "--os", "macos"], out, err, runner=slow)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("timed out", out.getvalue() + err.getvalue())

    def test_windows_version_step_quotes_the_path(self):
        last = wol.install_steps("User@192.0.2.10", "windows", "wol", source="/s")[-1][-1]
        self.assertIn('"%USERPROFILE%\\.local\\share\\wol\\wol.py"', last)


class SshAliasTest(unittest.TestCase):
    """An ssh alias of this machine is turned into user@host, which every node can use."""

    class P:
        def __init__(self, out):
            self.stdout = out

    def test_ssh_alias_target_reads_ssh_G(self):
        P = self.P
        alias = wol.ssh_alias_target("mini", runner=lambda argv: P(b"user me\nhostname 198.51.100.3\nport 22\n"))
        self.assertEqual(alias, ("me", "198.51.100.3"))
        self.assertIsNone(wol.ssh_alias_target("plain", runner=lambda argv: P(b"user me\nhostname plain\n")))
        seen = {}
        wol.ssh_alias_target("mini", runner=lambda argv: seen.setdefault("argv", argv) and P(b""))
        self.assertEqual(seen["argv"][-2:], ["--", "mini"])

    def test_alias_resolution_timeout_is_reported_not_raised(self):
        import subprocess

        def slow(argv):
            raise subprocess.TimeoutExpired(argv, 10)
        with self.assertRaises(wol.InventoryError):
            wol.ssh_alias_target("mini", runner=slow)

    def test_alias_compare_ignores_case_and_rejects_port_or_proxy(self):
        P = self.P
        self.assertIsNone(wol.ssh_alias_target("PC", runner=lambda a: P(b"user me\nhostname pc\nport 22\n")))
        for extra in (b"port 2222\n", b"proxyjump bastion\n"):
            with self.assertRaises(wol.InventoryError):
                wol.ssh_alias_target("mini", runner=lambda a, e=extra: P(b"user me\nhostname 198.51.100.3\nport 22\n" + e if b"port" not in e else b"user me\nhostname 198.51.100.3\n" + e))

    def test_setup_without_a_known_step_is_a_usage_error(self):
        for argv in ([], ["nope"], ["--install-to", "user@192.0.2.3", "--os", "macos"]):
            out, err = io.StringIO(), io.StringIO()
            self.assertEqual(wol.admin_main(argv, out, err, runner=lambda *a: self.fail("ran something")), wol.EXIT_USAGE, argv)
            self.assertIn("usage:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
