"""QA-5: installing on another node uses the user's normal ssh (never the
wol key), looks before it copies anything, puts the program at a fixed path
and a launcher under the chosen name (wol / wol-next), puts wol on the PATH
there, ends with the one-line ssh command, and reports failures."""

import io
import os
import sys
import unittest

from helpers import wol


class Proc:
    def __init__(self, rc=0, out=b"", err=b""):
        self.returncode, self.stdout, self.stderr = rc, out, err


LOOK, MKDIR, COPY, LAUNCHER, PATH, VERSION = range(6)       # the order of the install steps
VERSION_LINE = ("wol %s (inventory format 1, protocol 1)\n" % wol.VERSION).encode()


def remote(step):
    """The command a step runs on the other node (last argv item)."""
    return (step[2] if isinstance(step, tuple) else step)[-1]


class InstallTest(unittest.TestCase):
    def test_macos_steps(self):
        steps = wol.install_steps("user@192.0.2.3", "macos", "wol-next", source="/src/wol.py")
        flat = [s[2] if isinstance(s, tuple) else s for s in steps]
        for argv in flat:
            self.assertNotIn("-i", argv)                       # never the wol key
            self.assertNotIn(wol.key_path(), argv)
            self.assertIn(argv[0], ("ssh", "scp"))
        self.assertEqual(len(steps), 6)
        self.assertIn("user@192.0.2.3:.local/share/wol/wol.py", flat[COPY])
        launcher_text, launcher_cmd = steps[LAUNCHER][1], steps[LAUNCHER][2]
        self.assertIn('/usr/bin/python3 "$HOME/.local/share/wol/wol.py"', launcher_text)
        self.assertIn('"$HOME/.local/bin/wol-next"', launcher_cmd[-1])
        self.assertEqual(remote(steps[PATH]), '/usr/bin/python3 "$HOME/.local/share/wol/wol.py" setup path')
        self.assertEqual(remote(steps[VERSION]), "wol-next --version")       # found through the PATH, like `ssh node wol ...`

    def test_windows_steps(self):
        steps = wol.install_steps("User@192.0.2.10", "windows", "wol", source="/src/wol.py")
        launcher_text, launcher_cmd = steps[LAUNCHER][1], steps[LAUNCHER][2]
        self.assertEqual(launcher_text, '@python "%USERPROFILE%\\.local\\share\\wol\\wol.py" %*\r\n')
        self.assertIn("wol.cmd", launcher_cmd[-1])
        self.assertIn("User@192.0.2.10:.local/share/wol/wol.py", steps[COPY])
        self.assertEqual(remote(steps[PATH]), 'python "%USERPROFILE%\\.local\\share\\wol\\wol.py" setup path')
        self.assertEqual(remote(steps[VERSION]), "wol --version")

    def test_body_path_does_not_depend_on_the_name(self):
        a = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s")[COPY]
        b = wol.install_steps("user@192.0.2.3", "macos", "wol-next", source="/s")[COPY]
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
            return Proc(0, VERSION_LINE)
        out = io.StringIO()
        status = wol.run_install(wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s"), runner, out)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual([c[0][0] for c in calls], ["ssh", "ssh", "scp", "ssh", "ssh", "ssh"])
        self.assertIsNotNone(calls[LAUNCHER][1])
        self.assertIn(b"#!/bin/sh", calls[LAUNCHER][1])
        self.assertIn("installed: wol %s" % wol.VERSION, out.getvalue())

    def test_run_install_stops_at_first_failure(self):
        calls = []

        def runner(argv, data):
            calls.append(argv)
            return Proc(1, b"", b"scp: permission denied\x1b[31m\n") if argv[0] == "scp" else Proc(0)
        out = io.StringIO()
        status = wol.run_install(wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s"), runner, out)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(len(calls), 3)                    # look, mkdir, scp: stopped there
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
        cmd = remote(wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s")[LAUNCHER])
        self.assertIn("share/wol/wol.py", cmd)             # checks that an existing file is a wol launcher
        self.assertIn("exit 3", cmd)
        self.assertNotIn(".bash-bak", cmd)
        cmd = remote(wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s", replace=True)[LAUNCHER])
        self.assertIn(".bash-bak", cmd)                    # keeps the old one as a backup
        for step in (LOOK, LAUNCHER):
            win = remote(wol.install_steps("User@192.0.2.10", "windows", "wol", source="/s")[step])
            self.assertIn("share\\wol\\wol.py", win)
            self.assertIn("exit 3", win)

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_existing_launcher_check_really_works_in_sh(self):
        import os, subprocess, tempfile, shutil
        home = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(home, ".local", "bin"))
            target = os.path.join(home, ".local", "bin", "wol")
            with open(target, "w") as fh:
                fh.write("#!/bin/bash\n# the old bash version\n")
            step = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s")[LAUNCHER]
            env = dict(os.environ, HOME=home)
            r = subprocess.run(["/bin/sh", "-c", step[2][-1]], input=step[1].encode(), env=env,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(r.returncode, 3)
            with open(target) as fh:
                self.assertIn("old bash version", fh.read())
            step = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s", replace=True)[LAUNCHER]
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

    def test_windows_path_step_quotes_the_path(self):
        step = remote(wol.install_steps("User@192.0.2.10", "windows", "wol", source="/s")[PATH])
        self.assertIn('"%USERPROFILE%\\.local\\share\\wol\\wol.py"', step)


class LookBeforeCopyTest(unittest.TestCase):
    """AC-6: an existing <name> that is not a wol launcher stops the install
    before anything is copied, and the refusal names choices that exist."""

    def run_install(self, steps, fail_at=None, err=b""):
        calls = []

        def runner(argv, data):
            calls.append(argv)
            return Proc(3, b"", err) if len(calls) - 1 == fail_at else Proc(0, VERSION_LINE)
        out = io.StringIO()
        return wol.run_install(steps, runner, out), calls, out.getvalue()

    def test_the_first_step_only_looks(self):
        for os_name, dest in (("macos", "user@192.0.2.3"), ("linux", "user@192.0.2.3"), ("windows", "User@192.0.2.10")):
            for replace in (False, True):
                steps = wol.install_steps(dest, os_name, "wol", source="/s", replace=replace)
                look = remote(steps[LOOK])
                self.assertIsInstance(steps[LOOK], list, os_name)              # nothing is sent on stdin
                for writes in ("mkdir", "cat >", "mv ", "chmod", "New-Item", "Set-Content", "Move-Item", "scp"):
                    self.assertNotIn(writes, look, (os_name, replace))
                self.assertIn("exit 3", look)
                self.assertEqual([i for i, st in enumerate(steps) if (st[2] if isinstance(st, tuple) else st)[0] == "scp"], [COPY])

    def test_a_refused_install_copies_nothing(self):
        steps = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s")
        status, calls, out = self.run_install(steps, fail_at=LOOK, err=b"existing ~/.local/bin/wol is not a wol launcher, ...\n")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(len(calls), 1)                                        # no mkdir, no scp, no launcher
        self.assertIn("not a wol launcher", out)

    @unittest.skipUnless(os.path.exists("/bin/sh"), "needs /bin/sh")
    def test_the_look_step_really_works_in_sh(self):
        import shutil
        import subprocess
        import tempfile
        home = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(home, ".local", "bin"))
            target = os.path.join(home, ".local", "bin", "wol")
            env = dict(os.environ, HOME=home)

            def look(replace=False, name="wol"):
                cmd = remote(wol.install_steps("user@192.0.2.3", "macos", name, source="/s", replace=replace)[LOOK])
                return subprocess.run(["/bin/sh", "-c", cmd], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(look().returncode, 0)                             # nothing there yet
            with open(target, "w") as fh:
                fh.write("#!/bin/sh\nexec /usr/bin/python3 \"$HOME/.local/share/wol/wol.py\" \"$@\"\n")
            self.assertEqual(look().returncode, 0)                             # ours
            with open(target, "w") as fh:
                fh.write("#!/bin/bash\n# some other script\n")
            before = sorted(os.listdir(os.path.join(home, ".local", "bin")))
            r = look()
            self.assertEqual(r.returncode, 3)
            self.assertIn(b"--name wol-next", r.stderr)
            self.assertIn(b"--replace", r.stderr)
            self.assertEqual(look(replace=True).returncode, 0)                 # will be moved aside later
            with open(target + ".bash-bak", "w") as fh:
                fh.write("# an older backup\n")
            r = look(replace=True)
            self.assertEqual(r.returncode, 3)
            self.assertIn(b"already there", r.stderr)
            os.remove(target + ".bash-bak")
            self.assertEqual(sorted(os.listdir(os.path.join(home, ".local", "bin"))), before)   # looking changed nothing
            with open(target) as fh:
                self.assertIn("some other script", fh.read())
        finally:
            shutil.rmtree(home)

    def test_the_last_step_must_answer_as_this_version(self):
        steps = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s")
        for answer in (b"wol 0.1.0 (inventory format 1, protocol 1)\n", b"wol: unknown host --version\n", b""):
            out = io.StringIO()
            status = wol.run_install(steps, lambda argv, data, a=answer: Proc(0, a), out)
            self.assertEqual(status, wol.EXIT_FAIL, answer)
            self.assertIn("not as this version", out.getvalue())
            self.assertIn("PATH", out.getvalue())
            self.assertNotIn("installed:", out.getvalue())

    def test_a_last_step_that_finds_no_command_points_at_the_path(self):
        steps = wol.install_steps("user@192.0.2.3", "macos", "wol", source="/s")
        status, calls, out = self.run_install(steps, fail_at=VERSION, err=b"zsh:1: command not found: wol\n")
        self.assertEqual((status, len(calls)), (wol.EXIT_FAIL, 6))
        self.assertIn("command not found", out)
        self.assertIn("wol setup path", out)
        status, calls, out = self.run_install(steps, fail_at=COPY, err=b"scp: failed\n")    # other steps: no such hint
        self.assertNotIn("wol setup path", out)

    def test_the_refusal_names_the_backup_file_that_would_be_made(self):
        self.assertIn("keep it as wol.bash-bak", wol._not_ours_text("wol", "~/.local/bin/wol", False))
        self.assertIn("keep it as wol.cmd.bash-bak", wol._not_ours_text("wol", "wol.cmd", False))
        win = remote(wol.install_steps("User@192.0.2.10", "windows", "wol-next", source="/s")[LOOK])
        self.assertIn("wol-next.cmd.bash-bak", win)

    @unittest.skipUnless(sys.platform.startswith("win"), "PowerShell steps need Windows")
    def test_the_windows_steps_really_work_in_powershell(self):
        import shutil
        import subprocess
        import tempfile
        home = tempfile.mkdtemp()
        try:
            os.makedirs(os.path.join(home, ".local", "bin"))
            target = os.path.join(home, ".local", "bin", "wol.cmd")
            drive, tail = os.path.splitdrive(home)
            env = dict(os.environ, USERPROFILE=home, HOMEDRIVE=drive, HOMEPATH=tail)

            def run(step, replace=False, name="wol"):
                item = wol.install_steps("User@192.0.2.10", "windows", name, source="/s", replace=replace)[step]
                data = item[1].encode() if isinstance(item, tuple) else None
                return subprocess.run(remote(item), shell=True, env=env, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.assertEqual(run(LOOK).returncode, 0)                          # nothing there yet
            r = run(LAUNCHER)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(target) as fh:
                self.assertIn("share\\wol\\wol.py", fh.read())
            self.assertEqual(run(LOOK).returncode, 0)                          # ours
            with open(target, "w") as fh:
                fh.write("@echo some other script\n")
            before = sorted(os.listdir(os.path.dirname(target)))
            r = run(LOOK)
            self.assertEqual(r.returncode, 3)
            self.assertIn(b"--name wol-next", r.stderr)
            self.assertIn(b"wol.cmd.bash-bak", r.stderr)
            self.assertEqual(run(LAUNCHER).returncode, 3)                      # the write step refuses too
            self.assertEqual(sorted(os.listdir(os.path.dirname(target))), before)
            with open(target) as fh:
                self.assertIn("some other script", fh.read())
            self.assertEqual(run(LOOK, replace=True).returncode, 0)
            r = run(LAUNCHER, replace=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(target + ".bash-bak") as fh:
                self.assertIn("some other script", fh.read())
            with open(target) as fh:
                self.assertIn("share\\wol\\wol.py", fh.read())
            with open(target, "w") as fh:
                fh.write("@echo yet another script\n")
            r = run(LOOK, replace=True)                                        # a backup is already there
            self.assertEqual(r.returncode, 3)
            self.assertIn(b"already there", r.stderr)
            self.assertEqual(run(LAUNCHER, replace=True).returncode, 3)
            with open(target + ".bash-bak") as fh:
                self.assertIn("some other script", fh.read())                  # the backup was not overwritten
        finally:
            shutil.rmtree(home)

    def test_the_refusal_names_only_choices_that_exist(self):
        self.assertIn("--name wol-next", wol._not_ours_text("wol", "~/.local/bin/wol", False))
        self.assertIn("--replace", wol._not_ours_text("wol", "~/.local/bin/wol", False))
        text = wol._not_ours_text("wol-next", "~/.local/bin/wol-next", False)
        self.assertNotIn("--name", text)                                       # it is already the other name
        self.assertIn("--replace", text)
        text = wol._not_ours_text("wol", "~/.local/bin/wol", True)
        self.assertNotIn("--replace", text)                                    # that was already asked for
        self.assertIn("wol.bash-bak is already there", text)
        for name in wol.INSTALL_NAMES:
            for os_name, dest in (("macos", "user@192.0.2.3"), ("windows", "User@192.0.2.10")):
                look = remote(wol.install_steps(dest, os_name, name, source="/s")[LOOK])
                self.assertEqual("--name wol-next" in look, name == "wol", (name, os_name))
                self.assertNotIn("--import", look)

    def test_refusal_text_is_safe_inside_the_remote_quotes(self):
        for name in wol.INSTALL_NAMES:
            for replace in (False, True):
                text = wol._not_ours_text(name, "~/.local/bin/%s" % name, replace)
                for ch in "\"'`$;&|<>%!":
                    self.assertNotIn(ch, text, (name, replace, ch))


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
