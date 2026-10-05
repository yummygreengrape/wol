"""QA-5 (PATH): `wol setup path` puts ~/.local/bin on the PATH of every shell.
A startup file that already has it is left byte for byte; the Windows user
PATH keeps its registry type, is backed up before it is changed, and running
programs are told once."""

import io
import os
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from helpers import wol

GUARDED = 'case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$PATH:$HOME/.local/bin" ;; esac\n'


class StartupFileTest(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.home)

    def write(self, name, data):
        path = os.path.join(self.home, name)
        with open(path, "wb") as fh:
            fh.write(data)
        return path

    def read(self, path):
        with open(path, "rb") as fh:
            return fh.read()

    def test_files_per_os(self):
        self.assertEqual(wol.startup_files("macos", "/h"), [os.path.join("/h", ".zshenv")])
        self.assertEqual(wol.startup_files("linux", "/h"), [os.path.join("/h", ".profile"), os.path.join("/h", ".bashrc")])

    def test_lines_that_already_do_it_leave_the_file_byte_for_byte(self):
        for text in (GUARDED,                                                   # the line put in by hand on 2026-10-04
                     'export PATH="$HOME/.local/bin:$PATH"\n',
                     "# my settings\nexport EDITOR=vi\npath=($HOME/.local/bin $path); export PATH\n",
                     'PATH=$PATH:~/.local/bin',                                 # no newline at the end
                     wol.PATH_LINE + "\n"):
            path = self.write(".zshenv", text.encode())
            self.assertEqual(wol.ensure_startup_path(path), "already", text)
            self.assertEqual(self.read(path), text.encode(), text)

    def test_added_once_and_twice_is_still_one_line(self):
        path = self.write(".zshenv", b"export EDITOR=vi\n")
        self.assertEqual(wol.ensure_startup_path(path), "added")
        after = self.read(path)
        self.assertTrue(after.startswith(b"export EDITOR=vi\n"))
        self.assertEqual(after.count(wol.PATH_LINE.encode()), 1)
        self.assertTrue(after.endswith(b"\n"))
        self.assertEqual(wol.ensure_startup_path(path), "already")
        self.assertEqual(self.read(path), after)

    def test_reading_the_file_when_no_shell_can_be_asked(self):
        yes = ['path=($HOME/.local/bin $path)\n', 'typeset -U path\npath+=(~/.local/bin)\n', 'PATH="$HOME/.local/bin/:$PATH"\n',
               '  export PATH=$PATH:$HOME/.local/bin   # mine\n']
        no = ['export PATH="$HOME/.local/bin/sub:$PATH"\n', 'export MANPATH="$HOME/.local/bin:$MANPATH"\n',
              'export EDITOR=vi # PATH has ~/.local/bin elsewhere\n', 'export PATH="$HOME/.local/binx:$PATH"\n',
              'export EDITOR=vi # PATH=$PATH:$HOME/.local/bin\n',            # the assignment is only in the comment
              'alias p="echo $HOME/.local/bin"\n']
        for text in yes:
            path = self.write(".profile", text.encode())
            self.assertEqual(wol.ensure_startup_path(path), "already", text)
            self.assertEqual(self.read(path), text.encode(), text)
        for text in no:
            path = self.write(".profile", text.encode())
            self.assertEqual(wol.ensure_startup_path(path), "added", text)

    def test_what_a_real_shell_said_wins_over_what_the_file_looks_like(self):
        text = b'[[ -o interactive ]] && export PATH="$HOME/.local/bin:$PATH"\n'      # looks set, is not for ssh commands
        path = self.write(".zshenv", text)
        self.assertEqual(wol.ensure_startup_path(path, present=False), "added")
        self.assertEqual(wol.ensure_startup_path(path, present=False), "already")       # our line is there now: not twice
        self.assertEqual(self.read(path).count(wol.PATH_LINE.encode()), 1)
        path = self.write(".zshenv", b"source ~/.shell-common\n")                       # set somewhere the file does not show
        self.assertEqual(wol.ensure_startup_path(path, present=True), "already")
        self.assertEqual(self.read(path), b"source ~/.shell-common\n")

    def test_macos_asks_a_shell_before_and_after(self):
        wanted = os.path.join(self.home, ".local", "bin")
        path = os.path.join(self.home, ".zshenv")
        asked = []

        def entries(*answers):
            answers = list(answers)
            return lambda home: asked.append(home) or answers.pop(0)
        self.assertEqual(wol.ensure_path("macos", self.home, entries(["/usr/bin", wanted])), [(path, "already")])
        self.assertFalse(os.path.exists(path))                                  # nothing written
        self.assertEqual(wol.ensure_path("macos", self.home, entries(["/usr/bin"], ["/usr/bin", wanted])), [(path, "added")])
        self.assertEqual(wol.ensure_path("macos", self.home, entries(["/usr/bin"], ["/usr/bin"])), [(path, "not seen")])
        self.assertEqual(self.read(path).count(wol.PATH_LINE.encode()), 1)
        os.remove(path)
        self.assertEqual(wol.ensure_path("macos", self.home, entries(None)), [(path, "added")])      # nobody to ask: read the file
        self.assertEqual(wol.ensure_path("macos", self.home, entries(None)), [(path, "already")])
        self.assertEqual(set(asked), {self.home})

    def test_macos_cases_where_the_shell_cannot_be_asked_or_says_something_odd(self):
        wanted, path = os.path.join(self.home, ".local", "bin"), os.path.join(self.home, ".zshenv")

        def entries(*answers):
            answers = list(answers)
            return lambda home: answers.pop(0)
        # nobody to ask, but the file has a line that sets it: the file decides ("already", untouched)
        self.write(".zshenv", b'export PATH="$HOME/.local/bin:$PATH"\n')
        self.assertEqual(wol.ensure_path("macos", self.home, entries(None)), [(path, "already")])
        self.assertEqual(self.read(path), b'export PATH="$HOME/.local/bin:$PATH"\n')
        # the shell says it is not there although the file looks like it: the shell decides (line added)
        self.assertEqual(wol.ensure_path("macos", self.home, entries(["/usr/bin"], ["/usr/bin", wanted])), [(path, "added")])
        # after adding, the shell cannot be asked any more: not claimed as seen
        os.remove(path)
        self.assertEqual(wol.ensure_path("macos", self.home, entries(["/usr/bin"], None)), [(path, "not seen")])

    @unittest.skipIf(sys.platform.startswith("win"), "a PATH with : separators (a Windows temp folder has a : in it)")
    def test_zsh_output_with_a_trailing_slash_or_printed_lines(self):
        class Out:
            returncode = 0

            def __init__(self, text):
                self.stdout = text.encode()
        self.assertEqual(wol.zsh_path_entries(self.home, lambda argv: Out("/usr/bin:%s/.local/bin/:/bin\n" % self.home)),
                         ["/usr/bin", self.home + "/.local/bin", "/bin"])        # a trailing slash is the same folder
        self.assertEqual(wol.zsh_path_entries(self.home, lambda argv: Out("hello from .zshenv\n%s/.local/bin:/usr/bin\n" % self.home)),
                         [self.home + "/.local/bin", "/usr/bin"])               # only the last line is the PATH
        self.assertEqual(wol.zsh_path_entries(self.home, lambda argv: Out("")), [""])

    @unittest.skipUnless(os.path.exists("/bin/zsh"), "needs zsh")
    def test_a_real_zshenv_that_prints_and_uses_a_trailing_slash(self):
        path = os.path.join(self.home, ".zshenv")
        text = b'echo hello\nexport PATH="$HOME/.local/bin/:$PATH"\n'
        self.write(".zshenv", text)
        self.assertEqual(wol.ensure_path("macos", self.home), [(path, "already")])
        self.assertEqual(self.read(path), text)

    def test_not_seen_is_reported_as_a_failure(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wol, "ensure_path", lambda: [("~/.zshenv", "not seen")]):
            self.assertEqual(wol.admin_main(["path"], out, err), wol.EXIT_FAIL)
        self.assertIn("still has no ~/.local/bin", err.getvalue())

    @unittest.skipUnless(os.path.exists("/bin/zsh"), "needs zsh")
    def test_macos_with_a_real_zsh(self):
        wanted, path = os.path.join(self.home, ".local", "bin"), os.path.join(self.home, ".zshenv")
        self.assertNotIn(wanted, wol.zsh_path_entries(self.home))
        conditional = b'[[ -o interactive ]] && export PATH="$HOME/.local/bin:$PATH"\n'
        self.write(".zshenv", conditional)                                       # set for interactive shells only
        self.assertEqual(wol.ensure_path("macos", self.home), [(path, "added")])
        self.assertIn(wanted, wol.zsh_path_entries(self.home))
        self.write(".zshenv", b"source ~/.shell-common\n")                       # set in a file .zshenv reads
        self.write(".shell-common", b"path=($HOME/.local/bin $path)\n")
        self.assertEqual(wol.ensure_path("macos", self.home), [(path, "already")])
        self.assertEqual(self.read(path), b"source ~/.shell-common\n")
        self.write(".zshenv", wol.PATH_LINE.encode() + b"\nPATH=/usr/bin:/bin\n")   # undone further down
        self.assertEqual(wol.ensure_path("macos", self.home), [(path, "not seen")])

    def test_zsh_that_cannot_be_asked(self):
        def missing(argv):
            raise OSError("no zsh")

        class Failed:
            returncode, stdout = 1, b""
        self.assertIsNone(wol.zsh_path_entries(self.home, missing))
        self.assertIsNone(wol.zsh_path_entries(self.home, lambda argv: Failed()))
        seen = []

        class Ok:
            returncode, stdout = 0, b"/usr/bin:/bin\n"
        self.assertEqual(wol.zsh_path_entries(self.home, lambda argv: seen.append(argv) or Ok()), ["/usr/bin", "/bin"])
        self.assertEqual(seen[0][:3], ["/usr/bin/env", "-i", "HOME=%s" % self.home])   # nothing of this process's environment

    def test_a_comment_that_mentions_it_does_not_count(self):
        path = self.write(".zshenv", b'# export PATH="$HOME/.local/bin:$PATH"\n')
        self.assertEqual(wol.ensure_startup_path(path), "added")

    def test_a_file_without_a_final_newline_gets_one_first(self):
        path = self.write(".zshenv", b"export EDITOR=vi")
        wol.ensure_startup_path(path)
        self.assertTrue(self.read(path).startswith(b"export EDITOR=vi\n# added by wol"))

    def test_a_missing_file_is_created(self):
        path = os.path.join(self.home, ".zshenv")
        self.assertEqual(wol.ensure_startup_path(path), "added")
        self.assertIn(wol.PATH_LINE.encode(), self.read(path))

    @unittest.skipUnless(os.path.exists("/bin/zsh"), "needs zsh")
    def test_the_line_works_in_a_non_login_zsh_and_does_not_repeat_itself(self):
        import subprocess
        path = os.path.join(self.home, ".zshenv")
        wol.ensure_startup_path(path)
        os.makedirs(os.path.join(self.home, ".local", "bin"))
        tool = os.path.join(self.home, ".local", "bin", "wol-path-probe")
        with open(tool, "w") as fh:
            fh.write("#!/bin/sh\necho found\n")
        os.chmod(tool, 0o755)
        r = subprocess.run(["/usr/bin/env", "-i", "HOME=" + self.home, "PATH=/usr/bin:/bin", "/bin/zsh", "-c",
                            "wol-path-probe; /bin/zsh -c 'echo $PATH'"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        lines = r.stdout.decode().split()
        self.assertEqual(lines[0], "found", r.stderr)
        self.assertEqual(lines[1].count(".local/bin"), 1)                       # a nested shell does not add it again

    def test_setup_path_through_the_command(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wol, "home_dir", lambda: self.home), mock.patch.object(wol, "this_os", lambda platform=None: "linux"):
            self.assertEqual(wol.admin_main(["path"], out, err), wol.EXIT_OK)
            self.assertEqual(out.getvalue().count("added to"), 2)
            out2 = io.StringIO()
            self.assertEqual(wol.admin_main(["path"], out2, err), wol.EXIT_OK)
            self.assertEqual(out2.getvalue().count("already set in"), 2)
            self.assertEqual(wol.admin_main(["path", "x"], io.StringIO(), err), wol.EXIT_USAGE)
        for name in (".profile", ".bashrc"):
            self.assertEqual(self.read(os.path.join(self.home, name)).count(wol.PATH_LINE.encode()), 1)


class FakeReg:
    """Stand-in for winreg: one key, values as (data, type)."""
    HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_SZ, REG_EXPAND_SZ, REG_DWORD = "HKCU", 1, 2, 1, 2, 4

    def __init__(self, values):
        self.values, self.opened, self.sets = dict(values), [], []

    def OpenKey(self, root, subkey, reserved, access):
        self.opened.append((root, subkey, access))
        reg = self

        class Key:
            def __enter__(self):
                return "key"

            def __exit__(self, *a):
                return False
        return Key()

    def QueryValueEx(self, key, name):
        if name not in self.values:
            raise FileNotFoundError(name)
        return self.values[name]

    def SetValueEx(self, key, name, reserved, kind, data):
        self.sets.append((name, kind, data))
        self.values[name] = (data, kind)


PROFILE = "\\".join(["C:", "Users", "Example"])          # put together here: no user path is written out in this file
ENTRY = PROFILE + "\\.local\\bin"
ENV = {"USERPROFILE": PROFILE, "SystemRoot": "C:\\Windows"}


class WindowsPathTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.notified = []

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def ensure(self, reg, entry=ENTRY):
        return wol.ensure_windows_path(entry, reg=reg, notify=lambda: self.notified.append(1), backup_dir=self.tmp, env=ENV)

    def test_the_value_type_is_kept(self):
        for kind in (FakeReg.REG_EXPAND_SZ, FakeReg.REG_SZ):
            reg = FakeReg({"Path": ("%SystemRoot%\\tools;C:\\bin", kind)})
            self.assertEqual(self.ensure(reg), "added")
            self.assertEqual(reg.sets, [("Path", kind, "%SystemRoot%\\tools;C:\\bin;" + ENTRY)])    # old entries untouched
            self.assertEqual(reg.opened[0][:2], ("HKCU", "Environment"))

    def test_the_old_value_is_backed_up_and_programs_are_told_once(self):
        reg = FakeReg({"Path": ("%SystemRoot%\\tools;C:\\bin;", FakeReg.REG_EXPAND_SZ)})
        self.ensure(reg)
        files = os.listdir(self.tmp)
        self.assertEqual(len(files), 1)
        with open(os.path.join(self.tmp, files[0]), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "REG_EXPAND_SZ\n%SystemRoot%\\tools;C:\\bin;\n")
        self.assertEqual(self.notified, [1])
        self.assertEqual(reg.sets[0][2], "%SystemRoot%\\tools;C:\\bin;" + ENTRY)             # no empty entry in between

    def test_already_there_in_any_spelling_writes_and_tells_nothing(self):
        for present in (ENTRY, ENTRY + "\\", ENTRY.upper(), ENTRY.lower().replace("\\", "/"), "%USERPROFILE%\\.local\\bin",
                        "%userprofile%\\.local\\bin\\", " " + ENTRY + " "):
            reg = FakeReg({"Path": ("C:\\bin;" + present + ";C:\\other", FakeReg.REG_EXPAND_SZ)})
            self.assertEqual(self.ensure(reg), "already", present)
            self.assertEqual((reg.sets, self.notified, os.listdir(self.tmp)), ([], [], []), present)

    def test_a_longer_path_that_only_starts_the_same_is_not_it(self):
        reg = FakeReg({"Path": (ENTRY + "2;" + ENTRY + "\\sub", FakeReg.REG_SZ)})
        self.assertEqual(self.ensure(reg), "added")

    def test_no_user_path_value_yet(self):
        reg = FakeReg({})
        self.assertEqual(self.ensure(reg), "added")
        self.assertEqual(reg.sets, [("Path", FakeReg.REG_EXPAND_SZ, ENTRY)])
        self.assertEqual(os.listdir(self.tmp), [])                              # nothing to back up
        self.assertEqual(self.notified, [1])

    def test_a_value_of_another_type_is_left_alone(self):
        reg = FakeReg({"Path": (7, FakeReg.REG_DWORD)})
        with self.assertRaises(wol.LocalConfigError):
            self.ensure(reg)
        self.assertEqual((reg.sets, self.notified), ([], []))

    def test_the_entry_is_the_absolute_path_under_the_home_folder(self):
        got = []
        result = wol.ensure_path("windows", PROFILE, windows_path=lambda entry: got.append(entry) or "added")
        self.assertEqual(got, [ENTRY])                                          # absolute, no %VARIABLE%
        self.assertEqual(result, [("the user PATH (%s)" % ENTRY, "added")])
        for home in ("%USERPROFILE%", "Users\\Example", "\\\\server\\share"):     # (an empty home means "this account's")
            with self.assertRaises(wol.LocalConfigError):
                wol.ensure_path("windows", home, windows_path=lambda entry: self.fail("wrote %r" % entry))

    def test_ensure_path_uses_the_real_writer_when_none_is_given(self):
        got = []
        with mock.patch.object(wol, "ensure_windows_path", lambda entry: got.append(entry) or "added"):
            self.assertEqual(wol.ensure_path("windows", PROFILE), [("the user PATH (%s)" % ENTRY, "added")])
        self.assertEqual(got, [ENTRY])

    def test_without_a_notify_function_the_real_one_is_called_once(self):
        calls = []
        with mock.patch.object(wol, "_notify_environment_change", lambda: calls.append(1)):
            reg = FakeReg({"Path": ("C:\\bin", FakeReg.REG_SZ)})
            self.assertEqual(wol.ensure_windows_path(ENTRY, reg=reg, backup_dir=self.tmp, env=ENV), "added")
            self.assertEqual(wol.ensure_windows_path(ENTRY, reg=reg, backup_dir=self.tmp, env=ENV), "already")
        self.assertEqual(calls, [1])

    def test_the_backup_is_written_before_the_value_is_changed(self):
        order = []
        reg = FakeReg({"Path": ("C:\\bin", FakeReg.REG_SZ)})                    # REG_SZ values are backed up too
        real_set = reg.SetValueEx
        reg.SetValueEx = lambda *a: order.append(("set", sorted(os.listdir(self.tmp)))) or real_set(*a)
        self.ensure(reg)
        self.assertEqual(len(order), 1)
        self.assertEqual(len(order[0][1]), 1)                                   # the backup file existed when the value was set
        with open(os.path.join(self.tmp, order[0][1][0]), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "REG_SZ\nC:\\bin\n")

    def test_twice_is_once(self):
        reg = FakeReg({"Path": ("C:\\bin", FakeReg.REG_SZ)})
        self.assertEqual((self.ensure(reg), self.ensure(reg)), ("added", "already"))
        self.assertEqual(len(reg.sets), 1)
        self.assertEqual(self.notified, [1])


@unittest.skipUnless(sys.platform.startswith("win"), "the real registry API needs Windows")
class RealRegistryTest(unittest.TestCase):
    """The same with the real winreg, on a throw-away key under HKCU (never the real Environment key)."""

    def setUp(self):
        import winreg
        self.winreg = winreg
        self.subkey = "Software\\wol-unittest-%s" % os.urandom(6).hex()
        winreg.CloseKey(winreg.CreateKey(winreg.HKEY_CURRENT_USER, self.subkey))
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        self.winreg.DeleteKey(self.winreg.HKEY_CURRENT_USER, self.subkey)
        shutil.rmtree(self.tmp)

    def value(self):
        with self.winreg.OpenKey(self.winreg.HKEY_CURRENT_USER, self.subkey) as key:
            return self.winreg.QueryValueEx(key, "Path")

    def test_type_and_unexpanded_text_survive(self):
        w = self.winreg
        for kind in (w.REG_EXPAND_SZ, w.REG_SZ):
            with w.OpenKey(w.HKEY_CURRENT_USER, self.subkey, 0, w.KEY_SET_VALUE) as key:
                w.SetValueEx(key, "Path", 0, kind, "%SystemRoot%\\wol-unittest;C:\\wol-unittest")
            told = []
            entry = os.path.join(self.tmp, "bin")
            self.assertEqual(wol.ensure_windows_path(entry, notify=lambda: told.append(1), backup_dir=self.tmp,
                                                     subkey=self.subkey), "added")
            self.assertEqual(self.value(), ("%SystemRoot%\\wol-unittest;C:\\wol-unittest;" + entry, kind))
            self.assertEqual(wol.ensure_windows_path(entry, notify=lambda: told.append(1), backup_dir=self.tmp,
                                                     subkey=self.subkey), "already")
            self.assertEqual(told, [1])

    def test_the_real_change_notification_can_be_sent(self):
        self.assertIsInstance(wol._notify_environment_change(), int)            # does not raise; 0 would mean failed or timed out

    def test_ensure_path_end_to_end_on_the_throw_away_key(self):
        told = []
        with mock.patch.object(wol, "_notify_environment_change", lambda: told.append(1)):
            first = wol.ensure_path("windows", self.tmp, windows_path=lambda entry: wol.ensure_windows_path(
                entry, backup_dir=self.tmp, subkey=self.subkey))
        self.assertEqual(first[0][1], "added")
        self.assertEqual(self.value(), (os.path.join(self.tmp, ".local", "bin"), self.winreg.REG_EXPAND_SZ))
        self.assertEqual(told, [1])

    def test_no_value_yet(self):
        entry = os.path.join(self.tmp, "bin")
        wol.ensure_windows_path(entry, notify=lambda: None, backup_dir=self.tmp, subkey=self.subkey)
        self.assertEqual(self.value(), (entry, self.winreg.REG_EXPAND_SZ))


if __name__ == "__main__":
    unittest.main()
