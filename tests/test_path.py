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

    def test_no_value_yet(self):
        entry = os.path.join(self.tmp, "bin")
        wol.ensure_windows_path(entry, notify=lambda: None, backup_dir=self.tmp, subkey=self.subkey)
        self.assertEqual(self.value(), (entry, self.winreg.REG_EXPAND_SZ))


if __name__ == "__main__":
    unittest.main()
