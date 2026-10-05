"""ADV-2: hostile or awkward input to the authorized_keys change. A public
key that is more than a key is refused before anything is read; a symbolic
link is not followed; other lines survive byte for byte whatever they look
like; a termination signal during the wait puts the old content back."""

import io
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from helpers import ROOT, wol

KEY_A = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHRoaXMgaXMgbm90IGEgcmVhbCBrZXkgYXQgYWxs wol@mini"
BLOB_A = KEY_A.split()[1]
LOGIN = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG15IG5vcm1hbCBsb2dpbiBrZXksIG5vdCByZWFsISE me@laptop"
PY, BODY = "/usr/bin/python3", "/opt/wol/share/wol.py"
TOKEN = "0123456789abcdef0123456789abcdef"
LINE_A = wol.authorized_key_line(KEY_A, PY, BODY, "macos")

BAD_KEYS = [KEY_A + "\n" + LOGIN,                                   # two lines
            KEY_A + "\nrestrict ssh-ed25519 AAAA",
            'command="/bin/sh" ' + KEY_A,                           # options in front
            "no-pty " + KEY_A,
            "ssh-ed25519 %s wol@mini\"" % BLOB_A,                   # quote in the comment
            "ssh-ed25519 %s wol@mini;id" % BLOB_A,
            "ssh-ed25519 %s $(id)" % BLOB_A,
            "ssh-ed25519 %s two words" % BLOB_A,
            "ssh-ed25519 %s wol@mini\r" % BLOB_A,
            "ssh-ed25519 %s\x00" % BLOB_A,
            "ssh-ed25519 not/base64!!", "ssh-dss " + BLOB_A, "", " ", "ssh-ed25519", "-oProxyCommand=x"]


class HostileInputTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.conf = os.path.join(self.tmp, "conf")
        self.ssh = os.path.join(self.tmp, "home", ".ssh")
        os.makedirs(self.ssh, mode=0o700)
        self.path = os.path.join(self.ssh, "authorized_keys")
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.conf})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp)

    def write(self, data):
        with open(self.path, "wb") as fh:
            fh.write(data)
        os.chmod(self.path, 0o600)

    def read(self):
        with open(self.path, "rb") as fh:
            return fh.read()

    def apply(self, action, key, token=None, **kw):
        return wol.apply_authorized_keys(action, key, io.StringIO(), token, path=self.path,
                                         backup_dir=os.path.join(self.conf, "backup"),
                                         pending_dir=os.path.join(self.conf, "pending"),
                                         line=kw.pop("line", LINE_A if action == "add" else None), **kw)

    def test_a_public_key_that_is_more_than_a_key_is_refused(self):
        old = (LOGIN + "\n").encode()
        self.write(old)
        for key in BAD_KEYS:
            for action in ("add", "remove"):
                with self.assertRaises(wol.InventoryError, msg=repr(key)):
                    self.apply(action, key)
            self.assertEqual(self.read(), old, repr(key))
        self.assertFalse(os.path.exists(os.path.join(self.conf, "backup")))    # refused before anything was touched

    def test_the_same_through_the_command(self):
        old = (LOGIN + "\n").encode()
        self.write(old)
        with mock.patch.object(wol, "authorized_keys_path", lambda *a, **k: self.path), \
                mock.patch.object(wol, "serve_paths", lambda: (PY, BODY)):
            for key in BAD_KEYS + ["x" * 20000]:
                for mode in ("--print", "--apply", "--remove"):
                    out, err = io.StringIO(), io.StringIO()
                    status = wol.admin_main(["authorize", mode], out, err, stdin=io.BytesIO(key.encode("utf-8", "replace")))
                    self.assertEqual((status, out.getvalue()), (wol.EXIT_USAGE, ""), (mode, repr(key)[:40]))
        self.assertEqual(self.read(), old)

    @unittest.skipIf(sys.platform.startswith("win"), "symbolic links need a privilege on Windows")
    def test_a_symbolic_link_is_not_followed(self):
        real = os.path.join(self.tmp, "dotfiles-authorized_keys")
        with open(real, "wb") as fh:
            fh.write((LOGIN + "\n").encode())
        os.symlink(real, self.path)
        for action in ("add", "remove"):
            with self.assertRaises(wol.LocalConfigError) as caught:
                self.apply(action, KEY_A)
            self.assertIn("symbolic link", str(caught.exception))
        self.assertTrue(os.path.islink(self.path))
        with open(real, "rb") as fh:
            self.assertEqual(fh.read(), (LOGIN + "\n").encode())

    def test_other_lines_survive_removal_byte_for_byte(self):
        others = [LOGIN.encode() + b"\r\n", b"\r\n", b"# comment with restrict,command=\"x -I y serve\" inside\n", b"\n",
                  b"   \t\n", b"\xff\xfe not utf-8 \x80\n", b"form\x0cfeed and next\x85line and \xe2\x80\xa8 separators\n",
                  ("no-pty " + LINE_A).encode() + b"\n",                        # more options: not the line wol writes
                  (LINE_A.replace('serve" ', 'serve",no-pty ')).encode() + b"\n",
                  ('command="echo %s" %s' % (LINE_A.replace('"', '\\"'), LOGIN)).encode() + b"\n",
                  b"# note\x0c" + LINE_A.encode() + b"\n",                      # one line for sshd: a comment with a form feed
                  b"# note\xc2\x85" + LINE_A.encode() + b"\n",                  # (U+0085 is no line end either)
                  KEY_A.encode() + b"\n",                                       # the same key as a plain login line
                  b"last line without newline"]
        ours = LINE_A.encode()
        self.write(others[0] + ours + b"\r\n" + b"".join(others[1:6]) + ours + b"\n" + b"".join(others[6:]))
        self.assertEqual(self.apply("remove", KEY_A), wol.EXIT_OK)
        self.assertEqual(self.read(), b"".join(others))
        self.assertEqual(self.apply("remove", KEY_A), wol.EXIT_OK)              # again: nothing left to remove
        self.assertEqual(self.read(), b"".join(others))

    def test_appending_to_an_awkward_file_keeps_it_byte_for_byte(self):
        old = b"\xff\xfe not utf-8 \x80\r\n# c\n\nform\x0cfeed\n" + KEY_A.encode()   # ends without a newline
        self.write(old)
        self.assertEqual(self.apply("add", KEY_A), wol.EXIT_OK)                 # the plain login line is not "already"
        self.assertEqual(self.read(), old + b"\n" + LINE_A.encode() + b"\n")

    def test_a_token_with_path_characters_is_refused(self):
        self.write((LOGIN + "\n").encode())
        for token in ("../../x", "..", "a/b", "0123456789abcdef0123456789abcdeg", TOKEN.upper(), TOKEN + "0", "", TOKEN + "\n"):
            with self.assertRaises(wol.InventoryError, msg=repr(token)):
                wol.confirm_change(token, os.path.join(self.conf, "pending"))
            with self.assertRaises(wol.InventoryError, msg=repr(token)):
                self.apply("add", KEY_A, token)
        self.assertEqual(self.read(), (LOGIN + "\n").encode())
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "x")))                  # nothing was made outside the pending folder
        self.assertFalse(os.path.exists(os.path.join(self.conf, "x")))

    def test_a_huge_file_is_left_alone(self):
        self.write(b"#" * (wol.AUTHKEYS_MAX_BYTES + 1))
        with self.assertRaises(wol.LocalConfigError):
            self.apply("add", KEY_A)
        self.assertEqual(len(self.read()), wol.AUTHKEYS_MAX_BYTES + 1)

    def test_a_line_that_is_not_what_this_node_would_write_is_never_appended(self):
        self.write((LOGIN + "\n").encode())
        for line in (KEY_A, "no-pty " + LINE_A, LINE_A + "\n" + LOGIN):
            with self.assertRaises(wol.InventoryError, msg=line):
                self.apply("add", KEY_A, line=line)
        self.assertEqual(self.read(), (LOGIN + "\n").encode())


WAITER = """
import io, sys
sys.path.insert(0, %r)
import wol
sys.exit(wol.apply_authorized_keys("add", %r, io.StringIO(), %r, path=sys.argv[1], backup_dir=sys.argv[2],
                                   pending_dir=sys.argv[3], line=%r, wait_seconds=30))
""" % (ROOT, KEY_A, TOKEN, LINE_A)


@unittest.skipIf(sys.platform.startswith("win"), "POSIX signals")
class SignalDuringTheWaitTest(unittest.TestCase):
    """A real process waits for the confirmation and gets a termination signal:
    it puts the old content back before it ends."""

    def run_with(self, *signums, gap=0.0):
        tmp = tempfile.mkdtemp()
        try:
            path, backup, pending = (os.path.join(tmp, n) for n in ("authorized_keys", "backup", "pending"))
            old = (LOGIN + "\n").encode()
            with open(path, "wb") as fh:
                fh.write(old)
            os.chmod(path, 0o600)
            env = dict(os.environ, WOL_CONFIG_DIR=os.path.join(tmp, "conf"))
            proc = subprocess.Popen([sys.executable, "-c", WAITER, path, backup, pending], env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            marker = os.path.join(pending, "replaced-" + TOKEN)
            deadline = time.time() + 10
            while not os.path.exists(marker) and time.time() < deadline and proc.poll() is None:
                time.sleep(0.02)
            self.assertTrue(os.path.exists(marker), proc.stderr.read() if proc.poll() is not None else "no marker")
            with open(path, "rb") as fh:
                self.assertIn(LINE_A.encode(), fh.read())                       # the change is in while it waits
            for signum in signums:
                proc.send_signal(signum)
                time.sleep(gap)
            proc.wait(10)
            with open(path, "rb") as fh:
                self.assertEqual(fh.read(), old)
            self.assertEqual(proc.returncode, wol.EXIT_FAIL, proc.stderr.read())
            self.assertEqual(os.listdir(pending), [])
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        finally:
            shutil.rmtree(tmp)

    def test_sigterm(self):
        self.run_with(signal.SIGTERM)

    def test_sighup(self):
        self.run_with(signal.SIGHUP)

    def test_two_signals_one_after_the_other(self):
        for _ in range(3):                       # (it used to die in the put-back when a second signal arrived)
            self.run_with(signal.SIGHUP, signal.SIGTERM)
            self.run_with(signal.SIGTERM, signal.SIGHUP, gap=0.005)
            self.run_with(signal.SIGTERM, signal.SIGTERM, signal.SIGHUP, signal.SIGHUP)


if __name__ == "__main__":
    unittest.main()
