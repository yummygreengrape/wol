"""QA-12: the authorized_keys line for the wol key — `restrict` plus a
command that runs only `<python> -I <wol.py> serve`, both absolute paths of the
receiving node, no other options; the public key is one line; serve ignores
WOL_CONFIG_DIR and HOME; key creation and first contact.

The receiving node makes its own line (`wol setup authorize <public key>`):
the paths come from that node itself, never from environment variables that
the ssh session could set. Paths are limited to characters that need no
quoting in authorized_keys, sh, cmd or PowerShell, so the line is written
without quotes (the shape POC-1 ran on both OSes)."""

import io
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from helpers import NODE_MINI, NOW, entry, inventory, wol

B64 = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43                  # synthetic, not a real key
PUB = "ssh-ed25519 " + B64 + " wol@laptop"
PY_MAC = "/Library/Developer/CommandLineTools/usr/bin/python3"
BODY_MAC = "/Users/example/.local/share/wol/wol.py"
PY_WIN = ("C:\\Users\\example\\AppData\\Local\\Microsoft\\WindowsApps\\"
          "PythonSoftwareFoundation.Python.3.12_qbz5n2kfra8p0\\python.exe")
BODY_WIN = "C:\\Users\\example\\.local\\share\\wol\\wol.py"


class Proc:
    def __init__(self, rc=0, out=b"", err=b""):
        self.returncode, self.stdout, self.stderr = rc, out, err


class AuthorizedKeyLineTest(unittest.TestCase):
    def test_macos_line(self):
        line = wol.authorized_key_line(PUB, PY_MAC, BODY_MAC, "macos")
        self.assertEqual(line, 'restrict,command="%s -I %s serve" %s' % (PY_MAC, BODY_MAC, PUB))

    def test_windows_line(self):
        line = wol.authorized_key_line(PUB, PY_WIN, BODY_WIN, "windows")
        self.assertEqual(line, 'restrict,command="%s -I %s serve" %s' % (PY_WIN, BODY_WIN, PUB))

    def test_versioned_interpreter_path_is_fine(self):
        self.assertIn("python@3.14", wol.authorized_key_line(PUB, "/usr/local/opt/python@3.14/bin/python3.14", BODY_MAC, "macos"))

    def test_only_restrict_and_command_options(self):
        for os_name, py, body in (("macos", PY_MAC, BODY_MAC), ("linux", "/usr/bin/python3", "/home/example/.local/share/wol/wol.py"),
                                  ("windows", PY_WIN, BODY_WIN)):
            line = wol.authorized_key_line(PUB, py, body, os_name)
            options = line[:line.index(' ssh-ed25519 ')]
            self.assertEqual(options, 'restrict,command="%s -I %s serve"' % (py, body))
            for bad in ("permitopen", "port-forwarding", "agent-forwarding", "x11-forwarding", "pty", "environment=", "from="):
                self.assertNotIn(bad, options)

    def test_environment_relative_and_unsafe_paths_are_refused(self):
        posix = ["$HOME/.local/share/wol/wol.py", "~/.local/share/wol/wol.py", ".local/share/wol/wol.py", "python3",
                 "/opt/my python/bin/python3", '/x/"y"', "/x/'y'", "/x/`id`", "/x/$(id)", "/x;id", "/x&id", "/x|id",
                 "/x>y", "/x<y", "/x\\y", "/x\ny", "/x\x00y", "/x%y%", "/x!y", "/x^y", "/x*", "/x?", "/x=y",
                 "/x(y)", "/x,y", "/Users/\uc608\uc2dc/wol.py", ""]
        windows = ["%LOCALAPPDATA%\\Microsoft\\WindowsApps\\python.exe", "%USERPROFILE%\\.local\\share\\wol\\wol.py",
                   "python.exe", "wol.py", "C:wol.py", "\\\\server\\share\\python.exe", "/usr/bin/python3",
                   "C:\\Program Files\\Python312\\python.exe", "C:\\x\\", "C:\\x\\\"y\"", "C:\\x^y", "C:\\x&y",
                   "C:\\x!y", "C:\\$env:x", "C:\\x`y", "C:\\x\ny",
                   "C:\\x\\%LOCALAPPDATA%\\python.exe", "C:\\x%y%", "C:\\x(y)\\p.exe", "C:\\x,y", "C:\\x;y", "C:\\x@y"]
        for os_name, bad_paths, good_py, good_body in (("macos", posix, PY_MAC, BODY_MAC), ("linux", posix, PY_MAC, BODY_MAC),
                                                       ("windows", windows, PY_WIN, BODY_WIN)):
            for bad in bad_paths:
                with self.subTest(os=os_name, python=bad):
                    with self.assertRaises(wol.InventoryError):
                        wol.authorized_key_line(PUB, bad, good_body, os_name)
                with self.subTest(os=os_name, body=bad):
                    with self.assertRaises(wol.InventoryError):
                        wol.authorized_key_line(PUB, good_py, bad, os_name)

    def test_public_key_must_be_one_plain_key_line(self):
        for bad in ["", "not a key", PUB + "\nrestrict " + PUB, 'no-pty ' + PUB, "ssh-ed25519 " + B64 + " two words",
                    "ssh-ed25519 " + B64 + "\x00", "ssh-dss " + B64]:
            with self.subTest(bad=bad[:30]):
                with self.assertRaises(wol.InventoryError):
                    wol.authorized_key_line(bad, PY_MAC, BODY_MAC, "macos")
        self.assertTrue(wol.authorized_key_line("ssh-ed25519 " + B64, PY_MAC, BODY_MAC, "linux"))    # no comment is fine


class KeyToolsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_keygen_creates_once_without_passphrase(self):
        path = os.path.join(self.tmp, "k", "id_ed25519")
        calls = []

        def runner(argv):
            calls.append(argv)
            with open(path, "w") as fh:
                fh.write("private")
            with open(path + ".pub", "w") as fh:
                fh.write(PUB + "\n")
            return Proc()
        self.assertEqual(wol.keygen(path, runner, comment="wol@laptop"), PUB)
        self.assertEqual(calls[0][:2], ["ssh-keygen", "-q"])
        self.assertEqual(calls[0][calls[0].index("-N") + 1], "")
        self.assertEqual(calls[0][calls[0].index("-t") + 1], "ed25519")
        self.assertEqual(wol.keygen(path, runner), PUB)
        self.assertEqual(len(calls), 1)                                       # existing key is kept

    def test_trust_argv_differs_only_in_host_key_policy(self):
        normal = wol.ssh_argv("user@192.0.2.3", "wol/1 pull", key="/k")
        trust = wol.trust_argv("user@192.0.2.3", key="/k")
        self.assertIn("StrictHostKeyChecking=accept-new", trust)
        self.assertNotIn("StrictHostKeyChecking=yes", trust)
        self.assertEqual([a for a in trust if a != "StrictHostKeyChecking=accept-new"],
                         [a for a in normal if a != "StrictHostKeyChecking=yes"])

    def test_serve_ignores_wol_config_dir(self):
        seen = {}
        with mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp}), \
                mock.patch.object(wol, "serve", lambda env, i, o, path=None: seen.setdefault("path", path) and 0):
            wol.main(["serve"], env={"SSH_ORIGINAL_COMMAND": "wol/1 pull"}, stdin=io.BytesIO(), stdout=io.BytesIO())
        self.assertEqual(seen["path"], os.path.join(wol.home_dir(), ".config", "wol", "inventory.json"))
        self.assertNotIn(self.tmp, seen["path"])

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX account database")
    def test_serve_home_does_not_come_from_the_environment(self):
        import pwd
        with mock.patch.dict(os.environ, {"HOME": self.tmp}):
            self.assertEqual(wol.home_dir(), pwd.getpwuid(os.getuid()).pw_dir)
            self.assertNotIn(self.tmp, wol.serve_inventory_path())


class KeyCliTest(unittest.TestCase):
    """DEV-9 review 1: the receiving node writes its own line from its own
    absolute paths; keygen does not hand out a bare key to paste; the
    comment fits; timeouts are exit 3; trust shows what it recorded."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.home = os.path.join(self.tmp, "home")
        self.conf = os.path.join(self.tmp, "conf")
        os.makedirs(self.conf)
        self.patches = [mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.conf}),
                        mock.patch.object(wol, "home_dir", lambda: self.home)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        shutil.rmtree(self.tmp)

    def install_body(self):
        body = os.path.join(self.home, ".local", "share", "wol", "wol.py")
        os.makedirs(os.path.dirname(body))
        with open(body, "w") as fh:
            fh.write("# body\n")
        return os.path.realpath(body)

    def run_cli(self, *argv, runner=None):
        out, err = io.StringIO(), io.StringIO()
        status = wol.admin_main(list(argv), out, err, runner=runner, now=NOW)
        return status, out.getvalue(), err.getvalue()

    def write(self, name, text):
        with open(os.path.join(self.conf, name), "w") as fh:
            fh.write(text)

    def test_authorize_key_prints_a_line_with_this_nodes_absolute_paths(self):
        body = self.install_body()
        expected = 'restrict,command="%s -I %s serve" %s\n' % (sys.executable, body, PUB)
        for argv in (["authorize", PUB], ["authorize"] + PUB.split(" ")):      # quoted or not by the shell
            status, out, err = self.run_cli(*argv)
            self.assertEqual(status, wol.EXIT_OK, err)
            self.assertEqual(out, expected)                                  # stdout is the line only
            self.assertIn("authorized_keys", err)                            # where to put it goes to stderr

    def test_authorize_key_needs_the_installed_body(self):
        status, out, err = self.run_cli("authorize", PUB)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(out, "")
        self.assertIn("not installed", err)

    def test_authorize_key_with_an_unsafe_interpreter_path_is_exit_3(self):
        self.install_body()
        python = os.path.join(self.tmp, "my python", "python3")               # exists, but has a space
        os.makedirs(os.path.dirname(python))
        shutil.copy(sys.executable, python)
        with mock.patch.object(wol.sys, "executable", python):
            status, out, err = self.run_cli("authorize", PUB)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(out, "")
        self.assertIn("no spaces", err)

    def test_authorize_key_with_a_missing_interpreter_is_exit_3(self):
        self.install_body()
        with mock.patch.object(wol.sys, "executable", os.path.join(self.tmp, "no-such-python")):
            status, out, err = self.run_cli("authorize", PUB)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(out, "")

    def test_the_command_ignores_python_environment_variables(self):
        """PYTHONPATH (or any PYTHON* variable) from the ssh session must not
        run code before wol: the line runs python in isolated mode (-I)."""
        body = self.install_body()
        shutil.copy(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "wol.py"), body)
        status, out, _ = self.run_cli("authorize", PUB)
        self.assertEqual(status, wol.EXIT_OK)
        command = out[out.index('command="') + 9:out.index('" ')].split(" ")
        inject = os.path.join(self.tmp, "inject")
        os.makedirs(inject)
        marker = os.path.join(self.tmp, "ran")
        with open(os.path.join(inject, "sitecustomize.py"), "w") as fh:
            fh.write("open(%r, 'w').close()\n" % marker)
        env = dict(os.environ, PYTHONPATH=inject, SSH_ORIGINAL_COMMAND="wol/1 version")
        r = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertFalse(os.path.exists(marker), "sitecustomize from PYTHONPATH ran")
        self.assertTrue(r.stdout.startswith(b"ERR ") or r.stdout.startswith(b"OK "), r.stdout + r.stderr)

    def test_authorize_key_with_a_bad_key_is_exit_2(self):
        self.install_body()
        for argv in (["authorize"], ["authorize", "no-pty " + PUB], ["authorize", "not", "a", "key"]):
            status, out, _ = self.run_cli(*argv)
            self.assertEqual(status, wol.EXIT_USAGE, argv)
            self.assertEqual(out, "")

    def keygen_runner(self, calls):
        def runner(argv, data):
            calls.append(argv)
            path = argv[argv.index("-f") + 1]
            comment = argv[argv.index("-C") + 1]
            with open(path, "w") as fh:
                fh.write("private")
            with open(path + ".pub", "w") as fh:
                fh.write("ssh-ed25519 %s %s\n" % (B64, comment))
            return Proc()
        return runner

    def test_keygen_tells_how_to_register_instead_of_a_bare_key(self):
        self.write("node", "laptop\n")
        status, out, err = self.run_cli("keygen", runner=self.keygen_runner([]))
        self.assertEqual(status, wol.EXIT_OK, err)
        text = out + err
        self.assertIn("wol setup authorize " + PUB, text)
        self.assertNotIn(PUB, [line.strip() for line in text.splitlines()])  # never a line that is just the key

    def test_keygen_comment_fits_for_the_longest_node_name(self):
        self.write("node", "n" * 63 + "\n")
        calls = []
        status, _, err = self.run_cli("keygen", runner=self.keygen_runner(calls))
        self.assertEqual(status, wol.EXIT_OK, err)
        comment = calls[0][calls[0].index("-C") + 1]
        self.assertEqual(comment, "wol@" + "n" * 63)                         # the whole name: other nodes look for this comment
        self.assertLessEqual(len(comment), wol.KEY_COMMENT_MAX)
        self.assertEqual(wol.rewrite_key_comment("ssh-ed25519 %s x" % B64, "n" * 63), "ssh-ed25519 %s wol@%s" % (B64, "n" * 63))
        with open(wol.key_path() + ".pub") as fh:
            pub = fh.read().strip()
        self.install_body()
        status, out, err = self.run_cli("authorize", pub)             # its own key is accepted
        self.assertEqual(status, wol.EXIT_OK, err)

    def test_keygen_and_trust_timeouts_are_exit_3(self):
        def slow(argv, data):
            raise subprocess.TimeoutExpired(argv, 60)
        self.write("node", "laptop\n")
        status, _, err = self.run_cli("keygen", runner=slow)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("timed out", err)
        self.write_trust_setup()
        status, _, err = self.run_cli("trust", "mini", runner=slow)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("timed out", err)

    def write_trust_setup(self):
        wol.save_inventory_file(wol.inventory_path(), inventory(entry("node", "mini", NODE_MINI)))
        with open(wol.key_path(), "w") as fh:
            fh.write("private")

    def test_trust_shows_the_destination_and_the_recorded_fingerprint(self):
        self.write_trust_setup()
        calls = []

        def runner(argv, data):
            calls.append(argv)
            if argv[0] == "ssh-keygen":
                return Proc(0, b"# Host 192.0.2.3 found: line 1 \n192.0.2.3 ED25519 SHA256:" + b"x" * 43 + b"\n")
            return Proc(0, b"OK 1\n{}\n")
        status, out, err = self.run_cli("trust", "mini", runner=runner)
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertIn("user@192.0.2.3", out)
        self.assertIn("ED25519 SHA256:" + "x" * 43, out)
        self.assertIn("ssh_host_", out)                                      # how to compare on the other node
        self.assertEqual(calls[0], ["ssh-keygen", "-F", "192.0.2.3"])            # was the host known before?
        self.assertEqual(calls[-1], ["ssh-keygen", "-F", "192.0.2.3", "-l"])
        self.assertIn("StrictHostKeyChecking=accept-new", calls[1])
        self.assertIn("host key already known", out)

    def test_trust_goes_by_what_ssh_keygen_prints_not_only_its_exit_status(self):
        self.write_trust_setup()

        def runner(argv, data):
            if argv[:2] == ["ssh-keygen", "-F"] and len(argv) == 3:
                return Proc(0, b"")                                             # exit 0 but nothing found
            if argv[0] == "ssh-keygen":
                return Proc(0, b"192.0.2.3 ED25519 SHA256:" + b"x" * 43 + b"\n")
            return Proc(0, b"OK 1\n{}\n")
        status, out, err = self.run_cli("trust", "mini", runner=runner)
        self.assertIn("host key recorded", out)

    def test_trust_says_when_the_host_key_was_new(self):
        self.write_trust_setup()

        def runner(argv, data):
            if argv[:2] == ["ssh-keygen", "-F"] and len(argv) == 3:
                return Proc(1, b"")                                             # not in known_hosts yet
            if argv[0] == "ssh-keygen":
                return Proc(0, b"192.0.2.3 ED25519 SHA256:" + b"x" * 43 + b"\n")
            return Proc(0, b"OK 1\n{}\n")
        status, out, err = self.run_cli("trust", "mini", runner=runner)
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertIn("host key recorded", out)


if __name__ == "__main__":
    unittest.main()
