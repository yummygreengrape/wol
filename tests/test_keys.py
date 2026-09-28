"""QA-12: the authorized_keys line for the wol key — `restrict` plus a
command that runs only `<python> <wol.py> serve`, quoted for sshd, no other
options; the public key is one line; serve ignores WOL_CONFIG_DIR; key
creation and first contact."""

import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import wol

B64 = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "A" * 43                  # synthetic, not a real key
PUB = "ssh-ed25519 " + B64 + " wol@laptop"


class AuthorizedKeyLineTest(unittest.TestCase):
    def test_macos_line(self):
        line = wol.authorized_key_line(PUB, "macos")
        self.assertEqual(line, 'restrict,command="\\"/usr/bin/python3\\" \\"$HOME/.local/share/wol/wol.py\\" serve" ' + PUB)

    def test_windows_line(self):
        line = wol.authorized_key_line(PUB, "windows")
        self.assertEqual(line, 'restrict,command="\\"%LOCALAPPDATA%\\Microsoft\\WindowsApps\\python.exe\\" '
                               '\\"%USERPROFILE%\\.local\\share\\wol\\wol.py\\" serve" ' + PUB)

    def test_only_restrict_and_command_options(self):
        for os_name in wol.OS_NAMES:
            line = wol.authorized_key_line(PUB, os_name)
            options = line[:line.index(' ssh-ed25519 ')]
            self.assertTrue(options.startswith('restrict,command="'))
            self.assertTrue(options.endswith(' serve"'))
            self.assertEqual(options.count('command='), 1)
            for bad in ("permitopen", "port-forwarding", "agent-forwarding", "x11-forwarding", "pty", "environment=", "from="):
                self.assertNotIn(bad, options)

    def test_paths_with_spaces_and_quotes_are_quoted(self):
        line = wol.authorized_key_line(PUB, "windows", python='C:\\Program Files\\Py "3"\\python.exe', body="C:\\w\\wol.py")
        self.assertIn('command="\\"C:\\Program Files\\Py \\"3\\"\\python.exe\\" \\"C:\\w\\wol.py\\" serve"', line)
        with self.assertRaises(wol.InventoryError):
            wol.authorized_key_line(PUB, "macos", body="/x\n/y")

    def test_public_key_must_be_one_plain_key_line(self):
        for bad in ["", "not a key", PUB + "\nrestrict " + PUB, 'no-pty ' + PUB, "ssh-ed25519 " + B64 + " two words",
                    "ssh-ed25519 " + B64 + "\x00", "ssh-dss " + B64]:
            with self.subTest(bad=bad[:30]):
                with self.assertRaises(wol.InventoryError):
                    wol.authorized_key_line(bad, "macos")
        self.assertTrue(wol.authorized_key_line("ssh-ed25519 " + B64, "linux"))       # no comment is fine


class KeyToolsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_keygen_creates_once_without_passphrase(self):
        path = os.path.join(self.tmp, "k", "id_ed25519")
        calls = []

        class P:
            returncode, stderr = 0, b""

        def runner(argv):
            calls.append(argv)
            with open(path, "w") as fh:
                fh.write("private")
            with open(path + ".pub", "w") as fh:
                fh.write(PUB + "\n")
            return P()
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
        self.assertEqual(seen["path"], os.path.join(os.path.expanduser("~"), ".config", "wol", "inventory.json"))
        self.assertNotIn(self.tmp, seen["path"])


if __name__ == "__main__":
    unittest.main()
