"""QA-11: leak check flags planted values in every place a commit can carry them.

Planted "real" values are assembled at runtime so this file itself never
contains a literal private address, MAC or home path.
"""

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools"))
import leak_check  # noqa: E402

NOREPLY = "tester@users.noreply.github.com"
PLANTED = "hostx-" + "planted" + "-9f3"            # a "real" host name
PRIVATE_IP = ".".join(["10", "20", "30", "40"])
REAL_MAC = ":".join(["3c", "22", "fb", "11", "22", "33"])
HOME_PATH = "/" + "Users" + "/" + "alice"
DOC_MAC = "00:00:5e:00:53:01"
DOC_IP = "192.0.2.10"


@unittest.skipUnless(shutil.which("git"), "needs git")
class LeakCheckTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="leaktest-")
        self.repo = os.path.join(self.tmp, "repo")
        os.mkdir(self.repo)
        self._git("init", "-q", "-b", "main")
        self.values = os.path.join(self.tmp, "values.txt")
        with open(self.values, "w") as fh:
            fh.write(PLANTED + "\n")

    def tearDown(self):
        # git writes its objects read-only; Windows does not delete a read-only file
        for top, dirs, files in os.walk(self.tmp):
            for name in files:
                os.chmod(os.path.join(top, name), stat.S_IWRITE | stat.S_IREAD)
        shutil.rmtree(self.tmp)

    def _git(self, *args, name="Tester", email=NOREPLY):
        env = dict(os.environ, GIT_AUTHOR_NAME=name, GIT_AUTHOR_EMAIL=email,
                   GIT_COMMITTER_NAME=name, GIT_COMMITTER_EMAIL=email)
        subprocess.run(["git", "-C", self.repo, "-c", "commit.gpgsign=false"] + list(args),
                       check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _commit_file(self, path, content, message="add", **ident):
        full = os.path.join(self.repo, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w") as fh:
            fh.write(content)
        self._git("add", "-A")
        self._git("commit", "-q", "-m", message, **ident)

    def _run(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = leak_check.main(["--repo", self.repo, "--values", self.values])
        return rc, out.getvalue()

    def test_clean_repo_passes(self):
        self._commit_file("README.md", "example %s and %s\n" % (DOC_MAC, DOC_IP))
        rc, out = self._run()
        self.assertEqual(rc, 0, out)
        self.assertIn("clean", out)

    def test_value_in_content(self):
        self._commit_file("a.txt", "relay = %s\n" % PLANTED)
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertNotIn(PLANTED, out, "output must mask the value")

    def test_value_in_file_name(self):
        self._commit_file("notes/%s.txt" % PLANTED, "nothing\n")
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("path", out)

    def test_value_in_commit_message(self):
        self._commit_file("a.txt", "x\n", message="wake " + PLANTED)
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("message", out)

    def test_value_in_author_name(self):
        self._commit_file("a.txt", "x\n", name=PLANTED)
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("author", out)

    def test_non_noreply_email(self):
        self._commit_file("a.txt", "x\n", email="someone" + "@" + "example.org")
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("non-noreply-email", out)

    def test_value_only_in_history(self):
        self._commit_file("a.txt", "host %s\n" % PLANTED)
        self._commit_file("a.txt", "host redacted\n")
        rc, out = self._run()
        self.assertEqual(rc, 1, out)

    def test_generic_private_ip(self):
        self._commit_file("a.txt", "addr %s\n" % PRIVATE_IP)
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn(" ip ", out)

    def test_cidr_base_allowed_but_host_with_prefix_flagged(self):
        base = ".".join(["10", "0", "0", "0"]) + "/8"
        wide = ".".join(["192", "168", "0", "0"]) + "/16"
        self.assertEqual(leak_check.generic_findings("net %s %s\n" % (base, wide)), [])
        for text in [PRIVATE_IP + "/8",                                   # host bits set
                     PRIVATE_IP + "/32",                                  # single host
                     ".".join(["10", "20", "30", "40"]) + "/31",          # even host of a /31
                     ".".join(["192", "168", "7", "0"]) + "/24"]:         # a concrete LAN
            with self.subTest(text=text):
                self.assertEqual([k for k, _ in leak_check.generic_findings("addr %s\n" % text)], ["ip"])

    def test_value_only_in_history_file_name(self):
        self._commit_file("notes/%s.txt" % PLANTED, "same content\n")
        self._git("mv", "notes/%s.txt" % PLANTED, "notes/renamed.txt")
        self._git("commit", "-q", "-m", "rename")
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("path", out)

    def test_value_only_in_history_deleted_file_name(self):
        self._commit_file("README.md", "ok\n")
        self._commit_file("%s.txt" % PLANTED, "other\n")
        self._git("rm", "-q", "%s.txt" % PLANTED)
        self._git("commit", "-q", "-m", "remove")
        rc, out = self._run()
        self.assertEqual(rc, 1, out)

    def test_value_in_committer_only(self):
        full = os.path.join(self.repo, "a.txt")
        with open(full, "w") as fh:
            fh.write("x\n")
        self._git("add", "-A")
        env = dict(os.environ, GIT_AUTHOR_NAME="Tester", GIT_AUTHOR_EMAIL=NOREPLY,
                   GIT_COMMITTER_NAME=PLANTED, GIT_COMMITTER_EMAIL=NOREPLY)
        subprocess.run(["git", "-C", self.repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x"],
                       check=True, env=env, stdout=subprocess.DEVNULL)
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("committer", out)

    def test_value_in_annotated_tag(self):
        self._commit_file("README.md", "ok\n")
        self._git("tag", "-a", "v1", "-m", "release for " + PLANTED)
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("tag", out)

    def test_no_value_sources_is_an_error(self):
        self._commit_file("README.md", "ok\n")
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = leak_check.main(["--repo", self.repo, "--values", os.path.join(self.tmp, "missing.txt")])
        self.assertEqual(rc, 2, out.getvalue())
        with contextlib.redirect_stdout(io.StringIO()):
            rc = leak_check.main(["--repo", self.repo, "--values", os.path.join(self.tmp, "missing.txt"),
                                  "--allow-no-values"])
        self.assertEqual(rc, 0)

    def test_mask_hides_most_of_short_values(self):
        self.assertEqual(leak_check.mask("abcde"), "a****")
        self.assertNotIn(PLANTED, leak_check.mask(PLANTED))

    def test_generic_real_mac(self):
        self._commit_file("a.txt", "mac %s\n" % REAL_MAC.upper().replace(":", "-"))
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("mac", out)

    def test_generic_real_mac_with_blanks_as_route_print_shows_it(self):
        self._commit_file("a.txt", " 15...%s ......Some Ethernet Controller\n" % REAL_MAC.replace(":", " "))
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("mac", out)

    def test_documentation_mac_with_blanks_and_ordinary_hex_words_pass(self):
        self._commit_file("a.txt", " 15...00 00 5e 00 53 b1 ......Controller\nff ff ff ff ff ff\n"
                                   "be ad de ed fa ce d0\n12 34 56 78 9a\naa:bb-cc:dd-ee:ff\n")
        rc, out = self._run()
        self.assertEqual(rc, 0, out)

    def test_generic_home_path(self):
        self._commit_file("a.txt", "path %s/.config\n" % HOME_PATH)
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("home-path", out)

    def test_untracked_worktree_file(self):
        self._commit_file("README.md", "ok\n")
        with open(os.path.join(self.repo, "draft.txt"), "w") as fh:
            fh.write(PLANTED)
        rc, out = self._run()
        self.assertEqual(rc, 1, out)
        self.assertIn("worktree", out)

    def test_values_from_inventory_json_ignore_keys(self):
        inv = os.path.join(self.tmp, "inventory.json")
        with open(inv, "w") as fh:
            fh.write('{"nodes": {"name": "%s", "kind": "node"}}' % PLANTED)
        values = leak_check.load_literal_values([inv])
        self.assertIn(PLANTED, values)
        self.assertNotIn("name", values)
        self.assertNotIn("node", values)

    def test_public_firmware_labels_are_only_skipped_in_boot_fields(self):
        inv = os.path.join(self.tmp, "inventory.json")
        default_label = "Windows Boot Manager"
        custom_label = "%s boot entry" % PLANTED
        with open(inv, "w", encoding="utf-8") as fh:
            json.dump({"entries": {"dev/one": {"data": {"boot": default_label}},
                                   "dev/two": {"data": {"boot": custom_label}}}}, fh)
        self.assertEqual(leak_check.load_literal_values([inv]), {custom_label})

        patterns = os.path.join(self.tmp, "leak-patterns.txt")
        with open(patterns, "w", encoding="utf-8") as fh:
            fh.write(default_label + "\n")
        self.assertEqual(leak_check.load_literal_values([inv, patterns]), {default_label, custom_label})

        with open(inv, "w", encoding="utf-8") as fh:
            json.dump({"other": default_label}, fh)
        self.assertEqual(leak_check.load_literal_values([inv]), {default_label})


if __name__ == "__main__":
    unittest.main()
