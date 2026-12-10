"""QA-6: changing authorized_keys on the node whose file it is. Appending
leaves every existing byte alone; removing drops only that key's serve line;
the old content is backed up outside the folder first; owner and mode stay;
a failure while writing leaves the old file; and a change asked for by
another node is kept only if a new login confirms it after the file was
replaced, otherwise the old content is put back."""

import errno
import io
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from helpers import wol

KEY_A = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHRoaXMgaXMgbm90IGEgcmVhbCBrZXkgYXQgYWxs wol@mini"
KEY_B = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFub3RoZXIgbm90LXJlYWwga2V5IGZvciB0ZXN0cyE wol@win"
LOGIN = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG15IG5vcm1hbCBsb2dpbiBrZXksIG5vdCByZWFsISE me@laptop"
PY, BODY = "/usr/bin/python3", "/opt/wol/share/wol.py"
TOKEN = "0123456789abcdef0123456789abcdef"


def line_for(key):
    return wol.authorized_key_line(key, PY, BODY, "macos")


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.conf = os.path.join(self.tmp, "conf")
        self.ssh = os.path.join(self.tmp, "home", ".ssh")
        os.makedirs(self.ssh, mode=0o700)
        self.path = os.path.join(self.ssh, "authorized_keys")
        self.backup = os.path.join(self.conf, "backup")
        self.pending = os.path.join(self.conf, "pending")
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.conf})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp)

    def write(self, data, mode=0o600):
        with open(self.path, "wb") as fh:
            fh.write(data)
        os.chmod(self.path, mode)

    def read(self):
        with open(self.path, "rb") as fh:
            return fh.read()

    def apply(self, action, key, token=None, **kw):
        out = io.StringIO()
        status = wol.apply_authorized_keys(action, key, out, token, path=self.path, backup_dir=self.backup,
                                           pending_dir=self.pending, line=line_for(key) if action == "add" else None, **kw)
        return status, out.getvalue()


class AppendTest(_Base):
    def test_append_keeps_every_existing_byte(self):
        old = (LOGIN + "\n# a comment\n\n").encode()
        self.write(old)
        status, out = self.apply("add", KEY_A)
        self.assertEqual(status, wol.EXIT_OK, out)
        self.assertEqual(self.read(), old + line_for(KEY_A).encode() + b"\n")
        self.assertIn("added", out)

    def test_a_file_without_a_final_newline_gets_one_byte_first(self):
        self.write(LOGIN.encode())
        self.apply("add", KEY_A)
        self.assertEqual(self.read(), LOGIN.encode() + b"\n" + line_for(KEY_A).encode() + b"\n")

    def test_crlf_file_keeps_its_line_ends(self):
        old = (LOGIN + "\r\n").encode()
        self.write(old)
        self.apply("add", KEY_A)
        self.assertEqual(self.read(), old + line_for(KEY_A).encode() + b"\r\n")

    def test_the_same_line_again_writes_nothing(self):
        self.write((LOGIN + "\n").encode())
        self.apply("add", KEY_A)
        after, when = self.read(), os.stat(self.path).st_mtime_ns
        backups = sorted(os.listdir(self.backup))
        status, out = self.apply("add", KEY_A)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("already", out)
        self.assertEqual((self.read(), os.stat(self.path).st_mtime_ns), (after, when))
        self.assertEqual(sorted(os.listdir(self.backup)), backups)             # no write, no new backup

    def test_a_line_that_differs_only_in_its_comment_or_spacing_is_already_there(self):
        wanted = line_for(KEY_A)                                                # ... wol@mini
        for existing in (wanted.replace("wol@mini", "wol@node"), wanted.rsplit(" ", 1)[0],          # other comment, none
                         wanted.replace('serve" ssh-ed25519 ', 'serve"\tssh-ed25519\t'),           # tabs
                         wanted.replace('serve" ', 'serve"   ') + "  ", "  " + wanted):              # more blanks
            old = (LOGIN + "\n" + existing + "\n").encode()
            self.write(old)
            status, out = self.apply("add", KEY_A)
            self.assertEqual(status, wol.EXIT_OK, (existing, out))
            self.assertIn("already", out)
            self.assertEqual(self.read(), old, existing)                        # sshd reads it as the same line: nothing added

    def test_a_plain_login_line_of_the_same_key_is_pointed_out(self):
        plain = KEY_A.replace("wol@mini", "full-login")
        self.write((plain + "\n" + LOGIN + "\n").encode())
        status, out = self.apply("add", KEY_A)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("WARNING", out)
        self.assertIn("full login", out)
        self.write(("# " + plain + "\n" + LOGIN + "\n").encode())              # only in a comment: no warning
        self.assertNotIn("WARNING", self.apply("add", KEY_A)[1])
        for options in ("no-pty", 'from="192.0.2.*"', 'command="/bin/date"', 'restrict,command="/usr/bin/id"',
                        "no-pty\t"):                                           # with options too, tab-separated too
            self.write((options + " " + plain + "\n").encode())
            self.assertIn("WARNING", self.apply("add", KEY_A)[1], options)
        self.write((line_for(KEY_B) + "\n" + LOGIN + "\n").encode())           # other keys' lines: no warning
        self.assertNotIn("WARNING", self.apply("add", KEY_A)[1])
        self.assertEqual(wol.other_lines_of_key((line_for(KEY_A) + "\n").encode(), KEY_A), [])   # our own line is not "another"

    def test_the_same_key_under_another_command_is_not_added_twice(self):
        other = wol.authorized_key_line(KEY_A, "/opt/old/python3", BODY, "macos")
        self.write((other + "\n").encode())
        status, out = self.apply("add", KEY_A)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("another command", out)
        self.assertEqual(self.read(), (other + "\n").encode())

    def test_the_old_content_is_backed_up_outside_the_folder_before_the_change(self):
        old = (LOGIN + "\n").encode()
        self.write(old)
        seen = {}

        def replace(tmp, path):
            seen["backups"] = [open(os.path.join(self.backup, n), "rb").read() for n in os.listdir(self.backup)]
            os.replace(tmp, path)
        self.apply("add", KEY_A, replace=replace)
        self.assertEqual(seen["backups"], [old])                                # there before the file was replaced
        self.assertNotEqual(os.path.dirname(self.backup), self.ssh)
        self.assertEqual(sorted(os.listdir(self.ssh)), ["authorized_keys"])     # nothing left next to the file
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.backup, os.listdir(self.backup)[0])).st_mode), 0o600)

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
    def test_owner_and_mode_stay(self):
        for mode in (0o600, 0o644, 0o640):
            self.write((LOGIN + "\n").encode(), mode)
            before = os.stat(self.path)
            self.apply("add", KEY_B if mode != 0o600 else KEY_A)
            after = os.stat(self.path)
            self.assertEqual((after.st_mode, after.st_uid, after.st_gid), (before.st_mode, before.st_uid, before.st_gid), oct(mode))

    def other_group(self):
        groups = [g for g in os.getgroups() if g != os.stat(self.ssh).st_gid]
        if not groups:
            self.skipTest("this account is in one group only")
        return groups[0]

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
    def test_the_group_stays_when_it_is_not_the_one_new_files_get(self):
        gid = self.other_group()
        self.write((LOGIN + "\n").encode())
        os.chown(self.path, -1, gid)
        status, out = self.apply("add", KEY_A)
        self.assertEqual(status, wol.EXIT_OK, out)
        self.assertEqual(os.stat(self.path).st_gid, gid)
        self.assertIn(line_for(KEY_A).encode(), self.read())

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
    def test_a_group_that_cannot_be_kept_is_refused_before_the_file_is_replaced(self):
        gid = self.other_group()
        old = (LOGIN + "\n").encode()
        self.write(old)
        os.chown(self.path, -1, gid)
        with mock.patch.object(wol.os, "chown", side_effect=PermissionError("not permitted")):
            with self.assertRaises(wol.LocalConfigError) as caught:
                self.apply("add", KEY_A, replace=lambda *a: self.fail("replaced"))
        self.assertIn("group", str(caught.exception))
        self.assertEqual((self.read(), os.stat(self.path).st_gid), (old, gid))
        self.assertEqual(sorted(os.listdir(self.ssh)), ["authorized_keys"])

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
    def test_a_missing_file_is_created_0600_in_a_0700_folder(self):
        shutil.rmtree(self.ssh)
        status, out = self.apply("add", KEY_A)
        self.assertEqual(status, wol.EXIT_OK, out)
        self.assertEqual(self.read(), line_for(KEY_A).encode() + b"\n")
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(self.ssh).st_mode), 0o700)

    def test_a_failure_while_writing_leaves_the_old_file_and_no_temporary_file(self):
        old = (LOGIN + "\n").encode()
        self.write(old)

        def failing(tmp, path):
            raise OSError("disk full")
        with self.assertRaises(wol.LocalConfigError) as caught:          # "the file is as it was", not a bare file error
            self.apply("add", KEY_A, replace=failing)
        self.assertIn("disk full", str(caught.exception))
        self.assertEqual(self.read(), old)
        self.assertEqual(sorted(os.listdir(self.ssh)), ["authorized_keys"])
        with mock.patch.object(wol.os, "fsync", side_effect=OSError("i/o error")):
            with self.assertRaises(wol.LocalConfigError):
                self.apply("add", KEY_A)
        self.assertEqual(self.read(), old)
        self.assertEqual(sorted(os.listdir(self.ssh)), ["authorized_keys"])

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
    def test_a_mode_that_changed_with_the_replacement_is_caught_and_undone(self):
        old = (LOGIN + "\n").encode()
        self.write(old, 0o600)
        calls = []

        def replace(tmp, path):                  # something (an odd file system, another tool) leaves another mode, once
            os.replace(tmp, path)
            calls.append(path)
            if len(calls) == 1:
                os.chmod(path, 0o644)
        with self.assertRaises(wol.LocalConfigError) as caught:
            self.apply("add", KEY_A, replace=replace)
        self.assertIn("owner or mode", str(caught.exception))
        self.assertNotIn(wol.PUT_BACK_TEXT, str(caught.exception))              # "not changed" is its own answer
        self.assertEqual(self.read(), old)                                      # the old content is back ...
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)       # ... with the mode from before the edit

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
    def test_a_mode_that_cannot_be_made_what_it_was_is_not_called_unchanged(self):
        old = (LOGIN + "\n").encode()
        self.write(old, 0o600)

        def always(tmp, path):                    # the mode comes out wrong every time
            os.replace(tmp, path)
            os.chmod(path, 0o644)
        with self.assertRaises(wol.ChangeNotUndone) as caught:
            self.apply("add", KEY_A, replace=always)
        self.assertIn("still not what they were", str(caught.exception))
        self.assertIn(os.path.join(self.backup, os.listdir(self.backup)[0]), str(caught.exception))
        calls = []

        def once_then_fails(tmp, path):           # ... or the old content cannot be written back at all
            calls.append(path)
            if len(calls) > 1:
                raise OSError("disk full")
            os.replace(tmp, path)
            os.chmod(path, 0o644)
        self.write(old, 0o600)
        with self.assertRaises(wol.ChangeNotUndone) as caught:
            self.apply("add", KEY_A, replace=once_then_fails)
        self.assertIn("disk full", str(caught.exception))
        self.assertIn(line_for(KEY_A).encode(), self.read())                    # it says so because the change is still there

    def test_a_temporary_file_that_cannot_be_removed_hides_nothing(self):
        self.write((LOGIN + "\n").encode())

        def not_undone(tmp, path):
            raise wol.ChangeNotUndone("moved aside")
        real_unlink = os.unlink

        def unlink(path, *a, **k):
            if os.path.basename(path).startswith(".wol-authkeys-"):
                raise PermissionError("temporary file in use")
            return real_unlink(path, *a, **k)
        with mock.patch.object(wol.os, "unlink", unlink):
            with self.assertRaises(wol.ChangeNotUndone) as caught:               # not "could not be changed (PermissionError ...)"
                self.apply("add", KEY_A, replace=not_undone)
        self.assertIn("moved aside", str(caught.exception))
        self.assertIn("the content before the change is also in", str(caught.exception))
        for name in os.listdir(self.ssh):
            if name != "authorized_keys":
                real_unlink(os.path.join(self.ssh, name))

    def test_already_there_still_points_out_another_line_of_the_same_key(self):
        self.write((KEY_A + "\n" + line_for(KEY_A) + "\n").encode())
        status, out = self.apply("add", KEY_A)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("already", out)
        self.assertIn("WARNING", out)
        self.write((line_for(KEY_A) + "\n").encode())
        self.assertNotIn("WARNING", self.apply("add", KEY_A)[1])
        self.write((KEY_A + "\n").encode())
        self.assertNotIn("WARNING", self.apply("remove", KEY_A)[1])               # remove: "not there", nothing to warn about

    def test_reading_back_is_not_needed_after_the_replacement(self):
        # (what was written is known; nothing is read again outside the part that undoes the change on failure)
        self.write((LOGIN + "\n").encode())
        real_open, opened = open, []

        def spy(file, mode="r", *a, **k):
            if file == self.path:
                opened.append(mode)
            return real_open(file, mode, *a, **k)
        t = {"now": 0.0}
        with mock.patch("builtins.open", spy):
            status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=1, clock=lambda: t["now"],
                                     sleep=lambda s: t.__setitem__("now", t["now"] + s))
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(opened, ["rb", "rb"])                                  # once to change it, once to undo it

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
    def test_a_file_of_another_owner_is_left_alone(self):
        self.write((LOGIN + "\n").encode())
        real = os.stat(self.path)

        class Other:
            st_uid, st_gid, st_mode = real.st_uid + 1, real.st_gid, real.st_mode
        with mock.patch.object(wol.os, "stat", lambda p, *a, **k: Other() if p == self.path else real):
            with self.assertRaises(wol.LocalConfigError):
                wol.write_in_place_of(self.path, b"x", "macos")
        self.assertEqual(self.read(), (LOGIN + "\n").encode())


class RemoveTest(_Base):
    def test_only_that_keys_serve_line_goes(self):
        rows = [LOGIN, "# note", line_for(KEY_A), "", line_for(KEY_B), LOGIN.replace("me@laptop", "me@other")]
        self.write(("\n".join(rows) + "\n").encode())
        status, out = self.apply("remove", KEY_A)
        self.assertEqual(status, wol.EXIT_OK, out)
        self.assertIn("removed 1 line", out)
        rows.remove(line_for(KEY_A))
        self.assertEqual(self.read(), ("\n".join(rows) + "\n").encode())

    def test_a_key_that_is_not_there_changes_nothing(self):
        old = (LOGIN + "\n" + line_for(KEY_B) + "\n").encode()
        self.write(old)
        status, out = self.apply("remove", KEY_A)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("not there", out)
        self.assertEqual(self.read(), old)
        self.assertFalse(os.path.exists(self.backup))
        os.remove(self.path)
        self.assertEqual(self.apply("remove", KEY_A)[0], wol.EXIT_OK)          # no file: nothing to remove
        self.assertFalse(os.path.exists(self.path))

    def test_tab_or_several_blanks_between_the_fields(self):
        for sep in ("\t", "  ", " \t "):
            row = line_for(KEY_A).replace('serve" ', 'serve"' + sep).replace(" AAAA", sep + "AAAA")
            self.write((LOGIN + "\n" + row + "\n").encode())
            status, out = self.apply("remove", KEY_A)
            self.assertIn("removed 1 line", out, repr(sep))
            self.assertEqual(self.read(), (LOGIN + "\n").encode(), repr(sep))

    def test_the_comment_of_the_key_does_not_matter(self):
        self.write((line_for(KEY_A) + "\n").encode())
        self.apply("remove", KEY_A.replace("wol@mini", "wol@renamed"))
        self.assertEqual(self.read(), b"")

    def test_a_file_too_large_to_look_at_is_said_not_read_in_part(self):
        self.write(b"#" * (wol.AUTHKEYS_MAX_BYTES + 1) + b"\n" + line_for(KEY_A).encode() + b"\n")
        for look in (lambda: wol.serve_lines_of(KEY_A, self.path), lambda: wol.serve_line_candidates("wol@mini", self.path),
                     lambda: wol.serve_line_state(KEY_A, line_for(KEY_A), self.path)):
            with self.assertRaises(wol.LocalConfigError):
                look()

    def test_candidates_by_comment(self):
        tabbed = line_for(KEY_B).replace("wol@win", "wol@mini").replace('serve" ', 'serve"\t')
        self.write("\n".join([LOGIN, line_for(KEY_A), line_for(KEY_B), LOGIN.replace("me@laptop", "wol@mini"), tabbed,
                              "# note\x0c" + line_for(KEY_A),                   # one comment line for sshd and for remove
                              line_for(KEY_A).replace("ssh-ed25519 ", "ssh-\x1b[31m "),
                              line_for(KEY_A).replace("wol@mini", "wol@mini extra")]).encode())
        found = wol.serve_line_candidates("wol@mini", self.path)                # the plain login line is no serve line
        self.assertEqual(found, [KEY_A, KEY_B.replace("wol@win", "wol@mini")])
        self.assertNotIn("\x1b", "".join(found))
        self.assertEqual(wol.serve_line_candidates("wol@nobody", self.path), [])
        self.assertEqual(wol.serve_line_candidates("wol@mini", self.path + ".missing"), [])


class ConfirmTest(_Base):
    def run_waiting(self, action, key, confirm_after=None, wait_seconds=30):
        """Run the change with a token. The injected sleep stands for time
        passing; after `confirm_after` polls a new login confirms."""
        t = {"now": 0.0, "polls": 0, "confirm": []}

        def sleep(seconds):
            t["now"] += seconds
            t["polls"] += 1
            if confirm_after is not None and t["polls"] == confirm_after:      # a new login asks, a later one confirms
                t["check"] = wol.change_replaced(TOKEN, self.pending)
                t["confirm"].append(wol.confirm_change(TOKEN, self.pending))
        status, out = self.apply(action, key, TOKEN, wait_seconds=wait_seconds, clock=lambda: t["now"], sleep=sleep)
        return status, out, t

    def test_confirmed_in_time_is_kept(self):
        self.write((LOGIN + "\n").encode())
        status, out, t = self.run_waiting("add", KEY_A, confirm_after=3)
        self.assertEqual(status, wol.EXIT_OK, out)
        self.assertEqual((t["check"], t["confirm"]), (True, [True]))
        self.assertIn(line_for(KEY_A).encode(), self.read())
        self.assertIn("confirmed", out)
        self.assertEqual(os.listdir(self.pending), [])                          # no marker is left

    def test_not_confirmed_is_put_back_and_exit_3(self):
        old = (LOGIN + "\n").encode()
        self.write(old, 0o644 if os.name == "posix" else 0o600)
        before = os.stat(self.path)
        status, out, t = self.run_waiting("add", KEY_A, wait_seconds=5)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("put back", out)
        self.assertEqual(self.read(), old)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), stat.S_IMODE(before.st_mode))
        self.assertGreaterEqual(t["now"], 5)
        self.assertEqual(os.listdir(self.pending), [])

    def test_a_removal_that_is_not_confirmed_is_put_back_too(self):
        old = (LOGIN + "\n" + line_for(KEY_A) + "\n").encode()
        self.write(old)
        status, out, _ = self.run_waiting("remove", KEY_A, wait_seconds=2)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(self.read(), old)

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
    def test_a_file_that_did_not_exist_is_removed_again(self):
        shutil.rmtree(self.ssh)
        status, _, _ = self.run_waiting("add", KEY_A, wait_seconds=1)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertFalse(os.path.exists(self.path))

    def test_a_confirmation_before_the_file_was_replaced_does_not_count(self):
        self.write((LOGIN + "\n").encode())
        os.makedirs(self.pending)
        self.assertFalse(wol.change_replaced(TOKEN, self.pending))              # nothing waits for it yet
        self.assertFalse(wol.confirm_change(TOKEN, self.pending))
        self.assertEqual(os.listdir(self.pending), [])                          # and neither leaves anything behind
        answers = []

        def replace(tmp, path):          # called just before the file is replaced, and again when it is put back
            answers.append((wol.change_replaced(TOKEN, self.pending), wol.confirm_change(TOKEN, self.pending)))
            os.replace(tmp, path)
        t = {"now": 0.0}
        status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=1, clock=lambda: t["now"],
                                 sleep=lambda s: t.__setitem__("now", t["now"] + s), replace=replace)
        self.assertEqual(answers, [(False, False), (False, False)])   # too early, and too late (the wait had given up)
        self.assertEqual(status, wol.EXIT_FAIL)                                 # so it was not kept
        self.assertEqual(self.read(), (LOGIN + "\n").encode())
        self.assertEqual(os.listdir(self.pending), [])

    def test_one_confirm_right_after_the_replacement_is_not_enough(self):
        # A login that authenticated against the OLD file may run its command after the file was replaced.
        # Its confirm must not count: the node that asked has to hear "replaced" first and then log in again.
        self.write((LOGIN + "\n").encode())
        t = {"now": 0.0, "answers": []}

        def sleep(seconds):
            t["now"] += seconds
            t["answers"].append(wol.confirm_change(TOKEN, self.pending))        # every poll: a confirm, never a check
        status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=2, clock=lambda: t["now"], sleep=sleep)
        self.assertTrue(t["answers"])
        self.assertEqual(set(t["answers"]), {False})
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(self.read(), (LOGIN + "\n").encode())

    def test_the_check_step_alone_does_not_keep_the_change(self):
        self.write((LOGIN + "\n").encode())
        t = {"now": 0.0, "answers": []}

        def sleep(seconds):
            t["now"] += seconds
            t["answers"].append(wol.change_replaced(TOKEN, self.pending))
        status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=2, clock=lambda: t["now"], sleep=sleep)
        self.assertEqual(set(t["answers"]), {True})                             # asked again: still "replaced"
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(self.read(), (LOGIN + "\n").encode())
        self.assertEqual(os.listdir(self.pending), [])
        self.assertFalse(wol.change_replaced(TOKEN, self.pending))              # after giving up: "not yet" again
        self.assertFalse(wol.confirm_change(TOKEN, self.pending))

    def test_a_confirm_that_comes_while_the_change_is_being_undone_is_not_told_confirmed(self):
        self.write((LOGIN + "\n").encode())
        t = {"now": 0.0, "late": []}

        def sleep(seconds):
            t["now"] += seconds
            wol.change_replaced(TOKEN, self.pending)                            # the first step was done ...

        def replace(tmp, path):
            if t["now"] > 0:                                                    # ... and the confirm arrives during the put-back
                t["late"].append(wol.confirm_change(TOKEN, self.pending))
            os.replace(tmp, path)
        status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=1, clock=lambda: t["now"], sleep=sleep, replace=replace)
        self.assertEqual(t["late"], [False])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(self.read(), (LOGIN + "\n").encode())

    def test_a_confirmation_that_wins_the_race_at_the_limit_is_kept(self):
        self.write((LOGIN + "\n").encode())
        t = {"now": 0.0}

        def sleep(seconds):                              # the two steps land in the last poll interval
            t["now"] += seconds
            if t["now"] >= 1:
                self.assertTrue(wol.change_replaced(TOKEN, self.pending))
                self.assertTrue(wol.confirm_change(TOKEN, self.pending))
        status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=1, clock=lambda: t["now"], sleep=sleep)
        self.assertEqual(status, wol.EXIT_OK, out)       # whoever was told "confirmed" was told the truth
        self.assertIn(line_for(KEY_A).encode(), self.read())

    def test_someone_elses_edit_during_the_wait_survives_the_put_back(self):
        old = (LOGIN + "\n").encode()
        added_by_hand = b"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGFkZGVkIGJ5IGhhbmQgZHVyaW5nIHRoZSB3YWl0ISE someone@else\n"
        for action, start in (("add", old), ("remove", old + line_for(KEY_A).encode() + b"\n")):
            self.write(start)
            t = {"now": 0.0}

            def sleep(seconds):
                if t["now"] == 0.0:
                    with open(self.path, "ab") as fh:                           # e.g. the user in another terminal
                        fh.write(added_by_hand)
                t["now"] += seconds
            status, out = self.apply(action, KEY_A, TOKEN, wait_seconds=1, clock=lambda: t["now"], sleep=sleep)
            self.assertEqual(status, wol.EXIT_FAIL, action)
            self.assertIn(added_by_hand, self.read(), action)                   # their line is still there
            self.assertEqual(self.read().count(line_for(KEY_A).encode()), 0 if action == "add" else 1, action)
            self.assertTrue(self.read().startswith(old), action)

    def test_a_put_back_that_fails_is_said_plainly(self):
        self.write((LOGIN + "\n").encode())
        calls = []

        def replace(tmp, path):
            calls.append(tmp)
            if len(calls) > 1:
                raise OSError("the file is in use")
            os.replace(tmp, path)
        t = {"now": 0.0}
        status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=1, clock=lambda: t["now"],
                                 sleep=lambda s: t.__setitem__("now", t["now"] + s), replace=replace)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("could NOT be put back", out)
        self.assertIn("the file is in use", out)
        self.assertIn(os.path.join(self.backup, os.listdir(self.backup)[0]), out)       # where the old content is
        self.assertIn(line_for(KEY_A).encode(), self.read())                    # it says so because the change is still there
        self.assertEqual(os.listdir(self.pending), [])                          # no marker a later confirm could find

    def test_a_marker_that_cannot_be_written_is_no_confirmation_and_the_file_is_put_back(self):
        old = (LOGIN + "\n").encode()
        self.write(old)
        real_open = open

        def no_marker(name, *a, **k):
            if os.path.basename(str(name)).startswith("replaced-"):
                raise PermissionError("pending folder is read-only")
            return real_open(name, *a, **k)
        with mock.patch("builtins.open", no_marker):
            status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=1)        # no exception past the report
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn(wol.PUT_BACK_TEXT, out)
        self.assertIn("PermissionError", out)
        self.assertEqual(self.read(), old)

    def test_a_marker_that_cannot_be_written_and_a_put_back_that_fails_is_said_as_not_put_back(self):
        old = (LOGIN + "\n").encode()
        self.write(old)
        real_open, calls = open, []

        def no_marker(name, *a, **k):
            if os.path.basename(str(name)).startswith("replaced-"):
                raise PermissionError("pending folder is read-only")
            return real_open(name, *a, **k)

        def once(tmp, path):
            calls.append(path)
            if len(calls) > 1:
                raise OSError("disk full")
            os.replace(tmp, path)
        with mock.patch("builtins.open", no_marker):
            status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=1, replace=once)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn(wol.NOT_PUT_BACK_TEXT, out)                               # never an exception that reads "not changed"
        self.assertNotIn(wol.UNCHANGED_TEXT, out)
        self.assertIn(line_for(KEY_A).encode(), self.read())

    @unittest.skipIf(os.name == "nt", "owner and mode are compared on macOS and Linux only")
    def test_a_file_that_cannot_be_looked_at_after_the_replacement_is_put_back(self):
        old = (LOGIN + "\n").encode()
        self.write(old)
        real_stat, seen = os.stat, []

        def stat_fails_once_after(path, *a, **k):
            if path == self.path and line_for(KEY_A).encode() in self.read() and not seen:
                seen.append(1)
                raise PermissionError("stat")
            return real_stat(path, *a, **k)
        with mock.patch.object(wol.os, "stat", stat_fails_once_after):
            with self.assertRaises(wol.LocalConfigError) as caught:
                self.apply("add", KEY_A)
        self.assertIn("the edit was undone", str(caught.exception))
        self.assertEqual((seen, self.read()), ([1], old))

    def test_a_put_back_that_leaves_the_file_aside_is_reported_with_the_backup_and_no_marker(self):
        self.write((LOGIN + "\n").encode())
        calls = []

        def replace(tmp, path):                   # as the Windows replacement does when it cannot move the file back
            calls.append(path)
            if len(calls) > 1:
                raise wol.ChangeNotUndone("left the file that was being replaced as .wol-authkeys-old-x")
            os.replace(tmp, path)
        status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=1, replace=replace)
        self.assertEqual(status, wol.EXIT_FAIL)                                 # reported, not an exception past the report
        self.assertIn(wol.NOT_PUT_BACK_TEXT, out)
        self.assertIn(".wol-authkeys-old-x", out)
        self.assertIn(os.path.join(self.backup, os.listdir(self.backup)[0]), out)
        self.assertEqual(os.listdir(self.pending), [])

    @unittest.skipIf(sys.platform.startswith("win"), "POSIX signals")
    def test_a_signal_while_the_file_is_being_replaced_puts_it_back(self):
        import signal
        old = (LOGIN + "\n").encode()
        for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            self.write(old)
            calls = []

            def replace(tmp, path):
                os.replace(tmp, path)
                calls.append(path)
                if len(calls) == 1:
                    os.kill(os.getpid(), signum)                                # arrives before the wait has started
            before = signal.getsignal(signum)
            slept = []
            status, out = self.apply("add", KEY_A, os.urandom(16).hex(), wait_seconds=30, sleep=slept.append, replace=replace)
            self.assertEqual(status, wol.EXIT_FAIL, signum)
            self.assertIn("stopped by a signal", out)
            self.assertIn(wol.PUT_BACK_TEXT, out)
            self.assertEqual(self.read(), old)
            self.assertEqual(slept, [])                                         # it did not wait 30 s first
            self.assertEqual(os.listdir(self.pending), [])
            self.assertIs(signal.getsignal(signum), before)                     # our handler is gone again

    def test_markers_left_from_before_refuse_the_change(self):
        self.write((LOGIN + "\n").encode())
        os.makedirs(self.pending)
        for kind in ("replaced", "seen", "confirmed", "expired"):
            marker = os.path.join(self.pending, "%s-%s" % (kind, TOKEN))
            open(marker, "w").close()
            with self.assertRaises(wol.LocalConfigError):
                self.apply("add", KEY_A, TOKEN, wait_seconds=1)
            self.assertEqual(self.read(), (LOGIN + "\n").encode())              # nothing was changed
            os.remove(marker)

    def test_nothing_to_change_does_not_wait(self):
        self.write((line_for(KEY_A) + "\n").encode())
        slept = []
        status, out = self.apply("add", KEY_A, TOKEN, sleep=slept.append)
        self.assertEqual((status, slept), (wol.EXIT_OK, []))
        self.assertIn("already", out)

    def test_without_a_token_it_does_not_wait(self):
        self.write((LOGIN + "\n").encode())
        slept = []
        status, out = self.apply("add", KEY_A, sleep=slept.append)
        self.assertEqual((status, slept), (wol.EXIT_OK, []))
        self.assertIn(line_for(KEY_A).encode(), self.read())
        self.assertFalse(os.path.exists(self.pending))

    def test_output_that_cannot_be_written_does_not_stop_the_put_back(self):
        old = (LOGIN + "\n").encode()
        self.write(old)

        class Gone:
            def write(self, text):
                raise OSError("the connection is gone")

            def flush(self):
                pass
        t = {"now": 0.0}
        status = wol.apply_authorized_keys("add", KEY_A, Gone(), TOKEN, path=self.path, backup_dir=self.backup,
                                           pending_dir=self.pending, line=line_for(KEY_A), wait_seconds=1,
                                           clock=lambda: t["now"], sleep=lambda s: t.__setitem__("now", t["now"] + s))
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(self.read(), old)

    def test_two_changes_at_once_do_not_interleave(self):
        self.write((LOGIN + "\n").encode())
        with wol.inventory_lock(os.path.join(self.conf, "authorized_keys")):
            with mock.patch.object(wol, "SERVE_LOCK_WAIT", 0.2):
                with self.assertRaises(wol.LockBusy):
                    self.apply("add", KEY_A)
        self.assertEqual(self.read(), (LOGIN + "\n").encode())


class CommandTest(_Base):
    """The steps as another node runs them: `wol setup authorize --print|--apply|--remove`, key on standard input."""

    def setUp(self):
        _Base.setUp(self)
        self.home = os.path.join(self.tmp, "home")
        body = os.path.join(self.home, ".local", "share", "wol", "wol.py")
        os.makedirs(os.path.dirname(body))
        with open(body, "w") as fh:
            fh.write("# body\n")
        self.patches = [mock.patch.object(wol, "home_dir", lambda: self.home),               # never the real file:
                        mock.patch.object(wol, "authorized_keys_path", lambda *a, **k: self.path)]
        for p in self.patches:
            p.start()
        self.expected = wol.authorized_key_line(KEY_A, sys.executable, os.path.realpath(body), wol.this_os())

    def tearDown(self):
        for p in self.patches:
            p.stop()
        _Base.tearDown(self)

    def run_cli(self, argv, stdin=b""):
        out, err = io.StringIO(), io.StringIO()
        status = wol.main(["setup"] + argv, stdin=io.BytesIO(stdin), stdout=out, stderr=err, sync_fn=lambda: self.fail("synced"))
        return status, out.getvalue(), err.getvalue()

    def test_print_apply_remove(self):
        self.write((LOGIN + "\n").encode())
        status, out, err = self.run_cli(["authorize", "--print"], KEY_A.encode() + b"\n")
        self.assertEqual((status, out), (wol.EXIT_OK, self.expected + "\n"), err)
        self.assertEqual(self.read(), (LOGIN + "\n").encode())                  # printing changes nothing
        status, out, err = self.run_cli(["authorize", "--apply"], KEY_A.encode() + b"\r\n")
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(self.read(), (LOGIN + "\n" + self.expected + "\n").encode())
        status, out, err = self.run_cli(["authorize", "--candidates", "mini"])
        self.assertEqual((status, out), (wol.EXIT_OK, KEY_A + "\n"), err)
        status, out, err = self.run_cli(["authorize", "--remove"], KEY_A.encode())
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(self.read(), (LOGIN + "\n").encode())

    def test_confirm_step(self):
        for argv in (["confirm", TOKEN], ["confirm", "--check", TOKEN]):
            status, out, _ = self.run_cli(argv)
            self.assertEqual((status, out), (wol.EXIT_TIMEOUT, "not yet\n"), argv)
        os.makedirs(self.pending)
        open(os.path.join(self.pending, "replaced-" + TOKEN), "w").close()
        status, out, _ = self.run_cli(["confirm", TOKEN])                       # without the check step first: not yet
        self.assertEqual((status, out), (wol.EXIT_TIMEOUT, "not yet\n"))
        self.assertEqual(os.listdir(self.pending), ["replaced-" + TOKEN])
        for _ in range(2):                                                      # asking twice is fine
            status, out, _ = self.run_cli(["confirm", "--check", TOKEN])
            self.assertEqual((status, out), (wol.EXIT_OK, "replaced\n"))
        self.assertEqual(os.listdir(self.pending), ["seen-" + TOKEN])
        status, out, _ = self.run_cli(["confirm", TOKEN])
        self.assertEqual((status, out), (wol.EXIT_OK, "confirmed\n"))
        self.assertEqual(os.listdir(self.pending), ["confirmed-" + TOKEN])     # renamed: a second confirm finds nothing
        self.assertEqual(self.run_cli(["confirm", TOKEN])[0], wol.EXIT_TIMEOUT)

    def test_the_step_says_in_fixed_words_whether_the_file_was_changed(self):
        """What the node that asked goes by: "not changed" means it may go on; anything else means look."""
        old = (LOGIN + "\n").encode()
        self.write(old)
        os.rename(self.path, self.path + ".real")
        os.symlink(self.path + ".real", self.path) if hasattr(os, "symlink") and os.name == "posix" else None
        if os.path.islink(self.path):
            status, out, err = self.run_cli(["authorize", "--apply", "--wait", TOKEN], KEY_A.encode())
            self.assertEqual(status, wol.EXIT_FAIL)
            self.assertIn(wol.UNCHANGED_TEXT, out)
            self.assertIn("symbolic link", out)
            os.remove(self.path)
        os.rename(self.path + ".real", self.path)
        other = wol.authorized_key_line(KEY_A, "/opt/old/python3", "/opt/wol/share/wol.py", "macos")
        self.write((other + "\n").encode())                                     # the key under another command
        status, out, err = self.run_cli(["authorize", "--apply"], KEY_A.encode())
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn(wol.UNCHANGED_TEXT, out)
        self.write(old)
        with mock.patch.object(wol, "apply_authorized_keys", side_effect=wol.ChangeNotUndone("left as .wol-authkeys-old-x")):
            status, out, err = self.run_cli(["authorize", "--apply"], KEY_A.encode())
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn(wol.NOT_PUT_BACK_TEXT, out)
        self.assertNotIn(wol.UNCHANGED_TEXT, out)
        with mock.patch.object(wol, "apply_authorized_keys", side_effect=wol.LockBusy("locked")):
            status, out, err = self.run_cli(["authorize", "--remove"], KEY_A.encode())
        self.assertIn(wol.UNCHANGED_TEXT, out)
        with mock.patch.object(wol, "apply_authorized_keys", side_effect=PermissionError("somewhere")):
            status, out, err = self.run_cli(["authorize", "--apply"], KEY_A.encode())
        self.assertEqual(status, wol.EXIT_FAIL)                                  # a bare file error: neither phrase
        self.assertIn("not known", out)
        self.assertNotIn(wol.UNCHANGED_TEXT, out)
        self.assertNotIn(wol.PUT_BACK_TEXT, out)
        for refusal in (wol.LocalConfigError("x is a symbolic link"), wol.LockBusy("locked")):
            with mock.patch.object(wol, "apply_authorized_keys", side_effect=refusal):
                status, out, err = self.run_cli(["authorize", "--apply"], KEY_A.encode())
            self.assertIn(wol.UNCHANGED_TEXT, out)                               # one answer per line, never two at once
            self.assertNotIn(wol.PUT_BACK_TEXT, out)
            self.assertNotIn(wol.NOT_PUT_BACK_TEXT, out)
        status, out, err = self.run_cli(["authorize", "--apply"], b"not a key")   # a usage error says neither
        self.assertEqual((status, out), (wol.EXIT_USAGE, ""))

    def test_a_key_longer_than_the_limit_is_refused(self):
        self.write((LOGIN + "\n").encode())
        long_key = "ssh-rsa " + "A" * 20000 + " wol@mini"                        # well formed, only too long
        self.assertEqual(wol.check_safe_pubkey(long_key)[0], "ssh-rsa")
        for mode in ("--print", "--check", "--apply", "--remove"):
            status, out, err = self.run_cli(["authorize", mode], long_key.encode())
            self.assertEqual((status, out), (wol.EXIT_USAGE, ""), mode)
            self.assertIn("too long", err)
        self.assertEqual(self.read(), (LOGIN + "\n").encode())

    def test_usage(self):
        self.write((LOGIN + "\n").encode())
        for argv, stdin in ((["authorize", "--apply", "x"], KEY_A), (["authorize", "--apply", "--wait"], KEY_A),
                            (["authorize", "--apply", "--wait", "short"], KEY_A), (["authorize", "--print", "--wait", TOKEN], KEY_A),
                            (["authorize", "--apply"], ""), (["authorize", "--apply"], "not a key"),
                            (["authorize", "--candidates"], ""), (["authorize", "--candidates", "a;b"], ""),
                            (["confirm"], ""), (["confirm", "short"], ""), (["confirm", TOKEN, "x"], ""),
                            (["confirm", "--check"], ""), (["confirm", "--check", "../x"], ""),
                            (["confirm", "--check", TOKEN, "x"], "")):
            status, _, err = self.run_cli(argv, stdin.encode())
            self.assertEqual(status, wol.EXIT_USAGE, (argv, err))
            self.assertEqual(self.read(), (LOGIN + "\n").encode(), argv)

    def test_a_real_wait_and_a_real_confirm_from_another_process(self):
        self.write((LOGIN + "\n").encode())
        result = {}

        def waiting():
            result["status"] = wol.apply_authorized_keys("add", KEY_A, io.StringIO(), TOKEN, path=self.path,
                                                         backup_dir=self.backup, pending_dir=self.pending,
                                                         line=line_for(KEY_A), wait_seconds=10)
        worker = threading.Thread(target=waiting)
        worker.start()
        answers, deadline = [], time.time() + 8
        while time.time() < deadline:
            if wol.change_replaced(TOKEN, self.pending):
                answers.append(wol.confirm_change(TOKEN, self.pending))
                break
            time.sleep(0.05)
        worker.join(10)
        self.assertEqual(result.get("status"), wol.EXIT_OK)
        self.assertTrue(answers[-1])
        self.assertIn(line_for(KEY_A).encode(), self.read())


class OneFailedLookTest(_Base):
    """A look at the file that fails once with an I/O error is not "there is no
    file": whatever is said afterwards, the file is what it was or what was
    asked for, never empty or gone, and no backup holds anything but the old
    content."""

    def run_failing(self, call, n, action, wait, old):
        self.write(old)
        real, seen = getattr(os, call), []

        def failing(path, *a, **k):
            if path == self.path:
                seen.append(1)
                if len(seen) == n:
                    raise OSError(errno.EIO, "Input/output error")
            return real(path, *a, **k)
        t = {"now": 0.0}
        kw = dict(wait_seconds=1, clock=lambda: t["now"], sleep=lambda s: t.__setitem__("now", t["now"] + s)) if wait else {}
        with mock.patch.object(wol.os, call, failing):
            try:
                status, out = self.apply(action, KEY_A, TOKEN if wait else None, **kw)
            except (wol.InventoryError, wol.ChangeNotUndone, OSError) as exc:
                status, out = type(exc).__name__, str(exc)
        return len(seen) >= n, status, out

    def check(self, action, old, new):
        for call in ("stat", "lstat"):
            for wait in (False, True):
                n = 1
                while True:
                    for folder in (self.backup, self.pending):
                        shutil.rmtree(folder, ignore_errors=True)
                    reached, status, out = self.run_failing(call, n, action, wait, old)
                    if not reached:
                        break
                    where = "%s #%d, %s, wait=%s: %s %s" % (call, n, action, wait, status, out)
                    self.assertTrue(os.path.isfile(self.path), where)
                    changed = status == wol.EXIT_OK or status == "ChangeNotUndone" or wol.NOT_PUT_BACK_TEXT in out
                    self.assertEqual(self.read(), new if changed else old, where)
                    if status == wol.EXIT_OK:
                        self.assertFalse(wait, where)                       # nothing confirmed the change
                    elif status == "LocalConfigError":
                        self.assertNotIn(wol.PUT_BACK_TEXT, out, where)     # "not changed" and "put back" are two answers
                    for name in os.listdir(self.backup) if os.path.isdir(self.backup) else []:
                        with open(os.path.join(self.backup, name), "rb") as fh:
                            self.assertEqual(fh.read(), old, where)
                    n += 1
                self.assertGreater(n, 1, call)                               # the file was looked at at all

    def test_adding(self):
        old = (LOGIN + "\n").encode()
        self.check("add", old, old + line_for(KEY_A).encode() + b"\n")

    def test_removing(self):
        rows = [LOGIN, line_for(KEY_A), line_for(KEY_B)]
        self.check("remove", ("\n".join(rows) + "\n").encode(), ("\n".join([LOGIN, line_for(KEY_B)]) + "\n").encode())

    @unittest.skipIf(sys.platform.startswith("win"), "symbolic links need a privilege on Windows")
    def test_a_link_whose_look_fails_once_is_not_replaced_by_a_file(self):
        target = os.path.join(self.tmp, "elsewhere")
        with open(target, "wb") as fh:
            fh.write((LOGIN + "\n").encode())
        os.symlink(target, self.path)
        real, seen = os.lstat, []

        def failing(path, *a, **k):
            if path == self.path and not seen:
                seen.append(1)
                raise OSError(errno.EIO, "Input/output error")
            return real(path, *a, **k)
        with mock.patch.object(wol.os, "lstat", failing):
            with self.assertRaises(wol.LocalConfigError):
                self.apply("add", KEY_A)
        self.assertEqual(seen, [1])
        self.assertTrue(os.path.islink(self.path))
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), (LOGIN + "\n").encode())

    def test_the_read_only_questions_do_not_answer_no_line_when_the_look_fails(self):
        self.write((line_for(KEY_A) + "\n").encode())
        with mock.patch.object(wol.os, "stat", side_effect=OSError(errno.EIO, "Input/output error")):
            for ask in (lambda: wol.serve_lines_of(KEY_A, self.path), lambda: wol.serve_line_candidates("wol@mini", self.path),
                        lambda: wol.serve_line_state(KEY_A, line_for(KEY_A), self.path)):
                with self.assertRaises((OSError, wol.LocalConfigError)):
                    ask()
        os.remove(self.path)                                                 # a file that is not there is still "no lines"
        self.assertEqual(wol.serve_lines_of(KEY_A, self.path), [])


class WindowsBranchTest(_Base):
    """What is different on Windows, with stand-ins (runs on any OS)."""

    def test_replacefile_is_used_and_a_missing_file_is_not_created(self):
        self.write((LOGIN + "\n").encode())
        calls = []

        def replace(tmp, path):
            calls.append((os.path.dirname(tmp), path))
            os.replace(tmp, path)
        with mock.patch.object(wol, "_replace_keeping_acl", replace):
            status, out = self.apply("add", KEY_A, os_name="windows")
        self.assertEqual(status, wol.EXIT_OK, out)
        self.assertEqual(calls, [(self.ssh, self.path)])                        # temporary file in the same folder
        os.remove(self.path)
        backups = sorted(os.listdir(self.backup))
        with mock.patch.object(wol, "_replace_keeping_acl", lambda *a: self.fail("replaced")):
            with self.assertRaises(wol.LocalConfigError) as caught:
                self.apply("add", KEY_B, os_name="windows")
        self.assertIn("does not exist", str(caught.exception))
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(os.listdir(self.ssh), [])
        self.assertEqual(sorted(os.listdir(self.backup)), backups)              # refused before a backup was written

    def replace(self, security, replace_file, copy_group=None):
        """_replace_keeping_acl on two real files, with stand-ins for the Windows calls."""
        self.write(b"old\n")
        tmp = os.path.join(self.ssh, ".wol-authkeys-tmp")
        with open(tmp, "wb") as fh:
            fh.write(b"new\n")
        self.group_calls = []
        try:
            return wol._replace_keeping_acl(tmp, self.path, security, replace_file,
                                            copy_group or (lambda source, target: self.group_calls.append((source, target))))
        finally:
            self.tmp_left = os.path.exists(tmp)

    def fake_replace(self, calls):
        def replace_file(path, tmp, old_name):                  # what ReplaceFileW does when it succeeds
            calls.append((path, tmp, old_name))
            os.rename(path, old_name)
            os.rename(tmp, path)
            return 1, 0
        return replace_file

    def test_replace_gives_a_backup_name_in_the_same_folder_and_removes_the_old_file(self):
        calls = []
        self.replace(lambda p: "O:BAG:DUD:P(A;;FA;;;SY)(A;;FA;;;BA)", self.fake_replace(calls))
        self.assertEqual(self.read(), b"new\n")
        (path, tmp, old_name), = calls
        self.assertEqual((path, os.path.dirname(tmp), os.path.dirname(old_name)), (self.path, self.ssh, self.ssh))
        self.assertTrue(os.path.basename(old_name).startswith(".wol-authkeys-old-"))    # never NULL: see the failure modes
        self.assertEqual(sorted(os.listdir(self.ssh)), ["authorized_keys"])

    def test_another_owner_is_refused_before_anything_is_replaced(self):
        def security(p):
            return "O:SYG:DUD:P(A;;FA;;;SY)" if p == self.path else "O:BAG:DUD:AI(A;ID;FA;;;SY)"
        with self.assertRaises(wol.LocalConfigError) as caught:
            self.replace(security, lambda *a: self.fail("replaced"))
        self.assertIn("owner", str(caught.exception))
        self.assertEqual(self.read(), b"old\n")

    def test_a_failed_call_leaves_the_old_file(self):
        with self.assertRaises(OSError):
            self.replace(lambda p: "O:BAG:DUD:P", lambda path, tmp, old_name: (0, 32))       # e.g. sharing violation
        self.assertEqual(self.read(), b"old\n")

        def left_under_the_backup_name(path, tmp, old_name):                               # error 1177
            os.rename(path, old_name)
            return 0, 1177
        with self.assertRaises(OSError):
            self.replace(lambda p: "O:BAG:DUD:P", left_under_the_backup_name)
        self.assertEqual(self.read(), b"old\n")                                            # moved back under its name
        self.assertEqual(sorted(n for n in os.listdir(self.ssh) if "old" in n), [])

    def test_a_descriptor_that_cannot_be_read_afterwards_puts_the_old_file_back(self):
        calls = []

        def security(path):
            calls.append(path)
            if len(calls) == 3:
                raise OSError("cannot read the owner and ACL (error 5)")
            return "O:BAG:DUD:P(A;;FA;;;SY)"
        with self.assertRaises(wol.LocalConfigError) as caught:
            self.replace(security, self.fake_replace([]))
        self.assertIn("put back", str(caught.exception))
        self.assertEqual(self.read(), b"old\n")
        self.assertEqual(sorted(n for n in os.listdir(self.ssh) if n != ".wol-authkeys-tmp"), ["authorized_keys"])

    def test_a_file_left_under_the_backup_name_that_cannot_be_moved_back_is_named(self):
        def left_under_the_backup_name(path, tmp, old_name):                    # error 1177
            os.rename(path, old_name)
            return 0, 1177
        real_rename = os.rename
        seen = []

        def rename(a, b):
            seen.append((a, b))
            if len(seen) == 2:                                                  # the move back
                raise PermissionError("in use")
            return real_rename(a, b)
        with mock.patch.object(wol.os, "rename", rename):
            with self.assertRaises(wol.ChangeNotUndone) as caught:              # not "nothing was changed"
                self.replace(lambda p: "O:BAG:DUD:P", left_under_the_backup_name)
        self.assertIn(".wol-authkeys-old-", str(caught.exception))              # says where the file is now
        self.assertIn("with nothing under %s" % self.path, str(caught.exception))

    def test_as_it_was_is_said_only_after_the_file_was_seen_under_its_name(self):
        def gone(path, tmp, old_name):                                          # not a state the documentation describes
            os.remove(path)
            return 0, 1175
        with self.assertRaises(wol.ChangeNotUndone) as caught:
            self.replace(lambda p: "O:BAG:DUD:P", gone)
        self.assertIn("under neither name", str(caught.exception))

        def both(path, tmp, old_name):
            shutil.copy(path, old_name)
            return 0, 1175
        with self.assertRaises(wol.ChangeNotUndone) as caught:
            self.replace(lambda p: "O:BAG:DUD:P", both)
        self.assertIn("both names", str(caught.exception))
        for name in os.listdir(self.ssh):
            if "old" in name:
                os.remove(os.path.join(self.ssh, name))
        real = os.stat

        def cannot_look(path, *a, **k):
            if path == self.path:
                raise OSError(errno.EIO, "Input/output error")
            return real(path, *a, **k)
        with mock.patch.object(wol.os, "stat", cannot_look):
            with self.assertRaises(wol.ChangeNotUndone) as caught:
                self.replace(lambda p: "O:BAG:DUD:P", lambda path, tmp, old_name: (0, 32))
        self.assertIn("cannot be seen", str(caught.exception))

    def test_a_mismatch_that_cannot_be_undone_is_not_reported_as_unchanged(self):
        answers = iter(["O:BAG:DUD:P(A;;FA;;;SY)", "O:BAG:DUD:AI", "O:BAG:DUD:AI(A;ID;FA;;;AU)"])
        with mock.patch.object(wol.os, "replace", side_effect=PermissionError("in use")):
            with self.assertRaises(wol.ChangeNotUndone) as caught:
                self.replace(lambda p: next(answers), self.fake_replace([]))
        self.assertIn("could not be moved back", str(caught.exception))

    def test_a_changed_owner_or_acl_afterwards_puts_the_old_file_back(self):
        answers = iter(["O:BAG:DUD:P(A;;FA;;;SY)", "O:BAG:DUD:AI", "O:BAG:DUD:AI(A;ID;FA;;;AU)"])   # path, tmp, path after
        with self.assertRaises(wol.LocalConfigError) as caught:
            self.replace(lambda p: next(answers), self.fake_replace([]))
        self.assertIn("put back", str(caught.exception))
        self.assertEqual(self.read(), b"old\n")
        self.assertEqual(sorted(n for n in os.listdir(self.ssh) if n != ".wol-authkeys-tmp"), ["authorized_keys"])

    def test_what_is_compared_before_and_after(self):
        # measured on Windows 11 (POC-2): "AI" appears on a file with inherited entries when it is replaced
        same = [("O:BAG:DUD:(A;ID;FA;;;SY)(A;ID;FA;;;BA)", "O:BAG:DUD:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)"),
                ("O:BAG:DUD:P(A;;FA;;;SY)", "O:BAG:DUD:PAR(A;;FA;;;SY)")]
        different = [("O:SYG:DUD:P(A;;FA;;;SY)", "O:BAG:DUD:P(A;;FA;;;SY)"),                    # the owner
                     ("O:BAG:BUD:PAI(A;;FA;;;SY)", "O:BAG:S-1-5-21-1-2-3-513D:PAI(A;;FA;;;SY)"),  # the group
                     ("O:BAG:DUD:PAI(A;;FA;;;SY)", "O:BAG:DUD:AI(A;;FA;;;SY)"),                  # no longer protected
                     ("O:BAG:DUD:P(A;;FA;;;SY)", "O:BAG:DUD:P(A;;FA;;;SY)(A;;FR;;;AU)"),         # one more entry
                     ("O:BAG:DUD:P(A;;FA;;;SY)(A;;FA;;;BA)", "O:BAG:DUD:P(A;;FA;;;SY)(A;;FR;;;BA)"),
                     ("O:BAG:DUD:P(A;;FA;;;SY)", "not an sddl string")]
        for a, b in same:
            self.assertEqual(wol._sddl_key(a), wol._sddl_key(b), (a, b))
        for a, b in different:
            self.assertNotEqual(wol._sddl_key(a), wol._sddl_key(b), (a, b))

    def test_the_replacement_gets_the_files_group_before_the_replace(self):
        order = []
        answers = iter(["O:BAG:BUD:P(A;;FA;;;SY)", "O:BAG:DUD:AI(A;ID;FA;;;SY)", "O:BAG:BUD:P(A;;FA;;;SY)"])   # path, tmp, after
        real = self.fake_replace([])

        def replace_file(path, tmp, old_name):
            order.append("replace")
            return real(path, tmp, old_name)
        self.replace(lambda p: next(answers), replace_file, lambda source, target: order.append(("group", source, target)))
        self.assertEqual(order[0][:2], ("group", self.path))                    # from the file ...
        self.assertTrue(order[0][2].endswith(".wol-authkeys-tmp"))              # ... to the replacement,
        self.assertEqual(order[1], "replace")                                   # before the replace
        self.assertEqual(self.read(), b"new\n")

    def test_a_group_that_cannot_be_given_is_refused_before_anything_is_replaced(self):
        def refuse(source, target):
            raise OSError("cannot set the group (error 1307)")
        with self.assertRaises(wol.LocalConfigError) as caught:
            self.replace(lambda p: "O:BAG:BUD:P(A;;FA;;;SY)", lambda *a: self.fail("replaced"), refuse)
        self.assertIn("group", str(caught.exception))
        self.assertEqual(self.read(), b"old\n")

    def test_a_group_that_changed_all_the_same_puts_the_old_file_back(self):
        answers = iter(["O:BAG:BUD:P(A;;FA;;;SY)", "O:BAG:DUD:AI(A;ID;FA;;;SY)", "O:BAG:DUD:P(A;;FA;;;SY)"])
        with self.assertRaises(wol.LocalConfigError):
            self.replace(lambda p: next(answers), self.fake_replace([]))
        self.assertEqual(self.read(), b"old\n")

    def test_an_auto_inherit_flag_that_appears_is_not_a_failure(self):
        answers = iter(["O:BAG:DUD:(A;ID;FA;;;SY)", "O:BAG:DUD:(A;ID;FA;;;SY)", "O:BAG:DUD:AI(A;ID;FA;;;SY)"])
        self.replace(lambda p: next(answers), self.fake_replace([]))
        self.assertEqual(self.read(), b"new\n")
        self.assertEqual(sorted(os.listdir(self.ssh)), ["authorized_keys"])
        self.assertEqual(len(self.group_calls), 1)

    def test_an_old_file_that_cannot_be_removed_afterwards_is_not_a_failure(self):
        real_unlink = os.unlink

        def unlink(path, *a, **k):
            if ".wol-authkeys-old-" in str(path):
                raise PermissionError("in use")
            return real_unlink(path, *a, **k)
        with mock.patch.object(wol.os, "unlink", unlink):
            self.replace(lambda p: "O:BAG:DUD:P(A;;FA;;;SY)", self.fake_replace([]))
        self.assertEqual(self.read(), b"new\n")                                 # the change is in place and was checked

    def test_which_file_sshd_reads_on_windows_goes_by_group_membership(self):
        profile = "\\".join(["C:", "Users", "Example"])
        self.assertEqual(wol.authorized_keys_path("macos", "/srv/acct"), os.path.join("/srv/acct", ".ssh", "authorized_keys"))
        self.assertEqual(wol.authorized_keys_path("windows", profile, is_admin=True, program_data="C:\\ProgramData"),
                         "C:\\ProgramData\\ssh\\administrators_authorized_keys")
        self.assertEqual(wol.authorized_keys_path("windows", profile, is_admin=False), profile + "\\.ssh\\authorized_keys")

        class P:
            def __init__(self, out, rc=0):
                self.stdout, self.returncode = out.encode(), rc
        elevated = '"BUILTIN\\Administrators","Alias","S-1-5-32-544","Mandatory group, Enabled by default, Enabled group, Group owner"\r\n'
        deny_only = '"BUILTIN\\Administrators","Alias","S-1-5-32-544","Group used for deny only"\r\n'
        plain = '"BUILTIN\\Users","Alias","S-1-5-32-545","Mandatory group, Enabled by default, Enabled group"\r\n'
        other = '"X\\Y","Group","S-1-5-32-5440","Mandatory group"\r\n"X\\Z","Group","S-1-5-21-1-2-3-S-1-5-32-544-9","Mandatory group"\r\n'
        seen = []

        def run(out, rc=0):
            return lambda argv: seen.append(argv) or P(out, rc)
        self.assertTrue(wol.windows_admin_group_member(run(plain + elevated), "C:\\Windows\\System32"))
        self.assertTrue(wol.windows_admin_group_member(run(plain + deny_only), "C:\\Windows\\System32"))   # not elevated: still a member
        self.assertFalse(wol.windows_admin_group_member(run(plain), "C:\\Windows\\System32"))
        self.assertFalse(wol.windows_admin_group_member(run(plain + other), "C:\\Windows\\System32"))
        self.assertEqual(seen[0], ["C:\\Windows\\System32\\whoami.exe", "/groups", "/fo", "csv", "/nh"])
        for bad in (run("", 1), run("ERROR: something", 0), run(plain, 1)):
            with self.assertRaises(wol.LocalConfigError):                       # no guess when it cannot be told
                wol.windows_admin_group_member(bad, "C:\\Windows\\System32")

    def test_owner_part_of_an_sddl_string(self):
        self.assertEqual(wol._sddl_owner("O:BAG:DUD:P(A;;FA;;;SY)"), "BA")
        self.assertEqual(wol._sddl_owner("O:S-1-5-21-1-2-3-1001G:S-1-5-21-1-2-3-513D:(A;;FA;;;SY)"), "S-1-5-21-1-2-3-1001")
        self.assertEqual(wol._sddl_owner("O:SYD:P"), "SY")
        self.assertEqual(wol._sddl_owner("D:P"), "")


def powershell(command):
    """Windows PowerShell, with PSModulePath left out: started from PowerShell 7 it would inherit that one's module
    path, and Get-Acl then cannot be loaded."""
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    return subprocess.run(["powershell", "-NoProfile", "-Command", command], stdout=subprocess.PIPE, check=True, env=env)


@unittest.skipUnless(sys.platform.startswith("win"), "the real ACL needs Windows")
class RealWindowsAclTest(unittest.TestCase):
    """On Windows only, on a file in a temporary folder: the ACL and the owner
    are the same after appending, after removing, and after a put-back."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "administrators_authorized_keys")
        with open(self.path, "wb") as fh:
            fh.write((LOGIN + "\r\n").encode())
        subprocess.run(["icacls", self.path, "/inheritance:r", "/grant", "*S-1-5-18:F", "/grant", "*S-1-5-32-544:F"],
                       check=True, stdout=subprocess.PIPE)
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": os.path.join(self.tmp, "conf")})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp)

    def content(self):
        with open(self.path, "rb") as fh:
            return fh.read()

    def sddl(self):
        return powershell("(Get-Acl -LiteralPath '%s').Sddl" % self.path).stdout.decode().strip()

    def apply(self, action, token=None, **kw):
        return wol.apply_authorized_keys(action, KEY_A, io.StringIO(), token, path=self.path,
                                         backup_dir=os.path.join(self.tmp, "conf", "backup"),
                                         pending_dir=os.path.join(self.tmp, "conf", "pending"),
                                         line=wol.authorized_key_line(KEY_A, "C:\\Python\\python.exe", "C:\\wol\\wol.py", "windows")
                                         if action == "add" else None, **kw)

    def test_the_api_reads_the_same_as_powershell(self):
        def parts(sddl):                         # PowerShell lists the entries in another order
            before, _, dacl = sddl.partition("D:")
            return before, dacl.split("(")[0], sorted(dacl.split("(")[1:])
        api = wol._win_security(self.path)
        self.assertEqual(parts(api), parts(self.sddl()))
        probe = os.path.join(self.tmp, "probe")                                 # the owner a file of this account gets
        open(probe, "wb").close()                                               # (Administrators, or the account itself)
        self.assertEqual(wol._sddl_owner(api), wol._sddl_owner(wol._win_security(probe)))
        os.unlink(probe)
        self.assertEqual(len(parts(api)[2]), 2)                                 # SYSTEM and Administrators, nothing inherited

    def test_a_file_of_another_owner_is_left_alone(self):
        subprocess.run(["icacls", self.path, "/setowner", "*S-1-5-18"], check=True, stdout=subprocess.PIPE)
        before, old = self.sddl(), self.content()
        self.assertTrue(before.startswith("O:SY"), before[:8])
        with self.assertRaises(wol.LocalConfigError):
            self.apply("add")
        self.assertEqual((self.sddl(), self.content()), (before, old))
        self.assertEqual(sorted(os.listdir(self.tmp)), ["administrators_authorized_keys", "conf"])

    def test_which_file_is_decided_by_the_real_group_list(self):
        self.assertIsInstance(wol.windows_admin_group_member(), bool)           # the real whoami answers in a form we read

    def test_a_real_mismatch_afterwards_really_puts_the_old_file_back(self):
        subprocess.run(["icacls", self.path, "/setowner", "*S-1-5-18"], check=True, stdout=subprocess.PIPE)
        before, old = self.sddl(), self.content()
        tmp = os.path.join(self.tmp, ".wol-authkeys-tmp")
        with open(tmp, "wb") as fh:
            fh.write(b"new\r\n")
        real_before = wol._win_security(self.path)
        calls = []

        def security(path):
            calls.append(path)
            if len(calls) == 2:                  # only the look at the temporary file is told "like the file",
                return real_before               # so the owner check lets the replacement happen;
            return wol._win_security(path)       # before and after are the real descriptors: the real comparison decides
        with self.assertRaises(wol.LocalConfigError) as caught:
            wol._replace_keeping_acl(tmp, self.path, security=security)
        self.assertEqual(len(calls), 3)
        self.assertIn("put back", str(caught.exception))
        self.assertEqual((self.sddl(), self.content()), (before, old))          # the old file, with its own owner and ACL
        if os.path.exists(tmp):
            os.remove(tmp)
        self.assertEqual([n for n in sorted(os.listdir(self.tmp)) if n != "conf"], ["administrators_authorized_keys"])

    def test_a_file_that_is_held_open_is_left_as_it_was(self):
        before, old = self.sddl(), self.content()
        with open(self.path, "rb"):                                             # no delete sharing: the replace fails
            with self.assertRaises(wol.LocalConfigError):
                self.apply("add")
        self.assertEqual((self.sddl(), self.content()), (before, old))
        self.assertEqual(sorted(os.listdir(self.tmp)), ["administrators_authorized_keys", "conf"])

    def test_a_group_other_than_the_default_is_kept(self):
        powershell("$acl = Get-Acl -LiteralPath '%s'; $acl.SetGroup([System.Security.Principal.SecurityIdentifier]'S-1-5-32-545');"
                   " Set-Acl -LiteralPath '%s' -AclObject $acl" % (self.path, self.path))
        before, old = wol._win_security(self.path), self.content()
        self.assertIn("G:BU", before)                                           # not the group a new file here gets
        self.assertEqual(self.apply("add"), wol.EXIT_OK)
        self.assertEqual(wol._win_security(self.path), before)                  # owner, group and ACL, the whole descriptor
        self.assertEqual(self.apply("remove"), wol.EXIT_OK)
        self.assertEqual((wol._win_security(self.path), self.content()), (before, old))

    def test_an_ordinary_file_with_an_inherited_acl_can_be_changed_too(self):
        plain = os.path.join(self.tmp, "plain_authorized_keys")
        with open(plain, "wb") as fh:
            fh.write((LOGIN + "\r\n").encode())
        before = wol._win_security(plain)
        self.assertIn("ID;", before)                                            # inherited entries
        line = wol.authorized_key_line(KEY_A, "C:\\Python\\python.exe", "C:\\wol\\wol.py", "windows")
        status = wol.apply_authorized_keys("add", KEY_A, io.StringIO(), None, path=plain, line=line,
                                           backup_dir=os.path.join(self.tmp, "conf", "backup"))
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(wol._sddl_key(wol._win_security(plain)), wol._sddl_key(before))
        os.remove(plain)

    def test_acl_and_owner_survive_add_remove_and_put_back(self):
        before, old = self.sddl(), self.content()
        self.assertNotIn("ID;", before)                                         # the restricted ACL is really there
        self.assertEqual(self.apply("add"), wol.EXIT_OK)
        self.assertEqual(self.sddl(), before)
        self.assertIn(b"restrict,command=", self.content())
        self.assertTrue(self.content().endswith(b"\r\n"))
        self.assertEqual(self.apply("remove"), wol.EXIT_OK)
        self.assertEqual((self.sddl(), self.content()), (before, old))
        self.assertEqual(self.apply("add", TOKEN, wait_seconds=1), wol.EXIT_FAIL)   # nobody confirms: put back
        self.assertEqual((self.sddl(), self.content()), (before, old))
        self.assertEqual(sorted(os.listdir(self.tmp)), ["administrators_authorized_keys", "conf"])


if __name__ == "__main__":
    unittest.main()
