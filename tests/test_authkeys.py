"""QA-6: changing authorized_keys on the node whose file it is. Appending
leaves every existing byte alone; removing drops only that key's serve line;
the old content is backed up outside the folder first; owner and mode stay;
a failure while writing leaves the old file; and a change asked for by
another node is kept only if a new login confirms it after the file was
replaced, otherwise the old content is put back."""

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
        kw.setdefault("os_name", "macos")
        status = wol.apply_authorized_keys(action, key, out, token, path=self.path, backup_dir=self.backup,
                                           pending_dir=self.pending, line=line_for(key) if action == "add" else None, **kw)
        return status, out.getvalue()


@unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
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
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.backup, os.listdir(self.backup)[0])).st_mode), 0o600)

    def test_owner_and_mode_stay(self):
        for mode in (0o600, 0o644, 0o640):
            self.write((LOGIN + "\n").encode(), mode)
            before = os.stat(self.path)
            self.apply("add", KEY_B if mode != 0o600 else KEY_A)
            after = os.stat(self.path)
            self.assertEqual((after.st_mode, after.st_uid, after.st_gid), (before.st_mode, before.st_uid, before.st_gid), oct(mode))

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
        with self.assertRaises(OSError):
            self.apply("add", KEY_A, replace=failing)
        self.assertEqual(self.read(), old)
        self.assertEqual(sorted(os.listdir(self.ssh)), ["authorized_keys"])
        with mock.patch.object(wol.os, "fsync", side_effect=OSError("i/o error")):
            with self.assertRaises(OSError):
                self.apply("add", KEY_A)
        self.assertEqual(self.read(), old)
        self.assertEqual(sorted(os.listdir(self.ssh)), ["authorized_keys"])

    def test_a_file_of_another_owner_is_left_alone(self):
        self.write((LOGIN + "\n").encode())
        real = os.stat(self.path)

        class Other:
            st_uid, st_gid, st_mode = real.st_uid + 1, real.st_gid, real.st_mode
        with mock.patch.object(wol.os, "stat", lambda p, *a, **k: Other() if p == self.path else real):
            with self.assertRaises(wol.LocalConfigError):
                wol.write_in_place_of(self.path, b"x", "macos")
        self.assertEqual(self.read(), (LOGIN + "\n").encode())


@unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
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

    def test_the_comment_of_the_key_does_not_matter(self):
        self.write((line_for(KEY_A) + "\n").encode())
        self.apply("remove", KEY_A.replace("wol@mini", "wol@renamed"))
        self.assertEqual(self.read(), b"")

    def test_candidates_by_comment(self):
        self.write("\n".join([LOGIN, line_for(KEY_A), line_for(KEY_B), LOGIN.replace("me@laptop", "wol@mini")]).encode())
        self.assertEqual(wol.serve_line_candidates("wol@mini", self.path), [KEY_A])     # the plain login line is no serve line
        self.assertEqual(wol.serve_line_candidates("wol@nobody", self.path), [])
        self.assertEqual(wol.serve_line_candidates("wol@mini", self.path + ".missing"), [])


@unittest.skipIf(sys.platform.startswith("win"), "POSIX owner and mode")
class ConfirmTest(_Base):
    def run_waiting(self, action, key, confirm_after=None, wait_seconds=30):
        """Run the change with a token. The injected sleep stands for time
        passing; after `confirm_after` polls a new login confirms."""
        t = {"now": 0.0, "polls": 0, "confirm": []}

        def sleep(seconds):
            t["now"] += seconds
            t["polls"] += 1
            if confirm_after is not None and t["polls"] == confirm_after:
                t["confirm"].append(wol.confirm_change(TOKEN, self.pending))
        status, out = self.apply(action, key, TOKEN, wait_seconds=wait_seconds, clock=lambda: t["now"], sleep=sleep)
        return status, out, t

    def test_confirmed_in_time_is_kept(self):
        self.write((LOGIN + "\n").encode())
        status, out, t = self.run_waiting("add", KEY_A, confirm_after=3)
        self.assertEqual(status, wol.EXIT_OK, out)
        self.assertEqual(t["confirm"], [True])
        self.assertIn(line_for(KEY_A).encode(), self.read())
        self.assertIn("confirmed", out)
        self.assertEqual(os.listdir(self.pending), [])                          # both markers are gone

    def test_not_confirmed_is_put_back_and_exit_3(self):
        old = (LOGIN + "\n").encode()
        self.write(old, 0o644)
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

    def test_a_file_that_did_not_exist_is_removed_again(self):
        shutil.rmtree(self.ssh)
        status, _, _ = self.run_waiting("add", KEY_A, wait_seconds=1)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertFalse(os.path.exists(self.path))

    def test_a_confirmation_before_the_file_was_replaced_does_not_count(self):
        self.write((LOGIN + "\n").encode())
        os.makedirs(self.pending)
        self.assertFalse(wol.confirm_change(TOKEN, self.pending))               # nothing waits for it yet: "not yet"
        self.assertEqual(os.listdir(self.pending), [])                          # and it leaves nothing behind
        answers = []

        def replace(tmp, path):          # called just before the file is replaced, and again when it is put back
            answers.append(wol.confirm_change(TOKEN, self.pending))
            os.replace(tmp, path)
        t = {"now": 0.0}
        status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=1, clock=lambda: t["now"],
                                 sleep=lambda s: t.__setitem__("now", t["now"] + s), replace=replace)
        self.assertEqual(answers, [False, False])        # too early, and too late (the wait had given up): both "not yet"
        self.assertEqual(status, wol.EXIT_FAIL)                                 # so it was not kept
        self.assertEqual(self.read(), (LOGIN + "\n").encode())
        self.assertEqual(os.listdir(self.pending), [])

    def test_a_confirmation_that_wins_the_race_at_the_limit_is_kept(self):
        self.write((LOGIN + "\n").encode())
        t = {"now": 0.0}

        def sleep(seconds):                              # the confirm lands in the last poll interval
            t["now"] += seconds
            if t["now"] >= 1:
                self.assertTrue(wol.confirm_change(TOKEN, self.pending))
        status, out = self.apply("add", KEY_A, TOKEN, wait_seconds=1, clock=lambda: t["now"], sleep=sleep)
        self.assertEqual(status, wol.EXIT_OK, out)       # whoever was told "confirmed" was told the truth
        self.assertIn(line_for(KEY_A).encode(), self.read())

    def test_markers_left_from_before_refuse_the_change(self):
        self.write((LOGIN + "\n").encode())
        os.makedirs(self.pending)
        for kind in ("replaced", "confirmed", "expired"):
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
                                           pending_dir=self.pending, line=line_for(KEY_A), os_name="macos", wait_seconds=1,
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


@unittest.skipIf(sys.platform.startswith("win"), "POSIX path layout")
class CommandTest(_Base):
    """The steps as another node runs them: `wol setup authorize --print|--apply|--remove`, key on standard input."""

    def setUp(self):
        _Base.setUp(self)
        self.home = os.path.join(self.tmp, "home")
        body = os.path.join(self.home, ".local", "share", "wol", "wol.py")
        os.makedirs(os.path.dirname(body))
        with open(body, "w") as fh:
            fh.write("# body\n")
        self.patches = [mock.patch.object(wol, "home_dir", lambda: self.home),
                        mock.patch.object(wol, "this_os", lambda platform=None: "macos")]
        for p in self.patches:
            p.start()
        self.expected = wol.authorized_key_line(KEY_A, sys.executable, os.path.realpath(body), "macos")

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

    def test_the_file_is_this_accounts_authorized_keys(self):
        self.assertEqual(wol.authorized_keys_path("macos", self.home), self.path)
        self.assertEqual(wol.authorized_keys_path("linux", "/srv/acct"), "/srv/acct/.ssh/authorized_keys")
        profile = "\\".join(["C:", "Users", "Example"])
        self.assertEqual(wol.authorized_keys_path("windows", profile, is_admin=True, program_data="C:\\ProgramData"),
                         "C:\\ProgramData\\ssh\\administrators_authorized_keys")
        self.assertEqual(wol.authorized_keys_path("windows", profile, is_admin=False), profile + "\\.ssh\\authorized_keys")

    def test_confirm_step(self):
        status, out, _ = self.run_cli(["confirm", TOKEN])
        self.assertEqual((status, out), (wol.EXIT_TIMEOUT, "not yet\n"))
        os.makedirs(self.pending)
        open(os.path.join(self.pending, "replaced-" + TOKEN), "w").close()
        status, out, _ = self.run_cli(["confirm", TOKEN])
        self.assertEqual((status, out), (wol.EXIT_OK, "confirmed\n"))
        self.assertEqual(os.listdir(self.pending), ["confirmed-" + TOKEN])     # renamed: a second confirm finds nothing
        self.assertEqual(self.run_cli(["confirm", TOKEN])[0], wol.EXIT_TIMEOUT)

    def test_usage(self):
        self.write((LOGIN + "\n").encode())
        for argv, stdin in ((["authorize", "--apply", "x"], KEY_A), (["authorize", "--apply", "--wait"], KEY_A),
                            (["authorize", "--apply", "--wait", "short"], KEY_A), (["authorize", "--print", "--wait", TOKEN], KEY_A),
                            (["authorize", "--apply"], ""), (["authorize", "--apply"], "not a key"),
                            (["authorize", "--candidates"], ""), (["authorize", "--candidates", "a;b"], ""),
                            (["confirm"], ""), (["confirm", "short"], ""), (["confirm", TOKEN, "x"], "")):
            status, _, err = self.run_cli(argv, stdin.encode())
            self.assertEqual(status, wol.EXIT_USAGE, (argv, err))
            self.assertEqual(self.read(), (LOGIN + "\n").encode(), argv)

    def test_a_real_wait_and_a_real_confirm_from_another_process(self):
        self.write((LOGIN + "\n").encode())
        result = {}

        def waiting():
            result["status"] = wol.apply_authorized_keys("add", KEY_A, io.StringIO(), TOKEN, path=self.path,
                                                         backup_dir=self.backup, pending_dir=self.pending,
                                                         line=line_for(KEY_A), os_name="macos", wait_seconds=10)
        worker = threading.Thread(target=waiting)
        worker.start()
        answers, deadline = [], time.time() + 8
        while time.time() < deadline:
            answers.append(wol.confirm_change(TOKEN, self.pending))
            if answers[-1]:
                break
            time.sleep(0.05)
        worker.join(10)
        self.assertEqual(result.get("status"), wol.EXIT_OK)
        self.assertTrue(answers[-1])
        self.assertIn(line_for(KEY_A).encode(), self.read())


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

    def replace(self, security, replace_file):
        """_replace_keeping_acl on two real files, with stand-ins for the Windows calls."""
        self.write(b"old\n")
        tmp = os.path.join(self.ssh, ".wol-authkeys-tmp")
        with open(tmp, "wb") as fh:
            fh.write(b"new\n")
        try:
            return wol._replace_keeping_acl(tmp, self.path, security, replace_file)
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

    def test_a_changed_owner_or_acl_afterwards_puts_the_old_file_back(self):
        answers = iter(["O:BAG:DUD:P(A;;FA;;;SY)", "O:BAG:DUD:AI", "O:BAG:DUD:AI(A;ID;FA;;;AU)"])   # path, tmp, path after
        with self.assertRaises(wol.LocalConfigError) as caught:
            self.replace(lambda p: next(answers), self.fake_replace([]))
        self.assertIn("put back", str(caught.exception))
        self.assertEqual(self.read(), b"old\n")
        self.assertEqual(sorted(n for n in os.listdir(self.ssh) if n != ".wol-authkeys-tmp"), ["authorized_keys"])

    def test_owner_part_of_an_sddl_string(self):
        self.assertEqual(wol._sddl_owner("O:BAG:DUD:P(A;;FA;;;SY)"), "BA")
        self.assertEqual(wol._sddl_owner("O:S-1-5-21-1-2-3-1001G:S-1-5-21-1-2-3-513D:(A;;FA;;;SY)"), "S-1-5-21-1-2-3-1001")
        self.assertEqual(wol._sddl_owner("O:SYD:P"), "SY")
        self.assertEqual(wol._sddl_owner("D:P"), "")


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
        r = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-Acl -LiteralPath '%s').Sddl" % self.path],
                           stdout=subprocess.PIPE, check=True)
        return r.stdout.decode().strip()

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
        self.assertEqual(wol._sddl_owner(api), "BA")
        self.assertEqual(len(parts(api)[2]), 2)                                 # SYSTEM and Administrators, nothing inherited

    def test_a_file_of_another_owner_is_left_alone(self):
        subprocess.run(["icacls", self.path, "/setowner", "*S-1-5-18"], check=True, stdout=subprocess.PIPE)
        before, old = self.sddl(), self.content()
        self.assertTrue(before.startswith("O:SY"), before[:8])
        with self.assertRaises(wol.LocalConfigError):
            self.apply("add")
        self.assertEqual((self.sddl(), self.content()), (before, old))
        self.assertEqual(sorted(os.listdir(self.tmp)), ["administrators_authorized_keys", "conf"])

    def test_a_file_that_is_held_open_is_left_as_it_was(self):
        before, old = self.sddl(), self.content()
        with open(self.path, "rb"):                                             # no delete sharing: the replace fails
            with self.assertRaises(OSError):
                self.apply("add")
        self.assertEqual((self.sddl(), self.content()), (before, old))
        self.assertEqual(sorted(os.listdir(self.tmp)), ["administrators_authorized_keys", "conf"])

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
