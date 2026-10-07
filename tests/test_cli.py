"""QA-1: word-form command line — `wol <name>`, `wol wake <name>`, `list`,
`help`, options -n/--no-wait, -h/--help, --version; "already up", bounded
waiting; every run syncs before waking, and `serve` never syncs. The old flag
forms are usage errors that do nothing; a command word is never read as a
device name."""

import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import NET_HOME, DEV_PC, NODE_MINI, NOW, entry, inventory, wol


class _CliBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp})
        self.env.start()
        wol.save_inventory_file(wol.inventory_path(), wol.validate_inventory(inventory(
            entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC),
            entry("dev", "nocheck", dict(DEV_PC, mac="00:00:5e:00:53:11", check="")),
            entry("node", "mini", NODE_MINI)), NOW))
        self.events = []
        self.up_after = None          # number of check calls before the device answers
        self.checks = 0
        self.wake_result = (wol.EXIT_OK, ["sent pc"])

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp)

    def sync_fn(self):
        self.events.append("sync")
        return [("mini", "in sync")]

    def wake_fn(self, name, inv):
        self.events.append("wake:" + name)
        return self.wake_result

    def check_fn(self, check):
        self.checks += 1
        self.events.append("check")
        return self.up_after is not None and self.checks > self.up_after

    def run_cli(self, *argv, wait_seconds=6):
        out, err = io.StringIO(), io.StringIO()
        t = {"now": 0.0}
        status = wol.main(list(argv), stdout=out, stderr=err, sync_fn=self.sync_fn, wake_fn=self.wake_fn,
                          check_fn=self.check_fn, sleep_fn=lambda s: t.__setitem__("now", t["now"] + s),
                          clock=lambda: t["now"], wait_seconds=wait_seconds,
                          inside_fn=lambda net: (False, "not asked in this test"))
        return status, out.getvalue(), err.getvalue()


class CliTest(_CliBase):
    def test_wake_and_wait_until_up(self):
        self.up_after = 2                                     # already-up check + 1 poll say no, then yes
        status, out, _ = self.run_cli("pc")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("pc is up", out)
        self.assertEqual(self.events[:3], ["sync", "check", "wake:pc"])

    def test_sync_runs_before_wake(self):
        self.run_cli("-n", "pc")
        self.assertLess(self.events.index("sync"), self.events.index("wake:pc"))

    def test_no_wait_forms(self):
        for flag in ("-n", "--no-wait"):
            self.events.clear()
            status, _, _ = self.run_cli(flag, "pc")
            self.assertEqual(status, wol.EXIT_OK)
            self.assertEqual(self.events, ["sync", "check", "wake:pc"])    # no polling after wake

    def test_wait_times_out_with_exit_1(self):
        status, out, err = self.run_cli("pc", wait_seconds=9)
        self.assertEqual(status, wol.EXIT_TIMEOUT)
        self.assertIn("did not come up within 9s", err)

    def test_already_up_does_not_send(self):
        self.up_after = 0
        status, out, _ = self.run_cli("pc")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("already up", out)
        self.assertNotIn("wake:pc", self.events)

    def test_no_check_does_not_wait(self):
        status, out, _ = self.run_cli("nocheck")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("not waiting", out)
        self.assertNotIn("check", self.events)

    def test_wake_failure_is_exit_3_with_reasons_on_stderr(self):
        self.wake_result = (wol.EXIT_FAIL, ["via mini: unreachable", "wol: could not wake pc"])
        status, out, err = self.run_cli("pc")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("could not wake pc", err)

    def test_list(self):
        status, out, _ = self.run_cli("list")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("pc", out)
        self.assertIn("00:00:5e:00:53:10", out)
        self.assertEqual(self.events, ["sync"])

    def test_wake_word_is_the_same_as_the_bare_name(self):
        self.up_after = 2
        status, out, _ = self.run_cli("wake", "pc")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("pc is up", out)
        self.assertEqual(self.events[:3], ["sync", "check", "wake:pc"])
        self.events.clear()
        self.up_after, self.checks = None, 0
        self.assertEqual(self.run_cli("wake", "-n", "pc")[0], wol.EXIT_OK)
        self.assertEqual(self.events, ["sync", "check", "wake:pc"])

    def test_usage_errors_are_exit_2_and_do_nothing(self):
        for argv in [(), ("-x",), ("a", "b"), ("pc;id",), ("pc\n",), ("-n",), ("wake",), ("wake", "a", "b"),
                     ("list", "pc"), ("-n", "list"), ("help", "x"), ("serve", "x"), ("-n", "serve"), ("edit", "x")]:
            self.events.clear()
            status, _, _ = self.run_cli(*argv)
            self.assertEqual(status, wol.EXIT_USAGE, argv)
            self.assertEqual(self.events, [], argv)

    def test_unknown_device_is_exit_2(self):
        status, _, err = self.run_cli("nope")
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertIn("not in the inventory", err)

    def test_broken_local_inventory_is_exit_3(self):
        with open(wol.inventory_path(), "w") as fh:
            fh.write("{broken")
        status, _, err = self.run_cli("pc")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("local inventory", err)

    def test_sync_problems_are_reported_briefly(self):
        out, err = io.StringIO(), io.StringIO()
        wol.main(["-n", "pc"], stdout=out, stderr=err,
                 sync_fn=lambda: [("mini", "in sync"), ("win", "unreachable (ssh exit 255)")],
                 wake_fn=self.wake_fn, check_fn=lambda c: False)
        self.assertIn("sync: win: unreachable", err.getvalue())
        self.assertNotIn("mini", err.getvalue())

    def test_serve_never_syncs(self):
        calls = []
        with mock.patch.object(wol, "serve", lambda env, i, o, path=None: calls.append("serve") or 0):
            status = wol.main(["serve"], env={"SSH_ORIGINAL_COMMAND": "wol/1 pull"}, stdin=io.BytesIO(),
                              stdout=io.BytesIO(), sync_fn=lambda: calls.append("sync") or [])
        self.assertEqual((status, calls), (0, ["serve"]))

    def test_version(self):
        status, out, _ = self.run_cli("--version")
        self.assertEqual(status, 0)
        self.assertIn("inventory format %d" % wol.FORMAT_VERSION, out)


class CliReviewFindingsTest(_CliBase):
    """DEV-6 review 1: exit codes stay 0/1/2/3 (AC-11), bash-version behaviour
    of -h and -l <name>, local file errors are exit 3, the wait limit is 180s."""

    def test_local_format_version_mismatch_is_exit_3(self):
        with open(wol.inventory_path(), "w") as fh:
            fh.write('{"format": %d, "entries": {}}' % (wol.FORMAT_VERSION + 1))
        for argv in (("pc",), ("list",)):
            status, _, err = self.run_cli(*argv)
            self.assertEqual(status, wol.EXIT_FAIL, argv)
            self.assertIn("update wol", err)

    def test_help_option_is_usage_on_stderr_exit_2(self):
        for flag in ("-h", "--help"):
            status, out, err = self.run_cli(flag)
            self.assertEqual(status, wol.EXIT_USAGE)
            self.assertIn("usage:", err)
            self.assertEqual(out, "")

    def test_help_word_prints_usage_and_exits_0(self):
        status, out, err = self.run_cli("help")
        self.assertEqual((status, err), (wol.EXIT_OK, ""))
        self.assertIn("usage:", out)
        for word in ("wol list", "wol status", "wol nodes", "wol edit", "wol setup install", "wol wake"):
            self.assertIn(word, out)
        self.assertEqual(self.events, [])

    def test_version_word(self):
        self.assertEqual(self.run_cli("version")[1], self.run_cli("--version")[1])

    def test_version_option_does_not_hide_an_unknown_option(self):
        for argv in (("--version", "--list"), ("--list", "--version"), ("--version", "-x")):
            status, out, err = self.run_cli(*argv)
            self.assertEqual((status, out), (wol.EXIT_USAGE, ""), argv)
        for argv in (("-n", "--version"), ("--version", "-n"), ("pc", "--version")):       # as in the previous version
            status, out, _ = self.run_cli(*argv)
            self.assertEqual(status, wol.EXIT_OK, argv)
            self.assertIn("wol %s" % wol.VERSION, out)
        self.assertEqual(self.events, [])

    def test_local_os_errors_are_exit_3_without_traceback(self):
        os.remove(wol.inventory_path())
        os.mkdir(wol.inventory_path())
        status, _, err = self.run_cli("pc")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertNotIn("Traceback", err)
        os.rmdir(wol.inventory_path())

    def test_default_wait_limit_is_180_seconds(self):
        self.assertEqual(wol.WAIT_SECONDS, 180)
        self.assertEqual(wol.WAIT_INTERVAL, 3)


OLD_FORMS = [("-l",), ("--list",), ("--status",), ("--status", "pc"), ("--nodes",), ("--edit",),
             ("--import-legacy", "--net", "home", "--gateway", "192.0.2.1", "--gateway-mac", "00:00:5e:00:53:01"),
             ("--install-to", "user@192.0.2.3", "--os", "macos"), ("--keygen",),
             ("--authorize-key", "ssh-ed25519 AAAA"), ("--trust", "mini"), ("-l", "pc"), ("pc", "--list")]


class OldFormsAreGoneTest(_CliBase):
    """AC-1: the flag forms of the previous version are usage errors and do
    nothing: no sync, no packet, no subprocess, the inventory file untouched."""

    def test_every_old_form_is_exit_2_and_does_nothing(self):
        with open(wol.inventory_path(), "rb") as fh:
            before = fh.read()
        ran = []
        with mock.patch.object(wol, "run_captured", lambda *a, **k: ran.append(a)), \
                mock.patch.object(wol.subprocess, "run", lambda *a, **k: ran.append(a)), \
                mock.patch.object(wol, "edit_inventory", lambda *a, **k: ran.append(a)):
            for argv in OLD_FORMS:
                self.events.clear()
                status, out, err = self.run_cli(*argv)
                self.assertEqual(status, wol.EXIT_USAGE, argv)
                self.assertEqual(self.events, [], argv)
                self.assertEqual(out, "", argv)
                self.assertIn("usage:", err, argv)
        self.assertEqual(ran, [])
        self.assertEqual(sorted(os.listdir(self.tmp)), ["inventory.json"])          # no key, no lock left, nothing new
        with open(wol.inventory_path(), "rb") as fh:
            self.assertEqual(fh.read(), before)

    def test_import_legacy_is_removed(self):
        self.assertFalse(hasattr(wol, "import_legacy"))
        self.assertNotIn("import-legacy", wol.USAGE)
        self.assertNotIn("--list", wol.USAGE)


class CommandWordsTest(_CliBase):
    """AC-1: a device whose name is a command word is woken with `wol wake
    <name>`; `wol <word>` is never read as that device."""

    def setUp(self):
        _CliBase.setUp(self)
        inv = wol.load_inventory_file(wol.inventory_path())
        for word in wol.ACTIONS:
            inv = wol.set_entry(inv, "dev", word, dict(DEV_PC, check=""), "node-a", NOW)
        wol.save_inventory_file(wol.inventory_path(), inv)

    def test_the_thirteen_words(self):
        self.assertEqual(sorted(wol.ACTIONS), sorted(["wake", "list", "status", "nodes", "add", "remove", "edit", "setup",
                                                      "shutdown", "reboot", "serve", "help", "version"]))

    def test_wake_word_wakes_a_device_named_like_a_command(self):
        for word in wol.ACTIONS:
            self.events.clear()
            status, _, err = self.run_cli("wake", word)
            self.assertEqual(status, wol.EXIT_OK, (word, err))
            self.assertIn("wake:" + word, self.events)

    def test_a_bare_command_word_never_sends_a_packet(self):
        ran = []
        with mock.patch.object(wol, "serve", lambda *a, **k: ran.append("serve") or 0), \
                mock.patch.object(wol, "admin_main", lambda *a, **k: ran.append("setup") or 2), \
                mock.patch.object(wol, "edit_inventory", lambda *a, **k: (0, [])):
            with open(os.path.join(self.tmp, "node"), "w") as fh:
                fh.write("laptop\n")
            for word in wol.ACTIONS:
                self.events.clear()
                out, err = io.StringIO(), io.StringIO()
                wol.main([word], env={}, stdin=io.BytesIO(), stdout=out, stderr=err, sync_fn=self.sync_fn,
                         wake_fn=self.wake_fn, check_fn=self.check_fn, inside_fn=lambda net: (False, "not asked in this test"))
                self.assertFalse([e for e in self.events if e.startswith("wake:")], word)

    def test_add_and_remove_without_a_kind_are_usage_errors(self):
        for word in ("add", "remove"):
            self.events.clear()
            status, _, err = self.run_cli(word, "pc")
            self.assertEqual(status, wol.EXIT_USAGE, word)
            self.assertEqual(self.events, [], word)

    def test_shutdown_and_reboot_take_exactly_one_name_and_no_no_wait(self):
        for argv in (["shutdown"], ["reboot"], ["shutdown", "pc", "mini"], ["-n", "shutdown", "pc"], ["reboot", "--no-wait", "pc"],
                     ["shutdown", "-x"], ["reboot", "../pc"]):
            self.events.clear()
            status, _, err = self.run_cli(*argv)
            self.assertEqual(status, wol.EXIT_USAGE, argv)
            self.assertEqual(self.events, [], argv)                             # nothing was synced or sent

PUB = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHRoaXMgaXMgbm90IGEgcmVhbCBrZXkgYXQgYWxs wol@mini"


class SetupThroughMainTest(_CliBase):
    """`wol setup <step> ...` reaches the setup steps through main(), with the
    step name first; setup never syncs."""

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        status = wol.main(list(argv), stdout=out, stderr=err, sync_fn=self.sync_fn, wake_fn=self.wake_fn,
                          check_fn=self.check_fn)
        return status, out.getvalue(), err.getvalue()

    def test_unknown_or_missing_step_is_usage(self):
        for argv in (("setup",), ("setup", "nope"), ("setup", "--keygen"), ("setup", "setup", "keygen")):
            status, out, err = self.run_main(*argv)
            self.assertEqual((status, out), (wol.EXIT_USAGE, ""), argv)
            self.assertIn("usage:", err)
        self.assertEqual(self.events, [])

    def test_a_step_gets_its_own_arguments(self):
        status, _, err = self.run_main("setup", "authorize", "not", "a", "key")
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertIn("usage: wol setup authorize", err)                      # the step's own message, not the general usage
        self.assertNotIn("wol list", err)
        status, _, err = self.run_main("setup", "trust", "nope")
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertIn("node nope is not in the inventory", err)
        status, _, err = self.run_main("setup", "install", "user@192.0.2.3")           # --os missing
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertIn("--os", err)
        self.assertEqual(self.events, [])

    def test_authorize_through_main_prints_the_line(self):
        home = os.path.join(self.tmp, "home")
        body = os.path.join(home, ".local", "share", "wol", "wol.py")
        os.makedirs(os.path.dirname(body))
        with open(body, "w") as fh:
            fh.write("# body\n")
        with mock.patch.object(wol, "home_dir", lambda: home):
            status, out, _ = self.run_main("setup", "authorize", PUB)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertTrue(out.startswith('restrict,command="'), out)
        self.assertTrue(out.rstrip().endswith(PUB), out)


class MessagesNameTheNewCommandsTest(unittest.TestCase):
    """The old flag forms have no alias, so nothing wol prints may point at them."""

    def test_no_old_flag_form_is_left_in_the_program_text(self):
        with open(wol.__file__, "r", encoding="utf-8") as fh:
            text = fh.read()
        for old in ("--list", "--status", "--nodes", "--edit", "--import-legacy", "--install-to", "--keygen",
                    "--authorize-key", "--trust", "wol -l"):
            self.assertNotIn(old, text, old)

    def test_hints_use_the_word_forms(self):
        err = io.StringIO()
        wol._not_found("nope", [], err)
        self.assertIn("(wol list)", err.getvalue())
        tmp = tempfile.mkdtemp()
        try:
            with mock.patch.object(wol, "home_dir", lambda: tmp):
                with self.assertRaises(wol.LocalConfigError) as caught:
                    wol.serve_paths()
            self.assertIn("wol setup install", str(caught.exception))
            with mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": tmp}):
                wol.save_inventory_file(wol.inventory_path(), inventory(entry("node", "mini", NODE_MINI)))
                err = io.StringIO()
                status = wol.admin_main(["trust", "mini"], io.StringIO(), err, now=NOW)
            self.assertEqual(status, wol.EXIT_USAGE)
            self.assertIn("(wol setup keygen)", err.getvalue())
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
