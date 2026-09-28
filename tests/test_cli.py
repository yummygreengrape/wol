"""QA-8: command line — same usage and exit codes as the bash version, the
legacy remote forms, "already up", bounded waiting; every run syncs before
waking, and `serve` never syncs."""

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
                          clock=lambda: t["now"], wait_seconds=wait_seconds)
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

    def test_list_forms(self):
        for flag in ("-l", "--list"):
            self.events.clear()
            status, out, _ = self.run_cli(flag)
            self.assertEqual(status, wol.EXIT_OK)
            self.assertIn("pc", out)
            self.assertIn("00:00:5e:00:53:10", out)
            self.assertEqual(self.events, ["sync"])

    def test_legacy_remote_forms(self):
        # the bash version on another machine ran: ~/.local/bin/wol --list / ~/.local/bin/wol -n <name>
        self.assertEqual(self.run_cli("--list")[0], wol.EXIT_OK)
        self.assertEqual(self.run_cli("-n", "pc")[0], wol.EXIT_OK)

    def test_usage_errors_are_exit_2_and_do_nothing(self):
        for argv in [(), ("-x",), ("a", "b"), ("pc;id",), ("pc\n",), ("-n",)]:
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
        for argv in (("pc",), ("-l",)):
            status, _, err = self.run_cli(*argv)
            self.assertEqual(status, wol.EXIT_FAIL, argv)
            self.assertIn("update wol", err)

    def test_help_is_usage_on_stderr_exit_2_like_bash(self):
        for flag in ("-h", "--help"):
            status, out, err = self.run_cli(flag)
            self.assertEqual(status, wol.EXIT_USAGE)
            self.assertIn("usage:", err)
            self.assertEqual(out, "")

    def test_list_takes_precedence_over_a_name_like_bash(self):
        self.events.clear()
        status, out, _ = self.run_cli("-l", "pc")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("00:00:5e:00:53:10", out)
        self.assertNotIn("wake:pc", self.events)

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


if __name__ == "__main__":
    unittest.main()
