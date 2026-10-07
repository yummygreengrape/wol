"""QA-1 (was QA-15): `wol status [<name>]` (no packet, sync first, exit 0/1/2/3 for one
device), `wol nodes` built from this run's sync result (no extra
connections; `list` stays the device list), a hint about a failed sync when
a device is not found, and one more sync after waking a device that is also a
node and is seen up."""

import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import DEV_PC, NET_HOME, NODE_LAPTOP, NODE_MINI, NODE_WIN, NOW, entry, inventory, wol


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp})
        self.env.start()
        with open(os.path.join(self.tmp, "node"), "w") as fh:
            fh.write("laptop\n")
        wol.save_inventory_file(wol.inventory_path(), wol.validate_inventory(inventory(
            entry("net", "home", NET_HOME),
            entry("dev", "pc", DEV_PC),
            entry("dev", "nocheck", dict(DEV_PC, mac="00:00:5e:00:53:11", check="")),
            entry("dev", "win", dict(DEV_PC, mac="00:00:5e:00:53:12", check="tcp:192.0.2.12:22")),
            entry("node", "mini", NODE_MINI),
            entry("node", "win", NODE_WIN),
            entry("node", "old", dict(NODE_MINI, ssh="user@192.0.2.4", accept=False)),
            entry("node", "laptop", NODE_LAPTOP)), NOW))
        self.events = []
        self.report = [("mini", "in sync"), ("win", "pushed")]
        self.up = set()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp)

    def sync_fn(self):
        self.events.append("sync")
        return list(self.report)

    def wake_fn(self, name, inv):
        self.events.append("wake:" + name)
        self.up.add(name)                                   # comes up right after the packet
        return wol.EXIT_OK, ["sent " + name]

    def check_fn(self, check):
        self.events.append("check:" + check)
        return any(entry_check == check for entry_check in self._checks_of(self.up))

    def _checks_of(self, names):
        devs = wol.live(wol.load_inventory_file(wol.inventory_path()), "dev")
        return [devs[n].get("check", "") for n in names if n in devs]

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        t = {"now": 0.0}
        status = wol.main(list(argv), stdout=out, stderr=err, sync_fn=self.sync_fn, wake_fn=self.wake_fn,
                          check_fn=self.check_fn, sleep_fn=lambda s: t.__setitem__("now", t["now"] + s),
                          clock=lambda: t["now"], wait_seconds=6, inside_fn=lambda net: (False, "not asked in this test"))
        return status, out.getvalue(), err.getvalue()


class StatusTest(_Base):
    def test_one_device_up_down_unknown_and_no_check(self):
        self.up = {"pc"}
        status, out, _ = self.run_cli("status", "pc")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertRegex(out, r"pc\s+up")
        self.up = set()
        status, out, _ = self.run_cli("status", "pc")
        self.assertEqual(status, wol.EXIT_TIMEOUT)                         # 1 = down
        self.assertRegex(out, r"pc\s+down")
        status, _, err = self.run_cli("status", "nope")
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertIn("not in the inventory", err)
        status, out, _ = self.run_cli("status", "nocheck")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertRegex(out, r"nocheck\s+no check")

    def test_all_devices(self):
        self.up = {"win"}
        status, out, _ = self.run_cli("status")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertRegex(out, r"pc\s+down")
        self.assertRegex(out, r"win\s+up")
        self.assertRegex(out, r"nocheck\s+no check")

    def test_syncs_first_and_never_sends(self):
        self.run_cli("status", "pc")
        self.assertEqual(self.events[0], "sync")
        self.assertFalse([e for e in self.events if e.startswith("wake:")])
        self.events.clear()
        self.run_cli("status")
        self.assertEqual(self.events[0], "sync")
        self.assertFalse([e for e in self.events if e.startswith("wake:")])

    def test_bad_combinations_are_usage_errors(self):
        for argv in (("status", "pc", "win"), ("status", "-n", "pc"), ("status", "pc", "list"), ("status", "pc;id")):
            self.events.clear()
            status, _, _ = self.run_cli(*argv)
            self.assertEqual(status, wol.EXIT_USAGE, argv)
            self.assertEqual(self.events, [], argv)


class NodesTest(_Base):
    def test_node_table_with_this_runs_sync_result(self):
        self.report = [("mini", "in sync"), ("win", "unreachable (ssh exit 255): timed out after 5s")]
        status, out, _ = self.run_cli("nodes")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertTrue(out.splitlines()[-1].startswith("this node: laptop  "), out)      # (the line about this node: test_view)
        rows = {line.split()[0]: line for line in out.strip().splitlines()[:-1]}
        self.assertEqual(set(rows), {"mini", "win", "old", "laptop"})
        self.assertRegex(rows["mini"], r"mini\s+home\s+accept\s+macos\s+in sync")
        self.assertRegex(rows["win"], r"win\s+home\s+accept\s+windows\s+failed: unreachable \(ssh exit 255\): timed out")
        self.assertRegex(rows["old"], r"old\s+home\s+-\s+macos\s+not accepting")
        self.assertRegex(rows["laptop"], r"laptop\s+-\s+accept\s+macos\s+\(this node\)")

    def test_pushed_and_no_extra_connections(self):
        status, out, _ = self.run_cli("nodes")
        self.assertRegex(out, r"win\s+home\s+accept\s+windows\s+pushed")
        self.assertEqual(self.events, ["sync"])                            # nothing but the one sync

    def test_a_node_missing_from_the_sync_report_is_not_synced(self):
        self.report = [("local", "merge skipped: another wol process holds the inventory lock")]
        _, out, _ = self.run_cli("nodes")
        self.assertRegex(out, r"mini\s+home\s+accept\s+macos\s+not synced")
        self.assertRegex(out, r"win\s+home\s+accept\s+windows\s+not synced")

    def test_a_refusal_is_a_failure_with_its_reason(self):
        self.report = [("mini", "version wol/2 on the other side; update this node"), ("win", "pushed")]
        _, out, _ = self.run_cli("nodes")
        self.assertRegex(out, r"mini\s+home\s+accept\s+macos\s+failed: version wol/2")

    def test_control_characters_from_a_remote_message_are_not_printed(self):
        self.report = [("mini", "unreachable: \x1b[31mred\x07"), ("win", "pushed")]
        _, out, err = self.run_cli("nodes")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\x07", out)
        self.assertNotIn("\x1b", err)
        _, _, err = self.run_cli("pc")                                      # the sync problem line too
        self.assertIn("sync: mini:", err)
        self.assertNotIn("\x1b", err)

    def test_list_is_still_only_the_devices(self):
        status, out, _ = self.run_cli("list")
        self.assertEqual(status, wol.EXIT_OK)
        table, _, here = out.rpartition("this node: ")                         # (the line about this node: test_view)
        self.assertEqual(table, wol.format_device_list(wol.load_inventory_file(wol.inventory_path())))
        self.assertTrue(here.startswith("laptop  macos  "), here)

    def test_status_of_a_device_named_like_a_command(self):
        inv = wol.set_entry(wol.load_inventory_file(wol.inventory_path()), "dev", "list",
                            dict(DEV_PC, mac="00:00:5e:00:53:13", check="tcp:192.0.2.13:22"), "laptop", NOW)
        wol.save_inventory_file(wol.inventory_path(), inv)
        self.up = {"list"}
        status, out, _ = self.run_cli("status", "list")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertRegex(out, r"list\s+up")

    def test_bad_combinations_are_usage_errors(self):
        for argv in (("nodes", "pc"), ("nodes", "list"), ("nodes", "status")):
            self.events.clear()
            status, _, _ = self.run_cli(*argv)
            self.assertEqual(status, wol.EXIT_USAGE, argv)
            self.assertEqual(self.events, [], argv)


class NotFoundHintTest(_Base):
    def test_hint_only_when_a_sync_failed(self):
        status, _, err = self.run_cli("nope")
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertNotIn("out of date", err)
        self.report = [("mini", "in sync"), ("win", "unreachable (ssh exit 255)")]
        for argv in (("nope",), ("status", "nope")):
            status, _, err = self.run_cli(*argv)
            self.assertEqual(status, wol.EXIT_USAGE, argv)
            self.assertIn("the list may be out of date (sync failed: win)", err, argv)
            self.assertNotIn("mini", err, argv)

    def test_a_local_sync_problem_counts(self):
        self.report = [("local", "merge skipped: another wol process holds the inventory lock")]
        _, _, err = self.run_cli("nope")
        self.assertIn("the list may be out of date (sync failed: local)", err)


class ResyncAfterWakeTest(_Base):
    def test_a_woken_node_gets_one_more_sync_after_it_is_up(self):
        status, out, _ = self.run_cli("win")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("win is up", out)
        self.assertEqual([e for e in self.events if e == "sync"], ["sync", "sync"])
        self.assertLess(self.events.index("wake:win"), len(self.events) - 1 - self.events[::-1].index("sync"))

    def test_a_device_that_is_not_a_node_syncs_once(self):
        self.run_cli("pc")
        self.assertEqual(self.events.count("sync"), 1)

    def test_no_wait_syncs_once(self):
        self.run_cli("-n", "win")
        self.assertEqual(self.events.count("sync"), 1)

    def test_a_node_that_does_not_come_up_syncs_once(self):
        self.wake_fn = lambda name, inv: (self.events.append("wake:" + name) or (wol.EXIT_OK, ["sent " + name]))
        status, _, _ = self.run_cli("win")
        self.assertEqual(status, wol.EXIT_TIMEOUT)
        self.assertEqual(self.events.count("sync"), 1)

    def test_a_node_without_a_check_syncs_once(self):
        devs_inv = wol.load_inventory_file(wol.inventory_path())
        devs_inv = wol.set_entry(devs_inv, "dev", "win", dict(DEV_PC, mac="00:00:5e:00:53:12", check=""), "laptop", NOW)
        wol.save_inventory_file(wol.inventory_path(), devs_inv)
        status, out, _ = self.run_cli("win")
        self.assertIn("not waiting", out)
        self.assertEqual(self.events.count("sync"), 1)

    def test_already_up_node_syncs_once(self):
        self.up = {"win"}
        status, out, _ = self.run_cli("win")
        self.assertIn("already up", out)
        self.assertEqual(self.events.count("sync"), 1)

    def test_a_failing_second_sync_does_not_change_the_result(self):
        calls = {"n": 0}

        def sync_fn():
            calls["n"] += 1
            if calls["n"] == 2:
                raise wol.InventoryError("local inventory broke meanwhile")
            return [("win", "in sync")]
        self.sync_fn = sync_fn
        status, out, err = self.run_cli("win")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("win is up", out)
        self.assertIn("sync after waking win", err)
        self.assertNotIn("Traceback", err)

    def test_problems_of_the_second_sync_are_reported(self):
        calls = {"n": 0}

        def sync_fn():
            calls["n"] += 1
            self.events.append("sync")
            return [("win", "in sync")] if calls["n"] == 1 else [("win", "no answer within 4.8s")]
        self.sync_fn = sync_fn
        status, _, err = self.run_cli("win")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("sync: win: no answer within 4.8s", err)


if __name__ == "__main__":
    unittest.main()
