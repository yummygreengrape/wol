"""QA-4: `wol remove router|node|device <name>` shows what will go, asks
y/N (default no), leaves a deletion mark that syncs, never removes a router
that still has devices or nodes, and never this node itself."""

import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import DEV_PC, NET_HOME, NODE_LAPTOP, NODE_MINI, NOW, entry, inventory, wol


class RemoveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp})
        self.env.start()
        with open(os.path.join(self.tmp, "node"), "w") as fh:
            fh.write("laptop\n")
        wol.save_inventory_file(wol.inventory_path(), wol.validate_inventory(inventory(
            entry("net", "home", NET_HOME), entry("net", "empty", dict(NET_HOME, gateway_ip="198.51.100.1")),
            entry("dev", "pc", DEV_PC), entry("dev", "mini", dict(DEV_PC, mac="00:00:5e:00:53:21")),
            entry("node", "mini", NODE_MINI), entry("node", "laptop", NODE_LAPTOP)), NOW))
        self.events = []
        self.key_calls = []

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp)

    def file_bytes(self):
        with open(wol.inventory_path(), "rb") as fh:
            return fh.read()

    def inv(self):
        return wol.load_inventory_file(wol.inventory_path())

    def run_cli(self, argv, answers):
        answers, prompts = list(answers), []

        def ask(prompt):
            prompts.append(prompt)
            if not answers:
                raise EOFError
            return answers.pop(0)
        out, err = io.StringIO(), io.StringIO()
        status = wol.main(list(argv), stdout=out, stderr=err, ask_fn=ask,
                          sync_fn=lambda: self.events.append("sync") or [("mini", "in sync")],
                          wake_fn=lambda *a: self.fail("woke something"), check_fn=lambda c: False,
                          node_keys_fn=lambda name, data: self.key_calls.append((name, data["ssh"], "mini" in wol.live(self.inv(), "node"))))
        return status, out.getvalue(), err.getvalue(), prompts

    def test_device_is_shown_then_removed_after_yes(self):
        status, out, err, prompts = self.run_cli(["remove", "device", "pc"], ["y"])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertIn("00:00:5e:00:53:10", out)                              # what goes was shown
        self.assertIn("[y/N]", prompts[0])
        self.assertNotIn("pc", wol.live(self.inv(), "dev"))
        mark = self.inv()["entries"]["dev/pc"]
        self.assertTrue(mark["deleted"])                                      # a deletion mark, so it syncs
        self.assertEqual(mark["by"], "laptop")
        self.assertEqual(self.events, ["sync", "sync"])

    def test_default_is_no_and_the_file_stays_byte_for_byte(self):
        before = self.file_bytes()
        for answers in ([""], ["n"], ["no"], ["x"], []):                      # [] = end of input
            self.events.clear()
            status, out, err, _ = self.run_cli(["remove", "device", "pc"], answers)
            self.assertEqual(status, wol.EXIT_OK, answers)
            self.assertIn("nothing changed", out)
            self.assertEqual(self.file_bytes(), before, answers)
            self.assertEqual(self.events, ["sync"], answers)

    def test_a_router_in_use_is_not_removed_and_its_members_are_listed(self):
        before = self.file_bytes()
        status, out, err, prompts = self.run_cli(["remove", "router", "home"], ["y"])
        self.assertEqual(status, wol.EXIT_FAIL)
        for member in ("device pc", "device mini", "node mini"):
            self.assertIn(member, err)
        self.assertEqual(prompts, [])
        self.assertEqual(self.file_bytes(), before)

    def test_an_unused_router_is_removed(self):
        status, _, err, _ = self.run_cli(["remove", "router", "empty"], ["yes"])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertNotIn("empty", wol.live(self.inv(), "net"))

    def test_remove_node_asks_about_the_device_of_the_same_name(self):
        status, out, err, prompts = self.run_cli(["remove", "node", "mini"], ["y", "n", "n"])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(len(prompts), 3)                                     # remove? / the device too? / its key lines too?
        self.assertIn("device", prompts[1])
        self.assertIn("authorized_keys", prompts[2])
        self.assertEqual(self.key_calls, [])                                  # answered no
        self.assertNotIn("mini", wol.live(self.inv(), "node"))
        self.assertIn("mini", wol.live(self.inv(), "dev"))
        wol.save_inventory_file(wol.inventory_path(),
                                wol.set_entry(self.inv(), "node", "mini", NODE_MINI, "laptop", NOW + 5000))
        status, _, err, prompts = self.run_cli(["remove", "node", "mini"], ["y", "y", "y"])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertNotIn("mini", wol.live(self.inv(), "node"))
        self.assertNotIn("mini", wol.live(self.inv(), "dev"))
        self.assertEqual(self.key_calls, [("mini", NODE_MINI["ssh"], True)])  # asked for while the entry was still there

    def test_key_lines_are_only_asked_about_for_a_node(self):
        for argv in (["remove", "device", "pc"], ["remove", "router", "empty"]):
            status, _, err, prompts = self.run_cli(argv, ["y"])
            self.assertEqual((status, len(prompts)), (wol.EXIT_OK, 1), argv)
        self.assertEqual(self.key_calls, [])

    def test_a_key_line_that_could_not_be_removed_keeps_the_entry(self):
        before = self.file_bytes()

        def failing(name, data):
            raise wol.StepFailed("a new login to mini could not be confirmed")
        out, err = io.StringIO(), io.StringIO()
        answers = ["y", "n", "y"]
        status = wol.main(["remove", "node", "mini"], stdout=out, stderr=err, ask_fn=lambda p: answers.pop(0),
                          sync_fn=lambda: [], node_keys_fn=failing)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("could not be confirmed", err.getvalue())
        self.assertIn("nothing was removed from the list", err.getvalue())
        self.assertEqual(self.file_bytes(), before)

    def run_with_change_during_the_question(self, argv, change):
        """Answer yes, but before answering let a sync merge something in."""
        def ask(prompt):
            wol.save_inventory_file(wol.inventory_path(), change(self.inv()))
            return "y"
        out, err = io.StringIO(), io.StringIO()
        status = wol.main(list(argv), stdout=out, stderr=err, ask_fn=ask, sync_fn=lambda: [])
        return status, out.getvalue(), err.getvalue()

    def test_what_a_sync_merged_in_during_the_question_is_kept(self):
        status, _, err = self.run_with_change_during_the_question(
            ["remove", "device", "pc"],
            lambda inv: wol.set_entry(inv, "dev", "tv", dict(DEV_PC, mac="00:00:5e:00:53:30"), "mini", NOW + 10))
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertNotIn("pc", wol.live(self.inv(), "dev"))
        self.assertIn("tv", wol.live(self.inv(), "dev"))                      # not overwritten by the copy read before asking

    def test_a_router_that_got_a_device_during_the_question_is_not_removed(self):
        status, out, err = self.run_with_change_during_the_question(
            ["remove", "router", "empty"],
            lambda inv: wol.set_entry(inv, "dev", "tv", dict(DEV_PC, mac="00:00:5e:00:53:30", net="empty"), "mini", NOW + 10))
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("device tv", err)
        self.assertIn("empty", wol.live(self.inv(), "net"))
        self.assertNotIn("removed", out)

    def test_an_entry_removed_elsewhere_during_the_question(self):
        status, out, err = self.run_with_change_during_the_question(
            ["remove", "device", "pc"], lambda inv: wol.delete_entry(inv, "dev", "pc", "mini", NOW + 10))
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertIn("not in the inventory", err)
        self.assertEqual(self.inv()["entries"]["dev/pc"]["by"], "mini")       # the other node's deletion mark stands

    def test_this_node_is_never_removed(self):
        before = self.file_bytes()
        status, _, err, prompts = self.run_cli(["remove", "node", "laptop"], ["y"])
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertIn("this node", err)
        self.assertEqual(prompts, [])
        self.assertEqual(self.file_bytes(), before)

    def test_unknown_names_and_usage(self):
        before = self.file_bytes()
        status, _, err, prompts = self.run_cli(["remove", "device", "nope"], ["y"])
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertIn("not in the inventory", err)
        for argv in (["remove"], ["remove", "device"], ["remove", "thing", "pc"], ["remove", "device", "pc", "x"],
                     ["remove", "device", "pc;id"], ["-n", "remove", "device", "pc"]):
            self.events.clear()
            status, _, _, prompts = self.run_cli(argv, ["y"])
            self.assertEqual(status, wol.EXIT_USAGE, argv)
            self.assertEqual((self.events, prompts), ([], []), argv)
        self.assertEqual(self.file_bytes(), before)

    def test_a_device_named_like_a_command_can_be_removed(self):
        wol.save_inventory_file(wol.inventory_path(), wol.set_entry(self.inv(), "dev", "list", DEV_PC, "mini", NOW))
        status, _, err, _ = self.run_cli(["remove", "device", "list"], ["y"])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertNotIn("list", wol.live(self.inv(), "dev"))


if __name__ == "__main__":
    unittest.main()
