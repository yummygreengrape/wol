"""QA-7: editing — table round trip, only changed lines get a new change time,
removed lines become deletions, changes synced in meanwhile survive, a bad
table is rejected and the file stays byte-for-byte; no lock while editing."""

import io
import os
import shutil
import tempfile
import unittest

from helpers import NET_HOME, DEV_PC, NODE_MINI, NODE_LAPTOP, NOW, entry, inventory, wol


def base_inventory():
    return wol.validate_inventory(inventory(
        entry("net", "home", NET_HOME, ts=NOW - 5000),
        entry("net", "office", dict(NET_HOME, gateway_ip="198.51.100.1", broadcast="198.51.100.255", port=7), ts=NOW - 5000),
        entry("dev", "pc", DEV_PC, ts=NOW - 5000),
        entry("dev", "nas", {"mac": "00:00:5e:00:53:20", "net": "home"}, ts=NOW - 5000),
        entry("node", "mini", NODE_MINI, ts=NOW - 5000),
        entry("node", "laptop", NODE_LAPTOP, ts=NOW - 5000)), NOW)


class EditTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "inventory.json")
        wol.save_inventory_file(self.path, base_inventory())

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def read_bytes(self):
        with open(self.path, "rb") as fh:
            return fh.read()

    def test_round_trip_without_changes(self):
        inv = wol.load_inventory_file(self.path, NOW)
        text = wol.render_table(inv)
        self.assertEqual(wol.table_changes(inv, wol.parse_table(text)), [])
        self.assertIn("[dev]", text)
        self.assertIn("nas", text)

    def test_only_changed_line_gets_new_time(self):
        inv = wol.load_inventory_file(self.path, NOW)
        text = wol.render_table(inv).replace("192.0.2.255", "192.0.2.127", 1)
        changes = wol.save_edit(self.path, inv, text, by="laptop", now=NOW)
        self.assertEqual([(c[0], c[1], c[2]) for c in changes], [("set", "net", "home")])
        after = wol.load_inventory_file(self.path, NOW)["entries"]
        self.assertEqual(after["net/home"]["ts"], NOW)
        self.assertEqual(after["net/home"]["by"], "laptop")
        for key in ("net/office", "dev/pc", "dev/nas", "node/mini"):
            self.assertEqual(after[key]["ts"], NOW - 5000, key)

    def test_removed_line_becomes_deletion(self):
        inv = wol.load_inventory_file(self.path, NOW)
        text = "\n".join(l for l in wol.render_table(inv).splitlines() if not l.startswith("nas "))
        wol.save_edit(self.path, inv, text, by="laptop", now=NOW)
        e = wol.load_inventory_file(self.path, NOW)["entries"]["dev/nas"]
        self.assertTrue(e["deleted"])
        self.assertEqual(e["ts"], NOW)

    def test_added_line(self):
        inv = wol.load_inventory_file(self.path, NOW)
        text = wol.render_table(inv).replace("[node]", "tv  00:00:5e:00:53:30  home  -  -\n\n[node]")
        wol.save_edit(self.path, inv, text, by="laptop", now=NOW)
        self.assertEqual(wol.live(wol.load_inventory_file(self.path, NOW), "dev")["tv"],
                         {"mac": "00:00:5e:00:53:30", "net": "home"})

    def test_a_new_entry_named_like_a_command_is_refused(self):
        inv = wol.load_inventory_file(self.path, NOW)
        with open(self.path, "rb") as fh:
            before = fh.read()
        for word in wol.ACTIONS:
            text = wol.render_table(inv).replace("[node]", "%s  00:00:5e:00:53:30  home  -  -\n\n[node]" % word)
            with self.assertRaises(wol.InventoryError) as caught:
                wol.save_edit(self.path, inv, text, by="laptop", now=NOW)
            self.assertIn("wol wake", str(caught.exception))
            with open(self.path, "rb") as fh:
                self.assertEqual(fh.read(), before, word)

    def test_an_existing_entry_named_like_a_command_can_still_be_edited(self):
        inv = wol.set_entry(wol.load_inventory_file(self.path, NOW), "dev", "list", dict(DEV_PC), "mini", NOW - 5)
        wol.save_inventory_file(self.path, inv)
        self.assertIn(DEV_PC["mac"], wol.render_table(inv))
        lines = wol.render_table(inv).splitlines(True)
        row = [i for i, line in enumerate(lines) if line.split()[:1] == ["list"]]
        self.assertEqual(len(row), 1)
        lines[row[0]] = lines[row[0]].replace(DEV_PC["mac"], "00:00:5e:00:53:77")       # change that very entry
        changes = wol.save_edit(self.path, inv, "".join(lines), by="laptop", now=NOW)
        self.assertEqual([(op, kind, name) for op, kind, name, _ in changes], [("set", "dev", "list")])
        after = wol.load_inventory_file(self.path, NOW)
        self.assertEqual(wol.live(after, "dev")["list"]["mac"], "00:00:5e:00:53:77")

    def test_changes_synced_in_while_editing_survive(self):
        inv_at_open = wol.load_inventory_file(self.path, NOW)
        text = wol.render_table(inv_at_open).replace("192.0.2.255", "192.0.2.127", 1)
        # meanwhile a sync merges another node's change to a different entry
        other = wol.validate_inventory(inventory(entry("dev", "pc", dict(DEV_PC, check=""), ts=NOW - 10, by="mini")), NOW)
        wol.save_inventory_file(self.path, wol.merge(wol.load_inventory_file(self.path, NOW), other))
        wol.save_edit(self.path, inv_at_open, text, by="laptop", now=NOW)
        after = wol.load_inventory_file(self.path, NOW)["entries"]
        self.assertEqual(after["dev/pc"]["by"], "mini")               # not reverted by the stale editor copy
        self.assertEqual(after["net/home"]["data"]["broadcast"], "192.0.2.127")

    def test_bad_tables_are_rejected_and_file_untouched(self):
        inv = wol.load_inventory_file(self.path, NOW)
        good = wol.render_table(inv)
        before = self.read_bytes()
        bad_tables = [
            good.replace("00:00:5e:00:53:10", "not-a-mac"),
            good.replace("[dev]", "[printer]"),
            good + "pc  00:00:5e:00:53:10  home  -\n",                      # lands in [node]: wrong column count
            good.replace("[node]", "pc  00:00:5e:00:53:10  home  -\n\n[node]"),   # dev pc twice
            good.replace("user@192.0.2.3", "-oProxyCommand=x"),
            good.replace("mini ", "mi;ni ", 1),
            "orphan 1 2 3\n" + good,
            good.replace(" yes ", " maybe ", 1),
        ]
        for text in bad_tables:
            with self.subTest(text=text[-60:]):
                with self.assertRaises(wol.InventoryError) as cm:
                    wol.save_edit(self.path, inv, text, by="laptop", now=NOW)
                self.assertIn("line", str(cm.exception))
                self.assertEqual(self.read_bytes(), before)

    def test_no_lock_is_held_while_the_editor_runs(self):
        seen = {}

        def editor(argv):
            try:                                                  # (a lock file may be there and held by no one)
                with wol.inventory_lock(self.path, timeout=0.2):  # another wol can still sync
                    seen["locked"] = False
            except wol.LockBusy:
                seen["locked"] = True
            with open(argv[-1], "a", encoding="utf-8") as fh:
                fh.write("")
            return 0
        status, changes = wol.edit_inventory(self.path, "laptop", editor=["fake"], run_editor=editor, now=NOW, err=io.StringIO())
        self.assertEqual((status, changes, seen["locked"]), (wol.EXIT_OK, [], False))

    def test_editor_failure_or_bad_text_saves_nothing_and_keeps_text(self):
        before = self.read_bytes()
        err = io.StringIO()

        def bad_editor(argv):
            with open(argv[-1], "w", encoding="utf-8") as fh:
                fh.write("[dev]\npc not-a-mac home -\n")
            return 0
        status, _ = wol.edit_inventory(self.path, "laptop", editor=["fake"], run_editor=bad_editor, now=NOW, err=err)
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertEqual(self.read_bytes(), before)
        kept = err.getvalue().split("kept in ")[-1].strip()
        self.assertTrue(os.path.exists(kept))
        os.unlink(kept)
        err = io.StringIO()
        status, _ = wol.edit_inventory(self.path, "laptop", editor=["fake"], run_editor=lambda argv: 1, now=NOW, err=err)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(self.read_bytes(), before)
        kept = err.getvalue().split("your text: ")[-1].rstrip(")\n ")
        self.assertTrue(os.path.exists(kept), err.getvalue())
        os.unlink(kept)

    def test_default_editor(self):
        self.assertEqual(wol.default_editor({"EDITOR": "code -w"}, "darwin"), ["code", "-w"])
        self.assertEqual(wol.default_editor({}, "darwin"), ["vi"])
        self.assertEqual(wol.default_editor({}, "win32"), ["notepad"])


class EditReviewFindingsTest(unittest.TestCase):
    """DEV-7 review 1: edit error paths keep exit codes and tell where the
    text is; empty check round-trips; non-ASCII digits; BOM; Windows quotes."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "inventory.json")
        wol.save_inventory_file(self.path, base_inventory())

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_empty_check_round_trips_without_changes(self):
        inv = wol.validate_inventory(inventory(entry("net", "home", NET_HOME),
                                               entry("dev", "pc", dict(DEV_PC, check=""))), NOW)
        self.assertEqual(wol.table_changes(inv, wol.parse_table(wol.render_table(inv))), [])

    def test_non_ascii_digits_are_a_format_error(self):
        inv = wol.load_inventory_file(self.path, NOW)
        text = wol.render_table(inv).replace("  7", "  \u00b2", 1)
        with self.assertRaises(wol.InventoryError):
            wol.parse_table(text)
        with self.assertRaises(wol.InventoryError):
            wol.check_check("tcp:192.0.2.10:\u00b2")

    def test_bom_from_the_editor_is_accepted(self):
        inv = wol.load_inventory_file(self.path, NOW)

        def bom_editor(argv):
            with open(argv[-1], "r", encoding="utf-8") as fh:
                text = fh.read()
            with open(argv[-1], "w", encoding="utf-8-sig") as fh:
                fh.write(text)
            return 0
        status, changes = wol.edit_inventory(self.path, "laptop", editor=["fake"], run_editor=bom_editor, now=NOW, err=io.StringIO())
        self.assertEqual((status, changes), (wol.EXIT_OK, []))

    def test_missing_editor_is_exit_3_and_keeps_text(self):
        err = io.StringIO()

        def missing(argv):
            raise FileNotFoundError(argv[0])
        status, _ = wol.edit_inventory(self.path, "laptop", editor=["no-such-editor"], run_editor=missing, now=NOW, err=err)
        self.assertEqual(status, wol.EXIT_FAIL)
        kept = err.getvalue().split("your text: ")[-1].rstrip(")\n ")
        self.assertTrue(os.path.exists(kept), err.getvalue())
        os.unlink(kept)

    def test_lock_busy_at_save_is_exit_3(self):
        err = io.StringIO()

        def editor(argv):
            with open(argv[-1], "a", encoding="utf-8") as fh:
                fh.write("[dev]\ntv  00:00:5e:00:53:30  home  -  -\n")
            return 0
        with wol.inventory_lock(self.path):
            old = wol.EDIT_LOCK_WAIT
            wol.EDIT_LOCK_WAIT = 0.2
            try:
                status, _ = wol.edit_inventory(self.path, "laptop", editor=["fake"], run_editor=editor, now=NOW, err=err)
            finally:
                wol.EDIT_LOCK_WAIT = old
        self.assertEqual(status, wol.EXIT_FAIL, err.getvalue())
        kept = err.getvalue().split("kept in ")[-1].strip()
        self.assertTrue(os.path.exists(kept))
        os.unlink(kept)

    def test_windows_editor_quotes_are_removed(self):
        self.assertEqual(wol.default_editor({"EDITOR": '"C:\\Program Files\\Ed\\ed.exe" -w'}, "win32"),
                         ["C:\\Program Files\\Ed\\ed.exe", "-w"])

    def test_cli_edit_with_broken_inventory_is_exit_3(self):
        from unittest import mock
        with open(self.path, "w") as fh:
            fh.write("{broken")
        with mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp}):
            with open(os.path.join(self.tmp, "node"), "w") as fh:
                fh.write("laptop\n")
            out, err = io.StringIO(), io.StringIO()
            status = wol.main(["edit"], stdout=out, stderr=err, sync_fn=lambda: [])
        self.assertEqual(status, wol.EXIT_FAIL, err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_cli_edit_with_unreadable_node_name_is_exit_3(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp}):
            with open(os.path.join(self.tmp, "node"), "wb") as fh:
                fh.write(b"\xff\xfe")
            status = wol.main(["edit"], stdout=io.StringIO(), stderr=io.StringIO(), sync_fn=lambda: [])
        self.assertEqual(status, wol.EXIT_FAIL)


if __name__ == "__main__":
    unittest.main()
