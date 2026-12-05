"""A machine with more than one OS: one device entry per OS (the same MAC),
each with the UEFI boot entry of its OS ("boot", list format 3). `wol <one>`
starts the machine in that OS, asking the other OS to restart into it.
"""

import io
import json
import os
import re
import shutil
import tempfile
import unittest

from helpers import NET_HOME, DEV_PC, NOW, entry, inventory, sample_inventory, wol
from test_sync import FakeNet

MAC_PC = DEV_PC["mac"]
DEV_WIN = {"mac": MAC_PC, "net": "home", "check": "tcp:192.0.2.10:22", "boot": "Windows Boot Manager"}
DEV_LINUX = {"mac": MAC_PC, "net": "home", "check": "tcp:192.0.2.11:22", "boot": "Fedora"}


def in_format(fmt, *entries):
    inv = inventory(*entries)
    inv["format"] = fmt
    return inv


# ---- the list (DEV-1) ----------------------------------------------------------

class BootFieldTest(unittest.TestCase):
    """QA-1 (list part): the boot entry passes the check and stays what it was through saving, sending and merging."""

    def roundtrip(self, inv):
        return wol.parse_inventory(wol.dump_inventory(wol.validate_inventory(inv, NOW)), NOW)

    def test_the_boot_entry_is_kept(self):
        inv = self.roundtrip(inventory(entry("net", "home", NET_HOME, ts=NOW), entry("dev", "win", DEV_WIN, ts=NOW),
                                       entry("dev", "linux", DEV_LINUX, ts=NOW)))
        self.assertEqual(inv["entries"]["dev/win"]["data"], DEV_WIN)
        self.assertEqual(inv["entries"]["dev/linux"]["data"], DEV_LINUX)
        merged = wol.merge(wol.validate_inventory(sample_inventory(), NOW), inv)
        self.assertEqual(merged["entries"]["dev/win"]["data"], DEV_WIN)

    def test_names_that_firmware_lists_are_taken(self):
        for name in ("Fedora", "Windows Boot Manager", "ubuntu", "UEFI: USB Flash Drive 1.00, Partition 1",
                     "a", "x" * wol.BOOT_MAX, "Linux Boot Manager (systemd-boot)", "~!@#$%^&*()_+{}|:<>?"):
            kept = self.roundtrip(inventory(entry("dev", "pc", dict(DEV_PC, boot=name))))
            self.assertEqual(kept["entries"]["dev/pc"]["data"]["boot"], name)

    def test_a_device_without_it_is_as_before(self):
        kept = self.roundtrip(inventory(entry("dev", "pc", DEV_PC)))
        self.assertEqual(kept["entries"]["dev/pc"]["data"], DEV_PC)
        self.assertNotIn("boot", kept["entries"]["dev/pc"]["data"])


class FormatTest(unittest.TestCase):
    """QA-2: what is written is format 3; format 1 and 2 are read wherever a list comes in."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.path = os.path.join(self.tmp, "inventory.json")

    def test_format_3_is_written(self):
        self.assertEqual((wol.FORMAT_VERSION, wol.READ_FORMATS), (3, (1, 2, 3)))
        wol.save_inventory_file(self.path, wol.validate_inventory(in_format(2, entry("net", "home", NET_HOME)), NOW))
        with open(self.path) as fh:
            self.assertEqual(json.load(fh)["format"], 3)
        self.assertEqual(wol.empty_inventory()["format"], 3)

    def test_format_1_and_2_files_are_read(self):
        for fmt in (1, 2):
            with open(self.path, "w") as fh:
                json.dump(in_format(fmt, entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC)), fh)
            inv = wol.load_inventory_file(self.path, NOW)
            self.assertEqual((inv["format"], inv["entries"]["dev/pc"]["data"]), (3, DEV_PC))

    def test_format_1_and_2_pushes_are_merged(self):
        for fmt in (1, 2):
            wol.save_inventory_file(self.path, wol.validate_inventory(sample_inventory(), NOW))
            body = json.dumps(in_format(fmt, entry("dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:11"), ts=NOW))).encode()
            out = io.BytesIO()
            status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 push"}, io.BytesIO(body), out, self.path, now=NOW)
            self.assertEqual(status, wol.EXIT_OK, out.getvalue())
            with open(self.path) as fh:
                saved = json.load(fh)
            self.assertEqual(saved["format"], 3)
            self.assertIn("dev/nas", saved["entries"])

    def test_format_1_and_2_pulls_are_merged(self):
        for fmt in (1, 2):
            net = FakeNet(os.path.join(self.tmp, "f%d" % fmt))
            net.write("laptop")
            net.down.add("win")
            net.evil["mini"] = json.dumps(in_format(fmt, entry("dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:11"),
                                                               ts=NOW))).encode()
            report = dict(wol.sync(net.paths["laptop"], me="laptop", transport=net.transport, budget=4.0, now=NOW))
            self.assertNotIn("rejected", report["mini"])
            self.assertIn("dev/nas", net.load("laptop")["entries"])

    def test_an_older_node_that_refuses_format_3_is_a_sync_problem_line(self):
        net = FakeNet(self.tmp)
        for node in ("laptop", "mini"):
            net.write(node)
        net.write("laptop", entry("dev", "pc", dict(DEV_PC, boot="Fedora"), ts=NOW - 100))
        net.down.add("win")
        real = net.transport

        def older_mini(dest, request, stdin_bytes=b"", timeout=None):
            if net.by_dest(dest) != "mini":
                return real(dest, request, stdin_bytes, timeout)
            if request == "wol/1 pull":                                 # what wol 0.3.0 answers
                return 0, "OK inventory", json.dumps(in_format(2)).encode(), ""
            return 4, "ERR version inventory format 3, this wol reads format 1 or 2; update wol on the older node", b"", ""
        report = wol.sync(net.paths["laptop"], me="laptop", transport=older_mini, budget=4.0, now=NOW)
        err = io.StringIO()
        wol._print_sync_problems(report, err)
        self.assertTrue(err.getvalue().startswith("sync: "), err.getvalue())
        self.assertIn("mini: version inventory format 3, this wol reads format 1 or 2; update wol on the older node",
                      err.getvalue())


class BootRefusedTest(unittest.TestCase):
    """ADV-1: boot entries that do not fit are refused on every way in, and the local file stays as it was."""

    BAD_BOOT = ["", " ", " Fedora", "Fedora ", "Fedora\n", "Fed\nora", "Fed\tora", "\x1b[31mFedora", "Fedora\x00",
                "x" * (wol.BOOT_MAX + 1), "Fédora", "윈도우", "Fedora​", 7, True, None, ["Fedora"], {"a": 1}]

    def bad_inventories(self):
        for value in self.BAD_BOOT:
            yield inventory(entry("net", "home", NET_HOME), entry("dev", "pc", dict(DEV_PC, boot=value)))
        for fmt in (1, 2):                                                  # format 1 and 2 never had it
            yield in_format(fmt, entry("dev", "pc", dict(DEV_PC, boot="Fedora")))

    def test_the_check_refuses_them(self):
        for inv in self.bad_inventories():
            with self.subTest(inv=json.dumps(inv)[:160]):
                with self.assertRaises(wol.InventoryError):
                    wol.validate_inventory(inv, NOW)

    def test_a_local_file_with_them_is_not_read(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "inventory.json")
        for inv in self.bad_inventories():
            with open(path, "w") as fh:
                json.dump(inv, fh)
            with self.subTest(inv=json.dumps(inv)[:160]):
                with self.assertRaises(wol.InventoryError):
                    wol.load_inventory_file(path, NOW)

    def test_a_push_with_them_is_refused_and_the_file_is_unchanged(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "inventory.json")
        wol.save_inventory_file(path, wol.validate_inventory(sample_inventory(), NOW))
        with open(path, "rb") as fh:
            before = fh.read()
        for inv in self.bad_inventories():
            out = io.BytesIO()
            status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 push"}, io.BytesIO(json.dumps(inv).encode()), out, path,
                               now=NOW)
            self.assertEqual(status, wol.EXIT_USAGE, out.getvalue())
            self.assertTrue(out.getvalue().startswith(b"ERR invalid"), out.getvalue())
            with open(path, "rb") as fh:
                self.assertEqual(fh.read(), before)

    def test_a_pull_with_them_is_rejected_and_the_file_is_unchanged(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        net = FakeNet(tmp)
        net.write("laptop")
        net.down.add("win")
        with open(net.paths["laptop"], "rb") as fh:
            before = fh.read()
        for inv in self.bad_inventories():
            net.evil["mini"] = json.dumps(inv).encode()
            report = dict(wol.sync(net.paths["laptop"], me="laptop", transport=net.transport, budget=4.0, now=NOW))
            self.assertIn("rejected", report["mini"])
            with open(net.paths["laptop"], "rb") as fh:
                self.assertEqual(fh.read(), before)


# ---- asking and the table (DEV-2) ------------------------------------------------

from test_add import _Base  # noqa: E402


class AddDeviceBootTest(_Base):
    """QA-1: wol add device asks for the boot entry when the machine already has a device entry (another OS)."""

    def test_a_second_os_of_the_same_machine_is_asked_for_its_boot_entry(self):
        # name, MAC (the same as pc), router, check host, check port, boot entry, also a node?
        status, out, err, prompts = self.run_cli(["add", "device"],
                                                 ["pc-linux", MAC_PC, "", "192.0.2.11", "", "Fedora", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(wol.live(self.inv(), "dev")["pc-linux"],
                         {"mac": MAC_PC, "net": "home", "check": "tcp:192.0.2.11:22", "boot": "Fedora"})
        self.assertIn("UEFI boot entry", prompts[5])
        self.assertIn("same MAC as pc", out)
        self.assertIn("give pc its boot entry too", out)                    # the first OS has none yet
        self.assertEqual(self.leftover, [])

    def test_a_name_with_spaces_and_an_empty_answer(self):
        status, _, err, _ = self.run_cli(["add", "device"],
                                         ["pc-win", MAC_PC, "", "192.0.2.12", "", "Windows Boot Manager", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(wol.live(self.inv(), "dev")["pc-win"]["boot"], "Windows Boot Manager")
        status, _, err, _ = self.run_cli(["add", "device"], ["pc-3", MAC_PC, "", "", "", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertNotIn("boot", wol.live(self.inv(), "dev")["pc-3"])

    def test_a_bad_boot_entry_is_asked_again(self):
        status, out, err, prompts = self.run_cli(["add", "device"],
                                                 ["pc-linux", MAC_PC, "", "", "Fédora", "x" * (wol.BOOT_MAX + 1), " Fedora\t", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(wol.live(self.inv(), "dev")["pc-linux"]["boot"], "Fedora")
        self.assertEqual(sum("UEFI boot entry" in p for p in prompts), 3)  # (an answer is stripped, as every answer is)
        self.assertIn("printable ASCII", out)

    def test_a_device_of_its_own_is_not_asked(self):
        status, _, err, prompts = self.run_cli(["add", "device"], ["nas", "00:00:5e:00:53:20", "", "192.0.2.30", "", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertFalse(any("boot" in p for p in prompts))
        self.assertNotIn("boot", wol.live(self.inv(), "dev")["nas"])


class EditTableBootTest(unittest.TestCase):
    """QA-1: the table shows the boot entry as its last [dev] column and takes it back, spaces and all."""

    def inv(self):
        return wol.validate_inventory(inventory(entry("net", "home", NET_HOME), entry("dev", "win", DEV_WIN),
                                                entry("dev", "linux", DEV_LINUX), entry("dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:11"))), NOW)

    def test_the_column_is_there_and_an_unchanged_table_changes_nothing(self):
        inv = self.inv()
        text = wol.render_table(inv)
        lines = text.splitlines()
        self.assertEqual(lines[lines.index("[dev]") + 1].split()[-1], "boot")
        self.assertRegex(text, r"\nwin +\S+ +home +tcp:192\.0\.2\.10:22 +- +Windows Boot Manager\n")
        self.assertRegex(text, r"\nnas +\S+ +home +\S+ +- +-\n")
        self.assertEqual(wol.table_changes(inv, wol.parse_table(text)), [])

    def test_changed_cells_are_taken(self):
        text = wol.render_table(self.inv())
        text = text.replace("Windows Boot Manager", "Windows  Boot Manager  ")       # (inner spaces are kept)
        text = re.sub(r"\n(nas +\S+ +home +\S+ +-) +-\n", r"\n\1  ubuntu\n", text)
        text = re.sub(r"\n(linux +\S+ +home +\S+ +-) +Fedora\n", r"\n\1  -\n", text)
        edited = wol.parse_table(text)
        self.assertEqual(edited[("dev", "win")]["boot"], "Windows  Boot Manager")
        self.assertEqual(edited[("dev", "nas")]["boot"], "ubuntu")
        self.assertNotIn("boot", edited[("dev", "linux")])

    def test_a_line_without_the_boot_column_is_still_taken(self):
        text = wol.render_table(self.inv()).replace("\n[node]", "pc2  00:00:5e:00:53:12  home  -  -\n\n[node]")
        self.assertEqual(wol.parse_table(text)[("dev", "pc2")], {"mac": "00:00:5e:00:53:12", "net": "home"})

    def test_bad_cells_name_the_line(self):
        for bad in ("Fédora", "x" * (wol.BOOT_MAX + 1)):
            text = wol.render_table(self.inv()).replace("Fedora", bad, 1)
            with self.assertRaises(wol.InventoryError) as cm:
                wol.parse_table(text)
            self.assertIn("line ", str(cm.exception))
            self.assertIn("boot must be", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
