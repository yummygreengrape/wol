"""A machine with more than one OS: one device entry per OS (the same MAC),
each with the UEFI boot entry of its OS ("boot", list format 3). `wol <one>`
starts the machine in that OS, asking the other OS to restart into it.
"""

import io
import json
import os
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


if __name__ == "__main__":
    unittest.main()
