"""QA-2: format checks reject malformed inventories; version mismatch is a
distinct error; rejection leaves the local inventory file byte-for-byte."""

import copy
import json
import os
import shutil
import tempfile
import unittest

from helpers import NOW, NET_HOME, DEV_PC, NODE_MINI, NODE_WIN, entry, inventory, sample_inventory, wol


def raw(obj):
    return json.dumps(obj).encode()


class ValidateTest(unittest.TestCase):
    def test_sample_is_valid_and_canonical(self):
        inv = wol.parse_inventory(raw(sample_inventory()), NOW)
        self.assertEqual(inv, wol.validate_inventory(sample_inventory(), NOW))
        self.assertEqual(wol.parse_inventory(wol.dump_inventory(inv), NOW), inv)

    def test_mac_is_normalized(self):
        inv = inventory(entry("dev", "pc", dict(DEV_PC, mac="00-00-5E-00-53-10")))
        self.assertEqual(wol.validate_inventory(inv, NOW)["entries"]["dev/pc"]["data"]["mac"], "00:00:5e:00:53:10")

    def _bad(self, inv, needle=None):
        with self.assertRaises(wol.InventoryError) as cm:
            wol.validate_inventory(inv, NOW)
        if needle:
            self.assertIn(needle, str(cm.exception))

    def test_missing_field(self):
        d = dict(NET_HOME)
        del d["broadcast"]
        self._bad(inventory(entry("net", "home", d)), "missing")

    def test_unknown_field(self):
        self._bad(inventory(entry("net", "home", dict(NET_HOME, extra=1))), "unknown")

    def test_bad_mac(self):
        self._bad(inventory(entry("dev", "pc", dict(DEV_PC, mac="00:00:5e:00:53"))), "MAC")
        self._bad(inventory(entry("dev", "pc", dict(DEV_PC, mac="zz:00:5e:00:53:10"))), "MAC")

    def test_bad_ip(self):
        self._bad(inventory(entry("net", "home", dict(NET_HOME, gateway_ip="192.0.2.300"))), "IPv4")
        self._bad(inventory(entry("net", "home", dict(NET_HOME, broadcast="not-an-ip"))), "IPv4")

    def test_bad_names(self):
        for name in ["", "-x", "a b", "a;b", "x" * 64, "ä"]:
            e = entry("dev", "pc", DEV_PC)
            e["name"] = name
            self._bad({"format": wol.FORMAT_VERSION, "entries": {"dev/" + name: e}})

    def test_key_must_match_kind_name(self):
        e = entry("dev", "pc", DEV_PC)
        self._bad({"format": wol.FORMAT_VERSION, "entries": {"dev/other": e}}, "does not match")

    def test_unknown_kind(self):
        e = entry("dev", "pc", DEV_PC)
        e["kind"] = "printer"
        self._bad({"format": wol.FORMAT_VERSION, "entries": {"printer/pc": e}}, "kind")

    def test_bad_types(self):
        for field, value in [("ts", "1"), ("ts", True), ("ts", -1), ("deleted", 0), ("by", 5)]:
            e = entry("dev", "pc", DEV_PC)
            e[field] = value
            self._bad(inventory(e))
        self._bad(inventory(entry("node", "mini", dict(NODE_MINI, accept="yes"))), "accept")
        self._bad(inventory(entry("node", "mini", dict(NODE_MINI, os="beos"))), "os")

    def test_deleted_entry_must_be_empty(self):
        e = entry("dev", "pc", DEV_PC, deleted=True)
        e["data"] = DEV_PC
        self._bad(inventory(e), "empty data")

    def test_check_field(self):
        wol.validate_inventory(inventory(entry("dev", "pc", dict(DEV_PC, check=""))), NOW)
        for bad in ["ssh:pc", "tcp:192.0.2.10", "tcp:192.0.2.10:0", "tcp:-oX:22", "tcp:192.0.2.10:x"]:
            self._bad(inventory(entry("dev", "pc", dict(DEV_PC, check=bad))))

    def test_node_ssh_dest(self):
        wol.validate_inventory(inventory(entry("node", "win", NODE_WIN)), NOW)
        wol.validate_inventory(inventory(entry("node", "mini", dict(NODE_MINI, ssh="mini.example.org"))), NOW)
        for bad in ["-oProxyCommand=x", "user@-host", "-u@host", "us er@host", "user@host;id", ""]:
            self._bad(inventory(entry("node", "mini", dict(NODE_MINI, ssh=bad))))

    def test_format_version_mismatch_is_distinct(self):
        inv = sample_inventory()
        inv["format"] = wol.FORMAT_VERSION + 1
        with self.assertRaises(wol.FormatVersionError) as cm:
            wol.validate_inventory(inv, NOW)
        self.assertIn("update wol", str(cm.exception))
        missing = sample_inventory()
        del missing["format"]
        with self.assertRaises(wol.FormatVersionError):
            wol.validate_inventory(missing, NOW)

    def test_unknown_top_level_key(self):
        inv = sample_inventory()
        inv["extra"] = 1
        self._bad(inv, "unknown")


class RejectKeepsFileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "inventory.json")
        wol.save_inventory_file(self.path, wol.validate_inventory(sample_inventory(), NOW))
        with open(self.path, "rb") as fh:
            self.before = fh.read()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _assert_unchanged(self):
        with open(self.path, "rb") as fh:
            self.assertEqual(fh.read(), self.before)
        self.assertEqual(os.listdir(self.tmp), ["inventory.json"])

    def test_invalid_incoming_leaves_file(self):
        bad = copy.deepcopy(sample_inventory())
        bad["entries"]["dev/pc"]["data"]["mac"] = "nope"
        with self.assertRaises(wol.InventoryError):
            wol.merge_into_file(self.path, raw(bad), NOW)
        self._assert_unchanged()

    def test_version_mismatch_incoming_leaves_file(self):
        bad = sample_inventory()
        bad["format"] = 99
        with self.assertRaises(wol.FormatVersionError):
            wol.merge_into_file(self.path, raw(bad), NOW)
        self._assert_unchanged()

    def test_valid_incoming_merges(self):
        newer = inventory(entry("net", "home", dict(NET_HOME, broadcast="192.0.2.127"), ts=NOW))
        merged = wol.merge_into_file(self.path, raw(newer), NOW)
        self.assertEqual(merged["entries"]["net/home"]["data"]["broadcast"], "192.0.2.127")
        self.assertEqual(wol.load_inventory_file(self.path, NOW), merged)


if __name__ == "__main__":
    unittest.main()
