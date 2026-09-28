"""ADV-1: hostile inventories from another node are rejected and the local
inventory stays byte-for-byte unchanged."""

import json
import os
import shutil
import tempfile
import unittest

from helpers import NOW, NODE_MINI, DEV_PC, entry, inventory, sample_inventory, wol

HOSTILE_DESTS = [
    "-oProxyCommand=touch /tmp/pwned",
    "user@-oProxyCommand=x",
    "user@host -oProxyCommand=x",
    "user@host;id",
    "user@$(id)",
    "user@`id`",
    "user@host\nid",
    "user@host|id",
    "user@host&&id",
]

HOSTILE_NAMES = ["pc; id", "$(id)", "pc\nid", "-rf", "../../etc", "pc&id", "pc|id", "`id`"]


class HostileInventoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "inventory.json")
        wol.save_inventory_file(self.path, wol.validate_inventory(sample_inventory(), NOW))
        with open(self.path, "rb") as fh:
            self.before = fh.read()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def _rejected(self, raw_bytes):
        with self.assertRaises(wol.InventoryError):
            wol.merge_into_file(self.path, raw_bytes, NOW)
        with open(self.path, "rb") as fh:
            self.assertEqual(fh.read(), self.before)

    def test_option_like_and_shell_ssh_destinations(self):
        for dest in HOSTILE_DESTS:
            with self.subTest(dest=dest):
                inv = inventory(entry("node", "evil", dict(NODE_MINI, ssh=dest), ts=NOW))
                self._rejected(json.dumps(inv).encode())

    def test_hostile_names(self):
        for name in HOSTILE_NAMES:
            with self.subTest(name=name):
                e = entry("dev", "pc", DEV_PC, ts=NOW)
                e["name"] = name
                self._rejected(json.dumps({"format": wol.FORMAT_VERSION, "entries": {"dev/" + name: e}}).encode())

    def test_hostile_check_host(self):
        for check in ["tcp:-oProxyCommand=x:22", "tcp:$(id):22", "tcp:host;id:22"]:
            with self.subTest(check=check):
                self._rejected(json.dumps(inventory(entry("dev", "pc", dict(DEV_PC, check=check), ts=NOW))).encode())

    def test_oversize(self):
        big = sample_inventory()
        blob = json.dumps(big).encode()
        padded = blob[:-1] + b" " * (wol.MAX_INVENTORY_BYTES + 1 - len(blob)) + b"}"
        self.assertGreater(len(padded), wol.MAX_INVENTORY_BYTES)
        self._rejected(padded)

    def test_deep_nesting(self):
        deep = b"[" * 100000 + b"]" * 100000
        self._rejected(deep)
        deep_obj = b'{"format": 1, "entries": ' + b'{"a":' * 50000 + b"1" + b"}" * 50000 + b"}"
        self._rejected(deep_obj)

    def test_wrong_types(self):
        for payload in [b"[]", b'"x"', b"null", b"1", b'{"format": 1, "entries": []}',
                        b'{"format": "1", "entries": {}}', b'{"format": 1, "entries": {"dev/pc": []}}']:
            with self.subTest(payload=payload):
                self._rejected(payload)

    def test_not_utf8_or_not_json(self):
        self._rejected(b"\xff\xfe\x00garbage")
        self._rejected(b"{not json")

    def test_far_future_change_time(self):
        day = 24 * 60 * 60 * 1000           # the limit is pinned here, not read from wol
        self._rejected(json.dumps(inventory(entry("dev", "pc", DEV_PC, ts=NOW + day + 1))).encode())
        self._rejected(json.dumps(inventory(entry("dev", "pc", DEV_PC, ts=NOW + 10 * 365 * day))).encode())
        # just inside the limit is accepted
        ok = inventory(entry("dev", "pc", DEV_PC, ts=NOW + day))
        wol.validate_inventory(ok, NOW)


if __name__ == "__main__":
    unittest.main()
