"""Waking through the router's port forwarding.

A router entry may say how its devices are woken from outside its network:
"relay" (the default: ask a node on that network over ssh) or "forward"
(send the magic packet to the router's public address and UDP port, which
the router forwards into the network; the relay is asked as well). A
device may have a forwarded port of its own. These fields came with list
format 2; format 1 lists (older nodes, older files) are still read.
"""

import io
import json
import os
import shutil
import tempfile
import unittest

from helpers import NET_HOME, DEV_PC, NODE_MINI, NOW, entry, inventory, sample_inventory, wol
from test_sync import FakeNet

NET_FWD = dict(NET_HOME, wake="forward", forward="203.0.113.5:40009")
DEV_FWD = dict(DEV_PC, forward_port=40010)


def format_one(*entries):
    inv = inventory(*entries)
    inv["format"] = 1
    return inv


class FieldsTest(unittest.TestCase):
    """QA-1: the new fields pass the check and stay what they were through saving, sending and merging."""

    def roundtrip(self, inv):
        return wol.parse_inventory(wol.dump_inventory(wol.validate_inventory(inv, NOW)), NOW)

    def test_router_method_and_destination_and_device_port_are_kept(self):
        inv = self.roundtrip(inventory(entry("net", "home", NET_FWD, ts=NOW), entry("dev", "pc", DEV_FWD, ts=NOW)))
        self.assertEqual(inv["entries"]["net/home"]["data"], NET_FWD)
        self.assertEqual(inv["entries"]["dev/pc"]["data"], DEV_FWD)
        merged = wol.merge(wol.validate_inventory(sample_inventory(), NOW), inv)
        self.assertEqual(merged["entries"]["net/home"]["data"], NET_FWD)

    def test_the_current_method_is_the_default_and_is_not_written(self):
        for data in (dict(NET_HOME, wake="relay"), dict(NET_HOME, wake="relay", forward="203.0.113.5:9"),
                     dict(NET_HOME, forward="203.0.113.5:9")):
            kept = self.roundtrip(inventory(entry("net", "home", data)))["entries"]["net/home"]["data"]
            self.assertNotIn("wake", kept, data)
            self.assertEqual(kept.get("forward"), data.get("forward"), data)
            self.assertEqual(wol.wake_method(kept), "relay")
        self.assertEqual(wol.wake_method(NET_FWD), "forward")

    def test_the_broadcast_port_keeps_its_meaning(self):
        data = dict(NET_FWD, port=7)
        kept = self.roundtrip(inventory(entry("net", "home", data)))["entries"]["net/home"]["data"]
        self.assertEqual((kept["port"], kept["forward"]), (7, "203.0.113.5:40009"))

    def test_a_name_or_any_ipv4_address_is_a_destination(self):
        for dest in ("wol.example.net:9", "home-router.example.org:65535", "localhost:1", "192.0.2.1:9",
                     "127.0.0.1:40009"):
            kept = self.roundtrip(inventory(entry("net", "home", dict(NET_FWD, forward=dest))))
            self.assertEqual(kept["entries"]["net/home"]["data"]["forward"], dest)

    def test_a_destination_is_kept_in_one_spelling(self):
        # (the same destination must not differ between nodes: merging compares the content too)
        for given, kept in (("203.0.113.5:00009", "203.0.113.5:9"), ("wol.example.net:04009", "wol.example.net:4009"),
                            ("WOL.Example.NET:9", "wol.example.net:9")):            # (DNS names are not case-sensitive)
            data = self.roundtrip(inventory(entry("net", "home", dict(NET_FWD, forward=given))))["entries"]["net/home"]["data"]
            self.assertEqual(data["forward"], kept)

    def test_a_device_port_without_a_router_destination_is_kept_and_not_refused(self):
        kept = self.roundtrip(inventory(entry("net", "home", NET_HOME), entry("dev", "pc", DEV_FWD)))
        self.assertEqual(kept["entries"]["dev/pc"]["data"]["forward_port"], 40010)

    def test_what_is_written_is_format_2(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "inventory.json")
        wol.save_inventory_file(path, wol.validate_inventory(format_one(entry("net", "home", NET_HOME)), NOW))
        with open(path, "rb") as fh:
            self.assertEqual(json.loads(fh.read())["format"], 2)
        self.assertEqual(wol.FORMAT_VERSION, 2)
        self.assertEqual(wol.empty_inventory()["format"], 2)


class FormatOneTest(unittest.TestCase):
    """QA-2: format 1 is read wherever a list comes in, and written as format 2."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.path = os.path.join(self.tmp, "inventory.json")

    def write_raw(self, obj):
        with open(self.path, "w") as fh:
            json.dump(obj, fh)

    def test_a_format_1_file_is_read_and_saved_as_format_2(self):
        self.write_raw(format_one(entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC)))
        inv = wol.load_inventory_file(self.path, NOW)
        self.assertEqual(inv["format"], 2)
        self.assertEqual(inv["entries"]["dev/pc"]["data"], DEV_PC)
        wol.save_inventory_file(self.path, wol.set_entry(inv, "net", "home", NET_FWD, "laptop", NOW))
        with open(self.path) as fh:
            saved = json.load(fh)
        self.assertEqual((saved["format"], saved["entries"]["net/home"]["data"]), (2, NET_FWD))

    def test_a_format_1_push_is_merged(self):
        wol.save_inventory_file(self.path, wol.validate_inventory(sample_inventory(), NOW))
        body = json.dumps(format_one(entry("dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:11"), ts=NOW))).encode()
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 push"}, io.BytesIO(body), out, self.path, now=NOW)
        self.assertEqual(status, wol.EXIT_OK, out.getvalue())
        with open(self.path) as fh:
            saved = json.load(fh)
        self.assertEqual(saved["format"], 2)
        self.assertIn("dev/nas", saved["entries"])

    def test_a_format_1_pull_is_merged(self):
        net = FakeNet(self.tmp)
        net.write("laptop")
        net.down.add("win")
        net.evil["mini"] = json.dumps(format_one(entry("node", "mini", NODE_MINI, ts=NOW - 5000),
                                                 entry("dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:11"), ts=NOW))).encode()
        report = dict(wol.sync(net.paths["laptop"], me="laptop", transport=net.transport, budget=4.0, now=NOW))
        self.assertNotIn("rejected", report["mini"])
        self.assertNotIn("update wol", report["mini"])
        self.assertIn("dev/nas", net.load("laptop")["entries"])

    def test_an_older_node_that_refuses_format_2_is_a_sync_problem_line(self):
        net = FakeNet(self.tmp)
        for node in ("laptop", "mini"):
            net.write(node)
        net.write("laptop", entry("net", "home", NET_FWD, ts=NOW - 100))
        net.down.add("win")
        older = format_one(*[entry("node", n, d, ts=NOW - 5000) for n, d in (("mini", NODE_MINI),)])
        real = net.transport

        def older_mini(dest, request, stdin_bytes=b"", timeout=None):
            if net.by_dest(dest) != "mini":
                return real(dest, request, stdin_bytes, timeout)
            if request == "wol/1 pull":                                 # what wol 0.2.3 answers
                return 0, "OK inventory", json.dumps(older).encode(), ""
            return 4, "ERR version inventory format 2, this wol reads format 1; update wol on the older node", b"", ""
        report = wol.sync(net.paths["laptop"], me="laptop", transport=older_mini, budget=4.0, now=NOW)
        err = io.StringIO()
        wol._print_sync_problems(report, err)
        self.assertTrue(err.getvalue().startswith("sync: "), err.getvalue())         # (one line, problems joined by ";")
        self.assertIn("mini: version inventory format 2, this wol reads format 1; update wol on the older node",
                      err.getvalue())


class RefusedTest(unittest.TestCase):
    """ADV-1: values that do not fit are refused on every way in, and the local file stays as it was."""

    BAD_NET = [dict(NET_HOME, wake="forward"),                              # forward without a destination
               dict(NET_HOME, wake="Forward", forward="203.0.113.5:9"), dict(NET_HOME, wake="", forward="203.0.113.5:9"),
               dict(NET_HOME, wake=True, forward="203.0.113.5:9"), dict(NET_HOME, wake="both", forward="203.0.113.5:9")]
    BAD_DEST = ["", "203.0.113.5", "203.0.113.5:", ":9", "203.0.113.5:0", "203.0.113.5:65536", "203.0.113.5:9x",
                "203.0.113.5:+9", "203.0.113.5: 9", "203.0.113.5:9:9", "-oProxy:9", "host name:9", "host\n:9",
                "203.0.113.5:9\n", "\x1b[31m:9", "999.1.1.1:9", "1.2.3:9", "[2001:db8::1]:9", "höst:9", 9, None]
    BAD_PORT = [0, 65536, -1, True, "40010", 40010.0, None]

    def bad_inventories(self):
        for data in self.BAD_NET:
            yield inventory(entry("net", "home", data))
        for dest in self.BAD_DEST:                                         # whatever the method: a destination is checked
            for router in (NET_FWD, NET_HOME, dict(NET_HOME, wake="relay")):
                yield inventory(entry("net", "home", dict(router, forward=dest)))
        for port in self.BAD_PORT:
            yield inventory(entry("net", "home", NET_HOME), entry("dev", "pc", dict(DEV_PC, forward_port=port)))
        yield format_one(entry("net", "home", NET_FWD))                     # format 1 never had these fields
        yield format_one(entry("dev", "pc", DEV_FWD))
        yield format_one(entry("net", "home", dict(NET_HOME, forward="203.0.113.5:9")))

    def test_the_check_refuses_them(self):
        for inv in self.bad_inventories():
            with self.subTest(inv=json.dumps(inv["entries"])[:120]):
                with self.assertRaises(wol.InventoryError):
                    wol.validate_inventory(inv, NOW)

    def test_a_local_file_with_them_is_not_read(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "inventory.json")
        for inv in self.bad_inventories():
            with open(path, "w") as fh:
                json.dump(inv, fh)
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
