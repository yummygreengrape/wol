"""QA-6: sync — after one run on either node, both inventories are equal;
an unreachable node does not stretch the run beyond the budget; an invalid
inventory from a peer is not merged and the local file stays byte-for-byte.

Nodes talk through an in-process fake transport that calls wol.serve on the
peer's own inventory file, so pull/push go through the real code paths.
"""

import io
import json
import os
import shutil
import tempfile
import time
import unittest

from helpers import NET_HOME, DEV_PC, NODE_MINI, NODE_LAPTOP, NODE_WIN, NOW, entry, inventory, wol

NODES = {"mini": NODE_MINI, "laptop": NODE_LAPTOP, "win": NODE_WIN}


class FakeNet:
    def __init__(self, root):
        self.root, self.down, self.slow, self.evil = root, set(), {}, {}
        self.timeouts = []
        self.paths = {}
        for name in NODES:
            os.makedirs(os.path.join(root, name))
            self.paths[name] = os.path.join(root, name, "inventory.json")

    def by_dest(self, dest):
        return next(n for n, d in NODES.items() if d["ssh"] == dest)

    def transport(self, dest, request, stdin_bytes=b"", timeout=None):
        self.timeouts.append(timeout)
        node = self.by_dest(dest)
        if node in self.slow:
            time.sleep(self.slow[node])
            return 255, "", b"", "timed out"
        if node in self.down:
            return 255, "", b"", "ssh: connect to host port 22: Operation timed out"
        if node in self.evil:
            return 0, "OK inventory", self.evil[node], ""
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, io.BytesIO(stdin_bytes), out, self.paths[node], now=NOW)
        first, _, body = out.getvalue().partition(b"\n")
        return status, first.decode(), body, ""

    def write(self, node, *entries):
        base = [entry("node", n, d, ts=NOW - 5000) for n, d in NODES.items()]
        wol.save_inventory_file(self.paths[node], wol.validate_inventory(inventory(*(base + list(entries))), NOW))

    def load(self, node):
        return wol.load_inventory_file(self.paths[node], NOW)


class SyncTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.net = FakeNet(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def sync(self, node, budget=4.0):
        return wol.sync(self.net.paths[node], me=node, transport=self.net.transport, budget=budget, now=NOW)

    def test_one_run_makes_both_sides_equal(self):
        self.net.write("laptop", entry("net", "home", NET_HOME, ts=NOW - 100))
        self.net.write("mini", entry("dev", "pc", DEV_PC, ts=NOW - 100))
        self.net.write("win")
        report = dict(self.sync("laptop"))
        self.assertEqual(self.net.load("laptop"), self.net.load("mini"))
        self.assertEqual(self.net.load("laptop"), self.net.load("win"))
        self.assertIn("dev/pc", self.net.load("win")["entries"])
        self.assertIn("pushed", report.values())

    def test_delete_propagates_and_stays_deleted(self):
        self.net.write("laptop", entry("dev", "pc", DEV_PC, ts=NOW - 100))
        self.net.write("mini", entry("dev", "pc", DEV_PC, ts=NOW - 100))
        self.net.write("win", entry("dev", "pc", DEV_PC, ts=NOW - 100))
        gone = wol.delete_entry(self.net.load("mini"), "dev", "pc", by="mini", now=NOW - 50)
        wol.save_inventory_file(self.net.paths["mini"], gone)
        self.sync("mini")
        for node in NODES:
            self.assertEqual(wol.live(self.net.load(node), "dev"), {}, node)
        self.sync("laptop")        # an older copy never brings it back
        self.assertEqual(wol.live(self.net.load("laptop"), "dev"), {})

    def test_either_side_running_is_enough(self):
        self.net.write("laptop", entry("net", "home", NET_HOME, ts=NOW - 100))
        self.net.write("mini", entry("dev", "pc", DEV_PC, ts=NOW - 100))
        self.net.write("win")
        self.sync("mini")            # the other node runs this time
        self.assertEqual(self.net.load("laptop"), self.net.load("mini"))

    def test_unreachable_node_does_not_block_and_is_reported(self):
        self.net.write("laptop", entry("net", "home", NET_HOME, ts=NOW - 100))
        self.net.write("mini", entry("dev", "pc", DEV_PC, ts=NOW - 100))
        self.net.write("win")
        self.net.slow["win"] = 3.0
        start = time.monotonic()
        report = dict(self.sync("laptop", budget=1.0))
        elapsed = time.monotonic() - start
        self.assertLess(elapsed, 1.6, "sync took %.2fs with a 1s budget" % elapsed)
        self.assertIn("dev/pc", self.net.load("laptop")["entries"])     # reachable node still synced
        self.assertIn("no answer", report["win"])

    def test_down_node_is_reported_not_raised(self):
        self.net.write("laptop")
        self.net.write("mini")
        self.net.down.add("win")
        report = dict(self.sync("laptop"))
        self.assertIn("unreachable", report["win"])

    def test_invalid_inventory_from_peer_is_not_merged(self):
        self.net.write("laptop", entry("net", "home", NET_HOME, ts=NOW - 100))
        self.net.write("mini")
        self.net.down.add("win")
        with open(self.net.paths["laptop"], "rb") as fh:
            before = fh.read()
        bad = json.dumps(inventory(entry("node", "evil", dict(NODE_MINI, ssh="-oProxyCommand=x"), ts=NOW))).encode()
        for payload in [bad, b"{not json", b"\xff\xfe"]:
            self.net.evil["mini"] = payload
            report = dict(self.sync("laptop"))
            self.assertIn("rejected", report["mini"])
            with open(self.net.paths["laptop"], "rb") as fh:
                self.assertEqual(fh.read(), before)

    def test_other_format_version_says_update(self):
        self.net.write("laptop")
        self.net.down.add("win")
        other = inventory()
        other["format"] = wol.FORMAT_VERSION + 1
        self.net.evil["mini"] = json.dumps(other).encode()
        report = dict(self.sync("laptop"))
        self.assertIn("update wol", report["mini"])

    def test_busy_lock_skips_merge_without_error(self):
        self.net.write("laptop", entry("net", "home", NET_HOME, ts=NOW - 100))
        self.net.write("mini", entry("dev", "pc", DEV_PC, ts=NOW - 100))
        self.net.down.add("win")
        with open(self.net.paths["laptop"], "rb") as fh:
            before = fh.read()
        with wol.inventory_lock(self.net.paths["laptop"]):
            report = wol.sync(self.net.paths["laptop"], me="laptop", transport=self.net.transport,
                              budget=2.0, lock_wait=0.2, now=NOW)
        self.assertIn("merge skipped", dict(report)["local"])
        with open(self.net.paths["laptop"], "rb") as fh:
            self.assertEqual(fh.read(), before)

    def test_no_peers_is_a_no_op(self):
        path = os.path.join(self.tmp, "solo.json")
        wol.save_inventory_file(path, wol.validate_inventory(inventory(entry("node", "laptop", NODE_LAPTOP)), NOW))
        self.assertEqual(wol.sync(path, me="laptop", transport=self.net.transport, now=NOW), [])


class SyncReviewFindingsTest(unittest.TestCase):
    """DEV-5 review 1: a node that uses the whole pull time must not starve
    the pushes; each ssh call gets a timeout inside the budget; no sync
    without a node name."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.net = FakeNet(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_slow_node_does_not_starve_push_to_reachable_node(self):
        self.net.write("laptop", entry("net", "home", NET_HOME, ts=NOW - 100))
        self.net.write("mini", entry("dev", "pc", DEV_PC, ts=NOW - 100))
        self.net.write("win")
        self.net.slow["win"] = 3.0
        start = time.monotonic()
        report = dict(wol.sync(self.net.paths["laptop"], me="laptop", transport=self.net.transport, budget=1.0, now=NOW))
        self.assertLess(time.monotonic() - start, 1.6)
        self.assertEqual(report["mini"], "pushed")
        self.assertEqual(self.net.load("laptop"), self.net.load("mini"))

    def test_every_ssh_call_gets_a_timeout_within_the_budget(self):
        self.net.write("laptop", entry("net", "home", NET_HOME, ts=NOW - 100))
        self.net.write("mini", entry("dev", "pc", DEV_PC, ts=NOW - 100))
        self.net.write("win")
        wol.sync(self.net.paths["laptop"], me="laptop", transport=self.net.transport, budget=2.0, now=NOW)
        self.assertTrue(self.net.timeouts)
        for t in self.net.timeouts:
            self.assertIsNotNone(t)
            self.assertLessEqual(t, 2.0)
            self.assertGreater(t, 0)

    def test_no_node_name_means_no_sync(self):
        self.net.write("laptop", entry("net", "home", NET_HOME, ts=NOW - 100))
        report = wol.sync(self.net.paths["laptop"], me=None, transport=self.net.transport, budget=1.0, now=NOW)
        self.assertEqual(self.net.timeouts, [])
        self.assertIn("node name", dict(report)["local"])


if __name__ == "__main__":
    unittest.main()
