"""QA-1: per-entry merge — newer change time wins, then node name; tombstones
follow the same rule; merge is commutative, associative and idempotent."""

import random
import unittest

from helpers import NET_HOME, NET_OFFICE, DEV_PC, NOW, entry, inventory, wol


class MergeRuleTest(unittest.TestCase):
    def test_newer_change_wins(self):
        old = inventory(entry("net", "home", NET_HOME, ts=100))
        new = inventory(entry("net", "home", NET_OFFICE, ts=200))
        self.assertEqual(wol.merge(old, new)["entries"]["net/home"]["data"], NET_OFFICE)
        self.assertEqual(wol.merge(new, old)["entries"]["net/home"]["data"], NET_OFFICE)

    def test_same_time_node_name_decides(self):
        a = inventory(entry("net", "home", NET_HOME, ts=100, by="alpha"))
        b = inventory(entry("net", "home", NET_OFFICE, ts=100, by="beta"))
        self.assertEqual(wol.merge(a, b)["entries"]["net/home"]["by"], "beta")
        self.assertEqual(wol.merge(b, a)["entries"]["net/home"]["by"], "beta")

    def test_newer_delete_wins_over_older_live(self):
        live = inventory(entry("dev", "pc", DEV_PC, ts=100))
        gone = inventory(entry("dev", "pc", None, ts=150, deleted=True))
        self.assertTrue(wol.merge(live, gone)["entries"]["dev/pc"]["deleted"])
        self.assertTrue(wol.merge(gone, live)["entries"]["dev/pc"]["deleted"])
        self.assertEqual(wol.live(wol.merge(live, gone), "dev"), {})

    def test_newer_readd_wins_over_older_delete(self):
        gone = inventory(entry("dev", "pc", None, ts=150, deleted=True))
        back = inventory(entry("dev", "pc", DEV_PC, ts=200))
        self.assertFalse(wol.merge(gone, back)["entries"]["dev/pc"]["deleted"])

    def test_disjoint_entries_are_unioned(self):
        a = inventory(entry("net", "home", NET_HOME))
        b = inventory(entry("dev", "pc", DEV_PC))
        self.assertEqual(set(wol.merge(a, b)["entries"]), {"net/home", "dev/pc"})

    def test_local_edit_beats_older_even_with_slow_clock(self):
        inv = inventory(entry("net", "home", NET_HOME, ts=NOW + 5000, by="fast-clock"))
        edited = wol.set_entry(inv, "net", "home", NET_OFFICE, by="slow", now=NOW)
        self.assertGreater(edited["entries"]["net/home"]["ts"], NOW + 5000)
        self.assertEqual(wol.merge(inv, edited)["entries"]["net/home"]["data"], NET_OFFICE)

    def test_delete_entry_makes_tombstone(self):
        inv = inventory(entry("dev", "pc", DEV_PC, ts=100))
        after = wol.delete_entry(inv, "dev", "pc", by="n1", now=NOW)
        e = after["entries"]["dev/pc"]
        self.assertTrue(e["deleted"])
        self.assertEqual(e["data"], {})
        self.assertEqual(e["ts"], NOW)


class MergeAlgebraTest(unittest.TestCase):
    """Fixed-seed random inventories, 200 pairs/triples."""

    NAMES = ["a", "b", "c", "d"]
    NODES = ["n1", "n2", "n3"]
    DATAS = [NET_HOME, NET_OFFICE]

    def _random_inventory(self, rng):
        entries = []
        for name in self.NAMES:
            if rng.random() < 0.3:
                continue
            ts = rng.randint(1, 20)
            by = rng.choice(self.NODES)
            if rng.random() < 0.25:
                entries.append(entry("net", name, None, ts=ts, by=by, deleted=True))
            else:
                entries.append(entry("net", name, rng.choice(self.DATAS), ts=ts, by=by))
        return inventory(*entries)

    def test_commutative_associative_idempotent(self):
        rng = random.Random(20260928)
        for _ in range(200):
            a, b, c = (self._random_inventory(rng) for _ in range(3))
            self.assertEqual(wol.merge(a, b), wol.merge(b, a))
            self.assertEqual(wol.merge(wol.merge(a, b), c), wol.merge(a, wol.merge(b, c)))
            self.assertEqual(wol.merge(a, a), a)
            ab = wol.merge(a, b)
            self.assertEqual(wol.merge(ab, b), ab)


if __name__ == "__main__":
    unittest.main()
