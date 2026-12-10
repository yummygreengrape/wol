"""ADV-1: hostile inventories from another node are rejected and the local
inventory stays byte-for-byte unchanged."""

import json
import os
import shutil
import tempfile
import time
import unittest

from helpers import NOW, NODE_MINI, DEV_PC, NET_HOME, entry, inventory, sample_inventory, wol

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


class TrailingNewlineAndStrictnessTest(unittest.TestCase):
    """DEV-2 review findings: `$` in Python re also matches before a final newline."""

    def test_trailing_newline_everywhere_is_rejected(self):
        for value in ["pc\n", "pc\r\n"]:
            with self.subTest(name=value):
                with self.assertRaises(wol.InventoryError):
                    wol.check_name(value)
        for dest in ["user@host\n", "user\n@host", "host\n", "user@192.0.2.3\n"]:
            with self.subTest(dest=dest):
                with self.assertRaises(wol.InventoryError):
                    wol.check_ssh_dest(dest)
        with self.assertRaises(wol.InventoryError):
            wol.check_check("tcp:host\n:22")
        with self.assertRaises(wol.InventoryError):
            wol.normalize_mac("00:00:5e:00:53:10\n")
        e = entry("dev", "pc", DEV_PC, by="n1\n")
        with self.assertRaises(wol.InventoryError):
            wol.validate_inventory(inventory(e), NOW)
        bad_key = {"format": wol.FORMAT_VERSION, "entries": {"dev/pc\n": dict(entry("dev", "pc", DEV_PC), name="pc\n")}}
        with self.assertRaises(wol.InventoryError):
            wol.validate_inventory(bad_key, NOW)

    def test_format_must_be_the_integer(self):
        for fmt in [True, 1.0, "1"]:
            with self.subTest(fmt=fmt):
                inv = sample_inventory()
                inv["format"] = fmt
                with self.assertRaises(wol.FormatVersionError):
                    wol.validate_inventory(inv, NOW)

    def test_oversize_limit_is_one_mib(self):
        limit = 1024 * 1024                         # pinned here, not read from wol
        blob = json.dumps(sample_inventory()).encode()
        exact = blob[:-1] + b" " * (limit - len(blob)) + b"}"
        self.assertEqual(len(exact), limit)
        wol.parse_inventory(exact, NOW)
        with self.assertRaises(wol.InventoryError):
            wol.parse_inventory(exact[:-1] + b" }", NOW)

    def test_numeric_looking_host_must_be_valid_ipv4(self):
        for host in ["192.0.2.300", "1.2.3", "999.1.1.1"]:
            with self.subTest(host=host):
                with self.assertRaises(wol.InventoryError):
                    wol.check_host(host)
        self.assertEqual(wol.check_host("192.0.2.30"), "192.0.2.30")
        self.assertEqual(wol.check_host("host1.example.org"), "host1.example.org")

    def test_delete_entry_checks_kind(self):
        with self.assertRaises(wol.InventoryError):
            wol.delete_entry(sample_inventory(), "printer", "x", by="n1", now=NOW)

    def test_local_file_with_future_entry_still_loads(self):
        # This node's clock went back: its own saved file must not become unreadable.
        tmp = tempfile.mkdtemp()
        try:
            path = os.path.join(tmp, "inventory.json")
            inv = inventory(entry("dev", "pc", DEV_PC, ts=NOW + 3 * 24 * 3600 * 1000))
            with open(path, "wb") as fh:
                fh.write(json.dumps(inv).encode())
            self.assertIn("dev/pc", wol.load_inventory_file(path, NOW)["entries"])
            with self.assertRaises(wol.InventoryError):          # but received data is still checked
                wol.parse_inventory(json.dumps(inv).encode(), NOW)
        finally:
            shutil.rmtree(tmp)


class InventoryLockTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "inventory.json")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_second_holder_waits_then_times_out(self):
        with wol.inventory_lock(self.path, timeout=2.0):
            with self.assertRaises(wol.InventoryError):
                with wol.inventory_lock(self.path, timeout=0.3):
                    pass
        with wol.inventory_lock(self.path, timeout=0.3):     # released after the first holder
            pass

    def test_leftover_lock_file_is_not_a_lock(self):
        # A lock file left behind by a process that died (or by an older wol), old or new, holds nothing.
        lock = self.path + ".lock"
        for age in (3600, 0):
            with self.subTest(age=age):
                with open(lock, "w") as fh:
                    fh.write("12345 0\n")
                old = time.time() - age
                os.utime(lock, (old, old))
                with wol.inventory_lock(self.path, timeout=0.3):
                    pass

    def test_old_looking_lock_that_is_held_is_not_taken_over(self):
        # The age of the lock file says nothing about whether a process holds it: a holder whose lock file looks
        # older than a minute must still keep the others out (taking it over let two writers in at once).
        with wol.inventory_lock(self.path, timeout=0.3):
            old = time.time() - 3600
            os.utime(self.path + ".lock", (old, old))
            with self.assertRaises(wol.LockBusy):
                with wol.inventory_lock(self.path, timeout=0.3):
                    pass

    @unittest.skipIf(os.name == "nt", "symbolic links need extra rights on Windows")
    def test_symlink_at_the_lock_path_ends_within_the_timeout(self):
        # A dangling link: exclusive create said "exists", the age check followed the link and failed, and the
        # loop went round again without looking at the clock or sleeping - forever, at full CPU.
        import threading
        os.symlink(os.path.join(self.tmp, "nowhere"), self.path + ".lock")
        done = []

        def run():
            try:
                with wol.inventory_lock(self.path, timeout=0.3):
                    done.append("held")
            except (OSError, wol.InventoryError) as exc:
                done.append(type(exc).__name__)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(3.0)
        self.assertFalse(thread.is_alive(), "inventory_lock still running 3 s after a 0.3 s timeout")
        self.assertEqual(len(done), 1)
        self.assertNotEqual(done[0], "held")          # a link is not followed to a file elsewhere
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "nowhere")))

    def test_windows_lock_only_waits_when_the_byte_is_locked(self):
        # The msvcrt branch, run on any system with stand-ins: a locked byte (EACCES, the C runtime's answer for
        # LK_NBLCK) means "wait", any other error goes to the caller at once instead of turning into a wrong
        # "locked by another wol" after the timeout.
        import errno
        import sys
        import types
        from unittest import mock
        calls = []

        def make(error):
            fake = types.SimpleNamespace(LK_NBLCK=2, LK_UNLCK=0)

            def locking(fd, mode, nbytes):
                calls.append(mode)
                if mode == fake.LK_NBLCK and error is not None:
                    raise OSError(error, os.strerror(error))
            fake.locking = locking
            return fake
        for error, expected in ((errno.EACCES, wol.LockBusy), (errno.EBADF, OSError), (None, None)):
            with self.subTest(error=error):
                del calls[:]
                with mock.patch.dict(sys.modules, {"fcntl": None, "msvcrt": make(error)}):
                    if expected is None:
                        with wol.inventory_lock(self.path, timeout=0.2):
                            pass
                        self.assertEqual(calls, [2, 0])         # locked, then let go of before closing
                    else:
                        with self.assertRaises(expected) as cm:
                            with wol.inventory_lock(self.path, timeout=0.2):
                                pass
                        if expected is OSError:
                            self.assertNotIsInstance(cm.exception, wol.InventoryError)
                            self.assertEqual(calls, [2])        # no waiting for an error that will not go away

    def test_a_merge_larger_than_the_limit_is_not_saved(self):
        # Each list alone is under the limit, the two merged are not. Saving that made the node's own file one
        # that it refuses to read, and every later command on the node failed.
        from unittest import mock
        local = wol.validate_inventory(inventory(entry("net", "home", NET_HOME, ts=NOW)), NOW)
        wol.save_inventory_file(self.path, local)
        incoming = json.dumps(inventory(*[entry("dev", "pc%d" % i, DEV_PC, ts=NOW) for i in range(8)])).encode()
        with open(self.path, "rb") as fh:
            before = fh.read()
        limit = len(incoming) + 50
        self.assertLess(len(before), limit)
        with mock.patch.object(wol, "MAX_INVENTORY_BYTES", limit):
            with self.assertRaises(wol.InventoryError) as cm:
                wol.merge_into_file(self.path, incoming, NOW)
            self.assertIn("larger than", str(cm.exception))
            with open(self.path, "rb") as fh:
                self.assertEqual(fh.read(), before)
            wol.load_inventory_file(self.path, NOW)            # still readable
        self.assertEqual([n for n in os.listdir(self.tmp) if n.startswith(".inventory-")], [])

    def test_saved_inventory_is_on_the_drive_before_it_replaces_the_old_one(self):
        from unittest import mock
        events = []
        real_fsync, real_replace = os.fsync, os.replace

        def fsync(fd):
            events.append(("fsync", os.fstat(fd).st_size))
            real_fsync(fd)

        def replace(src, dst):
            events.append(("replace", os.path.basename(dst)))
            real_replace(src, dst)
        inv = wol.validate_inventory(sample_inventory(), NOW)
        with mock.patch.object(wol.os, "fsync", fsync), mock.patch.object(wol.os, "replace", replace):
            wol.save_inventory_file(self.path, inv)
        size = len(wol.dump_inventory(inv))
        self.assertEqual(events, [("fsync", size), ("replace", "inventory.json")])

    def test_concurrent_merges_keep_both_changes(self):
        import threading
        wol.save_inventory_file(self.path, wol.validate_inventory(inventory(), NOW))
        a = json.dumps(inventory(entry("net", "home", NET_HOME, ts=NOW))).encode()
        b = json.dumps(inventory(entry("dev", "pc", DEV_PC, ts=NOW))).encode()
        errors = []

        def run(raw):
            try:
                for _ in range(20):
                    wol.merge_into_file(self.path, raw, NOW)
            except Exception as exc:  # pragma: no cover - reported below
                errors.append(exc)
        threads = [threading.Thread(target=run, args=(x,)) for x in (a, b)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertEqual(set(wol.load_inventory_file(self.path, NOW)["entries"]), {"net/home", "dev/pc"})


if __name__ == "__main__":
    unittest.main()
