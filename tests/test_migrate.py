"""QA-9: the bash version's files become inventory entries; the old files are
left byte-for-byte; a device that was an ssh alias keeps waiting (check);
the relay alias becomes a destination any node can use."""

import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import NOW, wol

HOSTS = """# name            mac                 ip             send-to
pc                00:00:5e:00:53:10   192.0.2.20
nas               00:00:5e:00:53:20   192.0.2.30
"""
RELAY = "# ssh host on the target LAN that runs `wol` locally\nmini-alias\n"


def resolver(name):
    return {"pc": ("User", "198.51.100.20"), "mini-alias": ("user", "198.51.100.3")}.get(name)


class ImportTest(unittest.TestCase):
    def test_hosts_and_relay_become_entries(self):
        inv = wol.import_legacy(wol.empty_inventory(), HOSTS, RELAY, "home", "192.0.2.1", "00:00:5e:00:53:01",
                                by="laptop", resolve=resolver, now=NOW)
        inv = wol.validate_inventory(inv, NOW)
        self.assertEqual(wol.live(inv, "net")["home"],
                         {"gateway_ip": "192.0.2.1", "gateway_mac": "00:00:5e:00:53:01", "broadcast": "192.0.2.255"})
        self.assertEqual(wol.live(inv, "dev")["pc"], {"mac": "00:00:5e:00:53:10", "net": "home", "check": "tcp:198.51.100.20:22"})
        self.assertEqual(wol.live(inv, "dev")["nas"], {"mac": "00:00:5e:00:53:20", "net": "home"})       # not an alias: no wait
        self.assertEqual(wol.live(inv, "node")["mini-alias"],
                         {"ssh": "user@198.51.100.3", "net": "home", "accept": True, "os": "macos"})

    def test_send_to_column_sets_the_network_broadcast(self):
        inv = wol.import_legacy(wol.empty_inventory(), "pc 00:00:5e:00:53:10 192.0.2.20 192.0.2.127\n", "",
                                "home", "192.0.2.1", "00:00:5e:00:53:01", by="laptop", resolve=lambda n: None, now=NOW)
        self.assertEqual(wol.live(inv, "net")["home"]["broadcast"], "192.0.2.127")

    def test_several_networks_are_refused(self):
        hosts = "a 00:00:5e:00:53:10 192.0.2.20\nb 00:00:5e:00:53:11 198.51.100.20\n"
        with self.assertRaises(wol.InventoryError):
            wol.import_legacy(wol.empty_inventory(), hosts, "", "home", "192.0.2.1", "00:00:5e:00:53:01",
                              by="laptop", resolve=lambda n: None, now=NOW)

    def test_bad_lines_and_unknown_relay_are_refused(self):
        for hosts in ["pc 00:00:5e:00:53:10\n", "pc not-a-mac 192.0.2.20\n", "pc 00:00:5e:00:53:10 192.0.2.999\n"]:
            with self.assertRaises(wol.InventoryError):
                wol.import_legacy(wol.empty_inventory(), hosts, "", "home", "192.0.2.1", "00:00:5e:00:53:01",
                                  by="laptop", resolve=lambda n: None, now=NOW)
        with self.assertRaises(wol.InventoryError):
            wol.import_legacy(wol.empty_inventory(), "", "not-an-alias\n", "home", "192.0.2.1", "00:00:5e:00:53:01",
                              by="laptop", resolve=lambda n: None, now=NOW)

    def test_ssh_alias_target_reads_ssh_G(self):
        class P:
            def __init__(self, out):
                self.stdout = out
        alias = wol.ssh_alias_target("mini", runner=lambda argv: P(b"user me\nhostname 198.51.100.3\nport 22\n"))
        self.assertEqual(alias, ("me", "198.51.100.3"))
        self.assertIsNone(wol.ssh_alias_target("plain", runner=lambda argv: P(b"user me\nhostname plain\n")))
        seen = {}
        wol.ssh_alias_target("mini", runner=lambda argv: seen.setdefault("argv", argv) and P(b""))
        self.assertEqual(seen["argv"][-2:], ["--", "mini"])


class ImportCliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp})
        self.env.start()
        for name, text in (("hosts", HOSTS), ("relay", RELAY), ("node", "laptop\n")):
            with open(os.path.join(self.tmp, name), "w") as fh:
                fh.write(text)
        self.before = {}
        for name in ("hosts", "relay"):
            with open(os.path.join(self.tmp, name), "rb") as fh:
                self.before[name] = fh.read()

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        status = wol.admin_main(list(argv), out, err, resolve=resolver, now=NOW)
        return status, out.getvalue(), err.getvalue()

    def test_import_writes_inventory_and_leaves_old_files(self):
        status, out, err = self.run_cli("--import-legacy", "--net", "home", "--gateway", "192.0.2.1",
                                        "--gateway-mac", "00:00:5e:00:53:01")
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertIn("set dev pc", out)
        inv = wol.load_inventory_file(wol.inventory_path(), NOW)
        self.assertEqual(set(wol.live(inv, "dev")), {"pc", "nas"})
        for name, data in self.before.items():
            with open(os.path.join(self.tmp, name), "rb") as fh:
                self.assertEqual(fh.read(), data, name)

    def test_import_needs_a_node_name_and_valid_args(self):
        os.remove(os.path.join(self.tmp, "node"))
        status, _, err = self.run_cli("--import-legacy", "--net", "home", "--gateway", "192.0.2.1",
                                      "--gateway-mac", "00:00:5e:00:53:01")
        self.assertEqual(status, wol.EXIT_FAIL)                  # local configuration, not usage (AC-11)
        self.assertIn("no name", err)
        with open(os.path.join(self.tmp, "node"), "w") as fh:
            fh.write("laptop\n")
        for bad in (["--net", "home"], ["--net", "home", "--gateway", "x", "--gateway-mac", "00:00:5e:00:53:01"],
                    ["--net", "h;ome", "--gateway", "192.0.2.1", "--gateway-mac", "00:00:5e:00:53:01"]):
            status, _, _ = self.run_cli("--import-legacy", *bad)
            self.assertEqual(status, wol.EXIT_USAGE, bad)
        self.assertFalse(os.path.exists(wol.inventory_path()))


class MigrateReviewFindingsTest(unittest.TestCase):
    def test_broken_local_inventory_is_exit_3(self):
        tmp = tempfile.mkdtemp()
        try:
            with mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": tmp}):
                for name, text in (("hosts", HOSTS), ("node", "laptop\n"), ("inventory.json", "{broken")):
                    with open(os.path.join(tmp, name), "w") as fh:
                        fh.write(text)
                status = wol.admin_main(["--import-legacy", "--net", "home", "--gateway", "192.0.2.1",
                                         "--gateway-mac", "00:00:5e:00:53:01"], io.StringIO(), io.StringIO(),
                                        resolve=resolver, now=NOW)
            self.assertEqual(status, wol.EXIT_FAIL)
        finally:
            shutil.rmtree(tmp)

    def test_alias_resolution_timeout_is_reported_not_raised(self):
        import subprocess

        def slow(argv):
            raise subprocess.TimeoutExpired(argv, 10)
        with self.assertRaises(wol.InventoryError):
            wol.ssh_alias_target("mini", runner=slow)

    def test_alias_compare_ignores_case_and_rejects_port_or_proxy(self):
        class P:
            def __init__(self, out):
                self.stdout = out
        self.assertIsNone(wol.ssh_alias_target("PC", runner=lambda a: P(b"user me\nhostname pc\nport 22\n")))
        for extra in (b"port 2222\n", b"proxyjump bastion\n"):
            with self.assertRaises(wol.InventoryError):
                wol.ssh_alias_target("mini", runner=lambda a, e=extra: P(b"user me\nhostname 198.51.100.3\nport 22\n" + e if b"port" not in e else b"user me\nhostname 198.51.100.3\n" + e))


if __name__ == "__main__":
    unittest.main()
