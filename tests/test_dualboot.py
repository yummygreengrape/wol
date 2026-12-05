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


# ---- the request and the switch (DEV-3) ------------------------------------------

from unittest import mock  # noqa: E402

from helpers import NET_OFFICE, NODE_MINI  # noqa: E402


class NoRead:
    """A standard input that must not be read."""
    def read(self, *a):
        raise AssertionError("boot read its standard input")
    readline = read

    def fileno(self):
        raise AssertionError("boot looked at its standard input")


class _Switches(unittest.TestCase):
    """The account's home (where the switches are) and the config folder are temporary folders."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.home = os.path.join(self.tmp, "home")
        os.makedirs(self.home)
        patches = [mock.patch.object(wol, "account_home", lambda: self.home),
                   mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": os.path.join(self.tmp, "config")})]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        os.makedirs(os.path.join(self.tmp, "config"))
        with open(os.path.join(self.tmp, "config", "node"), "w") as fh:
            fh.write("linux\n")                                           # this node is the Linux OS of the machine
        self.inv_path = os.path.join(self.tmp, "config", "inventory.json")
        self.save(inventory(entry("net", "home", NET_HOME), entry("net", "office", NET_OFFICE),
                            entry("dev", "win", DEV_WIN), entry("dev", "linux", DEV_LINUX),
                            entry("dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:11", boot="ubuntu")),
                            entry("dev", "away", dict(DEV_WIN, net="office")),
                            entry("dev", "plain", dict(DEV_PC, check="tcp:192.0.2.13:22")),
                            entry("node", "mini", NODE_MINI)))
        self.switched = []

    def save(self, inv):
        wol.save_inventory_file(self.inv_path, wol.validate_inventory(inv, NOW))

    def turn(self, which, on):
        path = wol.switch_path(which)
        if on:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            open(path, "w").close()
        elif os.path.exists(path):
            os.unlink(path)

    def switch(self, boot):
        self.switched.append(boot)
        return "next start: %s; restarting" % boot

    def serve(self, request, os_name="linux", switch=True):
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, NoRead(), out, self.inv_path, now=NOW, os_name=os_name,
                           boot_switch=self.switch if switch else None,
                           power=lambda *a: self.fail("ran the power program"),
                           query=lambda *a: self.fail("ran who"))
        return status, out.getvalue().decode()


class BootRequestTest(_Switches):
    """QA-5: serve's wol/1 boot."""

    def test_the_request_names_one_device(self):
        self.assertEqual(wol.parse_request("wol/1 boot win"), ("boot", "win"))
        self.assertEqual(wol.format_request("boot", "win"), "wol/1 boot win")
        for bad in ("wol/1 boot", "wol/1 boot ", "wol/1 boot win linux", "wol/1 boot -win", "wol/1 boot win;reboot",
                    "wol/1 boot ../win", "wol/1  boot win", "wol/1 boot win\n", "wol/1 Boot win"):
            with self.assertRaises(wol.RequestError, msg=bad):
                wol.parse_request(bad)

    def test_off_by_default_and_then_nothing_is_run_or_read(self):
        with open(self.inv_path, "w") as fh:
            fh.write("not a list")                                         # read, it would answer local-inventory
        status, out = self.serve("wol/1 boot win")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(out.startswith("ERR boot-off "), out)
        self.assertIn("wol setup boot on", out)
        self.assertEqual(self.switched, [])

    def test_on_it_starts_the_other_os(self):
        self.turn("boot", True)
        status, out = self.serve("wol/1 boot win")
        self.assertEqual((status, out), (wol.EXIT_OK, "OK next start: Windows Boot Manager; restarting\n"))
        self.assertEqual(self.switched, ["Windows Boot Manager"])

    def test_the_power_switch_is_not_the_boot_switch(self):
        self.turn("power", True)                                           # shutdown and reboot on, boot off
        self.assertTrue(self.serve("wol/1 boot win")[1].startswith("ERR boot-off"))
        self.turn("power", False)
        self.turn("boot", True)                                            # boot on, shutdown and reboot off
        for op in ("shutdown", "reboot"):
            self.assertTrue(self.serve("wol/1 %s" % op, os_name="windows")[1].startswith("ERR power-off"), op)
        self.assertEqual(self.switched, [])

    def test_a_macos_node_does_not_do_it(self):
        self.turn("boot", True)
        status, out = self.serve("wol/1 boot win", os_name="macos", switch=False)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(out.startswith("ERR unsupported "), out)

    def test_a_linux_node_still_does_not_shut_down_or_restart(self):
        self.turn("power", True)
        self.turn("boot", True)
        for op in ("shutdown", "reboot"):
            status, out = self.serve("wol/1 %s" % op)
            self.assertTrue(out.startswith("ERR unsupported"), out)


class BootRefusedRequestTest(_Switches):
    """ADV-2: what is not another OS of this machine is refused, and nothing is run."""

    def test_refused(self):
        self.turn("boot", True)
        for name, code in (("nope", "not-a-device"), ("plain", "no-boot-entry"), ("linux", "already"),
                           ("nas", "not-this-machine"),                    # another MAC
                           ("away", "not-this-machine")):                  # the same MAC behind another router
            status, out = self.serve("wol/1 boot %s" % name)
            self.assertNotEqual(status, wol.EXIT_OK, name)
            self.assertTrue(out.startswith("ERR %s " % code), (name, out))
        self.assertEqual(self.switched, [])

    def test_without_a_device_entry_of_its_own(self):
        self.turn("boot", True)
        for me in ("mini", "unknown"):
            with open(os.path.join(self.tmp, "config", "node"), "w") as fh:
                fh.write(me + "\n")
            status, out = self.serve("wol/1 boot win")
            self.assertTrue(out.startswith("ERR not-this-machine "), (me, out))
        os.unlink(os.path.join(self.tmp, "config", "node"))
        self.assertTrue(self.serve("wol/1 boot win")[1].startswith("ERR local-setup "))
        self.assertEqual(self.switched, [])

    def test_requests_that_are_not_well_formed(self):
        self.turn("boot", True)
        for request in ("wol/1 boot", "wol/1 boot win linux", "wol/1 boot -oProxyCommand=x", "wol/1 boot win; reboot",
                        "wol/1 boot " + "w" * 64, "wol/2 boot win"):
            status, out = self.serve(request)
            self.assertNotEqual(status, wol.EXIT_OK, request)
            self.assertTrue(out.startswith("ERR "), (request, out))
        self.assertEqual(self.switched, [])

    def test_an_entry_that_was_deleted(self):
        self.turn("boot", True)
        inv = wol.load_inventory_file(self.inv_path, NOW)
        wol.save_inventory_file(self.inv_path, wol.delete_entry(inv, "dev", "win", "mini", NOW))
        self.assertTrue(self.serve("wol/1 boot win")[1].startswith("ERR not-a-device "))
        self.assertEqual(self.switched, [])


class SetupBootTest(_Switches):
    """QA-5: wol setup boot on|off keeps its own switch."""

    def setup(self, *words, os_name="windows"):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wol, "this_os", lambda: os_name):
            status = wol.main(["setup", "boot"] + list(words), stdout=out, stderr=err)
        return status, out.getvalue(), err.getvalue()

    def test_on_and_off(self):
        self.assertIn("requests to restart into another OS: off", self.setup()[1])
        status, out, _ = self.setup("on")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("requests to restart into another OS: on", out)
        self.assertIn("without asking", out)
        self.assertIn("administrator", out)                               # (windows)
        self.assertTrue(wol.boot_enabled()[0])
        self.assertFalse(wol.power_enabled()[0])
        self.assertTrue(os.path.isfile(os.path.join(self.home, ".config", "wol", "boot")))
        self.assertIn("already on", self.setup("on")[1])
        self.assertEqual(self.setup("off")[0], wol.EXIT_OK)
        self.assertFalse(wol.boot_enabled()[0])
        self.assertIn("already", self.setup("off")[1])

    def test_power_on_leaves_boot_off(self):
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(wol.main(["setup", "power", "on"], stdout=out, stderr=err), wol.EXIT_OK)
        self.assertTrue(wol.power_enabled()[0])
        self.assertFalse(wol.boot_enabled()[0])

    def test_macos_says_it_has_no_effect(self):
        self.assertIn("no effect", self.setup("on", os_name="macos")[1])

    def test_bad_words(self):
        for words in (["maybe"], ["on", "off"]):
            status, _, err = self.setup(*words)
            self.assertEqual(status, wol.EXIT_USAGE, words)
            self.assertIn("usage: wol setup boot [on|off]", err)


if __name__ == "__main__":
    unittest.main()
