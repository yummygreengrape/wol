"""A machine with more than one OS: one device entry per OS (the same MAC),
each with the UEFI boot entry of its OS ("boot", list format 3). `wol <one>`
starts the machine in that OS, asking the other OS to restart into it.
"""

import contextlib
import contextlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest
from xml.etree import ElementTree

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

    def test_a_literal_dash_and_leading_backslashes_roundtrip(self):
        for label in ("-", r"\-", r"\EFI\boot.efi", r"\\label"):
            with self.subTest(label=label):
                inv = wol.set_entry(self.inv(), "dev", "linux", dict(DEV_LINUX, boot=label), "mini", NOW)
                edited = wol.parse_table(wol.render_table(inv))
                self.assertEqual(edited[("dev", "linux")]["boot"], label)
                self.assertEqual(wol.table_changes(inv, edited), [])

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

    def test_shutdown_and_reboot_of_a_linux_node_do_not_go_through_the_boot_switch(self):
        self.turn("power", True)
        self.turn("boot", True)
        for op in ("shutdown", "reboot"):
            ran, out = [], io.BytesIO()
            status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 %s" % op}, io.BytesIO(b""), out, self.inv_path, now=NOW,
                               os_name="linux", boot_switch=self.switch, power=lambda *a: self.fail("the Windows runner"),
                               sudo=lambda argv, env: ran.append(argv) or (0, b""))
            self.assertEqual((status, out.getvalue().decode()), (wol.EXIT_OK, "OK %s in 1 minute\n" % op))
            self.assertEqual(ran, [["/usr/bin/sudo", "-n", "/usr/sbin/shutdown", "-h" if op == "shutdown" else "-r", "+1"]])
        self.assertEqual(self.switched, [])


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
        self.assertIn("one minute after asking (wol asks the person who sends it first)", out)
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
        with mock.patch.object(wol, "this_os", lambda: "windows"):              # (macOS, Linux: the sudo rule as well)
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

    def test_something_in_the_way(self):
        os.makedirs(wol.switch_path("boot"))
        status, _, err = self.setup("on")
        self.assertNotEqual(status, wol.EXIT_OK)
        self.assertIn("requests to restart into another OS stay off", err)
        self.assertFalse(wol.boot_enabled()[0])



EFI_LIST = ("BootCurrent: 0002\n"
            "Timeout: 1 seconds\n"
            "BootOrder: 0002,0000,0001\n"
            "Boot0000* Windows Boot Manager\tHD(1,GPT,00000000-0000-0000-0000-000000000000,0x800,0x82000)/\\EFI\\x.efi\n"
            "Boot0001* UEFI: USB stick\tPciRoot(0x0)/Pci(0x14,0x0)\n"
            "Boot0002* Fedora\tHD(1,GPT,00000000-0000-0000-0000-000000000000,0x800,0x82000)/\\EFI\\y.efi\n")


class FakeLinux:
    """Stands in for run_query (efibootmgr, sudo -k -n -l, sudo -n ...) and run_power (sudo -n shutdown -r +1)."""

    def __init__(self, listing=EFI_LIST, list_status=0, set_status=0, clear_status=0, reboot_status=0,
                 set_err=b"sudo: a password is required\n", rules=None, rules_status=0):
        self.listing, self.list_status, self.set_err = listing, list_status, set_err
        self.rules = SUDO_RULES if rules is None else rules
        self.rules_status = rules_status
        self.set_status, self.clear_status, self.reboot_status = set_status, clear_status, reboot_status
        self.ran = []

    def query(self, argv, env):
        self.ran.append(list(argv))
        assert env == wol.POSIX_PROGRAM_ENV, env
        if argv == ["/usr/bin/efibootmgr"]:
            return self.list_status, self.listing.encode(), b""
        if argv == SUDO_L:
            return self.rules_status, self.rules.encode(), b""
        assert argv[:2] == ["/usr/bin/sudo", "-n"], argv
        if argv[2:5] == ["/usr/bin/efibootmgr", "-q", "-n"]:
            if isinstance(self.set_status, Exception):
                raise self.set_status
            return self.set_status, b"", self.set_err if self.set_status else b""
        if argv[2:] == ["/usr/bin/efibootmgr", "-q", "-N"]:
            if isinstance(self.clear_status, Exception):
                raise self.clear_status
            return self.clear_status, b"", b""
        raise AssertionError("ran %r" % argv)

    def power(self, argv, env):
        self.ran.append(list(argv))
        assert argv == SCHEDULE, argv
        if isinstance(self.reboot_status, wol.RequestError):
            raise self.reboot_status
        return self.reboot_status

    def boot(self, name="Windows Boot Manager"):
        with mock.patch.object(wol, "_linux_boot_lock", contextlib.nullcontext), \
                mock.patch.object(wol, "boot_mode", lambda: "next"):
            return wol.linux_boot_next(name, query=self.query, power=self.power, user="someone")


SET_0000 = ["/usr/bin/sudo", "-n", "/usr/bin/efibootmgr", "-q", "-n", "0000"]
CLEAR = ["/usr/bin/sudo", "-n", "/usr/bin/efibootmgr", "-q", "-N"]
REBOOT = ["/usr/bin/sudo", "-n", "/usr/bin/systemctl", "reboot"]
SCHEDULE = ["/usr/bin/sudo", "-n", "/usr/sbin/shutdown", "-r", "+1"]
SUDO_L = ["/usr/bin/sudo", "-k", "-n", "-l"]
# What sudo -k -n -l lists with the lines of wol setup boot (Fedora's form, 2026-12-11; one entry per line).
SUDO_RULES = ("User someone may run the following commands on host:\n"
              "    (root) NOPASSWD: /usr/bin/efibootmgr -q -n 0000\n    (root) NOPASSWD: /usr/bin/efibootmgr -q -N\n"
              "    (root) NOPASSWD: /usr/bin/systemctl reboot\n    (root) NOPASSWD: /usr/sbin/shutdown -r +1\n"
              "    (root) NOPASSWD: /usr/sbin/shutdown -c\n")


class LinuxBootTest(unittest.TestCase):
    """QA-6: the Linux node sets the next start and restarts, through sudo -n only."""

    def test_sets_the_one_entry_and_restarts(self):
        fake = FakeLinux()
        self.assertEqual(fake.boot(), "next start: Windows Boot Manager (Boot0000); restarting in 1 minute")
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"], SUDO_L, SET_0000, SCHEDULE])

    def test_without_the_sudoers_line_nothing_changes_and_the_lines_are_shown(self):
        fake = FakeLinux(set_status=1)
        with self.assertRaises(wol.RequestError) as cm:
            fake.boot()
        self.assertEqual(cm.exception.code, "boot-not-allowed")
        text = str(cm.exception)
        for line in ("someone ALL=(root) NOPASSWD: /usr/bin/efibootmgr -q -n 0000",
                     "someone ALL=(root) NOPASSWD: /usr/bin/efibootmgr -q -N",
                     "someone ALL=(root) NOPASSWD: /usr/bin/systemctl reboot",
                     "someone ALL=(root) NOPASSWD: /usr/sbin/shutdown -r +1",
                     "someone ALL=(root) NOPASSWD: /usr/sbin/shutdown -c"):
            self.assertIn(line, text)
        self.assertNotIn("*", text.split("visudo", 1)[1])                  # no wildcard in the lines
        self.assertIn("Nothing was changed", text)
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"], SUDO_L, SET_0000])     # no restart

    def test_without_the_lines_for_the_minute_nothing_is_set(self):
        # The rule of wol 0.5 setup power lets the restart in a minute through, not its cancel; old boot lines neither.
        old_power = "    (root) NOPASSWD: /usr/sbin/shutdown -h +1, /usr/sbin/shutdown -r +1\n"
        for rules, status, missing in ((SUDO_RULES.split("    (root) NOPASSWD: /usr/sbin/shutdown -r")[0], 0,
                                        "/usr/sbin/shutdown -r +1 and /usr/sbin/shutdown -c"),
                                       (SUDO_RULES.split("    (root) NOPASSWD: /usr/sbin/shutdown -r")[0] + old_power, 0,
                                        "list /usr/sbin/shutdown -c for"),
                                       ("sudo: a password is required\n", 1, "-r +1 and")):
            fake = FakeLinux(rules=rules, rules_status=status)
            with self.assertRaises(wol.RequestError) as cm:
                fake.boot()
            self.assertEqual(cm.exception.code, "boot-not-allowed")
            self.assertIn(missing, str(cm.exception))
            self.assertIn("Nothing was changed", str(cm.exception))
            self.assertIn("someone ALL=(root) NOPASSWD: /usr/sbin/shutdown -c", str(cm.exception))
            self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"], SUDO_L])   # nothing set, nothing scheduled

    def test_a_long_entry_wrapped_by_sudo_is_read_whole(self):
        wrapped = ("User someone may run the following commands on host:\n    (root) NOPASSWD: /usr/bin/efibootmgr -q -N,\n"
                   "        /usr/sbin/shutdown -r +1, /usr/sbin/shutdown\n        -c\n")
        self.assertEqual(wol.sudo_nopasswd(wrapped), {"/usr/bin/efibootmgr -q -N", "/usr/sbin/shutdown -r +1",
                                                      "/usr/sbin/shutdown -c"})
        self.assertEqual(wol.sudo_nopasswd("    (ALL) ALL\n    (root) PASSWD: /usr/sbin/shutdown -c\n"), set())
        self.assertNotIn("/usr/sbin/shutdown -c", wol.sudo_nopasswd("    (root) NOPASSWD: /usr/sbin/shutdown -cX\n"))

    def test_efibootmgr_itself_fails(self):
        fake = FakeLinux(set_status=5, set_err=b"Could not set BootNext: Input/output error\n")
        with self.assertRaises(wol.RequestError) as cm:
            fake.boot()
        self.assertEqual(cm.exception.code, "boot-failed")
        self.assertIn("exited 5: Could not set BootNext", str(cm.exception))
        self.assertNotIn("visudo", str(cm.exception))
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"], SUDO_L, SET_0000])     # no restart

    def test_setting_it_does_not_end(self):
        for clear, said in ((0, "was cleared"), (1, "may be set to Windows Boot Manager")):
            fake = FakeLinux(set_status=wol.RequestError("query-failed", "sudo did not answer within 5s", wol.EXIT_FAIL),
                             clear_status=clear)
            with self.assertRaises(wol.RequestError) as cm:
                fake.boot()
            self.assertEqual(cm.exception.code, "boot-failed")
            self.assertIn(said, str(cm.exception))
            self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"], SUDO_L, SET_0000, CLEAR])   # no restart

    def test_a_failed_restart_clears_the_next_start(self):
        fake = FakeLinux(reboot_status=1)
        with self.assertRaises(wol.RequestError) as cm:
            fake.boot()
        self.assertEqual(cm.exception.code, "power-failed")
        self.assertIn("set back", str(cm.exception))
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"], SUDO_L, SET_0000, SCHEDULE, CLEAR])

    def test_a_restart_program_that_cannot_start_clears_the_next_start(self):
        error = wol.RequestError("power-failed", "cannot run sudo (OSError)", wol.EXIT_FAIL)
        fake = FakeLinux(reboot_status=error)
        with self.assertRaisesRegex(wol.RequestError, "the next start was set back"):
            fake.boot()
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"], SUDO_L, SET_0000, SCHEDULE, CLEAR])

    def test_an_existing_next_start_is_left_in_place(self):
        fake = FakeLinux(listing="BootNext: 0002\nBoot0000* Windows Boot Manager\tHD()\n")
        with self.assertRaisesRegex(wol.RequestError, "already has a next start set"):
            fake.boot()
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"]])

    def test_truncated_listing_cannot_establish_a_unique_match(self):
        listing = "Boot0000* Windows Boot Manager\tHD()\n".ljust(wol.QUERY_OUTPUT_LIMIT, "\n")
        fake = FakeLinux(listing=listing)
        with self.assertRaisesRegex(wol.RequestError, "too long to check all entries"):
            fake.boot()
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"]])

    def test_a_clear_that_fails_too_is_said(self):
        for clear in (1, wol.RequestError("query-failed", "cannot run sudo (OSError)", wol.EXIT_FAIL)):
            fake = FakeLinux(reboot_status=1, clear_status=clear)
            with self.assertRaises(wol.RequestError) as cm:
                fake.boot()
            self.assertIn("still set to Windows Boot Manager", str(cm.exception))

    def test_a_restart_that_does_not_end_leaves_the_next_start(self):
        fake = FakeLinux(reboot_status=None)
        with self.assertRaises(wol.RequestError) as cm:
            fake.boot()
        self.assertEqual(cm.exception.code, "power-unknown")
        self.assertNotIn(CLEAR, fake.ran)

    def test_without_uefi(self):
        fake = FakeLinux(listing="", list_status=2)
        with self.assertRaises(wol.RequestError) as cm:
            fake.boot()
        self.assertEqual(cm.exception.code, "query-failed")
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"]])

    def test_through_serve(self):
        """serve on a Linux node takes linux_boot_next, and never reads standard input."""
        fake = FakeLinux()
        with mock.patch.object(wol, "run_query", fake.query), mock.patch.object(wol, "run_power", fake.power), \
                mock.patch.object(wol, "account_user", lambda: "someone"), \
                mock.patch.object(wol, "_linux_boot_lock", contextlib.nullcontext):
            sw = _Switches("run")
            sw.setUp()
            try:
                sw.turn("boot", True)
                status, out = sw.serve("wol/1 boot win", switch=False)
            finally:
                sw.doCleanups()
        self.assertEqual((status, out), (wol.EXIT_OK, "OK next start: Windows Boot Manager (Boot0000); restarting in 1 "
                                                      "minute\n"))
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"], SUDO_L, SET_0000, SCHEDULE])


class LinuxCancelAndNowTest(unittest.TestCase):
    """0.6: a cancel clears the next start only when wol's; boot-now only while it is set and a restart scheduled."""

    def scheduled(self, text):
        path = os.path.join(tempfile.mkdtemp(), "scheduled")
        self.addCleanup(shutil.rmtree, os.path.dirname(path))
        if text is not None:
            with open(path, "w") as fh:
                fh.write(text)
        return path

    def test_the_next_start_is_cleared_only_when_it_is_another_os_of_this_machine(self):
        for next_start, cleared in (("0000", True), ("0001", False), (None, False)):
            listing = ("BootNext: %s\n" % next_start if next_start else "") + EFI_LIST
            fake = FakeLinux(listing=listing)
            said = wol._linux_clear_if_ours({"Windows Boot Manager": "win"}, fake.query)
            self.assertEqual(CLEAR in fake.ran, cleared, next_start)
            self.assertEqual(said, "; the next start (Windows Boot Manager) was cleared" if cleared else "")
        fake = FakeLinux(listing="BootNext: 0000\n" + EFI_LIST, clear_status=1)
        self.assertIn("still set to Windows Boot Manager", wol._linux_clear_if_ours({"Windows Boot Manager": "w"},
                                                                                       fake.query))

    def test_boot_now(self):
        for next_start, text, code in (("0000", "MODE=reboot\n", None), ("0000", "USEC=1\n", None),
                                       ("0002", "MODE=reboot\n", "boot-not-pending"),   # set to another entry
                                       (None, "MODE=reboot\n", "boot-not-pending"),     # cleared meanwhile
                                       ("0000", None, "nothing-pending"),                # the restart was cancelled
                                       ("0000", "MODE=poweroff\n", "nothing-pending")):
            fake = FakeLinux(listing=("BootNext: %s\n" % next_start if next_start else "") + EFI_LIST)
            restarted = []
            power = lambda argv, env: restarted.append(argv) or 0
            with self.subTest(next_start=next_start, text=text):
                if code is None:
                    self.assertEqual(wol._linux_boot_now_locked("Windows Boot Manager", fake.query, power,
                                                                self.scheduled(text)),
                                     "restarting into Windows Boot Manager now")
                    self.assertEqual(restarted, [REBOOT])
                else:
                    with self.assertRaises(wol.RequestError) as cm:
                        wol._linux_boot_now_locked("Windows Boot Manager", fake.query, power, self.scheduled(text))
                    self.assertEqual(cm.exception.code, code)
                    self.assertEqual(restarted, [])


class HeldBootTest(_Switches):
    """wol/1 boot <device> hold: the answer, then one line on the same connection (0.6)."""

    def serve_held(self, body, clear=None):
        out, ran = io.BytesIO(), []
        status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 boot %s hold" % "win"}, io.BytesIO(body), out, self.inv_path,
                           now=NOW, os_name="linux", boot_switch=self.switch,
                           sudo=lambda argv, env: ran.append(argv) or (0, b""),
                           clear_next=clear or (lambda os_name, load_inv, me: ""))
        return status, out.getvalue().decode().splitlines(), ran

    def test_the_end_of_the_connection_leaves_the_restart_as_it_is(self):
        self.turn("boot", True)
        status, lines, ran = self.serve_held(b"")
        self.assertEqual((status, lines, ran), (wol.EXIT_OK, ["OK next start: %s; restarting" % DEV_WIN["boot"]], []))
        self.assertEqual(self.switched, [DEV_WIN["boot"]])

    def test_cancel_on_the_held_connection(self):
        self.turn("boot", True)
        with mock.patch.object(wol, "SYSTEMD_SCHEDULED", os.path.join(self.tmp, "scheduled")):
            with open(os.path.join(self.tmp, "scheduled"), "w") as fh:
                fh.write("MODE=reboot\n")
            status, lines, ran = self.serve_held(b"cancel\n", lambda os_name, load_inv, me: "; the next start was cleared")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(lines[1], "OK cancelled the scheduled shutdown or restart; the next start was cleared")
        self.assertEqual(ran, [["/usr/bin/sudo", "-n", "/usr/sbin/shutdown", "-c"]])


class CancelThroughServeTest(_Switches):
    """wol/1 cancel on a Linux node: the switch for either is enough, the next start is looked at with boot on."""

    def cancel(self):
        out = io.BytesIO()
        ran = []
        status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 cancel"}, NoRead(), out, self.inv_path, now=NOW,
                           os_name="linux", sudo=lambda argv, env: ran.append(argv) or (0, b""),
                           clear_next=lambda os_name, load_inv, me: "; the next start (%s) was cleared"
                           % sorted(wol.other_boot_names(load_inv, me))[0])
        return status, out.getvalue().decode(), ran

    def test_cancel(self):
        status, out, ran = self.cancel()                                     # both off: nothing is run
        self.assertTrue(out.startswith("ERR power-off"), out)
        self.assertEqual(ran, [])
        self.turn("boot", True)
        with mock.patch.object(wol, "SYSTEMD_SCHEDULED", os.path.join(self.tmp, "none")):
            status, out, ran = self.cancel()
        self.assertEqual((status, out), (wol.EXIT_OK, "OK nothing was scheduled; the next start (%s) was cleared\n"
                                         % DEV_WIN["boot"]))
        self.assertEqual(ran, [["/usr/bin/sudo", "-n", "/usr/sbin/shutdown", "-c"]])


@unittest.skipUnless(os.name == "posix", "the Linux lock uses flock")
class LinuxBootLockTest(unittest.TestCase):
    def test_the_lock_excludes_a_second_request_and_is_released(self):
        with tempfile.TemporaryDirectory() as firmware:
            with wol._linux_boot_lock(firmware):
                with self.assertRaisesRegex(wol.RequestError, "another wol request"):
                    with wol._linux_boot_lock(firmware):
                        self.fail("entered while another request held the lock")
            with wol._linux_boot_lock(firmware):
                pass


BCD_ID = "{12345678-1234-1234-1234-123456789abc}"
BCD_LIST = """Firmware Boot Manager
---------------------
identifier              {fwbootmgr}
displayorder            {bootmgr}
                        %s

Windows Boot Manager
--------------------
identifier              {bootmgr}
device                  partition=\\Device\\HarddiskVolume1
path                    \\EFI\\Microsoft\\Boot\\bootmgfw.efi
description             Windows Boot Manager

Firmware Application (101fffff)
-------------------------------
identifier              %s
device                  partition=\\Device\\HarddiskVolume5
path                    \\EFI\\fedora\\shimx64.efi
description             Fedora
""" % (BCD_ID, BCD_ID)


BCD_PENDING = BCD_LIST.replace("\n\nWindows Boot Manager",                          # a next start is set
                                "\nbootsequence            %s\n\nWindows Boot Manager" % BCD_ID, 1)


def localized_bcd(fields):
    return "\r\n".join(fields.get(line[:24].rstrip(), line[:24].rstrip()).ljust(24) + line[24:]
                       if len(line) > 24 and line[23] == " " and line[0] != " " else line
                       for line in BCD_LIST.split("\n"))


class WindowsBootTest(_Switches):
    """QA-7 and ADV-3 through the normal serve dispatch, with fake programs."""

    def setUp(self):
        super().setUp()
        with open(os.path.join(self.tmp, "config", "node"), "w") as fh:
            fh.write("win\n")
        self.turn("boot", True)
        self.win_values = (r"X:\Windows\System32", r"X:\Windows", "example")
        self.bcdedit = self.win_values[0] + r"\bcdedit.exe"
        self.enum = [self.bcdedit, "/enum", "firmware"]
        self.select = [self.bcdedit, "/set", "{fwbootmgr}", "bootsequence", BCD_ID]
        self.clear = [self.bcdedit, "/deletevalue", "{fwbootmgr}", "bootsequence"]
        self.restart = [self.win_values[0] + r"\shutdown.exe", "/r", "/t", "60", "/c",
                        "wol: reboot asked for by a wol node"]
        self.ran = []
        self.env = {"SystemRoot": self.win_values[1], "windir": self.win_values[1],
                    "PATH": self.win_values[0], "COMPUTERNAME": self.win_values[2]}

    def boot(self, listing=BCD_LIST, enum=0, select=0, reboot=0, clear=0, target="linux", encoding="latin-1"):
        self.ran.clear()

        def record(argv, env):
            self.assertEqual(env, self.env)
            self.ran.append(argv)

        def query(argv, env):
            record(argv, env)
            code, out = {tuple(self.enum): (enum, listing if isinstance(listing, bytes) else listing.encode("latin-1")),
                         tuple(self.select): (select, b""), tuple(self.clear): (clear, b"")}[tuple(argv)]
            if isinstance(code, wol.RequestError):
                raise code
            return code, out, b"\xe9chec\r\n" if code else b""

        def power(argv, env):
            record(argv, env)
            self.assertEqual(argv, self.restart)
            if isinstance(reboot, wol.RequestError):
                raise reboot
            return reboot

        windows_boot = wol.windows_boot_next
        with mock.patch.object(wol, "_win_values", lambda: self.win_values), \
                mock.patch.object(wol, "_windows_boot_lock", contextlib.nullcontext), \
                mock.patch.object(wol, "windows_boot_next", lambda boot: windows_boot(boot, encoding)), \
                mock.patch.object(wol, "run_query", query), mock.patch.object(wol, "run_power", power):
            return self.serve("wol/1 boot " + target, os_name="windows", switch=False)

    def firmware(self, listing):
        def query(argv, env):
            self.assertEqual(env, self.env)
            self.ran.append(argv)
            if argv == self.enum:
                return 0, listing.encode("latin-1"), b""
            if argv == self.clear:
                return 0, b"", b""
            raise AssertionError(argv)
        return query

    def test_a_cancel_clears_the_next_start_only_when_it_is_another_os_of_this_machine(self):
        for listing, names, cleared in ((BCD_PENDING, {"Fedora": "linux"}, True), (BCD_LIST, {"Fedora": "linux"}, False),
                                        (BCD_PENDING, {"Other": "x"}, False)):
            self.ran.clear()
            with mock.patch.object(wol, "_win_values", lambda: self.win_values), \
                    mock.patch.object(wol, "run_query", self.firmware(listing)):
                said = wol._windows_clear_if_ours(names, "latin-1")
            self.assertEqual(self.clear in self.ran, cleared)
            self.assertEqual(said, "; the next start (Fedora) was cleared" if cleared else "")

    def test_boot_now_only_while_it_is_set_and_scheduled(self):
        program = self.win_values[0] + r"\shutdown.exe"
        for listing, answers, code in ((BCD_PENDING, [0, 0], None), (BCD_LIST, [], "boot-not-pending"),
                                       (BCD_PENDING, [1116], "nothing-pending")):
            self.ran.clear()
            powered = []

            def power(argv, env, answers=answers):
                powered.append(argv[:4])
                return answers.pop(0)
            with mock.patch.object(wol, "_win_values", lambda: self.win_values), \
                    mock.patch.object(wol, "run_query", self.firmware(listing)):
                if code is None:
                    self.assertEqual(wol._windows_boot_now_locked("Fedora", power, None, "latin-1"),
                                     "restarting into Fedora now")
                    self.assertEqual(powered, [[program, "/a"], [program, "/r", "/t", "0"]])
                else:
                    with self.assertRaises(wol.RequestError) as cm:
                        wol._windows_boot_now_locked("Fedora", power, None, "latin-1")
                    self.assertEqual(cm.exception.code, code)
                    self.assertEqual(powered, [] if code == "boot-not-pending" else [[program, "/a"]])

    def test_selects_one_entry_then_restarts(self):
        translated = {"identifier": "identifiant", "description": "nom affich\xe9", "device": "p\xe9riph\xe9rique"}
        localized = localized_bcd(translated).replace("Firmware Application", "Application du micrologiciel")
        for listing in (BCD_LIST, localized):
            with self.subTest(listing=listing):
                status, out = self.boot(listing)
                self.assertEqual((status, out), (wol.EXIT_OK, "OK next start: Fedora (%s); restarting in 1 minute\n" % BCD_ID))
                self.assertEqual(self.ran, [self.enum, self.select, self.restart])

    def test_multibyte_field_labels_preserve_the_name_and_leading_space(self):
        listing = localized_bcd({"identifier": "識別子", "description": "説明", "path": "パス", "device": "デバイス"})
        self.assertEqual(self.boot(listing.encode("cp932"), encoding="cp932")[0], wol.EXIT_OK)
        self.assertEqual(self.ran, [self.enum, self.select, self.restart])
        status, out = self.boot(listing.replace("Fedora\r\n", " Fedora\r\n").encode("cp932"), encoding="cp932")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(out.startswith("ERR no-boot-entry "), out)
        self.assertEqual(self.ran, [self.enum])

    def test_well_known_boot_manager_identifier(self):
        self.save(inventory(entry("net", "home", NET_HOME), entry("dev", "win", DEV_WIN),
                            entry("dev", "linux", DEV_LINUX)))
        self.select[-1] = "{bootmgr}"
        with open(os.path.join(self.tmp, "config", "node"), "w") as fh:
            fh.write("linux\n")
        self.assertEqual(self.boot(target="win")[0], wol.EXIT_OK)
        self.assertEqual(self.ran, [self.enum, self.select, self.restart])

    def test_missing_or_ambiguous_values_only_list_entries(self):
        for listing in (BCD_LIST.replace("description             Fedora", "description             fedora"),
                        BCD_LIST.replace("description             Fedora", "description              Fedora"),
                        BCD_LIST.replace("description             Fedora", "description             Fedora "),
                        BCD_LIST.replace("description             Fedora", "description             Fedora\x85text"),
                        BCD_LIST.replace("Firmware Application (101fffff)", "Fedora").replace(
                            "description             Fedora", "description             other"),
                        BCD_LIST.replace("description             Fedora", "                        Fedora"),
                        BCD_LIST + "\nFirmware Application\n--------------------\n"
                        "identifier              {22345678-1234-1234-1234-123456789abc}\n"
                        "path                    Fedora\ndescription             Other\n",
                        BCD_LIST.replace("device                  partition=\\Device\\HarddiskVolume5",
                                         "description             Fedora").replace(
                            "description             Windows Boot Manager", "description             Fedora")):
            with self.subTest(listing=listing):
                status, out = self.boot(listing)
                self.assertEqual(status, wol.EXIT_FAIL)
                self.assertTrue(out.startswith("ERR no-boot-entry "), out)
                self.assertEqual(self.ran, [self.enum])

    def test_failed_bcdedit_refuses_and_mentions_administrator(self):
        for kwargs, argv in (({"enum": 1}, [self.enum]), ({"select": 1}, [self.enum, self.select])):
            with self.subTest(kwargs=kwargs):
                status, out = self.boot(**kwargs)
                self.assertEqual(status, wol.EXIT_FAIL)
                self.assertIn("administrator", out)
                self.assertEqual(self.ran, argv)

    def test_truncated_listing_cannot_establish_a_unique_match(self):
        listing = BCD_LIST.ljust(wol.QUERY_OUTPUT_LIMIT, "\n")
        status, out = self.boot(listing)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("too long to check all entries", out)
        self.assertEqual(self.ran, [self.enum])

    def test_pending_firmware_sequence_is_not_overwritten_or_cleared(self):
        listing = BCD_LIST.replace("\n\nWindows Boot Manager", "\nordre de d\xe9marrage    " + BCD_ID +
                                   "\n\nWindows Boot Manager")
        status, out = self.boot(listing, reboot=1190)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(out.startswith("ERR boot-pending "), out)
        self.assertEqual(self.ran, [self.enum])

    def test_path_or_device_alone_is_not_a_boot_entry_name(self):
        for value in (r"\EFI\Microsoft\Boot\bootmgfw.efi", r"partition=\Device\HarddiskVolume1"):
            with self.subTest(value=value):
                self.save(inventory(entry("net", "home", NET_HOME), entry("dev", "win", DEV_WIN),
                                    entry("dev", "linux", dict(DEV_LINUX, boot=value))))
                status, out = self.boot()
                self.assertEqual(status, wol.EXIT_FAIL)
                self.assertTrue(out.startswith("ERR no-boot-entry "), out)
                self.assertEqual(self.ran, [self.enum])

    def test_a_description_that_looks_like_a_path_is_still_a_description(self):
        listing = BCD_LIST.replace("path                    \\EFI\\fedora\\shimx64.efi\n", "").replace(
            "description             Fedora", "description             \\test\nlocale                  en-XZ")
        for value, result in ((r"\test", wol.EXIT_OK), ("en-XZ", wol.EXIT_FAIL)):
            with self.subTest(value=value):
                self.save(inventory(entry("net", "home", NET_HOME), entry("dev", "win", DEV_WIN),
                                    entry("dev", "linux", dict(DEV_LINUX, boot=value))))
                self.assertEqual(self.boot(listing)[0], result)
                self.assertEqual(self.ran, [self.enum, self.select, self.restart] if result == wol.EXIT_OK else [self.enum])

    def test_timed_out_selection_is_cleared_without_restarting(self):
        timeout = wol.QueryTimeout("query-failed", "bcdedit.exe did not answer", wol.EXIT_FAIL)
        status, out = self.boot(select=timeout)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("the next start was cleared", out)
        self.assertEqual(self.ran, [self.enum, self.select, self.clear])

    def test_failed_restart_clears_the_one_time_selection(self):
        for reboot in (1, wol.RequestError("power-failed", "cannot run shutdown.exe", wol.EXIT_FAIL)):
            with self.subTest(reboot=reboot):
                status, out = self.boot(reboot=reboot)
                self.assertEqual(status, wol.EXIT_FAIL)
                self.assertIn("the next start was cleared", out)
                self.assertEqual(self.ran, [self.enum, self.select, self.restart, self.clear])

    def test_failed_clear_is_reported(self):
        status, out = self.boot(reboot=1, clear=1)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("bcdedit /deletevalue did not clear the next start", out)
        self.assertEqual(self.ran, [self.enum, self.select, self.restart, self.clear])

    def test_restart_timeout_leaves_the_selection_in_place(self):
        status, out = self.boot(reboot=None)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertTrue(out.startswith("ERR power-unknown "), out)
        self.assertEqual(self.ran, [self.enum, self.select, self.restart])


@unittest.skipUnless(os.name == "nt", "Windows needs a machine-wide mutex")
class WindowsBootLockTest(unittest.TestCase):
    def test_a_second_request_cannot_enter_until_the_first_leaves(self):
        with wol._windows_boot_lock():
            with self.assertRaisesRegex(wol.RequestError, "another wol request"):
                with wol._windows_boot_lock():
                    self.fail("entered while another request held the mutex")
        with wol._windows_boot_lock():
            pass


class EfiListTest(unittest.TestCase):
    """ADV-3: only one entry named exactly so, and only Boot#### lines are entries."""

    def refused(self, listing, name="Fedora"):
        fake = FakeLinux(listing=listing)
        with self.assertRaises(wol.RequestError) as cm:
            fake.boot(name)
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"]], listing)      # nothing run through sudo
        return cm.exception

    def test_parse(self):
        self.assertEqual(wol.parse_efibootmgr(EFI_LIST + "Boot0003  Off\n"),
                         [("0000", True, "Windows Boot Manager"), ("0001", True, "UEFI: USB stick"),
                          ("0002", True, "Fedora"), ("0003", False, "Off")])
        self.assertEqual(wol.parse_efibootmgr("Boot0004* Plain\n"), [("0004", True, "Plain")])   # no device path
        self.assertEqual(wol.parse_efibootmgr("Boot0004* Plain\r\n"), [("0004", True, "Plain")])
        for sep in ("\u0085", "\x1c", "\x0b", "\x0c", "\u2028", "\r"):  # inside a name: not a line of its own
            self.assertEqual([n for n, _, _ in wol.parse_efibootmgr("Boot0001* Evil%sBoot0009* Fedora\tX\n" % sep)],
                             ["0001"], repr(sep))

    def test_similar_names_are_not_it(self):
        for listing in ("Boot0002* Fedora \tHD()\n", "Boot0002* Fedora2\tHD()\n", "Boot0002* fedora\tHD()\n",
                        "Boot0002* FEDORA\tHD()\n", "Boot0002* Fedora Linux\tHD()\n", " Boot0002* Fedora\tHD()\n",
                        "BootCurrent: Fedora\nBootOrder: Fedora\nBootNext: Fedora\n",
                        "BootXYZ1* Fedora\tHD()\n", "Boot002* Fedora\tHD()\n", "Boot00002* Fedora\tHD()\n",
                        "Boot0002*Fedora\tHD()\n", "Boot0002* \tFedora\n", ""):
            self.assertEqual(self.refused(listing).code, "no-boot-entry", listing)

    def test_two_of_the_same_name(self):
        e = self.refused("Boot0002* Fedora\tHD()\nBoot0005* Fedora\tHD()\n")
        self.assertIn("2 boot entries", str(e))
        e = self.refused("Boot0002* Fedora\tHD()\nBoot0005  Fedora\tHD()\n")   # an inactive one counts too
        self.assertIn("2 boot entries", str(e))

    def test_an_inactive_entry(self):
        self.assertIn("not active", str(self.refused("Boot0002  Fedora\tHD()\n")))

    def test_the_number_is_used_as_printed(self):
        fake = FakeLinux(listing="Boot00a2* Fedora\tHD()\n")
        fake.boot("Fedora")
        self.assertEqual(fake.ran[2], ["/usr/bin/sudo", "-n", "/usr/bin/efibootmgr", "-q", "-n", "00a2"])


class LinuxSetupTest(_Switches):
    """QA-6: wol setup boot on, on Linux, shows the sudoers lines with the number of the other OS."""

    def setup_on(self, fake, node="linux"):
        with open(os.path.join(self.tmp, "config", "node"), "w") as fh:
            fh.write(node + "\n")
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wol, "this_os", lambda: "linux"), mock.patch.object(wol, "run_query", fake.query), \
                mock.patch.object(wol, "account_user", lambda: "someone"):
            status = wol.main(["setup", "boot", "on"], stdout=out, stderr=err)
        self.assertEqual(status, wol.EXIT_OK, err.getvalue())
        return out.getvalue()

    def test_the_lines_for_this_machine(self):
        fake = FakeLinux()
        out = self.setup_on(fake)
        self.assertIn("visudo -f /etc/sudoers.d/wol-boot", out)
        lines = [l.strip() for l in out.splitlines() if "NOPASSWD" in l]
        self.assertEqual(lines, ["someone ALL=(root) NOPASSWD: /usr/bin/efibootmgr -q -n 0000",
                                 "someone ALL=(root) NOPASSWD: /usr/bin/efibootmgr -q -N",
                                 "someone ALL=(root) NOPASSWD: /usr/bin/systemctl reboot",
                                 "someone ALL=(root) NOPASSWD: /usr/sbin/shutdown -r +1",
                                 "someone ALL=(root) NOPASSWD: /usr/sbin/shutdown -c"])
        self.assertEqual(fake.ran, [["/usr/bin/efibootmgr"]])               # only the list was read
        self.assertTrue(wol.boot_enabled()[0])

    def test_when_the_number_cannot_be_found(self):
        for fake, node, why in ((FakeLinux(listing="Boot0002* Fedora\tHD()\n"), "linux", "no boot entry named"),
                                (FakeLinux(), "mini", "no other OS of this machine")):
            out = self.setup_on(fake, node)
            self.assertIn("NNNN", out)
            self.assertIn(why, out)
            self.turn("boot", False)



class FakeMachine:
    """One PC with Windows (check .10) and Linux (check .11). Woken, it starts `first`; a node asked
    `wol/1 boot X` restarts into X after `restart_checks` more checks."""

    CHECKS = {"tcp:192.0.2.10:22": "win", "tcp:192.0.2.11:22": "linux"}

    def __init__(self, running=None, first="linux", boot_after=2, restart_checks=2, answer=None, wake_status=None,
                 who=(0, "OK who users 0 unparsed 0 power off", b"", "")):
        self.running, self.first = running, first
        self.boot_after, self.restart_checks = boot_after, restart_checks
        self.answer, self.wake_status, self.who = answer, wake_status, who
        self.events, self.countdown, self.next_os = [], None, None
        self.replies = {}                         # what cancel and boot-now are answered

    def tick(self):
        if self.countdown is not None:
            self.countdown -= 1
            if self.countdown <= 0:
                self.running, self.countdown = self.next_os, None

    def check_fn(self, check):
        self.tick()
        return self.running is not None and self.CHECKS.get(check) == self.running

    def wake_fn(self, name, inv):
        self.events.append("wake:" + name)
        if self.wake_status is not None:
            return self.wake_status, ["wol: could not wake %s" % name]
        if self.running is None:
            self.countdown, self.next_os = self.boot_after, self.first
        return wol.EXIT_OK, ["sent %s" % name]

    def transport(self, dest, request, body=b""):
        self.events.append("%s %s" % (dest, request))
        op = request.split()[1]
        if op == "who":                           # (who answers power off: a restart into another OS does not care)
            return self.who
        if op in self.replies:
            return self.replies[op]
        if op == "boot-mode":
            return wol.EXIT_USAGE, wol.OLD_VERSION_ANSWER, b"", ""   # an older receiver still uses next
        if op == "cancel":
            self.countdown = None
            return wol.EXIT_OK, "OK cancelled the scheduled shutdown or restart; the next start (x) was cleared", b"", ""
        if self.answer is not None:
            return self.answer
        target = request.split()[-1]
        self.countdown, self.next_os = self.restart_checks, target
        return wol.EXIT_OK, "OK next start: x; restarting in 1 minute", b"", ""


NODE_WIN = {"ssh": "user@192.0.2.10", "net": "home", "accept": True, "os": "windows"}
NODE_LINUX = {"ssh": "user@192.0.2.11", "net": "home", "accept": True, "os": "linux"}


class _Wake(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        p = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp})
        p.start()
        self.addCleanup(p.stop)
        self.entries = [entry("net", "home", NET_HOME), entry("net", "office", NET_OFFICE),
                        entry("dev", "win", DEV_WIN), entry("dev", "linux", DEV_LINUX),
                        entry("node", "win", NODE_WIN), entry("node", "linux", NODE_LINUX),
                        entry("node", "mini", NODE_MINI)]
        self.save()

    def save(self, *more):
        wol.save_inventory_file(wol.inventory_path(), wol.validate_inventory(inventory(*(self.entries + list(more))), NOW))

    def run_cli(self, machine, *argv, wait_seconds=30, answers=("y",), window=None):
        out, err = io.StringIO(), io.StringIO()
        t = {"now": 0.0}
        answers, self.prompts, self.sleeps = list(answers), [], []

        def ask(prompt):
            self.prompts.append(prompt)
            if not answers:
                raise EOFError
            return answers.pop(0)

        def sleep(seconds):
            self.sleeps.append(seconds)
            t["now"] += seconds
        status = wol.main(list(argv), stdout=out, stderr=err, sync_fn=lambda: machine.events.append("sync") or [],
                          wake_fn=machine.wake_fn, check_fn=machine.check_fn, transport_fn=machine.transport,
                          sleep_fn=sleep, clock=lambda: t["now"], wait_seconds=wait_seconds, ask_fn=ask,
                          window_fn=window)
        return status, out.getvalue(), err.getvalue()


class FakeWindow:
    """The minute after the answer: what the person did within it."""

    def __init__(self, choice, interactive=True):
        self.choice, self.interactive, self.calls = choice, interactive, []

    def __call__(self, seconds, what):
        self.calls.append((seconds, what))
        return self.choice


BOOT_WIN = "user@192.0.2.11 wol/1 boot win"
BOOT_LINUX = "user@192.0.2.10 wol/1 boot linux"
WHO_LINUX = "user@192.0.2.11 wol/1 who"
WHO_WIN = "user@192.0.2.10 wol/1 who"
MODE_WIN = "user@192.0.2.11 wol/1 boot-mode win"
MODE_LINUX = "user@192.0.2.10 wol/1 boot-mode linux"


class WakeIntoTest(_Wake):
    """QA-3, QA-4: wol <T> on a machine with two OSes."""

    def test_already_up(self):
        m = FakeMachine(running="win")
        status, out, _ = self.run_cli(m, "win")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("win is already up", out)
        self.assertEqual(m.events, ["sync"])

    def test_the_other_os_is_up_so_it_is_restarted(self):
        for want, other, who, mode, request in (("win", "linux", WHO_LINUX, MODE_WIN, BOOT_WIN),
                                                ("linux", "win", WHO_WIN, MODE_LINUX, BOOT_LINUX)):
            m = FakeMachine(running=other)
            status, out, err = self.run_cli(m, want)
            self.assertEqual(status, wol.EXIT_OK, err)
            self.assertEqual(m.events[:4], ["sync", who, mode, request])
            self.assertEqual(self.prompts, ["Restart %s into %s? [Y/n]: " % (other, want)])
            self.assertIn("nobody is logged in on %s" % other, out)
            self.assertEqual(self.sleeps[0], 60)                            # its minute, then the waiting
            self.assertNotIn("wake:" + want, m.events)
            self.assertIn("asking %s to restart into %s" % (other, want), out)
            self.assertIn("%s is up" % want, out)
            self.assertEqual(m.events[-1], "sync")                          # a node that came up: synced again

    def test_off_wakes_and_the_first_os_is_the_one(self):
        m = FakeMachine(first="win")
        status, out, _ = self.run_cli(m, "win")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual([e for e in m.events if e != "sync"], ["wake:win"])
        self.assertIn("Waiting for win or another OS of it (linux)", out)

    def test_off_wakes_into_the_other_os_and_then_restarts(self):
        m = FakeMachine(first="linux")
        status, out, err = self.run_cli(m, "win")
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual([e for e in m.events if e != "sync"], ["wake:win", WHO_LINUX, MODE_WIN, BOOT_WIN])
        self.assertIn("linux is up", out)
        self.assertIn("win is up", out)

    def test_each_stage_has_its_own_wait(self):
        # 8 checks to the first OS and 8 more to the restart: more than one 30s wait (3s per check), less than two.
        m = FakeMachine(first="linux", boot_after=16, restart_checks=8)   # (the minute in between has no checks)
        status, _, err = self.run_cli(m, "win", wait_seconds=30)
        self.assertEqual(status, wol.EXIT_OK, err)

    def test_nothing_answers(self):
        m = FakeMachine(boot_after=10 ** 6)
        status, _, err = self.run_cli(m, "win", wait_seconds=9)
        self.assertEqual(status, wol.EXIT_TIMEOUT)
        self.assertIn("did not come up within 9s", err)
        self.assertNotIn(BOOT_WIN, m.events)

    def test_the_restart_does_not_bring_it_up_in_time(self):
        m = FakeMachine(running="linux", restart_checks=10 ** 6)
        status, _, err = self.run_cli(m, "win", wait_seconds=9)
        self.assertEqual(status, wol.EXIT_TIMEOUT)
        self.assertIn("win did not come up within 9s", err)

    def test_no_wait(self):
        m = FakeMachine(first="linux")                                       # off: the magic packet only
        status, _, _ = self.run_cli(m, "-n", "win")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual([e for e in m.events if e != "sync"], ["wake:win"])
        m = FakeMachine(running="linux")                                     # the other OS up: the request only
        status, out, _ = self.run_cli(m, "-n", "win")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual([e for e in m.events if e != "sync"], [WHO_LINUX, MODE_WIN, BOOT_WIN])
        self.assertNotIn("Waiting", out)
        self.assertEqual(self.sleeps, [])                                   # no minute either

    def test_the_wake_fails(self):
        m = FakeMachine(wake_status=wol.EXIT_FAIL)
        status, _, err = self.run_cli(m, "win")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("could not wake win", err)

    def test_persistent_mode_requires_an_order_request_after_confirmation(self):
        for answers in ((), ("y",)):
            m = FakeMachine(running="linux")
            m.replies["boot-mode"] = (0, "OK boot-mode order", b"", "")
            status, out, err = self.run_cli(m, "win", answers=answers)
            self.assertEqual(status, wol.EXIT_OK if answers else wol.EXIT_FAIL, err)
            self.assertIn("the UEFI default for future boots", out)
            self.assertEqual("user@192.0.2.11 wol/1 boot-order win" in m.events, bool(answers))
            self.assertNotIn(BOOT_WIN, m.events)

    def test_a_mode_query_failure_sends_no_restart_request(self):
        m = FakeMachine(running="linux")
        m.replies["boot-mode"] = (255, "", b"", "connection closed")
        status, _, err = self.run_cli(m, "win")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("could not determine the boot mode", err)
        self.assertEqual(m.events, ["sync", WHO_LINUX, MODE_WIN])


class WakeIntoRefusedTest(_Wake):
    """QA-4: when the other OS cannot be restarted, the reason and exit 3; no magic packet."""

    def test_refused(self):
        for first, extra in (("ERR boot-off restarting into another OS is turned off on this node", "wol setup boot on"),
                             (wol.OLD_VERSION_ANSWER, "older version"),
                             ("ERR boot-not-allowed sudo -n ... Add these lines: " + "x" * 400 + " END", " END")):
            m = FakeMachine(running="linux", answer=(wol.EXIT_FAIL, first, b"", ""))
            status, _, err = self.run_cli(m, "win")
            self.assertEqual(status, wol.EXIT_FAIL, first)
            self.assertIn("linux refused", err)
            self.assertIn(extra, err)                                        # long answers are shown whole
            self.assertNotIn("wake:win", m.events)

    def test_not_a_node(self):
        self.entries = [e for e in self.entries if e != entry("node", "linux", NODE_LINUX)]
        self.save()
        m = FakeMachine(running="linux")
        status, _, err = self.run_cli(m, "win")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("it is not a node", err)
        self.assertEqual(m.events, ["sync"])

    def test_without_a_yes_nothing_is_sent_and_it_is_exit_3(self):
        for answers in ((), ("n",)):                                         # no answer (no terminal) is no
            m = FakeMachine(running="linux")
            status, out, _ = self.run_cli(m, "win", answers=answers)
            self.assertEqual(status, wol.EXIT_FAIL, answers)
            self.assertIn("cancelled; linux was not asked to restart", out)
            self.assertEqual([e for e in m.events if e != "sync"], [WHO_LINUX, MODE_WIN])

    def test_someone_logged_in_means_the_name_of_the_running_os_is_typed(self):
        who = (0, "OK who users 1 unparsed 0 power off", b"user alice console\n", "")
        for answers, sent in ((("y", "win"), False), (("y", ""), False), (("", "linux"), True)):
            m = FakeMachine(running="linux", who=who)
            status, out, _ = self.run_cli(m, "win", answers=answers)
            self.assertEqual(BOOT_WIN in m.events, sent, answers)
            self.assertEqual(status, wol.EXIT_OK if sent else wol.EXIT_FAIL)
            self.assertIn("logged in on linux: alice (console)", out)
            self.assertIn("Type the name of the machine to restart (linux)", self.prompts[1])

    def test_who_cannot_be_asked_so_nothing_is_sent(self):
        m = FakeMachine(running="linux", who=(255, "", b"", "ssh: connect to host x port 22: Connection refused"))
        status, _, err = self.run_cli(m, "win")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("could not find out who is logged in on linux", err)
        self.assertIn("nothing was sent to restart it", err)
        self.assertNotIn(BOOT_WIN, m.events)

    def test_within_the_minute_ctrl_c_cancels_and_enter_restarts_at_once(self):
        m = FakeMachine(running="linux")
        window = FakeWindow("cancel")
        status, out, _ = self.run_cli(m, "win", window=window)
        self.assertEqual(status, wol.EXIT_FAIL)                             # win is not up
        self.assertEqual(window.calls, [(60, "Restart of linux into win")])
        self.assertEqual([e for e in m.events if e != "sync"],
                         [WHO_LINUX, MODE_WIN, BOOT_WIN, "user@192.0.2.11 wol/1 cancel"])
        self.assertIn("linux: cancelled the scheduled shutdown or restart", out)
        m = FakeMachine(running="linux")
        m.replies["boot-now"] = (0, "OK restarting into win now", b"", "")
        status, out, err = self.run_cli(m, "win", window=FakeWindow("now"))
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertIn("user@192.0.2.11 wol/1 boot-now win", m.events)
        self.assertIn("linux: restarting into win now", out)
        m = FakeMachine(running="linux")
        m.replies["boot-now"] = (3, "ERR boot-not-pending the next start is not set to win now", b"", "")
        status, _, err = self.run_cli(m, "win", window=FakeWindow("now"))
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("linux refused: boot-not-pending", err)

    def test_a_node_that_takes_no_requests(self):
        self.entries[5] = entry("node", "linux", dict(NODE_LINUX, accept=False))
        self.save()
        m = FakeMachine(running="linux")
        status, _, err = self.run_cli(m, "win")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("does not accept requests", err)

    def test_no_answer_may_be_the_restart(self):
        m = FakeMachine(running="linux", answer=(255, "", b"", "Connection closed by remote host"))
        m.countdown, m.next_os = 3, "win"                                    # it was restarting all the same
        status, _, err = self.run_cli(m, "win")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("may be restarting", err)
        m = FakeMachine(running="linux", answer=(255, "", b"", ""))
        self.assertEqual(self.run_cli(m, "-n", "win")[0], wol.EXIT_FAIL)

    def test_a_missing_local_key_fails_without_waiting(self):
        missing = os.path.join(self.tmp, "missing-key")
        answer = wol.ssh_transport("user@192.0.2.11", "wol/1 boot win", key=missing)
        machine = FakeMachine(running="linux", answer=answer)
        status, out, err = self.run_cli(machine, "win")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("not found", err)
        self.assertNotIn("may be restarting", err)
        self.assertNotIn("Waiting", out)

    def test_connection_errors_before_the_request_fail_without_waiting(self):
        for error in ("ssh: Could not resolve hostname node.example: Name or service not known",
                      "ssh: connect to host node.example port 22: Connection refused",
                      "Host key verification failed.", "node.example: Permission denied (publickey).",
                      "kex_exchange_identification: Connection closed by remote host"):
            with self.subTest(error=error):
                machine = FakeMachine(running="linux", answer=(255, "", b"", error))
                status, out, err = self.run_cli(machine, "win")
                self.assertEqual(status, wol.EXIT_FAIL)
                self.assertIn("restart request was not sent", err)
                self.assertNotIn("Waiting", out)


class WakeAsBeforeTest(_Wake):
    """AC-3 and the assumptions: what is not one OS of a machine with others is woken as before."""

    def plain(self, name, *more, running=None):
        self.save(*more)
        m = FakeMachine(first="linux", running=running)
        status, out, err = self.run_cli(m, "-n", name)
        return m, out

    def test_without_a_boot_entry(self):
        for running in (None, "linux"):                                    # off, or another OS of it up: as before
            m, _ = self.plain("pc2", entry("dev", "pc2", dict(DEV_PC, check="tcp:192.0.2.12:22")), running=running)
            self.assertEqual([e for e in m.events if e != "sync"], ["wake:pc2"], running)

    def test_other_oses(self):
        inv = wol.load_inventory_file(wol.inventory_path(), NOW)
        self.assertEqual(wol.other_oses("win", inv), ["linux"])
        self.save(entry("dev", "away", dict(DEV_LINUX, net="office", check="tcp:192.0.2.12:22")),     # another router
                  entry("dev", "blind", dict(DEV_LINUX, check="")),                                  # no check
                  entry("dev", "other", dict(DEV_LINUX, mac="00:00:5e:00:53:11", check="tcp:192.0.2.13:22")))
        inv = wol.load_inventory_file(wol.inventory_path(), NOW)
        self.assertEqual(wol.other_oses("win", inv), ["linux"])
        self.save(entry("dev", "twin", dict(DEV_LINUX, check=DEV_WIN["check"])))      # T's check: none of it applies
        inv = wol.load_inventory_file(wol.inventory_path(), NOW)
        self.assertEqual((wol.other_oses("win", inv), wol.other_oses("twin", inv)), ([], []))
        self.assertEqual(wol.other_oses("linux", inv), [])                            # win and twin cannot be told apart
        self.save(entry("dev", "twin", dict(DEV_LINUX, check=DEV_WIN["check"])),
                  entry("dev", "third", dict(DEV_LINUX, boot="Third", check="tcp:192.0.2.14:22")))
        inv = wol.load_inventory_file(wol.inventory_path(), NOW)
        self.assertEqual(wol.other_oses("linux", inv), ["third"])
        self.save(entry("dev", "nocheck", dict(DEV_WIN, check="")))
        inv = wol.load_inventory_file(wol.inventory_path(), NOW)
        self.assertEqual(wol.other_oses("nocheck", inv), [])



class WakeOutputAsBeforeTest(_Wake):
    """QA-3: the whole output and exit status of the four cases, with another OS of the machine up."""

    def test_the_four_cases(self):
        self.save(entry("dev", "pc2", dict(DEV_PC, check="tcp:192.0.2.12:22")),                    # no boot entry
                  entry("dev", "lone", dict(DEV_LINUX, mac="00:00:5e:00:53:11", boot="Lone",       # no other OS
                                            check="tcp:192.0.2.13:22")),
                  entry("dev", "blind", dict(DEV_WIN, boot="Blind", check="")),                    # no check
                  entry("dev", "twin", dict(DEV_WIN, boot="Twin", check="tcp:192.0.2.15:22")),     # check of
                  entry("dev", "twin2", dict(DEV_WIN, boot="Twin2", check="tcp:192.0.2.15:22")))   # another OS
        waited = "Waiting for {0} (up to 9s)...\n"
        for name, status, out, err in (
                ("pc2", wol.EXIT_TIMEOUT, "sent pc2\n" + waited.format("pc2"), "wol: pc2 did not come up within 9s.\n"),
                ("lone", wol.EXIT_TIMEOUT, "sent lone\n" + waited.format("lone"),
                 "wol: lone did not come up within 9s.\n"),
                ("blind", wol.EXIT_OK, "sent blind\n(no check for blind; not waiting)\n", ""),
                ("twin", wol.EXIT_TIMEOUT, "sent twin\n" + waited.format("twin"),
                 "wol: twin did not come up within 9s.\n")):
            m = FakeMachine(running="linux")
            self.assertEqual(self.run_cli(m, name, wait_seconds=9), (status, out, err), name)
            self.assertEqual([e for e in m.events if e != "sync"], ["wake:" + name], name)


class PersistentBootOrderTest(_Switches):
    def setUp(self):
        super().setUp()
        self.turn("boot", True)
        self.writes, self.power_calls = [], []
        self.scheduled, self.boot_id = False, "a"
        self.reboot_status, self.one_time = 0, False
        self.immediate_status = 0
        self.cancel_at_expiry = None
        self.sudo_allows_orders = True
        self.tasks, self.task_status = {}, {"/Create": 0, "/Delete": 0}
        self.linux_before = ("0002", "0000", "0001")
        self.windows_before = ("{bootmgr}", BCD_ID, "{87654321-4321-4321-4321-cba987654321}")
        windows_firmware = wol._windows_firmware
        for target, replacement in (("_order_lock", lambda os_name: contextlib.nullcontext()),
                                    ("posix_pending", lambda *args: "reboot" if self.scheduled else None),
                                    ("_windows_firmware", lambda exe, env, **kw: windows_firmware(exe, env, "ascii", **kw)),
                                    ("system_programs", self.programs), ("run_query", self.query)):
            patch = mock.patch.object(wol, target, replacement)
            patch.start()
            self.addCleanup(patch.stop)
        patch = mock.patch.object(wol.FirmwareBootOrder, "boot_id", lambda unused: self.boot_id)
        patch.start()
        self.addCleanup(patch.stop)

    def programs(self, os_name):
        return {"sudo": "/usr/bin/sudo", "power": "shutdown.exe", "bcdedit": "bcdedit.exe"}, {}

    def use_os(self, os_name):
        self.os_name = os_name
        self.before = self.linux_before if os_name == "linux" else self.windows_before
        self.order = self.before
        self.ident = "0000" if os_name == "linux" else BCD_ID
        self.after = (self.ident, self.before[0], self.before[2])
        self.writes.clear()
        self.power_calls.clear()
        self.scheduled = False
        self.target = "win" if os_name == "linux" else "linux"
        with open(os.path.join(self.tmp, "config", "node"), "w") as fh:
            fh.write(("linux" if os_name == "linux" else "win") + "\n")
        wol.write_boot_setting(wol.boot_local_path("boot-mode"), b"order\n")

    def query(self, argv, env, timeout=None):
        if argv == [wol.EFIBOOTMGR]:
            listing = EFI_LIST.replace(",".join(self.linux_before), ",".join(self.order))
            if self.one_time:
                listing = "BootNext: 0001\n" + listing
            return 0, listing.encode("ascii"), b""
        if argv == ["bcdedit.exe", "/enum", "firmware"]:
            listing = BCD_PENDING if self.one_time else BCD_LIST
            original = "displayorder            {bootmgr}\n" + " " * 24 + BCD_ID
            revised = "displayorder            " + ("\n" + " " * 24).join(self.order)
            self.assertIn(original, listing)
            return 0, listing.replace(original, revised).encode("ascii"), b""
        if argv == [wol.LINUX_SUDO, "-k", "-n", "-l"]:
            exact = [wol.posix_power_argv("linux", "reboot"), wol._ORDER_CANCEL, [wol.SYSTEMCTL, "reboot"]]
            if self.sudo_allows_orders:
                exact += [wol._linux_order_args(self.before), wol._linux_order_args(self.after)]
            listing = "\n".join("    (root) NOPASSWD: " + " ".join(cmd).replace(",", r"\,").replace("=", r"\=")
                                for cmd in exact)
            return 0, listing.encode("ascii"), b""
        if argv == [wol.LINUX_SUDO, "-n", *wol._ORDER_CANCEL]:
            pending, self.scheduled = self.scheduled, False
            if self.cancel_at_expiry == "gone":
                pending = False
            return 0, b"b true\n" if pending else b"b false\n", b""
        if argv == list(wol._ORDER_PREPARING):
            return 0, b"b true\n" if self.cancel_at_expiry == "started" else b"b false\n", b""
        if argv[0].endswith("schtasks.exe"):
            return self.schtasks(argv)
        if argv[0].endswith("powershell.exe") and "Register-ScheduledTask" in argv[-1]:
            self.assertIn("-TaskPath '\\wol\\' -TaskName 'keep-boot-default'", argv[-1])
            if not self.task_status["/Create"]:
                self.tasks[wol.KEEP_TASK] = env["WOL_TASK_XML"]
            return self.task_status["/Create"], b"", b""
        if argv[:5] == [wol.LINUX_SUDO, "-n", wol.EFIBOOTMGR, "-q", "-o"]:
            self.order = tuple(argv[5].split(","))
        elif argv[:4] == ["bcdedit.exe", "/set", "{fwbootmgr}", "displayorder"]:
            self.order = tuple(argv[4:])
        else:
            self.fail("unexpected firmware command %r" % argv)
        self.writes.append(self.order)
        return 0, b"", b""

    def schtasks(self, argv):
        name = argv[argv.index("/TN") + 1]
        if argv[1] == "/Query":
            return (0 if name in self.tasks else 1), b"", b""
        if self.task_status[argv[1]]:
            return self.task_status[argv[1]], b"", b""
        return (0 if self.tasks.pop(name, None) else 1), b"", b""

    def power(self, argv, env):
        self.power_calls.append(argv)
        if argv == ["shutdown.exe", "/a"]:
            pending, self.scheduled = self.scheduled, False
            return 0 if pending else wol.WINDOWS_NOTHING_PENDING
        if (argv == [wol.LINUX_SUDO, "-n", wol.SYSTEMCTL, "reboot"] or
                argv[:4] == ["shutdown.exe", "/r", "/t", "0"]):
            return self.immediate_status
        self.scheduled = self.reboot_status == 0
        return self.reboot_status

    def cancel_linux(self, argv, env):
        self.assertEqual(argv[-1], "-c")
        self.scheduled = False
        return 0, b""

    def run_request(self, op, held=None, target=None):
        device = target or self.target
        request = wol.format_request(op, device if op in wol.NAMED_OPS else None, hold=held is not None)
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": request}, io.BytesIO(held or b""), out, self.inv_path, now=NOW,
                           os_name=self.os_name, query=self.query, power=self.power, sudo=self.cancel_linux,
                           clear_next=lambda *unused: "")
        return status, out.getvalue().decode("utf-8")

    def test_mode_defaults_to_next_and_saving_it_does_not_touch_firmware(self):
        out = io.StringIO()
        self.assertEqual(wol.setup_boot_mode([], out, "windows"), wol.EXIT_OK)
        self.assertIn("boot mode: next", out.getvalue())
        self.assertEqual(wol.setup_boot_mode(["order"], out, "windows"), wol.EXIT_OK)
        self.assertEqual(wol.boot_mode(), "order")
        self.assertEqual(wol.setup_boot_mode(["next"], out, "windows"), wol.EXIT_OK)
        self.assertEqual(wol.boot_mode(), "next")
        self.assertEqual((self.writes, self.power_calls), ([], []))

    def test_linux_mode_emits_exact_rules_for_promotion_and_rollback(self):
        self.use_os("linux")
        wol.write_boot_setting(wol.boot_local_path("boot-mode"), b"next\n")
        out = io.StringIO()
        with mock.patch.object(wol, "run_query", self.query), mock.patch.object(wol, "account_user", lambda: "example"):
            self.assertEqual(wol.setup_boot_mode(["order"], out, "linux"), wol.EXIT_OK)
        self.assertEqual(wol.boot_mode(), "order")
        self.assertIn(r"/usr/bin/efibootmgr -q -o 0002\,0000\,0001", out.getvalue())
        self.assertIn(r"/usr/bin/efibootmgr -q -o 0000\,0002\,0001", out.getvalue())
        self.assertIn(" ".join(wol._ORDER_CANCEL), out.getvalue())
        self.assertNotIn("*", out.getvalue())
        self.assertEqual((self.writes, self.power_calls), ([], []))

    def test_linux_mode_refuses_a_sudoers_user_alias(self):
        self.use_os("linux")
        wol.write_boot_setting(wol.boot_local_path("boot-mode"), b"next\n")
        with mock.patch.object(wol, "account_user", lambda: "ALL"):
            with self.assertRaisesRegex(wol.RequestError, "account name"):
                wol.setup_boot_mode(["order"], io.StringIO(), "linux")
        self.assertEqual(wol.boot_mode(), "next")

    def test_both_os_paths_promote_and_cancel_with_a_verified_rollback(self):
        for os_name in ("linux", "windows"):
            with self.subTest(os=os_name):
                self.use_os(os_name)
                self.assertEqual(self.run_request("boot-mode"), (0, "OK boot-mode order\n"))
                status, out = self.run_request("boot-order", b"cancel\n")
                self.assertEqual(status, 0, out)
                self.assertIn("UEFI default boot:", out)
                self.assertIn("the previous UEFI boot order was restored", out)
                self.assertEqual(self.writes, [self.after, self.before])
                self.assertFalse(os.path.exists(wol._boot_order_path()))

    def test_order_survives_immediate_restart_and_stale_record_cannot_restore_it(self):
        for os_name in ("linux", "windows"):
            with self.subTest(os=os_name):
                self.use_os(os_name)
                status, out = self.run_request("boot-order", b"now\n")
                self.assertEqual(status, 0, out)
                self.assertIn("it remains the UEFI default", out)
                self.assertEqual(self.writes, [self.after])
                self.boot_id += "x"
                self.scheduled = False
                self.assertEqual(self.run_request("cancel")[0], 0)
                self.assertEqual(self.writes, [self.after])

    def test_cancel_after_the_restart_is_committed_keeps_the_new_order(self):
        for os_name in ("linux", "windows"):
            for remains_scheduled in (False, True):
                with self.subTest(os=os_name, remains_scheduled=remains_scheduled):
                    self.use_os(os_name)
                    status, out = self.run_request("boot-order", b"now\n")
                    self.assertEqual(status, 0, out)
                    # Linux may still show the old delayed restart. Neither OS has changed its boot ID yet.
                    self.scheduled = remains_scheduled
                    power_before_cancel = list(self.power_calls)
                    status, out = self.run_request("cancel")
                    self.assertEqual(status, wol.EXIT_FAIL, out)
                    self.assertIn("immediate restart was requested", out)
                    self.assertEqual(self.power_calls, power_before_cancel)
                    self.assertEqual(self.writes, [self.after])
                    self.boot_id += "x"
                    self.assertEqual(self.run_request("cancel")[0], 0)

    def test_failed_schedule_restores_and_uncertain_schedule_preserves(self):
        self.use_os("linux")
        self.reboot_status = 5
        status, out = self.run_request("boot-order")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("the previous UEFI boot order was restored", out)
        self.assertEqual(self.writes, [self.after, self.before])
        self.reboot_status = None
        status, out = self.run_request("boot-order")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("ERR power-unknown", out)
        self.assertEqual(self.order, self.after)
        self.assertTrue(os.path.isfile(wol._boot_order_path()))

    def test_failed_immediate_reboot_leaves_linux_cancellable_and_rolls_back_windows(self):
        self.immediate_status = 5
        for os_name in ("linux", "windows"):
            with self.subTest(os=os_name):
                self.use_os(os_name)
                status, out = self.run_request("boot-order", b"now\n")
                self.assertEqual(status, wol.EXIT_FAIL)
                self.assertIn("immediate restart exited 5", out)
                if os_name == "linux":
                    self.assertEqual(self.order, self.after)
                    self.assertEqual(self.run_request("cancel")[0], 0)
                self.assertEqual(self.writes, [self.after, self.before])
                self.assertFalse(os.path.lexists(wol._boot_order_path()))

    def test_cancel_does_not_overwrite_a_separately_changed_order(self):
        self.use_os("windows")
        self.assertEqual(self.run_request("boot-order")[0], 0)
        self.order = (self.before[2], self.before[0], self.before[1])
        status, out = self.run_request("cancel")
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("UEFI boot order changed separately", out)
        self.assertFalse(self.scheduled)
        self.assertEqual(self.writes, [self.after])

    def test_linux_cancel_racing_the_restart_deadline_does_not_restore(self):
        for where, expected in (("gone", "no pending restart was confirmed"), ("started", "in-progress restart")):
            with self.subTest(where=where):
                self.use_os("linux")
                self.assertEqual(self.run_request("boot-order")[0], 0)
                self.cancel_at_expiry = where
                _, out = self.run_request("cancel")
                self.assertIn(expected, out)
                self.assertEqual(self.writes, [self.after])
                self.boot_id += "x"
                self.assertEqual(self.run_request("cancel")[0], 0)

    def test_windows_rechecks_firmware_after_acquiring_the_boot_identifier(self):
        self.use_os("windows")
        external_order = (self.before[2], self.before[0], self.before[1])

        def other_writer(firmware):
            self.order = external_order
            return self.boot_id

        with mock.patch.object(wol.FirmwareBootOrder, "boot_id", other_writer):
            status, out = self.run_request("boot-order")
        self.assertEqual(status, wol.EXIT_FAIL, out)
        self.assertIn("UEFI boot order changed before the switch", out)
        self.assertEqual(self.order, external_order)
        self.assertEqual((self.writes, self.power_calls), ([], []))
        self.assertFalse(os.path.lexists(wol._boot_order_path()))

    def test_no_firmware_write_when_request_policy_permissions_or_boot_next_conflict(self):
        for os_name in ("linux", "windows"):
            with self.subTest(os=os_name):
                self.use_os(os_name)
                self.assertIn("ERR boot-mode-changed", self.run_request("boot")[1])
                self.one_time = True
                self.assertIn("ERR boot-pending", self.run_request("boot-order")[1])
                self.one_time = False
                if os_name == "linux":
                    self.sudo_allows_orders = False
                    self.assertIn("ERR boot-not-allowed", self.run_request("boot-order")[1])
                    self.cancel_at_expiry = "started"
                    self.assertIn("in-progress restart", self.run_request("boot-order")[1])
                    self.cancel_at_expiry = None
                wol.write_boot_setting(wol.boot_local_path("boot-mode"), b"next\n")
                self.assertIn("ERR boot-mode-changed", self.run_request("boot-order")[1])
                self.assertEqual((self.writes, self.power_calls), ([], []))


    # What was started last stays the default, however it was started (order mode).

    def keep(self):
        out = io.StringIO()
        return wol.setup_boot_mode(["keep"], out, self.os_name), out.getvalue()

    def test_linux_started_from_the_firmware_menu_becomes_the_default(self):
        self.use_os("linux")
        self.order = ("0000", "0002", "0001")                  # Windows is the default, Fedora was picked by hand
        self.before, self.after = ("0002", "0000", "0001"), self.order
        self.assertEqual(self.keep()[0], wol.EXIT_OK)
        self.assertEqual(self.order, ("0002", "0000", "0001"))
        self.assertEqual(self.power_calls, [])
        status, out = self.keep()                              # already first: nothing is written
        self.assertEqual((status, len(self.writes)), (wol.EXIT_OK, 1))
        self.assertIn("already", out)

    def test_linux_keep_writes_nothing_in_next_mode_during_a_switch_or_without_permission(self):
        self.use_os("linux")
        self.assertEqual(self.run_request("boot-order")[0], 0)
        self.assertEqual(self.keep()[0], wol.EXIT_OK)          # a switch is under way in this very start of the OS
        self.assertEqual(self.order, self.after)
        self.assertTrue(os.path.lexists(wol._boot_order_path()))
        self.boot_id += "x"                                    # the next start: the record is an old one
        self.sudo_allows_orders = False
        with self.assertRaisesRegex(wol.RequestError, "sudo permission"):
            self.keep()
        self.sudo_allows_orders, self.one_time = True, True
        with self.assertRaisesRegex(wol.RequestError, "next start"):
            self.keep()
        self.one_time = False
        wol.write_boot_setting(wol.boot_local_path("boot-mode"), b"next\n")
        self.assertEqual(self.keep()[0], wol.EXIT_OK)
        self.assertEqual(self.writes, [self.after])

    def test_keep_is_for_linux_only(self):
        self.use_os("windows")
        with self.assertRaisesRegex(wol.RequestError, "Linux"):
            self.keep()
        self.assertEqual(self.writes, [])

    def test_linux_order_mode_installs_a_service_of_this_account_and_next_removes_it(self):
        self.use_os("linux")
        wol.write_boot_setting(wol.boot_local_path("boot-mode"), b"next\n")
        folder = os.path.join(self.home, ".config", "systemd", "user")
        unit, wants = os.path.join(folder, wol.KEEP_UNIT), os.path.join(folder, "default.target.wants", wol.KEEP_UNIT)
        for linger, said in ((False, "sudo loginctl enable-linger example"), (True, "when this OS starts")):
            out = io.StringIO()
            with mock.patch.object(wol, "account_user", lambda: "example"), \
                    mock.patch.object(wol, "_linger_enabled", lambda user: linger):
                wol.setup_boot_mode(["order"], out, "linux")   # the second time over what is there already
            self.assertIn(said, out.getvalue())
        with open(unit, encoding="utf-8") as fh:
            text = fh.read()
        self.assertRegex(text, r'(?m)^ExecStart="[^"]+" "[^"]*wol\.py" setup boot mode keep$')
        self.assertNotIn("User=", text)
        self.assertEqual(os.path.realpath(wants), os.path.realpath(unit))
        wol.setup_boot_mode(["next"], io.StringIO(), "linux")
        self.assertFalse(os.path.lexists(unit) or os.path.lexists(wants))
        self.assertEqual(self.writes, [])

    def test_a_service_file_that_cannot_be_written_leaves_the_mode(self):
        self.use_os("linux")
        wol.write_boot_setting(wol.boot_local_path("boot-mode"), b"next\n")
        os.makedirs(os.path.join(self.home, ".config"), exist_ok=True)
        open(os.path.join(self.home, ".config", "systemd"), "w").close()
        with mock.patch.object(wol, "account_user", lambda: "example"), self.assertRaises(wol.RequestError):
            wol.setup_boot_mode(["order"], io.StringIO(), "linux")
        self.assertEqual(wol.boot_mode(), "next")

    def test_unit_words_are_quoted_for_systemd(self):
        self.assertEqual(wol._unit_word('/a b/%h/"q"\\z'), '"/a b/%%h/\\"q\\"\\\\z"')
        for word in ("/a\nExecStart=/bin/false", "/$HOME/x"):
            with self.assertRaises(wol.RequestError):
                wol._unit_word(word)

    def test_windows_order_mode_registers_a_system_task_that_runs_only_system_programs(self):
        self.use_os("windows")
        wol.setup_boot_mode(["order"], io.StringIO(), "windows")
        root = ElementTree.fromstring(self.tasks[wol.KEEP_TASK])
        ns = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"
        self.assertEqual([e.text for e in root.iter(ns + "UserId")], ["S-1-5-18"])
        self.assertEqual(len(list(root.iter(ns + "BootTrigger"))), 1)
        self.assertIn("EventID=27", "".join(e.text for e in root.iter(ns + "Subscription")))   # after fast startup
        run = " ".join(e.text for tag in ("Command", "Arguments") for e in root.iter(ns + tag))
        self.assertIn("displayorder '{bootmgr}' /addfirst", run)
        for own_file in ("wol.py", "python", self.home):       # a file of the account must not run as SYSTEM
            self.assertNotIn(own_file, run)
        self.assertEqual(self.writes, [])
        wol.setup_boot_mode(["next"], io.StringIO(), "windows")
        self.assertEqual((self.tasks, wol.boot_mode()), ({}, "next"))

    def test_windows_mode_is_kept_when_the_task_cannot_be_changed(self):
        self.use_os("windows")
        wol.write_boot_setting(wol.boot_local_path("boot-mode"), b"next\n")
        self.task_status["/Create"] = 1
        with self.assertRaisesRegex(wol.RequestError, "administrator"):
            wol.setup_boot_mode(["order"], io.StringIO(), "windows")
        self.assertEqual(wol.boot_mode(), "next")
        self.task_status["/Create"] = 0
        wol.setup_boot_mode(["order"], io.StringIO(), "windows")
        self.task_status["/Delete"] = 1
        with self.assertRaisesRegex(wol.RequestError, "administrator"):
            wol.setup_boot_mode(["next"], io.StringIO(), "windows")
        self.assertEqual(wol.boot_mode(), "order")

    def test_a_task_or_service_without_the_saved_mode_does_not_stay(self):
        for os_name in ("windows", "linux"):
            with self.subTest(os=os_name):
                self.use_os(os_name)
                mode = wol.boot_local_path("boot-mode")
                wol.write_boot_setting(mode, b"next\n")
                write = wol.write_boot_setting

                def fails(path, data):
                    if path == mode:
                        raise wol.RequestError("local-setup", "cannot save", wol.EXIT_FAIL)
                    write(path, data)

                with mock.patch.object(wol, "account_user", lambda: "example"), \
                        mock.patch.object(wol, "write_boot_setting", fails), \
                        self.assertRaisesRegex(wol.RequestError, "cannot save"):
                    wol.setup_boot_mode(["order"], io.StringIO(), os_name)
                self.assertEqual((self.tasks, os.path.lexists(wol._keep_unit_paths()[1])), ({}, False))

    def test_a_failure_undoes_only_what_was_not_there_and_ctrl_c_is_a_failure(self):
        self.use_os("windows")
        wol.setup_boot_mode(["order"], io.StringIO(), "windows")
        self.task_status["/Create"] = 1                        # order is saved already: its task is not taken away
        with self.assertRaises(wol.RequestError):
            wol.setup_boot_mode(["order"], io.StringIO(), "windows")
        self.assertIn(wol.KEEP_TASK, self.tasks)
        self.task_status["/Create"] = 0
        wol.setup_boot_mode(["next"], io.StringIO(), "windows")
        with mock.patch.object(wol, "write_boot_setting", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            wol.setup_boot_mode(["order"], io.StringIO(), "windows")
        self.assertEqual(self.tasks, {})

    def test_next_removes_a_task_that_was_left_though_next_is_saved(self):
        self.use_os("windows")                                 # killed between the two steps: nothing undid the first
        wol.write_boot_setting(wol.boot_local_path("boot-mode"), b"next\n")
        self.tasks[wol.KEEP_TASK] = "left"
        out = io.StringIO()
        with mock.patch.object(wol, "_keep_look", lambda *unused: "present" if self.tasks else "absent"):
            wol.setup_boot_mode(["next"], out, "windows")
        self.assertEqual(self.tasks, {})
        with mock.patch.object(wol, "_keep_look", lambda *unused: "unknown"):
            wol.setup_boot_mode(["next"], out, "windows")      # not an administrator: said, not taken for "gone"
        self.assertIn("cannot be told", out.getvalue())

    def test_a_task_that_cannot_be_looked_at_is_not_taken_for_removed(self):
        self.use_os("windows")
        with mock.patch.object(wol.os, "lstat", side_effect=PermissionError):
            self.assertEqual(wol._keep_look("windows", "x"), "unknown")
        self.task_status["/Delete"] = 1
        with mock.patch.object(wol, "_keep_look", lambda *unused: "unknown"), self.assertRaises(wol.RequestError):
            wol._remove_keep_task()
        with mock.patch.object(wol, "boot_mode", side_effect=wol.RequestError("local-setup", "x", wol.EXIT_FAIL)):
            self.assertTrue(wol._boot_mode_was_order())

    def test_the_task_writes_only_when_windows_is_not_first(self):
        xml = wol._keep_task_xml("B", "P")
        self.assertIn("if (-not ($o -match '^displayorder\\s+\\{bootmgr\\}')) { &amp; 'B' /set", xml)

    @unittest.skipUnless(os.name == "nt", "runs the task's own command line with a stand-in for bcdedit")
    def test_the_command_line_of_the_task_with_a_stand_in_for_bcdedit(self):
        fake, listing, log = (os.path.join(self.tmp, n) for n in ("bcd.cmd", "listing.txt", "log.txt"))
        with open(fake, "w", newline="\r\n") as fh:
            fh.write('@echo off\necho %%*>>"%s"\nif "%%1"=="/enum" type "%s"\nexit /b 0\n' % (log, listing))
        powershell = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
        root = ElementTree.fromstring(wol._keep_task_xml(fake, powershell))
        arguments = [e.text for e in root.iter() if e.tag.endswith("}Arguments")][0]
        for order, writes in ((("{bootmgr}", BCD_ID), 0), ((BCD_ID, "{bootmgr}"), 1)):
            with open(listing, "w") as fh:
                fh.write("identifier              {fwbootmgr}\ndisplayorder            %s\n%s%s\n" % (order[0], " " * 24, order[1]))
            open(log, "w").close()
            done = wol.subprocess.run('"%s" %s' % (powershell, arguments), stdin=wol.subprocess.DEVNULL, timeout=60)
            with open(log) as fh:
                ran = [line.strip() for line in fh if "/set" in line]
            self.assertEqual((done.returncode, len(ran)), (0, writes), order)
            self.assertEqual(ran, ["/set {fwbootmgr} displayorder {bootmgr} /addfirst"] * writes)

    def test_leaving_an_order_mode_of_0_7_that_never_had_a_task(self):
        self.use_os("windows")
        wol.setup_boot_mode(["next"], io.StringIO(), "windows")
        self.assertEqual(wol.boot_mode(), "next")


if __name__ == "__main__":
    unittest.main()
