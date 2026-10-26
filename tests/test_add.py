"""QA-2, QA-3: `wol add router` and `wol add device` ask for each value,
offer what can be read from the network this node is on, ask again after a
badly formed answer, refuse an existing name, save, and sync afterwards."""

import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import DEV_PC, NET_HOME, NODE_LAPTOP, NODE_MINI, NOW, entry, inventory, wol

# What the commands print on a MacBook (macOS, 2026-10-05; addresses replaced with documentation values).
ROUTE_GET_DEFAULT = """   route to: default
destination: default
       mask: default
    gateway: 198.51.100.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0 
"""
IFCONFIG_EN0 = """en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
	ether 00:00:5e:00:53:aa
	inet 198.51.100.23 netmask 0xffffff00 broadcast 198.51.100.255
	status: active
"""
ARP_N = "? (198.51.100.1) at 0:0:5e:0:53:2 on en0 ifscope [ethernet]\n"
# Linux: made up from memory of what `ip` prints, NOT from a real machine (no Linux node to take it from).
IP_ROUTE = "default via 198.51.100.1 dev eth0 proto dhcp metric 100 \n"
IP_ADDR = """2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP group default qlen 1000
    inet 198.51.100.23/24 brd 198.51.100.255 scope global dynamic noprefixroute eth0
       valid_lft 80000sec preferred_lft 80000sec
"""
IP_NEIGH = "198.51.100.1 dev eth0 lladdr 00:00:5e:00:53:02 REACHABLE\n"
# `route print -4` on a Windows 11 node with an English display language (2026-10-05), addresses and MACs replaced
# with documentation values, nothing else changed. The real output has CRLF line ends.
ROUTE_PRINT_REAL = """===========================================================================
Interface List
 12...........................Tailscale Tunnel
 15...00 00 5e 00 53 b1 ......Realtek Gaming 2.5GbE Family Controller
 18...00 00 5e 00 53 b2 ......Intel(R) Wi-Fi 6E AX210 160MHz
  4...00 00 5e 00 53 b3 ......Microsoft Wi-Fi Direct Virtual Adapter #3
 19...00 00 5e 00 53 b4 ......Bluetooth Device (Personal Area Network)
  1...........................Software Loopback Interface 1
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      198.51.100.1      198.51.100.2     25
     203.0.113.1  255.255.255.255         On-link      203.0.113.1    261
   203.0.113.2  255.255.255.255         On-link      203.0.113.1      5
  203.0.113.3  255.255.255.255         On-link      203.0.113.1      5
    203.0.113.4  255.255.255.255         On-link      203.0.113.1      5
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
        127.0.0.1  255.255.255.255         On-link         127.0.0.1    331
  127.255.255.255  255.255.255.255         On-link         127.0.0.1    331
      198.51.100.0    255.255.255.0         On-link       198.51.100.2    281
      198.51.100.2  255.255.255.255         On-link       198.51.100.2    281
    198.51.100.255  255.255.255.255         On-link       198.51.100.2    281
        224.0.0.0        240.0.0.0         On-link         127.0.0.1    331
        224.0.0.0        240.0.0.0         On-link       198.51.100.2    281
  255.255.255.255  255.255.255.255         On-link         127.0.0.1    331
  255.255.255.255  255.255.255.255         On-link       198.51.100.2    281
===========================================================================
Persistent Routes:
  None
"""
# Made up, NOT from a real machine: a second interface whose rows come first and whose default route costs more,
# so that the interface of the cheapest default route has to be picked, and a static route through that interface
# to another network before its own subnet row. The Korean variant in the test replaces
# the words on the assumption that a display language changes only those; only the numeric columns are read.
ROUTE_PRINT = """===========================================================================
Interface List
 12...00 00 5e 00 53 bb ......Intel(R) Ethernet Controller
  1...........................Software Loopback Interface 1
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      203.0.113.1     203.0.113.40     90
          0.0.0.0          0.0.0.0     198.51.100.1    198.51.100.10     25
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
      203.0.113.0    255.255.255.0         On-link      203.0.113.40    291
        192.0.2.0    255.255.255.0     198.51.100.1    198.51.100.10     26
     198.51.100.0    255.255.255.0         On-link     198.51.100.10    281
    198.51.100.10  255.255.255.255         On-link     198.51.100.10    281
   198.51.100.255  255.255.255.255         On-link     198.51.100.10    281
        224.0.0.0        240.0.0.0         On-link     198.51.100.10    281
  255.255.255.255  255.255.255.255         On-link     198.51.100.10    281
===========================================================================
Persistent Routes:
  None
"""
# Windows `arp -a` in the shape the previous task's tests use; not taken from a machine in this task.
ARP_A = """
Interface: 198.51.100.10 --- 0xc
  Internet Address      Physical Address      Type
  198.51.100.1          00-00-5e-00-53-02     dynamic
"""


class Proc:
    def __init__(self, out, rc=0):
        self.stdout, self.stderr, self.returncode = out.encode(), b"", rc


def fake_runner(table):
    def run(argv):
        for prefix, out in table:
            if argv[:len(prefix)] == prefix:
                return Proc(out)
        raise OSError("no such program: %s" % argv[0])
    return run


class CurrentNetworkTest(unittest.TestCase):
    def test_macos(self):
        run = fake_runner([(["route", "-n", "get", "default"], ROUTE_GET_DEFAULT), (["ifconfig", "en0"], IFCONFIG_EN0),
                           (["arp", "-n", "198.51.100.1"], ARP_N)])
        self.assertEqual(wol.current_network(run, "darwin", toucher=lambda ip: None),
                         {"gateway_ip": "198.51.100.1", "gateway_mac": "00:00:5e:00:53:02", "broadcast": "198.51.100.255"})

    def test_linux(self):
        run = fake_runner([(["ip", "-4", "route", "show", "default"], IP_ROUTE), (["ip", "-4", "addr", "show", "dev", "eth0"], IP_ADDR),
                           (["ip", "neigh", "show", "198.51.100.1"], IP_NEIGH)])
        self.assertEqual(wol.current_network(run, "linux", toucher=lambda ip: None),
                         {"gateway_ip": "198.51.100.1", "gateway_mac": "00:00:5e:00:53:02", "broadcast": "198.51.100.255"})

    def test_windows_real_output(self):
        arp = ARP_A.replace("198.51.100.10 ---", "198.51.100.2 ---")
        for text in (ROUTE_PRINT_REAL, ROUTE_PRINT_REAL.replace("\n", "\r\n")):
            run = fake_runner([(["route", "print", "-4"], text), (["arp", "-a", "198.51.100.1"], arp)])
            self.assertEqual(wol.current_network(run, "win32", toucher=lambda ip: None),
                             {"gateway_ip": "198.51.100.1", "gateway_mac": "00:00:5e:00:53:02", "broadcast": "198.51.100.255"})

    def test_windows_in_any_display_language(self):
        korean = ROUTE_PRINT.replace("On-link", "연결됨").replace("Active Routes:", "활성 경로:")
        for text in (ROUTE_PRINT, korean):
            run = fake_runner([(["route", "print", "-4"], text), (["arp", "-a", "198.51.100.1"], ARP_A)])
            self.assertEqual(wol.current_network(run, "win32", toucher=lambda ip: None),
                             {"gateway_ip": "198.51.100.1", "gateway_mac": "00:00:5e:00:53:02", "broadcast": "198.51.100.255"})

    def test_what_cannot_be_read_is_left_out(self):
        def no_program(argv):
            raise OSError("not found")
        for platform in ("darwin", "linux", "win32"):
            self.assertEqual(wol.current_network(no_program, platform, toucher=lambda ip: None), {})
        run = fake_runner([(["route", "-n", "get", "default"], "route: writing to routing socket: not in table\n")])
        self.assertEqual(wol.current_network(run, "darwin", toucher=lambda ip: None), {})
        # gateway known, but no interface line and no ARP entry: only the gateway is offered
        run = fake_runner([(["route", "-n", "get", "default"], "    gateway: 198.51.100.1\n"), (["arp"], "")])
        self.assertEqual(wol.current_network(run, "darwin", toucher=lambda ip: None), {"gateway_ip": "198.51.100.1"})

    def test_an_interface_name_from_the_output_is_checked_before_it_is_used(self):
        seen = []

        def run(argv):
            seen.append(argv)
            if argv[0] == "route":
                return Proc("    gateway: 198.51.100.1\n  interface: en0;id\n")
            return Proc("")
        self.assertEqual(wol.current_network(run, "darwin", toucher=lambda ip: None), {"gateway_ip": "198.51.100.1"})
        self.assertFalse([a for a in seen if a[0] == "ifconfig"])


class _Base(unittest.TestCase):
    ENTRIES = (entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC), entry("node", "mini", NODE_MINI),
               entry("node", "laptop", NODE_LAPTOP))

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp})
        self.env.start()
        with open(os.path.join(self.tmp, "node"), "w") as fh:
            fh.write("laptop\n")
        wol.save_inventory_file(wol.inventory_path(), wol.validate_inventory(inventory(*self.ENTRIES), NOW))
        self.events = []
        self.detected = {"gateway_ip": "198.51.100.1", "gateway_mac": "00:00:5e:00:53:02", "broadcast": "198.51.100.255"}
        self.node_calls = []

    def tearDown(self):
        self.env.stop()
        shutil.rmtree(self.tmp)

    def file_bytes(self):
        with open(wol.inventory_path(), "rb") as fh:
            return fh.read()

    def inv(self):
        return wol.load_inventory_file(wol.inventory_path())

    def run_cli(self, argv, answers):
        """Run with the given answers; returns (status, stdout, stderr, prompts asked)."""
        answers, prompts = list(answers), []

        def ask(prompt):
            prompts.append(prompt)
            self.events.append("ask")
            if not answers:
                raise EOFError
            return answers.pop(0)

        def add_node(name):
            self.node_calls.append(name)
            return wol.EXIT_OK
        out, err = io.StringIO(), io.StringIO()
        status = wol.main(list(argv), stdout=out, stderr=err, ask_fn=ask, detect_fn=lambda: dict(self.detected),
                          add_node_fn=add_node, sync_fn=lambda: self.events.append("sync") or [("mini", "in sync")],
                          wake_fn=lambda *a: self.fail("woke something"), check_fn=lambda c: False)
        self.leftover = answers
        return status, out.getvalue(), err.getvalue(), prompts


class AddRouterTest(_Base):
    def test_defaults_come_from_the_network_this_node_is_on(self):
        status, out, err, prompts = self.run_cli(["add", "router"], ["office", "", "", "", "", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(wol.live(self.inv(), "net")["office"],
                         {"gateway_ip": "198.51.100.1", "gateway_mac": "00:00:5e:00:53:02", "broadcast": "198.51.100.255"})
        self.assertEqual(len(prompts), 6)                                     # name, gateway, MAC, broadcast, port, forwarded
        for value in self.detected.values():
            self.assertTrue([p for p in prompts if "[%s]" % value in p], value)
        self.assertEqual(self.inv()["entries"]["net/office"]["by"], "laptop")
        self.assertIn("added router office", out)

    def test_typed_values_win_and_the_port_is_kept(self):
        status, _, err, _ = self.run_cli(["add", "router"], ["lab", "203.0.113.1", "00-00-5E-00-53-07", "203.0.113.255", "7", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(wol.live(self.inv(), "net")["lab"],
                         {"gateway_ip": "203.0.113.1", "gateway_mac": "00:00:5e:00:53:07", "broadcast": "203.0.113.255", "port": 7})

    def test_nothing_readable_means_no_defaults_and_empty_answers_are_asked_again(self):
        self.detected = {}
        status, out, err, prompts = self.run_cli(["add", "router"],
                                                 ["lab", "", "203.0.113.1", "00:00:5e:00:53:07", "203.0.113.255", "", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertNotIn("[", "".join(prompts[:4]))                           # no default shown
        self.assertEqual(len(prompts), 7)                                     # the empty gateway answer was asked again
        self.assertNotIn("port", wol.live(self.inv(), "net")["lab"])

    def test_badly_formed_answers_are_asked_again(self):
        answers = ["-x", "bad name", "lab",                                   # name
                   "203.0.113.999", "203.0.113.1",                            # gateway
                   "00:00:5e:00:53", "00:00:5e:00:53:07",                     # MAC
                   "nope", "203.0.113.255",                                   # broadcast
                   "0", "70000", "x", "9",                                    # port
                   ""]                                                        # forwarded: none
        status, out, err, prompts = self.run_cli(["add", "router"], answers)
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(len(prompts), len(answers))
        self.assertEqual(self.leftover, [])
        self.assertEqual(wol.live(self.inv(), "net")["lab"]["port"], 9)

    def test_an_existing_name_is_refused(self):
        before = self.file_bytes()
        status, _, err, prompts = self.run_cli(["add", "router"], ["home", "", "", "", ""])
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertIn("already", err)
        self.assertEqual(len(prompts), 1)                                     # stopped right after the name
        self.assertEqual(self.file_bytes(), before)

    def test_a_name_taken_while_the_questions_were_asked_is_refused_at_save(self):
        answers = ["office", "", "", "", "", ""]

        def ask(prompt):
            if len(answers) == 1:              # before the last answer, a sync brings in an entry of that name
                wol.save_inventory_file(wol.inventory_path(),
                                        wol.set_entry(self.inv(), "net", "office", NET_HOME, "mini", NOW))
            return answers.pop(0)
        out, err = io.StringIO(), io.StringIO()
        status = wol.main(["add", "router"], stdout=out, stderr=err, ask_fn=ask, detect_fn=lambda: dict(self.detected),
                          sync_fn=lambda: [])
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertIn("already", err.getvalue())
        self.assertEqual(self.inv()["entries"]["net/office"]["by"], "mini")   # the other node's entry was not overwritten
        self.assertEqual(wol.live(self.inv(), "net")["office"], NET_HOME)

    def test_a_command_word_is_asked_again(self):
        status, out, err, prompts = self.run_cli(["add", "router"], ["list", "lab", "", "", "", "", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertIn("command word", out)
        self.assertIn("lab", wol.live(self.inv(), "net"))

    def test_sync_before_asking_and_once_after_saving(self):
        self.run_cli(["add", "router"], ["office", "", "", "", "", ""])
        self.assertEqual(self.events, ["sync"] + ["ask"] * 6 + ["sync"])

    def test_end_of_input_cancels_and_changes_nothing(self):
        before = self.file_bytes()
        status, out, err, _ = self.run_cli(["add", "router"], ["office", ""])
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("cancelled", out + err)
        self.assertEqual(self.file_bytes(), before)
        self.assertEqual(self.events.count("sync"), 1)                        # nothing saved, nothing to send

    def test_a_node_without_a_name_cannot_add(self):
        os.remove(os.path.join(self.tmp, "node"))
        status, _, err, prompts = self.run_cli(["add", "router"], ["office"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("no name", err)
        self.assertEqual(prompts, [])

    def test_usage(self):
        before = self.file_bytes()
        for argv in (["add"], ["add", "thing"], ["add", "router", "x"], ["add", "net"], ["-n", "add", "router"]):
            self.events.clear()
            status, _, err, prompts = self.run_cli(argv, [])
            self.assertEqual(status, wol.EXIT_USAGE, argv)
            self.assertEqual((self.events, prompts), ([], []), argv)
        self.assertEqual(self.file_bytes(), before)
        self.assertIn("wol add router|node|device", wol.USAGE)


class LocalFileProblemsTest(_Base):
    """A local file that cannot be used is a configuration failure (3), as
    for list and edit; only what the user asked for wrongly is 2."""

    def test_broken_inventory_is_exit_3(self):
        for text in ("{broken", '{"format": %d, "entries": {}}' % (wol.FORMAT_VERSION + 1)):
            with open(wol.inventory_path(), "w") as fh:
                fh.write(text)
            for argv in (["add", "router"], ["add", "device"], ["remove", "device", "pc"], ["remove", "router", "home"]):
                status, _, err, prompts = self.run_cli(argv, ["x", "y"])
                self.assertEqual(status, wol.EXIT_FAIL, (argv, text))
                self.assertIn("local inventory", err, (argv, text))
                self.assertEqual(prompts, [], (argv, text))

    def test_bad_node_name_file_is_exit_3(self):
        with open(os.path.join(self.tmp, "node"), "w") as fh:
            fh.write("bad name\n")
        for argv in (["add", "router"], ["remove", "device", "pc"]):
            status, _, err, prompts = self.run_cli(argv, ["x"])
            self.assertEqual((status, prompts), (wol.EXIT_FAIL, []), argv)
            self.assertIn("local inventory", err)

    def test_what_was_asked_wrongly_is_still_exit_2(self):
        self.assertEqual(self.run_cli(["add", "router"], ["home"])[0], wol.EXIT_USAGE)
        self.assertEqual(self.run_cli(["add", "device"], ["pc"])[0], wol.EXIT_USAGE)
        self.assertEqual(self.run_cli(["remove", "device", "nope"], [])[0], wol.EXIT_USAGE)
        self.assertEqual(self.run_cli(["remove", "node", "laptop"], [])[0], wol.EXIT_USAGE)


class AddDeviceTest(_Base):
    def test_asks_and_saves_with_the_only_router_as_default(self):
        status, out, err, prompts = self.run_cli(["add", "device"], ["nas", "00-00-5E-00-53-20", "", "192.0.2.30", "", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(wol.live(self.inv(), "dev")["nas"],
                         {"mac": "00:00:5e:00:53:20", "net": "home", "check": "tcp:192.0.2.30:22"})
        self.assertIn("[home]", prompts[2])
        self.assertEqual(self.events, ["sync"] + ["ask"] * 6 + ["sync"])
        self.assertEqual(self.node_calls, [])                                 # the last answer was empty = no

    def test_no_check(self):
        status, _, err, prompts = self.run_cli(["add", "device"], ["nas", "00:00:5e:00:53:20", "home", "", "n"])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(wol.live(self.inv(), "dev")["nas"], {"mac": "00:00:5e:00:53:20", "net": "home"})
        self.assertEqual(len(prompts), 5)                                     # no port question without a host

    def test_the_network_must_be_a_registered_router(self):
        inv = wol.set_entry(self.inv(), "net", "office", dict(NET_HOME, gateway_ip="198.51.100.1"), "laptop", NOW)
        wol.save_inventory_file(wol.inventory_path(), inv)
        status, out, err, prompts = self.run_cli(["add", "device"],
                                                 ["nas", "00:00:5e:00:53:20", "", "garage", "office", "", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(wol.live(self.inv(), "dev")["nas"]["net"], "office")
        self.assertNotIn("[", prompts[2].split(":")[0].replace("(home, office)", ""))   # two routers: no default
        self.assertIn("home", prompts[2])
        self.assertIn("office", prompts[2])

    def test_without_a_router_it_says_to_add_one_first(self):
        wol.save_inventory_file(wol.inventory_path(), wol.validate_inventory(inventory(entry("node", "laptop", NODE_LAPTOP)), NOW))
        before = self.file_bytes()
        status, _, err, prompts = self.run_cli(["add", "device"], ["nas"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("wol add router", err)
        self.assertEqual(prompts, [])
        self.assertEqual(self.file_bytes(), before)

    def test_existing_and_command_word_names(self):
        before = self.file_bytes()
        status, _, err, prompts = self.run_cli(["add", "device"], ["pc"])
        self.assertEqual((status, len(prompts)), (wol.EXIT_USAGE, 1))
        self.assertIn("already", err)
        self.assertEqual(self.file_bytes(), before)
        for word in wol.ACTIONS:
            status, out, err, _ = self.run_cli(["add", "device"], [word])     # asked again, then input ends
            self.assertIn("command word", out, word)
            self.assertEqual(self.file_bytes(), before, word)

    def test_yes_to_also_a_node_runs_the_node_steps_for_the_same_name(self):
        status, out, err, prompts = self.run_cli(["add", "device"], ["nas", "00:00:5e:00:53:20", "", "", "y"])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertIn("node", prompts[-1])
        self.assertIn("[y/N]", prompts[-1])
        self.assertEqual(self.node_calls, ["nas"])
        self.assertIn("nas", wol.live(self.inv(), "dev"))                     # the device was saved before the node steps

    def test_yes_reaches_the_real_node_steps_with_the_same_name(self):
        seen = []
        answers = ["nas", "00:00:5e:00:53:20", "", "", "y"]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wol.NodeSetup, "add_node", lambda setup, name=None: seen.append((setup.me, name)) or wol.EXIT_OK):
            status = wol.main(["add", "device"], stdout=out, stderr=err, ask_fn=lambda p: answers.pop(0),
                              detect_fn=dict, sync_fn=lambda: [])
        self.assertEqual((status, seen), (wol.EXIT_OK, [("laptop", "nas")]))    # not None: the name is not asked again

    def test_add_node_reaches_the_real_node_steps(self):
        seen = []
        with mock.patch.object(wol.NodeSetup, "add_node", lambda setup, name=None: seen.append((setup.me, name)) or wol.EXIT_OK):
            status = wol.main(["add", "node"], stdout=io.StringIO(), stderr=io.StringIO(), ask_fn=lambda p: self.fail("asked"),
                              sync_fn=lambda: self.events.append("sync") or [])
        self.assertEqual((status, seen, self.events), (wol.EXIT_OK, [("laptop", None)], ["sync"]))

    def test_a_device_that_is_already_a_node_is_not_asked(self):
        status, _, err, prompts = self.run_cli(["add", "device"], ["mini", "00:00:5e:00:53:21", "", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(len(prompts), 4)
        self.assertEqual(self.node_calls, [])


if __name__ == "__main__":
    unittest.main()
