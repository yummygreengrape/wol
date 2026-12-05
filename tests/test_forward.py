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
import re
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

    def test_what_is_written_is_the_current_format(self):
        # (format 2 when these fields came; format 3 since the boot entry, see test_dualboot)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "inventory.json")
        wol.save_inventory_file(path, wol.validate_inventory(format_one(entry("net", "home", NET_HOME)), NOW))
        with open(path, "rb") as fh:
            self.assertEqual(json.loads(fh.read())["format"], wol.FORMAT_VERSION)
        self.assertGreaterEqual(wol.FORMAT_VERSION, 2)
        self.assertEqual(wol.empty_inventory()["format"], wol.FORMAT_VERSION)


class FormatOneTest(unittest.TestCase):
    """QA-2: format 1 is read wherever a list comes in, and written as the current format (2, then 3)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        self.path = os.path.join(self.tmp, "inventory.json")

    def write_raw(self, obj):
        with open(self.path, "w") as fh:
            json.dump(obj, fh)

    def test_a_format_1_file_is_read_and_saved_as_the_current_format(self):
        self.write_raw(format_one(entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC)))
        inv = wol.load_inventory_file(self.path, NOW)
        self.assertEqual(inv["format"], wol.FORMAT_VERSION)
        self.assertEqual(inv["entries"]["dev/pc"]["data"], DEV_PC)
        wol.save_inventory_file(self.path, wol.set_entry(inv, "net", "home", NET_FWD, "laptop", NOW))
        with open(self.path) as fh:
            saved = json.load(fh)
        self.assertEqual((saved["format"], saved["entries"]["net/home"]["data"]), (wol.FORMAT_VERSION, NET_FWD))

    def test_a_format_1_push_is_merged(self):
        wol.save_inventory_file(self.path, wol.validate_inventory(sample_inventory(), NOW))
        body = json.dumps(format_one(entry("dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:11"), ts=NOW))).encode()
        out = io.BytesIO()
        status = wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 push"}, io.BytesIO(body), out, self.path, now=NOW)
        self.assertEqual(status, wol.EXIT_OK, out.getvalue())
        with open(self.path) as fh:
            saved = json.load(fh)
        self.assertEqual(saved["format"], wol.FORMAT_VERSION)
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



# ---- waking (DEV-2) ---------------------------------------------------------

NODE_WIN_HOME = {"ssh": "User@192.0.2.10", "net": "home", "accept": True, "os": "windows"}
NODE_LAPTOP_AWAY = {"ssh": "user@203.0.113.7", "net": "", "accept": True, "os": "macos"}
MAC = "00:00:5e:00:53:10"
RELAY_OK = (0, "OK sent pc (00:00:5e:00:53:10) -> 192.0.2.255:9", b"", "")
SSH_DOWN = (255, "", b"", "ssh: connect timed out")


def wake_inv(net, dev=DEV_PC, relays=True):
    nodes = [entry("node", "laptop", NODE_LAPTOP_AWAY)]
    if relays:
        nodes += [entry("node", "mini", NODE_MINI), entry("node", "win", NODE_WIN_HOME)]
    return wol.validate_inventory(inventory(entry("net", "home", net), entry("dev", "pc", dev), *nodes), NOW)


def inside(net):
    return True, "inside"


def outside(net):
    return False, "gateway has a different MAC"


class Calls:
    """Stands in for the ssh transport, the broadcast and the forwarded send, and keeps the order they were used in."""

    def __init__(self, relay=(), forward_error=None, send_error=None):
        self.order, self.relay, self.forward_error, self.send_error = [], list(relay), forward_error, send_error

    def transport(self, dest, request, stdin_bytes=b""):
        self.order.append(("relay", dest))
        return self.relay.pop(0) if self.relay else SSH_DOWN

    def send(self, mac, broadcast, port):
        self.order.append(("direct", broadcast, port))
        if self.send_error:
            raise self.send_error

    def forward(self, name, dev, net):
        self.order.append(("forward", name))
        if self.forward_error:
            raise self.forward_error
        return wol.forward_message(name, dev, net, None)

    def wake(self, inv, in_network_fn):
        return wol.wake_device("pc", inv, "laptop", in_network_fn, self.send, self.transport, forward_fn=self.forward)


class CurrentMethodTest(unittest.TestCase):
    """QA-3: a router that does not say forward wakes as before, line for line. The expected lines and exit codes
    were taken from the base commit afa87fb (evidence/base-logs-afa87fb.txt of the task)."""

    CASES = {
        "direct": (inside, [], True,
                   (0, ["sent pc (00:00:5e:00:53:10) -> 192.0.2.255:9"])),
        "relay ok": (outside, [(255, "", b"", "ssh: connect to host timed out"), RELAY_OK], True,
                     (0, ["direct: not inside home: gateway has a different MAC",
                          "via mini: unreachable (ssh exit 255): ssh: connect to host timed out",
                          "via win: sent pc (00:00:5e:00:53:10) -> 192.0.2.255:9"])),
        "relay all fail": (outside, [(0, "ERR not-in-network not inside home: no ARP entry", b"", ""), SSH_DOWN], True,
                           (3, ["direct: not inside home: gateway has a different MAC",
                                "via mini: refused: not-in-network not inside home: no ARP entry",
                                "via win: unreachable (ssh exit 255): ssh: connect timed out",
                                "wol: could not wake pc"])),
        "no candidates": (outside, [], False,
                          (3, ["direct: not inside home: gateway has a different MAC",
                               "wol: no node in network home accepts requests"])),
    }

    def test_the_lines_and_the_exit_status_are_those_of_the_base_commit(self):
        for net in (NET_HOME, dict(NET_HOME, forward="203.0.113.5:40009"),          # a destination, but not chosen
                    dict(NET_HOME, wake="relay", forward="203.0.113.5:40009")):
            for name, (where, relay, relays, wanted) in self.CASES.items():
                with self.subTest(net=net, case=name):
                    calls = Calls(relay)
                    self.assertEqual(calls.wake(wake_inv(net, DEV_FWD, relays), where), wanted)
                    self.assertNotIn("forward", [c[0] for c in calls.order])


class ForwardMethodTest(unittest.TestCase):
    """QA-4: a router that says forward: inside its network only the broadcast; outside (or when the broadcast
    cannot be sent) the forwarded send and the relay both, neither waiting on nor skipping the other."""

    FWD_LINE = "forward: sent pc (00:00:5e:00:53:10) -> 203.0.113.5:40009"
    DIRECT_NO = "direct: not inside home: gateway has a different MAC"

    def test_inside_its_network_only_the_broadcast(self):
        calls = Calls()
        self.assertEqual(calls.wake(wake_inv(NET_FWD), inside), (0, ["sent pc (00:00:5e:00:53:10) -> 192.0.2.255:9"]))
        self.assertEqual(calls.order, [("direct", "192.0.2.255", 9)])

    def test_outside_both_are_sent(self):
        calls = Calls([RELAY_OK])
        self.assertEqual(calls.wake(wake_inv(NET_FWD), outside),
                         (0, [self.DIRECT_NO, self.FWD_LINE, "via mini: sent pc (00:00:5e:00:53:10) -> 192.0.2.255:9"]))
        self.assertEqual(calls.order, [("forward", "pc"), ("relay", "user@192.0.2.3")])

    def test_a_broadcast_that_cannot_be_sent_counts_as_outside(self):
        calls = Calls([RELAY_OK], send_error=OSError(65, "No route to host"))
        status, log = calls.wake(wake_inv(NET_FWD), inside)
        self.assertEqual(status, 0)
        self.assertEqual([c[0] for c in calls.order], ["direct", "forward", "relay"])
        self.assertEqual(log[1:], [self.FWD_LINE, "via mini: sent pc (00:00:5e:00:53:10) -> 192.0.2.255:9"])

    def test_a_forwarded_send_that_fails_does_not_stop_the_relay(self):
        calls = Calls([RELAY_OK], forward_error=OSError("cannot resolve wol.example.net: no such name"))
        self.assertEqual(calls.wake(wake_inv(NET_FWD), outside),
                         (0, [self.DIRECT_NO, "forward: cannot resolve wol.example.net: no such name",
                              "via mini: sent pc (00:00:5e:00:53:10) -> 192.0.2.255:9"]))

    def test_a_relay_that_fails_does_not_undo_the_forwarded_send(self):
        calls = Calls([SSH_DOWN, SSH_DOWN])
        self.assertEqual(calls.wake(wake_inv(NET_FWD), outside),
                         (0, [self.DIRECT_NO, self.FWD_LINE,
                              "via mini: unreachable (ssh exit 255): ssh: connect timed out",
                              "via win: unreachable (ssh exit 255): ssh: connect timed out"]))

    def test_both_failing_is_a_failure(self):
        calls = Calls([SSH_DOWN, SSH_DOWN], forward_error=OSError("Network is unreachable"))
        self.assertEqual(calls.wake(wake_inv(NET_FWD), outside),
                         (3, [self.DIRECT_NO, "forward: Network is unreachable",
                              "via mini: unreachable (ssh exit 255): ssh: connect timed out",
                              "via win: unreachable (ssh exit 255): ssh: connect timed out",
                              "wol: could not wake pc"]))

    def test_without_a_node_to_ask_the_forwarded_send_alone(self):
        calls = Calls()
        self.assertEqual(calls.wake(wake_inv(NET_FWD, relays=False), outside),
                         (0, [self.DIRECT_NO, self.FWD_LINE, "wol: no node in network home accepts requests"]))
        calls = Calls(forward_error=OSError("Network is unreachable"))
        self.assertEqual(calls.wake(wake_inv(NET_FWD, relays=False), outside),
                         (3, [self.DIRECT_NO, "forward: Network is unreachable",
                              "wol: no node in network home accepts requests"]))

    def test_the_device_port_comes_first(self):
        self.assertEqual(Calls([RELAY_OK]).wake(wake_inv(NET_FWD, DEV_FWD), outside)[1][1],
                         "forward: sent pc (00:00:5e:00:53:10) -> 203.0.113.5:40010")

    def test_a_request_from_another_node_never_goes_out_through_the_forwarding(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp)
        path = os.path.join(tmp, "inventory.json")
        wol.save_inventory_file(path, wake_inv(NET_FWD, DEV_FWD))
        sent = []
        from unittest import mock
        with mock.patch.object(wol, "send_forward", side_effect=AssertionError("serve sent through the forwarding")), \
                mock.patch.object(wol, "resolve_ipv4", side_effect=AssertionError("serve looked a name up")):
            for where, first in ((outside, b"ERR not-in-network"), (inside, b"OK sent pc")):
                out = io.BytesIO()
                wol.serve({"SSH_ORIGINAL_COMMAND": "wol/1 wake pc"}, io.BytesIO(b""), out, path, in_network_fn=where,
                          send_fn=lambda mac, bc, port: sent.append((mac, bc, port)), now=NOW)
                self.assertTrue(out.getvalue().startswith(first), out.getvalue())
        self.assertEqual(sent, [(MAC, "192.0.2.255", 9)])                    # the broadcast, once, from inside


class RealSendTest(unittest.TestCase):
    """QA-5: what a UDP socket on this machine actually receives."""

    def receiver(self):
        import socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind(("127.0.0.1", 0))
        sock.settimeout(5)
        return sock, sock.getsockname()[1]

    def test_the_magic_packet_arrives_at_the_router_port_or_the_device_port(self):
        router, router_port = self.receiver()
        device, device_port = self.receiver()
        net = dict(NET_HOME, wake="forward", forward="127.0.0.1:%d" % router_port)
        for dev, sock, port in ((DEV_PC, router, router_port), (dict(DEV_PC, forward_port=device_port), device, device_port)):
            message = wol.send_forward("pc", dev, net)
            self.assertEqual(message, "sent pc (%s) -> 127.0.0.1:%d" % (MAC, port))
            for _ in range(wol.WOL_COUNT):
                data, _ = sock.recvfrom(1024)
                self.assertEqual(data, wol.magic_packet(MAC))

    def test_a_name_is_looked_up_when_sending(self):
        sock, port = self.receiver()
        looked = []
        net = dict(NET_HOME, wake="forward", forward="wol.example.net:%d" % port)
        lookup = lambda host: looked.append(host) or "127.0.0.1"             # (no real name service is asked)
        self.assertEqual(wol.send_forward("pc", DEV_PC, net, lookup=lookup),
                         "sent pc (%s) -> wol.example.net:%d (127.0.0.1)" % (MAC, port))
        self.assertEqual(looked, ["wol.example.net"])
        self.assertEqual(sock.recvfrom(1024)[0], wol.magic_packet(MAC))

    def test_localhost_through_the_system_lookup(self):
        sock, port = self.receiver()                                         # (localhost comes from the hosts file)
        net = dict(NET_HOME, wake="forward", forward="localhost:%d" % port)
        self.assertEqual(wol.send_forward("pc", DEV_PC, net), "sent pc (%s) -> localhost:%d (127.0.0.1)" % (MAC, port))
        self.assertEqual(sock.recvfrom(1024)[0], wol.magic_packet(MAC))


class LookupFailureTest(unittest.TestCase):
    """ADV-2: a name that cannot be looked up, a lookup that does not end, a send the OS refuses: one line, and the
    relay still goes."""

    def test_a_name_that_is_not_found(self):
        import socket

        def lookup(host):
            raise socket.gaierror(8, "nodename nor servname provided, or not known")
        net = dict(NET_HOME, wake="forward", forward="wol.example.net:9")
        with self.assertRaises(OSError) as cm:
            wol.send_forward("pc", DEV_PC, net, lookup=lookup)
        self.assertEqual(str(cm.exception), "cannot resolve wol.example.net: [Errno 8] nodename nor servname provided, "
                                            "or not known")

    def test_a_lookup_that_does_not_end_is_given_up_and_the_relay_goes_on(self):
        import threading
        import time
        release = threading.Event()
        self.addCleanup(release.set)
        net = dict(NET_HOME, wake="forward", forward="wol.example.net:9")

        def stuck(host):
            release.wait(30)
            return "127.0.0.1"
        calls = Calls([RELAY_OK])
        forward = lambda name, dev, n: wol.send_forward(name, dev, n, lookup=stuck, timeout=0.2)
        start = time.monotonic()
        status, log = wol.wake_device("pc", wake_inv(net), "laptop", outside, calls.send, calls.transport, forward_fn=forward)
        took = time.monotonic() - start
        self.assertEqual(status, 0)
        self.assertEqual(log[1], "forward: no answer from the name lookup of wol.example.net within 0.2s")
        self.assertEqual(calls.order, [("relay", "user@192.0.2.3")])
        self.assertLess(took, 5)
        self.assertEqual(wol.FORWARD_RESOLVE_TIMEOUT, 3.0)

    def test_a_send_the_system_refuses(self):
        def refused(mac, ip, port):
            raise PermissionError(1, "Operation not permitted")
        net = dict(NET_HOME, wake="forward", forward="203.0.113.5:9")
        calls = Calls([RELAY_OK])
        forward = lambda name, dev, n: wol.send_forward(name, dev, n, send_fn=refused)
        status, log = wol.wake_device("pc", wake_inv(net), "laptop", outside, calls.send, calls.transport, forward_fn=forward)
        self.assertEqual((status, log[1]), (0, "forward: [Errno 1] Operation not permitted"))
        self.assertEqual(calls.order, [("relay", "user@192.0.2.3")])



# ---- asking and editing (DEV-3) ----------------------------------------------

from test_add import _Base as _AddBase  # noqa: E402


class AddRouterForwardTest(_AddBase):
    """QA-6: `wol add router` asks for the forwarded destination and, when there is one, the method."""

    BASE = ["lab", "203.0.113.1", "00:00:5e:00:53:07", "203.0.113.255", ""]     # name, gateway, MAC, broadcast, port

    def added(self):
        return wol.live(self.inv(), "net")["lab"]

    def test_no_destination_is_the_current_method_and_no_method_question(self):
        status, _, err, prompts = self.run_cli(["add", "router"], self.BASE + [""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(len(prompts), 6)
        self.assertNotIn("forward", self.added())
        self.assertNotIn("wake", self.added())
        self.assertIn("forward", prompts[5])

    def test_a_destination_and_an_empty_method_answer_is_forward(self):
        status, _, err, prompts = self.run_cli(["add", "router"], self.BASE + ["203.0.113.5:40009", ""])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual((self.added()["forward"], self.added()["wake"]), ("203.0.113.5:40009", "forward"))
        self.assertIn("[forward]", prompts[6])

    def test_a_destination_kept_with_the_current_method(self):
        status, _, err, _ = self.run_cli(["add", "router"], self.BASE + ["wol.example.net:40009", "relay"])
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual(self.added()["forward"], "wol.example.net:40009")
        self.assertNotIn("wake", self.added())

    def test_badly_formed_answers_are_asked_again(self):
        answers = self.BASE + ["203.0.113.5", "-x:9", "203.0.113.5:0", "203.0.113.5:9", "both", "Forward", "forward"]
        status, out, err, prompts = self.run_cli(["add", "router"], answers)
        self.assertEqual(status, wol.EXIT_OK, err)
        self.assertEqual((len(prompts), self.leftover), (len(answers), []))
        self.assertEqual((self.added()["forward"], self.added()["wake"]), ("203.0.113.5:9", "forward"))


class EditTableForwardTest(unittest.TestCase):
    """QA-6: the table shows and takes the router's method and destination and the device's forwarded port."""

    def inv(self):
        return wol.validate_inventory(inventory(entry("net", "home", NET_FWD), entry("net", "office", dict(NET_HOME, gateway_ip="198.51.100.1")),
                                                entry("dev", "pc", DEV_FWD), entry("dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:11")),
                                                entry("node", "mini", NODE_MINI)), NOW)

    def test_the_columns_are_there_and_an_unchanged_table_changes_nothing(self):
        inv = self.inv()
        text = wol.render_table(inv)
        lines = text.splitlines()
        net_head = lines[lines.index("[net]") + 1].split()
        dev_head = lines[lines.index("[dev]") + 1].split()
        self.assertEqual(net_head[-2:], ["wake", "forward"])
        self.assertEqual(dev_head[-2:], ["forward_port", "boot"])           # (boot came after it, see test_dualboot)
        self.assertRegex(text, r"\nhome +192\.0\.2\.1 +\S+ +192\.0\.2\.255 +- +forward +203\.0\.113\.5:40009\n")
        self.assertRegex(text, r"\npc +00:00:5e:00:53:10 +home +tcp:192\.0\.2\.10:22 +40010 +-\n")
        self.assertEqual(wol.table_changes(inv, wol.parse_table(text)), [])   # (nothing is lost by opening and saving)

    def test_changed_cells_are_taken(self):
        inv = self.inv()
        text = wol.render_table(inv)
        text = text.replace("forward  203.0.113.5:40009", "-        203.0.113.5:40009")       # back to the current method
        text = re.sub(r"\n(office +198\.51\.100\.1 +\S+ +\S+ +-) +- +-\n", r"\n\1  forward  wol.example.net:9\n", text)
        text = re.sub(r"\n(nas +00:00:5e:00:53:11 +home +\S+) +- +-\n", r"\n\1  40011  -\n", text)
        edited = wol.parse_table(text)
        self.assertEqual(edited[("net", "home")], dict(NET_HOME, forward="203.0.113.5:40009"))
        self.assertEqual(edited[("net", "office")], dict(NET_HOME, gateway_ip="198.51.100.1", wake="forward",
                                                         forward="wol.example.net:9"))
        self.assertEqual(edited[("dev", "nas")]["forward_port"], 40011)

    def test_bad_cells_name_the_line(self):
        inv = self.inv()
        for old, new, says in (("40010", "x", "forward_port must be a number"), ("40010", "0", "forward_port"),
                               ("203.0.113.5:40009", "203.0.113.5", "forward"), ("  forward  ", "  both  ", "wake"),
                               ("  forward  203.0.113.5:40009", "  forward  -", "wake forward needs")):
            text = wol.render_table(inv).replace(old, new, 1)
            with self.assertRaises(wol.InventoryError) as cm:
                wol.parse_table(text)
            self.assertIn("line ", str(cm.exception))
            self.assertIn(says, str(cm.exception), (old, new))


if __name__ == "__main__":
    unittest.main()
