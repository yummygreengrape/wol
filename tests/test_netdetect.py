"""QA-3: network detection reads the gateway MAC from macOS / Windows / Linux
ARP output (fixtures use documentation values only) and decides inside/outside;
magic packets are built and broadcast correctly."""

import socket
import unittest

from helpers import NET_HOME, wol

GW = NET_HOME["gateway_ip"]              # 192.0.2.1
GW_MAC = NET_HOME["gateway_mac"]         # 00:00:5e:00:53:01

MACOS_OK = "? (192.0.2.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]\n"
MACOS_TWO_IFACES = ("? (192.0.2.1) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]\n"
                    "? (192.0.2.1) at 0:0:5e:0:53:1 on en1 ifscope [ethernet]\n")
MACOS_OTHER_ROUTER = "? (192.0.2.1) at 0:0:5e:0:53:99 on en0 ifscope [ethernet]\n"
MACOS_INCOMPLETE = "? (192.0.2.1) at (incomplete) on en0 ifscope [ethernet]\n"
MACOS_NO_ENTRY = "192.0.2.1 (192.0.2.1) -- no entry\n"
MACOS_SIMILAR_IP = "? (192.0.2.10) at 0:0:5e:0:53:1 on en0 ifscope [ethernet]\n"

WIN_EN = ("\r\nInterface: 192.0.2.20 --- 0xd\r\n"
          "  Internet Address      Physical Address      Type\r\n"
          "  192.0.2.1             00-00-5e-00-53-01     dynamic   \r\n"
          "  192.0.2.255           ff-ff-ff-ff-ff-ff     static    \r\n"
          "\r\nInterface: 198.51.100.9 --- 0x23\r\n"
          "  Internet Address      Physical Address      Type\r\n"
          "  198.51.100.1                                dynamic   \r\n")
WIN_KO = ("\r\n인터페이스: 192.0.2.20 --- 0xd\r\n"
          "  인터넷 주소           물리적 주소           유형\r\n"
          "  192.0.2.1             00-00-5e-00-53-01     동적      \r\n")
WIN_NOT_FOUND = "No ARP Entries Found.\r\n"

LINUX_OK = "192.0.2.1 dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE\n"
LINUX_STALE = "192.0.2.1 dev eth0 lladdr 00:00:5e:00:53:01 STALE\n"
LINUX_FAILED = "192.0.2.1 dev eth0 FAILED\n"


class FakeProc:
    def __init__(self, out):
        self.stdout = out.encode("utf-8") if isinstance(out, str) else out


def runner_for(out, calls=None):
    def run(cmd):
        if calls is not None:
            calls.append(cmd)
        return FakeProc(out)
    return run


def no_touch(ip):
    return None


class ParseTest(unittest.TestCase):
    def test_macos_single_digit_octets_normalized(self):
        self.assertEqual(wol.parse_arp_output(MACOS_OK, GW), {GW_MAC})
        self.assertEqual(wol.parse_arp_output(MACOS_TWO_IFACES, GW), {GW_MAC})

    def test_macos_incomplete_and_no_entry(self):
        self.assertEqual(wol.parse_arp_output(MACOS_INCOMPLETE, GW), set())
        self.assertEqual(wol.parse_arp_output(MACOS_NO_ENTRY, GW), set())

    def test_does_not_match_a_longer_ip(self):
        self.assertEqual(wol.parse_arp_output(MACOS_SIMILAR_IP, GW), set())

    def test_windows_english_and_korean_headers(self):
        self.assertEqual(wol.parse_arp_output(WIN_EN, GW), {GW_MAC})
        self.assertEqual(wol.parse_arp_output(WIN_KO, GW), {GW_MAC})

    def test_windows_vpn_line_without_mac(self):
        self.assertEqual(wol.parse_arp_output(WIN_EN, "198.51.100.1"), set())

    def test_windows_not_found(self):
        self.assertEqual(wol.parse_arp_output(WIN_NOT_FOUND, GW), set())

    def test_linux(self):
        self.assertEqual(wol.parse_arp_output(LINUX_OK, GW), {GW_MAC})
        self.assertEqual(wol.parse_arp_output(LINUX_STALE, GW), {GW_MAC})
        self.assertEqual(wol.parse_arp_output(LINUX_FAILED, GW), set())

    def test_broadcast_mac_is_ignored(self):
        self.assertEqual(wol.parse_arp_output(WIN_EN, "192.0.2.255"), set())

    def test_arp_command_per_platform(self):
        self.assertEqual(wol.arp_command(GW, "darwin"), ["arp", "-n", GW])
        self.assertEqual(wol.arp_command(GW, "win32"), ["arp", "-a", GW])
        self.assertEqual(wol.arp_command(GW, "linux"), ["ip", "neigh", "show", GW])


class InNetworkTest(unittest.TestCase):
    def test_inside_when_gateway_mac_matches(self):
        calls = []
        inside, why = wol.in_network(NET_HOME, runner_for(MACOS_OK, calls), "darwin", no_touch)
        self.assertTrue(inside, why)
        self.assertEqual(calls, [["arp", "-n", GW]])

    def test_same_subnet_other_router_is_outside(self):
        inside, why = wol.in_network(NET_HOME, runner_for(MACOS_OTHER_ROUTER), "darwin", no_touch)
        self.assertFalse(inside)
        self.assertIn("different MAC", why)

    def test_no_entry_is_outside_and_reports_touch_error(self):
        inside, why = wol.in_network(NET_HOME, runner_for(MACOS_INCOMPLETE), "darwin",
                                     lambda ip: "OSError: [Errno 65] No route to host")
        self.assertFalse(inside)
        self.assertIn("no ARP entry", why)
        self.assertIn("No route to host", why)

    def test_touch_happens_before_arp_read(self):
        order = []
        wol.in_network(NET_HOME, lambda cmd: order.append("arp") or FakeProc(MACOS_OK), "darwin",
                       lambda ip: order.append("touch:" + ip))
        self.assertEqual(order, ["touch:" + GW, "arp"])

    def test_arp_tool_failure_is_outside(self):
        def boom(cmd):
            raise OSError("arp not found")
        inside, why = wol.in_network(NET_HOME, boom, "darwin", no_touch)
        self.assertFalse(inside)
        self.assertIn("arp failed", why)

    def test_windows_output_bytes_not_utf8(self):
        out = WIN_KO.encode("cp949")          # Korean Windows console code page
        with self.assertRaises(UnicodeDecodeError):
            out.decode("utf-8")               # the fixture really is not UTF-8
        inside, _ = wol.in_network(NET_HOME, runner_for(out), "win32", no_touch)
        self.assertTrue(inside)

    def test_macos_local_network_hint_on_unreachable(self):
        inside, why = wol.in_network(NET_HOME, runner_for(MACOS_INCOMPLETE), "darwin",
                                     lambda ip: "OSError: [Errno 65] No route to host")
        self.assertFalse(inside)
        self.assertIn("Local Network", why)
        self.assertIn("Terminal", why)

    def test_hint_only_for_that_error_on_macos(self):
        self.assertEqual(wol.local_network_hint("OSError: [Errno 65] No route to host", "win32"), "")
        self.assertEqual(wol.local_network_hint("OSError: [Errno 61] Connection refused", "darwin"), "")
        self.assertIn("Local Network", wol.local_network_hint(OSError(65, "No route to host"), "darwin"))


class FakeSocket:
    def __init__(self, fail=None):
        self.sent, self.opts, self.closed, self.fail = [], [], False, fail

    def setsockopt(self, *a):
        self.opts.append(a)

    def sendto(self, data, addr):
        if self.fail:
            raise self.fail
        self.sent.append((data, addr))

    def close(self):
        self.closed = True


class MagicPacketTest(unittest.TestCase):
    def test_packet_layout(self):
        pkt = wol.magic_packet("00-00-5E-00-53-10")
        self.assertEqual(len(pkt), 102)
        self.assertEqual(pkt[:6], b"\xff" * 6)
        self.assertEqual(pkt[6:12], bytes.fromhex("00005e005310"))
        self.assertEqual(pkt[6:], bytes.fromhex("00005e005310") * 16)

    def test_send_broadcasts_three_times_on_port_9(self):
        s = FakeSocket()
        wol.send_magic("00:00:5e:00:53:10", "192.0.2.255", sock_factory=lambda: s)
        self.assertIn((socket.SOL_SOCKET, socket.SO_BROADCAST, 1), s.opts)
        self.assertEqual([a for _, a in s.sent], [("192.0.2.255", 9)] * 3)
        self.assertTrue(s.closed)

    def test_send_error_propagates_and_closes(self):
        s = FakeSocket(fail=OSError(65, "No route to host"))
        with self.assertRaises(OSError):
            wol.send_magic("00:00:5e:00:53:10", "192.0.2.255", sock_factory=lambda: s)
        self.assertTrue(s.closed)

    def test_touch_reports_error_without_raising(self):
        s = FakeSocket(fail=OSError(65, "No route to host"))
        self.assertIn("No route to host", wol.touch_host(GW, sock_factory=lambda: s))
        self.assertIsNone(wol.touch_host(GW, sock_factory=lambda: FakeSocket()))


if __name__ == "__main__":
    unittest.main()
