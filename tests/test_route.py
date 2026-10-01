"""QA-4: routing — direct broadcast inside the network, otherwise (or on a send
error) ask the network's nodes in turn; ssh argv carries the wol key, strict
host key checking and '--' before the destination."""

import os
import unittest

from helpers import NET_HOME, DEV_PC, NODE_MINI, NODE_LAPTOP, NODE_WIN, NOW, entry, inventory, wol


def inv_with_nodes(*nodes):
    return wol.validate_inventory(inventory(entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC), *nodes), NOW)


def inside(net):
    return True, "inside"


def outside(net):
    return False, "gateway has a different MAC"


class Recorder:
    def __init__(self, responses=None):
        self.calls, self.responses = [], list(responses or [])

    def __call__(self, dest, request, stdin_bytes=b""):
        self.calls.append((dest, request))
        return self.responses.pop(0) if self.responses else (255, "", b"", "ssh: connect timed out")


class SendRecorder:
    def __init__(self, fail=None):
        self.sent, self.fail = [], fail

    def __call__(self, mac, broadcast, port):
        if self.fail:
            raise self.fail
        self.sent.append((mac, broadcast, port))


class RouteTest(unittest.TestCase):
    def setUp(self):
        self.inv = inv_with_nodes(entry("node", "mini", NODE_MINI), entry("node", "win", NODE_WIN),
                                  entry("node", "laptop", NODE_LAPTOP))

    def test_inside_sends_directly_and_asks_nobody(self):
        send, transport = SendRecorder(), Recorder()
        status, log = wol.wake_device("pc", self.inv, "laptop", inside, send, transport)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(send.sent, [("00:00:5e:00:53:10", "192.0.2.255", 9)])
        self.assertEqual(transport.calls, [])

    def test_outside_asks_candidates_in_order_until_one_succeeds(self):
        send = SendRecorder()
        transport = Recorder([(255, "", b"", "ssh: connect to host timed out"),
                              (0, "OK sent pc (00:00:5e:00:53:10) -> 192.0.2.255:9", b"", "")])
        status, log = wol.wake_device("pc", self.inv, "laptop", outside, send, transport)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(send.sent, [])
        self.assertEqual([d for d, _ in transport.calls], [NODE_MINI["ssh"], NODE_WIN["ssh"]])   # by name: mini, win
        self.assertEqual({r for _, r in transport.calls}, {"wol/1 wake pc"})
        self.assertTrue(any("unreachable" in line for line in log))

    def test_direct_send_error_falls_back_to_relay(self):
        send = SendRecorder(fail=OSError(65, "No route to host"))
        transport = Recorder([(0, "OK sent pc", b"", "")])
        status, log = wol.wake_device("pc", self.inv, "laptop", inside, send, transport)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(len(transport.calls), 1)
        self.assertTrue(any(line.startswith("direct:") and "No route to host" in line for line in log))

    def test_all_candidates_fail_reports_each_reason(self):
        transport = Recorder([(3, "ERR not-in-network not inside home: no ARP entry", b"", ""),
                              (255, "", b"", "Host key verification failed.")])
        status, log = wol.wake_device("pc", self.inv, "laptop", outside, SendRecorder(), transport)
        self.assertEqual(status, wol.EXIT_FAIL)
        text = "\n".join(log)
        self.assertIn("via mini: refused: not-in-network", text)
        self.assertIn("via win: unreachable", text)
        self.assertIn("Host key verification failed", text)
        self.assertIn("could not wake pc", text)

    def test_version_mismatch_from_candidate_says_update(self):
        transport = Recorder([(4, "ERR version request protocol 1, this wol speaks 2", b"", ""),
                              (0, "OK sent pc", b"", "")])
        status, log = wol.wake_device("pc", self.inv, "laptop", outside, SendRecorder(), transport)
        self.assertEqual(status, wol.EXIT_OK)
        self.assertTrue(any("update wol" in line for line in log))

    def test_candidates_exclude_self_non_accepting_and_other_networks(self):
        inv = inv_with_nodes(entry("node", "mini", NODE_MINI),
                             entry("node", "win", dict(NODE_WIN, accept=False)),
                             entry("node", "far", dict(NODE_MINI, net="office")),
                             entry("node", "laptop", NODE_LAPTOP))
        names = [n for n, _ in wol.relay_candidates(inv, "home", me="mini")]
        self.assertEqual(names, [])
        names = [n for n, _ in wol.relay_candidates(inv, "home", me="laptop")]
        self.assertEqual(names, ["mini"])

    def test_no_candidate_fails_clearly(self):
        inv = inv_with_nodes(entry("node", "laptop", NODE_LAPTOP))
        status, log = wol.wake_device("pc", inv, "laptop", outside, SendRecorder(), Recorder())
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("no node in network home", "\n".join(log))

    def test_unknown_device_is_usage_error_and_asks_nobody(self):
        transport = Recorder()
        status, _ = wol.wake_device("nope", self.inv, "laptop", outside, SendRecorder(), transport)
        self.assertEqual(status, wol.EXIT_USAGE)
        self.assertEqual(transport.calls, [])


class SshArgvTest(unittest.TestCase):
    def setUp(self):
        import tempfile
        fd, self.key = tempfile.mkstemp(prefix="wolkey-")
        os.close(fd)

    def tearDown(self):
        os.unlink(self.key)

    def test_argv_shape(self):
        argv = wol.ssh_argv("user@192.0.2.3", "wol/1 wake pc", key="/k/id")
        self.assertEqual(argv[0], "ssh")
        self.assertEqual(argv[argv.index("-i") + 1], "/k/id")
        opts = [argv[i + 1] for i, a in enumerate(argv) if a == "-o"]
        for need in ("IdentitiesOnly=yes", "BatchMode=yes", "StrictHostKeyChecking=yes"):
            self.assertIn(need, opts)
        self.assertEqual(argv[-3:], ["--", "user@192.0.2.3", "wol/1 wake pc"])

    def test_bad_destination_or_request_never_reaches_ssh(self):
        for dest in ["-oProxyCommand=x", "user@-x", "user@host\n"]:
            with self.assertRaises(wol.InventoryError):
                wol.ssh_argv(dest, "wol/1 pull", key="/k")
        with self.assertRaises(wol.RequestError):
            wol.ssh_argv("user@192.0.2.3", "wol/1 pull; id", key="/k")

    def test_transport_parses_first_line_and_body(self):
        class P:
            returncode, stdout, stderr = 0, b"OK inventory\n{\"a\": 1}\n", b"warn\n"
        seen = {}

        def runner(argv, data):
            seen["argv"], seen["data"] = argv, data
            return P()
        status, first, body, err = wol.ssh_transport("user@192.0.2.3", "wol/1 pull", b"", runner, key=self.key)
        self.assertEqual((status, first, body, err), (0, "OK inventory", b"{\"a\": 1}\n", "warn"))
        self.assertEqual(seen["argv"][-1], "wol/1 pull")

    def test_transport_timeout_and_missing_ssh(self):
        import subprocess

        def slow(argv, data):
            raise subprocess.TimeoutExpired(argv, 1)

        def missing(argv, data):
            raise FileNotFoundError("ssh")
        status, _, _, err = wol.ssh_transport("user@192.0.2.3", "wol/1 pull", b"", slow, key=self.key)
        self.assertEqual((status, "timed out" in err), (255, True))
        status, _, _, err = wol.ssh_transport("user@192.0.2.3", "wol/1 pull", b"", missing, key=self.key)
        self.assertEqual((status, "cannot run ssh" in err), (255, True))


class RouteReviewFindingsTest(unittest.TestCase):
    """DEV-4 review 1: ssh never reads user/system config, never forwards,
    never falls back to default keys; remote text is sanitized; a device
    whose network is missing is not relayed."""

    def test_argv_ignores_config_and_disables_forwarding(self):
        argv = wol.ssh_argv("user@192.0.2.3", "wol/1 pull", key="/k/id")
        self.assertEqual(argv[argv.index("-F") + 1], "none")
        opts = [argv[i + 1] for i, a in enumerate(argv) if a == "-o"]
        for need in ("ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "ControlMaster=no", "ControlPath=none"):
            self.assertIn(need, opts)
        self.assertLess(argv.index("-F"), argv.index("--"))

    def test_missing_key_never_runs_ssh(self):
        ran = []
        status, first, _, err = wol.ssh_transport("user@192.0.2.3", "wol/1 pull", b"",
                                                  runner=lambda argv, data: ran.append(argv),
                                                  key="/nonexistent/wol-key")
        self.assertEqual(ran, [])
        self.assertEqual(status, 255)
        self.assertIn("key", err)

    def test_remote_text_is_sanitized_in_the_log(self):
        inv = inv_with_nodes(entry("node", "mini", NODE_MINI))
        evil_first = "ERR not-in-network \x1b[2J\x1b]0;pwned\x07gone"
        transport = Recorder([(3, evil_first, b"", "boom\x1b[31m")])
        _, log = wol.wake_device("pc", inv, "laptop", outside, SendRecorder(), transport)
        text = "\n".join(log)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)

    def test_missing_network_is_not_relayed(self):
        inv = wol.validate_inventory(inventory(entry("dev", "pc", dict(DEV_PC, net="gone")),
                                               entry("node", "mini", dict(NODE_MINI, net="gone"))), NOW)
        transport = Recorder()
        status, log = wol.wake_device("pc", inv, "laptop", outside, SendRecorder(), transport)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertEqual(transport.calls, [])


if __name__ == "__main__":
    unittest.main()
