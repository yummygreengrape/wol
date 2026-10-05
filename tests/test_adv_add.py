"""ADV-3 (names and formats): hostile answers to the questions of `wol add`
are asked again and never stored; nothing typed reaches a program."""

import io
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import NET_HOME, NODE_LAPTOP, NOW, entry, inventory, wol

BAD_NAMES = ["-x", "--help", "a b", "a;id", "$(id)", "`id`", "a\x1b[31m", "a\x07", "a\nb", "", "x" * 64, "é", "../x", "a/b",
             "list", "serve", "add"]
BAD_MACS = ["00:00:5e:00:53", "00:00:5e:00:53:zz", "00005e005310", "00:00:5e:00:53:10:11", "-oProxyCommand=x", "\x1b[2J"]
BAD_IPS = ["192.0.2", "192.0.2.256", "host", "-1", "192.0.2.1;id", "192.0.2.1 x", "\x1b]0;x\x07"]


class HostileAnswersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp})
        self.env.start()
        with open(os.path.join(self.tmp, "node"), "w") as fh:
            fh.write("laptop\n")
        wol.save_inventory_file(wol.inventory_path(), wol.validate_inventory(inventory(
            entry("net", "home", NET_HOME), entry("node", "laptop", NODE_LAPTOP)), NOW))
        self.ran = []
        self.patches = [mock.patch.object(wol.subprocess, "run", lambda *a, **k: self.ran.append(a)),
                        mock.patch.object(wol.subprocess, "Popen", lambda *a, **k: self.ran.append(a)),
                        mock.patch.object(wol, "run_captured", lambda *a, **k: self.ran.append(a))]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.env.stop()
        shutil.rmtree(self.tmp)

    def run_cli(self, argv, answers):
        answers = list(answers)

        def ask(prompt):
            if not answers:
                raise EOFError
            return answers.pop(0)
        out, err = io.StringIO(), io.StringIO()
        status = wol.main(list(argv), stdout=out, stderr=err, ask_fn=ask, detect_fn=dict, sync_fn=lambda: [],
                          add_node_fn=lambda name: self.fail("node steps ran"))
        return status, out.getvalue() + err.getvalue(), answers

    def inv(self):
        return wol.load_inventory_file(wol.inventory_path())

    def test_router_answers(self):
        answers = BAD_NAMES + ["lab"] + BAD_IPS + ["203.0.113.1"] + BAD_MACS + ["00:00:5e:00:53:07"] \
            + BAD_IPS + ["203.0.113.255"] + ["0", "65536", "-9", "9;id", "\x1b[31m"] + [""]
        status, text, left = self.run_cli(["add", "router"], answers)
        self.assertEqual((status, left), (wol.EXIT_OK, []), text)
        self.assertEqual(wol.live(self.inv(), "net")["lab"],
                         {"gateway_ip": "203.0.113.1", "gateway_mac": "00:00:5e:00:53:07", "broadcast": "203.0.113.255"})
        self.assertEqual(set(wol.live(self.inv(), "net")), {"home", "lab"})
        self.assertNotIn("\x1b", text)                                        # what was typed is not echoed raw
        self.assertNotIn("\x07", text)
        self.assertEqual(self.ran, [])

    def test_device_answers(self):
        answers = BAD_NAMES + ["nas"] + BAD_MACS + ["00:00:5e:00:53:20"] + ["nope", "-x", "home;id", "home"] \
            + ["-oProxyCommand=x", "192.0.2.999", "a b", "192.0.2.30"] + ["0", "70000", "22;id", "2222"] + ["maybe"]
        status, text, left = self.run_cli(["add", "device"], answers)
        self.assertEqual((status, left), (wol.EXIT_OK, []), text)
        self.assertEqual(wol.live(self.inv(), "dev"), {"nas": {"mac": "00:00:5e:00:53:20", "net": "home", "check": "tcp:192.0.2.30:2222"}})
        self.assertNotIn("\x1b", text)
        self.assertEqual(self.ran, [])

    def test_every_stored_inventory_still_passes_the_format_check(self):
        self.run_cli(["add", "router"], ["lab", "203.0.113.1", "00:00:5e:00:53:07", "203.0.113.255", ""])
        self.run_cli(["add", "device"], ["nas", "00:00:5e:00:53:20", "lab", "", ""])
        with open(wol.inventory_path(), "rb") as fh:
            wol.parse_inventory(fh.read(), NOW)                               # raises if anything odd got in


if __name__ == "__main__":
    unittest.main()
