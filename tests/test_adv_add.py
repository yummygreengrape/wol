"""ADV-3 (names and formats): hostile answers to the questions of `wol add`
are asked again and never stored; nothing typed reaches a program."""

import io
import os
import re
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
            + BAD_IPS + ["203.0.113.255"] + ["0", "65536", "-9", "9;id", "\x1b[31m"] + [""] \
            + ["-oProxyCommand=x:9", "\x1b[31m:9", "203.0.113.5:9;id", "203.0.113.5:9\x07", "a b:9"] + [""]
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
        self.run_cli(["add", "router"], ["lab", "203.0.113.1", "00:00:5e:00:53:07", "203.0.113.255", "", ""])
        self.run_cli(["add", "device"], ["nas", "00:00:5e:00:53:20", "lab", "", ""])
        with open(wol.inventory_path(), "rb") as fh:
            wol.parse_inventory(fh.read(), NOW)                               # raises if anything odd got in

from test_add_node import Machine, Proc, _Base as _NodeBase, key_of  # noqa: E402

SETUP_COMMAND_RE = re.compile(r'(/usr/bin/python3 "\$HOME/\.local/share/wol/wol\.py"|python "%USERPROFILE%\\\.local\\share\\wol\\wol\.py")'
                              r' setup [A-Za-z0-9 ._-]+')
SHELL_CHARS = set(";&|$`<>'\n\r\x1b")


class HostileNodeAnswersTest(_NodeBase):
    """ADV-3 (what other nodes answer): nothing a node says reaches a command
    line or the terminal as it came; a line that is not exactly the wol line
    for the key that was sent is neither shown nor added."""

    def setUp(self):
        _NodeBase.setUp(self)
        self.nas.sha, self.nas.node = "same", "nas"
        self.win.reachable = self.old.reachable = False

    def setup_calls(self):
        return [c for c in self.fleet.calls if " setup " in c["argv"][-1]]

    def test_shell_characters_in_a_nodes_key_comment_go_nowhere(self):
        for comment in ("wol@nas;id", "$(id)", "`id`", "a&b|c", "x>y", "wol@nas'q\"q", "%PATH%"):
            self.fleet.calls.clear()
            self.mini.lines.clear()
            self.nas.lines.clear()
            with open(self.authkeys, "w") as fh:
                fh.write("")
            self.nas.pubkey = key_of("nas", comment)
            self.mini.pubkey = key_of("mini", comment)
            if "nas" in wol.live(self.inv(), "node"):
                wol.save_inventory_file(wol.inventory_path(), wol.delete_entry(self.inv(), "node", "nas", "laptop", NOW + 10))
            status, out, err = self.run_add(self.NEW + ["y"] * 3 + ["n"])
            self.assertEqual(status, wol.EXIT_OK, (comment, out, err))
            for call in self.setup_calls():
                self.assertRegex(call["argv"][-1], "^%s$" % SETUP_COMMAND_RE.pattern, comment)
                self.assertNotIn(comment, " ".join(call["argv"]), comment)
                if call["data"]:                                                # the key travels on standard input,
                    self.assertRegex(call["data"].decode(), r"^ssh-ed25519 [A-Za-z0-9+/=]+ wol@(nas|mini|laptop)\n$")   # comment rewritten
            self.assertNotIn(comment, out + err)
            for line in list(self.mini.lines.values()) + list(self.nas.lines.values()) + self.local_lines():
                self.assertNotIn(comment, line)

    def test_every_remote_setup_command_is_a_fixed_string_plus_checked_words(self):
        self.win.reachable = self.old.reachable = True
        self.nas.sha = self.nas.node = None
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 7 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertGreater(len(self.setup_calls()), 20)
        for call in self.setup_calls():
            if call["step"] == "path":                                          # (part of the install: a fixed string too)
                continue
            self.assertRegex(call["argv"][-1], "^%s$" % SETUP_COMMAND_RE.pattern)
            self.assertFalse(SHELL_CHARS & set(call["argv"][-1].replace("$HOME", "").replace('"', "")), call["argv"][-1])
            self.assertEqual(call["argv"][0], "ssh")
            self.assertEqual(call["argv"][-3], "--")                            # the destination cannot be read as an option

    def test_a_line_that_is_not_the_wol_line_for_that_key_is_neither_shown_nor_added(self):
        good = self.mini.line_for(key_of("nas"))
        for odd in ("no-pty," + good, good.replace("restrict,", ""), good.replace('serve" ', 'serve",permitopen="*:*" '),
                    self.mini.line_for(key_of("mini")),                         # another key than the one that was sent
                    self.mini.line_for(key_of("nas", "wol@nas extra")), good + " trailing",
                    good.replace("/usr/bin/python3", "/usr/bin/python3;id"), good.replace("/opt/wol/wol.py", "/opt/my wol/wol.py"),
                    good.replace("/opt/wol/wol.py", '/opt/wol/wol.py",pty,command="/bin/sh'),    # an option hidden in the path
                    good.replace("/usr/bin/python3", '/bin/sh",command="/usr/bin/python3'),
                    good.replace("/usr/bin/python3", "C:\\Python\\python.exe"),  # a Windows path from a macOS node
                    good + "\n" + key_of("mini"), key_of("nas"), "", "\x1b[2J" + good, "command=\"/bin/sh\" " + key_of("nas")):
            self.fleet.calls.clear()
            self.fleet.odd_line = odd
            status, out, err = self.run_add(self.NEW + ["y", "y", "y"])
            self.assertEqual(status, wol.EXIT_FAIL, repr(odd))
            self.assertIn("not a wol line for this key", err)
            self.assertEqual(self.mini.lines, {}, repr(odd))
            self.assertFalse([c for c in self.fleet.calls if c["step"].startswith("authorize --apply")], repr(odd))
            self.assertNotIn("would be added to authorized_keys on mini", out)   # not even shown
            self.assertNotIn("\x1b", out + err)
            self.assertNotIn("permitopen", out + err)
            self.assertNotIn("nas", wol.live(self.inv(), "node"))

    def test_an_odd_probe_answer_is_refused(self):
        answers = ['{"wol": "0.2.0", "sha256": null, "node": "a;id", "pubkey": null, "os": "linux"}',
                   '{"wol": "0.2.0", "sha256": "zz", "node": null, "pubkey": null, "os": "linux"}',
                   '{"wol": "0.2.0", "sha256": null, "node": null, "pubkey": "ssh-ed25519 AAAA\\nrestrict", "os": "linux"}',
                   '{"wol": "0.2.0", "sha256": null, "node": null, "pubkey": null, "os": "beos; id"}',
                   '{"wol": ["x"], "sha256": null, "node": null, "pubkey": null, "os": "linux"}',
                   '["not", "an", "object"]', "not json at all \x1b[31m", "", "{}\n" * 3 + "null", "[" * 200000]
        for text in answers:
            with self.assertRaises(wol.InventoryError, msg=text):
                wol.parse_probe(text)
        self.assertEqual(wol.parse_probe("some banner line\n{}\n"),
                         {"wol": None, "sha256": None, "node": None, "pubkey": None, "os": None})

        def odd_probe(argv, data=None):
            if argv[-1].endswith("setup probe"):
                return Proc(0, '{"wol": "0.2.0", "sha256": null, "node": "nas;id", "pubkey": null, "os": "linux"}\n')
            return self.fleet(argv, data)
        out, err = io.StringIO(), io.StringIO()
        answers = list(self.NEW)
        setup = wol.NodeSetup("laptop", lambda p: answers.pop(0), out, err, runner=odd_probe, alias_target=lambda n: None,
                              sync_fn=lambda: [], sleep=lambda s: None, source=self.source)
        self.assertEqual(setup.add_node(), wol.EXIT_FAIL)
        self.assertNotIn("nas;id", " ".join(" ".join(c["argv"]) for c in self.fleet.calls))
        self.assertNotIn("nas;id", out.getvalue() + err.getvalue())            # nor shown
        self.assertIn("odd 'node' in the node's answer", err.getvalue())
        self.assertEqual(self.fleet.words("name"), [])
        self.assertIn("nothing was installed over it", err.getvalue())         # an answer that cannot be read is not "no wol"
        self.assertEqual(self.fleet.words("install"), [])
        self.assertNotIn("installing", out.getvalue())

    def test_terminal_control_characters_from_a_node_are_not_printed(self):
        real = self.fleet.answer

        def noisy(m, step, data, command):
            proc = real(m, step, data, command)
            if step.split()[0] == "trust":
                return Proc(0, "\x1b]0;owned\x07" + proc.stdout.decode() + "\x1b[31m red")
            if step == "authorize --check" and m.name == "mini":
                return Proc(255, err="ssh: \x1b[2Jconnect failed\x07")
            if step.startswith("authorize --apply --wait") and proc.returncode == 0:     # every line of a success is shown
                return Proc(0, "authorized_keys: \x1b[2JWARNING\x07 shown\r\n" + proc.stdout.decode() + "\x1b[0m")
            return proc
        self.fleet.answer = noisy
        status, out, err = self.run_add(self.NEW + ["y"] * 3 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertIn("connect failed", out)
        self.assertIn("WARNING? shown", out)                                    # shown, with the characters replaced
        for ch in ("\x1b", "\x07"):
            self.assertNotIn(ch, out + err)


if __name__ == "__main__":
    unittest.main()
