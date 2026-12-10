"""QA-7: `wol add node` sets another machine up as a node over the user's
normal ssh: install, node name, its own key (asked), key lines both ways
(each shown and asked), the list, host keys. Steps that are already done are
skipped; a change to another node's authorized_keys is kept only after a new
login confirmed it while the changing connection was still open.

The other machines are a small model driven by the argv the program builds."""

import io
import json
import os
import re
import shutil
import tempfile
import threading
import time
import unittest
from unittest import mock

from helpers import DEV_PC, NET_HOME, NODE_LAPTOP, NODE_MINI, NODE_WIN, NOW, entry, inventory, wol


def key_of(name, comment=None):
    blob = "AAAAC3NzaC1lZDI1NTE5AAAAI" + (name * 8)[:12].replace("-", "x") + "0123456789abcdefghijklmnopqrs"
    return "ssh-ed25519 %s %s" % (blob, comment or "wol@" + name)


class Proc:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out.encode(), err.encode()


class Machine:
    def __init__(self, name, os_name, installed=True, named=True, key=True, reachable=True):
        self.name, self.os, self.reachable = name, os_name, reachable
        self.sha = "same" if installed else None
        self.node = name if named else None
        self.pubkey = key_of(name) if key else None
        self.lines = {}                       # key blob -> the serve line registered for it
        self.python = "C:\\Python\\python.exe" if os_name == "windows" else "/usr/bin/python3"
        self.body = "C:\\wol\\wol.py" if os_name == "windows" else "/opt/wol/wol.py"
        self.trusted = set()

    def line_for(self, pubkey):
        return 'restrict,command="%s -I %s serve" %s' % (self.python, self.body, pubkey)


class Fleet:
    """Stands in for run_captured: answers the commands as the machines would."""

    def __init__(self, local_sha):
        self.machines, self.by_dest, self.calls = {}, {}, []
        self.local_sha = local_sha
        self.pending, self.lock = {}, threading.Lock()
        self.confirm_answers = None           # e.g. ["not yet", "not yet", "confirmed"]; None = confirm at once
        self.confirm_fails = False
        self.fail = {}                        # step word -> machine name that fails it once
        self.odd_line = None                  # what --print answers instead of the real line
        self.known_hosts = set()
        self.seen = set()                     # tokens whose "replaced" was asked for and answered
        self.replace_delay = 0.0              # how long the changing step takes before the file is replaced
        self.refuse = {}                      # machine name -> what its wol says instead of changing the file
        self.lose = set()                     # machine names whose changing connection breaks
        self.trust_fails = set()              # destinations that do not answer the wol key
        self.differs = set()                  # machine names where the key has a wol line with another command
        self.odd_failure = {}                 # machine name -> standard output of a changing step that failed oddly
        self.nothing_to_do = {}               # machine name -> what a changing step that found nothing to change says
        self.put_back_anyway = set()          # machine names that put the change back although a login confirmed
        self.warns = set()                    # machine names whose changing step writes a warning before its result
        self.check_says = {}                  # machine name -> what authorize --check answers instead
        self.keygen_does_nothing = False      # keygen says it worked, and there is still no key
        self.host_key_changed = set()         # destinations whose host key is not the one recorded
        self.plain = {}                       # machine name -> key blobs that also have a line that is not wol's
        self.denied_on_stdout = set()         # destinations that answer the wol key with "Permission denied" themselves
        self.odd_denial = {}                  # destination -> (status, stdout, stderr) of the wol-key connection
        self.check_status = {}                # machine name -> exit status of authorize --check (the answer stays)

    def add(self, dest, machine):
        self.machines[machine.name] = machine
        self.by_dest[dest] = machine
        return machine

    def words(self, step):
        return [c["step"] for c in self.calls if c["step"].split()[0] == step]

    def changing(self):
        """Calls that change something on a machine."""
        return [c for c in self.calls if c["step"].split()[0] in ("install", "name", "keygen") or
                c["step"].startswith(("authorize --apply", "authorize --remove"))]

    def __call__(self, argv, data=None):
        if argv[0] == "ssh-keygen":
            host = argv[2]
            if len(argv) == 3:
                return Proc(0, "# Host %s found: line 1\n%s ssh-ed25519 AAAA\n" % (host, host)) if host in self.known_hosts else Proc(1)
            return Proc(0, "%s ED25519 SHA256:%s\n" % (host, "f" * 43))
        if argv[0] == "scp":
            dest = argv[-1].split(":")[0]
            m = self.by_dest[dest]
            self.calls.append({"step": "install copy", "node": m.name, "argv": argv, "data": data, "t": time.perf_counter()})
            if not m.reachable:
                return Proc(255, err="ssh: connect to host: timed out")
            m.sha = "same"
            return Proc(0)
        dest, command = argv[argv.index("--") + 1], argv[-1]
        if "-i" in argv:                                        # the wol key: a request to a node
            host = dest.rsplit("@", 1)[-1]
            self.calls.append({"step": "wol-key " + command, "node": dest, "argv": argv, "data": data, "t": time.perf_counter()})
            target = self.by_dest.get(dest)
            registered = target is None or key_of("laptop").split()[1] in target.lines
            if dest in self.odd_denial:
                return Proc(*self.odd_denial[dest])
            if dest in self.denied_on_stdout:      # authenticated, and the other side writes those words itself
                return Proc(1, "ERR Permission denied (publickey).\n")
            if dest in self.host_key_changed:
                return Proc(255, err="@@@ WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED! @@@\nHost key verification failed.")
            if dest in self.trust_fails or not registered:   # the wol key is let in only where this node's line is
                return Proc(255, err="%s: Permission denied (publickey)." % dest)
            self.known_hosts.add(host)
            return Proc(0, "OK inventory\n{}\n")
        m = self.by_dest[dest]
        step = command.split(" setup ", 1)[1] if " setup " in command else "install " + command
        call = {"step": step, "node": m.name, "argv": argv, "data": data, "t": time.perf_counter(), "end": None}
        self.calls.append(call)
        try:
            proc = self.answer(m, step, data, command)
            call["out"], call["rc"] = proc.stdout.decode(), proc.returncode
            return proc
        finally:
            call["end"] = time.perf_counter()

    def answer(self, m, step, data, command):
        if not m.reachable:
            return Proc(255, err="ssh: connect to host %s port 22: Operation timed out" % m.name)
        word = step.split()[0]
        for key in (word, step):
            if self.fail.get(key) == m.name:
                del self.fail[key]
                return Proc(3, err="wol: something went wrong on %s" % m.name)
        if word == "install":
            if command.endswith("--version"):
                return Proc(0, "wol %s (inventory format 1, protocol 1)\n" % wol.VERSION)
            return Proc(0)
        if m.sha is None:
            return Proc(127, err="python3: can't open file wol.py")
        if step == "path":
            return Proc(0, "PATH: already set in ~/.profile\n")
        if step == "probe":
            return Proc(0, json.dumps({"wol": wol.VERSION, "sha256": self.local_sha if m.sha == "same" else "0" * 64,
                                       "node": m.node, "pubkey": m.pubkey, "os": m.os}) + "\n")
        if word == "name":
            m.node = step.split()[1]
            return Proc(0, "node name: set to %s\n" % m.node)
        if step == "keygen":
            if self.keygen_does_nothing:
                return Proc(0, "wol key: created\n")
            m.pubkey = key_of(m.name, "wol@whatever")
            return Proc(0, "wol key: created\n")
        if word == "trust":
            m.trusted.add(step.split()[1])
            return Proc(0, "%s: host key recorded, wol key accepted. Known host key(s) for 192.0.2.9:\n  192.0.2.9 ED25519 SHA256:%s\n"
                        % (step.split()[1], "e" * 43))
        if word == "confirm":
            check = step.split()[1] == "--check"
            token = step.split()[-1]
            if self.confirm_fails:
                return Proc(255, err="Permission denied (publickey).")
            with self.lock:
                event = self.pending.get(token)
                if check:
                    if event is None:
                        return Proc(1, "not yet\n")
                    self.seen.add(token)
                    return Proc(0, "replaced\n")
                if event is None or token not in self.seen:        # no confirm without the check step first
                    return Proc(1, "not yet\n")
                if self.confirm_answers:
                    answer = self.confirm_answers.pop(0)
                    if answer != "confirmed":
                        return Proc(1, "not yet\n")
            event.set()
            return Proc(0, "confirmed\n")
        pubkey = (data or b"").decode().strip()
        blob = pubkey.split()[1] if len(pubkey.split()) > 1 else ""
        if step == "authorize --check":
            if m.name in self.check_says:
                return Proc(self.check_status.get(m.name, 0), self.check_says[m.name])
            if m.name in self.differs:
                return Proc(0, "differs\n")
            return Proc(0, ("present" if blob in m.lines else "absent") + "\n"
                        + (wol.OTHER_LINES_WORD + "\n" if blob in self.plain.get(m.name, ()) else ""))
        if step == "authorize --lines":
            if self.odd_line is not None:
                return Proc(0, self.odd_line + "\n")
            return Proc(0, (m.lines[blob] + "\n") if blob in m.lines else "")
        if step.startswith("authorize --candidates"):
            wanted = "wol@" + step.split()[-1]
            return Proc(0, "".join(" ".join(line.split()[-3:]) + "\n" for line in m.lines.values() if line.split()[-1] == wanted))
        if step == "authorize --print":
            return Proc(0, (m.line_for(pubkey) if self.odd_line is None else self.odd_line) + "\n")
        if step.startswith(("authorize --apply --wait", "authorize --remove --wait")):
            token, adding = step.split()[-1], "--apply" in step
            if m.name in self.refuse:              # as the real step says it: on standard output, with the fixed words
                return Proc(3, "%s: %s\n" % (wol.UNCHANGED_TEXT, self.refuse[m.name]))
            if m.name in self.odd_failure:
                return Proc(3, self.odd_failure[m.name])
            if m.name in self.nothing_to_do:
                return Proc(0, self.nothing_to_do[m.name])
            if m.name in self.lose:
                return Proc(255, err="Connection to %s closed by remote host." % m.name)
            time.sleep(self.replace_delay)
            event = threading.Event()
            with self.lock:
                self.pending[token] = event
            before = dict(m.lines)
            if adding:
                m.lines[blob] = m.line_for(pubkey)
            else:
                m.lines.pop(blob, None)
            if event.wait(1.5) and m.name not in self.put_back_anyway:
                warning = ("authorized_keys: WARNING: this key also has a line in this file that is not the wol line\n"
                           if m.name in self.warns else "")
                return Proc(0, warning + "authorized_keys: changed; a new login was confirmed\n")
            m.lines = before
            return Proc(3, "authorized_keys: no new login confirmed within 30s; %s\n" % wol.PUT_BACK_TEXT)
        return Proc(2, err="wol: unknown step")


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.conf = os.path.join(self.tmp, "conf")
        os.makedirs(self.conf)
        self.authkeys = os.path.join(self.tmp, "authorized_keys")
        with open(self.authkeys, "w") as fh:
            fh.write("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAImynormalloginkeynotrealnotrealnotreal0000 me@laptop\n")
        os.chmod(self.authkeys, 0o600)
        self.source = os.path.join(self.tmp, "wol-source.py")
        with open(self.source, "w") as fh:
            fh.write("# this version\n")
        here = ("C:\\Python\\python.exe", "C:\\wol\\wol.py") if wol.this_os() == "windows" else ("/usr/bin/python3", "/opt/wol/wol.py")
        self.patches = [mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.conf}),
                        mock.patch.object(wol, "serve_paths", lambda: here),                 # this node's own paths,
                        mock.patch.object(wol, "authorized_keys_path", lambda *a, **k: self.authkeys)]   # never its real file
        for p in self.patches:
            p.start()
        with open(os.path.join(self.conf, "node"), "w") as fh:
            fh.write("laptop\n")
        with open(wol.key_path(), "w") as fh:
            fh.write("private key stand-in\n")
        with open(wol.key_path() + ".pub", "w") as fh:
            fh.write(key_of("laptop", "wol@old-comment") + "\n")
        wol.save_inventory_file(wol.inventory_path(), wol.validate_inventory(inventory(
            entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC),
            entry("node", "laptop", NODE_LAPTOP), entry("node", "mini", NODE_MINI), entry("node", "win", NODE_WIN),
            entry("node", "old", dict(NODE_MINI, ssh="user@192.0.2.4", accept=False))), NOW))
        self.fleet = Fleet(wol.file_sha256(self.source))
        self.mini = self.fleet.add("user@192.0.2.3", Machine("mini", "macos"))
        self.win = self.fleet.add("User@192.0.2.10", Machine("win", "windows", reachable=False))
        self.old = self.fleet.add("user@192.0.2.4", Machine("old", "macos"))
        self.nas = self.fleet.add("admin@192.0.2.9", Machine("nas", "linux", installed=False, named=False, key=False))
        self.synced = []
        self.env = {}

    def tearDown(self):
        for p in reversed(self.patches):
            p.stop()
        shutil.rmtree(self.tmp)

    def inv(self):
        return wol.load_inventory_file(wol.inventory_path())

    def local_lines(self):
        with open(self.authkeys) as fh:
            return [line for line in fh.read().splitlines() if line.startswith("restrict,")]

    def run_add(self, answers, name=None):
        answers, self.prompts = list(answers), []

        def ask(prompt):
            self.prompts.append(prompt)
            if not answers:
                raise EOFError
            return answers.pop(0)
        out, err = io.StringIO(), io.StringIO()
        setup = wol.NodeSetup("laptop", ask, out, err, runner=self.fleet, alias_target=lambda n: None, env=self.env,
                              sync_fn=lambda: self.synced.append(len(self.fleet.calls)) or [], sleep=lambda s: time.sleep(0.01),
                              source=self.source)
        status = setup.add_node(name)
        self.left = answers
        return status, out.getvalue(), err.getvalue()

    # name, destination, os, router, create the key, [each line...], also a device
    NEW = ["nas", "admin@192.0.2.9", "linux", "home"]


class HappyPathTest(_Base):
    def test_a_new_node_from_nothing(self):
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["n"])
        self.assertEqual((status, self.left), (wol.EXIT_OK, []), out + err)
        for label in ("(a)", "(b)", "(c)", "(d)", "(e)", "(f)"):
            self.assertIn(label, out)                                           # every step says what it does
        self.assertEqual((self.nas.sha, self.nas.node), ("same", "nas"))
        self.assertIsNotNone(self.nas.pubkey)
        blob = self.nas.pubkey.split()[1]
        # (d) the new node's key: on the nodes that accept requests and can be reached
        self.assertEqual(len(self.local_lines()), 1)
        self.assertIn(blob + " wol@nas", self.local_lines()[0])                 # comment rewritten to wol@<name>
        self.assertIn(blob, self.mini.lines)
        self.assertEqual(self.old.lines, {})                                    # does not accept requests: nothing registered there
        self.assertEqual(self.win.lines, {})                                    # could not be reached
        # every other node's key on the new node, also of the one that does not accept requests
        self.assertEqual(sorted(self.nas.lines), sorted(key_of(n).split()[1] for n in ("laptop", "mini", "old")))
        self.assertIn("wol@laptop", self.nas.lines[key_of("laptop").split()[1]])
        # (f) the list
        self.assertEqual(wol.live(self.inv(), "node")["nas"], {"ssh": "admin@192.0.2.9", "net": "home", "accept": True, "os": "linux"})
        self.assertEqual(self.inv()["entries"]["node/nas"]["by"], "laptop")
        self.assertTrue(self.synced)
        # (e) host keys both ways, fingerprints shown
        self.assertIn("SHA256:", out)
        self.assertEqual(self.nas.trusted, {"laptop", "mini", "win"})           # the nodes it will send requests to
        self.assertEqual(self.mini.trusted, {"nas"})
        self.assertEqual(self.old.trusted, {"nas"})
        # what could not be done is listed with what to do
        self.assertIn("left to do by hand", out)
        self.assertEqual(out.count("win: not reachable"), 1)
        self.assertRegex(out, r"register win's key on nas")

    def test_passphrase_notice_and_keygen_question_come_before_the_key_is_made(self):
        status, out, err = self.run_add(self.NEW + ["n"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("no passphrase", out)
        self.assertIn("[y/N]", self.prompts[-1])
        self.assertIsNone(self.nas.pubkey)
        self.assertEqual(self.fleet.words("keygen"), [])
        self.assertNotIn("nas", wol.live(self.inv(), "node"))                   # nothing further was done
        self.assertIn("run the same command again", out)

    def test_each_line_is_shown_before_it_is_asked_about(self):
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["n"])
        shown = [m.start() for m in re.finditer(r"this line would be added", out)]
        self.assertEqual(len(shown), 5)
        line_prompts = [p for p in self.prompts if p.strip().startswith("Add it on")]
        self.assertEqual(len(line_prompts), 5)
        self.assertIn(self.mini.line_for(key_of("nas")), out)                   # the line as that node would write it
        self.assertIn(self.nas.line_for(key_of("mini")), out)

    def test_a_declined_line_is_not_applied_and_becomes_a_to_do(self):
        # decline the line on mini (2nd question after the keygen one: laptop, mini, ...)
        status, out, err = self.run_add(self.NEW + ["y", "y", "n", "y", "y", "y", "n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertEqual(self.mini.lines, {})
        self.assertFalse([c for c in self.fleet.calls if c["node"] == "mini" and c["step"].startswith("authorize --apply")])
        self.assertRegex(out, r"on mini, add this line to authorized_keys yourself:\s+restrict,command=")

    def test_also_a_device(self):
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["y", "00:00:5e:00:53:99", "", ""])
        self.assertEqual((status, self.left), (wol.EXIT_OK, []), out + err)
        self.assertEqual(wol.live(self.inv(), "dev")["nas"], {"mac": "00:00:5e:00:53:99", "net": "home"})
        self.assertIn("[home]", [p for p in self.prompts if p.startswith("router")][-1])   # the node's router is offered
        self.assertFalse([p for p in self.prompts if p.startswith("device name")])         # the name is not asked again

    def test_from_add_device_the_name_is_given(self):
        inv = wol.set_entry(self.inv(), "dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:99"), "laptop", NOW)
        wol.save_inventory_file(wol.inventory_path(), inv)
        status, out, err = self.run_add(["admin@192.0.2.9", "linux", "", "y"] + ["y"] * 5, name="nas")
        self.assertEqual((status, self.left), (wol.EXIT_OK, []), out + err)
        self.assertFalse([p for p in self.prompts if p.startswith("node name")])
        self.assertIn("[home]", self.prompts[2])                                # the device's router is the default
        self.assertEqual(wol.live(self.inv(), "node")["nas"]["net"], "home")
        self.assertFalse([p for p in self.prompts if "as a device" in p])       # it already is one

    def test_this_node_cannot_be_added_to_itself(self):
        with self.assertRaises(wol.Refused):
            self.run_add(["laptop"])
        self.assertEqual(self.fleet.calls, [])

    def test_through_the_command(self):
        answers = self.NEW + ["y"] + ["y"] * 5 + ["n"]
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wol, "run_captured", lambda argv, data=None, timeout=None, platform=None: self.fleet(argv, data)), \
                mock.patch.object(wol, "ssh_alias_target", lambda n, runner=None: None), \
                mock.patch.object(wol, "__file__", self.source), mock.patch.object(wol, "CONFIRM_RETRY", 0.01):
            status = wol.main(["add", "node"], stdout=out, stderr=err, ask_fn=lambda p: answers.pop(0),
                              sync_fn=lambda: self.synced.append(1) or [])
        self.assertEqual(status, wol.EXIT_OK, out.getvalue() + err.getvalue())
        self.assertIn("nas", wol.live(self.inv(), "node"))
        self.assertGreaterEqual(len(self.synced), 2)                            # before asking, and after the entry was added


class RerunTest(_Base):
    def test_a_second_run_finds_everything_done_and_changes_nothing(self):
        self.win.reachable = True
        self.assertEqual(self.run_add(self.NEW + ["y"] + ["y"] * 7 + ["n"])[0], wol.EXIT_OK)
        with open(self.authkeys, "rb") as fh:
            local_before = fh.read()
        lines_before = {n: dict(m.lines) for n, m in self.fleet.machines.items()}
        inv_before = wol.live(self.inv(), "node")
        self.fleet.calls.clear()
        status, out, err = self.run_add(["nas", "n"])                           # only the name, and "also a device?"
        self.assertEqual((status, self.left), (wol.EXIT_OK, []), out + err)
        self.assertEqual(self.fleet.changing(), [])                             # no install, name, keygen, apply
        self.assertEqual({n: dict(m.lines) for n, m in self.fleet.machines.items()}, lines_before)
        with open(self.authkeys, "rb") as fh:
            self.assertEqual(fh.read(), local_before)
        self.assertEqual(wol.live(self.inv(), "node"), inv_before)
        self.assertEqual(len(self.prompts), 2)                                  # no line was asked about
        for text in ("already installed", "already nas", "already there", "(already)", "already in the list"):
            self.assertIn(text, out)
        self.assertNotIn("left to do by hand", out)

    def test_a_failed_step_says_what_is_done_and_the_next_run_continues(self):
        self.fleet.fail["name"] = "nas"
        status, out, err = self.run_add(self.NEW + ["y"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("could not set the node name", err)
        self.assertIn("done: installed", out)
        self.assertIn("not done yet: named, key, keys registered, listed", out)
        self.assertIn("run the same command again", out)
        self.assertIsNone(self.nas.pubkey)                                      # later steps did not run
        self.assertNotIn("nas", wol.live(self.inv(), "node"))
        copies = len(self.fleet.words("install"))
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertIn("already installed", out)
        self.assertEqual(len(self.fleet.words("install")), copies)              # not installed again
        self.assertIn("nas", wol.live(self.inv(), "node"))

    def test_an_unreachable_node_is_done_on_a_later_run(self):
        self.assertEqual(self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["n"])[0], wol.EXIT_OK)
        self.win.reachable = True
        self.fleet.calls.clear()
        status, out, err = self.run_add(["nas", "y", "y", "n"])                  # the two lines that involve win
        self.assertEqual((status, self.left), (wol.EXIT_OK, []), out + err)
        blob = self.nas.pubkey.split()[1]
        self.assertIn(blob, self.win.lines)
        self.assertIn(key_of("win").split()[1], self.nas.lines)
        self.assertEqual(len([c for c in self.fleet.changing()]), 2)

    def test_another_version_is_replaced_only_after_asking(self):
        self.nas.sha, self.nas.node, self.nas.pubkey = "other", "nas", key_of("nas")
        status, out, err = self.run_add(self.NEW + ["n"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("another version", out + err)
        self.assertEqual((self.nas.sha, self.fleet.words("install")), ("other", []))     # it may be the newer one: not overwritten
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertEqual(self.nas.sha, "same")

    def failing_step(self, step, machine, text):
        self.fleet.fail[step] = machine
        status, out, err = self.run_add(self.NEW + ["y"] * 3)
        self.assertEqual(status, wol.EXIT_FAIL, step)
        self.assertIn(text, err, step)
        self.assertNotIn("nas", wol.live(self.inv(), "node"), step)

    def test_a_failed_install_stops_the_run(self):
        self.failing_step("install", "nas", "installing on nas failed")

    def test_a_failed_key_creation_stops_the_run(self):
        self.failing_step("keygen", "nas", "creating the key on nas failed")

    def test_a_node_that_does_not_say_its_line_stops_the_run(self):
        self.failing_step("authorize --print", "mini", "did not say which line")

    def test_a_machine_with_another_os_than_was_said(self):
        status, out, err = self.run_add(["nas", "admin@192.0.2.9", "macos", "home"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("says its OS is linux, not macos", err)
        self.assertEqual(self.fleet.words("name"), [])

    def test_a_key_registered_there_under_another_command_is_a_to_do(self):
        self.fleet.differs.add("mini")
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y", "y", "y", "y", "n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertIn("already has a wol line with another command", out)
        self.assertRegex(out, r"on mini, remove the old wol line of nas's key")
        self.assertFalse([c for c in self.fleet.calls if c["node"] == "mini" and c["step"].startswith("authorize --apply")])

    def test_host_keys_this_node_to_the_new_one(self):
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertTrue([c for c in self.fleet.calls if c["step"].startswith("wol-key") and c["node"] == "admin@192.0.2.9"])
        self.assertIn("nas: host key recorded", out)

    def test_this_node_that_cannot_reach_the_new_one_with_the_wol_key_is_a_to_do(self):
        self.fleet.trust_fails.add("admin@192.0.2.9")
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["n"])
        self.assertEqual((status, self.left), (wol.EXIT_OK, []), out + err)     # like a host key another node could not record
        self.assertIn("this node could not reach nas with the wol key", out)
        self.assertRegex(out, r"left to do by hand:(.|\n)*run here: wol setup trust nas")
        self.assertEqual(self.mini.trusted, {"nas"})                            # the other host key steps still ran

    def test_when_this_nodes_line_was_declined_the_wol_key_is_not_let_in_and_that_is_a_to_do(self):
        # answers: create the key / new key on laptop, mini / laptop's key on nas: no / mini's, old's: yes / a device: no
        status, out, err = self.run_add(self.NEW + ["y", "y", "y", "n", "y", "y", "n"])
        self.assertEqual((status, self.left), (wol.EXIT_OK, []), out + err)
        self.assertNotIn(key_of("laptop").split()[1], self.nas.lines)
        self.assertIn("this node could not reach nas with the wol key", out)
        self.assertRegex(out, r"when this node's key line is on nas, run here: wol setup trust nas")
        self.assertIn("nas", wol.live(self.inv(), "node"))

    def test_a_file_error_while_this_nodes_own_file_is_changed_stops_and_says_it_is_not_known(self):
        with mock.patch.object(wol, "apply_authorized_keys", side_effect=PermissionError("somewhere")):
            status, out, err = self.run_add(self.NEW + ["y", "y"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("authorized_keys on this node: PermissionError", err)
        self.assertIn("not known", err)
        self.assertNotIn(wol.UNCHANGED_TEXT, out)
        with mock.patch.object(wol, "apply_authorized_keys", side_effect=wol.ChangeNotUndone("left as .wol-authkeys-old-x")):
            status, out, err = self.run_add(self.NEW + ["y", "y"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("authorized_keys on this node: left as .wol-authkeys-old-x", err)
        self.assertNotIn(wol.UNCHANGED_TEXT, out)

    def test_a_failure_outside_the_steps_still_prints_the_summary(self):
        self.nas.sha = "same"                                                   # so that this node's own file is compared
        os.remove(self.source)                                                  # ... and it is gone
        status, out, err = self.run_add(self.NEW)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("wol: ", err)
        self.assertIn("not done yet: installed, named, key, keys registered, listed", out)
        self.assertIn("not finished; run the same command again", out)

    def test_another_nodes_address_that_answers_as_a_different_node_does_not_supply_its_key(self):
        self.mini.node = "someone-else"
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 4 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertNotIn(key_of("mini").split()[1], self.nas.lines)
        self.assertIn("says it is the node someone-else", out)
        self.assertRegex(out, r"register mini's key on nas")

    def test_host_keys_that_another_node_could_not_record_are_a_to_do(self):
        self.fleet.fail["trust"] = "mini"
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertIn("on mini run: wol setup trust nas", out)

    def test_this_node_without_a_wol_key_is_a_to_do(self):
        os.remove(wol.key_path() + ".pub")
        os.remove(wol.key_path())
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 4 + ["n"])
        self.assertEqual((status, self.left), (wol.EXIT_OK, []), out + err)     # the rest is done; this is left to do
        self.assertIn("this node has no wol key", out)
        self.assertNotIn(key_of("laptop").split()[1], self.nas.lines)
        self.assertRegex(out, r"left to do by hand:(.|\n)*run here: wol setup trust nas")
        self.assertEqual([c for c in self.fleet.calls if c["step"].startswith("wol-key")], [])    # no ssh without the key

    def test_a_new_node_that_refuses_to_change_its_file_is_a_to_do_and_so_is_the_first_contact(self):
        self.fleet.refuse["nas"] = "authorized_keys is a symbolic link; change the file it points to by hand"
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["n"])
        self.assertEqual((status, self.left), (wol.EXIT_OK, []), out + err)
        self.assertEqual(self.nas.lines, {})
        self.assertIn("nas: authorized_keys was not changed", out)
        self.assertRegex(out, r"left to do by hand:(.|\n)*on nas, wol did not change authorized_keys")
        self.assertRegex(out, r"left to do by hand:(.|\n)*run here: wol setup trust nas")

    def test_a_host_key_that_is_not_the_recorded_one_stops_the_run(self):
        self.fleet.host_key_changed.add("admin@192.0.2.9")
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5)
        self.assertEqual(status, wol.EXIT_FAIL)                                 # not a to-do: the user has to look first
        self.assertIn("Host key verification failed", err)
        self.assertIn("first contact with nas using the wol key failed", err)
        self.assertEqual(self.mini.trusted, set())                              # no other node was told to trust that address
        self.assertNotIn("run here: wol setup trust nas", out)
        self.assertIn("not done yet: listed", out)

    def test_an_answer_to_the_check_that_is_not_one_of_the_three_words_is_a_to_do(self):
        self.fleet.check_says["mini"] = "maybe\n"
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 4 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertNotIn(key_of("nas").split()[1], self.mini.lines)
        self.assertEqual([c for c in self.fleet.calls if c["node"] == "mini" and "--apply" in c["step"]], [])
        self.assertRegex(out, r"left to do by hand:(.|\n)*on mini, add the wol line for nas's key")

    def test_a_key_that_is_still_not_there_after_creating_it_stops(self):
        self.fleet.keygen_does_nothing = True
        status, out, err = self.run_add(self.NEW + ["y"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("creating the key on nas failed", err)
        self.assertNotIn("  created", out)
        self.assertEqual(self.fleet.words("authorize"), [])

    def test_a_line_that_is_already_there_still_gets_the_warning_about_another_line_of_that_key(self):
        # Everything is registered already (as after a setup by hand); on mini and here nas's key also has a plain line.
        self.nas.sha, self.nas.node, self.nas.pubkey = "same", "nas", key_of("nas")
        blob = key_of("nas").split()[1]
        for machine in (self.mini, self.old):
            machine.lines[blob] = machine.line_for(key_of("nas"))
        for other in ("laptop", "mini", "old"):
            self.nas.lines[key_of(other).split()[1]] = self.nas.line_for(key_of(other))
        self.fleet.plain["mini"] = {blob}
        with open(self.authkeys, "a") as fh:
            fh.write("%s\n%s\n" % (key_of("nas", "nas-admin"),
                                     wol.authorized_key_line(key_of("nas"), *wol.serve_paths(), wol.this_os())))
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertEqual(self.fleet.changing(), [])                             # nothing had to be changed anywhere
        for holder in ("laptop", "mini"):
            self.assertIn("%s: the line for nas's key is there (already)" % holder, out)
            self.assertIn("%s: WARNING: the key of nas also has a line in authorized_keys there that is not the wol line"
                          % holder, out)
            self.assertRegex(out, r"left to do by hand:(.|\n)*on %s, look at the other line\(s\) with nas's key" % holder)
        self.assertNotIn("old: WARNING", out)                                   # only where there is such a line
        self.assertNotIn("nas: WARNING", out)

    def test_when_the_line_is_added_the_warning_comes_once_from_the_node_that_adds_it(self):
        self.fleet.plain["mini"] = {key_of("nas", "x").split()[1]}              # set after keygen below: same blob
        self.fleet.warns.add("mini")
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 4 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertEqual(out.count("mini: authorized_keys: WARNING"), 1)        # from mini's own changing step
        self.assertNotIn("mini: WARNING: the key of nas also has a line", out)  # not a second time before the question

    def test_an_odd_second_line_of_the_check_is_not_taken_as_an_answer(self):
        self.fleet.check_says["mini"] = "present\nsomething else\n"
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 4 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertNotIn("mini: the line for nas's key is there", out)
        self.assertRegex(out, r"left to do by hand:(.|\n)*on mini, add the wol line for nas's key")

    def test_words_of_denial_written_by_the_other_side_are_not_sshs_own(self):
        self.fleet.denied_on_stdout.add("admin@192.0.2.9")
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5)
        self.assertEqual(status, wol.EXIT_FAIL)                                 # not "the key is not let in yet"
        self.assertIn("first contact with nas using the wol key failed", err)
        self.assertNotIn("run here: wol setup trust nas", out)
        self.assertEqual(self.mini.trusted, set())

    def test_only_sshs_own_denial_is_the_key_is_not_let_in_yet(self):
        denied = "admin@192.0.2.9: Permission denied (publickey)."
        for answer in ((1, "", denied),                                         # those words, but not ssh's own exit status
                       (255, "something on standard output\n", denied)):        # ... or the other side had already answered
            self.fleet.calls.clear()
            self.fleet.odd_denial["admin@192.0.2.9"] = answer
            status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5)
            self.assertEqual(status, wol.EXIT_FAIL, answer)
            self.assertIn("first contact with nas using the wol key failed", err)
            self.assertNotIn("run here: wol setup trust nas", out)

    def test_a_key_under_another_command_with_another_line_gets_the_warning_too(self):
        blob = key_of("nas", "x").split()[1]
        self.fleet.differs.add("mini")
        self.fleet.check_says["mini"] = "differs\n%s\n" % wol.OTHER_LINES_WORD
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 3 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertIn("mini: WARNING: the key of nas also has a line", out)
        self.assertIn("mini: the key of nas already has a wol line with another command there", out)
        self.assertNotIn(blob, self.mini.lines)

    def test_a_check_that_did_not_end_well_is_not_an_answer_whatever_it_printed(self):
        self.fleet.check_says["mini"] = "present\n"
        self.fleet.check_status["mini"] = 3
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 4 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertNotIn("mini: the line for nas's key is there", out)
        self.assertRegex(out, r"left to do by hand:(.|\n)*on mini, add the wol line for nas's key")

    def test_a_node_that_does_not_accept_requests_gets_no_keys_registered_on_it(self):
        status, out, err = self.run_add(["old", "y", "y", "n"])                 # it is in the list: its key on this node and mini
        self.assertEqual((status, self.left), (wol.EXIT_OK, []), out + err)
        self.assertEqual(self.old.lines, {})
        self.assertEqual([c for c in self.fleet.calls if c["step"].startswith("wol-key")], [])    # this node sends it nothing
        self.assertNotIn("wol setup trust old", out)                            # ... so there is no first contact to make
        self.assertNotIn("old", self.mini.trusted)                              # nobody sends it requests: no first contact
        self.assertEqual([c for c in self.fleet.calls if c["node"] == "mini" and c["step"] == "trust old"], [])
        self.assertFalse([c for c in self.fleet.calls if c["node"] == "old" and c["step"].startswith("authorize")])
        self.assertIn(key_of("old").split()[1], self.mini.lines)

    def test_wol_there_that_does_not_know_the_question_is_not_called_unreachable(self):
        self.fleet.fail["authorize --check"] = "mini"
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y", "y", "y", "y", "n"])
        self.assertIn("mini: wol there did not answer the question", out)
        self.assertIn("win: not reachable with your normal ssh", out)

    def test_no_remote_step_inherits_this_process_standard_input_or_forwards_the_agent(self):
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 5 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        for call in self.fleet.calls:
            self.assertIsNotNone(call["data"], call["step"])                    # b"" at least: the answers may be piped in
            if " setup " in call["argv"][-1] and "-i" not in call["argv"] and call["step"] != "path":    # (path: part of the install)
                self.assertIn("ForwardAgent=no", call["argv"], call["step"])

    def test_a_machine_that_is_another_node_is_refused(self):
        self.nas.sha, self.nas.node = "same", "other-name"
        status, out, err = self.run_add(self.NEW)
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("already the node other-name", err)
        self.assertEqual(self.fleet.words("name"), [])


class LoginConfirmationTest(_Base):
    """AC-12, this side: the connection that changes the file stays open
    while new logins confirm; only a login that answers "confirmed" counts."""

    def setUp(self):
        _Base.setUp(self)
        self.nas.sha, self.nas.node, self.nas.pubkey = "same", "nas", key_of("nas")
        self.old.reachable = False

    def changes_on(self, name):
        return [c for c in self.fleet.calls if c["node"] == name and c["step"].startswith("authorize --apply")]

    def confirms_on(self, name):
        return [c for c in self.fleet.calls if c["node"] == name and c["step"].startswith("confirm")
                and "--check" not in c["step"]]

    def checks_on(self, name):
        return [c for c in self.fleet.calls if c["node"] == name and c["step"].startswith("confirm --check")]

    def test_the_confirming_login_happens_while_the_change_is_still_open(self):
        status, out, err = self.run_add(self.NEW + ["y"] * 3 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        change, = self.changes_on("mini")
        confirms = self.confirms_on("mini")
        self.assertTrue(confirms)
        self.assertGreater(confirms[-1]["t"], change["t"])                      # after the change was started
        self.assertLess(confirms[-1]["t"], change["end"])                       # and before it returned
        self.assertEqual(confirms[-1]["step"].split()[1], change["step"].split()[-1])   # the same token
        self.assertRegex(change["step"].split()[-1], r"^[0-9a-f]{32}$")

    def test_the_confirming_login_is_opened_only_after_the_node_said_replaced(self):
        # sshd reads authorized_keys when a connection authenticates: a login that was opened before the file was
        # replaced proves nothing about the new file, even if its command runs afterwards.
        self.fleet.replace_delay = 0.15
        status, out, err = self.run_add(self.NEW + ["y"] * 3 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        for name in ("mini", "nas"):
            checks, confirms = self.checks_on(name), self.confirms_on(name)
            self.assertTrue([c for c in checks if c["out"].strip() == "not yet"], name)      # it asked before the replacement
            replaced = [c for c in checks if c["out"].strip() == "replaced"]
            self.assertTrue(replaced, name)
            first_answer = min(c["end"] for c in replaced)
            self.assertTrue(confirms, name)
            for c in confirms:
                self.assertGreater(c["t"], first_answer, name)                  # started after the answer "replaced" was back
        for call in self.checks_on("mini"):
            self.assertIn("ControlPath=none", call["argv"])

    def test_a_node_that_refuses_to_change_its_file_is_a_to_do_with_its_reason(self):
        self.fleet.refuse["mini"] = "authorized_keys is a symbolic link; change the file it points to by hand"
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y", "y", "y", "n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)                        # nothing was changed there: the run goes on
        self.assertIn("mini: authorized_keys was not changed: authorized_keys is a symbolic link", out)
        self.assertRegex(out, r"left to do by hand:(.|\n)*on mini, wol did not change authorized_keys")
        self.assertNotIn("put the old authorized_keys back", out + err)         # it did not: nothing was changed
        self.assertEqual(self.mini.lines, {})
        self.assertEqual(self.confirms_on("mini"), [])
        self.assertIn("nas", wol.live(self.inv(), "node"))

    def test_a_node_that_could_not_put_the_change_back_stops_the_run_with_its_words(self):
        self.fleet.confirm_fails = True
        self.fleet.odd_failure["mini"] = ("authorized_keys: no new login was confirmed, and %s (in use). Look at the file: "
                                          "it may still have the change.\n" % wol.NOT_PUT_BACK_TEXT)
        status, out, err = self.run_add(self.NEW + ["y", "y"])
        self.assertEqual(status, wol.EXIT_FAIL)                                 # the worst case: never "go on"
        self.assertIn("mini: authorized_keys: no new login was confirmed, and the old content could NOT be put back", err)
        self.assertNotIn("left to do by hand", out)
        self.assertNotIn("nas", wol.live(self.inv(), "node"))

    def test_a_failure_that_does_not_say_the_file_is_unchanged_stops_the_run(self):
        for said in ("PermissionError: [Errno 13] authorized_keys\n", ""):       # e.g. an error after the replacement
            self.fleet.calls.clear()
            self.fleet.odd_failure["mini"] = said
            status, out, err = self.run_add(self.NEW + ["y", "y"])
            self.assertEqual(status, wol.EXIT_FAIL, repr(said))
            self.assertIn("mini did not say what happened", err)
            self.assertIn("not known", err)
            self.assertNotIn("was not changed", out + err)
            self.assertNotIn("nas", wol.live(self.inv(), "node"))

    def test_a_node_that_found_nothing_to_change_is_reported_in_its_own_words(self):
        self.fleet.nothing_to_do["mini"] = "authorized_keys: the line is already there; nothing was changed\n"
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y", "y", "y", "y", "n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertIn("mini: authorized_keys: the line is already there; nothing was changed", out)
        self.assertNotIn("mini: authorized_keys: changed", out)                  # no login was confirmed: none is claimed
        self.assertEqual(self.confirms_on("mini"), [])                          # nothing was replaced: no confirming login

    def test_a_warning_the_node_writes_before_its_result_is_shown(self):
        self.fleet.warns.add("mini")
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y"] + ["y"] * 4 + ["n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertIn("mini: authorized_keys: WARNING: this key also has a line in this file that is not the wol line", out)
        self.assertIn("mini: authorized_keys: changed; a new login was confirmed", out)

    def test_what_the_node_says_decides_not_what_the_confirming_login_answered(self):
        self.fleet.put_back_anyway.add("mini")                                  # the login said "confirmed", the node put it back
        status, out, err = self.run_add(self.NEW + ["y", "y"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("put the old authorized_keys back", err)
        self.assertTrue([c for c in self.confirms_on("mini") if c["out"].strip() == "confirmed"])

    def test_a_lost_connection_does_not_claim_the_file_was_put_back(self):
        self.fleet.lose.add("mini")
        status, out, err = self.run_add(self.NEW + ["y", "y"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("connection to mini was lost", err)
        self.assertIn("not known", err)
        self.assertNotIn("put the old authorized_keys back", err)
        self.assertNotIn("nas", wol.live(self.inv(), "node"))

    def test_the_confirming_login_is_a_new_connection_with_the_normal_key(self):
        self.run_add(self.NEW + ["y"] * 3 + ["n"])
        for call in self.confirms_on("mini") + self.confirms_on("nas"):
            argv = call["argv"]
            self.assertIn("ControlPath=none", argv)
            self.assertIn("BatchMode=yes", argv)
            self.assertNotIn("-i", argv)                                        # not the wol key
            self.assertNotIn(wol.key_path(), " ".join(argv))
        for call in self.changes_on("mini"):
            self.assertNotIn("ControlPath=none", call["argv"])

    def test_not_yet_is_asked_again_and_only_confirmed_counts(self):
        self.fleet.confirm_answers = ["not yet", "not yet", "confirmed"]
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y", "y", "n", "n"])        # laptop, mini, (decline the rest)
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertEqual(len(self.confirms_on("mini")), 3)
        self.assertEqual([c["out"].strip() for c in self.confirms_on("mini")], ["not yet", "not yet", "confirmed"])
        self.assertIn(self.nas.pubkey.split()[1], self.mini.lines)

    def test_no_confirmation_means_put_back_and_nothing_further(self):
        self.fleet.confirm_fails = True
        status, out, err = self.run_add(self.NEW + ["y", "y"])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("put the old authorized_keys back", err)
        self.assertIn("mini", err)
        self.assertEqual(self.mini.lines, {})                                   # the node put it back
        self.assertNotIn("nas", wol.live(self.inv(), "node"))                   # the later steps did not run
        self.assertEqual(self.fleet.words("trust"), [])
        self.assertEqual(self.nas.lines, {})

    def test_this_nodes_own_file_is_changed_without_waiting(self):
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y", "n", "n", "n"])
        self.assertEqual(status, wol.EXIT_OK, out + err)
        self.assertEqual(len(self.local_lines()), 1)
        self.assertEqual([c for c in self.fleet.calls if c["step"].startswith("confirm")], [])
        self.assertFalse(os.path.exists(os.path.join(self.conf, "pending")))
        self.assertTrue(os.listdir(os.path.join(self.conf, "backup")))          # backed up all the same
        self.assertNotIn("before closing this session", out)

    def test_inside_an_ssh_session_it_says_to_check_the_login_first(self):
        self.env = {"SSH_CONNECTION": "192.0.2.50 50000 192.0.2.7 22"}
        self.win.reachable = False
        status, out, err = self.run_add(self.NEW + ["y", "n", "n", "n"])
        self.assertIn("before closing this session", out)
        self.assertIn("new connection", out)


class RemoteStepsTest(unittest.TestCase):
    """The steps that run on the other node, with the real functions."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.home = os.path.join(self.tmp, "home")
        self.patches = [mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": os.path.join(self.tmp, "conf")}),
                        mock.patch.object(wol, "home_dir", lambda: self.home)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        shutil.rmtree(self.tmp)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        return wol.admin_main(list(argv), out, err), out.getvalue(), err.getvalue()

    def test_check_says_whether_the_line_is_there_and_whether_the_key_has_other_lines(self):
        key = key_of("nas")
        path = os.path.join(self.tmp, "authorized_keys")
        body = os.path.join(self.home, ".local", "share", "wol", "wol.py")
        os.makedirs(os.path.dirname(body))
        with open(body, "w") as fh:
            fh.write("# body\n")

        def check(content):
            with open(path, "w") as fh:
                fh.write(content)
            with mock.patch.object(wol, "authorized_keys_path", lambda *a, **k: path):
                out, err = io.StringIO(), io.StringIO()
                status = wol.admin_main(["authorize", "--check"], out, err, stdin=io.BytesIO(key.encode() + b"\n"))
            return status, out.getvalue()
        with mock.patch.object(wol, "authorized_keys_path", lambda *a, **k: path):
            line = wol.authorized_key_line(key, *wol.serve_paths(), wol.this_os())
        plain = key_of("nas", "nas-admin")
        self.assertEqual(check(""), (wol.EXIT_OK, "absent\n"))
        self.assertEqual(check(line + "\n"), (wol.EXIT_OK, "present\n"))
        self.assertEqual(check(plain + "\n" + line + "\n"), (wol.EXIT_OK, "present\n%s\n" % wol.OTHER_LINES_WORD))
        self.assertEqual(check('no-pty,command="/bin/true" ' + plain + "\n"), (wol.EXIT_OK, "absent\n%s\n" % wol.OTHER_LINES_WORD))
        self.assertEqual(check("# " + plain + "\n" + line + "\n"), (wol.EXIT_OK, "present\n"))       # a comment is no line
        self.assertEqual(check(key_of("mini") + "\n" + line + "\n"), (wol.EXIT_OK, "present\n"))    # another key

    def test_name_is_written_once_and_never_changed(self):
        status, out, _ = self.run_cli("name", "nas")
        self.assertEqual((status, wol.self_name()), (wol.EXIT_OK, "nas"))
        self.assertIn("set to nas", out)
        status, out, _ = self.run_cli("name", "nas")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("already nas", out)
        status, _, err = self.run_cli("name", "other")
        self.assertEqual((status, wol.self_name()), (wol.EXIT_FAIL, "nas"))
        self.assertIn("already named nas", err)
        for bad in (["name"], ["name", "a", "b"], ["name", "a;b"], ["name", "list"], ["name", "-x"]):
            self.assertEqual(self.run_cli(*bad)[0], wol.EXIT_USAGE, bad)

    def test_probe_says_what_is_there_and_never_the_private_key(self):
        status, out, _ = self.run_cli("probe")
        self.assertEqual(status, wol.EXIT_OK)
        self.assertEqual(json.loads(out), {"wol": wol.VERSION, "sha256": None, "node": None, "pubkey": None, "os": wol.this_os()})
        body = os.path.join(self.home, ".local", "share", "wol", "wol.py")
        os.makedirs(os.path.dirname(body))
        with open(body, "w") as fh:
            fh.write("# body\n")
        os.makedirs(wol.config_dir(), exist_ok=True)
        with open(os.path.join(wol.config_dir(), "node"), "w") as fh:
            fh.write("nas\n")
        with open(wol.key_path(), "w") as fh:
            fh.write("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET-MATERIAL\n-----END OPENSSH PRIVATE KEY-----\n")
        with open(wol.key_path() + ".pub", "w") as fh:
            fh.write(key_of("nas") + "\n")
        status, out, _ = self.run_cli("probe")
        answer = json.loads(out)
        self.assertEqual((answer["node"], answer["pubkey"], answer["sha256"]), ("nas", key_of("nas"), wol.file_sha256(body)))
        self.assertNotIn("SECRET", out)
        self.assertNotIn("PRIVATE", out)
        with open(wol.key_path() + ".pub", "w") as fh:                           # a .pub file that is not a public key
            fh.write("-----BEGIN OPENSSH PRIVATE KEY-----\nSECRET-MATERIAL\n")
        status, out, _ = self.run_cli("probe")
        self.assertIsNone(json.loads(out)["pubkey"])
        self.assertNotIn("SECRET", out)
        self.assertEqual(wol.parse_probe(out), json.loads(out))                 # what probe prints is what parse_probe takes

    def test_check_reads_and_changes_nothing(self):
        path = os.path.join(self.tmp, "authorized_keys")
        line = wol.authorized_key_line(key_of("mini"), "/usr/bin/python3", "/opt/wol/wol.py", "macos")
        self.assertEqual(wol.serve_line_state(key_of("mini"), line, path), "absent")
        self.assertFalse(os.path.exists(path))
        with open(path, "w") as fh:
            fh.write(line + "\n")
        self.assertEqual(wol.serve_line_state(key_of("mini"), line, path), "present")
        self.assertEqual(wol.serve_line_state(key_of("mini"), line.replace("/usr/bin/python3", "/opt/python3"), path), "differs")
        self.assertEqual(wol.serve_line_state(key_of("win"), line.replace(key_of("mini"), key_of("win")), path), "absent")

    def test_how_this_machine_reaches_a_node(self):
        self.assertEqual(wol.admin_ssh_dest("mini", "user@192.0.2.3", lambda n: ("user", "192.0.2.3")), "mini")
        self.assertEqual(wol.admin_ssh_dest("mini", "user@192.0.2.3", lambda n: ("user", "198.51.100.3")), "user@192.0.2.3")
        self.assertEqual(wol.admin_ssh_dest("mini", "user@192.0.2.3", lambda n: ("root", "192.0.2.3")), "user@192.0.2.3")
        self.assertEqual(wol.admin_ssh_dest("mini", "user@192.0.2.3", lambda n: None), "user@192.0.2.3")

        def broken(name):
            raise wol.InventoryError("ssh -G failed")
        self.assertEqual(wol.admin_ssh_dest("mini", "user@192.0.2.3", broken), "user@192.0.2.3")

    def test_remote_step_argv(self):
        argv = wol.remote_setup_argv("user@192.0.2.3", "macos", ["authorize", "--apply", "--wait", "0" * 32])
        self.assertEqual(argv[0], "ssh")
        self.assertEqual(argv[argv.index("--") + 1:], ["user@192.0.2.3", '/usr/bin/python3 "$HOME/.local/share/wol/wol.py" setup '
                                                       "authorize --apply --wait " + "0" * 32])
        self.assertIn("BatchMode=yes", argv)
        self.assertNotIn("-i", argv)
        win = wol.remote_setup_argv("User@192.0.2.10", "windows", ["probe"])
        self.assertEqual(win[-1], 'python "%USERPROFILE%\\.local\\share\\wol\\wol.py" setup probe')
        for bad in (["name", "a;b"], ["name", "$(id)"], ["name", "a b"], ["x" * 70], ["name", ""], ["name", "a\nb"], ["name", "%PATH%"]):
            with self.assertRaises(wol.InventoryError, msg=bad):
                wol.remote_setup_argv("user@192.0.2.3", "macos", bad)
        for dest in ("-oProxyCommand=x", "user@-h", "a;b"):
            with self.assertRaises(wol.InventoryError):
                wol.remote_setup_argv(dest, "macos", ["probe"])


class AskNodeTest(_Base):
    def test_an_ssh_alias_becomes_user_at_host_in_the_list_and_stays_the_way_to_reach_it(self):
        self.fleet.add("nas-alias", self.nas)
        answers = ["nas", "nas-alias", "linux", "", "y"] + ["y"] * 5 + ["n"]
        out, err = io.StringIO(), io.StringIO()
        setup = wol.NodeSetup("laptop", lambda p: answers.pop(0), out, err, runner=self.fleet,
                              alias_target=lambda n: ("admin", "192.0.2.9") if n == "nas-alias" else None,
                              sync_fn=lambda: [], sleep=lambda s: time.sleep(0.01), source=self.source)
        self.assertEqual(setup.add_node(), wol.EXIT_OK, out.getvalue() + err.getvalue())
        self.assertEqual(wol.live(self.inv(), "node")["nas"], {"ssh": "admin@192.0.2.9", "net": "", "accept": True, "os": "linux"})
        self.assertIn("other nodes will use admin@192.0.2.9", out.getvalue())
        installs = [c for c in self.fleet.calls if c["step"].startswith("install")]
        self.assertTrue(installs)
        self.assertTrue(all("nas-alias" in " ".join(c["argv"]) for c in installs))      # this machine used its alias

    def test_an_alias_that_points_at_something_wol_cannot_use_is_asked_again(self):
        answers = ["nas", "v6-alias", "admin@192.0.2.9", "linux", "", "n"]
        out, err = io.StringIO(), io.StringIO()
        setup = wol.NodeSetup("laptop", lambda p: answers.pop(0), out, err, runner=self.fleet,
                              alias_target=lambda n: ("admin", "fe80::1") if n == "v6-alias" else None,
                              sync_fn=lambda: [], sleep=lambda s: time.sleep(0.01), source=self.source)
        self.assertEqual(setup.add_node(), wol.EXIT_FAIL)                       # stopped at the key question
        self.assertEqual(answers, [])
        self.assertIn("bad ssh host", out.getvalue())

    def test_badly_formed_answers_are_asked_again(self):
        answers = ["-x", "list", "nas", "-oProxyCommand=x", "a b", "admin@192.0.2.9", "beos", "linux", "garage", "home", "n"]
        status, out, err = self.run_add(answers)
        self.assertEqual(status, wol.EXIT_FAIL)                                 # stopped at the key question (answered n)
        self.assertEqual(self.left, [])
        self.assertEqual(self.nas.node, "nas")

    def test_end_of_input_cancels(self):
        status, out, err = self.run_add(["nas", "admin@192.0.2.9"])
        self.assertEqual(status, wol.EXIT_OK)
        self.assertIn("cancelled", out)
        self.assertEqual(self.fleet.calls, [])
        self.assertNotIn("nas", wol.live(self.inv(), "node"))


if __name__ == "__main__":
    unittest.main()
