"""QA-8: `wol remove node <name>` can also take the node's key line out of
the other nodes' authorized_keys: only lines of the serve form with that
node's key, each shown and asked about, with the same login confirmation as
when a line is added. If the key cannot be read from the node, a node's
single line with the comment wol@<name> is offered; none or several: nothing
is removed there."""

import io
import os
import time
import unittest

from helpers import NOW, wol
from test_add_node import _Base, key_of


class RemoveNodeKeysTest(_Base):
    def setUp(self):
        _Base.setUp(self)
        self.win.reachable = True
        self.gone_key = key_of("mini")
        blob = self.gone_key.split()[1]
        for machine in (self.win, self.old):                                    # mini's key is registered on the others
            machine.lines[blob] = machine.line_for(self.gone_key)
            machine.lines[key_of("laptop").split()[1]] = machine.line_for(key_of("laptop"))
        self.local_line = 'restrict,command="/usr/bin/python3 -I /opt/wol/wol.py serve" %s' % self.gone_key
        self.login_line = self.gone_key.replace("wol@mini", "mini-admin")       # the same key as a plain login line
        with open(self.authkeys, "a") as fh:
            fh.write(self.local_line + "\n" + self.login_line + "\n")
        self.blob = blob

    def run_remove(self, answers, name="mini"):
        answers, self.prompts = list(answers), []

        def ask(prompt):
            self.prompts.append(prompt)
            if not answers:
                raise EOFError
            return answers.pop(0)
        out, err = io.StringIO(), io.StringIO()
        setup = wol.NodeSetup("laptop", ask, out, err, runner=self.fleet, alias_target=lambda n: None, env=self.env,
                              sync_fn=lambda: [], sleep=lambda s: time.sleep(0.01), source=self.source)
        try:
            setup.remove_node_keys(name, wol.live(self.inv(), "node")[name])
            failed = None
        except wol.StepFailed as exc:
            failed = str(exc)
        self.left = answers
        return failed, out.getvalue(), err.getvalue()

    def local_text(self):
        with open(self.authkeys) as fh:
            return fh.read()

    def test_the_line_of_that_key_is_removed_where_it_is_and_nothing_else(self):
        failed, out, err = self.run_remove(["y", "y", "y"])
        self.assertEqual((failed, self.left), (None, []), out + err)
        self.assertNotIn(self.blob, self.win.lines)
        self.assertNotIn(self.blob, self.old.lines)
        self.assertNotIn(self.local_line, self.local_text())
        self.assertIn(self.login_line, self.local_text())                       # a plain login line with the same key stays
        self.assertIn(key_of("laptop").split()[1], self.win.lines)              # other keys' lines stay
        self.assertEqual(out.count("this would be removed from authorized_keys"), 3)
        self.assertIn(self.win.line_for(self.gone_key), out)                    # the line itself was shown
        self.assertEqual(len([p for p in self.prompts if "Remove it on" in p]), 3)
        self.assertNotIn("left to do by hand", out)

    def test_the_key_comes_from_the_node_itself_whatever_its_comment(self):
        self.mini.pubkey = key_of("mini", "wol@some-old-name")
        failed, out, err = self.run_remove(["y", "y", "y"])
        self.assertEqual(failed, None, out + err)
        self.assertNotIn(self.blob, self.win.lines)
        probes = [c for c in self.fleet.calls if c["step"] == "probe"]
        self.assertEqual([c["node"] for c in probes], ["mini"])
        self.assertEqual([c for c in self.fleet.calls if c["step"].startswith("authorize --candidates")], [])

    def test_declined_or_absent_lines(self):
        del self.old.lines[self.blob]
        failed, out, err = self.run_remove(["n", "y"])                          # this node: no; win: yes
        self.assertEqual(failed, None, out + err)
        self.assertIn(self.local_line, self.local_text())
        self.assertNotIn(self.blob, self.win.lines)
        self.assertIn("old: no line for mini's key (already)", out)
        self.assertIn("remove that line from authorized_keys yourself", out)
        self.assertFalse([c for c in self.fleet.calls if c["node"] == "old" and c["step"].startswith("authorize --remove")])

    def test_a_node_that_cannot_be_reached_becomes_a_to_do(self):
        self.win.reachable = False
        failed, out, err = self.run_remove(["y", "y"])
        self.assertEqual(failed, None, out + err)
        self.assertIn(self.blob, self.win.lines)
        self.assertIn("win: not reachable", out)
        self.assertRegex(out, r"on win, remove the wol line of mini's key from authorized_keys:\s+ssh-ed25519 ")

    def test_the_login_is_confirmed_the_same_way_as_when_adding(self):
        failed, out, err = self.run_remove(["y", "y", "y"])
        change, = [c for c in self.fleet.calls if c["node"] == "win" and c["step"].startswith("authorize --remove --wait")]
        confirms = [c for c in self.fleet.calls if c["node"] == "win" and c["step"].startswith("confirm")]
        self.assertTrue(confirms)
        self.assertLess(confirms[-1]["t"], change["end"])                       # while the change was still open
        self.assertGreater(confirms[-1]["t"], change["t"])
        self.assertIn("ControlPath=none", confirms[-1]["argv"])
        self.assertNotIn("-i", confirms[-1]["argv"])
        self.assertEqual(change["data"], (self.gone_key + "\n").encode())       # the key on standard input
        self.assertFalse([c for c in self.fleet.calls if c["step"].startswith("confirm") and c["node"] == "laptop"])

    def test_no_confirmation_means_put_back_and_a_failure(self):
        self.fleet.confirm_fails = True
        failed, out, err = self.run_remove(["n", "y"])
        self.assertIn("put the old authorized_keys back", failed)
        self.assertIn(self.blob, self.win.lines)                                # the node put the line back
        self.assertIn(self.blob, self.old.lines)                                # and it stopped there

    # -- the key cannot be read from the node ------------------------------------

    def test_without_the_key_the_single_line_with_the_nodes_comment_is_offered(self):
        self.mini.reachable = False
        failed, out, err = self.run_remove(["y", "y", "y"])
        self.assertEqual((failed, self.left), (None, []), out + err)
        self.assertIn("could not be read", out)
        self.assertNotIn(self.blob, self.win.lines)
        self.assertNotIn(self.blob, self.old.lines)
        self.assertNotIn(self.local_line, self.local_text())
        self.assertIn(self.login_line, self.local_text())
        self.assertEqual(len([p for p in self.prompts if "Remove it on" in p]), 3)      # still shown and asked, one by one

    def test_none_or_several_candidates_remove_nothing(self):
        self.mini.reachable = False
        other = key_of("ghost", "wol@mini")                                     # a second line with the same comment
        self.win.lines[other.split()[1]] = self.win.line_for(other)
        del self.old.lines[self.blob]
        failed, out, err = self.run_remove(["y"])                               # only this node's line is asked about
        self.assertEqual((failed, self.left), (None, []), out + err)
        self.assertIn("win: 2 wol lines have the comment wol@mini; none was removed", out)
        self.assertIn("old: no wol line with the comment wol@mini", out)
        self.assertIn(self.blob, self.win.lines)
        self.assertFalse([c for c in self.fleet.calls if c["step"].startswith("authorize --remove") and c["node"] != "laptop"])
        self.assertIn("left to do by hand", out)

    def test_an_answer_that_is_not_a_wol_line_for_the_key_removes_nothing(self):
        for odd in (self.win.line_for(key_of("laptop")), self.gone_key, "no-pty," + self.win.line_for(self.gone_key),
                    self.win.line_for(self.gone_key) + "\n" + self.win.line_for(key_of("laptop"))):
            self.fleet.calls.clear()
            self.fleet.odd_line = odd
            failed, out, err = self.run_remove(["y", "y", "y"])
            self.assertIn("not a wol line for this key", failed or "", repr(odd))
            self.assertIn(self.blob, self.win.lines, repr(odd))
            self.assertFalse([c for c in self.fleet.calls if c["step"].startswith("authorize --remove") and c["node"] != "laptop"])
            self.fleet.odd_line = None
            with open(self.authkeys, "a") as fh:                                # (this node's own line was removed: put it back)
                if self.local_line not in self.local_text():
                    fh.write(self.local_line + "\n")

    def test_remote_commands_carry_nothing_from_other_nodes(self):
        self.mini.pubkey = key_of("mini", "wol@mini;id")
        failed, out, err = self.run_remove(["y", "y", "y"])
        self.assertEqual(failed, None, out + err)
        for call in self.fleet.calls:
            self.assertNotIn(";id", " ".join(call["argv"]))
            if call["data"]:
                self.assertRegex(call["data"].decode(), r"^ssh-ed25519 [A-Za-z0-9+/=]+ wol@mini\n$")
        self.mini.reachable = False
        self.fleet.calls.clear()
        self.run_remove(["y", "y", "y"])
        for call in self.fleet.calls:
            if call["step"].startswith("authorize --candidates"):
                self.assertEqual(call["step"], "authorize --candidates mini")   # only the checked name


class LocalStepsTest(_Base):
    def test_lines_of_a_key_reads_only_serve_lines(self):
        key = key_of("mini")
        serve = 'restrict,command="/usr/bin/python3 -I /opt/wol/wol.py serve" %s' % key
        with open(self.authkeys, "w") as fh:
            fh.write("\n".join([key, serve, "# " + serve, 'no-pty,%s' % serve, serve.replace(" ssh-ed25519", "\tssh-ed25519")]) + "\n")
        with open(self.authkeys, "rb") as fh:
            before = fh.read()
        self.assertEqual(wol.serve_lines_of(key, self.authkeys), [serve, serve])            # the tabbed one in the usual form
        self.assertEqual(wol.serve_lines_of(key_of("win"), self.authkeys), [])
        with open(self.authkeys, "rb") as fh:
            self.assertEqual(fh.read(), before)
        self.assertEqual(wol.serve_lines_of(key, self.authkeys + ".missing"), [])
        out, err = io.StringIO(), io.StringIO()
        status = wol.admin_main(["authorize", "--lines"], out, err, stdin=io.BytesIO(key.encode() + b"\n"))
        self.assertEqual((status, out.getvalue().splitlines()), (wol.EXIT_OK, [serve, serve]))

    def test_a_tab_separated_line_can_be_removed_from_another_node(self):
        key = key_of("mini")
        tabbed = self.win.line_for(key).replace('serve" ', 'serve"\t')
        self.assertEqual(wol._serve_key(tabbed), tuple(key.split()[:2]))
        shown = ('restrict,command="%s" %s %s %s' % wol._serve_parts(tabbed)).rstrip()
        self.assertEqual(shown, self.win.line_for(key))                         # what --lines answers passes the check here
        self.assertEqual(wol._serve_key(wol._clean(shown)), tuple(key.split()[:2]))

if __name__ == "__main__":
    unittest.main()
