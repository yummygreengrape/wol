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
        self.assertRegex(out, r"on laptop, remove this line from authorized_keys yourself:\s+restrict,command=")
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
        self.assertRegex(out, r"- on win, look at the wol lines with the comment wol@mini")
        self.assertIn("old: no wol line with the comment wol@mini", out)
        self.assertIn(self.blob, self.win.lines)
        self.assertFalse([c for c in self.fleet.calls if c["step"].startswith("authorize --remove") and c["node"] != "laptop"])
        self.assertIn("left to do by hand", out)

    def test_no_candidate_is_a_to_do_too(self):
        self.mini.reachable = False
        for machine in (self.win, self.old):                                    # registered by hand under another comment
            machine.lines[self.blob] = machine.line_for(self.gone_key.replace("wol@mini", "wol"))
        with open(self.authkeys, "w") as fh:
            fh.write(self.local_line.replace("wol@mini", "wol") + "\n")
        failed, out, err = self.run_remove([])
        self.assertEqual(failed, None, out + err)
        self.assertEqual(self.prompts, [])
        self.assertEqual(out.count("no wol line with the comment wol@mini"), 3)
        self.assertIn("left to do by hand", out)
        for holder in ("laptop", "win", "old"):
            self.assertRegex(out, r"- on %s, no wol line has the comment wol@mini; if a key of mini is registered" % holder)
        self.assertIn(self.blob, self.win.lines)

    def test_a_machine_that_says_it_is_another_node_does_not_supply_the_key(self):
        self.mini.node, self.mini.pubkey = "someone-else", key_of("laptop")     # e.g. an old entry for an address now used otherwise
        failed, out, err = self.run_remove(["y", "y", "y"])
        self.assertEqual(failed, None, out + err)
        self.assertIn("says it is the node someone-else", out)
        self.assertIn(key_of("laptop").split()[1], self.win.lines)              # laptop's line was not taken for mini's
        self.assertNotIn(self.blob, self.win.lines)                             # mini's own line went, found by its comment
        self.assertTrue([c for c in self.fleet.calls if c["step"] == "authorize --candidates mini"])

    def test_a_symbolic_link_here_is_read_shown_and_left_as_a_to_do(self):
        real = os.path.join(self.tmp, "dotfiles-authorized_keys")
        os.rename(self.authkeys, real)
        os.symlink(real, self.authkeys)
        with open(real, "rb") as fh:
            before = fh.read()
        failed, out, err = self.run_remove(["y", "n", "n"])
        self.assertEqual(failed, None, out + err)
        self.assertIn(self.local_line, out)                                     # the line was found through the link and shown
        self.assertIn("laptop: authorized_keys was not changed", out)
        self.assertIn("symbolic link", out)
        self.assertRegex(out, r"left to do by hand:(.|\n)*on this node, wol did not change authorized_keys")
        with open(real, "rb") as fh:
            self.assertEqual(fh.read(), before)
        self.assertTrue(os.path.islink(self.authkeys))

    def test_a_symbolic_link_here_with_the_comment_way(self):
        self.mini.reachable = False
        real = os.path.join(self.tmp, "dotfiles-authorized_keys")
        os.rename(self.authkeys, real)
        os.symlink(real, self.authkeys)
        failed, out, err = self.run_remove(["y", "n", "n"])
        self.assertEqual(failed, None, out + err)
        self.assertIn(self.local_line, out)                                     # found through the link by its comment
        self.assertIn("symbolic link", out)

    def test_this_nodes_file_that_cannot_be_read_is_a_to_do_and_the_others_go_on(self):
        from unittest import mock
        real = wol.serve_lines_of

        def unreadable(pubkey, path=None):
            raise PermissionError("Permission denied: authorized_keys")
        with mock.patch.object(wol, "serve_lines_of", unreadable):
            failed, out, err = self.run_remove(["y", "y"])
        self.assertEqual(failed, None, out + err)
        self.assertIn("laptop: wol there did not answer the question", out)
        self.assertRegex(out, r"- on laptop, remove the wol line of mini's key")
        self.assertNotIn(self.blob, self.win.lines)                             # the other nodes were still done
        self.assertNotIn(self.blob, self.old.lines)
        self.assertIs(wol.serve_lines_of, real)

    def test_with_the_comment_way_an_unreadable_own_file_or_an_unanswered_question_is_a_to_do_too(self):
        from unittest import mock
        self.mini.reachable = False                                             # the key cannot be read: comment candidates

        def unreadable(comment, path=None):
            raise PermissionError("Permission denied: authorized_keys")
        self.fleet.fail["authorize --candidates mini"] = "win"                  # answers, but not the question (exit 3)
        with mock.patch.object(wol, "serve_line_candidates", unreadable):
            failed, out, err = self.run_remove(["y", "y", "y"])
        self.assertEqual(failed, None, out + err)
        self.assertRegex(out, r"- on laptop, remove the wol line with the comment wol@mini")
        self.assertIn("win: wol there did not answer the question", out)        # not "not reachable": ssh got there
        self.assertNotIn("win: not reachable", out)
        self.assertRegex(out, r"- on win, remove the wol line with the comment wol@mini")
        self.assertNotIn(self.blob, self.old.lines)                             # the remaining node was still done

    def test_inside_an_ssh_session_it_says_to_check_the_login_first(self):
        self.env = {"SSH_CONNECTION": "192.0.2.50 50000 192.0.2.7 22"}
        failed, out, err = self.run_remove(["y", "n", "n"])
        self.assertIn("before closing this session", out)

    def test_the_node_that_is_removed_is_not_asked_about_its_own_file(self):
        self.mini.lines[self.blob] = self.mini.line_for(self.gone_key)          # (whatever it holds itself)
        failed, out, err = self.run_remove(["y", "y", "y"])
        self.assertFalse([c for c in self.fleet.calls if c["node"] == "mini" and c["step"].startswith("authorize")])
        self.assertIn(self.blob, self.mini.lines)

    def test_a_node_whose_wol_does_not_know_the_question(self):
        self.fleet.fail["authorize --lines"] = "win"
        failed, out, err = self.run_remove(["n", "n"])
        self.assertIn("win: wol there did not answer the question", out)
        self.assertRegex(out, r"- on win, remove the wol line of mini's key")

    def test_two_lines_of_the_key_that_are_declined_are_both_named(self):
        with open(self.authkeys, "a") as fh:
            fh.write(self.local_line.replace("/usr/bin/python3", "/opt/python3").replace("wol@mini", "wol@mini-old") + "\n")
        failed, out, err = self.run_remove(["n", "n", "n"])
        self.assertEqual(len([l for l in out.splitlines() if l.startswith("  - on laptop, remove this line")]), 2)

    def test_the_longest_node_name(self):
        name = "n" * 63
        inv = wol.set_entry(self.inv(), "node", name, dict(wol.live(self.inv(), "node")["mini"]), "laptop", NOW)
        wol.save_inventory_file(wol.inventory_path(), inv)
        self.mini.node, self.mini.pubkey = name, key_of("mini", "wol@" + "n" * 60)
        failed, out, err = self.run_remove(["n", "n", "n"], name=name)
        self.assertEqual(failed, None, out + err)
        self.assertIn("this would be removed", out)                             # the key was read and used

    def test_a_line_under_another_comment_is_pointed_out(self):
        renamed = self.gone_key.replace("wol@mini", "wol@old-name")
        self.win.lines[self.blob] = self.win.line_for(renamed)
        failed, out, err = self.run_remove(["n", "n", "n"])
        self.assertIn("its comment is not wol@mini", out)
        self.assertEqual(out.count("its comment is not wol@mini"), 1)

    def test_candidates_from_a_node_are_checked_and_unreachable_ones_are_to_dos(self):
        self.mini.reachable = False
        self.old.reachable = False
        real = self.fleet.answer

        def odd(m, step, data, command):
            if step.startswith("authorize --candidates"):
                return type(real(m, "probe", None, ""))(0, "ssh-ed25519 AAAA wol@mini;id\n")
            return real(m, step, data, command)
        self.fleet.answer = odd
        failed, out, err = self.run_remove(["n"])
        self.assertIn("answered with something that is not a public key", failed or "")
        self.assertNotIn(";id", out + err)
        self.fleet.answer = real
        failed, out, err = self.run_remove(["n", "n"])
        self.assertEqual(failed, None)
        self.assertIn("old: not reachable", out)
        self.assertRegex(out, r"on old, remove the wol line with the comment wol@mini")

    def test_control_characters_in_a_shown_line_are_not_printed(self):
        self.fleet.odd_line = self.win.line_for(self.gone_key) + " \x1b[31mred\x07"
        failed, out, err = self.run_remove(["n", "n", "n"])
        self.assertNotIn("\x1b", out + err + (failed or ""))
        self.assertNotIn("\x07", out + err + (failed or ""))

    def test_through_the_command(self):
        answers = ["y", "y", "y", "y", "y"]                 # remove? / key lines too? / the three lines (mini is no device)
        out, err = io.StringIO(), io.StringIO()
        from unittest import mock
        with mock.patch.object(wol, "run_captured", lambda argv, data=None, timeout=None, platform=None: self.fleet(argv, data)), \
                mock.patch.object(wol, "ssh_alias_target", lambda n, runner=None: None), mock.patch.object(wol, "CONFIRM_RETRY", 0.01):
            status = wol.main(["remove", "node", "mini"], stdout=out, stderr=err, ask_fn=lambda p: answers.pop(0),
                              sync_fn=lambda: [])
        self.assertEqual((status, answers), (wol.EXIT_OK, []), out.getvalue() + err.getvalue())
        self.assertNotIn(self.blob, self.win.lines)
        self.assertNotIn(self.blob, self.old.lines)
        self.assertNotIn("mini", wol.live(self.inv(), "node"))

    def test_through_the_command_an_unconfirmed_change_keeps_the_entry(self):
        from unittest import mock
        self.fleet.confirm_fails = True
        answers = ["y", "y", "n", "y"]                      # remove? / key lines too? / this node: no / the next node: yes
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wol, "run_captured", lambda argv, data=None, timeout=None, platform=None: self.fleet(argv, data)), \
                mock.patch.object(wol, "ssh_alias_target", lambda n, runner=None: None), mock.patch.object(wol, "CONFIRM_RETRY", 0.01):
            status = wol.main(["remove", "node", "mini"], stdout=out, stderr=err, ask_fn=lambda p: answers.pop(0),
                              sync_fn=lambda: [])
        self.assertEqual(status, wol.EXIT_FAIL)
        self.assertIn("nothing was removed from the list", err.getvalue())
        self.assertIn("mini", wol.live(self.inv(), "node"))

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
