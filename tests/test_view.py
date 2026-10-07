"""`wol list`, `wol nodes` and `wol status` say something about the machine
the command was typed on, and on a terminal they show what the saved list
says at once, a line that says what is being waited for, and then the synced
answer in its place. Anywhere else the output is the synced answer alone.
The other commands get the waiting line while they sync, on a terminal only."""

import io
import os
import re
import shutil
import tempfile
import threading
import unittest
from unittest import mock

import helpers
from helpers import DEV_PC, NET_HOME, NET_OFFICE, NODE_LAPTOP, NODE_MINI, NODE_WIN, NOW, entry, inventory, wol


class Terminal(io.StringIO):
    """A stream that says it is a terminal and keeps everything written."""
    waiting = False                               # something was written and not flushed yet

    def isatty(self):
        return True

    def write(self, text):
        self.waiting = True
        return super().write(text)

    def flush(self):
        self.waiting = False
        return super().flush()


def screen(written, columns=80):
    """What is on the terminal after `written`: the sequences wol uses (and no others) are carried out."""
    rows, row, col = [""], 0, 0
    for part in re.split(r"(\x1b\[[0-9]*[A-Za-z]|\r|\n)", written):
        if part == "\n":
            row, col = row + 1, 0
            if row == len(rows):
                rows.append("")
        elif part == "\r":
            col = 0
        elif part == "\x1b[2K":
            rows[row] = ""
        elif part == "\x1b[J":
            rows[row] = rows[row][:col]
            del rows[row + 1:]
        elif re.fullmatch(r"\x1b\[[0-9]+A", part):
            row = max(0, row - int(part[2:-1]))
        elif part.startswith("\x1b"):
            raise AssertionError("a sequence this test does not know: %r" % part)
        else:
            for ch in part:
                if col == columns:                                              # (a long line goes on in the next row)
                    row, col = row + 1, 0
                    if row == len(rows):
                        rows.append("")
                rows[row] = rows[row][:col].ljust(col) + ch + rows[row][col + 1:]
                col += 1
    return "\n".join(rows)


class _Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        patch = mock.patch.dict(os.environ, {"WOL_CONFIG_DIR": self.tmp, "TERM": "xterm"})
        patch.start()
        self.addCleanup(patch.stop)
        fast = mock.patch.object(wol, "SPIN_INTERVAL", 0.005)
        fast.start()
        self.addCleanup(fast.stop)
        with open(os.path.join(self.tmp, "node"), "w") as fh:
            fh.write("laptop\n")
        self.save_first()
        self.report = [("mini", "in sync")]
        self.up, self.inside = {"tcp:192.0.2.10:22"}, {"192.0.2.1"}
        self.events, self.on_sync, self.columns, self.lines = [], None, 200, 24

    def screen(self, written):
        return screen(written, self.columns)

    def save_first(self):
        self.save(entry("net", "home", NET_HOME), entry("net", "office", NET_OFFICE),
                  entry("dev", "pc", DEV_PC), entry("dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:11", check="")),
                  entry("node", "mini", NODE_MINI), entry("node", "laptop", NODE_LAPTOP))

    def save(self, *entries):
        wol.save_inventory_file(wol.inventory_path(), wol.validate_inventory(inventory(*entries), NOW))

    def sync_fn(self):
        self.events.append("sync")
        if self.on_sync:
            self.on_sync()
        return list(self.report)

    def check_fn(self, check):
        self.events.append("check")
        return check in self.up

    def inside_fn(self, net):
        self.events.append("inside")
        return net["gateway_ip"] in self.inside, ""

    def run_cli(self, argv, out=None, terminal=False, env=None):
        out = out if out is not None else (Terminal() if terminal else io.StringIO())
        err = io.StringIO()
        with mock.patch.object(wol, "_windows_vt", lambda stream: True), \
                mock.patch.object(wol.shutil, "get_terminal_size", lambda *a: os.terminal_size((self.columns, self.lines))):
            status = wol.main(list(argv), env=env, stdout=out, stderr=err, sync_fn=self.sync_fn, check_fn=self.check_fn,
                              inside_fn=self.inside_fn, wake_fn=lambda name, inv: (wol.EXIT_OK, ["sent " + name]),
                              sleep_fn=lambda s: None, clock=lambda: 0.0, wait_seconds=0, ask_fn=lambda p: "")
        return status, out.getvalue(), err.getvalue()


HERE = "this node: laptop  macos  no fixed network  accepts requests  not a device  now inside: "


class ThisNodeTest(_Base):
    """The line about the machine the command was typed on."""

    def here(self, me="laptop", inside=()):
        inv = wol.load_inventory_file(wol.inventory_path())
        return wol.format_this_node(inv, me, None if inside is None else lambda net: (net["gateway_ip"] in inside, ""))

    def test_what_the_list_says_about_it_and_where_it_is_now(self):
        self.assertEqual(self.here(), HERE + "none\n")
        self.assertEqual(self.here(inside={"192.0.2.1"}), HERE + "home\n")
        self.assertEqual(self.here(inside={"192.0.2.1", "198.51.100.1"}), HERE + "home, office\n")
        self.assertEqual(self.here(inside=None), HERE + "...\n")                # not looked at yet

    def test_a_node_that_is_also_a_device_or_stays_in_one_network_or_takes_no_requests(self):
        self.assertEqual(self.here("mini"), "this node: mini  macos  network home  accepts requests  not a device  now inside: none\n")
        self.save(entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC),
                  entry("node", "pc", dict(NODE_WIN, accept=False)))
        self.assertEqual(self.here("pc", {"192.0.2.1"}), "this node: pc  windows  network home  accepts no requests  "
                                                         "device 00:00:5e:00:53:10 on home  now inside: home\n")

    def test_a_machine_that_is_not_in_the_list_or_has_no_name(self):
        self.assertEqual(self.here("stranger"), "this node: stranger  not a node in the list  not a device  now inside: none\n")
        self.assertEqual(self.here("pc"), "this node: pc  not a node in the list  device 00:00:5e:00:53:10 on home  "
                                          "now inside: none\n")
        self.assertEqual(self.here(None), "this node: has no name yet\n")
        self.assertEqual(self.here(wol.InventoryError("node name in x: bad \x1b[2J name")),
                         "this node: its name cannot be read (node name in x: bad ?[2J name)\n")

    def test_list_status_and_nodes_end_with_it(self):
        for argv, table in ((["list"], "nas  00:00:5e:00:53:11  home        -\n"
                                       "pc   00:00:5e:00:53:10  home        tcp:192.0.2.10:22\n"),
                            (["status"], "nas  no check\npc   up\n"),
                            (["status", "pc"], "pc  up\n"),
                            (["nodes"], "laptop  -     accept  macos  (this node)\nmini    home  accept  macos  in sync\n")):
            status, out, err = self.run_cli(argv)
            self.assertEqual((status, out, err), (wol.EXIT_OK, table + HERE + "home\n", ""), argv)

    def test_the_exit_status_of_status_is_what_it_was(self):
        self.up = set()
        self.assertEqual(self.run_cli(["status", "pc"])[:2], (wol.EXIT_TIMEOUT, "pc  down\n" + HERE + "home\n"))
        self.assertEqual(self.run_cli(["status", "nas"])[:2], (wol.EXIT_FAIL, "nas  no check\n" + HERE + "home\n"))
        status, out, err = self.run_cli(["status", "ghost"])
        self.assertEqual((status, out), (wol.EXIT_USAGE, ""))
        self.assertIn("'ghost' is not in the inventory", err)

    def test_a_name_file_that_cannot_be_read_does_not_stop_list_or_status(self):
        # (With the sync a real run makes, which reads the name itself, the command ends there as it did before:
        # what this pins is that the line about this node adds no failure of its own, and what the saved view shows.)
        with open(os.path.join(self.tmp, "node"), "w") as fh:
            fh.write("not a name!\n")
        status, out, err = self.run_cli(["list"])
        self.assertEqual(status, wol.EXIT_OK)
        self.assertTrue(out.startswith("nas  00:00:5e:00:53:11"), out)
        self.assertRegex(out.splitlines()[-1], r"^this node: its name cannot be read \(.*node name")
        self.assertEqual(self.run_cli(["status", "pc"])[0], wol.EXIT_OK)
        status, out, err = self.run_cli(["nodes"])                              # (nodes needs the name, as before)
        self.assertEqual((status, out), (wol.EXIT_FAIL, ""))
        self.assertIn("wol: local inventory:", err)
        os.remove(os.path.join(self.tmp, "node"))
        self.assertEqual(self.run_cli(["list"])[1].splitlines()[-1], "this node: has no name yet")

    def test_a_name_that_cannot_be_looked_up_at_all(self):
        with mock.patch.object(wol, "self_name", side_effect=PermissionError("node")):
            status, out, err = self.run_cli(["list"])
        self.assertEqual((status, out.splitlines()[-1]), (wol.EXIT_OK, "this node: its name cannot be read (node)"))

    def test_nothing_is_sent_to_find_out_where_this_node_is(self):
        # wake asks the gateway first (in_network sends it a byte); a list or a status only reads the ARP table.
        asked = []

        def table(ip, runner=None, platform=None):
            asked.append(ip)
            return ({NET_HOME["gateway_mac"]} if ip == NET_HOME["gateway_ip"] else set()), None
        with mock.patch.object(wol, "in_network", helpers._real_in_network), mock.patch.object(wol, "read_arp", table), \
                mock.patch.object(wol, "touch_host", side_effect=AssertionError("a byte was sent to a gateway")):
            self.assertEqual(wol.seen_inside(NET_HOME)[0], True)
            self.assertEqual(wol.seen_inside(NET_OFFICE)[0], False)             # no entry: not inside, and nothing sent
            self.assertEqual(wol.seen_inside(dict(NET_HOME, gateway_mac="00:00:5e:00:53:99"))[0], False)
        self.assertEqual(asked, [NET_HOME["gateway_ip"], NET_OFFICE["gateway_ip"], NET_HOME["gateway_ip"]])
        looked = []
        out = io.StringIO()
        with mock.patch.object(wol, "seen_inside", lambda net: looked.append(net["gateway_ip"]) or (False, "")):
            wol.main(["list"], stdout=out, stderr=io.StringIO(), sync_fn=lambda: [])       # (no stand-in given)
        self.assertEqual(sorted(looked), [NET_HOME["gateway_ip"], NET_OFFICE["gateway_ip"]])
        self.assertTrue(out.getvalue().endswith("now inside: none\n"))

    def test_the_network_is_looked_at_once_per_listed_router_and_only_for_these_three(self):
        self.run_cli(["list"])
        self.assertEqual(self.events, ["sync", "inside", "inside"])
        self.events.clear()
        self.run_cli(["pc"])                                                    # (waking asks in its own way, wake_fn here)
        self.assertNotIn("inside", self.events)


class NotATerminalTest(_Base):
    """A pipe, a file, a one-line ssh command: the synced answer and nothing before it."""

    def test_nothing_but_the_answer_is_written(self):
        for argv in (["list"], ["status"], ["status", "pc"], ["nodes"], ["pc"]):
            seen = []
            out = io.StringIO()
            self.on_sync = lambda: seen.append(out.getvalue())
            status, text, err = self.run_cli(argv, out=out)
            self.assertEqual(seen, [""], argv)                                  # nothing was written before the sync
            self.assertNotIn("\x1b", text)
            self.assertNotIn("\r", text)
            self.assertNotIn("...", text)
            self.assertNotIn("syncing", text)

    def test_the_answer_is_the_synced_list_not_the_saved_one(self):
        newer = [entry("net", "home", NET_HOME), entry("dev", "new", dict(DEV_PC, mac="00:00:5e:00:53:12")),
                 entry("node", "mini", dict(NODE_MINI, accept=False)), entry("node", "laptop", NODE_LAPTOP)]
        for argv, wanted in ((["list"], "new  00:00:5e:00:53:12  home        tcp:192.0.2.10:22\n"),
                             (["status"], "new  up\n"),
                             (["nodes"], "laptop  -     accept  macos  (this node)\nmini    home  -       macos  not accepting\n")):
            self.save_first()                                                   # (the saved list as it was)
            self.on_sync = lambda: self.save(*newer)
            status, text, err = self.run_cli(argv)
            self.assertEqual(text, wanted + HERE + "home\n", argv)

    def test_what_decides(self):
        class Closed(io.StringIO):
            def isatty(self):
                raise ValueError("closed")
        with mock.patch.object(wol, "_windows_vt", lambda stream: True):
            self.assertTrue(wol.can_redraw(Terminal(), {"TERM": "xterm-256color"}))
            self.assertTrue(wol.can_redraw(Terminal(), {}))
            self.assertFalse(wol.can_redraw(Terminal(), {"TERM": "dumb"}))
            self.assertFalse(wol.can_redraw(io.StringIO(), {"TERM": "xterm"}))
            self.assertFalse(wol.can_redraw(Closed(), {"TERM": "xterm"}))
            self.assertFalse(wol.can_redraw(object(), {"TERM": "xterm"}))
        with mock.patch.object(wol, "_windows_vt", lambda stream: False):       # a console that cannot be asked to
            self.assertFalse(wol.can_redraw(Terminal(), {}, "windows"))
            self.assertTrue(wol.can_redraw(Terminal(), {}, "macos"))
        self.assertFalse(wol._windows_vt(Terminal()))                           # (no file behind it: never a console)

    def test_a_terminal_that_is_called_dumb_gets_the_plain_output(self):
        status, text, err = self.run_cli(["list"], terminal=True, env={"TERM": "dumb"})
        self.assertNotIn("\x1b", text)
        self.assertTrue(text.endswith(HERE + "home\n"))


class TerminalTest(_Base):
    """On a terminal: the saved list at once, the waiting line, then the synced answer in its place."""

    def at_sync(self, out):
        seen = []
        self.on_sync = lambda: seen.append(out.getvalue())
        return seen

    def test_list_shows_the_saved_list_before_the_sync_and_the_synced_one_after(self):
        out = Terminal()
        seen = self.at_sync(out)
        newer = [entry("net", "home", NET_HOME), entry("net", "office", NET_OFFICE), entry("dev", "pc", DEV_PC),
                 entry("dev", "new", dict(DEV_PC, mac="00:00:5e:00:53:12", check="")),
                 entry("node", "mini", NODE_MINI), entry("node", "laptop", NODE_LAPTOP)]
        self.on_sync = lambda: (seen.append(out.getvalue()), self.save(*newer))  # the sync brings another list
        status, text, err = self.run_cli(["list"], out=out)
        saved = ("nas  00:00:5e:00:53:11  home        -\n"
                 "pc   00:00:5e:00:53:10  home        tcp:192.0.2.10:22\n" + HERE + "...\n")
        self.assertTrue(seen[0].startswith(saved), seen[0])                     # on the screen before the sync began
        self.assertNotIn("inside", self.events[:self.events.index("sync")])     # (and nothing was looked at for it)
        self.assertEqual((status, err), (wol.EXIT_OK, ""))
        self.assertEqual(self.screen(text), "new  00:00:5e:00:53:12  home        -\n"
                                            "pc   00:00:5e:00:53:10  home        tcp:192.0.2.10:22\n" + HERE + "home\n")
        self.assertIn(wol.SAVED_TEXT, text)                                     # the waiting line was there, and is gone
        self.assertNotIn("syncing", self.screen(text))

    def test_a_saved_list_that_would_not_fit_on_the_terminal_is_not_shown_first(self):
        # Lines that have scrolled away cannot be taken back: the old list would stay above the new one.
        for lines, shown in ((4, False), (5, True)):                            # 3 rows of the saved list and the waiting line
            self.lines = lines
            out = Terminal()
            seen = self.at_sync(out)
            status, text, err = self.run_cli(["list"], out=out)
            self.assertEqual("\n" in seen[0], shown, lines)
            self.assertEqual(wol.SAVED_TEXT in text, shown, lines)
            self.assertEqual(wol.SYNC_TEXT in text, not shown, lines)           # then it is the plain waiting line
            self.assertEqual(self.screen(text), "nas  00:00:5e:00:53:11  home        -\n"
                                                "pc   00:00:5e:00:53:10  home        tcp:192.0.2.10:22\n" + HERE + "home\n")

    def test_one_waiting_line_and_it_is_on_the_screen_when_the_sync_begins(self):
        out = Terminal()
        seen = self.at_sync(out)
        unflushed = []
        self.on_sync = lambda: (seen.append(out.getvalue()), unflushed.append(out.waiting))
        status, text, err = self.run_cli(["list"], out=out)
        self.assertIn(wol.SAVED_TEXT + " |", seen[0])                           # drawn before the waiting began,
        self.assertEqual(unflushed, [False])                                    # and not held back in a buffer
        self.assertNotIn(wol.SYNC_TEXT, text)                                   # not a second line for the same sync

    def test_status_and_nodes_show_dots_for_what_is_not_known_yet(self):
        for argv, saved, final in (
                (["status"], "nas  no check\npc   ...\n", "nas  no check\npc   up\n"),
                (["status", "pc"], "pc  ...\n", "pc  up\n"),
                (["nodes"], "laptop  -     accept  macos  (this node)\nmini    home  accept  macos  ...\n",
                 "laptop  -     accept  macos  (this node)\nmini    home  accept  macos  in sync\n")):
            self.events.clear()
            out = Terminal()
            seen = self.at_sync(out)
            status, text, err = self.run_cli(argv, out=out)
            self.assertTrue(seen[0].startswith(saved + HERE + "...\n"), (argv, seen[0]))
            self.assertEqual(self.events[0], "sync", argv)                      # no check and no look at the network before it
            self.assertEqual((status, self.screen(text)), (wol.EXIT_OK, final + HERE + "home\n"), argv)

    def test_the_waiting_line_says_what_is_waited_for(self):
        out = Terminal()
        marks = {}
        release = threading.Event()

        def slow_check(check):
            marks["at check"] = out.getvalue()
            release.wait(0.2)                                                   # (long enough for the line to be redrawn)
            return True
        seen = self.at_sync(out)
        with mock.patch.object(self, "check_fn", slow_check):
            status, text, err = self.run_cli(["status", "pc"], out=out)
        self.assertRegex(seen[0] + text[len(seen[0]):len(seen[0]) + 200], re.escape(wol.SAVED_TEXT) + r" [|/\\-]")
        self.assertIn(wol.CHECK_TEXT, text[len(marks["at check"]):])
        self.assertEqual(self.screen(text), "pc  up\n" + HERE + "home\n")

    def test_a_long_line_that_wraps_is_taken_back_whole(self):
        self.columns = 30                                                       # every line of the answer takes two rows or more
        out = Terminal()
        out.write("$ wol list\n")                                               # (what was on the screen before)
        status, text, err = self.run_cli(["list"], out=out)
        final = ("nas  00:00:5e:00:53:11  home        -\npc   00:00:5e:00:53:10  home        tcp:192.0.2.10:22\n"
                 + HERE + "home\n")
        self.assertEqual(self.screen(text), screen("$ wol list\n" + final, 30))
        self.assertIn("\x1b[8A", text)                                          # 2 + 2 + 4 rows of the saved list
        for drawn in re.findall(r"\r\x1b\[2K([^\r\x1b\n]*)", text):               # the waiting line never takes a second row
            self.assertLess(len(drawn), 30, drawn)
        self.assertEqual(wol.screen_rows("a" * 80 + "\n" + "b" * 81 + "\n\nc\n", 80), 1 + 2 + 1 + 1)
        self.assertEqual(wol.screen_rows("", 80), 0)
        self.assertEqual(wol.screen_rows("\uac00" * 40 + "\n", 80), 1)          # wide characters take two columns each
        self.assertEqual(wol.screen_rows("\uac00" * 41 + "\n", 80), 2)

    def test_sync_problems_come_after_the_saved_list_is_gone(self):
        self.report = [("mini", "unreachable (ssh exit 255): timed out after 5s")]
        status, text, err = self.run_cli(["nodes"], terminal=True)
        self.assertEqual(err, "sync: mini: unreachable (ssh exit 255): timed out after 5s\n")
        self.assertEqual(self.screen(text), "laptop  -     accept  macos  (this node)\n"   # the answer and nothing else:
                                            "mini    home  accept  macos  failed: unreachable (ssh exit 255): timed out after 5s\n"
                         + HERE + "home\n")                                     # the problem itself goes to standard error

    def test_a_name_that_only_the_synced_list_has_and_one_that_it_no_longer_has(self):
        with_new = [entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC), entry("dev", "new", dict(DEV_PC, check="")),
                    entry("node", "laptop", NODE_LAPTOP)]
        out = Terminal()
        seen = []
        self.on_sync = lambda: (seen.append(out.getvalue()), self.save(*with_new))
        status, text, err = self.run_cli(["status", "new"], out=out)
        self.assertNotIn("\n", seen[0])                                         # nothing to show from the saved list
        self.assertIn(wol.SYNC_TEXT, text)                                      # and the line does not say there is
        self.assertNotIn(wol.SAVED_TEXT, text)
        self.assertEqual((status, self.screen(text)), (wol.EXIT_FAIL, "new  no check\n" + HERE + "home\n"))
        without_pc = [entry("net", "home", NET_HOME), entry("node", "laptop", NODE_LAPTOP)]
        self.save(entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC), entry("node", "laptop", NODE_LAPTOP))
        self.on_sync = lambda: self.save(*without_pc)
        status, text, err = self.run_cli(["status", "pc"], terminal=True)
        self.assertEqual((status, self.screen(text)), (wol.EXIT_USAGE, ""))          # what was shown is gone again
        self.assertIn("'pc' is not in the inventory", err)

    def test_a_saved_list_that_cannot_be_read_is_reported_once(self):
        with open(wol.inventory_path(), "w") as fh:
            fh.write("{not json")
        status, text, err = self.run_cli(["list"], terminal=True)
        self.assertEqual((status, self.screen(text)), (wol.EXIT_FAIL, ""))
        self.assertEqual(err.count("wol: local inventory:"), 1)

    def test_an_interrupt_during_the_sync_leaves_a_clean_screen(self):
        def interrupted():
            raise KeyboardInterrupt
        self.on_sync = interrupted
        out = Terminal()
        with self.assertRaises(KeyboardInterrupt):
            self.run_cli(["list"], out=out)
        self.assertEqual(self.screen(out.getvalue()), "")
        self.assertEqual([t.name for t in threading.enumerate() if t.daemon and "_turn" in repr(getattr(t, "_target", ""))], [])

    def test_the_other_commands_get_the_waiting_line_while_they_sync(self):
        out = Terminal()
        seen = self.at_sync(out)
        self.up = set()
        status, text, err = self.run_cli(["-n", "pc"], out=out)
        self.assertNotIn("\n", seen[0])                                         # nothing but, perhaps, the waiting line
        self.assertIn(wol.SYNC_TEXT, text)
        self.assertEqual((status, self.screen(text)), (wol.EXIT_OK, "sent pc\n"))
        for argv in (["help"], ["--version"], ["setup", "power"]):              # these do not sync: no line
            status, text, err = self.run_cli(argv, terminal=True)
            self.assertNotIn("\x1b", text, argv)


class SpinnerTest(unittest.TestCase):
    def test_it_turns_until_the_block_ends_and_then_the_line_is_empty(self):
        out = Terminal()
        with mock.patch.object(wol, "SPIN_INTERVAL", 0.005):
            with wol.Spinner(out, "waiting") as spinner:
                threading.Event().wait(0.06)
                spinner.say("still waiting")
                threading.Event().wait(0.06)
                thread = spinner._thread
        self.assertFalse(thread.is_alive())
        text = out.getvalue()
        frames = re.findall(r"\r\x1b\[2K(waiting|still waiting) ([|/\\-])", text)
        self.assertGreater(len(frames), 4)
        self.assertEqual([mark for _, mark in frames][:4], ["|", "/", "-", "\\"])
        self.assertEqual({word for word, _ in frames}, {"waiting", "still waiting"})
        self.assertEqual(screen(text), "")

    def test_the_line_is_there_as_soon_as_the_block_begins(self):
        out = Terminal()
        with mock.patch.object(wol, "SPIN_INTERVAL", 60):                       # (the thread would not get to draw)
            with wol.Spinner(out, "waiting"):
                first = out.getvalue()
        self.assertEqual(first, "\r\x1b[2Kwaiting |")
        self.assertEqual(screen(out.getvalue()), "")

    def test_a_stream_that_is_gone_does_not_matter(self):
        class Gone(Terminal):
            def write(self, text):
                raise OSError("gone")
        with wol.Spinner(Gone(), "waiting"):
            pass

    def test_what_the_block_raises_comes_out(self):
        out = Terminal()
        with self.assertRaises(RuntimeError):
            with wol.Spinner(out, "waiting"):
                raise RuntimeError("from the block")
        self.assertEqual(screen(out.getvalue()), "")


if __name__ == "__main__":
    unittest.main()
