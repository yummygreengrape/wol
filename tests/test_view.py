"""`wol list`, `wol nodes` and `wol status` mark the machine the command was
typed on, and on a terminal they show what the saved list says at once, a
line that says what is being waited for, and then the synced answer in its
place. Anywhere else the output is the synced answer alone. What the sync
could not do is their last line, below the answer. The other commands get
the waiting line while they sync, on a terminal only."""

import io
import os
import re
import shutil
import tempfile
import threading
import unittest
from unittest import mock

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


# What the three commands say for the list every test starts with, on the node "laptop" (a node, not a device).
LIST = ("nas     00:00:5e:00:53:11  home        -\n"
        "pc      00:00:5e:00:53:10  home        tcp:192.0.2.10:22\n"
        "laptop  -                  -           (this node)\n")
STATUS = "nas     no check\npc      up\nlaptop  (this node)\n"
NODES = "laptop  -     accept  macos  (this node)\nmini    home  accept  macos  in sync\n"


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
        self.name_file("laptop")
        self.save_first()
        self.report = [("mini", "in sync")]
        self.up = {"tcp:192.0.2.10:22"}
        self.events, self.on_sync, self.columns, self.lines = [], None, 200, 24

    def screen(self, written):
        return screen(written, self.columns)

    def name_file(self, text):
        with open(os.path.join(self.tmp, "node"), "w") as fh:
            fh.write(text + "\n")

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

    def run_cli(self, argv, out=None, terminal=False, env=None, err=None, one_stream=False):
        """(one_stream: standard error is the same stream, as on a screen: then the order of the lines shows)"""
        out = out if out is not None else (Terminal() if terminal else io.StringIO())
        err = out if one_stream else err if err is not None else io.StringIO()
        with mock.patch.object(wol, "_windows_vt", lambda stream: True), \
                mock.patch.object(wol.shutil, "get_terminal_size", lambda *a: os.terminal_size((self.columns, self.lines))):
            status = wol.main(list(argv), env=env, stdout=out, stderr=err, sync_fn=self.sync_fn, check_fn=self.check_fn,
                              wake_fn=lambda name, inv: (wol.EXIT_OK, ["sent " + name]),
                              sleep_fn=lambda s: None, clock=lambda: 0.0, wait_seconds=0, ask_fn=lambda p: "")
        return status, out.getvalue(), err.getvalue()


class ThisNodeTest(_Base):
    """The machine the command was typed on is marked; where it is not a device it has a row of its own, in the
    same columns as the devices."""

    def inv(self):
        return wol.load_inventory_file(wol.inventory_path())

    def test_a_node_that_is_not_a_device_gets_a_row_after_the_devices(self):
        for argv, wanted in ((["list"], LIST), (["status"], STATUS), (["nodes"], NODES)):
            status, out, err = self.run_cli(argv)
            self.assertEqual((status, out, err), (wol.EXIT_OK, wanted, ""), argv)

    def test_a_node_that_is_also_a_device_is_marked_in_its_own_row(self):
        self.save(entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC),
                  entry("dev", "nas", dict(DEV_PC, mac="00:00:5e:00:53:11", check="")),
                  entry("node", "pc", NODE_WIN), entry("node", "nas", dict(NODE_MINI, ssh="user@192.0.2.5")))
        self.name_file("pc")
        self.assertEqual(self.run_cli(["list"])[1], "nas  00:00:5e:00:53:11  home        -\n"
                                                    "pc   00:00:5e:00:53:10  home        tcp:192.0.2.10:22  (this node)\n")
        self.assertEqual(self.run_cli(["status"])[1], "nas  no check\npc   up  (this node)\n")
        self.name_file("nas")                                                   # (a device without a check)
        self.assertEqual(self.run_cli(["list"])[1], "nas  00:00:5e:00:53:11  home        -  (this node)\n"
                                                    "pc   00:00:5e:00:53:10  home        tcp:192.0.2.10:22\n")
        self.assertEqual(self.run_cli(["status"])[1], "nas  no check  (this node)\npc   up\n")

    def test_the_row_says_the_network_the_list_has_for_the_node(self):
        self.assertEqual(wol.format_device_list(self.inv(), "mini").splitlines()[-1],
                         "mini  -                  home        (this node)")
        self.assertEqual(wol.format_device_list(self.inv(), "stranger").splitlines()[-1],      # not in the list at all
                         "stranger  -                  -           (this node)")

    def test_one_device_is_asked_about_and_nothing_else_is_shown(self):
        self.assertEqual(self.run_cli(["status", "pc"])[:2], (wol.EXIT_OK, "pc  up\n"))
        self.save(entry("net", "home", NET_HOME), entry("dev", "laptop", DEV_PC), entry("node", "laptop", NODE_LAPTOP))
        self.assertEqual(self.run_cli(["status", "laptop"])[:2], (wol.EXIT_OK, "laptop  up  (this node)\n"))

    def test_the_exit_status_of_status_is_what_it_was(self):
        self.up = set()
        self.assertEqual(self.run_cli(["status", "pc"])[:2], (wol.EXIT_TIMEOUT, "pc  down\n"))
        self.assertEqual(self.run_cli(["status", "nas"])[:2], (wol.EXIT_FAIL, "nas  no check\n"))
        status, out, err = self.run_cli(["status", "ghost"])
        self.assertEqual((status, out), (wol.EXIT_USAGE, ""))
        self.assertIn("'ghost' is not in the inventory", err)
        status, out, err = self.run_cli(["status", "laptop"])                   # this node, but not a device
        self.assertEqual((status, out), (wol.EXIT_USAGE, ""))

    def test_a_name_that_is_a_node_and_not_a_device_is_not_called_missing(self):
        # (wol list shows this node in a row of its own: "not in the inventory (wol list)" would contradict it.)
        this = "wol: 'laptop' is this node, not a device (wol list)\n"         # (where it is shown, also when the list of
        other = "wol: 'mini' is a node, not a device (wol nodes)\n"             # nodes does not have it: "stranger" below)
        for argv in (["status", "laptop"], ["laptop"], ["-n", "laptop"]):
            self.assertEqual(self.run_cli(argv), (wol.EXIT_USAGE, "", this), argv)
        for argv in (["status", "mini"], ["mini"]):
            self.assertEqual(self.run_cli(argv), (wol.EXIT_USAGE, "", other), argv)
        for argv in (["status", "ghost"], ["ghost"]):                           # in the list as nothing at all
            self.assertEqual(self.run_cli(argv), (wol.EXIT_USAGE, "", "wol: 'ghost' is not in the inventory (wol list)\n"))
        self.name_file("stranger")                                              # this node, and the list does not have it
        for argv in (["status", "stranger"], ["stranger"]):
            self.assertEqual(self.run_cli(argv)[2], this.replace("laptop", "stranger"), argv)
        self.assertEqual(self.run_cli(["status", "laptop"])[2], other.replace("mini", "laptop"))
        self.name_file("not a name!")                                           # no name: what the list says is enough
        for argv in (["status", "laptop"], ["laptop"]):
            self.assertEqual(self.run_cli(argv), (wol.EXIT_USAGE, "", other.replace("mini", "laptop")), argv)
        self.report = [("mini", "no answer within 4.8s")]                       # and the list may be stale, as before
        self.assertEqual(self.run_cli(["status", "laptop"])[2],
                         other.replace("mini", "laptop")[:-1] + "; the list may be out of date (sync failed: mini)\n"
                         "sync: mini: no answer within 4.8s\n")

    def test_without_a_name_nothing_is_marked_and_nothing_fails(self):
        # (With the sync a real run makes, which reads the name itself, a name file that cannot be read ends the
        # command there as it did before: what this pins is that marking this node adds no failure of its own.)
        plain_list = ("nas  00:00:5e:00:53:11  home        -\n"
                      "pc   00:00:5e:00:53:10  home        tcp:192.0.2.10:22\n")
        self.name_file("not a name!")
        self.assertEqual(self.run_cli(["list"])[:2], (wol.EXIT_OK, plain_list))
        with open(os.path.join(self.tmp, "node"), "wb") as fh:                  # (not text at all)
            fh.write(b"\xff\xfe laptop\n")
        self.assertEqual(self.run_cli(["list"])[:2], (wol.EXIT_OK, plain_list))
        self.name_file("not a name!")
        self.assertEqual(self.run_cli(["status"])[:2], (wol.EXIT_OK, "nas  no check\npc   up\n"))
        status, out, err = self.run_cli(["nodes"])                              # (nodes needs the name, as before)
        self.assertEqual((status, out), (wol.EXIT_FAIL, ""))
        self.assertIn("wol: local inventory:", err)
        os.remove(os.path.join(self.tmp, "node"))
        self.assertEqual(self.run_cli(["list"])[:2], (wol.EXIT_OK, plain_list))
        with mock.patch.object(wol, "self_name", side_effect=PermissionError("node")):
            self.assertEqual(self.run_cli(["list"])[:2], (wol.EXIT_OK, plain_list))

    def test_no_devices(self):
        self.save(entry("net", "home", NET_HOME), entry("node", "laptop", NODE_LAPTOP))
        self.assertEqual(self.run_cli(["list"])[1], "(no devices)\nlaptop  -                  -           (this node)\n")
        self.assertEqual(self.run_cli(["status"])[1], "laptop  (this node)\n")
        os.remove(os.path.join(self.tmp, "node"))
        self.assertEqual(self.run_cli(["list"])[1], "(no devices)\n")
        self.assertEqual(self.run_cli(["status"])[1], "")

    def test_nothing_about_the_network_is_asked_for_it(self):
        with mock.patch.object(wol, "touch_host", side_effect=AssertionError("a byte was sent")), \
                mock.patch.object(wol, "read_arp", side_effect=AssertionError("arp was run")):
            for argv in (["list"], ["status"], ["nodes"]):
                self.assertEqual(self.run_cli(argv)[0], wol.EXIT_OK)
        self.assertEqual(self.events.count("sync"), 3)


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
        for argv, wanted in ((["list"], "new     00:00:5e:00:53:12  home        tcp:192.0.2.10:22\n"
                                        "laptop  -                  -           (this node)\n"),
                             (["status"], "new     up\nlaptop  (this node)\n"),
                             (["nodes"], "laptop  -     accept  macos  (this node)\nmini    home  -       macos  not accepting\n")):
            self.save_first()                                                   # (the saved list as it was)
            self.on_sync = lambda: self.save(*newer)
            status, text, err = self.run_cli(argv)
            self.assertEqual(text, wanted, argv)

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
        self.assertEqual(text, LIST)


class TerminalTest(_Base):
    """On a terminal: the saved list at once, the waiting line, then the synced answer in its place."""

    def at_sync(self, out):
        seen = []
        self.on_sync = lambda: seen.append(out.getvalue())
        return seen

    def test_list_shows_the_saved_list_before_the_sync_and_the_synced_one_after(self):
        out = Terminal()
        seen = []
        newer = [entry("net", "home", NET_HOME), entry("net", "office", NET_OFFICE), entry("dev", "pc", DEV_PC),
                 entry("dev", "new", dict(DEV_PC, mac="00:00:5e:00:53:12", check="")),
                 entry("node", "mini", NODE_MINI), entry("node", "laptop", NODE_LAPTOP)]
        self.on_sync = lambda: (seen.append(out.getvalue()), self.save(*newer))  # the sync brings another list
        status, text, err = self.run_cli(["list"], out=out)
        self.assertTrue(seen[0].startswith(LIST), seen[0])                      # on the screen before the sync began
        self.assertEqual((status, err), (wol.EXIT_OK, ""))
        self.assertEqual(self.screen(text), "new     00:00:5e:00:53:12  home        -\n"
                                            "pc      00:00:5e:00:53:10  home        tcp:192.0.2.10:22\n"
                                            "laptop  -                  -           (this node)\n")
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
            self.assertEqual(self.screen(text), LIST)

    def test_one_waiting_line_and_it_is_on_the_screen_when_the_sync_begins(self):
        out = Terminal()
        seen, unflushed = [], []
        self.on_sync = lambda: (seen.append(out.getvalue()), unflushed.append(out.waiting))
        status, text, err = self.run_cli(["list"], out=out)
        self.assertIn(wol.SAVED_TEXT + " |", seen[0])                           # drawn before the waiting began,
        self.assertEqual(unflushed, [False])                                    # and not held back in a buffer
        self.assertNotIn(wol.SYNC_TEXT, text)                                   # not a second line for the same sync

    def test_status_and_nodes_show_dots_for_what_is_not_known_yet(self):
        for argv, saved, final in (
                (["status"], "nas     no check\npc      ...\nlaptop  (this node)\n", STATUS),
                (["status", "pc"], "pc  ...\n", "pc  up\n"),
                (["nodes"], "laptop  -     accept  macos  (this node)\nmini    home  accept  macos  ...\n", NODES)):
            self.events.clear()
            out = Terminal()
            seen = self.at_sync(out)
            status, text, err = self.run_cli(argv, out=out)
            self.assertTrue(seen[0].startswith(saved), (argv, seen[0]))
            self.assertEqual(self.events[0], "sync", argv)                      # nothing was looked at before it
            self.assertEqual((status, self.screen(text)), (wol.EXIT_OK, final), argv)

    def test_the_mark_is_there_before_the_device_was_looked_at(self):
        self.save(entry("net", "home", NET_HOME), entry("dev", "laptop", DEV_PC), entry("dev", "nas", dict(DEV_PC, check="")),
                  entry("node", "laptop", NODE_LAPTOP))
        for argv, saved, final in ((["status"], "laptop  ...  (this node)\nnas     no check\n",
                                    "laptop  up  (this node)\nnas     no check\n"),
                                   (["status", "laptop"], "laptop  ...  (this node)\n", "laptop  up  (this node)\n")):
            out = Terminal()
            seen = self.at_sync(out)
            status, text, err = self.run_cli(argv, out=out)
            self.assertTrue(seen[0].startswith(saved), (argv, seen[0]))
            self.assertEqual(self.screen(text), final, argv)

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
        self.assertRegex(seen[0], re.escape(wol.SAVED_TEXT) + r" [|/\\-]")
        self.assertIn(wol.CHECK_TEXT, text[len(marks["at check"]):])
        self.assertEqual(self.screen(text), "pc  up\n")

    def test_a_long_line_that_wraps_is_taken_back_whole(self):
        self.columns = 30                                                       # every line of the answer takes two rows
        out = Terminal()
        out.write("$ wol list\n")                                               # (what was on the screen before)
        status, text, err = self.run_cli(["list"], out=out)
        self.assertEqual(self.screen(text), screen("$ wol list\n" + LIST, 30))
        self.assertIn("\x1b[6A", text)                                          # 2 + 2 + 2 rows of the saved list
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
                                            "mini    home  accept  macos  failed: unreachable (ssh exit 255): timed out after 5s\n")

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
        self.assertEqual((status, self.screen(text)), (wol.EXIT_FAIL, "new  no check\n"))
        without_pc = [entry("net", "home", NET_HOME), entry("node", "laptop", NODE_LAPTOP)]
        self.save(entry("net", "home", NET_HOME), entry("dev", "pc", DEV_PC), entry("node", "laptop", NODE_LAPTOP))
        self.on_sync = lambda: self.save(*without_pc)
        status, text, err = self.run_cli(["status", "pc"], terminal=True)
        self.assertEqual((status, self.screen(text)), (wol.EXIT_USAGE, ""))     # what was shown is gone again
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
        self.assertNotIn("\n", seen[0])                                         # nothing but the waiting line
        self.assertIn(wol.SYNC_TEXT, text)
        self.assertEqual((status, self.screen(text)), (wol.EXIT_OK, "sent pc\n"))
        for argv in (["help"], ["--version"], ["setup", "power"]):              # these do not sync: no line
            with mock.patch.object(wol, "sudo_rules", lambda: None):            # (setup power asks sudo on macOS, Linux)
                status, text, err = self.run_cli(argv, terminal=True)
            self.assertNotIn("\x1b", text, argv)


class SyncLineTest(_Base):
    """What the sync could not do is the last line of list, nodes and status: below the answer, where the waiting
    line was, so that the answer stays where the saved list stood."""
    FAILED = "unreachable (ssh exit 255): timed out after 5s"
    LINE = "sync: mini: " + FAILED + "\n"
    ANSWERS = ((["list"], LIST), (["status"], STATUS), (["status", "pc"], "pc  up\n"),
               (["nodes"], NODES.replace("in sync", "failed: " + FAILED)))

    def setUp(self):
        super().setUp()
        self.report = [("mini", self.FAILED)]

    def test_it_is_below_the_answer_where_the_output_is_not_a_terminal(self):
        for argv, answer in self.ANSWERS:
            self.assertEqual(self.run_cli(argv), (wol.EXIT_OK, answer, self.LINE), argv)        # what goes where
            self.assertEqual(self.run_cli(argv, one_stream=True)[1], answer + self.LINE, argv)  # and in which order

    def test_it_is_below_the_answer_on_a_terminal(self):
        for argv, answer in self.ANSWERS:
            status, text, _ = self.run_cli(argv, terminal=True, one_stream=True)
            self.assertEqual((status, self.screen(text)), (wol.EXIT_OK, answer + self.LINE), argv)

    def test_the_answer_has_left_standard_output_before_the_line_is_written(self):
        class Err(io.StringIO):                   # (two streams to one screen: what is not flushed would come after)
            def write(err, text):
                held.append(out.waiting)
                return super().write(text)
        for argv, _ in self.ANSWERS:
            out, held = Terminal(), []
            self.run_cli(argv, out=out, err=Err())
            self.assertEqual(held, [False], argv)

    def test_it_is_written_although_nobody_reads_the_answer_any_more(self):
        class Closed(io.StringIO):
            def flush(self):
                raise BrokenPipeError(32, "Broken pipe")
        for argv, answer in self.ANSWERS:
            self.assertEqual(self.run_cli(argv, out=Closed()), (wol.EXIT_OK, answer, self.LINE), argv)

    def test_it_is_below_what_is_said_about_a_name_that_is_not_there(self):
        said = "wol: 'ghost' is not in the inventory (wol list); the list may be out of date (sync failed: mini)\n"
        for terminal in (False, True):
            status, text, _ = self.run_cli(["status", "ghost"], terminal=terminal, one_stream=True)
            self.assertEqual((status, self.screen(text)), (wol.EXIT_USAGE, said + self.LINE), terminal)

    def test_it_is_still_said_when_the_list_cannot_be_read_after_the_sync(self):
        def broken():
            with open(wol.inventory_path(), "w") as fh:
                fh.write("{not json")

        def a_folder():
            os.remove(wol.inventory_path())
            os.mkdir(wol.inventory_path())
        for breaks, argv, said in ((broken, ["list"], "wol: local inventory: "), (broken, ["status", "pc"], "wol: local inventory: "),
                                   (lambda: self.name_file("not a name!"), ["nodes"], "wol: local inventory: "),
                                   (a_folder, ["status"], "wol: local configuration: ")):
            for terminal in (False, True):
                shutil.rmtree(wol.inventory_path(), True)
                self.name_file("laptop")
                self.save_first()
                self.on_sync = breaks
                status, text, _ = self.run_cli(argv, terminal=terminal, one_stream=True)
                lines = self.screen(text).splitlines(True)
                self.assertEqual(status, wol.EXIT_FAIL, (argv, terminal))
                self.assertEqual(len(lines), 2, (argv, terminal, lines))        # the saved list is gone; two lines are left:
                self.assertTrue(lines[0].startswith(said), (argv, terminal, lines))             # what went wrong,
                self.assertEqual(lines[1], self.LINE, (argv, terminal))                         # and what the sync said

    def test_a_sync_that_did_not_end_has_no_line(self):
        def fails():
            raise wol.InventoryError("the list cannot be written")
        self.on_sync = fails
        for terminal in (False, True):
            status, text, _ = self.run_cli(["list"], terminal=terminal, one_stream=True)
            self.assertEqual((status, self.screen(text)), (wol.EXIT_FAIL, "wol: local inventory: the list cannot be written\n"))

    def test_the_commands_that_act_say_it_before_they_act(self):
        self.up = set()
        for terminal in (False, True):
            status, text, _ = self.run_cli(["-n", "pc"], terminal=terminal, one_stream=True)
            self.assertEqual((status, self.screen(text)), (wol.EXIT_OK, self.LINE + "sent pc\n"), terminal)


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
