# Shutdown and restart

Back to the [README](../README.md).

`wol shutdown` and `wol reboot` work on a machine on which they were turned on: on that machine, once,
`wol setup power on` (off until then; `wol setup power off` turns it off again, `wol setup power` says which it
is). They first ask the machine who is logged in there and show it; without that answer nothing goes on, and a
machine that has them turned off is not asked anything further. Then `Shutdown <name>? [Y/n]` (`Reboot` for a restart; an empty answer
is yes, anything but `y`/`yes` cancels). If anyone at all is listed there, the machine's name has to be typed as
well (anything else cancels): every session the machine lists counts, and sessions wol could not read count too.
Locking the screen does not end a session, so a locked session still counts: on Windows `quser` lists the screen
and Remote Desktop sessions, and a session it lists without a session name counts as disconnected; on macOS `who` lists the user logged in at the screen as `console` until
they log out. A locked screen and a switched-away user have not been watched on either. Windows closes programs without asking after the 5
seconds it waits, so unsaved work is lost (this is what Microsoft documents for `shutdown /t`; a Windows node with someone logged in
at the screen has been shut down this way, with no unsaved work open). The request goes to the machine itself with the wol key. Afterwards wol waits until the
machine's check has stopped answering (twice in a row, not before the 5 seconds are over; a Mac is asked to go
down a minute later, `shutdown +1`, and wol starts looking only then; by `man shutdown` new logins are refused
on the Mac during that minute; neither has been watched on a real Mac) and, for `reboot`, answers again; up to
3 minutes each. A machine whose check did not answer from here before it was asked cannot be
watched, and wol says so instead of waiting. A restart that keeps the machine away for less than two checks in a
row can be missed; wol then says that it does not know whether it restarted. On Windows a person who is only
connected over ssh is not among "who is logged in": `quser` lists the sessions at the screen and over Remote
Desktop. It never does this to the node it runs on, and a Linux node is not asked who is logged in, to shut down
or to restart in this version (the usual sync of the list at the start of every command still runs).

A Mac does it only with the password of the account the wol key logs in as there, which has to be an
administrator. wol asks for it last, after `[Y/n]` and the name, without showing what is typed, and sends it,
as the body of the one request, to the address the list has for that Mac; an empty answer cancels. That address
comes from the shared list, and every node that has a registered wol key can change the list. Someone who has
taken over one of the nodes could therefore point a Mac's entry at that node and receive the password typed for
the Mac (the stolen wol key alone is not enough: the address would have to be a host whose key this node already
knows). Weigh that before turning shutdown and restart on for a Mac. Looking at the entry beforehand does not
settle it: the list is synced again at the start of every command, and the question for the password names the
account, not the address. Where it cannot be typed without being
shown (no terminal, for instance a one-line ssh command), nothing is sent. A password the Mac does not accept is counted there and the Mac then takes
no further attempt for a while (30 seconds at first, twice as long each time, see "Password attempts" below);
wol shows what the Mac answered, and does not ask or send again in the same run. It cannot say that the password
was wrong: `sudo` on the Mac ends the same way when it could not run the command, for instance because the account
is not an administrator. Whether the Mac is in such a wait is known only from its answer, that is, after the
password was typed; it is then not tried.

## Who may ask

Shutdown and restart are answered only by
a node on which they were turned on with `wol setup power on`, run as that node's own account (the switch is a file
in that account's home, `~/.config/wol/power`; the wol key cannot set it and it is not part of the shared list).
The switch belongs to the account, not to the machine: the command always shows the file it looked at, and run as
another account (with `sudo`, or as another administrator) it turns that other account's switch on or off, not
this one's. On Windows, where administrator accounts share one key file, a node's key is let in as any of them:
the machine takes the requests through every administrator account that has turned them on.
Of those, a Windows node does it without a password: anyone who gets hold of a wol key can turn off a Windows node
that has it turned on. A macOS node needs the password of the account the key is registered for, which has to be
an administrator: it is the one-line body of the request (at most 1023 bytes), wol hands it to `sudo` on standard
input (it is never in a command line, the environment, a file or an answer), and asks for the shutdown or restart
one minute ahead (`shutdown -h +1` / `-r +1`). If `sudo` there is set up to ask that account for no password
(`NOPASSWD`), any body of one line does it: the wol key alone is then enough, as on Windows. A Linux node refuses
in this version. The macOS part has been run with a stand-in for `sudo` only: it has not shut down or restarted a
real Mac yet.

## Password attempts

On a macOS node password attempts are limited. Every attempt is written down before `sudo` is called
(`~/.config/wol/power-lock.json`: a count and a time; next to it stays an empty `power-lock.json.lock`, which only
keeps two requests from writing at once). After the n-th attempt in a row that was not accepted, the
node refuses every shutdown and restart request, the right password included, for 30 seconds, then 1, 2, 4, ...
minutes, and an hour from the 8th on; after the 100th it refuses until someone removes that file on the node. An
accepted password removes the record. An attempt counts as not accepted whenever `sudo` did not end with 0: a
wrong password, an account that may not use `sudo`, a `sudo` that had not ended after 10 seconds or could not be
started. A record that wol cannot read as its own is not taken as "no attempts": the node refuses until the file
is removed. If the answer is that the record "cannot be written" and "nothing was tried", look at the folder and
at the `power-lock.json.lock` file as well: wol has to be able to open that file, and nothing else may be in its
place. All of this concerns only macOS nodes that have shutdown and restart turned on and only requests made with a wol key; someone
at the Mac or logged in with a normal key is not held back by it, and what macOS itself does after wrong passwords
is not looked at. The other side of it: a holder of a wol key who sends wrong passwords on purpose keeps the node
from being shut down or restarted through wol for as long as they go on (after 100 of them, until the file is
removed). Waking, the list and the question who is logged in are not affected.

## The programs a node runs

The programs a node runs to answer who is logged in and to shut down or restart (`who`, on macOS also `/usr/bin/sudo`
and `/sbin/shutdown`, on Windows `quser.exe` and `shutdown.exe`) are started by their absolute path with an
environment the node makes itself, never through a shell. (Waking still looks up the gateway with `arp` or `ip` found through `PATH`, as before;
with sshd's defaults a session cannot set `PATH`.) A Windows edition
without `quser.exe`, or one that does not answer in English, cannot say that nobody is logged in; wol treats that
as "cannot tell".
