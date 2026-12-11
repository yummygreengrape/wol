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
they log out; on Linux `who` lists the sessions at the screen (a graphical one as `seat0`; on Fedora 45 a login at
the screen was listed as `seat0` and `tty2`) and in terminals, and the ssh session the request
itself comes in on is left out (one line of the account wol logs in as, from the address the request comes
from). A locked screen and a switched-away user have not been watched on any of them. Every OS goes down one minute after the
request (Windows `shutdown /t 60`, macOS and Linux `shutdown +1`). Windows closes programs without asking when that minute
is over, so unsaved work is lost (this is what Microsoft documents for `shutdown /t`; a Windows node with someone logged in
at the screen has been shut down this way, after 5 seconds in wol 0.4, with no unsaved work open). The request goes to the machine itself with the wol key. Afterwards wol waits until the
machine's check has stopped answering (twice in a row; wol starts looking only when the minute is over; by
`man shutdown` new logins are refused on a Mac or a Linux node during that minute; neither has been watched on a
real Mac or Linux node) and, for `reboot`, answers again; up to
3 minutes each. A machine whose check did not answer from here before it was asked cannot be
watched, and wol says so instead of waiting. A restart that keeps the machine away for less than two checks in a
row can be missed; wol then says that it does not know whether it restarted. On Windows a person who is only
connected over ssh is not among "who is logged in": `quser` lists the sessions at the screen and over Remote
Desktop. It never does this to the node it runs on (the usual sync of the list at the start of every command
still runs).

No password is asked for or sent for any OS: a request has no body. Since wol 0.5.0 a Mac or a Linux node does it
through a sudo rule that `wol setup power on` puts in place there (see "The sudo rule on macOS and Linux" below). A
Mac or Linux node with an older wol answers that its wol is older, and nothing happens there until this version is
installed on it; a node with this version refuses a request from an older wol that still sends a password, and
runs nothing.

## Who may ask

Shutdown and restart are answered only by
a node on which they were turned on with `wol setup power on`, run as that node's own account (the switch is a file
in that account's home, `~/.config/wol/power`; the wol key cannot set it and it is not part of the shared list).
The switch belongs to the account, not to the machine: the command always shows the file it looked at, and run as
another account (with `sudo`, or as another administrator) it turns that other account's switch on or off, not
this one's. On Windows, where administrator accounts share one key file, a node's key is let in as any of them:
the machine takes the requests through every administrator account that has turned them on.
On every OS that has it turned on, no password is needed: anyone who gets hold of a wol key can turn such a node
off or restart it, one minute after the request.

## The sudo rule on macOS and Linux

On macOS and Linux, `wol setup power on` first puts one file in place, `/etc/sudoers.d/wol-power-<account>`, and
turns the switch on only after `sudo` shows that the rule applies. The file holds one rule for the account that runs
the command, and lets it run exactly two commands as root without a password:

```text
<account> ALL=(root) NOPASSWD: /sbin/shutdown -h +1, /sbin/shutdown -r +1
```

(`/usr/sbin/shutdown` on Linux.) wol shows that line first, then runs `sudo`, which asks for the account's own
password on the terminal (wol does not see it; the account has to be allowed to use `sudo`). Under `sudo` wol writes
the file under a name `sudo` does not read, checks it with `visudo -c -f`, gives it its name, checks the whole
configuration with `visudo -c`, and takes it away again if either check fails. A file of that name that is not
exactly what wol writes is left alone, by `on` and by `off`. `wol setup power off` turns the switch off first and
then takes the file away (through `sudo` again); if it cannot, it says so and how to remove it by hand.
`wol setup power` shows whether the file is there and whether `sudo` lets the account run the two commands now.

When a request comes in, the node runs `sudo -n` with exactly one of the two commands; it reads no password and
keeps nothing. If `sudo` would need a password (the file was removed, changed, or `/etc/sudoers` does not read
`/etc/sudoers.d`), the answer says so and that nothing happened.

What this means: the account can also run those two commands without a password outside wol, from any shell
of that account. On Linux, `wol setup boot on` prints sudo lines of its own (in `/etc/sudoers.d/wol-boot`) that let
the account restart with `systemctl reboot` without a password whatever `wol setup power` says; `wol setup power`
there reminds of it. The rule has been put in place on a real Linux machine (Fedora 45, where `sudo -k -n -l` then listed the
two commands of that rule), but not yet on a real Mac, where it has been put in place with stand-ins for `sudo` and
`visudo` in the tests only (see [Using wol](usage.md#what-has-not-been-run-on-real-machines)). An account whose name sudoers would
read as more than that one account (`ALL`, a name of capital letters, digits and `_` only, which sudoers takes as an
alias, or a name with a dot) gets no rule, and the switch stays off.

## The programs a node runs

The programs a node runs to answer who is logged in and to shut down or restart (`who`, on macOS and Linux also
`/usr/bin/sudo` with `shutdown`, on Windows `quser.exe` and `shutdown.exe`) are started by their absolute path with an
environment the node makes itself, never through a shell. (Waking still looks up the gateway with `arp` or `ip` found through `PATH`, as before;
with sshd's defaults a session cannot set `PATH`.) A Windows edition
without `quser.exe`, or one that does not answer in English, cannot say that nobody is logged in; wol treats that
as "cannot tell".
