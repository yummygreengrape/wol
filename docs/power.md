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
machine's check has stopped answering (twice in a row; wol starts looking only when the minute is over; a Mac or a
Linux node refuses new logins as soon as the shutdown is scheduled, seen on Fedora 45 as `System is going down.
Unprivileged users are not permitted to log in anymore`) and, for `reboot`, answers again; up to
3 minutes each. A machine whose check did not answer from here before it was asked cannot be
watched, and wol says so instead of waiting. A restart that keeps the machine away for less than two checks in a
row can be missed; wol then says that it does not know whether it restarted. On Windows a person who is only
connected over ssh is not among "who is logged in": `quser` lists the sessions at the screen and over Remote
Desktop. It never does this to the node it runs on (the usual sync of the list at the start of every command
still runs).

## Within the minute: at once, or cancel

Run at a terminal, wol counts that minute down after the machine has answered: press Enter to have it done at once,
or Ctrl-C to cancel it. It does this even for a machine it cannot watch going down. Without a terminal (a script, a
one-line ssh command) nothing is shown and only a machine that can be watched is waited for, as before; a Ctrl-C
(SIGINT) within that wait still cancels. Once the minute is over, Ctrl-C only stops the waiting.

Enter and Ctrl-C go to the node on the ssh connection that asked for the shutdown, which stays open for that minute
(the request ends with ` hold`; the node reads one line, `now` or `cancel`, after its answer). A new connection would
not get through to a Mac or a Linux node: by `man shutdown` both create a nologin file at once for a shutdown less
than five minutes away, and their sshd refuses every account but root while it is there (`pam_nologin`). If that
connection is lost, the shutdown goes on as scheduled; a cancel is then tried on a new connection, which only a
Windows node takes. A node with a wol from before 0.6 gets the request without ` hold`.

`wol cancel <name>` cancels what is scheduled on a node, on a new connection, without asking anything (a device
named `cancel` is woken with `wol wake cancel`). Within that minute only a Windows node takes it; on a Mac or a Linux
node it is refused at the login, so cancel there with Ctrl-C in the terminal that asked. It ends with 0 when it
cancelled or nothing was scheduled, 3 when the node refused or could not be reached.

What the node runs: Enter asks it for the same thing at once, which it does only while a shutdown or restart is
scheduled there (Windows `shutdown /a`, then `shutdown /s` or `/r` with `/t 0`; macOS and Linux `shutdown -h now` or
`-r now`, when `pgrep -x shutdown` finds the waiting `shutdown` on a Mac or `/run/systemd/shutdown/scheduled` is
there on Linux; a Linux node refuses when that file names the other kind, and takes it when it names none or one
wol does not know). Otherwise it does nothing and says so: Enter cannot
turn a node off without its minute. A cancel runs Windows `shutdown /a`, macOS `pkill -x shutdown` (`man shutdown`:
a scheduled shutdown is cancelled by ending its process), Linux `shutdown -c`. None of these can tell who scheduled
the shutdown, so a cancel stops whatever shutdown or restart is scheduled there, also one that someone scheduled by
hand. A node may go down before it answers "at once"; wol does not count a missing answer as a failure and goes on
watching.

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
the command, and lets it run exactly five commands as root without a password:

```text
<account> ALL=(root) NOPASSWD: /sbin/shutdown -h +1, /sbin/shutdown -r +1, /sbin/shutdown -h now, /sbin/shutdown -r now, /usr/bin/pkill -x shutdown
```

(On Linux `/usr/sbin/shutdown`, and `/usr/sbin/shutdown -c` in place of the `pkill`.) wol shows that line first, then runs `sudo`, which asks for the account's own
password on the terminal (wol does not see it; the account has to be allowed to use `sudo`). Under `sudo` wol writes
the file under a name `sudo` does not read, checks it with `visudo -c -f`, gives it its name, checks the whole
configuration with `visudo -c`, and takes it away again if either check fails. A file of that name that is not
exactly what wol writes is left alone, by `on` and by `off`, with one exception: the file of wol 0.5, which held
only the first two commands, is replaced by `on` (`sudo` asks for the password again; if the new file is not
accepted, the old one is put back) and removed by `off`. Until that is done on a node, shutdown and restart work
there as before, but "at once" and cancel are refused (`no-sudo-rule`), and `wol setup power` says so. `wol setup power off` turns the switch off first and
then takes the file away (through `sudo` again); if it cannot, it says so and how to remove it by hand.
`wol setup power` shows whether the file is there and whether `sudo` lets the account run the commands now.

When a request comes in, the node runs `sudo -n` with exactly one of the commands; it reads no password and
keeps nothing. If `sudo` would need a password (the file was removed, changed, or `/etc/sudoers` does not read
`/etc/sudoers.d`), the answer says so and that nothing happened.

What this means: the account can also run those commands without a password outside wol, from any shell
of that account, including shutting the machine down at once (wol itself does that only while one is scheduled). On
Linux, `wol setup boot on` prints sudo lines of its own (in `/etc/sudoers.d/wol-boot`) that let the account restart
with `systemctl reboot` and `shutdown -r +1`, and cancel with `shutdown -c`, without a password whatever
`wol setup power` says; `wol setup power` there reminds of it. The rule of wol 0.5 has been put in place on a real
Linux machine (Fedora 45, where `sudo -k -n -l` then listed the two commands of that rule), and there `wol setup
power on` of 0.6 replaced it with the five-command rule (listed by `sudo -k -n -l` as well); neither on a real Mac,
where it has been put in place with stand-ins for `sudo` and
`visudo` in the tests only (see [Using wol](usage.md#what-has-not-been-run-on-real-machines)). An account whose name sudoers would
read as more than that one account (`ALL`, a name of capital letters, digits and `_` only, which sudoers takes as an
alias, or a name with a dot) gets no rule, and the switch stays off.

## The programs a node runs

The programs a node runs to answer who is logged in and to shut down, restart or cancel (`who`, on macOS and Linux
also `/usr/bin/sudo` with `shutdown`, on macOS `/usr/bin/pgrep` and `/usr/bin/pkill`, on Windows `quser.exe` and
`shutdown.exe`) are started by their absolute path with an
environment the node makes itself, never through a shell. (Waking still looks up the gateway with `arp` or `ip` found through `PATH`, as before;
with sshd's defaults a session cannot set `PATH`.) A Windows edition
without `quser.exe`, or one that does not answer in English, cannot say that nobody is logged in; wol treats that
as "cannot tell".

## 한국어 요약

`wol shutdown`·`wol reboot` 은 그 노드에서 `wol setup power on` 으로 켠 경우에만 받아요. 보내는 쪽은 먼저 로그인한 사람을
보여 주고 확인을 받은 뒤 요청하고, 노드는 1분 뒤에 꺼지거나 재시작해요.

- **확인은 `[Y/n]` 다음, 누가 로그인해 있으면 기기 이름 입력입니다.** 잠긴 화면도 로그인으로 세고, 읽지 못한 세션도 세요.
  Windows 는 1분이 지나면 프로그램을 묻지 않고 닫아서 저장하지 않은 작업이 사라져요.
- **1분 안에는 Enter 로 바로 실행하고 Ctrl-C 로 취소합니다.** 터미널에서 실행했을 때만 남은 초를 보여 줘요. 노드는
  예약이 걸려 있을 때만 "바로" 를 받아서, Enter 로 1분 없이 끄는 길은 없어요.
- **Enter·Ctrl-C 는 요청한 ssh 연결로 보냅니다.** Mac·Linux 는 종료가 예약되는 순간 새 로그인을 막아서(nologin), 요청한
  연결을 1분 동안 열어 두고 그 연결로 `now`·`cancel` 을 보내요. 그래서 `wol cancel <이름>` 은 1분 안에 Windows 노드만
  받고, Mac·Linux 는 요청한 터미널의 Ctrl-C 로만 취소돼요.
- **취소는 누가 건 예약인지 가리지 못합니다.** Windows `shutdown /a`, macOS `pkill -x shutdown`, Linux `shutdown -c` 라서
  사람이 직접 건 종료 예약도 함께 취소돼요.
- **Mac·Linux 는 `/etc/sudoers.d/wol-power-<계정>` 의 규칙으로 암호 없이 실행합니다.** 1분 뒤 종료·재시작, 바로 종료·재시작,
  취소 다섯 명령만 허용해요. 그 계정의 셸에서도 이 명령을 암호 없이 쓸 수 있어요. 0.5 의 두 명령 규칙은 그 노드에서
  `wol setup power on` 을 다시 실행하면 바뀌고, 그 전에는 취소와 "바로" 가 거절돼요.
- **실제 기기에서 확인하지 않은 부분이 있습니다.** 실제 Mac 의 규칙과 Mac 노드의 종료·재시작·취소·"바로", Windows 에서
  보낼 때의 Ctrl-C 는 아직이에요. Linux(Fedora 45)·Windows 노드의 취소와 "바로" 는 맥에서 보내 확인했어요.
