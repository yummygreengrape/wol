# wol

A Wake-on-LAN command for machines spread over more than one network. `wol <name>` wakes a powered-off device from
wherever you are, and the machines that run it share one list of devices, networks and nodes. A Windows or macOS
node that is also a device can be shut down or restarted from the other nodes once that has been turned on there
(on macOS this has not been run on a real machine yet).

- On the device's LAN, `wol <name>` broadcasts the magic packet directly.
- Elsewhere, it asks a node on that LAN to broadcast it, over SSH with a key restricted to wol requests only.
- For a router you have set up port forwarding on and marked for it, it also sends the packet to the router's public
  address from outside, so the device can be woken when no node on that LAN is on.
- The list of devices, networks and nodes is shared between nodes. Each entry carries its own change time, so edits made on
  different nodes merge without a central server.

Why broadcast instead of the device IP: a unicast packet needs the sender (or router) to still have an ARP entry for the device.
A powered-off NIC does not answer ARP, so unicast WoL, and port forwarding to the device's own address, stop working once that
entry expires. Port forwarding to the LAN's broadcast address does not have that problem, where the router allows it (see
"Wake through port forwarding").

Requires Python 3.9+ (standard library only) and OpenSSH on every node. Supports macOS, Windows, and Linux.
Nodes are optional: on the device's own LAN one machine wakes it without SSH. Why nodes use SSH, what that leaves
open, and how to set them up safely are in "Why nodes talk over SSH" and "Recommendations".

## Terms

- **Router (network)**: the default gateway of one LAN, recorded as a `[net]` entry: name, gateway IP, gateway MAC,
  broadcast address and an optional magic-packet port (default 9). A node counts as *inside* a network only when the
  gateway IP's ARP entry shows the recorded gateway MAC, so the same addresses behind another router (a café, a
  hotel) count as outside and nothing is broadcast there. Record one per place; access points and mesh satellites
  in bridge mode need no entry of their own. After replacing the router, update its MAC. Optionally it also has the
  address its port forwarding takes from outside (`forward`, `<public address or name>:<port>`) and whether that is
  used (`wake`: `forward`, or the default `relay`).
- **Device**: a machine that can be woken with a magic packet (wired NIC, Wake-on-LAN enabled). Recorded as a `[dev]`
  entry: MAC, network, and optionally a check (`tcp:<host>:<port>`) used to wait until it answers, and a forwarded port
  of its own (`forward_port`) for a router that forwards a port per device.
- **Node**: a machine that runs wol and accepts requests from other nodes over ssh with the restricted wol key,
  so it can send the magic packet on its own network on their behalf. Recorded as a `[node]` entry: ssh destination,
  network (empty for a node that moves around), whether it accepts requests, OS.

| | device | not a device |
|---|---|---|
| **node** | wakes others and can be woken; record both entries under the same name (it also gets one more sync right after it is woken) | wakes others from anywhere; cannot be woken (e.g. a laptop on Wi-Fi). With no network it is never asked to relay |
| **not a node** | woken by the nodes on its network; runs nothing (e.g. a NAS) | cannot take part (e.g. a phone) — but it can ssh to a node with your normal key and run `wol <name>` there |

To run `wol` over ssh as a one-line command (`ssh <node> wol <name>`), `~/.local/bin` must be on the PATH of
non-login shells too. `wol setup install` takes care of it (it runs `wol setup path` on the node): on macOS a line in
`~/.zshenv` (`~/.zprofile` is read by login shells only), on Linux in `~/.profile` and `~/.bashrc`, on Windows the
absolute path appended to the user PATH, with the registry value's type kept and the old value saved in
`~/.config/wol/user-path-backup-<time>.txt`. Nothing is changed where it is already there: on macOS a non-login
zsh is asked for its PATH, so any way of setting it counts. On Windows a terminal that is already open keeps the
old PATH until it is closed. On Linux, put the PATH line before any early return for non-interactive shells in
`~/.bashrc`. The installer and one-line SSH check have been tested on Fedora.

## Use

```
wol <name>            wake a device and wait until it answers (-n: do not wait)
wol list              devices that can be woken (this node is marked)
wol status [<name>]   up / down / no check, without sending a magic packet
wol nodes             nodes and what this run's sync did with each
wol edit              edit networks, devices and nodes as a table
wol add router        add a network: asks for its name, gateway IP and MAC, broadcast address, port, forwarding
wol add device        add a device: asks for its name, MAC, router and what to check to see that it is up
wol remove router|node|device <name>
wol shutdown <name>   turn off a machine that is both a node and a device (a Windows or macOS node)
wol reboot <name>     restart it and wait until it is back
wol help
```

`wol add` asks one question at a time, asks again when an answer is not well formed, and takes the value shown in
`[brackets]` on an empty answer. `add router` offers what it can read from the network this node is on now (default
route, that interface's broadcast address, the gateway's ARP entry). `wol remove` shows the entry and asks `y/N`
(default no); a router that still has devices or nodes is not removed, and a node is never removed from itself.

`wol shutdown` and `wol reboot` work on a machine on which they were turned on: on that machine, once,
`wol setup power on` (off until then; `wol setup power off` turns it off again, `wol setup power` says which it
is). They first ask the machine who is logged in there and show it; without that answer nothing goes on, and a
machine that has them turned off is not asked anything further. Then the machine's name has to be typed again (anything else cancels), and if someone is logged in
there is one more `y/N`, default no: Windows closes programs without asking after the 5 seconds it waits, so
unsaved work is lost (this is what Microsoft documents for `shutdown /t`; it has not been tried with someone
logged in). The request goes to the machine itself with the wol key. Afterwards wol waits until the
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
administrator. wol asks for it last, after the name and the `y/N`, without showing what is typed, and sends it,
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

Actions are words; only options start with `-` (`-n`/`--no-wait`, `-h`/`--help`, `--version`). The flag forms of
version 0.1 (`--list`, `--status`, `--edit`, ...) are gone. An entry cannot be given the name of a command word
(`list`, `status`, `add`, ...); a device that already has such a name is woken with `wol wake <name>`.

Every command except `setup`, `help` and `--version` first syncs the list with the nodes it can reach. A device is
woken directly when this node is on the device's network (the gateway's MAC matches the recorded one), otherwise
through a node on that network (and, for a router whose method is `forward`, through its port forwarding as well).

A node that is off costs every command its connection timeout before the sync is over. On a terminal, `list`,
`nodes` and `status` therefore show at once what the saved list says (what is not known yet as `...`), with a line
below that says what is being waited for, and put the synced answer in its place when it is there; the other
commands show only that line while they sync. Through a pipe, into a file or in a one-line ssh command nothing of
this is written: the output is the synced answer alone. (A terminal that calls itself `dumb` is treated like a
pipe, and a saved list that would not fit on the terminal is not shown first: only the waiting line is.) What
the sync could not do (a node that did not answer or answered with an error, a list that could not be merged) is
said in `sync: ...` lines on standard error. `list`, `nodes` and `status` write them last, below the answer, so
the answer stays where the saved list stood; the commands that act (wake, shutdown, add, ...) write them first,
before they act on a list that may be out of date.

`list`, `nodes` and `status` mark the machine the command was typed on with `(this node)`. If that machine is not a
device, `list` and `status` give it a row of its own after the devices, in the same columns (`-` where a device
has its MAC: it cannot be woken); `status <name>` shows the one device that was asked for, and for the name of a
node that is not a device it says so and ends with exit status 2, as for a name the list does not have.

## Wake through port forwarding

A router's entry can say how its devices are woken from outside its network:

- `relay` (the default, also when nothing is said): ask the nodes on that network over ssh, one after the other.
- `forward`: send the magic packet to the router's public address and UDP port (`forward`), which the router passes
  into the LAN, **and** ask the nodes as above. The two do not wait for each other: the forwarded packet goes first,
  then the relay, whatever became of the packet. The command counts as sent when either went out (exit status 3
  only when both failed), and then waits for the device's check as usual. Each way has its own lines:
  `forward: sent pc (...) -> <address>:<port>` or what went wrong, and the usual `via <node>: ...` lines.

Inside the router's own network only the broadcast is sent, never the public address (many routers do not pass
a packet sent from inside to their own public address back in); only when the broadcast cannot be sent is it
handled as from outside. A request that another node sends over ssh is
never forwarded either: only the node the command was typed on sends to the public address. A device's
`forward_port` replaces the port of the router's `forward` for that device; the address stays the router's. A
name in `forward` (a dynamic DNS name, for instance) is looked up each time it is used; a lookup that has not
answered within 3 seconds is given up, and the relay goes on.

Set it with `wol add router` (it asks for the forwarded address after the port; an empty answer means none) or in
`wol edit` (columns `wake` and `forward` of `[net]`, `forward_port` of `[dev]`; `-` is empty). On the router:
forward a UDP port from outside to the LAN's broadcast address (one port for every device on that LAN; some
routers refuse to forward to a broadcast address), or a port per device to the device's own address together
with a static ARP entry for it on the router (otherwise it stops working once the router forgets the powered-off
device, see above). wol cannot tell whether the packet arrived: it is UDP, so only the device's check shows it.
This has been run against a UDP socket on the same machine, not through a real router.

What opening that port means: anyone on the internet can send packets to it, so anyone who finds it can wake
your devices (they only wake; nothing answers). The packet carries the device's MAC address unencrypted across
the internet. A relay over ssh has neither.

These fields first appeared in list format 2 (wol 0.3.0).

## Wake into a specific OS

Starting with wol 0.4.0, `wol <name>` can wake a dual-boot PC into the Windows or Linux OS named by that device.

1. Use `wol add device` or `wol edit` to give each OS its own device entry and name. Give both entries the same
   MAC and router. Each `check` must answer only while its own OS is running, for example via separate IP addresses.
2. Set the `boot` field on both entries to the exact firmware entry name (for example `Windows Boot Manager`
   or `Fedora`). Use 1–64 printable ASCII characters without leading or trailing spaces. To list the entries,
   run `efibootmgr` on Linux or `bcdedit /enum firmware` in a Windows administrator session. In `wol edit`,
   write `\-` for a literal dash and double the first backslash of a name that begins with one.
3. Register each OS as a wol node under its device name, then run `wol setup boot on` as the account that
   receives wol requests on both OSes. This switch starts off and is independent of `wol setup power`.
   On Windows that account must run `bcdedit` with administrator privileges. On Linux, use
   `sudo visudo -f /etc/sudoers.d/wol-boot` to add the lines printed by `wol setup boot on` for that account and boot
   entry number. They allow the exact next-boot selection, its removal, and reboot through `sudo -n`. Recheck
   the number after firmware changes and update the lines if it changes.

**If the other OS is running, wol asks it to restart without prompting. Save open work first.** The request
sets the firmware entry for the next boot only. If the PC is off, wol sends a magic packet and checks which OS
comes up first. With `-n`, it sends just the magic packet when both OSes are down, or sends the restart request
without waiting if the other OS is already up. macOS nodes can send these requests to Windows and Linux nodes.

wol 0.4.0 writes list format 3 and reads formats 1 and 2. Older nodes refuse a format 3 list and the `sync:` line
says to update wol on the older node. Update every node before editing the new fields, since an edit of the same
device from an older node can replace the newer entry without those fields.

## Add a node

```
wol add node
```

The full `wol add node` command has been run on an already configured node. Its setup steps have also been used
to register a new Fedora node, including real restricted key registration on Fedora and macOS. Windows
`authorized_keys` handling has been checked by adding and removing a test line.

Run it on a machine whose normal ssh already reaches the new one without typing anything (that login, and turning
sshd on there, are yours to set up). It asks for the name, the ssh destination (an ssh alias of this machine is
turned into `user@host`, which is what the other nodes use), the OS and the router, and then:

- (a) installs wol there and puts it on the PATH. A wol there that says it is another version is replaced only
  after asking; a machine that does not answer the question at all (no wol, or one from before 0.2) gets this
  version without asking; an answer that cannot be read stops the run and nothing is installed. (b) gives the node
  its name,
- (c) creates the node's own wol key, after asking. The key has no passphrase; what limits it is the line it is
  registered with,
- (d) registers the keys both ways. Every `restrict,command=...` line is shown first and added only after `y`; the
  node whose file it is makes the line and changes its own `authorized_keys` (a backup goes to
  `~/.config/wol/backup/`; owner, group and mode stay, on Windows owner, group and ACL; on macOS and Linux ACL
  entries, extended attributes and hard links of that file are not carried over to the new file). That connection stays open
  while wol waits until the node says the file was replaced and then opens a new login, which has to succeed: sshd
  reads the file when a login starts, so only a login begun after the change shows that the changed file still lets
  you in. If none does within 30 seconds, the node undoes the change by itself. wol goes by what the node says about
  its own file: "not changed" is a to-do and the run goes on; put back, not put back, or no clear answer stops it
  (in the last two cases it says that the file has to be looked at),
- (f) adds the node to the list and sends the list, (e) records the host keys in both directions and shows the
  fingerprints to compare (only towards nodes that accept requests). Where the wol key is not let in yet (you
  declined a line, the node refused to change its file, this node has no wol key) that is a to-do; any other failure
  of this node's first contact, such as a host key that is not the one already recorded, stops the run before
  another node is told to contact that address,
- (g) asks whether the node is also a device that can be woken.

Steps that are already done are skipped, so the same command can be run again: after a failure, or later for a node
that could not be reached (it says what is left to do by hand). It does not touch an `authorized_keys` that is a
symbolic link, on Windows one that does not exist yet or belongs to another owner, or a line it was not asked to add;
such a node becomes a to-do with the reason. If the key also has another line in that file (with or without
options), it says so when the wol line is added and when it was already there (not where you declined the line or
the node refused to change its file): sshd goes by the first line that accepts a key.
`wol remove node <name>` takes the entry out of the list and, if you say so, the node's key line out of the other
nodes' `authorized_keys`: only `restrict,command=... serve` lines with that node's key (a line that gives the
same key a plain login is not wol's and stays; nothing points it out here), each shown first, with the same login
check on the other nodes (not for this node's own file: you are in front of it). If a change had to be
put back or it is not known what happened to a file, the entry stays in the list and the command can be run again.
If the key cannot be read from the node any more, a node's single line with the comment `wol@<name>` is offered
instead; with none or several, nothing is removed there and it says what to look at. Nothing is changed on the
removed node itself: the other nodes' lines in its `authorized_keys`, its own wol key and its `wol setup power`
switch stay until you clear them away there.

## Set up a node by hand

```
wol setup install <ssh destination> --os macos|windows|linux    copy the program there over your normal ssh,
                                                                put wol on the PATH there
wol setup keygen                                                on each node: its own wol key
wol setup authorize <public key>                                on the receiving node: prints the authorized_keys line
wol setup trust <node>                                          first contact: records and shows the host key
wol setup power [on|off]                                        on a node: whether it takes shutdown and reboot
                                                                requests from the other nodes (off until turned on)
wol setup boot [on|off]                                         on a node: whether it can restart into another OS
                                                                of the same machine (off until turned on)
wol setup path                                                  put ~/.local/bin on the PATH of every shell
```

`setup install` first looks at the destination: if a `wol` is already there that is not this program, nothing is
copied and it says what can be done (`--name wol-next` to install next to it, `--replace` to keep the old file as
`wol.bash-bak`, on Windows `wol.cmd.bash-bak`). The last step runs `wol --version` there the way a one-line ssh
command would; it fails if that does not answer as the version just installed.

The wol key has no passphrase (nodes sync without a person present); what protects it is the authorized_keys line,
which limits the key to `wol serve` (`restrict,command=...`). It contains the absolute path of that
node's Python: after moving or upgrading Python, run `wol setup authorize` again and replace the line. Give the node
a name in `~/.config/wol/node` and add it under `[node]` with `wol edit`.

What a holder of a node's wol key can ask another node for, and nothing else: wake a device on that node's network,
read the list, send a list to be merged, be told who is logged in there (names and kinds of session, and whether
the node takes the next request), shut that node down or restart it, and request a one-time restart into another OS
if `wol setup boot on` was run there. Ordinary shutdown and restart are answered only by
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

Password attempts: on a macOS node they are limited. Every attempt is written down before `sudo` is called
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

The programs a node runs to answer who is logged in and to shut down or restart (`who`, on macOS also `/usr/bin/sudo`
and `/sbin/shutdown`, on Windows `quser.exe` and `shutdown.exe`) are started by their absolute path with an
environment the node makes itself, never through a shell. (Waking still looks up the gateway with `arp` or `ip` found through `PATH`, as before;
with sshd's defaults a session cannot set `PATH`.) A Windows edition
without `quser.exe`, or one that does not answer in English, cannot say that nobody is logged in; wol treats that
as "cannot tell".

## Why nodes talk over SSH

Every request from one node to another (wake, read or send the list, who is logged in, shut down, restart, restart
into another OS) is one `ssh` connection with that node's wol key. wol has no network service of its own:

- sshd starts `wol serve` for that one request, and it exits when the request is answered. Nothing of wol listens
  on the network or keeps running between requests.
- sshd checks the key, encrypts the connection, and the calling side checks the other node's host key: wol runs
  `ssh` with `StrictHostKeyChecking=yes` and without your ssh config files (`-F none`), so a host key that changed
  stops the request instead of being accepted. Each node has a key of its own; a node is let in by one
  `restrict,command=...` line in `authorized_keys` and shut out again by removing that line (`wol remove node`).
- OpenSSH is part of macOS (Remote Login), an optional feature of Windows 10 (version 1809 and later) and Windows 11
  (look under Optional features; the server usually has to be added), and a package on Linux. Besides Python and
  OpenSSH, a node needs nothing installed for wol.
- A transport of its own would have to do what sshd already does. Python's standard library can speak TLS (the
  `ssl` module), but it cannot make keys or certificates, so every node would need certificates made with another
  tool, handed out to the other nodes and taken back when a node is retired. Each node would also need a listener
  that keeps running, registered as a service on every OS, and a port of its own opened in the firewall.

What SSH does not settle, and what you should know before adding nodes:

- **All nodes are trusted alike.** Any node with a registered wol key can send a list that the others merge. One node
  that someone has taken over can change every entry on every node, including the address a Mac's password is sent
  to (see `wol shutdown` under "Use").
- **The wol key has no passphrase**, because nodes sync without a person present. Whoever can read a node's
  `~/.config/wol/id_ed25519` can make every request listed in "Set up a node by hand", and nothing else.
- **A Windows node that has `wol setup power on` shuts down for anyone holding a wol key**: no password is asked there.
- **A node that has `wol setup boot on` restarts into the other OS of the same PC for anyone holding a wol key**,
  without asking anyone at the machine (see "Wake into a specific OS").
- **To reach a node on another network, its sshd has to be reachable from where you are.**

## Recommendations

- **You may not need nodes.** On the device's own LAN, `wol <name>` broadcasts the magic packet directly: no SSH, no
  key, no sshd. One machine is enough for that: run `python3 wol.py <command>` (`py wol.py <command>` on Windows),
  or put it on your PATH as `wol`; give the machine a name in `~/.config/wol/node`, and add the router and the
  devices with `wol add router` and `wol add device`. From outside that LAN, a router whose method is `forward` takes the packet without any node;
  read the risks in "Wake through port forwarding" first. Add nodes when you want to wake from outside through a
  machine on that LAN, or want the list shared between machines.
- **Do not open SSH to the internet for wol.** Reach nodes on other networks over a VPN (WireGuard, Tailscale, your
  router's VPN server) and give the node's VPN address as its ssh destination. If a node's sshd has to be reachable
  from outside anyway, allow key logins only (`PasswordAuthentication no` and `KbdInteractiveAuthentication no` in
  `sshd_config`; older OpenSSH calls the second one `ChallengeResponseAuthentication`). sshd keeps the first value
  it reads, so a file under `sshd_config.d/` that is included at the top can still turn passwords on: check what
  sshd really uses with `sudo sshd -T | grep -i authentication`. Before you close the connection you are using,
  check over a new one that the key still logs you in.
- **Make only machines you control nodes.** Any node can change the shared list, so a node is trusted as much as
  all of them together. A machine that other people use, or that is rarely updated, should be a device, not a node.
- **Leave `wol setup power` and `wol setup boot` off where you do not need them.** Both start off. On Windows,
  turning power on lets any wol key shut the machine down. On Windows and Linux, turning boot on lets any wol key
  restart the PC into its other OS without asking, so unsaved work there can be lost. On a Mac, weigh the password route described under `wol
  shutdown` first, and do not give the account that the wol key logs in as `NOPASSWD` in `sudo`.
- **Read every `authorized_keys` line before you answer `y`.** You can answer no and add the line yourself:
  `wol setup authorize <public key>` on the receiving node prints it.
- **Keep the key file to its account.** Keep the node's home folder, and any backup of it, readable only by that
  account. When a node is retired, lost or sold, run `wol remove node <name>` on another node and let it remove the
  node's key line from the other nodes.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 tools/leak_check.py
```

## 한국어 요약

wol 은 **여러 네트워크에 흩어진 장비를 어디서든 켜는 Wake-on-LAN 명령**이에요. `wol <이름>` 을 실행하면 장비와 같은
LAN 에 있을 때는 매직 패킷을 직접 브로드캐스트하고, 다른 곳에 있을 때는 그 LAN 에 있는 노드에게 SSH 로 대신 보내 달라고
요청해요. macOS·Windows·Linux 를 지원하고, 모든 노드에 Python 3.9 이상(표준 라이브러리만)과 OpenSSH 가 있어야 해요.

- **매직 패킷은 장비 IP 가 아니라 브로드캐스트 주소로 보냅니다.** 꺼진 NIC 는 ARP 에 답하지 않아서, 보내는 쪽이나
  라우터의 ARP 항목이 만료되면 유니캐스트나 장비 주소로 넘기는 포트포워딩은 더 듣지 않아요. LAN 브로드캐스트 주소로
  넘기는 포트포워딩은 이 문제가 없어요(공유기가 허용할 때).
- **라우터마다 밖에서 켜는 방식을 `relay`(기본값)와 `forward` 중에서 고를 수 있습니다.** `forward` 로 정한 라우터는
  LAN 밖에서 켤 때 공유기의 공인 주소·UDP 포트로 매직 패킷을 보내고, 결과를 기다리지 않고 그 LAN 의 노드에게도
  부탁해요. 둘 중 하나라도 보내지면 성공이고 둘 다 실패해야 종료 코드 3 이에요. LAN 안에서는 지금처럼 브로드캐스트만
  하고(브로드캐스트를 보내지 못했을 때만 밖에서처럼 해요), 다른 노드가 SSH 로 보낸 요청은 공인 주소로 보내지 않아요.
  `wol add router` 의 질문이나 `wol edit` 표(`wake`·`forward`·`forward_port` 열)로 정해요. 공유기에서는 UDP 포트를
  LAN 브로드캐스트 주소로, 또는 장비마다 장비 주소로 넘기고 고정 ARP 를 넣어 주세요. 그 포트는 인터넷의 누구나 보낼 수
  있어서 찾은 사람이면 장비를 켤 수 있고, 장비 MAC 이 담긴 패킷이 암호화 없이 인터넷을 지나요. 실제 공유기를 거쳐 보내
  본 적은 없어요.
- **`wol <이름>` 으로 듀얼 부팅 PC 를 원하는 Windows 나 Linux 로 켭니다.** OS 마다 장비 항목을 만들고 MAC 과 라우터는
  같게, `check` 는 그 OS 에서만 응답하도록 정해요. `wol add device` 나 `wol edit` 에서 두 장비에 정확한 UEFI 부팅 항목
  이름을 넣어요. 두 OS 를 각각 장비와 같은 이름의 wol 노드로 등록하고, 요청을 받을 계정으로 `wol setup boot on` 을 실행해요.
  Windows 에서는 관리자 권한이, Linux 에서는 `wol setup boot on` 에 나오는 번호별 `sudoers` 줄이 필요해요. 다른 OS 가
  먼저 응답하면 확인 없이 재시작을 요청하므로 작업을 미리 저장해 주세요. UEFI 지정은 다음 부팅 한 번에만 적용돼요.
- **wol 0.4.0 은 목록 형식 3 을 쓰고 형식 1·2 도 읽습니다.** 예전 노드는 형식 3 을 거절하고 `sync:` 줄에 업데이트 안내가
  나와요. 새 필드를 편집하기 전에 모든 노드를 올려 주세요. 예전 노드에서 같은 장비를 편집하면 새 필드가 사라질 수 있어요.
- **같은 네트워크인지는 게이트웨이의 MAC 으로 판정합니다.** 게이트웨이 IP 의 ARP 항목이 기록해 둔 MAC 과 같을 때만
  안쪽으로 보기 때문에, 주소 대역만 같은 다른 장소(카페, 호텔)에서는 브로드캐스트하지 않아요. 라우터를 바꾸면 기록한
  MAC 도 고쳐 주세요.
- **장비·네트워크·노드 목록은 중앙 서버 없이 노드끼리 맞춥니다.** 항목마다 변경 시각이 있어서 서로 다른 노드에서 고친
  내용이 합쳐져요. `setup`·`help`·`--version` 을 뺀 명령은 실행할 때마다 닿는 노드와 먼저 동기화해요.
- **터미널에서는 저장된 목록을 먼저 보여 주고, 동기화가 끝나면 그 자리를 새 결과로 바꿉니다.** `list`·`nodes`·`status`
  가 그렇게 하고, 아직 모르는 값은 `...` 으로 나와요. 기다리는 동안 무엇을 기다리는지 알리는 줄이 아래에 돌고, 다른
  명령은 동기화하는 동안 그 줄만 보여요. 파이프·파일·ssh 한 줄 명령에서는 동기화가 끝난 결과만 출력하고, 저장된
  목록이 터미널 높이보다 길 때도 먼저 보여 주지 않아요. 동기화가 하지 못한 것(답이 없거나 오류를 답한 노드, 합치지
  못한 목록)은 표준 오류의 `sync: ...` 줄로 알리는데, 이 세 명령은 그 줄을 결과 아래 맨 끝에 쓰고(그래서 결과가 저장된
  목록이 있던 자리에 그대로 나와요), 켜기·종료·추가처럼 무언가를 하는 명령은 동작하기 전에 먼저 써요. 이 세 명령은
  명령을 입력한 기기를 `(this node)` 로 표시하고, 그 기기가 장비가 아니면 `list` 와 `status` 는 장비 줄들 아래에 같은
  열 모양의 줄을 하나 더해요. 장비가 아닌 노드 이름으로 `status <이름>` 을 부르면 장비가 아니라고 알리고 종료 코드 2 로
  끝나요.
- **노드 사이 요청은 passphrase 가 없는 wol 전용 키로 갑니다.** 사람 없이 동기화해야 해서 passphrase 를 두지 않았고,
  받는 쪽 `authorized_keys` 의 `restrict,command=...` 줄이 이 키를 `wol serve` 로만 묶어요. 이 키로 요청할 수 있는
  것은 그 노드 네트워크의 장비 켜기, 목록 읽기와 보내기, 로그인한 사용자 조회, 그 노드의 종료·재시작과 같은 PC 의 다른 OS 로
  한 번 재시작하기예요. 받는 계정에서 `wol setup boot on` 을 실행한 경우에만 다른 OS 로 바꿔요.
- **종료와 재시작 요청은 그 노드에서 켜 둔 경우에만 받습니다.** `wol setup power on` 을 실행하기 전에는 꺼져 있고,
  이 설정은 장비가 아니라 그 명령을 실행한 계정에 딸려 있어요. 노드이면서 장비인 Windows·macOS 노드가 대상이고
  Linux 노드는 이 판에서 거절해요. Windows 노드는 암호 없이 꺼지므로, 켜 두면 wol 키를 손에 넣은 사람도 그 노드를 끌
  수 있어요. Windows 는 5초 뒤에 묻지 않고 프로그램을 닫아서 저장하지 않은 작업이 사라질 수 있어요.
- **Mac 을 끄거나 재시작하려면 wol 키가 로그인하는 관리자 계정의 암호를 입력해야 하고, 그 암호는 공유 목록에 적힌
  주소로 전송됩니다.** wol 키가 등록된 노드는 모두 목록을 고칠 수 있어서, 노드 하나를 장악한 사람이 Mac 항목의 주소를
  그 노드로 돌려 암호를 받을 수 있어요(암호를 입력하는 노드가 호스트 키를 이미 아는 주소여야 해서, wol 키만 훔쳐서는
  되지 않아요). 목록은 명령마다 다시 동기화되고 암호를 묻는 화면에는 주소가 아니라 계정이 나오기 때문에, 항목을 미리
  봐 두는 것으로는 암호가 어디로 갈지 확인되지 않아요. Mac 에서 종료·재시작을 켜기 전에 이 점을 따져 보세요.
- **Mac 의 `sudo` 가 그 계정에 암호를 묻지 않게(`NOPASSWD`) 설정돼 있으면 wol 키만으로 꺼집니다.** 이때는 Windows
  노드와 같아서, 요청 본문이 한 줄이기만 하면 받아들여져요.
- **Mac 은 받아들여지지 않은 암호 시도를 세고 다음 시도를 한동안 받지 않습니다.** 대기 시간은 30초에서 시작해 두 배씩
  늘고 8번째부터는 1시간이에요. 100번째 뒤에는 그 Mac 에서 기록 파일(`~/.config/wol/power-lock.json`)을 지울 때까지
  맞는 암호도 거절해요.
- **`wol add node` 는 새 노드와 기존 노드의 `authorized_keys` 를 고칩니다.** 추가할 줄을 먼저 보여 주고 `y` 를
  받은 뒤에만 넣어요. 백업을 남기고, 바꾼 뒤 30초 안에 새 로그인이 성공하지 않으면 그 노드가 스스로 되돌려요. 심볼릭
  링크인 파일과 요청받지 않은 줄은 건드리지 않아요. `wol remove node` 도 확인을 받은 뒤 다른 노드에 있는 그 노드의
  wol 줄을 지워요.
- **노드 사이 요청을 SSH 로 하는 것은 wol 이 따로 상주하는 서비스를 두지 않기 위해서입니다.** 요청이 오면 sshd 가
  `wol serve` 를 한 번 실행하고, 답하면 끝나요. 키 확인, 암호화, 상대 노드의 호스트 키 확인은 OpenSSH 가 맡아요. 자체
  전송을 만들면 이 일을 wol 이 다시 떠안아야 해요. Python 표준 라이브러리의 `ssl` 모듈로 TLS 는 쓸 수 있지만 키와
  인증서를 만들지는 못해서, 노드마다 다른 도구로 인증서를 만들어 나눠 주고 노드를 뺄 때 거둬들여야 해요. 노드마다 늘 떠 있는
  리스너를 OS별 서비스로 등록하고 방화벽에 포트도 열어야 해요. OpenSSH 는 macOS 에 들어 있고, Windows 10(1809 이상)·11
  에서는 선택 기능(서버는 대개 따로 추가), Linux 에서는 패키지예요.
- **SSH 를 써도 모든 노드는 똑같이 믿는 대상입니다.** wol 키가 등록된 노드는 어느 것이든 목록을 보내 다른 노드에 합칠 수
  있어서, 노드 하나를 장악당하면 모든 노드의 항목이 바뀔 수 있어요. 키에는 passphrase 가 없고, Windows 노드에서 종료를
  켜 두면 wol 키만으로 꺼져요. `wol setup boot on` 을 켠 노드는 wol 키만으로 묻지 않고 같은 PC 의 다른 OS 로 재시작돼요.
  다른 네트워크의 노드에 닿으려면 그 노드의 sshd 에 닿을 수 있어야 해요.
- **노드 없이 한 대로도 씁니다.** 장비와 같은 LAN 에서는 SSH·키·sshd 없이 직접 브로드캐스트해요. `python3 wol.py`
  (Windows 에서는 `py wol.py`)로 실행하고, `~/.config/wol/node` 에 이 기기 이름을 적고, `wol add router`·`wol add device` 로 등록하면 돼요. 밖에서는
  `forward` 방식 라우터로 노드 없이 켤 수 있어요(위험은 포트포워딩 절 참고). 밖에서 그 LAN 의 기기를 거쳐 켜거나 목록을
  여러 기기가 나눠 쓰고 싶을 때 노드를 더하세요.
- **wol 때문에 SSH 포트를 인터넷에 열지 않는 것을 권장합니다.** 다른 네트워크의 노드에는 WireGuard·Tailscale·공유기 VPN
  같은 VPN 으로 닿게 하고, 노드의 ssh 목적지에 VPN 주소를 적어 주세요. 어쩔 수 없이 열어야 한다면 `sshd_config` 에서
  키 로그인만 허용하세요(`PasswordAuthentication no`, `KbdInteractiveAuthentication no`, 예전 OpenSSH 에서는
  `ChallengeResponseAuthentication no`). sshd 는 처음 읽은 값을 쓰므로 앞에서 읽히는 `sshd_config.d/` 의 파일이 암호
  로그인을 다시 켤 수 있어요. 실제 값은 `sudo sshd -T | grep -i authentication` 으로 확인하고, 지금 연결을 닫기 전에
  새 연결에서 키로 들어가지는지 먼저 확인해 주세요.
- **노드는 직접 관리하는 기기만 둡니다.** 다른 사람이 쓰거나 업데이트가 뜸한 기기는 노드가 아니라 장비로만 등록하세요.
  `wol setup power` 와 `wol setup boot` 는 필요한 곳에서만 켜고(둘 다 기본은 꺼짐), Mac 에서는 wol 키가 로그인하는
  계정에 `sudo` `NOPASSWD` 를 주지 마세요. `authorized_keys` 줄은 `y` 를 누르기 전에 읽고, 원하면 `n` 으로 답한 뒤
  받는 노드에서 `wol setup authorize <공개 키>` 가 출력하는 줄을 직접 넣어도 돼요. 노드의 홈 폴더와 그 백업은 그 계정만
  읽을 수 있게 두고, 노드를 폐기하거나 잃어버리거나 팔면 다른 노드에서 `wol remove node <이름>` 으로 그 키 줄을 지워 주세요.
- **실제 장비에서 실행해 보지 않은 경로가 있습니다.** `wol add node` 한 번으로 새 노드를 처음부터 설정하는 과정, 실제 Mac 의
  종료·재시작(`sudo` 를 대신하는 시험용 프로그램으로만 실행), 로그인한 사람이
  있는 Windows 의 종료, 실제 공유기를 거친 포트포워딩 전송이 여기에 들어요. 어디까지 확인했는지는 영어 본문의 해당 절에 적혀 있어요.

## License / 라이선스

MIT. See [LICENSE](LICENSE).

MIT 라이선스예요. [LICENSE](LICENSE)를 참고하세요.
