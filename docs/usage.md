# Using wol

Back to the [README](../README.md).

Why broadcast instead of the device IP: a unicast packet needs the sender (or router) to still have an ARP entry for the device.
A powered-off NIC does not answer ARP, so unicast WoL, and port forwarding to the device's own address, stop working once that
entry expires. Port forwarding to the LAN's broadcast address does not have that problem, where the router allows it (see
[Wake through port forwarding](#wake-through-port-forwarding)).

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

## Commands in detail

`wol add` asks one question at a time, asks again when an answer is not well formed, and takes the value shown in
`[brackets]` on an empty answer. `add router` offers what it can read from the network this node is on now (default
route, that interface's broadcast address, the gateway's ARP entry). `wol remove` shows the entry and asks `y/N`
(default no); a router that still has devices or nodes is not removed, and a node is never removed from itself.

Actions are words; only options start with `-` (`-n`/`--no-wait`, `-h`/`--help`, `--version`). The flag forms of
version 0.1 (`--list`, `--status`, `--edit`, ...) are gone. An entry cannot be given the name of a command word
(`list`, `status`, `add`, ..., since 0.6 also `cancel`); a device that already has such a name is woken with
`wol wake <name>`.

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

`wol shutdown`, `wol reboot` and `wol cancel` are described in [Shutdown and restart](power.md).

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
   entry number. They allow the exact next-boot selection, its removal, a restart in a minute (`shutdown -r +1`),
   its cancel (`shutdown -c`) and a restart at once (`systemctl reboot`) through `sudo -n`; the lines of wol 0.4
   and 0.5 lack the two `shutdown` ones, and such a node refuses before it changes anything, with the lines to add.
   Recheck the number after firmware changes and update the lines if it changes.

**If the other OS is running, wol asks first, as `wol reboot` does** (since 0.6): it shows who is logged in on
that OS, asks `Restart <running OS> into <name>? [Y/n]`, and when anyone is logged in there the name of the running
OS has to be typed as well. Without an answer (no terminal) nothing is sent. It asks also when it woke the PC and the
other OS came up first. By default the request sets the firmware entry for the next boot only, and the other OS
restarts a minute later (before 0.6: Windows after 5 seconds, Linux at once). Within that minute, at a terminal,
Enter has it restart at once and Ctrl-C cancels the restart and undoes its boot selection (see [Shutdown and
restart](power.md#within-the-minute-at-once-or-cancel)), on the connection that asked; `wol cancel <running OS>` does the
same from another terminal on a Windows OS (a Linux OS takes no new login within that minute). A cancelled
switch ends with exit status 3, since the asked-for OS did not come up. If the PC is off, wol sends a magic packet
and checks which OS comes up first. With `-n`, it sends just the magic packet when both OSes are down, or asks and
then sends the restart request without waiting if the other OS is already up. macOS nodes can send these requests
to Windows and Linux nodes.

Starting with 0.7, `wol setup boot mode` shows the receiving account's saved mode. `wol setup boot mode next`
selects the target for one boot. `wol setup boot mode order` moves the target to the front of the UEFI default
boot order, keeping the other entries in their existing order. The setting is local to each receiving OS.
Run the command on both OSes to use the same mode in both directions. Saving the mode does not write the firmware.

Since 0.8, order mode also keeps the OS that was started last the default when it was not wol that started it, for
example when it was picked in the firmware's or GRUB's menu: each OS puts itself first in the boot order as it starts.
`wol setup boot mode order` sets this up on the OS it is run on, and `next` takes it away. After an update from 0.7,
run `wol setup boot mode order` once more on each OS; `wol setup boot mode` shows whether it is set up.

- Linux: a systemd service of the wol account, `~/.config/systemd/user/wol-keep-boot.service`, which runs `wol setup
  boot mode keep`. It uses the sudo lines below and needs no others. It runs as Linux starts only if the account's
  services do (`sudo loginctl enable-linger <account>`), and otherwise at the account's first login.
  `journalctl --user -u wol-keep-boot` shows what it did.
- Windows: the task `\wol\keep-boot-default` in Task Scheduler, so the command has to be run as an administrator. The
  task runs as SYSTEM, and runs `bcdedit` through PowerShell and no file of the wol account. A switch asked for in the
  first seconds after Windows starts, before the task has run, can come up in Windows again; ask again then.
- An OS that is turned off or fails before it gets that far does not become the default. With Windows fast startup on,
  the task may not run when Windows is turned on after a shutdown (a restart is not affected).

The sender shows the selected mode before asking to restart. Order mode requires wol 0.7 or newer on the sender and
receiver. On Linux, add the exact lines printed by `wol setup boot mode order` to the existing boot sudoers file
with `visudo`. They allow writing the relevant UEFI orders and restoring the prior order after cancellation.
Run the command again if the firmware entries or their order change outside wol and the receiver reports a missing
sudo permission. Wol refuses a switch in order mode while the firmware has an existing one-time boot selection.

wol 0.4.0 writes list format 3 and reads formats 1 and 2. Older nodes refuse a format 3 list and the `sync:` line
says to update wol on the older node. Update every node before editing the new fields, since an edit of the same
device from an older node can replace the newer entry without those fields.

## What has not been run on real machines

- `wol add node` setting up a new node from the start in one run (its steps have been used one by one, see
  [Adding nodes](nodes.md)).
- The Windows task of order mode after a start with fast startup or from hibernation. (After ordinary starts, on Windows 11
  and Fedora 45: an OS picked for one start only while the other was the default put itself first, and the next plain
  restart came up in it, in both directions. Switches in order mode and their cancel, sent from a Mac, were run in both
  directions too.)
- Putting the sudo rule of `wol setup power on` in place on a real Mac (on Fedora 45 the rules of 0.5 and 0.6 were
  put in place and a restart a minute later went through; macOS with stand-ins for `sudo` and `visudo` only), and
  shutting down or restarting a real Mac through it.
- Cancelling and "at once" on the held connection (0.6) on a real Mac node, and Ctrl-C when the node that asks runs
  Windows. (Run from a Mac against Fedora 45 and Windows: Ctrl-C cancelled, Enter restarted at once, a switch into
  the other OS went at once in both directions, and on Windows `wol cancel` from another terminal cancelled within the
  minute. On Fedora 45 `/run/systemd/shutdown/scheduled` was seen while a restart was scheduled: mode 0644,
  `MODE=reboot`.)
- Sending through a real router's port forwarding (run against a UDP socket on the same machine).

## 한국어 요약

명령어 사용법과 듀얼 부팅, 포트포워딩으로 켜기를 자세히 적은 문서예요.

- **라우터·장비·노드 세 가지를 목록에 등록합니다.** 라우터는 게이트웨이 MAC 으로 같은 네트워크인지 판정하고, 장비는 매직
  패킷으로 켜는 기기, 노드는 wol 을 실행하며 다른 노드의 요청을 받는 기기예요.
- **명령 단어와 같은 이름은 `wol wake <이름>` 으로 켭니다.** 0.6 부터 `cancel` 도 명령 단어예요.
- **듀얼 부팅 PC 는 다른 OS 가 떠 있으면 `wol reboot` 처럼 확인한 뒤 전환합니다.** 로그인한 사람을 보여 주고 `[Y/n]`, 누가
  있으면 떠 있는 OS 의 이름을 입력해요. 재시작은 1분 뒤이고, 그 안에 Enter 면 바로, Ctrl-C 면 재시작과 부팅 선택을 취소해요.
  각 OS 에서 `wol setup boot mode next` 로 다음 부팅 한 번, `wol setup boot mode order` 로 UEFI 기본 부팅 순서까지 바꾸도록
  고를 수 있어요. 기본값은 `next` 예요. Linux 에서 `order` 를 쓰려면 명령이 보여 주는 추가 sudo 줄을 적용해요.
  0.8 부터 `order` 는 부팅 메뉴에서 직접 골라 켠 OS 도 다음 기본값으로 유지해요. 0.7 에서 올렸다면 각 OS 에서 `wol setup boot
  mode order` 를 한 번 더 실행하고, Windows 에서는 관리자 권한으로 실행해요.
- **포트포워딩(`forward`)은 인터넷의 누구나 그 포트로 보낼 수 있습니다.** 장비 MAC 이 암호화 없이 지나가요.
- **실제 기기에서 실행해 보지 않은 경로가 있습니다.** Windows 빠른 시작이나 최대 절전에서 켜질 때의 `order`
  작업, `wol add node` 한 번에 새 노드 설정, 실제 Mac 의 sudo 규칙과 실제
  Mac 의 종료·재시작, Mac 노드에서 연결 유지로 보내는 취소·"바로", Windows 에서 보낼 때의 Ctrl-C, 실제 공유기를 거친
  포트포워딩이에요. Linux·Windows 노드의 취소·"바로"·OS 전환은 맥에서 보내 확인했어요.
