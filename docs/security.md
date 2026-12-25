# Security model and recommendations

Back to the [README](../README.md).

## Why nodes talk over SSH

Every request from one node to another (wake, read or send the list, who is logged in, shut down, restart, restart
into another OS, have that at once, cancel it) is one `ssh` connection with that node's wol key. wol has no network service of its own:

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
  that someone has taken over can change every entry on every node.
- **The wol key has no passphrase**, because nodes sync without a person present. Whoever can read a node's
  `~/.config/wol/id_ed25519` can make every request listed in
  [What a node's wol key can do](nodes.md#what-a-nodes-wol-key-can-do), and nothing else.
- **A node that has `wol setup power on` shuts down for anyone holding a wol key**: no password is asked, on any OS,
  one minute after the request; within that minute the same key can have it done at once or cancel it (a cancel
  also stops a shutdown that someone scheduled by hand). On macOS and Linux it also lets that account run the
  shutdown, "at once" and cancel commands without a password from any shell (see [Shutdown and restart](power.md)).
- **A node that has `wol setup boot on` restarts into the other OS of the same PC for anyone holding a wol key**,
  a minute after the request. The `wol` command asks the person who sends it first, but nobody at the machine is
  asked, and a request sent with the key directly is not asked about at all (see
  [Wake into a specific OS](usage.md#wake-into-a-specific-os)).
- **To reach a node on another network, its sshd has to be reachable from where you are.**

## Recommendations

- **You may not need nodes.** On the device's own LAN, `wol <name>` broadcasts the magic packet directly: no SSH, no
  key, no sshd. One machine is enough for that: run `python3 wol.py <command>` (`py wol.py <command>` on Windows),
  or put it on your PATH as `wol`; give the machine a name in `~/.config/wol/node`, and add the router and the
  devices with `wol add router` and `wol add device`. From outside that LAN, a router whose method is `forward` takes the packet without any node;
  read the risks in [Wake through port forwarding](usage.md#wake-through-port-forwarding) first. Add nodes when you want to wake from outside through a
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
  turning power on lets any wol key shut the machine down, on every OS. On Windows and Linux, turning boot on lets any wol key
  restart the PC into its other OS a minute later without anyone at the machine being asked, so unsaved work there
  can be lost. The receiving OS can also opt in to requests that change the UEFI default boot order with
  `wol setup boot mode order`. Limit the wol account's `NOPASSWD` in `sudo` to the rules that wol installs or
  prints for `wol setup power on`, `wol setup boot on` and, if you use it, `wol setup boot mode order`.
  On Windows, order mode also registers a task that runs as SYSTEM as Windows starts. It runs `bcdedit` through
  PowerShell, both from the system folder, and no file that the wol account could change.
- **Read every `authorized_keys` line before you answer `y`.** You can answer no and add the line yourself:
  `wol setup authorize <public key>` on the receiving node prints it.
- **Keep the key file to its account.** Keep the node's home folder, and any backup of it, readable only by that
  account. When a node is retired, lost or sold, run `wol remove node <name>` on another node and let it remove the
  node's key line from the other nodes.

## 한국어 요약

노드끼리 어떻게 통신하고, 무엇을 믿어야 하며, 어떻게 설정하는 게 안전한지 적은 문서예요.

- **노드 사이 요청은 전부 wol 전용 키로 한 번씩 여는 SSH 연결입니다.** wol 은 따로 네트워크 서비스를 띄우지 않고, 전용
  키는 `wol serve` 만 실행하도록 묶여 있어요.
- **전용 키에는 passphrase 가 없습니다.** 그 파일을 읽을 수 있는 사람은 [노드 키로 할 수 있는 일](nodes.md#what-a-nodes-wol-key-can-do)을
  모두 할 수 있어요.
- **`wol setup power on` 을 켠 노드는 키를 가진 누구에게나 1분 뒤 꺼집니다.** 그 1분 안에 같은 키로 바로 실행하거나
  취소할 수 있고, 취소는 사람이 직접 건 종료 예약도 멈춰요. Mac·Linux 에서는 그 계정의 셸에서도 이 명령들을 암호 없이 쓸 수 있어요.
- **`wol setup boot on` 을 켠 노드는 키를 가진 누구에게나 1분 뒤 다른 OS 로 재시작합니다.** `wol` 명령은 보내는 사람에게
  먼저 묻지만, 그 기기 앞의 사람에게는 묻지 않고, 키로 요청을 직접 보내면 확인도 없어요.
  수신 OS 에서 `order` 모드를 선택하면 같은 키로 대상 OS 를 UEFI 기본 부팅 순서의 맨 앞으로 옮기는 요청도 보낼 수 있어요.
  Windows 의 `order` 는 켜질 때 SYSTEM 으로 도는 작업도 등록하는데, 이 작업은 시스템 폴더의 프로그램만 실행해요.
- **SSH 를 인터넷에 열지 마세요.** 다른 네트워크의 노드는 VPN 으로 닿게 하고, 직접 관리하는 기기만 노드로 두세요.
