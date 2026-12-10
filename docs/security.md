# Security model and recommendations

Back to the [README](../README.md).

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
  that someone has taken over can change every entry on every node.
- **The wol key has no passphrase**, because nodes sync without a person present. Whoever can read a node's
  `~/.config/wol/id_ed25519` can make every request listed in
  [What a node's wol key can do](nodes.md#what-a-nodes-wol-key-can-do), and nothing else.
- **A node that has `wol setup power on` shuts down for anyone holding a wol key**: no password is asked, on any OS.
  On macOS and Linux it also lets that account run the two shutdown commands without a password from any shell
  (see [Shutdown and restart](power.md)).
- **A node that has `wol setup boot on` restarts into the other OS of the same PC for anyone holding a wol key**,
  without asking anyone at the machine (see [Wake into a specific OS](usage.md#wake-into-a-specific-os)).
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
  restart the PC into its other OS without asking, so unsaved work there can be lost. Apart from the line wol
  puts in place for `wol setup power on` and the lines it prints for `wol setup boot on`, do not give the account that the wol
  key logs in as `NOPASSWD` in `sudo`.
- **Read every `authorized_keys` line before you answer `y`.** You can answer no and add the line yourself:
  `wol setup authorize <public key>` on the receiving node prints it.
- **Keep the key file to its account.** Keep the node's home folder, and any backup of it, readable only by that
  account. When a node is retired, lost or sold, run `wol remove node <name>` on another node and let it remove the
  node's key line from the other nodes.
