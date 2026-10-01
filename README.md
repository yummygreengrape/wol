# wol

Wake a powered-off machine from anywhere.

- On the device's LAN, `wol <name>` broadcasts the magic packet directly.
- Elsewhere, it asks a node on that LAN to broadcast it, over SSH with a key restricted to wol requests only.
- The list of devices, networks and nodes is shared between nodes. Each entry carries its own change time, so edits made on
  different nodes merge without a central server.

Why broadcast instead of the device IP: a unicast packet needs the sender (or router) to still have an ARP entry for the device.
A powered-off NIC does not answer ARP, so port-forwarded or unicast WoL stops working once that entry expires.

Requires Python 3.9+ (standard library only) and OpenSSH on every node. Used on macOS and Windows; Linux is supported in the code but has not been run on a real node.

## Use

```
wol <name>              wake a device and wait until it answers (-n: do not wait)
wol --list              devices that can be woken
wol --status [<name>]   up / down / no check, without sending anything
wol --nodes             nodes and what this run's sync did with each
wol --edit              edit networks, devices and nodes as a table
```

Every run first syncs the list with the nodes it can reach. A device is woken directly when this node is on the
device's network (the gateway's MAC matches the recorded one), otherwise through a node on that network.

## Set up a node

```
wol --install-to <ssh destination> --os macos|windows|linux    copy the program there over your normal ssh
wol --keygen                                                   on each node: its own wol key
wol --authorize-key <public key>                               on the receiving node: prints the authorized_keys line
wol --trust <node>                                             first contact: records and shows the host key
```

The wol key has no passphrase (nodes sync without a person present); what protects it is the authorized_keys line,
which limits the key to `wol serve` (`restrict,command=...`). It contains the absolute path of that
node's Python: after moving or upgrading Python, run `wol --authorize-key` again and replace the line. Give the node
a name in `~/.config/wol/node` and add it under `[node]` with `wol --edit`.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 tools/leak_check.py
```
