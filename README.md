# wol

Wake a powered-off machine from anywhere.

- On the device's LAN, `wol <name>` broadcasts the magic packet directly.
- Elsewhere, it asks a node on that LAN to broadcast it, over SSH with a key restricted to wol requests only.
- The list of devices, networks and nodes is shared between nodes. Each entry carries its own change time, so edits made on
  different nodes merge without a central server.

Why broadcast instead of the device IP: a unicast packet needs the sender (or router) to still have an ARP entry for the device.
A powered-off NIC does not answer ARP, so port-forwarded or unicast WoL stops working once that entry expires.

Status: work in progress. Requires Python 3.9+ (standard library only) and OpenSSH.

## Development

```bash
python3 -m unittest discover -s tests -v
python3 tools/leak_check.py
```
