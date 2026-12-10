"""Shared test fixtures. All addresses are documentation values (RFC 5737, RFC 9542)."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import wol  # noqa: E402

NOW = 1_800_000_000_000          # fixed "current time" in ms

_real_in_network = wol.in_network


def _in_network_with_stand_ins_only(net, runner=None, platform=None, toucher=None):
    """No test may ask the real network which router this machine is behind
    (it sends a packet to the gateway address and runs arp): in_network is
    only reached with stand-ins for both."""
    assert runner is not None and toucher is not None, "a test reached the real network through in_network"
    return _real_in_network(net, runner, platform, toucher)


wol.in_network = _in_network_with_stand_ins_only

# Nor may any test reach the real sudo: wol setup power on|off runs it on the terminal (and would ask for a password
# there and change /etc/sudoers.d), serve runs it to shut the machine down. Tests of these three runners themselves take
# the real ones from REAL and give them only stand-in programs.
REAL = {name: getattr(wol, name) for name in ("run_on_terminal", "sudo_rules", "run_sudo_power")}


def _no_real_sudo(name):
    def refuse(*a, **kw):
        raise AssertionError("a test reached the real %s: %r" % (name, a[:1]))
    return refuse


for _name in REAL:
    setattr(wol, _name, _no_real_sudo(_name))

NET_HOME = {"gateway_ip": "192.0.2.1", "gateway_mac": "00:00:5e:00:53:01", "broadcast": "192.0.2.255"}
NET_OFFICE = {"gateway_ip": "198.51.100.1", "gateway_mac": "00:00:5e:00:53:02", "broadcast": "198.51.100.255"}
DEV_PC = {"mac": "00:00:5e:00:53:10", "net": "home", "check": "tcp:192.0.2.10:22"}
NODE_MINI = {"ssh": "user@192.0.2.3", "net": "home", "accept": True, "os": "macos"}
NODE_LAPTOP = {"ssh": "user@203.0.113.7", "net": "", "accept": True, "os": "macos"}
NODE_WIN = {"ssh": "User@192.0.2.10", "net": "home", "accept": True, "os": "windows"}


def entry(kind, name, data, ts=NOW - 1000, by="node-a", deleted=False):
    return {"kind": kind, "name": name, "ts": ts, "by": by, "deleted": deleted, "data": {} if deleted else data}


def inventory(*entries):
    return {"format": wol.FORMAT_VERSION, "entries": {"%s/%s" % (e["kind"], e["name"]): e for e in entries}}


def sample_inventory():
    return inventory(
        entry("net", "home", NET_HOME),
        entry("dev", "pc", DEV_PC),
        entry("node", "mini", NODE_MINI),
        entry("node", "laptop", NODE_LAPTOP, by="laptop"),
    )
