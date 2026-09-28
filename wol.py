#!/usr/bin/env python3
"""wol - wake a powered-off device from any node.

On the device's LAN the magic packet is broadcast directly. Elsewhere a node
on that LAN is asked (over SSH, with a key restricted to wol requests) to
broadcast it. The inventory of networks, devices and nodes is shared between
nodes; each entry carries its own change time so edits merge without a
central server.

Python 3.9+, standard library only.
"""

import ipaddress
import json
import os
import re
import tempfile
import time

# ---------------------------------------------------------------------------
# Inventory model
#
# {
#   "format": 1,
#   "entries": {
#     "<kind>/<name>": {"kind": ..., "name": ..., "ts": <ms>, "by": <node>,
#                       "deleted": false, "data": {...}},
#     ...
#   }
# }
#
# Merge rule (per entry): the larger (ts, by) wins; deletes are entries too
# (tombstones), so a removed entry does not come back from an older copy.
# ---------------------------------------------------------------------------

FORMAT_VERSION = 1
MAX_INVENTORY_BYTES = 1024 * 1024
MAX_FUTURE_MS = 24 * 60 * 60 * 1000
KINDS = ("net", "dev", "node")
OS_NAMES = ("macos", "windows", "linux")

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,31}$")
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$")


class InventoryError(ValueError):
    """The inventory (or an entry in it) is malformed."""


class FormatVersionError(InventoryError):
    """The inventory was written by a wol with a different format version."""


def now_ms():
    return int(time.time() * 1000)


def empty_inventory():
    return {"format": FORMAT_VERSION, "entries": {}}


def entry_key(kind, name):
    return "%s/%s" % (kind, name)


# ---- field checks ----------------------------------------------------------

def _need(cond, msg):
    if not cond:
        raise InventoryError(msg)


def _is_str(v):
    return isinstance(v, str)


def check_name(value, what="name"):
    _need(_is_str(value) and NAME_RE.match(value) is not None,
          "%s must be 1-63 chars of letters, digits, . _ - and not start with - (got %r)" % (what, value))
    return value


def normalize_mac(value):
    """Accept aa:bb:.., AA-BB-.., return lower-case colon form."""
    _need(_is_str(value), "MAC must be a string")
    mac = value.strip().lower().replace("-", ":")
    _need(MAC_RE.match(mac) is not None, "bad MAC %r" % value)
    return mac


def check_ipv4(value, what="address"):
    _need(_is_str(value), "%s must be a string" % what)
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise InventoryError("bad IPv4 %s %r" % (what, value))
    return str(ip)


def check_host(value, what="host"):
    """IPv4 address or DNS host name. Never starts with '-' (ssh option injection)."""
    _need(_is_str(value), "%s must be a string" % what)
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        pass
    _need(HOSTNAME_RE.match(value) is not None, "bad %s %r" % (what, value))
    return value


def check_port(value, what="port"):
    _need(isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535,
          "%s must be an integer 1-65535 (got %r)" % (what, value))
    return value


def check_ssh_dest(value):
    """user@host or host, safe to pass to ssh after '--'."""
    _need(_is_str(value), "ssh destination must be a string")
    if "@" in value:
        user, _, host = value.partition("@")
        _need(USER_RE.match(user) is not None, "bad ssh user in %r" % value)
    else:
        host = value
    check_host(host, "ssh host")
    return value


def check_check(value):
    """Wake confirmation: '' (none) or 'tcp:<host>:<port>'."""
    _need(_is_str(value), "check must be a string")
    if value == "":
        return value
    parts = value.split(":")
    _need(len(parts) == 3 and parts[0] == "tcp", "check must be 'tcp:<host>:<port>' (got %r)" % value)
    check_host(parts[1], "check host")
    _need(parts[2].isdigit(), "bad check port in %r" % value)
    check_port(int(parts[2]), "check port")
    return value


def _exact_keys(data, required, optional=()):
    _need(isinstance(data, dict), "data must be an object")
    keys = set(data)
    missing = set(required) - keys
    unknown = keys - set(required) - set(optional)
    _need(not missing, "missing field(s): %s" % ", ".join(sorted(missing)))
    _need(not unknown, "unknown field(s): %s" % ", ".join(sorted(unknown)))


def normalize_data(kind, data):
    """Validate the data of a live entry and return its canonical form."""
    if kind == "net":
        _exact_keys(data, ("gateway_ip", "gateway_mac", "broadcast"), ("port",))
        out = {"gateway_ip": check_ipv4(data["gateway_ip"], "gateway_ip"),
               "gateway_mac": normalize_mac(data["gateway_mac"]),
               "broadcast": check_ipv4(data["broadcast"], "broadcast")}
        if "port" in data:
            out["port"] = check_port(data["port"])
        return out
    if kind == "dev":
        _exact_keys(data, ("mac", "net"), ("check",))
        out = {"mac": normalize_mac(data["mac"]), "net": check_name(data["net"], "net")}
        if "check" in data:
            out["check"] = check_check(data["check"])
        return out
    if kind == "node":
        _exact_keys(data, ("ssh", "net", "accept", "os"))
        _need(isinstance(data["accept"], bool), "accept must be true/false")
        _need(data["os"] in OS_NAMES, "os must be one of %s" % ", ".join(OS_NAMES))
        net = data["net"]
        _need(_is_str(net), "net must be a string")
        if net != "":
            check_name(net, "net")
        return {"ssh": check_ssh_dest(data["ssh"]), "net": net, "accept": data["accept"], "os": data["os"]}
    raise InventoryError("unknown kind %r" % (kind,))


def normalize_entry(key, entry, now):
    _need(isinstance(entry, dict), "entry %r must be an object" % (key,))
    _exact_keys(entry, ("kind", "name", "ts", "by", "deleted", "data"))
    kind = entry["kind"]
    _need(kind in KINDS, "entry %r: unknown kind %r" % (key, kind))
    name = check_name(entry["name"])
    _need(key == entry_key(kind, name), "entry key %r does not match kind/name" % (key,))
    ts = entry["ts"]
    _need(isinstance(ts, int) and not isinstance(ts, bool) and ts >= 0, "entry %r: ts must be a non-negative integer" % (key,))
    _need(ts <= now + MAX_FUTURE_MS, "entry %r: change time is more than a day in the future" % (key,))
    by = check_name(entry["by"], "by")
    deleted = entry["deleted"]
    _need(isinstance(deleted, bool), "entry %r: deleted must be true/false" % (key,))
    if deleted:
        _need(entry["data"] == {}, "entry %r: deleted entry must have empty data" % (key,))
        data = {}
    else:
        try:
            data = normalize_data(kind, entry["data"])
        except InventoryError as exc:
            raise InventoryError("entry %r: %s" % (key, exc))
    return {"kind": kind, "name": name, "ts": ts, "by": by, "deleted": deleted, "data": data}


def validate_inventory(obj, now=None):
    """Return the canonical form of a decoded inventory or raise."""
    now = now_ms() if now is None else now
    _need(isinstance(obj, dict), "inventory must be a JSON object")
    fmt = obj.get("format")
    if fmt != FORMAT_VERSION:
        raise FormatVersionError(
            "inventory format %r, this wol reads format %d; update wol on the older node" % (fmt, FORMAT_VERSION))
    _exact_keys(obj, ("format", "entries"))
    entries = obj["entries"]
    _need(isinstance(entries, dict), "entries must be an object")
    out = {}
    for key in entries:
        out[key] = normalize_entry(key, entries[key], now)
    return {"format": FORMAT_VERSION, "entries": out}


def parse_inventory(raw, now=None):
    """Decode and validate inventory bytes (e.g. received from another node)."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    _need(len(raw) <= MAX_INVENTORY_BYTES, "inventory larger than %d bytes" % MAX_INVENTORY_BYTES)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise InventoryError("inventory is not valid JSON: %s" % exc)
    return validate_inventory(obj, now)


def dump_inventory(inv):
    return (json.dumps(inv, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


# ---- merge -----------------------------------------------------------------

def _rank(entry):
    # Total order: newer change time wins, then node name, then content, so
    # merge is commutative, associative and idempotent.
    return (entry["ts"], entry["by"], json.dumps(entry, sort_keys=True))


def merge(a, b):
    """Merge two validated inventories entry by entry."""
    entries = dict(a["entries"])
    for key, eb in b["entries"].items():
        ea = entries.get(key)
        if ea is None or _rank(eb) > _rank(ea):
            entries[key] = eb
    return {"format": FORMAT_VERSION, "entries": entries}


# ---- local edits -----------------------------------------------------------

def _next_ts(inv, key, now):
    old = inv["entries"].get(key)
    return now if old is None else max(now, old["ts"] + 1)


def set_entry(inv, kind, name, data, by, now=None):
    """Add or change an entry; returns a new inventory."""
    now = now_ms() if now is None else now
    _need(kind in KINDS, "unknown kind %r" % (kind,))
    key = entry_key(kind, check_name(name))
    entry = {"kind": kind, "name": name, "ts": _next_ts(inv, key, now), "by": check_name(by, "by"),
             "deleted": False, "data": normalize_data(kind, data)}
    entries = dict(inv["entries"])
    entries[key] = entry
    return {"format": FORMAT_VERSION, "entries": entries}


def delete_entry(inv, kind, name, by, now=None):
    """Mark an entry deleted (tombstone); returns a new inventory."""
    now = now_ms() if now is None else now
    key = entry_key(kind, check_name(name))
    entries = dict(inv["entries"])
    entries[key] = {"kind": kind, "name": name, "ts": _next_ts(inv, key, now), "by": check_name(by, "by"),
                    "deleted": True, "data": {}}
    return {"format": FORMAT_VERSION, "entries": entries}


def live(inv, kind):
    """Live (not deleted) entries of one kind, sorted by name: {name: data}."""
    out = {}
    for entry in inv["entries"].values():
        if entry["kind"] == kind and not entry["deleted"]:
            out[entry["name"]] = entry["data"]
    return dict(sorted(out.items()))


# ---- files -----------------------------------------------------------------

def load_inventory_file(path, now=None):
    """Read the local inventory; a missing file is an empty inventory."""
    if not os.path.exists(path):
        return empty_inventory()
    with open(path, "rb") as fh:
        return parse_inventory(fh.read(), now)


def save_inventory_file(path, inv):
    """Atomic replace, so a crash never leaves a half-written inventory."""
    data = dump_inventory(inv)
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".inventory-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def merge_into_file(path, incoming_raw, now=None):
    """Validate bytes from another node and merge them into the local file.

    On any validation error nothing is written and the local file stays
    byte-for-byte unchanged. Returns the merged inventory.
    """
    incoming = parse_inventory(incoming_raw, now)
    local = load_inventory_file(path, now)
    merged = merge(local, incoming)
    if merged != local:
        save_inventory_file(path, merged)
    return merged
