#!/usr/bin/env python3
"""wol - wake a powered-off device from any node.

On the device's LAN the magic packet is broadcast directly. Elsewhere a node
on that LAN is asked (over SSH, with a key restricted to wol requests) to
broadcast it. The inventory of networks, devices and nodes is shared between
nodes; each entry carries its own change time so edits merge without a
central server.

Python 3.9+, standard library only.
"""

import contextlib
import errno
import io
import ipaddress
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time

# ---------------------------------------------------------------------------
# Inventory model
#
# {
#   "format": 3,
#   "entries": {
#     "<kind>/<name>": {"kind": ..., "name": ..., "ts": <ms>, "by": <node>,
#                       "deleted": false, "data": {...}},
#     ...
#   }
# }
#
# Merge rule (per entry): the larger (ts, by) wins; deletes are entries too
# (tombstones), so a removed entry does not come back from an older copy.
#
# Format 2 added the way a router's devices are woken from outside its
# network (net: "wake", "forward"; dev: "forward_port"). Format 1 lists, from
# older nodes or older files, are still read (they cannot have those fields).
#
# Format 3 added the UEFI boot entry of a device (dev: "boot"): the OS that
# device entry stands for, on a machine with more than one OS (one device
# entry per OS, the same MAC). Format 1 and 2 lists are still read (without
# it); what is written is always format 3, which format 1 and 2 nodes refuse.
# ---------------------------------------------------------------------------

FORMAT_VERSION = 3
READ_FORMATS = (1, 2, 3)
WAKE_METHODS = ("relay", "forward")     # relay: ask a node on the network; forward: also the router's forwarded port
FORMAT_2_FIELDS = {"net": ("wake", "forward"), "dev": ("forward_port",)}
FORMAT_3_FIELDS = {"dev": ("boot",)}
BOOT_MAX = 64                           # characters of a boot entry name (dev "boot")
BOOT_RE = re.compile(r"[ -~]{1,%d}" % BOOT_MAX)
MAX_INVENTORY_BYTES = 1024 * 1024
MAX_FUTURE_MS = 24 * 60 * 60 * 1000
KINDS = ("net", "dev", "node")
OS_NAMES = ("macos", "windows", "linux")

NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
# The command words. `wol <name>` wakes a device, so an entry may not be given
# one of these names any more; one that already has such a name (from an older
# version or another node) keeps working through `wol wake <name>`.
ACTIONS = ("wake", "list", "status", "nodes", "add", "remove", "edit", "setup", "shutdown", "reboot", "serve", "help",
           "version", "cancel")
USER_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,31}")
HOSTNAME_RE = re.compile(r"(?=.{1,253}\Z)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*")
MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
# All field patterns are applied with fullmatch(): in Python re, `$` also matches
# just before a trailing newline, which would let "name\n" through.
NUMERIC_HOST_RE = re.compile(r"[0-9.]+")


class InventoryError(ValueError):
    """The inventory (or an entry in it) is malformed."""


class FormatVersionError(InventoryError):
    """The inventory was written by a wol with a different format version."""


class LockBusy(InventoryError):
    """Another wol process holds the inventory lock."""


class Refused(InventoryError):
    """What was asked for cannot be done as asked (the name exists, is not
    there, is this node): exit 2, unlike a broken local file (exit 3)."""


class LocalConfigError(InventoryError):
    """This node's own setup is missing or unusable (exit 3, not a usage error)."""


class OldRuleKept(LocalConfigError):
    """wol setup power on: the new sudo rule was not accepted and the one of wol 0.5 is still in place."""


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
    _need(_is_str(value) and NAME_RE.fullmatch(value) is not None,
          "%s must be 1-63 chars of letters, digits, . _ - and not start with - (got %r)" % (what, value))
    return value


def check_new_name(value, what="name"):
    """A name for an entry that is being added."""
    check_name(value, what)
    _need(value not in ACTIONS, "%s %r is a wol command word; choose another name "
          "(an existing device with such a name is woken with: wol wake %s)" % (what, value, value))
    return value


def normalize_mac(value):
    """Accept aa:bb:.., AA-BB-.., return lower-case colon form."""
    _need(_is_str(value), "MAC must be a string")
    mac = value.lower().replace("-", ":")
    _need(MAC_RE.fullmatch(mac) is not None, "bad MAC %r" % value)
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
        _need(NUMERIC_HOST_RE.fullmatch(value) is None, "bad IPv4 %s %r" % (what, value))
    _need(HOSTNAME_RE.fullmatch(value) is not None, "bad %s %r" % (what, value))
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
        _need(USER_RE.fullmatch(user) is not None, "bad ssh user in %r" % value)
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
    _need(re.fullmatch(r"[0-9]{1,5}", parts[2]) is not None, "bad check port in %r" % value)
    check_port(int(parts[2]), "check port")
    return value


def check_forward(value):
    """Where the router forwards magic packets from outside: '<host>:<port>',
    host an IPv4 address or a DNS name (never starting with '-')."""
    _need(_is_str(value), "forward must be a string '<host>:<port>'")
    host, sep, port = value.rpartition(":")
    _need(sep == ":" and host != "" and re.fullmatch(r"[0-9]{1,5}", port) is not None,
          "forward must be '<host>:<port>' (got %r)" % value)
    return "%s:%d" % (check_host(host, "forward host").lower(), check_port(int(port), "forward port"))   # one spelling


def check_boot(value):
    """The name of a UEFI boot entry as the firmware lists it (efibootmgr,
    bcdedit /enum firmware): printable ASCII, no space at either end."""
    _need(_is_str(value) and BOOT_RE.fullmatch(value) is not None and value == value.strip(),
          "boot must be 1-%d printable ASCII characters with no space at either end (got %r)" % (BOOT_MAX, value))
    return value


def wake_method(net):
    """How the devices of this router are woken from outside its network."""
    return net.get("wake", "relay")


def _exact_keys(data, required, optional=()):
    _need(isinstance(data, dict), "data must be an object")
    keys = set(data)
    missing = set(required) - keys
    unknown = keys - set(required) - set(optional)
    _need(not missing, "missing field(s): %s" % ", ".join(sorted(missing)))
    _need(not unknown, "unknown field(s): %s" % ", ".join(sorted(unknown)))


def normalize_data(kind, data, fmt=FORMAT_VERSION):
    """Validate the data of a live entry and return its canonical form.
    fmt is the format of the list it came in (format 1 had no wake fields,
    format 2 no boot entry)."""
    new = (FORMAT_2_FIELDS.get(kind, ()) if fmt >= 2 else ()) + (FORMAT_3_FIELDS.get(kind, ()) if fmt >= 3 else ())
    if kind == "net":
        _exact_keys(data, ("gateway_ip", "gateway_mac", "broadcast"), ("port",) + new)
        out = {"gateway_ip": check_ipv4(data["gateway_ip"], "gateway_ip"),
               "gateway_mac": normalize_mac(data["gateway_mac"]),
               "broadcast": check_ipv4(data["broadcast"], "broadcast")}
        if "port" in data:
            out["port"] = check_port(data["port"])
        if "forward" in data:
            out["forward"] = check_forward(data["forward"])
        if "wake" in data:
            _need(_is_str(data["wake"]) and data["wake"] in WAKE_METHODS,
                  "wake must be one of %s (got %r)" % (", ".join(WAKE_METHODS), data["wake"]))
            _need(data["wake"] != "forward" or "forward" in out, "wake forward needs forward '<host>:<port>'")
            if data["wake"] != "relay":                            # relay is the default: not written
                out["wake"] = data["wake"]
        return out
    if kind == "dev":
        _exact_keys(data, ("mac", "net"), ("check",) + new)
        out = {"mac": normalize_mac(data["mac"]), "net": check_name(data["net"], "net")}
        if "check" in data and check_check(data["check"]) != "":   # empty check == no check
            out["check"] = data["check"]
        if "forward_port" in data:
            out["forward_port"] = check_port(data["forward_port"], "forward_port")
        if "boot" in data:
            out["boot"] = check_boot(data["boot"])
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


def normalize_entry(key, entry, now, future_limit=True, fmt=FORMAT_VERSION):
    _need(isinstance(entry, dict), "entry %r must be an object" % (key,))
    _exact_keys(entry, ("kind", "name", "ts", "by", "deleted", "data"))
    kind = entry["kind"]
    _need(kind in KINDS, "entry %r: unknown kind %r" % (key, kind))
    name = check_name(entry["name"])
    _need(key == entry_key(kind, name), "entry key %r does not match kind/name" % (key,))
    ts = entry["ts"]
    _need(isinstance(ts, int) and not isinstance(ts, bool) and ts >= 0, "entry %r: ts must be a non-negative integer" % (key,))
    _need(not future_limit or ts <= now + MAX_FUTURE_MS,
          "entry %r: change time is more than a day in the future" % (key,))
    by = check_name(entry["by"], "by")
    deleted = entry["deleted"]
    _need(isinstance(deleted, bool), "entry %r: deleted must be true/false" % (key,))
    if deleted:
        _need(entry["data"] == {}, "entry %r: deleted entry must have empty data" % (key,))
        data = {}
    else:
        try:
            data = normalize_data(kind, entry["data"], fmt)
        except InventoryError as exc:
            raise InventoryError("entry %r: %s" % (key, exc))
    return {"kind": kind, "name": name, "ts": ts, "by": by, "deleted": deleted, "data": data}


def validate_inventory(obj, now=None, future_limit=True):
    """Return the canonical form of a decoded inventory or raise.

    future_limit=False is for this node's own file: if the local clock went
    back, its own saved entries must stay readable.
    """
    now = now_ms() if now is None else now
    _need(isinstance(obj, dict), "inventory must be a JSON object")
    fmt = obj.get("format")
    if type(fmt) is not int or fmt not in READ_FORMATS:
        raise FormatVersionError("inventory format %r, this wol reads format %s; update wol on the older node"
                                 % (fmt, " or ".join(str(f) for f in READ_FORMATS)))
    _exact_keys(obj, ("format", "entries"))
    entries = obj["entries"]
    _need(isinstance(entries, dict), "entries must be an object")
    out = {}
    for key in entries:
        out[key] = normalize_entry(key, entries[key], now, future_limit, fmt)
    return {"format": FORMAT_VERSION, "entries": out}


def parse_inventory(raw, now=None, future_limit=True):
    """Decode and validate inventory bytes (e.g. received from another node)."""
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    _need(len(raw) <= MAX_INVENTORY_BYTES, "inventory larger than %d bytes" % MAX_INVENTORY_BYTES)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:
        raise InventoryError("inventory is not valid JSON: %s" % exc)
    return validate_inventory(obj, now, future_limit)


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
    _need(kind in KINDS, "unknown kind %r" % (kind,))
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
        return parse_inventory(fh.read(), now, future_limit=False)


def save_inventory_file(path, inv):
    """Replace the inventory in one step: the new content is written to a
    temporary file, flushed to the drive (fsync) and then renamed over the
    old one, so a process that dies or a power cut leaves the old or the new
    list, not part of one. (On macOS fsync does not empty the drive's own
    cache - that is F_FULLFSYNC - so there it is as safe as the drive.)

    A list larger than MAX_INVENTORY_BYTES is not saved (InventoryError):
    the node would refuse to read its own file afterwards."""
    data = dump_inventory(inv)
    _need(len(data) <= MAX_INVENTORY_BYTES, "inventory would be larger than %d bytes (%d); not saved"
          % (MAX_INVENTORY_BYTES, len(data)))
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".inventory-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


LOCK_POLL = 0.05


def _try_lock(fd):
    """Take the lock on an open lock file without waiting: True if taken,
    False if another process (or another open of the file) holds it. POSIX:
    flock. Windows: a lock on the first byte with msvcrt.locking (LK_NBLCK
    fails with EACCES when the byte is locked - the C runtime's _locking; the
    byte may lie past the end of the empty file). Any other error is raised."""
    try:
        import fcntl
    except ImportError:
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)              # the locked byte is counted from the file position
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno in (errno.EACCES, getattr(errno, "EDEADLOCK", errno.EACCES)):
                return False
            raise
        return True
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return False
    return True


def _unlock(fd):
    """Let go of the lock before the file is closed (Windows asks for that;
    on POSIX closing alone would do)."""
    try:
        import fcntl
    except ImportError:
        import msvcrt
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        return
    fcntl.flock(fd, fcntl.LOCK_UN)


@contextlib.contextmanager
def inventory_lock(path, timeout=10.0):
    """Serialize read-merge-write on the inventory (serve, sync and edit may
    run at the same time on one node), and the same for any other file named
    by path. A lock taken by the system on <path>.lock (see _try_lock), which
    it lets go of when the process that holds it ends or dies: a lock file
    left behind holds nothing and is never taken over or removed (removing
    it would let a second process lock a new file while the first still
    holds the old one). A link at <path>.lock is not followed where the
    system can refuse that (O_NOFOLLOW): the OSError goes to the caller.
    Raises LockBusy after timeout seconds."""
    lock = path + ".lock"
    os.makedirs(os.path.dirname(os.path.abspath(lock)), exist_ok=True)
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        deadline = time.monotonic() + timeout
        while not _try_lock(fd):
            if time.monotonic() >= deadline:
                raise LockBusy("inventory is locked by another wol (%s)" % lock)
            time.sleep(LOCK_POLL)
        try:
            yield
        finally:
            with contextlib.suppress(OSError):
                _unlock(fd)
    finally:
        os.close(fd)


def merge_into_file(path, incoming_raw, now=None, lock_timeout=10.0):
    """Validate bytes from another node and merge them into the local file.

    On any validation error nothing is written and the local file stays
    byte-for-byte unchanged. Returns the merged inventory.
    """
    incoming = parse_inventory(incoming_raw, now)
    with inventory_lock(path, timeout=lock_timeout):
        local = load_inventory_file(path, now)
        merged = merge(local, incoming)
        if merged != local:
            save_inventory_file(path, merged)
    return merged


# ---------------------------------------------------------------------------
# Network detection and sending
#
# "Inside a network" means: the ARP entry for the network's gateway IP holds
# the gateway MAC recorded in the inventory. The default route is not used
# (a VPN may own it), and the subnet alone is not enough (many home routers
# hand out the same 192.168.0.x range).
# ---------------------------------------------------------------------------

WOL_PORT = 9
WOL_COUNT = 3
_ARP_LINE_MAC = re.compile(r"(?<![0-9A-Fa-f:.-])((?:[0-9A-Fa-f]{1,2}[:-]){5}[0-9A-Fa-f]{1,2})(?![0-9A-Fa-f:-])")


def _two_digit_mac(text):
    parts = re.split(r"[:-]", text)
    return ":".join(p.zfill(2).lower() for p in parts)


def arp_command(ip, platform=None):
    platform = platform or sys.platform
    if platform.startswith("win"):
        return ["arp", "-a", ip]
    if platform.startswith("linux"):
        return ["ip", "neigh", "show", ip]
    return ["arp", "-n", ip]


def parse_arp_output(text, ip):
    """MACs (normalized) that the ARP output maps to exactly this IP.

    Handles macOS `arp -n` ("? (ip) at 0:0:5e:0:53:1 on en0 ..."), Windows
    `arp -a` ("  ip   00-00-5e-00-53-01   dynamic", any header language) and
    Linux `ip neigh` ("ip dev eth0 lladdr 00:00:5e:00:53:01 REACHABLE").
    Incomplete or failed entries yield nothing.
    """
    macs = set()
    ip_re = re.compile(r"(?<![\d.])\(?%s\)?(?![\d.])" % re.escape(ip))
    for line in text.splitlines():
        if not ip_re.search(line):
            continue
        if re.search(r"incomplete|FAILED|INCOMPLETE", line):
            continue
        m = _ARP_LINE_MAC.search(line)
        if m:
            mac = _two_digit_mac(m.group(1))
            if mac not in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
                macs.add(mac)
    return macs


def touch_host(ip, port=WOL_PORT, sock_factory=None):
    """Send one byte so the OS resolves ARP for ip. Returns an error string or None."""
    sock_factory = sock_factory or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    s = sock_factory()
    try:
        s.sendto(b"\0", (ip, port))
        return None
    except OSError as exc:
        return "%s: %s" % (type(exc).__name__, exc)
    finally:
        s.close()


def read_arp(ip, runner=None, platform=None):
    runner = runner or (lambda cmd: subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5))
    try:
        proc = runner(arp_command(ip, platform))
    except (OSError, subprocess.SubprocessError) as exc:
        return set(), "arp failed: %s" % exc
    out = proc.stdout.decode("utf-8", "replace") if isinstance(proc.stdout, bytes) else (proc.stdout or "")
    return parse_arp_output(out, ip), None


def local_network_hint(error, platform=None):
    """On macOS, EHOSTUNREACH to a LAN address is what an app without Local
    Network permission sees (observed; Apple TN3179 exempts tools run from
    Terminal or over SSH). Say so, so the user knows where to run wol."""
    platform = platform or sys.platform
    text = "%s" % (error,)
    if platform == "darwin" and ("Errno 65" in text or "No route to host" in text):
        return (" - macOS Local Network permission may be missing for this app;"
                " run wol from Terminal or over SSH")
    return ""


def in_network(net, runner=None, platform=None, toucher=None):
    """(inside?, reason). `net` is the data of a net entry."""
    toucher = toucher or touch_host
    touch_err = toucher(net["gateway_ip"])
    macs, err = read_arp(net["gateway_ip"], runner, platform)
    if err:
        return False, err
    if not macs:
        extra = " (touch: %s%s)" % (touch_err, local_network_hint(touch_err, platform)) if touch_err else ""
        return False, "no ARP entry for gateway %s%s" % (net["gateway_ip"], extra)
    if net["gateway_mac"] in macs:
        return True, "gateway %s is %s" % (net["gateway_ip"], net["gateway_mac"])
    return False, "gateway %s has a different MAC (another network with the same addresses)" % net["gateway_ip"]


def _command_text(runner, argv):
    try:
        proc = runner(argv)
    except (OSError, subprocess.SubprocessError):
        return ""
    out = proc.stdout
    return out.decode("utf-8", "replace") if isinstance(out, bytes) else (out or "")


def _ipv4_or_none(text):
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError:
        return None


_IFACE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")


def current_network(runner=None, platform=None, toucher=None):
    """What can be read about the network this node's default route uses:
    {"gateway_ip", "gateway_mac", "broadcast"}, each only if it was found.
    Offered as defaults by `wol add router`; nothing here is trusted further.

    macOS: route -n get default, ifconfig <interface>. Linux: ip -4 route show
    default, ip -4 addr show dev <interface>. Windows: route print -4, of
    which only the numeric columns are read (the words are translated)."""
    platform = platform or sys.platform
    runner = runner or (lambda cmd: subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5))
    gateway = broadcast = None
    if platform.startswith("win"):
        rows = []
        for line in _command_text(runner, ["route", "print", "-4"]).splitlines():
            cells = line.split()
            if len(cells) >= 5 and all(_ipv4_or_none(c) for c in (cells[0], cells[1], cells[-2])) and cells[-1].isdigit():
                rows.append(cells)
        defaults = sorted((int(c[-1]), c) for c in rows if c[0] == c[1] == "0.0.0.0" and _ipv4_or_none(c[2]))
        if defaults:
            cells = defaults[0][1]
            gateway, iface = cells[2], ipaddress.IPv4Address(cells[-2])
            for c in rows:
                if c[-2] != str(iface) or c[1] in ("0.0.0.0", "255.255.255.255"):
                    continue
                try:
                    net = ipaddress.IPv4Network("%s/%s" % (c[0], c[1]))
                except ValueError:
                    continue
                if iface in net and not net.is_multicast:
                    broadcast = str(net.broadcast_address)
                    break
    else:
        linux = platform.startswith("linux")
        text = _command_text(runner, ["ip", "-4", "route", "show", "default"] if linux else ["route", "-n", "get", "default"])
        if linux:
            m = re.search(r"^default via (\S+) dev (\S+)", text, re.M)
            found = m.groups() if m else (None, None)
        else:
            g, i = re.search(r"^\s*gateway:\s*(\S+)", text, re.M), re.search(r"^\s*interface:\s*(\S+)", text, re.M)
            found = (g.group(1) if g else None, i.group(1) if i else None)
        gateway = _ipv4_or_none(found[0] or "")
        if gateway and found[1] and _IFACE_RE.fullmatch(found[1]):
            text = _command_text(runner, ["ip", "-4", "addr", "show", "dev", found[1]] if linux else ["ifconfig", found[1]])
            m = re.search(r"\binet \S+ (?:.*? )?(?:brd|broadcast) (\S+)", text)
            broadcast = _ipv4_or_none(m.group(1)) if m else None
    result = {}
    if gateway:
        result["gateway_ip"] = gateway
        (toucher or touch_host)(gateway)
        macs, _ = read_arp(gateway, runner, platform)
        if len(macs) == 1:
            result["gateway_mac"] = macs.pop()
        if broadcast:
            result["broadcast"] = broadcast
    return result


def magic_packet(mac):
    return b"\xff" * 6 + bytes.fromhex(normalize_mac(mac).replace(":", "")) * 16


def send_magic(mac, broadcast, port=WOL_PORT, count=WOL_COUNT, sock_factory=None):
    """Broadcast the magic packet. Raises OSError if the OS refuses to send."""
    sock_factory = sock_factory or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    pkt = magic_packet(mac)
    s = sock_factory()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for _ in range(count):
            s.sendto(pkt, (broadcast, port))
    finally:
        s.close()
    return len(pkt)


# ---------------------------------------------------------------------------
# Configuration paths
# ---------------------------------------------------------------------------

def config_dir():
    return os.environ.get("WOL_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".config", "wol")


def inventory_path():
    return os.path.join(config_dir(), "inventory.json")


def key_path():
    return os.path.join(config_dir(), "id_ed25519")


def self_name():
    """This node's name (a local file, never part of the shared inventory)."""
    path = os.path.join(config_dir(), "node")
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        return check_name(fh.read().strip(), "node name in %s" % path)


# ---------------------------------------------------------------------------
# Requests between nodes
#
# A node reaches another node only through `ssh <dest> "wol/<v> <op> [arg]"`
# with the wol key, whose authorized_keys line is
#   restrict,command="<python> -I <wol.py> serve"
# so the receiving side runs `serve`, which reads the request from
# SSH_ORIGINAL_COMMAND. Nothing is ever passed to a shell.
#
#   wol/1 wake <device>   receiver checks it is inside the device's network,
#                         broadcasts, never forwards further
#   wol/1 pull            receiver prints its inventory
#   wol/1 push            receiver reads an inventory from stdin (bounded)
#                         and merges it
#   wol/1 who             receiver says who is logged in on it (name and kind
#                         of session) and whether it takes the next two
#   wol/1 shutdown        receiver shuts itself down / restarts, if that was
#   wol/1 reboot          turned on on it (`wol setup power on`, see
#                         power_enabled), one minute later. Windows:
#                         shutdown /t 60. macOS and Linux: through sudo -n and the rule
#                         `wol setup power on` put in /etc/sudoers.d. No
#                         password anywhere; a request body (an older wol's
#                         password) is refused and nothing is run
#
#   wol/1 boot <device>   receiver restarts itself into another OS of the
#                         same machine: <device> is that OS's device entry
#                         (same MAC and router as the receiver's own device
#                         entry, with a UEFI boot entry). Only if that was
#                         turned on on it (`wol setup boot on`, a switch of
#                         its own, apart from the one for shutdown and
#                         reboot). This request selects the next start only.
#   wol/1 boot-mode <device> reports the receiver's configured choice for
#                         this target. An old receiver rejects this query.
#   wol/1 boot-order <device> restarts into another OS and makes it the UEFI
#                         default, only on an opted-in receiver. Like boot,
#                         it can hold the connection for "now" or "cancel".
#
# An older wol answers who, shutdown, reboot (before 0.2) and boot (before
# 0.4) with "ERR bad-request not a wol request".
#
# Response: first stdout line "OK <text>" or "ERR <code> <text>", then an
# optional body (pull, who). Exit status mirrors it.
# ---------------------------------------------------------------------------

PROTOCOL_VERSION = 1
REQUEST_MAX_LEN = 200
PUSH_READ_TIMEOUT = 10.0
SERVE_LOCK_WAIT = 5.0
SSH_CONNECT_TIMEOUT = 5
SSH_REQUEST_TIMEOUT = 30
SSH_NOT_SENT = 254     # the client failed before opening an SSH connection for a boot request

EXIT_OK, EXIT_TIMEOUT, EXIT_USAGE, EXIT_FAIL, EXIT_VERSION = 0, 1, 2, 3, 4

_REQ_VERSION_RE = re.compile(r"wol/([0-9]{1,3})(?: |\Z)")
_REQ_RE = re.compile(r"wol/1 (wake|pull|push|who|shutdown|reboot|boot|boot-mode|boot-order|cancel|shutdown-now|reboot-now|boot-now)"
                     r"(?: ([A-Za-z0-9][A-Za-z0-9._-]{0,62}))?")
NAMED_OPS = ("wake", "boot", "boot-mode", "boot-order", "boot-now")
# A shutdown, reboot or boot request that ends with " hold" (0.6) keeps its connection for the minute it schedules:
# the node then reads one line on it, "now" or "cancel". A Mac or Linux node refuses new logins as soon as a
# shutdown is scheduled (nologin, `man shutdown`), so within that minute no new connection gets through.
HOLD_OPS = ("shutdown", "reboot", "boot", "boot-order")
HOLD_WORDS = {b"now": "now", b"cancel": "cancel"}


class RequestError(Exception):
    def __init__(self, code, message, status=EXIT_USAGE):
        Exception.__init__(self, message)
        self.code, self.status = code, status


def parse_request(text):
    """(op, arg) from SSH_ORIGINAL_COMMAND, or raise RequestError."""
    return parse_request_full(text)[:2]


def parse_request_full(text):
    """(op, arg) from SSH_ORIGINAL_COMMAND, or raise RequestError. No shell, no splitting tricks."""
    if text is None:
        raise RequestError("bad-request", "no request (this key only serves wol requests)")
    if len(text) > REQUEST_MAX_LEN:
        raise RequestError("bad-request", "request too long")
    v = _REQ_VERSION_RE.match(text)        # version first, so a newer request says "update" whatever its shape
    if v and int(v.group(1)) != PROTOCOL_VERSION:
        raise RequestError("version", "request protocol %d, this wol speaks %d; update wol on the older node"
                           % (int(v.group(1)), PROTOCOL_VERSION), EXIT_VERSION)
    hold = False
    m = _REQ_RE.fullmatch(text)
    if text.endswith(" hold") and not (m and (m.group(1) in NAMED_OPS) == (m.group(2) is not None)):
        held = _REQ_RE.fullmatch(text[:-len(" hold")])      # "wol/1 boot hold" is the device hold, not held
        if held and held.group(1) in HOLD_OPS:
            m, hold = held, True
    if not m:
        raise RequestError("bad-request", "not a wol request")
    op, arg = m.group(1), m.group(2)
    if (op in NAMED_OPS) != (arg is not None):
        raise RequestError("bad-request", "%s need exactly one device name; the other requests take none"
                           % ", ".join(NAMED_OPS))
    return op, arg, hold


def format_request(op, arg=None, hold=False):
    text = ("wol/%d %s" % (PROTOCOL_VERSION, op) + (" %s" % check_name(arg, "device") if arg is not None else "")
            + (" hold" if hold else ""))
    if parse_request_full(text) != (op, arg, hold):         # never send what we would not accept as meant
        raise RequestError("bad-request", "not a wol request")
    return text


def _read_line(stream, limit, timeout):
    """One line (without its end) read within timeout: b"" at end of input,
    None if none came in time or it is longer than limit."""
    import threading
    box = {}
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        fd = None

    def reader():
        try:
            got = b""
            while b"\n" not in got and len(got) <= limit:
                chunk = os.read(fd, 1) if fd is not None else stream.read(1)
                if not chunk:
                    break
                got += chunk
            box["line"] = got
        except Exception:                         # a broken connection: as its end
            box["line"] = b""
    t = threading.Thread(target=reader, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive() or len(box["line"]) > limit:
        return None
    return box["line"].rstrip(b"\r\n") if box["line"].endswith(b"\n") else (b"" if not box["line"] else None)


def _read_limited(stream, limit, timeout):
    """Read at most limit+1 bytes within timeout (thread: works for pipes on every OS).

    A real stdin is read with os.read on its file descriptor: a daemon thread
    blocked inside BufferedReader.read would still hold the buffer's lock at
    interpreter shutdown and abort the process ("could not acquire lock").
    """
    import threading
    box = {}
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        fd = None

    def reader():
        try:
            if fd is None:
                box["data"] = stream.read(limit + 1)
                return
            chunks, size = [], 0
            while size <= limit:
                chunk = os.read(fd, min(65536, limit + 1 - size))
                if not chunk:
                    break
                chunks.append(chunk)
                size += len(chunk)
            box["data"] = b"".join(chunks)
        except Exception as exc:  # reported to the caller
            box["error"] = exc
    t = threading.Thread(target=reader, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        raise RequestError("timeout", "no inventory received within %.0fs" % timeout, EXIT_FAIL)
    if "error" in box:
        raise RequestError("read-failed", "%s" % box["error"], EXIT_FAIL)
    data = box.get("data") or b""
    if len(data) > limit:
        raise RequestError("too-large", "inventory larger than %d bytes" % limit)
    return data


def wake_here(name, inv, in_network_fn=None, send_fn=None):
    """Wake a device from this node only if this node is inside its network.
    Returns a message; raises RequestError. Never asks another node."""
    in_network_fn = in_network_fn or in_network
    send_fn = send_fn or send_magic
    devs, nets = live(inv, "dev"), live(inv, "net")
    if name not in devs:
        raise RequestError("unknown-device", "%s is not in the inventory" % name)
    dev = devs[name]
    if dev["net"] not in nets:
        raise RequestError("unknown-network", "network %s of %s is not in the inventory" % (dev["net"], name), EXIT_FAIL)
    net = nets[dev["net"]]
    inside, why = in_network_fn(net)
    if not inside:
        raise RequestError("not-in-network", "not inside %s: %s" % (dev["net"], why), EXIT_FAIL)
    try:
        send_fn(dev["mac"], net["broadcast"], net.get("port", WOL_PORT))
    except OSError as exc:
        raise RequestError("send-failed", "%s%s" % (exc, local_network_hint(exc)), EXIT_FAIL)
    return "sent %s (%s) -> %s:%d" % (name, dev["mac"], net["broadcast"], net.get("port", WOL_PORT))


# ---- who is logged in, shutdown, reboot (what serve runs on its own machine) ----
#
# The programs serve starts for who, shutdown and reboot are started only
# here, each by its absolute path and with an environment made here: nothing
# of it comes from the session (PATH, SystemRoot, ... of an ssh session must
# not be able to choose the program or steer it). Nothing is passed to a
# shell. (The one other program serve starts is older: wake looks up the
# gateway with `arp` or `ip`, found through PATH with the session's
# environment, see read_arp. With sshd's defaults a session cannot set PATH.)

QUERY_TIMEOUT = 5.0          # who / quser / boot entry queries
QUERY_OUTPUT_LIMIT = 65536
POWER_RUN_TIMEOUT = 10.0     # how long the program that schedules the shutdown may take to return
HOLD_TIMEOUT = 90.0          # how long a held request waits for its line: the minute, and the node is down by then
POWER_DELAY = 60             # seconds every OS waits before it goes down: the answer gets back first, and people
                             # at the machine have a minute (Windows: shutdown /t 60, macOS and Linux: shutdown +1)
POWER_OPS = ("shutdown", "reboot")
NOW_OPS = ("shutdown-now", "reboot-now")   # (0.6) what is scheduled happens at once: only while one is scheduled
WHO_KINDS = ("console", "remote", "terminal", "disconnected", "other")
POSIX_PROGRAM_ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}


def _win_values():
    """(system folder, Windows folder, computer name) as Windows itself gives
    them; "" for one it does not give."""
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    def folder(function):
        buf = ctypes.create_unicode_buffer(260)
        n = getattr(k32, function)(buf, 260)
        return buf.value if 0 < n < 260 else ""
    # ComputerNamePhysicalNetBIOS (4): the name of this machine itself. GetComputerNameW can be made to answer
    # with another name through the environment (the cluster "network name" mechanism it documents).
    buf, size = ctypes.create_unicode_buffer(64), ctypes.c_uint32(64)
    name = buf.value if k32.GetComputerNameExW(4, buf, ctypes.byref(size)) else ""
    return folder("GetSystemDirectoryW"), folder("GetSystemWindowsDirectoryW"), name


def system_programs(os_name=None, win_values=None):
    """({what: absolute path of the program}, the environment it gets).
    Windows: shutdown.exe ends with error 203 without COMPUTERNAME in its
    environment (measured); the values are the ones the API gives."""
    os_name = os_name or this_os()
    if os_name in POSIX_POWER:
        return {"who": "/usr/bin/who", "sudo": SUDO, "power": POSIX_POWER[os_name]}, dict(POSIX_PROGRAM_ENV)
    if os_name != "windows":
        return {"who": "/usr/bin/who"}, dict(POSIX_PROGRAM_ENV)
    system, windows, computer = (win_values or _win_values)()
    if not (system and windows and computer):     # never a path like "\\quser.exe"
        raise RequestError("local-setup", "Windows did not say where its system folder is or what the computer is called",
                           EXIT_FAIL)
    return ({"who": system + "\\quser.exe", "power": system + "\\shutdown.exe", "bcdedit": system + "\\bcdedit.exe"},
            {"SystemRoot": windows, "windir": windows, "PATH": system, "COMPUTERNAME": computer})


class QueryTimeout(RequestError):
    """The program ran but was killed before reporting a result."""


def run_query(argv, env, timeout=None):
    """Run a program whose output is wanted: (exit status, stdout, stderr).
    One that does not end in time is killed, and that is an error."""
    timeout = QUERY_TIMEOUT if timeout is None else timeout
    what = argv[0].replace("\\", "/").rsplit("/", 1)[-1]
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    except OSError as exc:
        raise RequestError("query-failed", "cannot run %s (%s)" % (what, type(exc).__name__), EXIT_FAIL)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.communicate(timeout=2)
        raise QueryTimeout("query-failed", "%s did not answer within %.0fs" % (what, timeout), EXIT_FAIL)
    return proc.returncode, out[:QUERY_OUTPUT_LIMIT], err[:4096]


def run_power(argv, env, timeout=None):
    """Run the program that shuts the machine down. Its output is not read
    and it gets no pipe, so a process it leaves behind cannot keep this call
    waiting. Returns its exit status, or None if it has not ended within
    timeout: it is left alone then, and whether it took effect is not known."""
    timeout = POWER_RUN_TIMEOUT if timeout is None else timeout
    what = argv[0].replace("\\", "/").rsplit("/", 1)[-1]
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    except OSError as exc:
        raise RequestError("power-failed", "cannot run %s (%s)" % (what, type(exc).__name__), EXIT_FAIL)
    try:
        return proc.wait(timeout)
    except subprocess.TimeoutExpired:
        return None


# Shutdown and reboot are answered only by a node on which they were turned
# on, by a command run as that node's own account (`wol setup power on`). The
# switch is one file in that account's home, never part of the shared list,
# and nothing a holder of the wol key can send creates it.

def account_home():
    """The home folder of the account this process runs as, as the system
    records it; "" if it cannot be told. Not from the environment: HOME and,
    on Windows, USERPROFILE (which os.path.expanduser follows) are what a
    session may be allowed to set."""
    if os.name == "posix":
        import pwd
        try:
            return pwd.getpwuid(os.getuid()).pw_dir
        except KeyError:
            return ""
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    k32.GetCurrentProcess.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    advapi.OpenProcessToken.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
    userenv.GetUserProfileDirectoryW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
    token = ctypes.c_void_p()
    if not advapi.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(token)):      # TOKEN_QUERY
        return ""
    try:
        buf, size = ctypes.create_unicode_buffer(1024), ctypes.c_uint32(1024)
        return buf.value if userenv.GetUserProfileDirectoryW(token, buf, ctypes.byref(size)) else ""
    finally:
        k32.CloseHandle(token)


SWITCHES = ("power", "boot")    # power: shutdown and reboot requests; boot: restarting into another OS (0.4)
POSIX_POWER_MEANING = ("Every node whose wol key is registered for this account can now shut this machine down or "
                       "restart it, one minute after asking, and within that minute have it done at once or cancel it "
                       "(a cancel stops whatever shutdown is scheduled here); no password is sent. The sudo rule lets "
                       "this account run those commands without a password, also from a shell of this account without "
                       "wol.")


def switch_meaning(which, os_name):
    """What turning a switch on means on this OS (said by `wol setup <switch> on`)."""
    if which == "power":
        return {"windows": "Every node whose wol key is registered for this account can now shut this machine "
                           "down or restart it, one minute after asking, and within that minute have it done at once "
                           "or cancel it (a cancel stops whatever shutdown is scheduled here; Windows asks for no "
                           "password).",
                "macos": POSIX_POWER_MEANING, "linux": POSIX_POWER_MEANING}.get(
            os_name, "This version of wol does not shut down or restart a %s node: the switch has no effect here."
                     % os_name)
    if os_name == "macos":
        return "This version of wol does not restart a macOS node into another OS: the switch has no effect here."
    return ("Every node whose wol key is registered for this account can now restart this machine, one minute after "
            "asking (wol asks the person who sends it first), into another OS of it that has a device entry with a boot "
            "entry (same MAC and router as this node's own device entry), and within that minute have it done at once "
            "or cancel it. Shutdown and reboot requests are not affected (wol setup power)."
            + boot_setup_note(os_name))


def boot_setup_note(os_name):
    """What else the OS needs for it (the Linux sudo lines, the Windows administrator)."""
    return {"windows": " The account has to be an administrator (bcdedit).",
            "linux": " The account needs sudo lines for it (below)."}.get(os_name, "")


def switch_path(which):
    """Where a switch is; "" if the home folder cannot be told. The command
    that sets it and serve both ask here, so they can never mean two files."""
    assert which in SWITCHES
    home = account_home()
    return os.path.join(home, ".config", "wol", which) if home else ""


def power_flag_path():
    return switch_path("power")


def boot_flag_path():
    return switch_path("boot")


BOOT_MODES = ("next", "order")


def boot_local_path(name):
    parent = os.path.dirname(boot_flag_path())
    if not parent:
        raise RequestError("local-setup", "cannot find this account's Wol configuration directory", EXIT_FAIL)
    return os.path.join(parent, name)


def boot_mode():
    path = boot_local_path("boot-mode")
    try:
        info = _stat_or_none(path, os.lstat)
        if info is None:
            return "next"
        if stat.S_ISREG(info.st_mode):
            with open(path, "rb") as fh:
                raw = fh.read(16)
            for mode in BOOT_MODES:
                if raw == (mode + "\n").encode("ascii"):
                    return mode
    except OSError as exc:
        raise RequestError("local-setup", "cannot read the local boot mode (%s)" % type(exc).__name__, EXIT_FAIL) from exc
    raise RequestError("local-setup", "invalid local boot mode; set it with wol setup boot mode", EXIT_FAIL)


def write_boot_setting(path, data):
    directory = os.path.dirname(path)
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".boot-", dir=directory)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    except OSError as exc:
        raise RequestError("local-setup", "cannot save the local boot setting (%s)" % type(exc).__name__, EXIT_FAIL) from exc


def power_look(path=None):
    """(state, why) of the switch: "on" (a plain file is there), "off"
    (nothing is there), "in the way" (something else is there), "unknown"
    (it cannot be looked at, or the home folder cannot be told). The one
    look for `wol setup power` and for serve."""
    path = power_flag_path() if path is None else path
    if not path:
        return "unknown", "the home folder of this account could not be found"
    try:
        info = _stat_or_none(path, os.lstat)
    except OSError as exc:
        return "unknown", "%s cannot be looked at (%s)" % (path, type(exc).__name__)
    if info is None:
        return "off", ""
    if not stat.S_ISREG(info.st_mode):
        return "in the way", "%s is not a plain file" % path
    return "on", ""


def power_enabled(path=None):
    """(on?, why it is not when it is not simply off). Only "on" is on:
    serve refuses in every other state."""
    state, why = power_look(path)
    return state == "on", why


def boot_enabled(path=None):
    """The same for the boot switch (`wol setup boot on`)."""
    state, why = power_look(boot_flag_path() if path is None else path)
    return state == "on", why


# ---- Shutdown and reboot on macOS and Linux: a sudoers file of this account ----
#
# `wol setup power on` puts one file into /etc/sudoers.d (through sudo, which
# asks for the password itself: wol never sees it) that lets this account, and
# no other, run exactly the commands of posix_power_argv without a password
# (shutdown and reboot in a minute and at once, and cancelling what is
# scheduled); `wol setup power off` takes it away again. serve runs them with
# sudo -n: no password is read, sent or kept anywhere. sudoers cannot tell
# what started a command, so whoever has a shell as this account can run the
# same commands; the wol key reaches them only through serve, which runs the
# "at once" ones only while a shutdown or restart is already scheduled.

POSIX_POWER = {"macos": "/sbin/shutdown", "linux": "/usr/sbin/shutdown"}
# Cancelling: macOS has no option for it, man shutdown: "A scheduled shutdown can be canceled by killing the shutdown
# process"; systemd: shutdown -c. Neither tells whose it was: what anyone scheduled is cancelled.
POSIX_CANCEL = {"macos": ["/usr/bin/pkill", "-x", "shutdown"], "linux": ["/usr/sbin/shutdown", "-c"]}
PGREP = "/usr/bin/pgrep"
SYSTEMD_SCHEDULED = "/run/systemd/shutdown/scheduled"   # logind writes it while a shutdown is scheduled (MODE=...)
RULE_OPS = POWER_OPS + NOW_OPS + ("cancel",)   # the commands of the sudo rule of wol setup power on
RULE_OPS_05 = POWER_OPS                        # the rule of wol 0.5: replaced by wol setup power on, removed by off
POSIX_POWER_DELAY = POWER_DELAY // 60   # minutes (shutdown +1): `now` could end the session before the answer is out
SUDO = "/usr/bin/sudo"
VISUDO = "/usr/sbin/visudo"
SUDOERS_DIR = "/etc/sudoers.d"
SUDOERS_MAX = 4096
POWER_BODY_MAX = 1024        # an older wol sent a Mac its password as the request body: read only to be refused
POWER_BODY_TIMEOUT = 10.0


def posix_power_argv(os_name, op):
    """The command a macOS or Linux node runs (after sudo -n) for op (RULE_OPS)."""
    if op == "cancel":
        return list(POSIX_CANCEL[os_name])
    return [POSIX_POWER[os_name], "-h" if op.startswith("shutdown") else "-r",
            "now" if op in NOW_OPS else "+%d" % POSIX_POWER_DELAY]


# Names that sudoers reads as something other than one account where the line starts: ALL (every account), an alias
# (capital letters, digits and _, starting with a capital letter: whatever User_Alias of that name holds) and the
# words that start a line of another kind.
SUDOERS_NOT_ONE_USER = re.compile(r"[A-Z][A-Z0-9_]*|Defaults|User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|Cmd_Alias")


def sudoers_user(user):
    """user if it can go into a sudoers line as that one account, and into the
    name of a file in /etc/sudoers.d as it is, else None (sudo skips files
    whose name has a dot)."""
    return user if USER_RE.fullmatch(user) and "." not in user and not SUDOERS_NOT_ONE_USER.fullmatch(user) else None


def power_sudoers_path(user):
    return "%s/wol-power-%s" % (SUDOERS_DIR, user)


def power_sudoers_rule(os_name, ops=RULE_OPS):
    """What `sudo -l` lists for the line of power_sudoers_text."""
    return "(root) NOPASSWD: " + ", ".join(" ".join(posix_power_argv(os_name, op)) for op in ops)


def power_sudoers_text(os_name, user, ops=RULE_OPS):
    """The whole file, as bytes: what is put there and what has to be there to be taken away again
    (ops=RULE_OPS_05: the file of wol 0.5, byte for byte)."""
    return ("# wol: lets %s shut this machine down or restart it without a password. Put here by wol setup power on;\n"
            "# wol setup power off removes it (only while it is exactly this).\n"
            "%s ALL=%s\n" % (user, user, power_sudoers_rule(os_name, ops))).encode("ascii")


def run_sudo_power(argv, env, timeout=None):
    """Run sudo -n with the command that shuts this machine down. Nothing is
    on its standard input; what it writes to standard error goes to a file
    (not a pipe: a process the command leaves behind cannot keep this call
    waiting) and is returned, cut short. (exit status or None if it has not
    ended within timeout - it is left alone then -, what it wrote)."""
    timeout = POWER_RUN_TIMEOUT if timeout is None else timeout
    with tempfile.TemporaryFile() as errfile:
        try:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=errfile, env=env)
        except OSError as exc:
            raise RequestError("power-failed", "cannot run sudo (%s)" % type(exc).__name__, EXIT_FAIL)
        try:
            status = proc.wait(timeout)
        except subprocess.TimeoutExpired:
            status = None
        errfile.seek(0)
        return status, errfile.read(4096)


def posix_power(op, os_name, stdin, sudo=None, programs=None):
    """Shut this Mac or Linux machine down or restart it in a minute. Returns
    the text of the answer; raises RequestError."""
    try:
        body = _read_limited(stdin, POWER_BODY_MAX, POWER_BODY_TIMEOUT) if stdin is not None else b""
    except RequestError:
        body = None
    if body != b"":                               # an older wol sending a password, or something else: nothing is run
        raise RequestError("password-not-taken", "this version of wol takes no password and ran nothing; update wol on "
                           "the node that asked", EXIT_FAIL)
    _posix_sudo(op, os_name, sudo, programs, "the %s is going to happen" % op, "the %s was scheduled" % op)
    return "%s in %d minute" % (op, POSIX_POWER_DELAY)


def _posix_sudo(op, os_name, sudo, programs, happens, done, nothing_status=None):
    """Run the command of op through sudo -n; raise RequestError unless it
    ended with 0 (or with nothing_status: then False is returned)."""
    paths, env = (programs or system_programs)(os_name)
    status, errtext = (sudo or run_sudo_power)([paths["sudo"], "-n"] + posix_power_argv(os_name, op), env)
    if status is None:
        raise RequestError("power-unknown", "sudo had not ended after %.0fs; whether %s is not known"
                           % (POWER_RUN_TIMEOUT, happens), EXIT_FAIL)
    if status != 0 and b"a password is required" in errtext:
        raise RequestError("no-sudo-rule", "sudo would need a password for it here, so nothing happened (on that "
                           "node, as the account wol logs in as: wol setup power on%s)"
                           % (" - a rule from an older wol has no %s" % ("cancel" if op == "cancel" else "now")
                              if op not in POWER_OPS else ""), EXIT_FAIL)
    if status == nothing_status and status not in (None, 0) and b"sudo:" not in errtext:
        return False
    if status != 0:
        raise RequestError("power-failed", "sudo exited %d; it did not report that %s" % (status, done), EXIT_FAIL)
    return True


def posix_pending(os_name, query=None, scheduled=None):
    """Whether a shutdown or restart is scheduled on this Mac or Linux
    machine: None if not; else "shutdown" or "reboot" if it can be told
    which, "" if not (macOS: a shutdown process is running)."""
    if os_name == "macos":
        status, _, _ = (query or run_query)([PGREP, "-x", "shutdown"], dict(POSIX_PROGRAM_ENV))
        if status not in (0, 1):
            raise RequestError("query-failed", "pgrep exited %d" % status, EXIT_FAIL)
        return "" if status == 0 else None
    scheduled = scheduled or SYSTEMD_SCHEDULED
    try:
        with open(scheduled, "rb") as fh:
            text = fh.read(4096)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RequestError("query-failed", "cannot read %s (%s)" % (scheduled, type(exc).__name__), EXIT_FAIL)
    mode = re.search(rb"(?m)^MODE=([A-Za-z-]{1,20})\r?$", text)
    return {b"poweroff": "shutdown", b"halt": "shutdown", b"reboot": "reboot"}.get(mode.group(1), "") if mode else ""


def _refuse_unless_pending(pending, kind):
    if pending is None:
        raise RequestError("nothing-pending", "no shutdown or restart is scheduled here, so nothing was done at once",
                           EXIT_FAIL)
    if pending and pending != kind:
        raise RequestError("nothing-pending", "what is scheduled here is a %s, not a %s; nothing was done at once"
                           % (pending, kind), EXIT_FAIL)


def posix_now(op, os_name, sudo=None, programs=None, query=None, scheduled=None):
    """shutdown-now / reboot-now on a Mac or Linux node: only while one is scheduled."""
    kind = op[:-len("-now")]
    _refuse_unless_pending(posix_pending(os_name, query, scheduled), kind)
    _posix_sudo(op, os_name, sudo, programs, "the %s is happening now" % kind, "the %s is happening now" % kind)
    return "%s now" % kind


def posix_cancel(os_name, sudo=None, programs=None, query=None, scheduled=None):
    """Cancel what is scheduled on a Mac or Linux node. True if something was."""
    if os_name == "macos":                        # pkill ends with 1 when no process matched
        return _posix_sudo("cancel", os_name, sudo, programs, "it was cancelled", "it was cancelled", nothing_status=1)
    try:                                          # shutdown -c ends with 0 either way (systemd)
        pending = posix_pending(os_name, query, scheduled)
    except RequestError:                          # not known; the cancel is run all the same (a failed one keeps it)
        pending = ""
    _posix_sudo("cancel", os_name, sudo, programs, "it was cancelled", "it was cancelled")
    return None if pending == "" else pending is not None


def run_on_terminal(argv):
    """Run a program on this terminal - sudo asks for its password there - and
    return (exit status, what it wrote to standard output); (None, "") if it
    cannot be started. Only for commands a person runs, never for serve."""
    try:
        proc = subprocess.run(argv, stdout=subprocess.PIPE)
    except OSError:
        return None, ""
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def sudo_rules():
    """What `sudo -k -n -l` lists for this account (sudo asks for no password
    and uses no earlier one), or None if it does not list anything that way."""
    try:
        status, out, _ = run_query([SUDO, "-k", "-n", "-l"], dict(POSIX_PROGRAM_ENV))
    except RequestError:
        return None
    return out.decode("utf-8", "replace") if status == 0 else None


def sudo_nopasswd(rules):
    """The commands that `sudo -l` (rules: its text) lists as run as root
    without a password, each as one string with single spaces. sudo may
    wrap a long entry onto indented lines, so the listing is read as one
    run of words: an entry is "(root) NOPASSWD: a, b, ..." up to the next
    "(" that starts another entry. Run as root or as ALL (also "(ALL : ALL)");
    a plain "ALL" among them lets every command (see sudo_lets)."""
    words = " ".join(rules.split())
    found = set()
    for m in re.finditer(r"\((?:root|ALL)(?: : [A-Za-z_][A-Za-z0-9_-]*)?\) NOPASSWD: (.*?)(?= \(|$)", words):
        found.update(command.strip() for command in m.group(1).split(", "))
    return found


def power_rule_applies(os_name, rules, ops=RULE_OPS):
    """True if sudo lets this account run the commands of ops (by default those of power_sudoers_text) without a
    password, False if not, None if it cannot be told."""
    if rules is None:
        return None
    listed = sudo_nopasswd(rules)
    return all(sudo_lets(listed, posix_power_argv(os_name, op)) for op in ops)


def sudo_lets(listed, argv):
    """Whether the commands of sudo_nopasswd include argv: exactly, or as ALL."""
    return "ALL" in listed or " ".join(argv) in listed


def _sudoers_file_look(path):
    """"absent", "present" or "unknown" (it cannot be looked at as this account)."""
    try:
        return "present" if _stat_or_none(path, os.lstat) is not None else "absent"
    except OSError:
        return "unknown"


def power_sudoers_root(argv, out, os_name=None, uid=None, environ=None, check=None):
    """`wol setup power-sudoers on|off`, run as root through sudo by wol setup
    power on|off: puts the file of the account that ran sudo (SUDO_UID) in
    place, or takes it away. Never touches a file that is not exactly what
    wol writes for that account (or what wol 0.5 wrote: that one is replaced
    by on and removed by off). Writes one word: placed, replaced, already,
    different, removed, absent, invalid or kept (not accepted; the file of
    0.5 was put back). (The two visudo checks are run here, as root;
    nothing else is.)"""
    os_name, environ = os_name or this_os(), os.environ if environ is None else environ
    check = check or (lambda a: run_query(a, dict(POSIX_PROGRAM_ENV), timeout=30)[0])
    _need(argv in (["on"], ["off"]), "usage: wol setup power-sudoers on|off  (run by wol setup power, through sudo)")
    _need((os.getuid() if uid is None else uid) == 0 and os_name in POSIX_POWER and environ.get("SUDO_UID", "").isdigit(),
          "wol setup power-sudoers is run by wol setup power on|off through sudo, as root")
    import pwd
    try:
        user = sudoers_user(pwd.getpwuid(int(environ["SUDO_UID"])).pw_name)
    except KeyError:
        user = None
    _need(user is not None, "the account that ran sudo has no name that can go into a sudoers file")
    path, want = power_sudoers_path(user), power_sudoers_text(os_name, user)
    old = power_sudoers_text(os_name, user, RULE_OPS_05)
    info = _stat_or_none(path, os.lstat)
    have = None
    if info is not None and stat.S_ISREG(info.st_mode) and info.st_size <= SUDOERS_MAX:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as fh:
            have = fh.read(SUDOERS_MAX + 1)
    if argv == ["off"]:
        if info is None:
            result = "absent"
        elif have in (want, old):
            os.unlink(path)
            result = "removed"
        else:
            result = "different"
        out.write(result + "\n")
        return EXIT_OK
    if info is not None and have != old:
        out.write("already\n" if have == want else "different\n")
        return EXIT_OK
    replacing = info is not None
    put = _power_sudoers_put(path, want, replacing, check)
    if put != "ok":
        if put == "whole" and replacing:          # the rule of 0.5 goes back: shutdown and reboot keep working
            _power_sudoers_put(path, old, True, check)
        elif put == "whole":
            os.unlink(path)
        out.write("kept\n" if replacing else "invalid\n")      # ("file": the old one was never touched)
        return EXIT_OK
    out.write("replaced\n" if replacing else "placed\n")
    return EXIT_OK


def _power_sudoers_put(path, content, replace, check):
    """Put content at path (as root) and check the whole sudo configuration:
    "ok", "file" (visudo did not accept the file: nothing was put at path)
    or "whole" (it is at path, but the whole configuration is not accepted). Written under a name with a dot (sudo reads
    no such file) and checked first: a file that is not complete or not
    valid is never where sudo reads it. A new file is linked to its name
    (link does not replace a file that came there meanwhile); the file of
    0.5 is replaced with rename."""
    tmp = os.path.join(SUDOERS_DIR, ".wol-power-new-%s" % os.urandom(6).hex())
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o440)
    try:
        try:
            os.fchown(fd, 0, 0)
            os.fchmod(fd, 0o440)
            os.write(fd, content)
            os.fsync(fd)
        finally:
            os.close(fd)
        if check([VISUDO, "-c", "-q", "-f", tmp]) != 0:
            return "file"
        if replace:
            os.rename(tmp, path)
        else:
            os.link(tmp, path)
    finally:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
    try:
        whole = check([VISUDO, "-c", "-q"])       # the whole configuration as sudo reads it now
    except (RequestError, OSError):               # not started or not ended: not taken as valid
        whole = None
    return "ok" if whole == 0 else "whole"


def _power_sudoers_step(action, terminal=None):
    """Run power_sudoers_root through sudo; its word, or None if sudo did not run it to the end."""
    status, text = (terminal or run_on_terminal)(
        [SUDO, sys.executable, "-I", os.path.abspath(__file__), "setup", "power-sudoers", action])
    word = text.strip()
    return word if status == 0 and word in ("placed", "replaced", "already", "different", "removed", "absent",
                                            "invalid", "kept") else None


def power_sudoers_on(out, os_name, terminal=None, rules=None, exists=None):
    """The sudo rule for wol setup power on (macOS, Linux). Raises
    LocalConfigError - and then the switch stays off - unless sudo, after
    it, lets this account run the commands without a password."""
    user = sudoers_user(account_user())
    if user is None:
        raise LocalConfigError("the name of this account (%r) cannot go into a sudoers file as one account "
                               "(letters, digits, _ and -, no dot, not ALL or capitals only); shutdown and reboot stay off" % account_user())
    for program in (SUDO, VISUDO, POSIX_POWER[os_name]):
        if not (exists or os.path.exists)(program):
            raise LocalConfigError("%s is not there; shutdown and reboot stay off" % program)
    path = power_sudoers_path(user)
    out.write("This account also needs a sudo rule for exactly these commands. wol puts it in %s through sudo, which "
              "asks for this account's password (wol does not see it):\n  %s ALL=%s\n"
              % (path, user, power_sudoers_rule(os_name)))
    out.flush()
    word = _power_sudoers_step("on", terminal)
    if word == "kept":
        raise OldRuleKept("visudo did not accept the new rule; the rule of wol 0.5 is in %s as before; shutdown and "
                          "reboot stay off" % path)
    if word not in ("placed", "replaced", "already"):
        raise LocalConfigError({
            None: "sudo did not put %s in place (refused, or no password was given); nothing was changed" % path,
            "different": "%s is there with something else in it; wol leaves it alone. Look at it (sudo cat %s) and "
                         "remove it by hand if it is not needed" % (path, path),
            "invalid": "visudo did not accept the rule; nothing was left in %s" % SUDOERS_DIR}[word]
            + "; shutdown and reboot stay off")
    applies = power_rule_applies(os_name, (rules or sudo_rules)())
    if not applies:
        undone = ""
        if word in ("placed", "replaced"):
            undone = ("; it was taken away again" if _power_sudoers_step("off", terminal) in ("removed", "absent") else
                      "; it could not be taken away again, so it may still let this account run the commands "
                      "without a password (remove it by hand: sudo rm %s)" % path)
        raise LocalConfigError(("sudo does not apply %s (does /etc/sudoers read %s, with an includedir line?)" % (
            path, SUDOERS_DIR) if applies is False else "sudo -n -l did not list what this account may run, so wol "
            "cannot tell whether sudo applies %s" % path) + "%s; shutdown and reboot stay off" % undone)
    out.write("sudo rule: %s (%s)\n" % ({"placed": "in place", "replaced": "in place (the rule of wol 0.5 was replaced)"}
                                         .get(word, "already in place"), path))


def power_sudoers_off(out, err, terminal=None):
    """Take the sudo rule away for wol setup power off. Returns False if it may still be there."""
    user = sudoers_user(account_user())
    if user is None:
        return True
    path = power_sudoers_path(user)
    if _sudoers_file_look(path) == "absent":
        out.write("sudo rule: not there (%s)\n" % path)
        return True
    out.write("wol takes away %s through sudo, which asks for this account's password:\n" % path)
    out.flush()
    word = _power_sudoers_step("off", terminal)
    if word in ("removed", "absent"):
        out.write("sudo rule: %s (%s)\n" % ("removed" if word == "removed" else "not there", path))
        return True
    err.write("wol: %s was not removed (%s); it may still let this account run the commands without a password. "
              "Remove it by hand: sudo rm %s\n" % (path, "it has something else in it" if word == "different" else
                                                   "sudo did not run to the end", path))
    return False


def power_sudoers_status(out, os_name, rules=None):
    """The lines `wol setup power` adds on macOS and Linux."""
    user = sudoers_user(account_user())
    if user is None:
        out.write("sudo rule: this account's name cannot go into a sudoers file\n")
        return
    path, listed = power_sudoers_path(user), (rules or sudo_rules)()
    look = {"present": "is there", "absent": "is not there", "unknown": "cannot be looked at as this account"}
    applies = power_rule_applies(os_name, listed)
    out.write("sudo rule: %s %s; sudo %s\n" % (
        path, look[_sudoers_file_look(path)],
        "lets this account run the commands without a password" if applies else
        "does not let this account run them without a password" if applies is False else
        "cannot be asked without a password whether it lets this account run them"))
    if applies is False and power_rule_applies(os_name, listed, RULE_OPS_05):
        out.write("note: sudo lists the rule of wol 0.5 (shutdown and reboot in a minute only): cancelling and doing it "
                  "at once do not work until wol setup power on is run again here\n")
    if os_name == "linux":
        argvs = linux_boot_argvs("")
        restart = " ".join(argvs[2])
        seen = None if listed is None else restart in sudo_nopasswd(listed)
        # (shutdown -r +1 and -c are in this rule as well, so only systemctl reboot shows the boot lines)
        out.write("note: the sudo lines of wol setup boot (%s) let this account run %s, %s and %s without a password "
                  "whatever this switch says%s\n" % (SUDOERS_FILE, restart, " ".join(argvs[3]), " ".join(argvs[4]),
                                                     {True: "; sudo lists the systemctl reboot line now",
                                                      False: "; sudo does not list the systemctl reboot line now",
                                                      None: ""}[seen]))


def _login_name(text):
    """True for a name that can go into an answer as it is: no blank, no
    control character, nothing that could not be decoded, at most 64."""
    return 0 < len(text) <= 64 and text.isprintable() and not any(ch.isspace() for ch in text) and "\ufffd" not in text


def parse_who(text):
    """([(name, kind)], sessions that could not be read) from `who` on macOS
    or Linux (LC_ALL=C): name, line, time, and the remote host in brackets
    when there is one. Only the name and the kind of line leave this node."""
    users, unparsed = [], 0
    for row in text.splitlines():
        if not row.strip():
            continue
        parts = row.split()
        if row[:1].isspace() or len(parts) < 3 or not _login_name(parts[0]):
            unparsed += 1
            continue
        line, last = parts[1], parts[-1]
        if line == "console" or re.fullmatch(r"(tty|seat)[0-9]+", line):    # seatN: a graphical session (systemd-logind)
            kind = "console"
        elif re.fullmatch(r"\(.+\)", last) and not last.startswith("(:"):
            kind = "remote"
        else:
            kind = "terminal"
        users.append((parts[0], kind))
    return users, unparsed


def parse_quser(text):
    """The same from Windows `quser`: a header line, then one line per
    session: [>]name, session name (none when disconnected), id, state, ..."""
    rows = [row for row in text.splitlines() if row.strip()]
    users, unparsed = [], 0
    for row in rows[1:]:
        parts = row.strip().lstrip(">").split()
        session = None if len(parts) > 1 and parts[1].isdigit() else parts[1] if len(parts) > 1 else ""
        rest = parts[1:] if session is None else parts[2:]
        if not parts or not _login_name(parts[0]) or session == "" or len(rest) < 2 or not rest[0].isdigit():
            unparsed += 1
            continue
        kind = ("disconnected" if session is None else "console" if session.lower().startswith("console")
                else "remote" if session.lower().startswith("rdp") else "other")
        users.append((parts[0], kind))
    return users, unparsed


def who_here(os_name=None, query=None, programs=None, asking=None, me=None):
    """Who is logged in on this machine: ([(name, kind)], unreadable sessions).
    "Nobody" is said only when the program said so in the form that is known;
    anything else that cannot be read is an error, never "nobody". On Linux,
    `who` also lists the ssh session without a terminal that a request comes
    in on (measured on Fedora 45: "<account> sshd <time> (<address>)"): one
    such line of this account from the address in asking (SSH_CONNECTION) is
    left out - when there are more, the others count."""
    os_name = os_name or this_os()
    paths, env = (programs or system_programs)(os_name)
    status, out, err = (query or run_query)([paths["who"]], env)
    text = out.decode("utf-8", "replace")
    if os_name == "windows":
        if not text.strip():                      # measured: exit 1, nothing on stdout, this on stderr
            if status == 1 and b"No User exists for" in err:
                return [], 0
            raise RequestError("query-failed", "quser listed nothing and did not say that nobody is logged in (exit %d)"
                               % status, EXIT_FAIL)
        users, unparsed = parse_quser(text)
        if not users and not unparsed:
            raise RequestError("query-failed", "quser printed something that is not a list of sessions", EXIT_FAIL)
        return users, unparsed
    if status != 0:
        raise RequestError("query-failed", "who exited %d" % status, EXIT_FAIL)
    if os_name == "linux" and asking:
        text = _without_own_session(text, asking.split(" ")[0], account_user() if me is None else me)
    return parse_who(text)


def _without_own_session(text, address, me):
    """The who text without the first line of the request's own session."""
    rows = text.split("\n")
    for i, row in enumerate(rows):
        parts = row.split()
        if not row[:1].isspace() and len(parts) >= 3 and parts[0] == me and parts[1] == "sshd" and \
                parts[-1] == "(%s)" % address:
            return "\n".join(rows[:i] + rows[i + 1:])
    return text


def power_here(op, os_name=None, power=None, programs=None, stdin=None, sudo=None):
    """Shut this machine down or restart it. Returns the text of the answer."""
    os_name = os_name or this_os()
    if not power_enabled()[0]:                    # before anything else: nothing is run, nothing is read
        raise RequestError("power-off", "shutdown and reboot are turned off on this node (on that node: wol setup "
                           "power on)", EXIT_FAIL)
    if os_name in POSIX_POWER:
        return posix_power(op, os_name, stdin, sudo, programs)
    if os_name != "windows":
        raise RequestError("unsupported", "%s of a %s node is not in this version of wol" % (op, os_name), EXIT_FAIL)
    paths, env = (programs or system_programs)(os_name)
    status = (power or run_power)(windows_power_argv(paths["power"], op), env)
    if status is None:
        raise RequestError("power-unknown", "shutdown.exe had not ended after %.0fs; whether the %s is going to happen "
                           "is not known" % (POWER_RUN_TIMEOUT, op), EXIT_FAIL)
    if status != 0:
        # What the two numbers mean as Windows system error codes. That shutdown.exe ends with exactly them in those
        # situations was not measured (measured: 1116 for /a with nothing pending, 203 without COMPUTERNAME), and
        # what a non-zero exit leaves scheduled is not documented: the answer says only what is known.
        why = {1190: " (as a Windows error code: a shutdown has already been scheduled)",
               1115: " (as a Windows error code: a shutdown is in progress)"}
        raise RequestError("power-failed", "shutdown.exe exited %d%s; it did not report that the %s was scheduled"
                           % (status, why.get(status, ""), op), EXIT_FAIL)
    return "%s in %d minute" % (op, POWER_DELAY // 60)


def windows_power_argv(program, op, delay=POWER_DELAY):
    if op == "cancel":
        return [program, "/a"]
    return [program, "/s" if op == "shutdown" else "/r", "/t", "%d" % delay,
            "/c", "wol: %s asked for by a wol node" % op]


WINDOWS_NOTHING_PENDING = 1116     # shutdown /a with nothing scheduled (measured, wol 0.5.0)


def _windows_run(power, argv, env, what):
    status = (power or run_power)(argv, env)
    if status is None:
        raise RequestError("power-unknown", "shutdown.exe had not ended after %.0fs; whether %s is not known"
                           % (POWER_RUN_TIMEOUT, what), EXIT_FAIL)
    return status


def windows_cancel(power=None, programs=None):
    """shutdown /a: True if something was scheduled and is cancelled now."""
    paths, env = (programs or system_programs)("windows")
    status = _windows_run(power, windows_power_argv(paths["power"], "cancel"), env, "it was cancelled")
    if status not in (0, WINDOWS_NOTHING_PENDING):
        raise RequestError("power-failed", "shutdown.exe /a exited %d; it did not report that it was cancelled" % status,
                           EXIT_FAIL)
    return status == 0


def windows_now(op, power=None, programs=None):
    """What is scheduled at once: cancelled first (a second one is refused while one is scheduled), then asked for
    again with no delay. Only while one is scheduled: shutdown /a says whether one was."""
    kind = op[:-len("-now")]
    paths, env = (programs or system_programs)("windows")
    if not windows_cancel(power, programs):
        _refuse_unless_pending(None, kind)
    status = _windows_run(power, windows_power_argv(paths["power"], kind, 0), env, "the %s is happening now" % kind)
    if status != 0:
        raise RequestError("power-failed", "shutdown.exe exited %d after the scheduled one was cancelled; nothing is "
                           "scheduled now" % status, EXIT_FAIL)
    return "%s now" % kind


def now_here(op, os_name=None, power=None, programs=None, sudo=None, query=None):
    """wol/1 shutdown-now|reboot-now: what is scheduled, at once."""
    os_name = os_name or this_os()
    if not power_enabled()[0]:
        raise RequestError("power-off", "shutdown and reboot are turned off on this node (on that node: wol setup "
                           "power on)", EXIT_FAIL)
    if os_name in POSIX_POWER:
        return posix_now(op, os_name, sudo, programs, query)
    if os_name == "windows":
        return windows_now(op, power, programs)
    raise RequestError("unsupported", "%s of a %s node is not in this version of wol" % (op, os_name), EXIT_FAIL)


def cancel_here(load_inv, me=None, os_name=None, power=None, programs=None, sudo=None, query=None, clear=None):
    """Cancel the scheduled shutdown or restart, and undo its Wol boot selection when applicable."""
    os_name = os_name or this_os()
    power_on, boot_on = power_enabled()[0], boot_enabled()[0]
    if not (power_on or boot_on):
        raise RequestError("power-off", "shutdown, reboot and restarting into another OS are all turned off on this "
                           "node (on that node: wol setup power on)", EXIT_FAIL)
    def cancel_power():
        if os_name in POSIX_POWER:
            return posix_cancel(os_name, sudo, programs, query)
        if os_name == "windows":
            return windows_cancel(power, programs)
        raise RequestError("unsupported", "cancel on a %s node is not in this version of wol" % os_name, EXIT_FAIL)

    if os_name in ("linux", "windows") and (os.path.lexists(_boot_order_path()) or boot_mode() == "order"):
        with _order_lock(os_name):
            firmware = FirmwareBootOrder(os_name, query, power, programs)
            pending = firmware.pending()
            if pending is not None and pending[2]:
                raise RequestError("power-unknown", "immediate restart was requested; UEFI boot order was kept",
                                   EXIT_FAIL)
            if pending is not None:
                cancelled = firmware.cancel() if os_name == "linux" else cancel_power()
                if cancelled is not True:
                    return _cancel_text(cancelled) + "; UEFI boot order kept because no pending restart was confirmed"
                return _cancel_text(cancelled) + "; " + firmware.restore(*pending[:2])
            cancelled = cancel_power()
    else:
        cancelled = cancel_power()
    text = _cancel_text(cancelled)
    if boot_on and os_name in ("linux", "windows"):
        text += (clear or clear_next_start)(os_name, load_inv, me)
    return text


def _cancel_text(cancelled):
    return {True: "cancelled the scheduled shutdown or restart", False: "nothing was scheduled",
            None: "cancelled whatever shutdown or restart was scheduled (whether one was could not be read)"}[cancelled]


# ---- boot: restart into another OS of the same machine (what serve runs on its own machine) ----
#
# One machine with more than one OS has one device entry per OS (the same MAC
# and router), each with the UEFI boot entry of its OS (dev "boot"). A node
# asked `wol/1 boot <device>` sets the firmware's next start (that start only)
# to that device's boot entry and restarts. It does so only where it was
# turned on (`wol setup boot on`) and only for another OS of its own machine;
# nothing else in the list can make it start anything.

def boot_switch_for(os_name):
    """The function that sets the next start and restarts, for this OS:
    (boot entry name) -> text of the answer, or RequestError."""
    def unsupported(boot):
        raise RequestError("unsupported", "restarting a %s node into another OS is not in this version of wol" % os_name,
                           EXIT_FAIL)
    return {"linux": linux_boot_next, "windows": windows_boot_next}.get(os_name, unsupported)


def boot_here(name, load_inv, me=None, os_name=None, switch=None):
    """Restart this machine into the OS of device <name> (load_inv: () -> the
    list). Returns the text of the answer; RequestError when it is not done."""
    boot = _boot_target(name, load_inv, me)
    _require_next_mode()
    return (switch or boot_switch_for(os_name or this_os()))(boot)


def _boot_target(name, load_inv, me=None):
    """The boot entry name of device <name> if it is another OS of this
    machine and restarting into it is turned on here; RequestError if not."""
    if not boot_enabled()[0]:                     # before anything else: nothing is run, nothing is read
        raise RequestError("boot-off", "restarting into another OS is turned off on this node (on that node: wol setup "
                           "boot on)", EXIT_FAIL)
    me = self_name() if me is None else me
    if me is None:
        raise RequestError("local-setup", "this node has no name yet", EXIT_FAIL)
    devs = live(load_inv(), "dev")
    target, own = devs.get(name), devs.get(me)
    if target is None:
        raise RequestError("not-a-device", "%s is not a device in the list here" % name)
    if "boot" not in target:
        raise RequestError("no-boot-entry", "%s has no boot entry in the list" % name)
    if name == me:
        raise RequestError("already", "%s is the OS that is running" % name)
    if own is None or (own["mac"], own["net"]) != (target["mac"], target["net"]):
        raise RequestError("not-this-machine", "%s is not another OS of this machine (%s): MAC and router differ%s"
                           % (name, me, "" if own else ", or %s is not a device in the list" % me))
    return target["boot"]


def other_boot_names(load_inv, me=None):
    """{boot entry name: device} of the other OSes of this machine in the list (empty if it cannot be read)."""
    me = self_name() if me is None else me
    try:
        devs = live(load_inv(), "dev") if me else {}
    except (InventoryError, LocalConfigError, OSError):
        return {}
    own = devs.get(me)
    return {d["boot"]: n for n, d in devs.items()
            if own and n != me and "boot" in d and (d["mac"], d["net"]) == (own["mac"], own["net"])}


def clear_next_start(os_name, load_inv, me=None, query=None, power=None):
    """After a cancel: clear the firmware's next start if it is set to
    another OS of this machine. Returns what is added to the answer."""
    names = other_boot_names(load_inv, me)
    if not names:
        return ""
    try:
        if os_name == "linux":
            with _linux_boot_lock():
                return _linux_clear_if_ours(names, query or run_query)
        with _windows_boot_lock():
            return _windows_clear_if_ours(names)
    except RequestError as exc:
        return "; the next start was not looked at (%s)" % exc


def boot_now_here(name, load_inv, me=None, os_name=None, query=None, power=None, programs=None):
    """Restart at once into <name> when it is the target of the scheduled switch."""
    boot = _boot_target(name, load_inv, me)
    os_name = os_name or this_os()
    if os_name in ("linux", "windows") and os.path.lexists(_boot_order_path()):
        with _order_lock(os_name):
            firmware = FirmwareBootOrder(os_name, query, power, programs)
            pending = firmware.pending()
            if pending is not None:
                return boot_order_now(boot, firmware, pending, programs)
    if os_name == "linux":
        with _linux_boot_lock():
            return _linux_boot_now_locked(boot, query or run_query, power)
    if os_name == "windows":
        with _windows_boot_lock():
            return _windows_boot_now_locked(boot, power, programs)
    raise RequestError("unsupported", "restarting a %s node into another OS is not in this version of wol" % os_name,
                       EXIT_FAIL)


# Linux: the firmware's list is read without root (efibootmgr), and only fixed commands are run, through `sudo -n`
# (never a password): set the next start to the number found, clear it again, restart in a minute, cancel that,
# restart at once (only while the next start is set and a restart is scheduled: wol/1 boot-now). The sudoers lines
# that allow them name that number as it is, with no wildcard (a wildcard in a sudoers argument also matches spaces
# and so other options). Without those lines `sudo -n` fails at the first one and nothing has changed.
EFIBOOTMGR = "/usr/bin/efibootmgr"
LINUX_SUDO = "/usr/bin/sudo"
SYSTEMCTL = "/usr/bin/systemctl"
SUDOERS_FILE = "/etc/sudoers.d/wol-boot"
_EFI_LINE_RE = re.compile(r"Boot([0-9A-Fa-f]{4})([* ]) (.*)")


def parse_efibootmgr(text):
    """[(number, active, name)] from the Boot#### lines of efibootmgr's list
    ("Boot0000* Name<TAB>device path"); BootCurrent, BootOrder and the like
    are not entries and are left out."""
    entries = []
    for line in text.split("\n"):               # not splitlines(): a name could hold U+0085 and the like
        m = _EFI_LINE_RE.fullmatch(line[:-1] if line.endswith("\r") else line)
        if m:
            entries.append((m.group(1), m.group(2) == "*", m.group(3).split("\t", 1)[0]))
    return entries


def linux_boot_argvs(number):
    """(set the next start, clear it, restart at once, restart in a minute, cancel that): the commands run through
    sudo -n."""
    return ([EFIBOOTMGR, "-q", "-n", number], [EFIBOOTMGR, "-q", "-N"], [SYSTEMCTL, "reboot"],
            posix_power_argv("linux", "reboot"), posix_power_argv("linux", "cancel"))


def linux_sudoers_lines(numbers, user):
    """The sudoers lines that allow exactly those commands, for those boot entry numbers."""
    argvs = [linux_boot_argvs(n)[0] for n in numbers] + list(linux_boot_argvs("")[1:])
    return ["%s ALL=(root) NOPASSWD: %s" % (user, " ".join(argv)) for argv in argvs]


def account_user():
    """The name of the account this process runs as, as the system records it."""
    import pwd
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return "USER"


def linux_boot_number(boot, query=None, refuse_pending=False):
    """The number of the one active firmware boot entry named exactly boot."""
    out = _linux_firmware_output(query or run_query, dict(POSIX_PROGRAM_ENV))
    if refuse_pending and _BOOT_NEXT_RE.search(out):
        raise RequestError("boot-pending", "the firmware already has a next start set", EXIT_FAIL)
    return _linux_boot_ident(parse_efibootmgr(out.decode("utf-8", "replace")), boot)


def _linux_boot_ident(entries, boot):
    found = [(number, active) for number, active, name in entries if name == boot]
    if not found:
        raise RequestError("no-boot-entry", "the firmware has no boot entry named %s (efibootmgr)" % boot, EXIT_FAIL)
    if len(found) > 1:
        raise RequestError("no-boot-entry", "the firmware has %d boot entries named %s (Boot%s): wol cannot tell which "
                           "one is meant" % (len(found), boot, ", Boot".join(n for n, _ in found)), EXIT_FAIL)
    number, active = found[0]
    if not active:
        raise RequestError("no-boot-entry", "the firmware boot entry %s (Boot%s) is not active" % (boot, number),
                           EXIT_FAIL)
    return number


@contextlib.contextmanager
def _linux_boot_lock(path="/sys/firmware/efi/efivars"):
    """Serialize wol requests for this firmware across node accounts."""
    import fcntl

    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        raise RequestError("local-setup", "cannot open the EFI variables directory (%s)" % type(exc).__name__,
                           EXIT_FAIL) from exc
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RequestError("boot-busy", "another wol request is changing the next start", EXIT_FAIL) from exc
        except OSError as exc:
            raise RequestError("boot-failed", "cannot lock the EFI variables directory (%s)" % type(exc).__name__,
                               EXIT_FAIL) from exc
        yield
    finally:
        os.close(fd)


def linux_boot_next(boot, query=None, power=None, user=None):
    """Set the next start (that start only) to the firmware entry named boot
    and restart. Nothing reads standard input; sudo is never given a password."""
    with _linux_boot_lock():
        _require_next_mode()
        return _linux_boot_next_locked(boot, query, power, user)


def _linux_boot_next_locked(boot, query, power, user):
    query = query or run_query
    env = dict(POSIX_PROGRAM_ENV)
    number = linux_boot_number(boot, query, refuse_pending=True)
    set_next, clear_next, _, restart, cancel = linux_boot_argvs(number)
    # The restart is scheduled a minute ahead and can be cancelled: both have to be allowed before anything is set
    # (the rule of wol 0.5 setup power allows the first, not the second).
    try:
        status, listing, _ = query([LINUX_SUDO, "-k", "-n", "-l"], env)
    except RequestError:
        status, listing = None, b""
    allowed = sudo_nopasswd(listing.decode("utf-8", "replace")) if status == 0 else set()
    missing = [argv for argv in (restart, cancel) if not sudo_lets(allowed, argv)]
    if missing:
        raise RequestError("boot-not-allowed", "sudo -n -l does not list %s for this account without a password. "
                           "Nothing was changed. Add these lines on that node with sudo visudo -f %s: %s"
                           % (" and ".join(" ".join(argv) for argv in missing), SUDOERS_FILE,
                              " | ".join(linux_sudoers_lines([number], user or account_user()))), EXIT_FAIL)
    try:
        status, _, errtext = query([LINUX_SUDO, "-n"] + set_next, env)
    except RequestError as exc:                   # it did not end in time: it may have set the next start
        raise RequestError("boot-failed", "%s; the restart was not asked for, and the next start %s" % (
            exc, "was cleared" if _linux_clear_next(query, clear_next, env) else "may be set to %s (efibootmgr -q -N "
            "did not clear it)" % boot), EXIT_FAIL)
    if status != 0 and b"password is required" in errtext:      # sudo's own refusal (LC_ALL=C): nothing has changed
        raise RequestError("boot-not-allowed", "sudo -n %s: this account may not run it without a password. "
                           "Nothing was changed. Add these lines on that node with sudo visudo -f %s: %s"
                           % (" ".join(set_next), SUDOERS_FILE,
                              " | ".join(linux_sudoers_lines([number], user or account_user()))), EXIT_FAIL)
    if status != 0:
        last = errtext.decode("utf-8", "replace").strip().splitlines()
        raise RequestError("boot-failed", "sudo -n %s exited %d%s; the restart was not asked for" % (
            " ".join(set_next), status, ": " + _clean(last[-1], 200) if last else ""), EXIT_FAIL)
    try:
        status = (power or run_power)([LINUX_SUDO, "-n"] + restart, env)
    except RequestError as exc:
        note = _linux_failed_restart_note(query, clear_next, env, boot)
        raise RequestError(exc.code, "%s; %s" % (exc, note), exc.status) from exc
    if status == 0:
        return "next start: %s (Boot%s); restarting in %d minute" % (boot, number, POSIX_POWER_DELAY)
    if status is None:                            # it may be scheduled: the next start is left as it is
        raise RequestError("power-unknown", "%s had not ended after %.0fs; whether the restart is going to happen is "
                           "not known (the next start is set to %s)" % (" ".join(restart), POWER_RUN_TIMEOUT, boot),
                           EXIT_FAIL)
    note = _linux_failed_restart_note(query, clear_next, env, boot)
    raise RequestError("power-failed", "sudo -n %s exited %d; %s" % (" ".join(restart), status, note), EXIT_FAIL)


_BOOT_NEXT_RE = re.compile(rb"(?m)^BootNext:[ \t]*([0-9A-Fa-f]{4})\r?$")


def _linux_firmware_output(query, env):
    status, out, _ = query([EFIBOOTMGR], env)
    if status != 0:
        raise RequestError("query-failed", "efibootmgr exited %d" % status, EXIT_FAIL)
    if len(out) >= QUERY_OUTPUT_LIMIT:
        raise RequestError("query-failed", "efibootmgr output is too long to check all entries", EXIT_FAIL)
    return out


def _linux_listing(query, env):
    out = _linux_firmware_output(query, env)
    m = _BOOT_NEXT_RE.search(out)
    return (m.group(1).decode().upper() if m else None), parse_efibootmgr(out.decode("utf-8", "replace"))


def _linux_clear_if_ours(names, query):
    env = dict(POSIX_PROGRAM_ENV)
    next_start, entries = _linux_listing(query, env)
    ours = [name for number, active, name in entries if number.upper() == next_start and name in names]
    if next_start is None or not ours:
        return ""                                 # not set, or set to something wol did not set: left alone
    if _linux_clear_next(query, linux_boot_argvs("")[1], env):
        return "; the next start (%s) was cleared" % ours[0]
    return "; the next start is still set to %s (efibootmgr -q -N did not clear it)" % ours[0]


def _linux_boot_now_locked(boot, query, power, scheduled=None):
    env = dict(POSIX_PROGRAM_ENV)
    number = linux_boot_number(boot, query)
    next_start, _ = _linux_listing(query, env)
    if next_start != number.upper():
        raise RequestError("boot-not-pending", "the next start is not set to %s (Boot%s) now - cancelled? - so nothing "
                           "was done at once" % (boot, number), EXIT_FAIL)
    _refuse_unless_pending(posix_pending("linux", query, scheduled), "reboot")
    restart = linux_boot_argvs(number)[2]
    status = (power or run_power)([LINUX_SUDO, "-n"] + restart, env)
    if status == 0:
        return "restarting into %s now" % boot
    if status is None:
        raise RequestError("power-unknown", "systemctl reboot had not ended after %.0fs; whether the restart is "
                           "happening now is not known" % POWER_RUN_TIMEOUT, EXIT_FAIL)
    raise RequestError("power-failed", "sudo -n systemctl reboot exited %d; the restart in a minute is still "
                       "scheduled" % status, EXIT_FAIL)


def _linux_failed_restart_note(query, clear_next, env, boot):
    if _linux_clear_next(query, clear_next, env):
        return "the next start was set back"
    return "the next start is still set to %s (efibootmgr -q -N did not clear it)" % boot


def _linux_clear_next(query, clear_next, env):
    """Clear the next start again; True if that was done."""
    try:
        return query([LINUX_SUDO, "-n"] + clear_next, env)[0] == 0
    except RequestError:
        return False


def linux_boot_setup_text(me=None, load_inv=None, query=None, user=None):
    """What `wol setup boot on` adds on Linux: the sudoers lines this
    machine needs, with the boot entry numbers of its other OSes."""
    user = user or account_user()
    template = "\n".join("  " + line for line in linux_sudoers_lines(["NNNN"], user))
    head = "This account also needs sudo to run five fixed commands without a password. Add with sudo visudo -f %s" \
           % SUDOERS_FILE
    me = self_name() if me is None else me
    try:
        devs = live((load_inv or (lambda: load_inventory_file(inventory_path())))(), "dev") if me else {}
    except (InventoryError, LocalConfigError, OSError):
        devs = {}
    own = devs.get(me)
    others = sorted(n for n, d in devs.items()
                    if own and n != me and "boot" in d and (d["mac"], d["net"]) == (own["mac"], own["net"]))
    numbers, notes = [], []
    for name in others:
        try:
            numbers.append(linux_boot_number(devs[name]["boot"], query))
        except RequestError as exc:
            notes.append("%s: %s" % (name, exc))
    if not numbers:
        why = notes or ["no other OS of this machine (a device with the MAC and router of %s and a boot entry) is in "
                        "the list here" % (me or "this node") if me else "this node has no name yet"]
        return "%s, with NNNN the number of the other OS's boot entry (efibootmgr, BootNNNN):\n%s\n(%s)\n" % (
            head, template, "; ".join(why))
    return "%s:\n%s\n%s" % (head, "\n".join("  " + line for line in linux_sudoers_lines(numbers, user)),
                             "".join("(%s)\n" % n for n in notes))


_BCD_FIELD = re.compile(r"(\S(?:.*?\S)?)[ \t]{2,}(\S.*)|(\S+)[ \t](\S.*)", re.ASCII)
_BCD_BOOT_ID = re.compile(r"\{(?:fwbootmgr|bootmgr|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\}",
                          re.ASCII | re.IGNORECASE)


def parse_bcd_firmware(text, continuations=False):
    """[(identifier, [(field label, verbatim value)])] from bcdedit.
    The first field is the identifier in every language. Its value column
    distinguishes padding from spaces at the beginning of later values."""
    entries = []
    for block in re.split(r"\n[ \t]*\n", text.replace("\r\n", "\n")):
        lines = block.strip("\n").split("\n")
        if len(lines) < 3 or not re.fullmatch(r"-+", lines[1]):
            continue
        first = _BCD_FIELD.fullmatch(lines[2])
        if not first:
            continue
        id_group = 2 if first[2] is not None else 4
        ident, column = first[id_group], first.start(id_group)
        if not _BCD_BOOT_ID.fullmatch(ident):
            continue
        fields = []
        for line in lines[3:]:
            if not line:
                continue
            if line[0] in " \t":
                if continuations and ident.lower() == "{fwbootmgr}" and fields:
                    if not line[:column].isspace():
                        raise RequestError("boot-order-invalid", "bcdedit showed an unaligned boot order", EXIT_FAIL)
                    fields.append((fields[-1][0], line[column:]))
                continue
            if len(line) > column and line[column - 1] in " \t":
                fields.append((line[:column].rstrip(" \t"), line[column:]))
            elif field := _BCD_FIELD.fullmatch(line):
                fields.append((field[1], field[2]) if field[2] is not None else (field[3], field[4]))
        entries.append((ident, fields))
    return entries


@contextlib.contextmanager
def _windows_boot_lock():
    """One wol process at a time may check and write the machine's boot sequence."""
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR)
    k32.CreateMutexW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = k32.CreateMutexW(None, False, r"Global\wol-firmware-boot")
    error = ctypes.get_last_error()
    if not handle:
        raise RequestError("boot-busy", "cannot reserve the firmware boot sequence (Windows error %d)" % error,
                           EXIT_FAIL)
    try:
        if error == 183:  # ERROR_ALREADY_EXISTS: another request holds a handle to this object
            raise RequestError("boot-busy", "another wol request is changing the next start", EXIT_FAIL)
        yield
    finally:
        k32.CloseHandle(handle)


def _windows_clear_next(query, bcdedit, env, boot):
    try:
        status, _, _ = query([bcdedit, "/deletevalue", "{fwbootmgr}", "bootsequence"], env)
        if status == 0:
            return "the next start was cleared"
    except RequestError:
        pass
    return "bcdedit /deletevalue did not clear the next start; it may still be set to %s" % boot


def windows_boot_next(boot, encoding="oem"):
    with _windows_boot_lock():
        _require_next_mode()
        return _windows_boot_next_locked(boot, encoding)


def _windows_firmware(bcdedit, env, encoding="oem", query=None, with_order=False):
    """(identifiers in the boot sequence - the next start, empty if none
    is set -, entries, the label of descriptions) from bcdedit /enum firmware."""
    status, listing, _ = (query or run_query)([bcdedit, "/enum", "firmware"], env)
    if status != 0:
        raise RequestError("query-failed", "bcdedit /enum firmware exited %d; this account may need administrator "
                           "privileges" % status, EXIT_FAIL)
    if len(listing) >= QUERY_OUTPUT_LIMIT:
        raise RequestError("query-failed", "bcdedit /enum firmware output is too long to check all entries", EXIT_FAIL)
    # BCDEdit emits the OEM code page. Decode before comparing character columns.
    entries = parse_bcd_firmware(listing.decode(encoding, "replace"), continuations=with_order)
    managers = [fields for ident, fields in entries if ident.lower() == "{fwbootmgr}"]
    # The manager lists an ID-valued display order, then an ID-valued boot
    # sequence only when a one-time boot is set. Continuation lines are ignored.
    if len(managers) != 1 or not managers[0] or not _BCD_BOOT_ID.fullmatch(managers[0][0][1]):
        raise RequestError("query-failed", "bcdedit did not show the firmware boot manager's display order", EXIT_FAIL)
    order_label = managers[0][0][0]
    sequence = [value.lower() for label, value in managers[0][1:]
                if label != order_label and _BCD_BOOT_ID.fullmatch(value)]
    # In the Windows Boot Manager's block, device and absolute path precede
    # the description. Learn its label there and use it in every block so
    # that application descriptions can look like paths or other BCD values.
    bootmgr = [fields for ident, fields in entries if ident.lower() == "{bootmgr}"]
    if len(bootmgr) != 1 or len(bootmgr[0]) < 3 or not bootmgr[0][1][1].startswith("\\"):
        raise RequestError("query-failed", "bcdedit did not show the Windows Boot Manager's description", EXIT_FAIL)
    result = sequence, entries, bootmgr[0][2][0]
    if with_order:
        order = tuple(value.lower() for label, value in managers[0] if label == order_label)
        _validate_firmware_order(order, _BCD_BOOT_ID)
        return (*result, order)
    return result


def _windows_boot_ident(entries, description, boot):
    """The identifier of the one firmware entry described exactly as boot."""
    found = [(ident, fields) for ident, fields in entries if ident.lower() != "{fwbootmgr}"
             and any(value == boot for _, value in fields)]
    if not found:
        raise RequestError("no-boot-entry", "the firmware has no boot entry named %s (bcdedit)" % boot, EXIT_FAIL)
    if len(found) != 1:
        raise RequestError("no-boot-entry", "the firmware has %d boot entries named %s (bcdedit)" % (len(found), boot),
                           EXIT_FAIL)
    ident, fields = found[0]
    if [value for label, value in fields if label == description] != [boot]:
        raise RequestError("no-boot-entry", "the firmware has no boot entry named %s (bcdedit)" % boot, EXIT_FAIL)
    return ident


def _windows_boot_next_locked(boot, encoding):
    paths, env = system_programs("windows")
    bcdedit = paths["bcdedit"]
    sequence, entries, description = _windows_firmware(bcdedit, env, encoding)
    if sequence:
        raise RequestError("boot-pending", "the firmware already has a next start set", EXIT_FAIL)
    ident = _windows_boot_ident(entries, description, boot)
    try:
        status, _, _ = run_query([bcdedit, "/set", "{fwbootmgr}", "bootsequence", ident], env)
    except QueryTimeout as exc:
        cleared = _windows_clear_next(run_query, bcdedit, env, boot)
        raise RequestError("boot-failed", "%s; %s" % (exc, cleared), EXIT_FAIL) from exc
    if status != 0:
        raise RequestError("boot-failed", "bcdedit /set exited %d; this account may need administrator privileges"
                           % status, EXIT_FAIL)
    try:
        status = run_power(windows_power_argv(paths["power"], "reboot"), env)
    except RequestError as exc:
        cleared = _windows_clear_next(run_query, bcdedit, env, boot)
        raise RequestError(exc.code, "%s; %s" % (exc, cleared), exc.status) from exc
    if status == 0:
        return "next start: %s (%s); restarting in %d minute" % (boot, ident, POWER_DELAY // 60)
    if status is None:
        raise RequestError("power-unknown", "shutdown.exe had not ended after %.0fs; whether the restart is going "
                           "to happen is not known (the next start is set to %s)" % (POWER_RUN_TIMEOUT, boot), EXIT_FAIL)
    cleared = _windows_clear_next(run_query, bcdedit, env, boot)
    raise RequestError("power-failed", "shutdown.exe exited %d; %s" % (status, cleared), EXIT_FAIL)


def _windows_clear_if_ours(names, encoding="oem"):
    paths, env = system_programs("windows")
    sequence, entries, description = _windows_firmware(paths["bcdedit"], env, encoding)
    ours = []
    for name in names:
        try:
            if _windows_boot_ident(entries, description, name).lower() in sequence:
                ours.append(name)
        except RequestError:
            pass
    if not ours:
        return ""                                 # not set, or set to something wol did not set: left alone
    cleared = _windows_clear_next(run_query, paths["bcdedit"], env, ours[0])
    return "; " + (cleared.replace("the next start was", "the next start (%s) was" % ours[0])
                   if cleared.startswith("the next start was") else cleared)


def _windows_boot_now_locked(boot, power=None, programs=None, encoding="oem"):
    paths, env = (programs or system_programs)("windows")
    sequence, entries, description = _windows_firmware(paths["bcdedit"], env, encoding)
    ident = _windows_boot_ident(entries, description, boot)
    if ident.lower() not in sequence:
        raise RequestError("boot-not-pending", "the next start is not set to %s now - cancelled? - so nothing was done "
                           "at once" % boot, EXIT_FAIL)
    if not windows_cancel(power, programs):
        _refuse_unless_pending(None, "reboot")
    status = _windows_run(power, windows_power_argv(paths["power"], "reboot", 0), env, "the restart is happening now")
    if status != 0:
        raise RequestError("power-failed", "shutdown.exe exited %d after the restart in a minute was cancelled; the next "
                           "start is still set to %s, and nothing is scheduled" % (status, boot), EXIT_FAIL)
    return "restarting into %s now" % boot


# ---- Persistent UEFI boot order ----

_EFI_BOOT_ID = re.compile(r"[0-9A-F]{4}")
_EFI_ORDER = re.compile(rb"(?m)^BootOrder:[ \t]*([0-9A-Fa-f]{4}(?:,[0-9A-Fa-f]{4})*)\r?$")
_LOGIND_BUSCTL = ("/usr/bin/busctl", "--system", "--allow-interactive-authorization=no")
_LOGIND_MANAGER = ("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager")
_ORDER_CANCEL = (*_LOGIND_BUSCTL, "call", *_LOGIND_MANAGER, "CancelScheduledShutdown")
_ORDER_PREPARING = (*_LOGIND_BUSCTL, "get-property", *_LOGIND_MANAGER, "PreparingForShutdown")


def _require_next_mode():
    if boot_mode() != "next":
        raise RequestError("boot-mode-changed", "this node uses UEFI boot order; update Wol or confirm the switch again",
                           EXIT_FAIL)


def _validate_firmware_order(order, pattern):
    if (not isinstance(order, (list, tuple)) or not order or
            any(not isinstance(ident, str) or not pattern.fullmatch(ident) for ident in order) or
            len(set(order)) != len(order)):
        raise RequestError("boot-order-invalid", "cannot verify the full firmware boot order", EXIT_FAIL)


def _promote_boot_order(order, ident):
    if ident not in order:
        raise RequestError("no-boot-entry", "the target is absent from the UEFI boot order", EXIT_FAIL)
    return (ident, *(entry for entry in order if entry != ident))


def _order_lock(os_name):
    return _linux_boot_lock() if os_name == "linux" else _windows_boot_lock()


def _boot_order_path():
    return boot_local_path("boot-order.pending")


class FirmwareBootOrder:
    """Firmware commands and the per-boot rollback record. Call under the firmware lock."""

    def __init__(self, os_name, query=None, power=None, programs=None):
        self.os_name = os_name
        self.query = query or run_query
        self.power = power or run_power
        self.paths, self.env = (programs or system_programs)(os_name)
        self.pattern = _EFI_BOOT_ID if os_name == "linux" else _BCD_BOOT_ID
        self.journal = _boot_order_path()

    def read(self, boot=None):
        """Return the full order and, if requested, the exact target. Refuse a pending one-time boot."""
        if self.os_name == "linux":
            out = _linux_firmware_output(self.query, self.env)
            matches = _EFI_ORDER.findall(out)
            if len(matches) != 1 or len(re.findall(rb"(?m)^BootOrder:", out)) != 1:
                raise RequestError("boot-order-invalid", "efibootmgr did not show one complete BootOrder", EXIT_FAIL)
            order = tuple(matches[0].decode("ascii").upper().split(","))
            _validate_firmware_order(order, self.pattern)
            if boot is None:
                return order, None
            if re.search(rb"(?m)^BootNext:", out):
                raise RequestError("boot-pending", "the firmware already has a next start set", EXIT_FAIL)
            ident = _linux_boot_ident(parse_efibootmgr(out.decode("utf-8", "replace")), boot).upper()
        else:
            sequence, entries, description, order = _windows_firmware(self.paths["bcdedit"], self.env,
                                                                        query=self.query, with_order=True)
            if boot is None:
                return order, None
            if sequence:
                raise RequestError("boot-pending", "the firmware already has a next start set", EXIT_FAIL)
            ident = _windows_boot_ident(entries, description, boot).lower()
        return order, ident

    def boot_id(self):
        if self.os_name == "linux":
            try:
                with open("/proc/sys/kernel/random/boot_id", "rb") as fh:
                    value = fh.read(128).strip()
            except OSError as exc:
                raise RequestError("query-failed", "cannot identify the running Linux boot", EXIT_FAIL) from exc
            if re.fullmatch(rb"[0-9a-f-]{36}", value):
                return value.decode("ascii")
        else:
            system = self.paths["bcdedit"].rsplit("\\", 1)[0]
            powershell = system + r"\WindowsPowerShell\v1.0\powershell.exe"
            status, out, _ = self.query([powershell, "-NoProfile", "-NonInteractive", "-Command",
                                         "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks"],
                                        self.env)
            if status == 0 and re.fullmatch(rb"[0-9]{15,19}", out.strip()):
                return out.strip().decode("ascii")
        raise RequestError("query-failed", "cannot identify the running OS boot", EXIT_FAIL)

    def pending(self):
        try:
            info = _stat_or_none(self.journal, os.lstat)
            if info is None:
                return None
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("journal is not a regular file")
            with open(self.journal, "rb") as fh:
                record = json.loads(fh.read(QUERY_OUTPUT_LIMIT))
            before, after = record["before"], record["after"]
            _validate_firmware_order(before, self.pattern)
            _validate_firmware_order(after, self.pattern)
            committing = record.get("committing", False)
            if (tuple(after) != _promote_boot_order(before, after[0]) or not isinstance(record["boot_id"], str)
                    or type(committing) is not bool):
                raise ValueError("inconsistent boot order record")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise RequestError("local-setup", "cannot read the pending firmware boot order", EXIT_FAIL) from exc
        if record["boot_id"] != self.boot_id():
            self.finish()                       # the old order has already been used in another boot
            return None
        return tuple(before), tuple(after), committing

    def record(self, before, after, committing=False):
        record = {"boot_id": self.boot_id(), "before": before, "after": after, "committing": committing}
        write_boot_setting(self.journal, json.dumps(record).encode("ascii"))

    def finish(self):
        try:
            os.unlink(self.journal)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise RequestError("local-setup", "cannot remove the pending firmware boot order record", EXIT_FAIL) from exc

    def change(self, order):
        if self.os_name == "linux":
            argv = [LINUX_SUDO, "-n"] + _linux_order_args(order)
        else:
            argv = [self.paths["bcdedit"], "/set", "{fwbootmgr}", "displayorder", *order]
        status, _, _ = self.query(argv, self.env)
        if status != 0 or self.read()[0] != order:
            raise RequestError("boot-failed", "could not verify the requested UEFI boot order", EXIT_FAIL)

    def restore(self, before, after):
        try:
            current, _ = self.read()
            if current == before:
                self.finish()
                return "the previous UEFI boot order is in place"
            if current != after:
                raise RequestError("boot-order-conflict", "UEFI boot order changed separately", EXIT_FAIL)
            self.change(before)
            self.finish()
            return "the previous UEFI boot order was restored"
        except RequestError as exc:
            raise RequestError(exc.code, "%s; Wol could not restore the previous UEFI boot order" % exc,
                               EXIT_FAIL) from exc

    def restart(self, immediate=False):
        if self.os_name == "linux":
            argv = [SYSTEMCTL, "reboot"] if immediate else posix_power_argv("linux", "reboot")
            argv = [LINUX_SUDO, "-n"] + argv
        else:
            argv = windows_power_argv(self.paths["power"], "reboot", 0 if immediate else POWER_DELAY)
        return self.power(argv, self.env)

    def cancel(self):
        """Ask logind whether the Linux timer was cancelled and whether shutdown is already in progress."""
        status, out, _ = self.query([LINUX_SUDO, "-n", *_ORDER_CANCEL], self.env)
        result = out.strip()
        if status != 0 or result not in (b"b true", b"b false"):
            raise RequestError("power-unknown", "logind did not confirm cancellation; UEFI boot order was kept", EXIT_FAIL)
        if result == b"b false":
            return False
        # A scheduled action can still be recorded after the timer started the shutdown job. Cancelling that
        # record does not stop the job; PreparingForShutdown remains set while the job is active.
        self.require_not_preparing()
        return True

    def require_not_preparing(self):
        status, out, _ = self.query(list(_ORDER_PREPARING), self.env)
        if status != 0 or out.strip() != b"b false":
            raise RequestError("power-unknown", "cannot rule out an in-progress restart; UEFI boot order was kept",
                               EXIT_FAIL)


def _linux_order_args(order):
    return [EFIBOOTMGR, "-q", "-o", ",".join(order)]


def linux_boot_order_setup_text():
    """Print only exact order writes for this switching pair and their rollbacks."""
    user = sudoers_user(account_user())
    if user is None:
        raise RequestError("local-setup", "this account name cannot be used in a Wol sudoers rule", EXIT_FAIL)
    firmware = FirmwareBootOrder("linux")
    inv = load_inventory_file(inventory_path())
    me = self_name()
    names = other_boot_names(lambda: inv, me)
    own = live(inv, "dev").get(me, {}).get("boot")
    if not own or not names:
        raise RequestError("local-setup", "this account needs boot entries for its own OS and the other OS", EXIT_FAIL)
    order, self_ident = firmware.read(own)
    orders = {order}
    for boot in names:
        current, ident = firmware.read(boot)
        if current != order:
            raise RequestError("boot-order-conflict", "firmware boot order changed while it was read", EXIT_FAIL)
        first = _promote_boot_order(order, ident)
        back = _promote_boot_order(first, self_ident)
        own_first = _promote_boot_order(order, self_ident)
        orders.update((first, back, own_first, _promote_boot_order(back, ident), _promote_boot_order(own_first, ident)))
    commands = [_ORDER_CANCEL, *(_linux_order_args(value) for value in sorted(orders))]
    return ("UEFI boot order requires these exact additional sudoers entries for %s (%s):\n" % (user, SUDOERS_FILE)
            + "".join("  %s ALL=(root) NOPASSWD: %s\n" % (user, " ".join(argv).replace(",", r"\,")) for argv in commands))


# What was started last stays the default. A switch through wol changes the order itself, but an OS can also be started
# from the firmware's or GRUB's menu, which leaves the order alone: the next restart then goes to the other OS. So in
# order mode each OS puts itself first when it starts.
#
# Linux: a systemd service of the wol account (no root, no new sudo rule: the order that puts this OS first is one of
# the lines of linux_boot_order_setup_text). It takes the lock and leaves a switch that is under way alone.
# Windows: writing the order takes an administrator, so the task runs as SYSTEM. It therefore runs nothing but programs
# of the system folder: wol.py and Python are files the account can change without being elevated. It runs as Windows
# starts and does not take wol's lock: a switch asked for in those first seconds can be undone by it.

KEEP_UNIT = "wol-keep-boot.service"
KEEP_TASK = "\\wol\\keep-boot-default"
LINGER_DIR = "/var/lib/systemd/linger"
KEEP_TASK_TIMEOUT = 30.0      # PowerShell has to load its ScheduledTasks module


def _unit_word(word):
    """word as one quoted argument of ExecStart= (man systemd.service, "COMMAND LINES")."""
    if "$" in word or any(ord(c) < 32 or ord(c) == 127 for c in word):
        raise RequestError("local-setup", "the path %s cannot be written into a systemd service" % ascii(word), EXIT_FAIL)
    return '"%s"' % word.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")


def _keep_unit_paths():
    """(the service file, the link that has it started with the account's systemd)."""
    home = account_home()
    if not home:
        raise RequestError("local-setup", "the home folder of this account could not be found", EXIT_FAIL)
    folder = os.path.join(home, ".config", "systemd", "user")
    return os.path.join(folder, KEEP_UNIT), os.path.join(folder, "default.target.wants", KEEP_UNIT)


def _linger_enabled(user):
    """Whether the account's systemd starts with the machine and not only at a login. Not known counts as no."""
    try:
        return _stat_or_none(os.path.join(LINGER_DIR, user), os.lstat) is not None
    except OSError:
        return False


def _install_keep_unit():
    unit, link = _keep_unit_paths()
    text = ("# Written by wol setup boot mode order, removed by wol setup boot mode next.\n"
            "[Unit]\nDescription=wol: keep the OS that was started last the UEFI default\n\n"
            "[Service]\nType=oneshot\nExecStart=%s %s setup boot mode keep\n\n"
            "[Install]\nWantedBy=default.target\n" % (_unit_word(sys.executable), _unit_word(os.path.abspath(__file__))))
    write_boot_setting(unit, text.encode("utf-8"))
    try:
        os.makedirs(os.path.dirname(link), exist_ok=True)      # what systemctl --user enable does, without its bus
        if os.path.islink(link):
            os.unlink(link)
        os.symlink(os.path.join("..", KEEP_UNIT), link)
    except OSError as exc:
        raise RequestError("local-setup", "cannot have %s started (%s)" % (KEEP_UNIT, type(exc).__name__),
                           EXIT_FAIL) from exc


def _remove_keep_unit():
    for path in reversed(_keep_unit_paths()):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise RequestError("local-setup", "cannot remove %s (%s)" % (path, type(exc).__name__), EXIT_FAIL) from exc


def _keep_task_xml(bcdedit, powershell):
    from xml.sax.saxutils import escape
    # An order that has Windows first already is left alone. A listing that cannot be read is written over: the
    # write only moves {bootmgr}, the boot manager of this Windows, to the front.
    script = ("$o = & '{0}' /enum '{{fwbootmgr}}'; if (-not ($o -match '^displayorder\\s+\\{{bootmgr\\}}')) "
              "{{ & '{0}' /set '{{fwbootmgr}}' displayorder '{{bootmgr}}' /addfirst }}; exit $LASTEXITCODE").format(bcdedit)
    # A start after a shutdown with fast startup is no start to the boot trigger. Event 27 (the type of the start) is the
    # second try: not run here, and there are reports of it not being logged or not starting a task then.
    event = ("<QueryList><Query Id=\"0\" Path=\"System\"><Select Path=\"System\">*[System[Provider[@Name="
             "'Microsoft-Windows-Kernel-Boot'] and EventID=27]]</Select></Query></QueryList>")
    return ('<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
            "<RegistrationInfo><Description>wol setup boot mode order: keeps the OS that was started last the UEFI "
            "default. Runs as SYSTEM because only an administrator can write the boot order. Removed by wol setup boot "
            "mode next.</Description></RegistrationInfo>"
            "<Triggers><BootTrigger /><EventTrigger><Subscription>%s</Subscription></EventTrigger></Triggers>"
            '<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel>'
            "</Principal></Principals>"
            "<Settings><MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>"
            "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
            "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"
            "<ExecutionTimeLimit>PT2M</ExecutionTimeLimit></Settings>"
            '<Actions Context="Author"><Exec><Command>%s</Command><Arguments>%s</Arguments></Exec></Actions></Task>'
            % (escape(event), escape(powershell), escape('-NoProfile -NonInteractive -Command "%s"' % script)))


def _windows_keep_programs():
    paths, env = system_programs("windows")
    system = paths["bcdedit"].rpartition("\\")[0]
    prefix = system + "\\" if system else ""
    return (paths["bcdedit"], prefix + "WindowsPowerShell\\v1.0\\powershell.exe", prefix + "schtasks.exe",
            prefix + "Tasks" + KEEP_TASK, env)


def _install_keep_task():
    bcdedit, powershell, _, _, env = _windows_keep_programs()
    folder, _, name = KEEP_TASK.rpartition("\\")
    # Handed over in the environment: a file could be exchanged by the account's other programs before it is read.
    env = dict(env, WOL_TASK_XML=_keep_task_xml(bcdedit, powershell))
    status, _, _ = run_query([powershell, "-NoProfile", "-NonInteractive", "-Command",
                              "$ErrorActionPreference = 'Stop'; Register-ScheduledTask -TaskPath '%s\\' -TaskName '%s' "
                              "-Xml $env:WOL_TASK_XML -Force | Out-Null" % (folder, name)], env, KEEP_TASK_TIMEOUT)
    if status != 0:
        raise RequestError("local-setup", "could not register the task %s (exit %d); run this as an administrator"
                           % (KEEP_TASK, status), EXIT_FAIL)


def _remove_keep_task():
    _, _, schtasks, path, env = _windows_keep_programs()
    status, _, _ = run_query([schtasks, "/Delete", "/TN", KEEP_TASK, "/F"], env)
    if status == 0:
        return
    # It fails also when there is no such task (an order mode saved by wol 0.7): only a clear "not there" is that.
    listed, _, _ = run_query([schtasks, "/Query", "/TN", KEEP_TASK], env)
    if listed == 0 or _keep_look("windows", path) != "absent":
        raise RequestError("local-setup", "could not remove the task %s (exit %d); run this as an administrator"
                           % (KEEP_TASK, status), EXIT_FAIL)


def _keep_look(os_name, path=None):
    """"present", "absent" or "unknown": what starts with this OS and puts it first."""
    try:
        path = path or (_windows_keep_programs()[3] if os_name == "windows" else _keep_unit_paths()[1])
        return "absent" if _stat_or_none(path, os.lstat) is None else "present"
    except OSError:
        return "unknown"


def _keep_status(os_name):
    look = _keep_look(os_name)
    if look == "absent":
        return "not set up; run wol setup boot mode order"
    if look == "unknown":
        return "cannot be told from this account's session (on Windows: run this as an administrator)"
    if os_name == "linux" and not _linger_enabled(account_user()):
        return ("only once this account logs in; to have it done when this OS starts: sudo loginctl enable-linger %s"
                % account_user())
    return "done when this OS starts"


def keep_boot_order(out, os_name):
    """`wol setup boot mode keep`, run by KEEP_UNIT: put the OS that is running first in the UEFI order."""
    if os_name != "linux":
        raise RequestError("unsupported", "wol setup boot mode keep is run by Linux as it starts", EXIT_FAIL)
    with _order_lock(os_name):
        if boot_mode() != "order":
            out.write("boot mode is not order: nothing to do\n")
            return EXIT_OK
        firmware = FirmwareBootOrder(os_name, run_query)
        if firmware.pending():
            out.write("a switch to another OS is under way: the UEFI boot order was left alone\n")
            return EXIT_OK
        me = self_name()
        own = live(load_inventory_file(inventory_path()), "dev").get(me, {}).get("boot") if me else None
        if not own:
            raise RequestError("local-setup", "this node needs a device entry with the boot entry of its OS", EXIT_FAIL)
        before, ident = firmware.read(own)
        after = _promote_boot_order(before, ident)
        if before == after:
            out.write("%s is the UEFI default already\n" % own)
            return EXIT_OK
        _require_sudo(firmware, [_linux_order_args(after)])
        firmware.change(after)
        out.write("%s was put first in the UEFI boot order\n" % own)
    return EXIT_OK


def setup_boot_mode(argv, out, os_name=None):
    _need(not argv or argv in (["next"], ["order"], ["keep"]), "usage: wol setup boot mode [next|order]")
    path = boot_local_path("boot-mode")
    os_name = os_name or this_os()
    if argv == ["keep"]:
        return keep_boot_order(out, os_name)
    sudoers = ""
    if argv:
        if os_name not in ("linux", "windows"):
            raise RequestError("unsupported", "UEFI boot modes can be set on Linux and Windows nodes", EXIT_FAIL)
        with _order_lock(os_name):
            if os.path.lexists(_boot_order_path()) and FirmwareBootOrder(os_name).pending():
                raise RequestError("boot-pending", "cancel the pending transition or let it restart before changing modes",
                                   EXIT_FAIL)
            install, remove = ((_install_keep_unit, _remove_keep_unit) if os_name == "linux" else
                               (_install_keep_task, _remove_keep_task))
            was_order = _boot_mode_was_order()
            if argv == ["order"]:
                if os_name == "linux":
                    sudoers = linux_boot_order_setup_text()
                try:
                    install()
                    write_boot_setting(path, b"order\n")
                except BaseException:                 # the task does not look at the mode: it must not outlive a failure
                    if not was_order:
                        with contextlib.suppress(RequestError):
                            remove()
                    raise
            else:
                if was_order or _keep_look(os_name) == "present":
                    remove()
                write_boot_setting(path, b"next\n")
    mode = boot_mode()
    out.write("boot mode: %s (%s)\n" % (mode, path))
    if mode == "order" or (os_name in ("linux", "windows") and _keep_look(os_name) != "absent"):
        out.write("keeping the OS that was started last the default: %s\n" % _keep_status(os_name))
    out.write(sudoers)
    return EXIT_OK


def _boot_mode_was_order():
    """False only where next is saved or nothing is: a setting that cannot be read may have been order."""
    try:
        return boot_mode() != "next"
    except RequestError:
        return True


def _require_sudo(firmware, required):
    status, listing, _ = firmware.query([LINUX_SUDO, "-k", "-n", "-l"], firmware.env)
    allowed = (sudo_nopasswd(listing.decode("utf-8", "replace").replace(r"\,", ",").replace(r"\=", "="))
               if status == 0 and len(listing) < QUERY_OUTPUT_LIMIT else set())
    if any(not sudo_lets(allowed, argv) for argv in required):
        raise RequestError("boot-not-allowed", "the exact sudo permissions for setting and restoring this boot order "
                           "are missing; run wol setup boot mode order on that node for the sudoers lines", EXIT_FAIL)


def _check_linux_order_permissions(firmware, before, after):
    required = [posix_power_argv("linux", "reboot"), _ORDER_CANCEL, [SYSTEMCTL, "reboot"]]
    if before != after:
        required += [_linux_order_args(after), _linux_order_args(before)]
    _require_sudo(firmware, required)


def boot_order_here(name, load_inv, os_name, query=None, power=None, programs=None):
    boot = _boot_target(name, load_inv)
    if os_name not in ("linux", "windows"):
        raise RequestError("unsupported", "UEFI boot order mode is available on Linux and Windows", EXIT_FAIL)
    with _order_lock(os_name):
        if boot_mode() != "order":
            raise RequestError("boot-mode-changed", "the node's boot mode changed; confirm the switch again", EXIT_FAIL)
        firmware = FirmwareBootOrder(os_name, query, power, programs)
        if firmware.pending() or (os_name == "linux" and posix_pending("linux", firmware.query) is not None):
            raise RequestError("boot-pending", "the node already has a pending transition or restart", EXIT_FAIL)
        before, ident = firmware.read(boot)
        after = _promote_boot_order(before, ident)
        if os_name == "linux":
            firmware.require_not_preparing()
            _check_linux_order_permissions(firmware, before, after)
        firmware.record(before, after)
        try:
            if firmware.read(boot) != (before, ident):
                raise RequestError("boot-order-conflict", "the UEFI boot order changed before the switch", EXIT_FAIL)
        except RequestError:
            firmware.finish()                    # no firmware write was attempted
            raise
        try:
            if before != after:
                firmware.change(after)
            status = firmware.restart()
            if status not in (None, 0):
                raise RequestError("power-failed", "reboot scheduling exited %d" % status, EXIT_FAIL)
        except RequestError as exc:
            raise RequestError(exc.code, "%s; %s" % (exc, firmware.restore(before, after)), exc.status) from exc
        if status is None:
            raise RequestError("power-unknown", "reboot scheduling did not report a result; UEFI boot order is set to %s"
                               % boot, EXIT_FAIL)
        return "UEFI default boot: %s; restarting in %d minute" % (boot, POWER_DELAY // 60)


def boot_order_now(boot, firmware, pending, programs):
    before, after, committing = pending
    if committing:
        raise RequestError("power-unknown", "an immediate restart was already requested", EXIT_FAIL)
    current, ident = firmware.read(boot)
    if current != after or after[0] != ident:
        raise RequestError("boot-order-conflict", "the pending UEFI boot order does not match this request", EXIT_FAIL)
    if firmware.os_name == "linux":
        _refuse_unless_pending(posix_pending("linux", firmware.query), "reboot")
    elif not windows_cancel(firmware.power, programs):
        _refuse_unless_pending(None, "reboot")
    recorded = False
    try:
        # Record that the order must stay in place before starting immediate reboot. On Linux the old delayed
        # reboot can still be visible after systemctl accepts the immediate one, so cancel alone is no proof.
        firmware.record(before, after, committing=True)
        recorded = True
        status = firmware.restart(immediate=True)
        if status not in (None, 0):
            raise RequestError("power-failed", "immediate restart exited %d" % status, EXIT_FAIL)
    except RequestError as exc:
        if firmware.os_name == "windows":
            note = firmware.restore(before, after)
        else:
            if recorded:
                firmware.record(before, after)
            note = "the scheduled restart remains pending"
        raise RequestError(exc.code, "%s; %s" % (exc, note), exc.status) from exc
    if status is None:
        raise RequestError("power-unknown", "the immediate restart did not report a result", EXIT_FAIL)
    return "restarting into %s now; it remains the UEFI default" % boot


def serve(env, stdin, stdout, inv_path=None, in_network_fn=None, send_fn=None, now=None,
          os_name=None, query=None, power=None, programs=None, sudo=None, boot_switch=None, clear_next=None):
    """Entry point for the restricted key. Returns the exit status."""
    inv_path = inv_path or inventory_path()

    def reply(line, body=b""):
        stdout.write(line.encode("utf-8") + b"\n" + body)
        stdout.flush()
    load_inv = lambda: load_inventory_file(inv_path, now)
    try:
        op, arg, hold = parse_request_full(env.get("SSH_ORIGINAL_COMMAND"))
        if hold:                                  # the answer, then the minute on this connection (HOLD_OPS)
            if op in ("boot", "boot-order"):
                result = (boot_order_here(arg, load_inv, os_name or this_os(), query, power, programs)
                          if op == "boot-order" else boot_here(arg, load_inv, None, os_name, boot_switch))
                reply("OK " + result)
                now_fn = lambda: boot_now_here(arg, load_inv, None, os_name, query, power, programs)
            else:                                 # no body is read: one line comes, after the answer
                reply("OK " + power_here(op, os_name, power, programs, None, sudo))
                now_fn = lambda: now_here(op + "-now", os_name, power, programs, sudo, query)
            word = HOLD_WORDS.get(_read_line(stdin, 16, HOLD_TIMEOUT))
            if word is None:                      # the end of the connection, nothing in time, or another line:
                return EXIT_OK                    # what was scheduled goes on
            reply("OK " + (now_fn() if word == "now" else
                           cancel_here(load_inv, None, os_name, power, programs, sudo, query, clear_next)))
            return EXIT_OK
        if op == "wake":
            reply("OK " + wake_here(arg, load_inventory_file(inv_path, now), in_network_fn, send_fn))
        elif op == "pull":
            reply("OK inventory", dump_inventory(load_inventory_file(inv_path, now)))
        elif op == "who":
            users, unparsed = who_here(os_name, query, programs, asking=env.get("SSH_CONNECTION"))
            reply("OK who users %d unparsed %d power %s" % (len(users), unparsed, "on" if power_enabled()[0] else "off"),
                  "".join("user %s %s\n" % user for user in users).encode("utf-8"))
        elif op in POWER_OPS:
            reply("OK " + power_here(op, os_name, power, programs, stdin, sudo))
        elif op in NOW_OPS:
            reply("OK " + now_here(op, os_name, power, programs, sudo, query))
        elif op == "cancel":
            reply("OK " + cancel_here(lambda: load_inventory_file(inv_path, now), None, os_name, power, programs, sudo,
                                      query, clear_next))
        elif op == "boot":
            reply("OK " + boot_here(arg, load_inv, None, os_name, boot_switch))
        elif op == "boot-mode":
            _boot_target(arg, load_inv)
            reply("OK boot-mode " + boot_mode())
        elif op == "boot-order":
            reply("OK " + boot_order_here(arg, load_inv, os_name or this_os(), query, power, programs))
        elif op == "boot-now":
            reply("OK " + boot_now_here(arg, lambda: load_inventory_file(inv_path, now), None, os_name, query, power,
                                        programs))
        else:  # push
            data = _read_limited(stdin, MAX_INVENTORY_BYTES, PUSH_READ_TIMEOUT)
            try:
                merged = merge_into_file(inv_path, data, now, lock_timeout=SERVE_LOCK_WAIT)
            except FormatVersionError as exc:
                raise RequestError("version", "%s" % exc, EXIT_VERSION)
            except LockBusy as exc:
                raise RequestError("busy", "%s" % exc, EXIT_FAIL)
            except InventoryError as exc:
                raise RequestError("invalid", "%s" % exc)
            reply("OK merged %d entries" % len(merged["entries"]))
        return EXIT_OK
    except RequestError as exc:
        reply("ERR %s %s" % (exc.code, exc))
        return exc.status
    except InventoryError as exc:                            # local inventory unreadable
        reply("ERR local-inventory %s" % exc)
        return EXIT_FAIL
    except OSError as exc:                                   # local file problem; no traceback to the caller
        reply("ERR local-io %s" % type(exc).__name__)
        return EXIT_FAIL


# ---- client side -------------------------------------------------------------

def ssh_argv(dest, request, key=None, ssh_program="ssh"):
    """argv for one request. The destination is validated and placed after
    '--', so it can never be read as an ssh option."""
    check_ssh_dest(dest)
    parse_request(request)
    # -F none: no user or system ssh_config, so no extra IdentityFile, agent/X11
    # forwarding or proxy from there (ssh(1) -F: '"none": no configuration files').
    return [ssh_program, "-F", "none", "-i", key or key_path(),
            "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
            "-o", "ControlMaster=no", "-o", "ControlPath=none",
            "-o", "ConnectTimeout=%d" % SSH_CONNECT_TIMEOUT, "-o", "LogLevel=ERROR", "-T",
            "--", dest, request]


def overlapped_pipe(child_reads):
    """Windows: (our fd, child fd) of a named pipe whose child end is opened
    for overlapped I/O (our end is an ordinary synchronous handle). The pipe
    has one instance, a random name, refuses remote clients, and its child end
    is opened here right after it is created: if anyone else connected first,
    that open fails and nothing is sent."""
    import _winapi
    import msvcrt
    name = r"\\.\pipe\wol-%d-%s" % (os.getpid(), os.urandom(8).hex())
    access = 0x2 if child_reads else 0x1                  # PIPE_ACCESS_OUTBOUND / PIPE_ACCESS_INBOUND
    ours = _winapi.CreateNamedPipe(name, access | _winapi.FILE_FLAG_FIRST_PIPE_INSTANCE,
                                   _winapi.PIPE_WAIT | 0x8,             # PIPE_REJECT_REMOTE_CLIENTS
                                   1, 65536, 65536, 0, _winapi.NULL)
    try:
        child = _winapi.CreateFile(name, _winapi.GENERIC_READ if child_reads else _winapi.GENERIC_WRITE, 0,
                                   _winapi.NULL, _winapi.OPEN_EXISTING, _winapi.FILE_FLAG_OVERLAPPED, _winapi.NULL)
    except OSError:
        _winapi.CloseHandle(ours)
        raise
    return (msvcrt.open_osfhandle(ours, os.O_WRONLY if child_reads else os.O_RDONLY),
            msvcrt.open_osfhandle(child, os.O_RDONLY if child_reads else os.O_WRONLY))


def run_captured(argv, data=None, timeout=None, platform=None):
    """subprocess.run with data on stdin and stdout and stderr captured.

    On Windows the child's three standard handles are named pipes opened for
    overlapped I/O (overlapped_pipe): OpenSSH for Windows reads and writes
    them with ReadFileEx/WriteFileEx, which need such handles. Given the
    anonymous pipes subprocess makes, ssh (9.5 and 10.0, measured) never sent
    a body that was already waiting and did not exit after the remote command
    had ended while its stdout was a pipe. Without data the child's stdin is
    at end of file there; elsewhere it is this process's stdin (subprocess)."""
    platform = platform or sys.platform
    if not platform.startswith("win"):
        return subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    import threading
    fds = []
    try:
        for child_reads in (True, False, False):
            fds.append(overlapped_pipe(child_reads))
        (w_in, c_in), (r_out, c_out), (r_err, c_err) = fds
        proc = subprocess.Popen(argv, stdin=c_in, stdout=c_out, stderr=c_err)
    except BaseException:
        for pair in fds:
            for fd in pair:
                os.close(fd)
        raise
    for fd in (c_in, c_out, c_err):
        os.close(fd)                                    # the child has its own copies
    got = {r_out: [], r_err: []}

    def drain(fd):
        with open(fd, "rb", buffering=0) as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                got[fd].append(chunk)

    def feed():
        with open(w_in, "wb", buffering=0) as fh:
            try:
                fh.write(data or b"")
            except OSError:
                pass                                    # the child exited without reading; its status says why
    threads = [threading.Thread(target=f, args=a, daemon=True) for f, a in ((drain, (r_out,)), (drain, (r_err,)), (feed, ()))]
    for t in threads:
        t.start()
    try:
        proc.wait(timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise
    for t in threads:
        t.join(5)
    return subprocess.CompletedProcess(argv, proc.returncode, b"".join(got[r_out]), b"".join(got[r_err]))


def ssh_transport(dest, request, stdin_bytes=b"", runner=None, key=None, timeout=None):
    """Run one request. Returns (status, first_line, body_bytes, stderr_text)."""
    timeout = SSH_REQUEST_TIMEOUT if timeout is None else timeout
    key = key or key_path()
    preconnect_failure = SSH_NOT_SENT if request.split(" ")[1:2] in (["boot"], ["boot-order"]) else 255
    if not os.path.isfile(key):
        # ssh would silently fall back to the default keys; never let it.
        return preconnect_failure, "", b"", "wol key %s not found (create it with the key setup step)" % key
    runner = runner or (lambda argv, data: run_captured(argv, data, timeout))
    try:
        proc = runner(ssh_argv(dest, request, key), stdin_bytes)
    except subprocess.TimeoutExpired:
        return 255, "", b"", "timed out after %.0fs" % timeout
    except OSError as exc:
        return preconnect_failure, "", b"", "cannot run ssh: %s" % exc
    out = proc.stdout or b""
    first, _, body = out.partition(b"\n")
    return proc.returncode, first.decode("utf-8", "replace").strip(), body, (proc.stderr or b"").decode("utf-8", "replace").strip()


HOLD_REPLY_TIMEOUT = 30.0    # for the answer to "now" or "cancel" on a held connection (sudo, then the next start)


class PlainHold:
    """A held request where nothing is held (an injected transport, or a node
    with an older wol): the answer comes from one request, and what is chosen
    within the minute goes as a request of its own on a new connection."""

    def __init__(self, transport, dest, request):
        self.transport = transport
        self.answer = transport(dest, request)

    def close(self):
        pass


class SshHold:
    """`wol/1 <op> ... hold` over ssh, with the connection kept open: answer
    is (status, first line, b"", stderr) as from ssh_transport; transport
    sends a later wol/1 cancel or *-now as the line "cancel" or "now" on
    that connection (a node that has scheduled a shutdown takes no new
    logins), and only if that connection is gone, as a new request."""

    def __init__(self, dest, request, key=None, timeout=None, spawn=None):
        import queue
        import threading
        self.dest, self.lines, self.errparts, self.proc, self.stdin = dest, queue.Queue(), [], None, None
        timeout = SSH_REQUEST_TIMEOUT if timeout is None else timeout
        key = key or key_path()
        preconnect_failure = SSH_NOT_SENT if request.split(" ")[1:2] in (["boot"], ["boot-order"]) else 255
        if not os.path.isfile(key):
            self.answer = (preconnect_failure, "", b"", "wol key %s not found (create it with the key setup step)" % key)
            return
        try:
            self.proc, self.stdin, out_fd, err_fd = (spawn or _spawn_piped)(ssh_argv(dest, request, key))
        except OSError as exc:
            self.answer = (preconnect_failure, "", b"", "cannot run ssh: %s" % exc)
            return

        def read_lines(fd):
            with open(fd, "rb", buffering=0) as fh:
                got = b""
                for chunk in iter(lambda: fh.read(4096), b""):
                    got += chunk
                    while b"\n" in got:
                        line, got = got.split(b"\n", 1)
                        self.lines.put(line.decode("utf-8", "replace").strip())
            self.lines.put(None)                  # the end of the connection

        def read_err(fd):
            with open(fd, "rb", buffering=0) as fh:
                for chunk in iter(lambda: fh.read(4096), b""):
                    if sum(len(part) for part in self.errparts) < 65536:
                        self.errparts.append(chunk)
        for target, fd in ((read_lines, out_fd), (read_err, err_fd)):
            threading.Thread(target=target, args=(fd,), daemon=True).start()
        first = self._line(timeout)
        if first is None or not first.startswith("OK "):          # the node is done with this request
            status = self._end(5)
            self.answer = (255 if status is None else status, first or "", b"", self._errtext())
        else:
            self.answer = (EXIT_OK, first, b"", "")

    def _line(self, timeout):
        import queue
        try:
            return self.lines.get(timeout=timeout)
        except queue.Empty:
            return None

    def _errtext(self):
        return b"".join(self.errparts).decode("utf-8", "replace").strip()

    def _end(self, timeout):
        """Close this side's input and wait for ssh to end: its exit status, or None (then it is ended)."""
        if self.proc is None:
            return None
        try:
            self.stdin.close()
        except OSError:
            pass
        try:
            return self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            return None

    def transport(self, dest, request):
        word = "now" if request.endswith("-now") or " boot-now " in request else "cancel"
        alive = self.proc is not None and self.proc.poll() is None
        if alive:
            try:
                self.stdin.write(("%s\n" % word).encode("ascii"))
                self.stdin.flush()
            except OSError:
                alive = False
        if alive:
            line = self._line(HOLD_REPLY_TIMEOUT)
            if line is not None:
                self._end(5)
                return (EXIT_OK if line.startswith("OK ") else EXIT_FAIL), line, b"", ""
            if word == "now":                     # it may have gone down before it could answer
                self._end(5)
                return 255, "", b"", "no answer on the held connection"
        self._end(5)                              # gone: a cancel still goes as a request of its own (Windows takes it)
        return ssh_transport(dest, request)

    def close(self):
        self._end(10)


def _spawn_piped(argv):
    """Start argv with three pipes: (process, its stdin as a writable file, our stdout fd, our stderr fd).
    On Windows the child's ends are overlapped named pipes (see run_captured). The child is kept out of
    this terminal's Ctrl-C (a session or process group of its own): Ctrl-C there goes to the whole
    foreground group, and it would end the held connection before "cancel" could go on it."""
    if not sys.platform.startswith("win"):
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
        return proc, proc.stdin, os.dup(proc.stdout.fileno()), os.dup(proc.stderr.fileno())
    fds = []
    try:
        for child_reads in (True, False, False):
            fds.append(overlapped_pipe(child_reads))
        (w_in, c_in), (r_out, c_out), (r_err, c_err) = fds
        proc = subprocess.Popen(argv, stdin=c_in, stdout=c_out, stderr=c_err,
                                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)     # Ctrl-C is off in a new group
    except BaseException:
        for pair in fds:
            for fd in pair:
                os.close(fd)
        raise
    for fd in (c_in, c_out, c_err):
        os.close(fd)
    return proc, open(w_in, "wb", buffering=0), r_out, r_err


def ssh_hold(dest, request):
    return SshHold(dest, request)


def _held_request(hold, transport, dest, op, arg=None):
    """Send op (shutdown, reboot, boot <arg>) held open when hold is given, else as one plain request."""
    if hold is None:
        return PlainHold(transport, dest, format_request(op, arg))
    held = hold(dest, format_request(op, arg, hold=True))
    if held.answer[1].startswith("ERR bad-request "):     # a wol there from before 0.6: the plain request
        held.close()
        return PlainHold(transport, dest, format_request(op, arg))
    return held


def _clean(text, limit=300):
    """Remote text shown to the user: no control characters (terminal escapes)."""
    return "".join(ch if ch.isprintable() else "?" for ch in text)[:limit]


def relay_candidates(inv, net_name, me=None):
    """Nodes that accept requests and belong to the network, by name."""
    return [(name, data) for name, data in live(inv, "node").items()
            if data["accept"] and data["net"] == net_name and name != me]


FORWARD_RESOLVE_TIMEOUT = 3.0   # seconds; no source for the value: short enough not to hold up the relay much,
                                # long next to a normal lookup (tens of ms)


def resolve_ipv4(host, timeout=FORWARD_RESOLVE_TIMEOUT, lookup=None):
    """The IPv4 address of a forwarding destination. getaddrinfo has no time
    limit of its own, so the lookup runs in a thread that is given up after
    `timeout` seconds. Raises OSError."""
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        pass
    import threading
    lookup = lookup or (lambda h: socket.getaddrinfo(h, None, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0])
    result = {}

    def run():
        try:
            result["ip"] = lookup(host)
        except Exception as exc:  # reported as the reason the send did not happen
            result["error"] = exc
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise OSError("no answer from the name lookup of %s within %gs" % (host, timeout))
    if "error" in result:
        raise OSError("cannot resolve %s: %s" % (host, result["error"]))
    return check_ipv4(result["ip"], "address of %s" % host)


def forward_target(dev, net):
    """(host, port) the router forwards for this device: the device's own port if it has one."""
    host, _, port = net["forward"].rpartition(":")
    return host, dev.get("forward_port", int(port))


def forward_message(name, dev, net, ip):
    host, port = forward_target(dev, net)
    return "sent %s (%s) -> %s:%d%s" % (name, dev["mac"], host, port, " (%s)" % ip if ip and ip != host else "")


def send_forward(name, dev, net, send_fn=None, lookup=None, timeout=FORWARD_RESOLVE_TIMEOUT):
    """Send the magic packet to the router's forwarded port from outside its
    network. Returns a message; raises OSError. UDP: that it was sent says
    nothing about whether it arrived."""
    send_fn = send_fn or send_magic
    host, port = forward_target(dev, net)
    ip = resolve_ipv4(host, timeout, lookup)
    send_fn(dev["mac"], ip, port)
    return forward_message(name, dev, net, ip)


def wake_device(name, inv, me=None, in_network_fn=None, send_fn=None, transport=None, log=None, forward_fn=None):
    """Direct broadcast when inside the device's network, otherwise (or when
    the direct send fails) ask the network's nodes in turn; a router whose
    method is forward also gets the packet on its forwarded port, before and
    whatever the relay does. Returns (status, messages)."""
    transport = transport or ssh_transport
    forward_fn = forward_fn or send_forward
    log = log if log is not None else []
    devs = live(inv, "dev")
    if name not in devs:
        log.append("wol: %s is not in the inventory" % name)
        return EXIT_USAGE, log
    net_name = devs[name]["net"]
    try:
        log.append(wake_here(name, inv, in_network_fn, send_fn))
        return EXIT_OK, log
    except RequestError as exc:
        if exc.code not in ("not-in-network", "send-failed"):
            log.append("wol: %s" % exc)
            return exc.status, log
        log.append("direct: %s" % exc)
    forwarded = False
    net = live(inv, "net")[net_name]                  # (wake_here has refused a device whose network is not there)
    if wake_method(net) == "forward":
        try:
            log.append("forward: %s" % forward_fn(name, devs[name], net))
            forwarded = True
        except OSError as exc:
            log.append("forward: %s" % exc)
    candidates = relay_candidates(inv, net_name, me)
    if not candidates:
        log.append("wol: no node in network %s accepts requests" % net_name)
        return (EXIT_OK if forwarded else EXIT_FAIL), log
    for node, data in candidates:
        status, first, _, err = transport(data["ssh"], format_request("wake", name))
        first, err = _clean(first), _clean(err.splitlines()[-1]) if err else ""
        if status == EXIT_OK and first.startswith("OK "):
            log.append("via %s: %s" % (node, first[3:]))
            return EXIT_OK, log
        if first.startswith("ERR version"):
            log.append("via %s: %s (update wol on the older node)" % (node, first[4:]))
        elif first.startswith("ERR "):
            log.append("via %s: refused: %s" % (node, first[4:]))
        else:
            log.append("via %s: unreachable (ssh exit %s)%s" % (node, status, (": " + err) if err else ""))
    if forwarded:                                     # sent one way: whether it arrived only the check can tell
        return EXIT_OK, log
    log.append("wol: could not wake %s" % name)
    return EXIT_FAIL, log


# ---------------------------------------------------------------------------
# Sync
#
# Every run pulls the inventory from every other node that accepts requests
# (in parallel, within a time budget), merges what passes the format check,
# and pushes the result back to nodes whose copy differs. Merge is per entry
# (see merge()), so the order in which nodes talk does not matter.
# ---------------------------------------------------------------------------

SYNC_BUDGET = 8.0
SYNC_PULL_SHARE = 0.6        # pulls may use 60% of the budget; the rest is kept for pushes
SYNC_LOCK_WAIT = 2.0


def _parallel(jobs, deadline):
    """Run callables in threads; return {name: result or None if unfinished}."""
    import threading
    results = {}

    def run(name, fn):
        try:
            results[name] = fn()
        except Exception as exc:  # reported per node
            results[name] = ("error", "%s: %s" % (type(exc).__name__, exc))
    threads = [threading.Thread(target=run, args=(n, f), daemon=True) for n, f in jobs]
    for t in threads:
        t.start()
    for t in threads:
        t.join(max(0.0, deadline - time.monotonic()))
    return {n: results.get(n) for n, _ in jobs}


def sync(inv_path=None, me=None, transport=None, budget=None, lock_wait=None, now=None):
    """Pull, merge, push. Returns a list of (node, message). Never raises for
    a single node's failure; the local file changes only with valid data."""
    inv_path = inv_path or inventory_path()
    transport = transport or ssh_transport
    budget = SYNC_BUDGET if budget is None else budget
    lock_wait = SYNC_LOCK_WAIT if lock_wait is None else lock_wait
    start = time.monotonic()
    deadline = start + budget
    pull_deadline = start + budget * SYNC_PULL_SHARE
    report = []
    if me is None:
        # Without a node name this node cannot tell itself apart from the others.
        return [("local", "node name not set (%s); not syncing" % os.path.join(config_dir(), "node"))]
    local = load_inventory_file(inv_path, now)
    peers = [(n, d) for n, d in live(local, "node").items() if d["accept"] and n != me]
    if not peers:
        return report

    def pull(dest):
        remaining = max(0.1, pull_deadline - time.monotonic())
        status, first, body, err = transport(dest, format_request("pull"), b"", timeout=remaining)
        if status == EXIT_OK and first == "OK inventory":
            try:
                return ("ok", parse_inventory(body, now))
            except FormatVersionError as exc:
                return ("error", "%s" % exc)
            except InventoryError as exc:
                return ("error", "rejected inventory: %s" % exc)
        if first.startswith("ERR "):
            return ("error", first[4:])
        return ("error", "unreachable (ssh exit %s)%s" % (status, (": " + err.splitlines()[-1]) if err else ""))

    pulled = _parallel([(n, (lambda d=d: pull(d["ssh"]))) for n, d in peers], pull_deadline)
    good = {}
    for name, res in pulled.items():
        if res is None:
            report.append((name, "no answer within %.1fs" % (budget * SYNC_PULL_SHARE)))
        elif res[0] == "ok":
            good[name] = res[1]
        else:
            report.append((name, res[1]))

    try:
        with inventory_lock(inv_path, timeout=lock_wait):
            current = load_inventory_file(inv_path, now)
            merged = current
            for inv in good.values():
                merged = merge(merged, inv)
            if merged != current:
                save_inventory_file(inv_path, merged)
    except InventoryError as exc:
        report.append(("local", "merge skipped: %s" % exc))
        return report

    body = dump_inventory(merged)

    def push(dest):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return ("error", "no time left to push")
        status, first, _, err = transport(dest, format_request("push"), body, timeout=remaining)
        if status == EXIT_OK and first.startswith("OK "):
            return ("ok", "pushed")
        return ("error", first[4:] if first.startswith("ERR ") else "push failed (ssh exit %s)" % status)

    targets = [(n, d) for n, d in peers if n in good and good[n] != merged]
    pushed = _parallel([(n, (lambda d=d: push(d["ssh"]))) for n, d in targets], deadline)
    for name in good:
        if name not in dict(targets):
            report.append((name, "in sync"))
        else:
            res = pushed.get(name)
            report.append((name, "no answer to push" if res is None else res[1]))
    return report


# ---------------------------------------------------------------------------
# Editing as a table
#
# The inventory is shown as one line per entry in [net]/[dev]/[node]
# sections; "-" means empty. Saving compares with the copy taken when the
# editor opened, so only changed lines get a new change time, removed lines
# become deletions, and changes that sync brought in meanwhile are kept.
# The lock is taken only for the save, never while the editor is open.
# ---------------------------------------------------------------------------

TABLE_COLUMNS = {
    "net": ("gateway_ip", "gateway_mac", "broadcast", "port", "wake", "forward"),
    "dev": ("mac", "net", "check", "forward_port", "boot"),      # boot last: it may hold spaces
    "node": ("ssh", "net", "accept", "os"),
}
TABLE_HEADER = """# wol inventory. One entry per line, columns separated by spaces, "-" = empty.
# Delete a line to delete that entry. Lines starting with # are ignored.
"""


def _cell(kind, col, value):
    if col == "accept":
        return "yes" if value else "no"
    if value in ("", None):
        return "-"
    if kind == "dev" and col == "boot" and (value == "-" or value.startswith("\\")):
        return "\\" + value
    return str(value)


def render_table(inv):
    out = [TABLE_HEADER]
    for kind in KINDS:
        cols = TABLE_COLUMNS[kind]
        rows = [[name] + [_cell(kind, c, data.get(c)) for c in cols] for name, data in live(inv, kind).items()]
        head = ["# name"] + list(cols)
        widths = [max(len(r[i]) for r in rows + [head]) for i in range(len(head))]
        out.append("\n[%s]\n" % kind)
        out.append("  ".join(h.ljust(w) for h, w in zip(head, widths)).rstrip() + "\n")
        for r in rows:
            out.append("  ".join(v.ljust(w) for v, w in zip(r, widths)).rstrip() + "\n")
    return "".join(out)


def parse_table(text):
    """{(kind, name): data} from an edited table; InventoryError with line numbers."""
    result, kind = {}, None
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            kind = line[1:-1].strip()
            _need(kind in KINDS, "line %d: unknown section [%s]" % (no, kind))
            continue
        _need(kind is not None, "line %d: entry before any [net]/[dev]/[node] section" % no)
        cols = TABLE_COLUMNS[kind]
        # the last [dev] column (boot) is the rest of the line: a boot entry name may hold spaces
        cells = line.split(None, len(cols)) if kind == "dev" else line.split()
        if kind == "dev" and len(cells) == len(cols):           # a line written before the boot column: no boot entry
            cells.append("-")
        _need(len(cells) == len(cols) + 1, "line %d: [%s] needs %d columns (name %s), got %d"
              % (no, kind, len(cols) + 1, " ".join(cols), len(cells)))
        name = cells[0]
        data = {}
        for col, val in zip(cols, cells[1:]):
            if col == "accept":
                _need(val in ("yes", "no"), "line %d: accept must be yes or no" % no)
                data[col] = val == "yes"
            elif col in ("port", "forward_port"):
                if val != "-":
                    _need(re.fullmatch(r"[0-9]{1,5}", val) is not None, "line %d: %s must be a number" % (no, col))
                    data[col] = int(val)
            elif col in ("check", "wake", "forward", "boot"):
                if val != "-":
                    data[col] = val[1:] if col == "boot" and (val == r"\-" or val.startswith("\\\\")) else val
            elif col == "net" and kind == "node":
                data[col] = "" if val == "-" else val
            else:
                data[col] = val
        try:
            check_name(name)
            data = normalize_data(kind, data)
        except InventoryError as exc:
            raise InventoryError("line %d: %s" % (no, exc))
        _need((kind, name) not in result, "line %d: %s %s appears twice" % (no, kind, name))
        result[(kind, name)] = data
    return result


def table_changes(inv_at_open, edited):
    """[(op, kind, name, data)] turning the opened copy into the edited table."""
    before = {(k, n): d for k in KINDS for n, d in live(inv_at_open, k).items()}
    changes = []
    for key, data in sorted(edited.items()):
        if before.get(key) != data:
            changes.append(("set", key[0], key[1], data))
    for key in sorted(set(before) - set(edited)):
        changes.append(("delete", key[0], key[1], None))
    return changes


def save_edit(path, inv_at_open, text, by, now=None, lock_timeout=10.0):
    """Validate the edited table, then apply only its changes to the current
    file under the lock. Raises InventoryError (file untouched) on bad input."""
    changes = table_changes(inv_at_open, parse_table(text))
    if not changes:
        return changes
    for op, kind, name, _ in changes:
        if op == "set" and name not in live(inv_at_open, kind):
            check_new_name(name, "%s name" % kind)
    with inventory_lock(path, timeout=lock_timeout):
        current = load_inventory_file(path, now)
        for op, kind, name, data in changes:
            if op == "set":
                current = set_entry(current, kind, name, data, by, now)
            else:
                current = delete_entry(current, kind, name, by, now)
        save_inventory_file(path, current)
    return changes


def default_editor(env=None, platform=None):
    env = os.environ if env is None else env
    platform = platform or sys.platform
    value = env.get("VISUAL") or env.get("EDITOR")
    if value:
        import shlex
        if not platform.startswith("win"):
            return shlex.split(value)
        # posix=False keeps the quotes in the tokens (shlex docs, non-POSIX mode)
        return [t[1:-1] if len(t) >= 2 and t[0] == t[-1] == '"' else t for t in shlex.split(value, posix=False)]
    return ["notepad"] if platform.startswith("win") else ["vi"]


EDIT_LOCK_WAIT = 10.0


def edit_inventory(path, by, editor=None, run_editor=None, now=None, err=None):
    """Open the table in an editor and save the changes. Returns (status, changes)."""
    err = err or sys.stderr
    editor = editor or default_editor()
    run_editor = run_editor or (lambda argv: subprocess.run(argv).returncode)
    inv_at_open = load_inventory_file(path, now)
    text = render_table(inv_at_open)
    fd, tmp = tempfile.mkstemp(prefix="wol-edit-", suffix=".txt")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    try:
        rc = run_editor(list(editor) + [tmp])
    except OSError as exc:
        err.write("wol: cannot run editor %s: %s; nothing saved (your text: %s)\n" % (editor[0], exc, tmp))
        return EXIT_FAIL, []
    with open(tmp, "r", encoding="utf-8-sig") as fh:      # editors on Windows may add a BOM
        edited = fh.read()
    if rc != 0:
        err.write("wol: editor exited with %s; nothing saved (your text: %s)\n" % (rc, tmp))
        return EXIT_FAIL, []
    try:
        changes = save_edit(path, inv_at_open, edited, by, now, lock_timeout=EDIT_LOCK_WAIT)
    except LockBusy as exc:
        err.write("wol: %s\nnothing saved; your text is kept in %s\n" % (exc, tmp))
        return EXIT_FAIL, []
    except InventoryError as exc:
        err.write("wol: %s\nnothing saved; your text is kept in %s\n" % (exc, tmp))
        return EXIT_USAGE, []
    os.unlink(tmp)
    return EXIT_OK, changes


# ---------------------------------------------------------------------------
# Installing on other nodes
# ---------------------------------------------------------------------------

def ssh_alias_target(alias, runner=None):
    """(user, host) that the user's ssh config maps an alias to, or None if
    the name is not an alias (ssh -G reports the name itself as hostname)."""
    check_name(alias, "ssh alias")
    runner = runner or (lambda argv: subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10))
    try:
        proc = runner(["ssh", "-G", "--", alias])
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise InventoryError("cannot resolve ssh alias %s: %s" % (alias, type(exc).__name__))
    out = proc.stdout.decode("utf-8", "replace") if isinstance(proc.stdout, bytes) else proc.stdout
    conf = {}
    for line in out.splitlines():
        key, _, value = line.partition(" ")
        conf.setdefault(key.lower(), value.strip())
    host, user = conf.get("hostname", ""), conf.get("user", "")
    if not host or host.lower() == alias.lower():       # ssh -G lower-cases a plain name
        return None
    _need(conf.get("port", "22") == "22", "ssh alias %s uses port %s; wol destinations are user@host on port 22"
          % (alias, conf.get("port")))
    _need(conf.get("proxyjump", "none") in ("", "none") and conf.get("proxycommand", "none") in ("", "none"),
          "ssh alias %s goes through a proxy; wol destinations must be reachable directly" % alias)
    return user, host


PROGRAM_DIR = ".local/share/wol"           # fixed body location, independent of the command name
INSTALL_NAMES = ("wol", "wol-next")


def _not_ours_text(name, shown, replace):
    """What a refused install says: only choices that exist for this call."""
    if replace:
        return ("existing %s is not a wol launcher and %s.bash-bak is already there, move one of them away first"
                % (shown, shown))
    other = "install under another name with --name wol-next, or " if name == "wol" else ""
    return ("existing %s is not a wol launcher, %sadd --replace to keep it as %s.bash-bak and put wol in its place"
            % (shown, other, shown.rsplit("/", 1)[-1]))


def install_steps(dest, os_name, name="wol", source=None, replace=False):
    """argv lists that install this file on another node over the user's
    normal ssh (not the wol key): body at ~/.local/share/wol/wol.py, a small
    launcher called <name> that runs it, and ~/.local/bin on the PATH of every
    shell (`setup path`, run there). The first step only looks: an existing
    <name> that is not a wol launcher (e.g. an older script of that name)
    stops the install before anything is copied. With replace=True it is moved
    to <name>.bash-bak when the launcher is written (an existing backup is
    never overwritten). The last step runs `<name> --version` the way a
    one-line ssh command does."""
    _need(name in INSTALL_NAMES, "install name must be one of %s" % ", ".join(INSTALL_NAMES))
    _need(os_name in OS_NAMES, "os must be one of %s" % ", ".join(OS_NAMES))
    check_ssh_dest(dest) if "@" in dest or NUMERIC_HOST_RE.fullmatch(dest) else check_name(dest, "ssh alias")
    source = source or os.path.abspath(__file__)
    if os_name == "windows":
        body = PROGRAM_DIR + "/wol.py"
        launcher = "@python \"%USERPROFILE%\\.local\\share\\wol\\wol.py\" %*\r\n"
        target = "$HOME\\.local\\bin\\%s.cmd" % name
        not_ours = "(Test-Path %s) -and -not (Select-String -Quiet -SimpleMatch -Path %s -Pattern 'share\\wol\\wol.py')" % (target, target)
        refuse = "[Console]::Error.WriteLine('%s'); exit 3" % _not_ours_text(name, "%s.cmd" % name, replace)
        if replace:
            look = "if ((%s) -and (Test-Path %s.bash-bak)) { %s }" % (not_ours, target, refuse)
            guard = "if (%s) { if (-not (Test-Path %s.bash-bak)) { Move-Item %s %s.bash-bak } else { exit 3 } }; " % (
                not_ours, target, target, target)
        else:
            look = "if (%s) { %s }" % (not_ours, refuse)
            guard = "if (%s) { exit 3 }; " % not_ours
        return [
            ["ssh", "--", dest, "powershell -NoProfile -Command \"%s\"" % look],
            ["ssh", "--", dest, "powershell -NoProfile -Command \"New-Item -ItemType Directory -Force -Path "
             "$HOME\\.local\\share\\wol,$HOME\\.local\\bin | Out-Null\""],
            ["scp", "-q", "--", source, "%s:%s" % (dest, body)],
            ("stdin", launcher, ["ssh", "--", dest, "powershell -NoProfile -Command \"%s$input | Set-Content -Encoding ascii %s\""
                                 % (guard, target)]),
            ["ssh", "--", dest, "python \"%USERPROFILE%\\.local\\share\\wol\\wol.py\" setup path"],
            ["ssh", "--", dest, "%s --version" % name],
        ]
    launcher = '#!/bin/sh\nexec /usr/bin/python3 "$HOME/%s/wol.py" "$@"\n' % PROGRAM_DIR
    f = "$HOME/.local/bin/%s" % name
    not_ours = '[ -e "%s" ] && ! grep -q "%s/wol.py" "%s"' % (f, PROGRAM_DIR, f)
    refuse = 'echo "%s" >&2; exit 3' % _not_ours_text(name, "~/.local/bin/%s" % name, replace)
    if replace:
        look = 'if %s && [ -e "%s.bash-bak" ]; then %s; fi' % (not_ours, f, refuse)
        guard = '{ if %s; then [ -e "%s.bash-bak" ] && exit 3; mv "%s" "%s.bash-bak"; fi; }' % (not_ours, f, f, f)
    else:
        look = 'if %s; then %s; fi' % (not_ours, refuse)
        guard = '{ if %s; then exit 3; fi; }' % not_ours
    return [
        ["ssh", "--", dest, look],
        ["ssh", "--", dest, "mkdir -p ~/%s ~/.local/bin" % PROGRAM_DIR],
        ["scp", "-q", "--", source, "%s:%s/wol.py" % (dest, PROGRAM_DIR)],
        ("stdin", launcher, ["ssh", "--", dest, '%s && cat > "%s" && chmod 755 "%s"' % (guard, f, f)]),
        ["ssh", "--", dest, '/usr/bin/python3 "$HOME/%s/wol.py" setup path' % PROGRAM_DIR],
        ["ssh", "--", dest, "%s --version" % name],
    ]


def run_install(steps, runner=None, out=None):
    out = out or sys.stdout
    runner = runner or (lambda argv, data: run_captured(argv, data, 60))
    for item in steps:
        step, data = item, None
        if isinstance(item, tuple):
            _, text, step = item
            data = text.encode("utf-8")
        try:
            proc = runner(step, data)
        except subprocess.TimeoutExpired:
            out.write("install failed at: %s\n  timed out\n" % " ".join(step[:3]))
            return EXIT_FAIL
        except OSError as exc:
            out.write("install failed at: %s\n  %s\n" % (" ".join(step[:3]), type(exc).__name__))
            return EXIT_FAIL
        if proc.returncode != 0:
            err = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
            out.write("install failed at: %s\n  %s\n" % (" ".join(step[:3]), _clean(err[-1]) if err else "exit %s" % proc.returncode))
            if item is steps[-1]:
                out.write("  the earlier steps were done. If the message above says the command was not found, ~/.local/bin is\n"
                          "  not on the PATH of non-login shells there (wol setup path on that node says what it did)\n")
            return EXIT_FAIL
    last = (proc.stdout or b"").decode("utf-8", "replace").strip()
    if not last.startswith("wol %s " % VERSION):
        out.write("install failed at: %s\n  it answered %r, not as this version (wol %s): another program of that name "
                  "may come first on the PATH there\n" % (" ".join(step[:4]), _clean(last)[:80], VERSION))
        return EXIT_FAIL
    out.write("installed: %s\n" % _clean(last))
    return EXIT_OK


# ---- wol on the PATH (the `setup path` step, run on the node itself) ---------
#
# A one-line ssh command (`ssh <node> wol <name>`) runs in a shell that is
# neither a login shell nor interactive, so ~/.local/bin has to be on the
# PATH of every shell: on macOS in ~/.zshenv (zsh reads it always;
# ~/.zprofile only for login shells), on Linux in ~/.profile and ~/.bashrc,
# on Windows in the user's PATH in the registry (HKCU\Environment), written
# as an absolute path and with the value's type left as it was: stored as
# REG_SZ, entries like %SystemRoot% in a REG_EXPAND_SZ value stop expanding.

PATH_LINE = 'case ":$PATH:" in *":$HOME/.local/bin:"*) ;; *) export PATH="$PATH:$HOME/.local/bin" ;; esac'


def startup_files(os_name, home):
    names = (".zshenv",) if os_name == "macos" else (".profile", ".bashrc")
    return [os.path.join(home, n) for n in names]


_PATH_ASSIGN_RE = re.compile(r"(?<![A-Za-z0-9_])(?:PATH|path)\s*\+?=")
_LOCAL_BIN_RE = re.compile(r"\.local/bin(?!/?[A-Za-z0-9_.-])")


def ensure_startup_path(path, present=None):
    """Put ~/.local/bin on the PATH in a shell startup file. Returns
    "already" or "added".

    present: what a real shell said (True: it is on the PATH, leave the file
    alone; False: it is not, whatever the file looks like). None: nobody
    could be asked, so the file is read instead: a line that is not a comment
    and assigns PATH (or zsh's path array) with .local/bin in it counts."""
    data = b""
    if os.path.exists(path):
        with open(path, "rb") as fh:
            data = fh.read()
    lines = [line.split(" #")[0].strip() for line in data.decode("utf-8", "replace").splitlines()]
    lines = [line for line in lines if not line.startswith("#")]
    if present or PATH_LINE in lines:
        return "already"
    if present is None and any(_PATH_ASSIGN_RE.search(line) and _LOCAL_BIN_RE.search(line) for line in lines):
        return "already"
    text = "# added by wol setup: ~/.local/bin on the PATH of every shell\n%s\n" % PATH_LINE
    with open(path, "ab") as fh:
        fh.write((b"\n" if data and not data.endswith(b"\n") else b"") + text.encode("utf-8"))
    return "added"


def zsh_path_entries(home, runner=None):
    """The PATH of a zsh that is neither a login shell nor interactive and is
    given nothing but HOME: what `ssh <node> wol ...` runs in on macOS. None
    when it cannot be asked."""
    runner = runner or (lambda argv: subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10))
    try:
        proc = runner(["/usr/bin/env", "-i", "HOME=%s" % home, "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "/bin/zsh", "-c",
                       "print -r -- $PATH"])
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    lines = (proc.stdout or b"").decode("utf-8", "replace").strip().splitlines()      # a .zshenv may print something first
    return [entry if entry == "/" else entry.rstrip("/") for entry in (lines[-1] if lines else "").split(":")]


def _win_dir_key(text, env=None):
    """A PATH entry reduced to what Windows compares: variables expanded,
    case folded, no trailing backslash."""
    env = os.environ if env is None else env
    text = re.sub(r"%([^%]+)%", lambda m: env.get(m.group(1), env.get(m.group(1).upper(), m.group(0))), text.strip())
    return text.replace("/", "\\").rstrip("\\").lower()


def _notify_environment_change():
    """Tell running programs that the environment changed: WM_SETTINGCHANGE
    to every top-level window this session can reach (from an ssh session
    that may not include the desktop of a person who is logged in). Returns
    what SendMessageTimeoutW returned (0 = failed or timed out)."""
    import ctypes
    send = ctypes.windll.user32.SendMessageTimeoutW
    send.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_uint,
                     ctypes.POINTER(ctypes.c_size_t)]
    send.restype = ctypes.c_size_t
    result = ctypes.c_size_t()
    return send(0xFFFF, 0x001A, 0, "Environment", 0x0002, 5000, ctypes.byref(result))    # HWND_BROADCAST, SMTO_ABORTIFHUNG


def ensure_windows_path(entry, reg=None, notify=None, backup_dir=None, subkey="Environment", env=None):
    """Append entry to the user's PATH unless it is there. The value keeps its
    registry type; the old value is written to a backup file first; running
    programs are told once. Returns "already" or "added"."""
    if reg is None:
        import winreg as reg
    notify = notify or _notify_environment_change
    backup_dir = backup_dir or config_dir()
    with reg.OpenKey(reg.HKEY_CURRENT_USER, subkey, 0, reg.KEY_READ | reg.KEY_SET_VALUE) as key:
        try:
            value, kind = reg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            value, kind = None, reg.REG_EXPAND_SZ
        if value is not None and (kind not in (reg.REG_SZ, reg.REG_EXPAND_SZ) or not isinstance(value, str)):
            raise LocalConfigError("the user PATH in the registry is not a string value; add %s to it by hand" % entry)
        if any(_win_dir_key(part, env) == _win_dir_key(entry, env) for part in (value or "").split(";") if part.strip()):
            return "already"
        if value is not None:
            os.makedirs(backup_dir, exist_ok=True)
            backup = os.path.join(backup_dir, "user-path-backup-%d.txt" % now_ms())
            with open(backup, "w", encoding="utf-8") as fh:
                fh.write("%s\n%s\n" % ("REG_EXPAND_SZ" if kind == reg.REG_EXPAND_SZ else "REG_SZ", value))
        reg.SetValueEx(key, "Path", 0, kind, (value.rstrip(";") + ";" if value else "") + entry)
    notify()
    return "added"


def ensure_path(os_name=None, home=None, zsh_entries=None, windows_path=None):
    """[(where, "already" | "added" | "not seen")] for this node. On macOS a
    real non-login zsh is asked before and after: "not seen" means the line
    is in the file and that shell still does not have ~/.local/bin."""
    os_name, home = os_name or this_os(), home or home_dir()
    if os_name == "windows":
        import ntpath
        entry = ntpath.join(home, ".local", "bin")
        if not re.fullmatch(r"[A-Za-z]:\\.+", entry):
            raise LocalConfigError("cannot tell the absolute path of %r for the user PATH" % entry)
        return [("the user PATH (%s)" % entry, (windows_path or ensure_windows_path)(entry))]
    if os_name != "macos":
        return [(path, ensure_startup_path(path)) for path in startup_files(os_name, home)]
    zsh_entries = zsh_entries or zsh_path_entries
    wanted, path = os.path.join(home, ".local", "bin"), startup_files(os_name, home)[0]
    before = zsh_entries(home)
    if before is None or wanted in before:
        return [(path, ensure_startup_path(path, None if before is None else True))]
    result = ensure_startup_path(path, False)
    after = zsh_entries(home)
    return [(path, "not seen" if after is None or wanted not in after else result)]


# ---------------------------------------------------------------------------
# The wol key
#
# Each node has its own key (~/.config/wol/id_ed25519, no passphrase: it is
# used without a person present). What limits it is the line on the
# receiving node:  restrict,command="<python> -I <wol.py> serve" <public key>
# (sshd(8): the command replaces whatever the client asks, including
# subsystems; restrict disables forwarding and pty). The receiving node
# writes that line itself (wol setup authorize), from its own absolute paths:
# nothing in it comes from environment variables that an ssh session could
# set. Registering the line is a security setting and is left to the user.
# ---------------------------------------------------------------------------

PUBKEY_RE = re.compile(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) ([A-Za-z0-9+/]+={0,3})(?: [\x21-\x7e]{1,67})?")
KEY_COMMENT_MAX = 67                              # "wol@" and the longest node name
# Characters that mean nothing to authorized_keys, sh, cmd or PowerShell, so
# the command needs no quoting at any layer: no space, quote, $, %, `, ^, !,
# ;, &, |, <, >, *, ?, =, ~, + and no non-ASCII (@ only on macOS/Linux, for
# paths like .../python@3.x/...). A Windows path must not end in a backslash.
SERVE_PATH_RE = {
    "posix": (re.compile(r"/[A-Za-z0-9_.@/-]*"), "a path starting with / made of letters, digits and _ . @ - /"),
    "windows": (re.compile(r"[A-Za-z]:\\[A-Za-z0-9_.\\-]*[A-Za-z0-9_.-]"), "a path like C:\\dir\\file made of letters, digits and _ . - \\"),
}


def this_os(platform=None):
    platform = platform or sys.platform
    return "windows" if platform.startswith("win") else "macos" if platform == "darwin" else "linux"


def home_dir():
    """The account's home directory. On POSIX it comes from the account
    database, not from HOME, which an ssh session may be allowed to set."""
    if os.name == "posix":
        import pwd
        return pwd.getpwuid(os.getuid()).pw_dir
    return os.path.expanduser("~")


def check_serve_path(path, os_name, what):
    rule, text = SERVE_PATH_RE["windows" if os_name == "windows" else "posix"]
    _need(isinstance(path, str) and rule.fullmatch(path) is not None,
          "%s %r must be %s (no spaces, quotes or variables)" % (what, path, text))
    return path


def authorized_key_line(pubkey, python, body, os_name):
    """The line to add on a receiving node so that this public key can only
    run `<python> -I <body> serve` (both absolute paths on that node; -I
    keeps PYTHON* variables and user site-packages of the session out)."""
    _need(os_name in OS_NAMES, "os must be one of %s" % ", ".join(OS_NAMES))
    key = pubkey.strip()
    _need(PUBKEY_RE.fullmatch(key) is not None, "not a single OpenSSH public key line")
    command = "%s -I %s serve" % (check_serve_path(python, os_name, "interpreter"), check_serve_path(body, os_name, "program"))
    return 'restrict,command="%s" %s' % (command, key)


def serve_paths():
    """(interpreter, program) that serve should run with on this node: the
    running interpreter and the installed body at its fixed location."""
    body = os.path.realpath(os.path.join(home_dir(), PROGRAM_DIR, "wol.py"))
    if not os.path.isfile(body):
        raise LocalConfigError("wol is not installed at %s (wol setup install, or copy wol.py there)" % body)
    python = sys.executable
    if not (python and os.path.isabs(python) and os.path.isfile(python)):
        raise LocalConfigError("cannot tell the absolute path of this python (%r)" % python)
    try:
        return check_serve_path(python, this_os(), "interpreter"), check_serve_path(body, this_os(), "program")
    except InventoryError as exc:
        raise LocalConfigError(str(exc))


def keygen(path=None, runner=None, comment=None):
    """Create the wol key if it does not exist. Returns the public key line."""
    path = path or key_path()
    runner = runner or (lambda argv: subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60))
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        proc = runner(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", (comment or "wol")[:KEY_COMMENT_MAX], "-f", path])
        if proc.returncode != 0:
            raise InventoryError("ssh-keygen failed: %s" % _clean((proc.stderr or b"").decode("utf-8", "replace")))
    with open(path + ".pub", "r", encoding="utf-8") as fh:
        return fh.read().strip()


def trust_argv(dest, key=None):
    """First contact: record the node's host key (accept-new, once, by the
    user's own command) using the wol key, and check that the key is served."""
    argv = ssh_argv(dest, format_request("pull"), key)
    i = argv.index("StrictHostKeyChecking=yes")
    argv[i] = "StrictHostKeyChecking=accept-new"
    return argv


def serve_inventory_path():
    """serve ignores WOL_CONFIG_DIR and HOME: a caller must not be able to
    point it at another file through the environment (e.g. an sshd AcceptEnv
    setting)."""
    return os.path.join(home_dir(), ".config", "wol", "inventory.json")


# ---------------------------------------------------------------------------
# Changing authorized_keys (the `setup authorize --apply|--remove` steps, run
# on the node whose file it is)
#
# Only two changes exist: append the serve line for one public key, and
# remove the serve line(s) of one public key. Every other line stays byte
# for byte. Before the change the file is copied to <config>/backup/. The
# new content is written to a temporary file next to it and put in place in
# one step, with owner and mode as they were. On Windows that step is
# ReplaceFileW (os.replace would give the file the folder's inherited ACL,
# and sshd refuses an administrators_authorized_keys others can read), and
# owner, group and ACL are compared before and after: see _replace_keeping_acl. A file that is a symbolic link is not touched; on
# Windows a file that does not exist is not created (its ACL would be ours
# to invent), and one whose owner is not the owner this account's new files
# get is left alone.
#
# Asked from another node, the step keeps its connection open and waits. sshd
# reads authorized_keys when a connection authenticates, so what has to be
# shown is a login that was let in by the file as it is AFTER the change. Two
# steps, each over a new login, do that: `setup confirm --check <token>`
# answers "replaced" once the file is replaced (marker replaced -> seen), and
# only a login opened after that answer runs `setup confirm <token>` (seen ->
# confirmed). A confirm without the first step, or before the replacement, is
# "not yet". No confirmation within the limit (or SIGTERM/SIGHUP while
# waiting) undoes the change, and from then on both steps answer "not yet"
# (the marker is renamed to "expired" first; every step is one rename, so
# either the confirm or the giving-up wins, never both).
# ---------------------------------------------------------------------------

SAFE_PUBKEY_RE = re.compile(r"(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) "
                            r"([A-Za-z0-9+/]+={0,3})(?: ([A-Za-z0-9@._-]{1,67}))?")
SERVE_LINE_RE = re.compile(r'restrict,command="([^"]* -I [^"]* serve)"[ \t]+(\S+)[ \t]+(\S+)(?:[ \t]+(\S.*))?')
TOKEN_RE = re.compile(r"[0-9a-f]{32}")
AUTHKEYS_MAX_BYTES = 1024 * 1024
CONFIRM_POLL = 0.2
MARKER_KINDS = ("replaced", "seen", "confirmed", "expired")


def check_safe_pubkey(text):
    """A public key that is passed between nodes: one line, and a comment
    (if any) of letters, digits and @ . _ - only. Returns (type, blob, comment)."""
    m = SAFE_PUBKEY_RE.fullmatch(text) if _is_str(text) else None
    _need(m is not None, "not a public key line that wol passes on (one line: type, key, optional comment of "
          "letters, digits, @ . _ -)")
    return m.group(1), m.group(2), m.group(3) or ""


def windows_admin_group_member(runner=None, system_dir=None):
    """Is this account in the Administrators group? That, not whether this
    process is elevated, is what the default sshd_config goes by ("Match
    Group administrators"). whoami lists the group's SID (S-1-5-32-544)
    also when it is only there as deny-only, in an unelevated session."""
    if system_dir is None:
        import ctypes
        buf = ctypes.create_unicode_buffer(260)
        ctypes.windll.kernel32.GetSystemDirectoryW(buf, 260)
        system_dir = buf.value
    runner = runner or (lambda argv: subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20))
    proc = runner([system_dir + "\\whoami.exe", "/groups", "/fo", "csv", "/nh"])
    out = (proc.stdout or b"").decode("utf-8", "replace")
    if proc.returncode != 0 or "S-1-" not in out:
        raise LocalConfigError("cannot tell whether this account is an administrator (whoami /groups failed)")
    return re.search(r"(?<![0-9-])S-1-5-32-544(?![0-9-])", out) is not None


def authorized_keys_path(os_name=None, home=None, is_admin=None, program_data=None):
    """The file sshd reads for this account (the defaults of sshd_config; a
    Match block that points elsewhere is not looked at)."""
    os_name, home = os_name or this_os(), home or home_dir()
    if os_name != "windows":
        return os.path.join(home, ".ssh", "authorized_keys")
    import ntpath
    if is_admin is None:
        is_admin = windows_admin_group_member()
    if is_admin:
        return ntpath.join(program_data or os.environ.get("ProgramData") or "C:\\ProgramData", "ssh",
                           "administrators_authorized_keys")
    return ntpath.join(home, ".ssh", "authorized_keys")


def _serve_parts(line):
    """(command, type, blob, comment) of a line of the serve form, else None.
    Fields may be separated by blanks or tabs, as sshd reads them."""
    m = SERVE_LINE_RE.fullmatch(line.strip(" \t\r\n"))
    return (m.group(1), m.group(2), m.group(3), m.group(4) or "") if m else None


def _serve_key(line):
    """(type, blob) of a line of the serve form, else None."""
    parts = _serve_parts(line)
    return parts[1:3] if parts else None


def _lines(text):
    """Lines as sshd sees them: split at newlines only, ends kept."""
    return re.findall(r"[^\n]*\n|[^\n]+", text)


def serve_line_change(action, pubkey, line=None):
    """change(old bytes) -> (new bytes or None, what happened) for
    edit_authorized_keys. action "add": append `line` unless a line with that
    command and key is there, whatever its comment ("already"); the same key
    under another command is "differs" and nothing is appended (sshd goes by
    the first line that accepts a key). action "remove": drop every
    serve-form line of that key; lines that give the same key a full login
    (no restrict,command=) are not serve lines and stay."""
    key = check_safe_pubkey(pubkey)[:2]

    def change(old):
        text = old.decode("utf-8", "surrogateescape")
        rows = _lines(text)
        same = [row for row in rows if _serve_key(row) == key]
        if action == "remove":
            if not same:
                return None, "not there"
            kept = "".join(row for row in rows if _serve_key(row) != key)
            return kept.encode("utf-8", "surrogateescape"), "removed %d line(s)" % len(same)
        _need(_is_str(line) and "\n" not in line and "\r" not in line and _serve_key(line) == key,
              "the line to add is not a wol serve line for that key")
        if any(_serve_parts(row)[:3] == _serve_parts(line)[:3] for row in same):
            return None, "already"                # same command, same key; the comment means nothing to sshd
        if same:
            return None, "differs"
        eol = "\r\n" if text.endswith("\r\n") else "\n"
        new = text + (eol if text and not text.endswith("\n") else "") + line + eol
        return new.encode("utf-8", "surrogateescape"), "added"
    return change


def _win_security(path):
    """Windows: owner, group and DACL of a file as one SDDL string."""
    import ctypes
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi.GetNamedSecurityInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p,
                                             ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi.GetNamedSecurityInfoW.restype = ctypes.c_uint32
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = ctypes.c_int
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    descriptor, text = ctypes.c_void_p(), ctypes.c_void_p()
    wanted = 0x1 | 0x2 | 0x4                      # OWNER, GROUP, DACL_SECURITY_INFORMATION
    error = advapi.GetNamedSecurityInfoW(path, 1, wanted, None, None, None, None, ctypes.byref(descriptor))   # SE_FILE_OBJECT
    if error:
        raise OSError("cannot read the owner and ACL of %s (error %d)" % (path, error))
    try:
        if not advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, wanted, ctypes.byref(text), None):
            raise OSError("cannot read the owner and ACL of %s (error %d)" % (path, ctypes.get_last_error()))
        try:
            return ctypes.wstring_at(text.value)
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.LocalFree(descriptor)


def _sddl_owner(sddl):
    m = re.match(r"O:(.*?)(?=G:|D:|S:|\Z)", sddl)
    return m.group(1) if m else ""


def _win_copy_group(source, target):
    """Windows: give `target` the primary group that `source` has."""
    import ctypes
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi.GetNamedSecurityInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p,
                                             ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.c_void_p,
                                             ctypes.POINTER(ctypes.c_void_p)]
    advapi.GetNamedSecurityInfoW.restype = ctypes.c_uint32
    advapi.SetNamedSecurityInfoW.argtypes = [ctypes.c_wchar_p, ctypes.c_int, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_void_p,
                                             ctypes.c_void_p, ctypes.c_void_p]
    advapi.SetNamedSecurityInfoW.restype = ctypes.c_uint32
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    group, descriptor = ctypes.c_void_p(), ctypes.c_void_p()
    error = advapi.GetNamedSecurityInfoW(source, 1, 0x2, None, ctypes.byref(group), None, None, ctypes.byref(descriptor))
    if error:                                     # 1 = SE_FILE_OBJECT, 0x2 = GROUP_SECURITY_INFORMATION
        raise OSError("cannot read the group of %s (error %d)" % (source, error))
    try:
        error = advapi.SetNamedSecurityInfoW(target, 1, 0x2, None, group, None, None)
        if error:
            raise OSError("cannot set the group of %s (error %d)" % (target, error))
    finally:
        kernel.LocalFree(descriptor)


def _stat_or_none(path, look=None):
    """The stat result of path, or None when there is no such file. Every
    other failure is raised: "cannot tell" must never be read as "no file"
    (os.path.exists and os.path.islink answer False for any error)."""
    try:
        return (look or os.stat)(path)
    except (FileNotFoundError, NotADirectoryError):
        return None


def _sddl_key(sddl):
    """What has to be the same before and after a replacement: owner,
    group, whether the ACL is protected from inheritance, and the ACL
    entries. Not compared: the auto-inherited flag, which appears on a file
    with inherited entries when it is replaced while the entries stay the
    same (measured, POC-2). When the old file was not marked auto-inherited
    (seen in the temporary folder of GitHub's Windows runners), the
    replacement gets a copy of each inherited entry as an entry of its own:
    the entries differ, so that counts as changed (docs/nodes.md)."""
    m = re.match(r"O:(?P<owner>.*?)(?:G:(?P<group>.*?))?D:(?P<flags>[A-Z]*)(?P<entries>(?:\([^)]*\))*)\Z", sddl)
    if not m:
        return ("unreadable", sddl)
    return (m.group("owner"), m.group("group") or "", "P" in m.group("flags"), m.group("entries"))


def _replace_file(path, tmp, old_name):
    """Windows ReplaceFileW with a backup name: on success the old file is
    at old_name; 0 = failed (the caller looks at what is where)."""
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.ReplaceFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32,
                                 ctypes.c_void_p, ctypes.c_void_p]
    k32.ReplaceFileW.restype = ctypes.c_int
    ok = k32.ReplaceFileW(path, tmp, old_name, 0, None, None)
    return ok, ctypes.get_last_error()


def _replace_keeping_acl(tmp, path, security=None, replace_file=None, copy_group=None):
    """Windows: put tmp in place of path so that owner, group and ACL of path
    are what they were, or leave path as it was and raise.

    ReplaceFileW keeps the DACL of the replaced file, but the result has the
    owner and the primary group of the replacement (measured, POC-2; the
    documentation lists DACLs among what is preserved, not owner or group).
    So: refuse beforehand if a file made by this account has another owner
    than path; give the replacement the group of path first; give a backup
    name, with which a failed call leaves the replaced file under its name
    or under the backup name, never gone (Microsoft Learn, ReplaceFileW,
    Return value); and compare afterwards (_sddl_key), moving the old file
    back if anything differs."""
    security, replace_file = security or _win_security, replace_file or _replace_file
    before = security(path)
    if _sddl_owner(security(tmp)) != _sddl_owner(before):
        raise LocalConfigError("%s has another owner than a file this account creates; replacing it would change "
                               "the owner. Change the file by hand" % path)
    try:
        (copy_group or _win_copy_group)(path, tmp)
    except OSError as exc:
        raise LocalConfigError("%s: %s; replacing it would change its group. Change the file by hand" % (path, exc))
    old_name = os.path.join(os.path.dirname(path), ".wol-authkeys-old-%s" % os.urandom(6).hex())
    ok, error = replace_file(path, tmp, old_name)
    if not ok:                                    # where the file is now is looked at, not assumed
        try:
            there, aside = _stat_or_none(path) is not None, _stat_or_none(old_name) is not None
        except OSError as exc:
            raise ChangeNotUndone("ReplaceFileW failed (error %d) and it cannot be seen where the file is now (%s: %s); "
                                  "look for %s and %s" % (error, type(exc).__name__, exc, path, old_name))
        if aside and not there:
            try:
                os.rename(old_name, path)         # error 1177: the replaced file was left under the backup name
            except OSError as exc:
                raise ChangeNotUndone("ReplaceFileW failed (error %d) and left the file that was being replaced as %s, "
                                      "with nothing under %s; moving it back failed (%s)" % (error, old_name, path, exc))
        elif aside or not there:                  # not a state the documentation of ReplaceFileW describes
            raise ChangeNotUndone("ReplaceFileW failed (error %d) and %s; look at the folder of %s (the file that was "
                                  "being replaced may be %s)" % (error, "the file is under neither name" if not there
                                                                 else "left files under both names", path, old_name))
        raise OSError("ReplaceFileW failed (error %d); %s is as it was" % (error, path))
    try:
        same = _sddl_key(security(path)) == _sddl_key(before)
    except OSError:
        same = False                              # cannot tell: treat it as changed
    if not same:
        try:
            os.replace(old_name, path)            # a moved file keeps its own owner and ACL
        except OSError as exc:
            raise ChangeNotUndone("owner, group or ACL of %s changed with the replacement and the old file could not be "
                                  "moved back (%s); it is at %s" % (path, exc, old_name))
        raise LocalConfigError("owner, group or ACL of %s changed with the replacement (or could not be read); the old "
                               "file was put back" % path)
    with contextlib.suppress(OSError):            # the change is in place and checked; a left-over copy of the old
        os.unlink(old_name)                       # file (same ACL as the file had) is not a reason to fail


_LOOK = object()


def write_in_place_of(path, data, os_name=None, replace=None, old=_LOOK):
    """Put data in place of path in one step (never a half-written file):
    temporary file in the same folder, then replace. An existing file keeps
    its owner and mode (Windows: owner and ACL); a new one is 0600. `old` is
    the stat result of the file as the caller saw it (None: there was none);
    its owner, group and mode are the ones the result gets."""
    os_name = os_name or this_os()
    folder = os.path.dirname(path)
    if old is _LOOK:
        old = _stat_or_none(path)
    if old is None:
        if os_name == "windows":
            raise LocalConfigError("%s does not exist; create it by hand with the right owner and ACL, then run "
                                   "this again" % path)
        os.makedirs(folder, mode=0o700, exist_ok=True)
    elif os_name != "windows" and old.st_uid != os.getuid():
        raise LocalConfigError("%s is not owned by this account; change it by hand" % path)
    fd, tmp = tempfile.mkstemp(prefix=".wol-authkeys-", dir=folder)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if os_name == "windows":
            (replace or _replace_keeping_acl)(tmp, path)
        else:
            if old is not None:
                if os.stat(tmp).st_gid != old.st_gid:        # e.g. the folder's group differs from the file's
                    try:
                        os.chown(tmp, -1, old.st_gid)
                    except OSError:
                        raise LocalConfigError("%s has a group this account cannot give to a new file; replacing it "
                                               "would change the group. Change the file by hand" % path)
                os.chmod(tmp, old.st_mode & 0o7777)
            (replace or os.replace)(tmp, path)
    finally:                                      # a temporary file left over is never what the caller hears about
        with contextlib.suppress(OSError):
            os.unlink(tmp)


def edit_authorized_keys(path, change, backup_dir, os_name=None, replace=None):
    """Apply change() to the file. Returns (what happened, old bytes, backup
    path or None when nothing was changed, new bytes or None, the stat
    result of the file before or None if there was none). The old content is
    in backup_dir before anything is replaced. Whether the file is there is
    looked at once, and that one answer is used throughout.

    What it raises says where the file stands: LocalConfigError = the file
    is as it was (also every file error up to and including the replacement
    itself, which either happens or does not); ChangeNotUndone = it was
    changed or moved aside and could not be put back."""
    try:
        link = _stat_or_none(path, os.lstat)
        if link is not None and stat.S_ISLNK(link.st_mode):
            raise LocalConfigError("%s is a symbolic link; change the file it points to by hand" % path)
        before = _stat_or_none(path)
        old = b""
        if before is not None:
            if before.st_size > AUTHKEYS_MAX_BYTES:
                raise LocalConfigError("%s is larger than %d bytes; change it by hand" % (path, AUTHKEYS_MAX_BYTES))
            with open(path, "rb") as fh:
                old = fh.read()
        new, what = change(old)
        if new is None:
            return what, old, None, None, before
        if before is None and (os_name or this_os()) == "windows":
            raise LocalConfigError("%s does not exist; create it by hand with the right owner and ACL, then run this "
                                   "again" % path)
        os.makedirs(backup_dir, mode=0o700, exist_ok=True)
        backup = os.path.join(backup_dir, "authorized_keys-%d-%s" % (now_ms(), os.urandom(3).hex()))
        with open(os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as fh:
            fh.write(old)
    except OSError as exc:
        raise LocalConfigError("%s could not be changed (%s: %s)" % (path, type(exc).__name__, exc))
    try:
        write_in_place_of(path, new, os_name, replace, before)
    except ChangeNotUndone as exc:
        raise ChangeNotUndone("%s; the content before the change is also in %s" % (exc, backup))
    except OSError as exc:
        raise LocalConfigError("%s could not be changed (%s: %s)" % (path, type(exc).__name__, exc))

    def same_as_before():
        try:
            after = os.stat(path)
        except OSError:
            return False                          # cannot tell: treat it as changed
        return (after.st_mode, after.st_uid, after.st_gid) == (before.st_mode, before.st_uid, before.st_gid)
    if before is not None and (os_name or this_os()) != "windows" and not same_as_before():
        try:                                      # the old content, with the owner, group and mode from before the edit
            write_in_place_of(path, old, os_name, replace, before)
            undone = same_as_before()
            why = "owner, group or mode are still not what they were"
        except ChangeNotUndone:
            raise
        except (OSError, InventoryError) as exc:
            undone, why = False, "%s" % exc
        if not undone:
            raise ChangeNotUndone("owner or mode of %s changed with the edit and it could not be made what it was "
                                  "(%s); a copy of the content before is %s" % (path, why, backup))
        raise LocalConfigError("owner or mode of %s changed with the edit, so the edit was undone: content, owner and "
                               "mode are what they were (copy: %s)" % (path, backup))
    return what, old, backup, new, before


def _marker(pending_dir, kind, token):
    return os.path.join(pending_dir, "%s-%s" % (kind, token))


PUT_BACK_TEXT = "the old content was put back"
NOT_PUT_BACK_TEXT = "the old content could NOT be put back"
UNCHANGED_TEXT = "authorized_keys was not changed"


class ChangeNotUndone(Exception):
    """The file was changed (or moved aside) and could not be put back."""


def _rename_marker(pending_dir, token, old, new):
    try:
        os.rename(_marker(pending_dir, old, token), _marker(pending_dir, new, token))
    except OSError:
        return False
    return True


def change_replaced(token, pending_dir=None):
    """`setup confirm --check <token>`, run over a new login: True once the
    change that waits for this token has replaced the file. The node that
    asked opens the login that confirms only after this answer, so that
    login is one that authenticated against the file after the change."""
    _need(_is_str(token) and TOKEN_RE.fullmatch(token) is not None, "the confirmation token is 32 hex digits")
    pending_dir = pending_dir or os.path.join(config_dir(), "pending")
    return _rename_marker(pending_dir, token, "replaced", "seen") or os.path.exists(_marker(pending_dir, "seen", token))


def confirm_change(token, pending_dir=None):
    """`setup confirm <token>`, run over a login opened after `--check` said
    "replaced": True if the change is still waiting and that first step was
    done, else False ("not yet")."""
    _need(_is_str(token) and TOKEN_RE.fullmatch(token) is not None, "the confirmation token is 32 hex digits")
    return _rename_marker(pending_dir or os.path.join(config_dir(), "pending"), token, "seen", "confirmed")


def other_lines_of_key(data, pubkey):
    """Lines that carry this key but are not wol's serve line, whatever
    options they have (none, no-pty, from=, another command=). sshd stops at
    the first line that accepts a key (OpenSSH auth2-pubkeyfile.c,
    auth_check_authkeys_file: after a match the rest of the file is only
    read through), so such a line before ours decides what the key may do."""
    kind, blob = check_safe_pubkey(pubkey)[:2]
    wanted = re.compile(r"(?:^|[ \t])%s[ \t]+%s(?:[ \t]|$)" % (re.escape(kind), re.escape(blob)))
    return [row for row in _lines(data.decode("utf-8", "surrogateescape"))
            if not row.lstrip().startswith("#") and _serve_key(row) is None and wanted.search(row.strip("\r\n"))]


def _undo_change(path, action, pubkey, old, written, before, os_name, replace):
    """Put back what the change did. If the file is still what was written,
    that is the old content exactly; if someone changed it meanwhile, only
    the change itself is undone (our line taken out, or the removed lines
    appended again) and their edit stays. `before` is the stat result from
    before the change (None: the file was not there): its owner, group and
    mode are what the file gets, and nothing here asks again whether the
    file exists. A file that is gone or unreadable now raises, which is
    reported as not put back."""
    with open(path, "rb") as fh:
        current = fh.read()
    if current == written:
        if before is not None:
            write_in_place_of(path, old, os_name, replace, before)
        else:
            os.unlink(path)
        return
    if action == "add":
        undone, _ = serve_line_change("remove", pubkey)(current)
    else:
        key = check_safe_pubkey(pubkey)[:2]
        text = current.decode("utf-8", "surrogateescape")
        removed = [row.strip("\r\n") for row in _lines(old.decode("utf-8", "surrogateescape")) if _serve_key(row) == key]
        eol = "\r\n" if text.endswith("\r\n") else "\n"
        undone = (text + (eol if text and not text.endswith("\n") else "") + "".join(row + eol for row in removed)
                  ).encode("utf-8", "surrogateescape")
    if undone is not None:
        write_in_place_of(path, undone, os_name, replace, before if before is not None else os.stat(path))


def apply_authorized_keys(action, pubkey, out, token=None, path=None, backup_dir=None, pending_dir=None, line=None,
                          os_name=None, replace=None, wait_seconds=None, clock=None, sleep=None):
    """Append or remove the serve line of pubkey in this node's
    authorized_keys. With a token: wait for `setup confirm <token>` and put
    the old content back if it does not come. Returns the exit status."""
    os_name = os_name or this_os()
    path = path or authorized_keys_path(os_name)
    backup_dir = backup_dir or os.path.join(config_dir(), "backup")
    pending_dir = pending_dir or os.path.join(config_dir(), "pending")
    wait_seconds = SSH_REQUEST_TIMEOUT if wait_seconds is None else wait_seconds
    clock, sleep = clock or time.monotonic, sleep or time.sleep
    _need(action in ("add", "remove"), "unknown change %r" % (action,))
    if token is not None:
        _need(_is_str(token) and TOKEN_RE.fullmatch(token) is not None, "the confirmation token is 32 hex digits")
    if action == "add" and line is None:
        python, body = serve_paths()
        line = authorized_key_line(pubkey, python, body, os_name)

    def say(text):
        try:
            out.write(text + "\n")
            out.flush()
        except (OSError, ValueError):
            pass                                  # the connection is gone; what matters is the file

    # A termination signal only sets a flag (no exception that could skip the
    # put-back, however many arrive); the handlers stay from before the file
    # is touched until after it has been put back.
    stopped, handlers = [], {}
    if token is not None:
        try:
            import signal
            for name in ("SIGTERM", "SIGHUP", "SIGINT"):
                if hasattr(signal, name):
                    handlers[getattr(signal, name)] = signal.signal(getattr(signal, name), lambda *a: stopped.append(1))
        except ValueError:
            pass                                  # not the main thread (tests): no handlers
    try:
        with inventory_lock(os.path.join(config_dir(), "authorized_keys"), timeout=SERVE_LOCK_WAIT):
            if token is not None:
                os.makedirs(pending_dir, mode=0o700, exist_ok=True)
                for kind in MARKER_KINDS:
                    if os.path.exists(_marker(pending_dir, kind, token)):
                        raise LocalConfigError("a change with this confirmation token was already started; use a new token")
            what, old, backup, written, before = edit_authorized_keys(
                path, serve_line_change(action, pubkey, line), backup_dir, os_name, replace)
            if what == "differs":
                say("%s: %s: this key already has a wol line with another command; remove that line first"
                    % (path, UNCHANGED_TEXT))
                return EXIT_FAIL
            if action == "add" and other_lines_of_key(old if backup is None else written, pubkey):
                say("%s: WARNING: this key also has a line in this file that is not the wol line. sshd goes by the first "
                    "line that accepts a key, so that line may give this key more than wol requests (even a full login); "
                    "remove it if it is not meant to be there" % path)
            if backup is None:
                say("%s: %s" % (path, what))
                return EXIT_OK
            if token is None:
                say("%s: %s (the content before is in %s)" % (path, what, backup))
                return EXIT_OK
            confirmed, trouble = False, ""
            try:
                with open(_marker(pending_dir, "replaced", token), "w"):
                    pass
                deadline = clock() + wait_seconds
                while clock() < deadline and not stopped:
                    if os.path.exists(_marker(pending_dir, "confirmed", token)):
                        confirmed = True
                        break
                    sleep(CONFIRM_POLL)
            except OSError as exc:                # e.g. the marker could not be written: the same as no confirmation,
                trouble = " (%s: %s)" % (type(exc).__name__, exc)      # and never a way past the put-back report below
            finally:
                if not confirmed:                 # from here on both steps answer "not yet" ...
                    if not (_rename_marker(pending_dir, token, "replaced", "expired")
                            or _rename_marker(pending_dir, token, "seen", "expired")):
                        confirmed = os.path.exists(_marker(pending_dir, "confirmed", token))    # ... unless the confirm got there first
                problem = None
                if not confirmed:                 # first the file, then anything else
                    try:
                        _undo_change(path, action, pubkey, old, written, before, os_name, replace)
                    except (OSError, InventoryError, ChangeNotUndone) as exc:
                        problem = exc
                for kind in MARKER_KINDS:
                    with contextlib.suppress(OSError):
                        os.unlink(_marker(pending_dir, kind, token))
            if confirmed:
                say("%s: %s; a new login was confirmed (the content before is in %s)" % (path, what, backup))
                return EXIT_OK
            if problem is not None:
                say("%s: no new login was confirmed, and %s (%s). Look at the file: it may still have the change. The "
                    "content before is in %s" % (path, NOT_PUT_BACK_TEXT, problem, backup))
                return EXIT_FAIL
            say("%s: no new login confirmed%s; %s"
                % (path, trouble or (" (stopped by a signal)" if stopped else " within %ds" % wait_seconds), PUT_BACK_TEXT))
            return EXIT_FAIL
    finally:
        for signum, handler in handlers.items():
            signal.signal(signum, handler)


def _read_authkeys_text(path):
    """The file as text for the read-only questions (a symbolic link is read
    like any file; only changing it is refused). "" if there is none."""
    there = _stat_or_none(path)                   # a look that fails is an error, not "no lines"
    if there is None:
        return ""
    if there.st_size > AUTHKEYS_MAX_BYTES:
        raise LocalConfigError("%s is larger than %d bytes; look at it by hand" % (path, AUTHKEYS_MAX_BYTES))
    with open(path, "rb") as fh:
        return fh.read().decode("utf-8", "surrogateescape")


def serve_line_candidates(comment, path=None):
    """Public key parts ("type blob comment") of the serve lines whose
    comment is exactly `comment`: for removing a node whose key cannot be
    read. Lines are the ones remove would see; a key that is not of the
    form wol passes on is left out."""
    text = _read_authkeys_text(path or authorized_keys_path())
    found = []
    for row in _lines(text):
        parts = _serve_parts(row)
        if parts and parts[3] == comment and SAFE_PUBKEY_RE.fullmatch("%s %s %s" % parts[1:]):
            found.append("%s %s %s" % parts[1:])
    return found


def serve_lines_of(pubkey, path=None):
    """The serve lines of this key that are in the file (what remove would
    take out), each in the form wol writes them. Reads only."""
    key = check_safe_pubkey(pubkey)[:2]
    text = _read_authkeys_text(path or authorized_keys_path())
    found = []
    for row in _lines(text):                      # written out with single blanks, whatever separated the fields
        parts = _serve_parts(row)
        if parts and parts[1:3] == key:
            found.append(('restrict,command="%s" %s %s %s' % parts).rstrip())
    return found


def serve_line_state(pubkey, line, path=None):
    """"present" (a line with that command and key is there, whatever its
    comment), "differs" (the key has a wol line with another command) or
    "absent". Reads only."""
    old = _read_authkeys_text(path or authorized_keys_path()).encode("utf-8", "surrogateescape")
    new, what = serve_line_change("add", pubkey, line)(old)
    return {"already": "present", "differs": "differs"}.get(what, "absent")


def file_sha256(path):
    import hashlib
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def read_public_key(path=None):
    """This node's wol public key line, or None. Never the private key."""
    path = (path or key_path()) + ".pub"
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read(4096).strip()
    return text if PUBKEY_RE.fullmatch(text) else None


def probe_this_node():
    """What `wol add node` needs to know about a node, in one answer."""
    body = os.path.join(home_dir(), PROGRAM_DIR, "wol.py")
    return {"wol": VERSION, "sha256": file_sha256(body) if os.path.isfile(body) else None, "node": self_name(),
            "pubkey": read_public_key(), "os": this_os()}


# ---------------------------------------------------------------------------
# Adding and removing entries by answering questions
#
# `wol add router|device` asks for one value at a time and asks again after
# an answer that does not pass the format check; an empty answer takes the
# default shown in [brackets]. End of input cancels and changes nothing.
# `wol remove <kind> <name>` shows the entry and asks y/N (default no).
# Entries are saved under the lock with this node as the changing node, so
# they spread with the next sync like any other edit.
# ---------------------------------------------------------------------------

KIND_WORDS = {"router": "net", "node": "node", "device": "dev"}
KIND_NAMES = {kind: word for word, kind in KIND_WORDS.items()}


def _ask_value(ask, out, label, check, default=None, note=""):
    """One checked answer. default=None: an answer is required; default="":
    an empty answer means "none"."""
    shown = " [%s]" % default if default else " %s" % note if note else ""
    while True:
        answer = ask("%s%s: " % (label, shown)).strip()
        if not answer:
            if default is None:
                out.write("  a value is needed\n")
                continue
            if default == "":
                return ""
            answer = default
        try:
            return check(answer)
        except InventoryError as exc:
            out.write("  %s\n" % _clean(str(exc)))


def _ask_yes(ask, question):
    """y/N, default no. End of input is a no."""
    try:
        return ask("%s [y/N]: " % question).strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _check_wake_text(text):
    _need(text in WAKE_METHODS, "answer %s" % " or ".join(WAKE_METHODS))
    return text


def _check_port_text(text):
    _need(re.fullmatch(r"[0-9]{1,5}", text) is not None, "port must be a number 1-65535 (got %r)" % text)
    return check_port(int(text))


def _refuse_if(cond, msg):
    if cond:
        raise Refused(msg)


def _save_new_entry(path, kind, name, data, by, now=None):
    """Add under the lock; the name is checked again against the file as it is now."""
    with inventory_lock(path):
        inv = load_inventory_file(path, now)
        _refuse_if(name in live(inv, kind), "%s %s is already in the inventory" % (KIND_NAMES[kind], name))
        save_inventory_file(path, set_entry(inv, kind, name, data, by, now))


def _ask_new_name(ask, out, kind):
    return _ask_value(ask, out, "%s name" % KIND_NAMES[kind], lambda v: check_new_name(v, "name"))


def add_router(path, by, ask, out, detect=None, now=None):
    """Ask for a network entry and save it. Returns its name. Raises
    InventoryError (nothing saved) for a name that exists, EOFError when the
    input ends."""
    inv = load_inventory_file(path, now)
    name = _ask_new_name(ask, out, "net")
    _refuse_if(name in live(inv, "net"), "router %s is already in the inventory (wol edit changes it)" % name)
    found = (detect or current_network)()
    if found:
        out.write("  (defaults are read from the network this node is on now)\n")
    data = {"gateway_ip": _ask_value(ask, out, "gateway IP", lambda v: check_ipv4(v, "gateway"), found.get("gateway_ip")),
            "gateway_mac": _ask_value(ask, out, "gateway MAC", normalize_mac, found.get("gateway_mac")),
            "broadcast": _ask_value(ask, out, "broadcast address", lambda v: check_ipv4(v, "broadcast"), found.get("broadcast"))}
    port = _ask_value(ask, out, "magic packet port", _check_port_text, "", "(empty = %d)" % WOL_PORT)
    if port != "":
        data["port"] = port
    forward = _ask_value(ask, out, "forwarded from outside (<public address or name>:<port>)", check_forward, "",
                         "(empty = none: from outside, ask a node on the network)")
    if forward != "":
        data["forward"] = forward
        data["wake"] = _ask_value(ask, out, "from outside: forward (also send to the forwarded port) or relay (only ask "
                                            "a node)", _check_wake_text, "forward")
    _save_new_entry(path, "net", name, data, by, now)
    out.write("added router %s\n" % name)
    return name


def add_device(path, by, ask, out, now=None, name=None):
    """Ask for a device entry and save it. Returns its name. With a name
    (the node that is being added), that question is skipped."""
    inv = load_inventory_file(path, now)
    nets = list(live(inv, "net"))
    if not nets:
        raise LocalConfigError("no router in the inventory yet; add one first (wol add router)")
    name = name or _ask_new_name(ask, out, "dev")
    _refuse_if(name in live(inv, "dev"), "device %s is already in the inventory (wol edit changes it)" % name)
    data = {"mac": _ask_value(ask, out, "MAC", normalize_mac)}

    def known_net(value):
        _need(value in nets, "no router named %r (routers: %s)" % (value, ", ".join(nets)))
        return value
    node_net = live(inv, "node").get(name, {}).get("net")
    data["net"] = _ask_value(ask, out, "router", known_net, node_net or (nets[0] if len(nets) == 1 else None),
                             "(%s)" % ", ".join(nets))
    host = _ask_value(ask, out, "address to check that it is up", lambda v: check_host(v, "check host"), "",
                      "(empty = do not wait for it)")
    if host:
        data["check"] = "tcp:%s:%d" % (host, _ask_value(ask, out, "port to check", _check_port_text, "22"))
    same = sorted(n for n, d in live(inv, "dev").items() if d["mac"] == data["mac"] and d["net"] == data["net"])
    if same:                                      # another OS of the same machine: which one this entry starts
        out.write("%s has the same MAC as %s: one machine with more than one OS, one device entry per OS.\n"
                  % (name, ", ".join(same)))
        boot = _ask_value(ask, out, "UEFI boot entry of this OS", lambda v: check_boot(v), "",
                          "(as efibootmgr or bcdedit /enum firmware lists it; empty = none)")
        if boot:
            data["boot"] = boot
        without = [n for n in same if "boot" not in live(inv, "dev")[n]]
        if without:
            out.write("  give %s its boot entry too (wol edit, column boot)\n" % ", ".join(without))
    _save_new_entry(path, "dev", name, data, by, now)
    out.write("added device %s\n" % name)
    return name


def describe_entry(inv, kind, name):
    cells = [_cell(kind, col, live(inv, kind)[name].get(col)) for col in TABLE_COLUMNS[kind]]
    return "%s %s  %s" % (KIND_NAMES[kind], name, "  ".join(cells))


def _router_members(inv, name):
    members = ["device %s" % n for n, d in live(inv, "dev").items() if d["net"] == name]
    return members + ["node %s" % n for n, d in live(inv, "node").items() if d["net"] == name]


def _check_removable(inv, kind, name, by):
    _refuse_if(name not in live(inv, kind), "%s %s is not in the inventory" % (KIND_NAMES[kind], name))
    _refuse_if(kind == "node" and name == by, "%s is this node; a node is removed from another node" % name)
    members = _router_members(inv, name) if kind == "net" else []
    if members:
        raise LocalConfigError("router %s is still used by: %s; remove or move those first" % (name, ", ".join(members)))


def remove_entry(path, by, kind, name, ask, out, now=None, node_keys=None):
    """Show the entry, ask, mark it deleted. Returns the kinds removed (may
    be empty). Raises Refused / LocalConfigError when it must not go. What
    was checked before asking is checked again under the lock, against the
    file as it is then (a sync may have merged something in meanwhile)."""
    inv = load_inventory_file(path, now)
    _check_removable(inv, kind, name, by)
    out.write(describe_entry(inv, kind, name) + "\n")
    if not _ask_yes(ask, "Remove %s %s?" % (KIND_NAMES[kind], name)):
        return []
    kinds = [kind]
    if kind == "node" and name in live(inv, "dev"):
        out.write(describe_entry(inv, "dev", name) + "\n")
        if _ask_yes(ask, "Also remove the device %s (it could then no longer be woken)?" % name):
            kinds.append("dev")
    if kind == "node" and node_keys is not None and _ask_yes(
            ask, "Also remove the wol key line of %s from the other nodes' authorized_keys (each line is shown first)?" % name):
        node_keys(name, live(inv, "node")[name])              # before the entry goes: it says how to reach the node
    with inventory_lock(path):
        inv = load_inventory_file(path, now)
        _check_removable(inv, kind, name, by)
        for k in kinds:
            if name in live(inv, k):
                inv = delete_entry(inv, k, name, by, now)
        save_inventory_file(path, inv)
    for k in kinds:
        out.write("removed %s %s\n" % (KIND_NAMES[k], name))
    return kinds


# ---------------------------------------------------------------------------
# `wol add node`: making another machine a node, from this one
#
# Run where the user's normal ssh reaches the other machines. It installs wol
# there, gives the node its name and its own wol key, registers the keys both
# ways (the line is shown and asked about every time; the file is changed by
# the node itself, see "Changing authorized_keys"), adds the entry, sends the
# list, and records the host keys. Every step first looks whether it is
# already done, so running it again continues where it stopped and changes
# nothing where everything is in place.
#
# Nothing read from another node is ever put on a command line: a remote
# command is a fixed string plus names and tokens that passed our own
# checks; public keys travel on standard input, with the comment rewritten
# to wol@<name>. What a node answers is checked for its exact form before
# it is shown or used, and control characters are removed before printing.
# ---------------------------------------------------------------------------

REMOTE_STEP_TIMEOUT = 60
CONFIRM_RETRY = 1.0
SERVE_LINE_FULL_RE = re.compile(r'restrict,command="(\S+) -I (\S+) serve" (\S+ \S+ \S+)')


SSH_DENIED_TEXT = b"Permission denied"        # what ssh itself prints (exit 255) when no offered key is let in
OTHER_LINES_WORD = "other-lines"              # second line of `setup authorize --check`: the key has lines that are not wol's


def key_has_other_lines(pubkey, path=None):
    """True if this node's authorized_keys carries the key in a line that is
    not wol's serve line (see other_lines_of_key). Reads only."""
    text = _read_authkeys_text(path or authorized_keys_path())
    return bool(other_lines_of_key(text.encode("utf-8", "surrogateescape"), pubkey))


class StepFailed(Exception):
    """A step of add node / remove node could not be done; the text says what to do."""


def admin_ssh_dest(name, dest, alias_target=None):
    """How this machine's normal ssh reaches a node: the alias of that name if
    the user's ssh config maps it to the same user@host (it may carry the key
    to use), else the destination from the inventory."""
    try:
        target = (alias_target or ssh_alias_target)(name)
    except InventoryError:
        target = None
    user, _, host = dest.rpartition("@")
    if target and target[1].lower() == host.lower() and (not user or target[0] == user):
        return name
    return dest


def remote_setup_argv(dest, os_name, args, new_connection=False):
    """argv for one setup step on another node over the user's normal ssh.
    args: only step words, names and tokens that passed our checks."""
    for arg in args:
        _need(re.fullmatch(r"-{0,2}[A-Za-z0-9][A-Za-z0-9._-]{0,63}", arg) is not None, "unsafe argument for a remote step: %r" % arg)
    check_ssh_dest(dest) if "@" in dest or NUMERIC_HOST_RE.fullmatch(dest) else check_name(dest, "ssh alias")
    program = ('python "%USERPROFILE%\\.local\\share\\wol\\wol.py"' if os_name == "windows"
               else '/usr/bin/python3 "$HOME/%s/wol.py"' % PROGRAM_DIR)
    options = ["-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % SSH_CONNECT_TIMEOUT, "-o", "ForwardAgent=no"]
    if new_connection:                            # never an already open (multiplexed) connection
        options += ["-o", "ControlPath=none", "-o", "ControlMaster=no"]
    return ["ssh"] + options + ["--", dest, "%s setup %s" % (program, " ".join(args))]


def rewrite_key_comment(pubkey, name):
    """type and key of a public key line, with the comment wol@<name>."""
    m = PUBKEY_RE.fullmatch(pubkey.strip()) if _is_str(pubkey) else None
    _need(m is not None, "not a public key line")
    key = "%s %s wol@%s" % (m.group(1), m.group(2), check_name(name, "node name"))
    check_safe_pubkey(key)
    return key


def check_remote_line(text, pubkey, os_name):
    """The line a node says it would add for pubkey: exactly the serve form,
    with paths that are safe on that OS, and exactly this key. Returns it."""
    line = text.strip("\r\n")
    m = SERVE_LINE_FULL_RE.fullmatch(line)
    rule = SERVE_PATH_RE["windows" if os_name == "windows" else "posix"][0]
    _need(m is not None and m.group(3) == pubkey and rule.fullmatch(m.group(1)) and rule.fullmatch(m.group(2)),
          "the node answered with something that is not a wol line for this key")       # (its text is not repeated)
    return line


def parse_probe(text):
    """The answer of `setup probe`, checked field by field."""
    try:
        data = json.loads(text.strip().splitlines()[-1]) if text.strip() else None
    except (ValueError, RecursionError):
        data = None
    _need(isinstance(data, dict), "no usable answer from wol on that node")
    out = {}
    for key, rule in (("wol", r"[0-9A-Za-z.+-]{1,20}"), ("sha256", r"[0-9a-f]{64}"), ("node", NAME_RE.pattern),
                      ("os", "|".join(OS_NAMES))):
        value = data.get(key)
        _need(value is None or (_is_str(value) and re.fullmatch(rule, value) is not None), "odd %r in the node's answer" % key)
        out[key] = value
    pubkey = data.get("pubkey")
    _need(pubkey is None or (_is_str(pubkey) and PUBKEY_RE.fullmatch(pubkey) is not None), "odd public key in the node's answer")
    out["pubkey"] = pubkey
    return out


class NodeSetup:
    """The steps of add node (and the key removal of remove node) with what
    they need: who asks, where to print, how to run a command."""

    def __init__(self, me, ask, out, err, runner=None, path=None, alias_target=None, env=None, sync_fn=None,
                 sleep=None, clock=None, source=None, now=None):
        self.me, self.ask, self.out, self.err = me, ask, out, err
        self.runner = runner or (lambda argv, data: run_captured(argv, data, REMOTE_STEP_TIMEOUT))
        self.path = path or inventory_path()
        self.alias_target = alias_target
        self.env = os.environ if env is None else env
        self.sync_fn = sync_fn or (lambda: sync(me=me))
        self.sleep, self.clock = sleep or time.sleep, clock or time.monotonic
        self.source = source or os.path.abspath(__file__)
        self.now = now
        self.todo = []                            # what is left for the user to do by hand

    # -- small helpers --------------------------------------------------------

    def say(self, text):
        self.out.write(text + "\n")

    def later(self, text):
        self.todo.append(text)
        self.say("  -> to do by hand: %s" % text)

    def run(self, dest, os_name, args, data=None, new_connection=False):
        """One remote setup step. Returns (exit status, stdout text, last stderr line), cleaned."""
        try:                                      # never this process's own standard input (the answers may be piped in)
            proc = self.runner(remote_setup_argv(dest, os_name, args, new_connection), b"" if data is None else data)
        except subprocess.TimeoutExpired:
            return 255, "", "timed out"
        except OSError as exc:
            return 255, "", "cannot run ssh: %s" % type(exc).__name__
        err = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
        return proc.returncode, (proc.stdout or b"").decode("utf-8", "replace"), _clean(err[-1]) if err else ""

    def probe(self, dest, os_name):
        return self.probe_answer(dest, os_name)[:2]

    def probe_answer(self, dest, os_name):
        """(what the node says about itself or None, why not, whether the
        step answered at all). No answer is what a machine without wol gives;
        an answer that cannot be read is something else."""
        status, text, err = self.run(dest, os_name, ["probe"])
        if status != EXIT_OK:
            return None, err or "exit %s" % status, False
        try:
            return parse_probe(text), "", True
        except InventoryError as exc:
            return None, str(exc), True

    def reach(self, name, data):
        return admin_ssh_dest(name, data["ssh"], self.alias_target)

    # -- registering one key on one node -----------------------------------------

    def register(self, holder, holder_data, pubkey, whose):
        """Add the serve line of `pubkey` (the key of node `whose`) to the
        authorized_keys of node `holder`. Returns "done", "already" or
        "skipped"; raises StepFailed when the change was put back or what
        happened to the file is not known."""
        if holder == self.me:
            python, body = serve_paths()
            line = authorized_key_line(pubkey, python, body, this_os())
            state, other = serve_line_state(pubkey, line), key_has_other_lines(pubkey)
            where = authorized_keys_path()
        else:
            dest, os_name = self.reach(holder, holder_data), holder_data["os"]
            status, text, err = self.run(dest, os_name, ["authorize", "--check"], pubkey.encode() + b"\n")
            words = text.strip().splitlines()
            state, other = words[0] if words else "", words[1:] == [OTHER_LINES_WORD]
            if status != EXIT_OK or state not in ("present", "absent", "differs") or words[1:] not in ([], [OTHER_LINES_WORD]):
                self.say("  %s: %s (%s)" % (holder, self.why_no_answer(status), err or "exit %s" % status))
                self.later("on %s, add the wol line for %s's key: run this command again when %s can be reached, or run "
                           "there: wol setup authorize '%s' and edit authorized_keys" % (holder, whose, holder, pubkey))
                return "skipped"
            status, text, err = self.run(dest, os_name, ["authorize", "--print"], pubkey.encode() + b"\n")
            if status != EXIT_OK:
                raise StepFailed("%s did not say which line it would use (%s)" % (holder, err or "exit %s" % status))
            line = check_remote_line(text, pubkey, os_name)
            where = "authorized_keys on %s" % holder
        if other and state != "absent":           # (when the line is added, the node that adds it says this itself)
            self.say("  %s: WARNING: the key of %s also has a line in authorized_keys there that is not the wol line. sshd "
                     "goes by the first line that accepts a key, so that line may allow this key more than wol requests "
                     "(even a full login)" % (holder, whose))
            self.later("on %s, look at the other line(s) with %s's key in authorized_keys and remove what is not meant "
                       "to be there" % (holder, whose))
        if state == "differs":
            self.say("  %s: the key of %s already has a wol line with another command there" % (holder, whose))
            self.later("on %s, remove the old wol line of %s's key from authorized_keys, then run this command again"
                       % (holder, whose))
            return "skipped"
        if state == "present":
            self.say("  %s: the line for %s's key is there (already)" % (holder, whose))
            return "already"
        self.say("  %s: this line would be added to %s:\n      %s" % (holder, where, _clean(line, 2000)))
        if not _ask_yes(self.ask, "  Add it on %s?" % holder):
            self.later("on %s, add this line to authorized_keys yourself:  %s" % (holder, line))
            return "skipped"
        if holder == self.me:
            if self.change_here("add", pubkey) == "skipped":
                return "skipped"
            if self.env.get("SSH_CONNECTION"):
                self.say("  this node's authorized_keys was changed from inside an ssh session: before closing this session, "
                         "open a new connection to this node and check that you can still log in")
            return "done"
        return self.confirm_remote(holder, dest, os_name, "add", pubkey)

    @staticmethod
    def why_no_answer(status):
        return ("not reachable with your normal ssh" if status == 255 else
                "wol there did not answer the question (another version? wol setup install updates it)")

    @staticmethod
    def read_here(read):
        """(result, status, why) of a read-only look at this node's own file."""
        try:
            return read(), EXIT_OK, ""
        except (OSError, InventoryError) as exc:
            return [], EXIT_FAIL, "%s" % exc

    def change_here(self, action, pubkey):
        """This node's own authorized_keys, without waiting. A file wol does
        not change (a symbolic link, ...) becomes a to-do."""
        try:
            if apply_authorized_keys(action, pubkey, self.out) == EXIT_OK:
                return "done"
            why = "see above"
        except ChangeNotUndone as exc:
            raise StepFailed("authorized_keys on this node: %s" % exc)
        except OSError as exc:
            raise StepFailed("authorized_keys on this node: %s: %s. Whether the file was changed is not known: look at it "
                             "(wol keeps the content before a change under ~/.config/wol/backup/)" % (type(exc).__name__, exc))
        except (LocalConfigError, LockBusy) as exc:
            why = str(exc)
        self.say("  %s: %s: %s" % (self.me, UNCHANGED_TEXT, why))
        self.later("on this node, wol did not change authorized_keys (%s); do it by hand" % why)
        return "skipped"

    def confirm_remote(self, holder, dest, os_name, action, pubkey):
        """Change the file on `holder` over one connection that stays open,
        and prove with a new login that logging in still works; the node
        puts the old content back by itself if no login confirms.

        The confirming login is opened only after the node has said that the
        file was replaced (a read-only question, asked over new connections):
        sshd reads authorized_keys when a connection authenticates, so a
        login that started earlier could have been let in by the old file.
        Returns "done", or "skipped" when the node refused to change the file."""
        import threading
        token = os.urandom(16).hex()
        result = {}

        def change():
            result["answer"] = self.run(dest, os_name, ["authorize", "--apply" if action == "add" else "--remove",
                                                        "--wait", token], pubkey.encode() + b"\n")
        worker = threading.Thread(target=change, daemon=True)
        worker.start()
        deadline, replaced, confirmed, last = self.clock() + SSH_REQUEST_TIMEOUT, False, False, ""
        while worker.is_alive() and self.clock() < deadline and not replaced:
            status, text, err = self.run(dest, os_name, ["confirm", "--check", token], new_connection=True)
            replaced = status == EXIT_OK and text.strip() == "replaced"
            last = err or text.strip()
            if not replaced:
                self.sleep(CONFIRM_RETRY)
        while replaced and worker.is_alive() and self.clock() < deadline and not confirmed:
            status, text, err = self.run(dest, os_name, ["confirm", token], new_connection=True)     # started after "replaced"
            confirmed = status == EXIT_OK and text.strip() == "confirmed"
            last = err or text.strip()
            if not confirmed:
                self.sleep(CONFIRM_RETRY)
        worker.join(SSH_REQUEST_TIMEOUT + REMOTE_STEP_TIMEOUT)
        status, text, err = result.get("answer", (255, "", "no answer"))
        said = _clean(text.strip().splitlines()[-1], 600) if text.strip() else ""
        # What happened is what the node itself says about its file (exit status and its fixed phrases), never
        # what the confirming logins answered.
        if status == EXIT_OK:                     # every line the node wrote: a warning comes before the result
            for row in [_clean(row, 600) for row in text.splitlines() if row.strip()][-8:] or ["done"]:
                self.say("  %s: %s" % (holder, row))
            return "done"
        if NOT_PUT_BACK_TEXT in text:
            raise StepFailed("%s: %s" % (holder, said))
        if PUT_BACK_TEXT in text:
            raise StepFailed("a new login to %s could not be confirmed (%s); %s put the old authorized_keys back"
                             % (holder, _clean(last) or "no answer", holder))
        if UNCHANGED_TEXT in text:                # refused before anything was changed: a to-do, and the run goes on
            self.say("  %s: %s" % (holder, said))
            self.later("on %s, wol did not change authorized_keys (%s); do it there by hand" % (holder, said))
            return "skipped"
        raise StepFailed("%s while its authorized_keys was being changed (%s). Whether the file was changed or put back is "
                         "not known: look at it on %s (wol keeps the content before a change under ~/.config/wol/backup/ "
                         "there)" % ("the connection to %s was lost" % holder if status == 255 else
                                     "%s did not say what happened" % holder, said or err or "no answer", holder))

    # -- remove node: its key lines on the other nodes ---------------------------------

    def remove_node_keys(self, name, data):
        """Take the serve line(s) of node `name`'s key out of the other nodes'
        authorized_keys: only lines of the serve form with that key, each
        shown and asked about. The key is read from the node itself; if that
        is not possible, a node's single serve line with the comment
        wol@<name> is offered instead (none or several: nothing is removed
        there). Raises StepFailed if a change had to be put back."""
        self.say("the wol key of %s on the other nodes" % name)
        seen, why = self.probe(self.reach(name, data), data["os"])
        if seen and seen["node"] != name:         # another machine answers at that address: its key is not this node's
            seen, why = None, "the machine at its address says it is the node %s" % (seen["node"] or "(no name)")
        key = rewrite_key_comment(seen["pubkey"], name) if seen and seen["pubkey"] else None
        if key is None:
            self.say("  the key of %s could not be read from it (%s); looking for lines with the comment wol@%s instead"
                     % (name, why or "it has none", name))
        nodes = live(load_inventory_file(self.path, self.now), "node")
        for holder, holder_data in nodes.items():
            if holder == name:
                continue
            holder_key = key or self.candidate(holder, holder_data, name)
            if holder_key is not None:
                self.unregister(holder, holder_data, holder_key, name)
        if self.todo:
            self.say("left to do by hand:")
            for item in self.todo:
                self.say("  - %s" % item)

    def candidate(self, holder, holder_data, name):
        """The one key on `holder` whose serve line has the comment wol@<name>, else None."""
        if holder == self.me:
            found, status, err = self.read_here(lambda: serve_line_candidates("wol@%s" % name))
        else:
            status, text, err = self.run(self.reach(holder, holder_data), holder_data["os"], ["authorize", "--candidates", name])
            found = [row.strip() for row in text.splitlines() if row.strip()]
        if status != EXIT_OK:
            self.say("  %s: %s (%s)" % (holder, self.why_no_answer(status), err or "exit %s" % status))
            self.later("on %s, remove the wol line with the comment wol@%s from authorized_keys" % (holder, name))
            return None
        keys = []
        for row in found:
            try:
                check_safe_pubkey(row)
            except InventoryError:
                raise StepFailed("%s answered with something that is not a public key" % holder)
            keys.append(row)
        if len(keys) == 1:
            return keys[0]
        if keys:
            self.say("  %s: %d wol lines have the comment wol@%s; none was removed" % (holder, len(keys), name))
            self.later("on %s, look at the wol lines with the comment wol@%s in authorized_keys and remove the right one"
                       % (holder, name))
        else:
            self.say("  %s: no wol line with the comment wol@%s" % (holder, name))
            self.later("on %s, no wol line has the comment wol@%s; if a key of %s is registered there under another "
                       "comment, remove that line by hand" % (holder, name, name))
        return None

    def unregister(self, holder, holder_data, pubkey, whose):
        """Remove the serve line(s) of pubkey on `holder` after showing them and asking."""
        if holder == self.me:
            lines, status, err = self.read_here(lambda: serve_lines_of(pubkey))
        else:
            dest, os_name = self.reach(holder, holder_data), holder_data["os"]
            status, text, err = self.run(dest, os_name, ["authorize", "--lines"], pubkey.encode() + b"\n")
            lines = [row.strip() for row in text.splitlines() if row.strip()]
        if status != EXIT_OK:
            self.say("  %s: %s (%s)" % (holder, self.why_no_answer(status), err or "exit %s" % status))
            self.later("on %s, remove the wol line of %s's key from authorized_keys:  %s" % (holder, whose, pubkey))
            return "skipped"
        if not lines:
            self.say("  %s: no line for %s's key (already)" % (holder, whose))
            return "already"
        key = check_safe_pubkey(pubkey)[:2]
        if any(_serve_key(row) != key for row in lines):          # only lines of the serve form with exactly this key
            raise StepFailed("%s answered with something that is not a wol line for this key" % holder)
        self.say("  %s: this would be removed from authorized_keys:" % holder)
        for row in lines:
            self.say("      %s" % _clean(row, 2000))
            if _serve_parts(row)[3] != "wol@%s" % whose:
                self.say("      (its comment is not wol@%s: make sure it is the line you mean)" % whose)
        if not _ask_yes(self.ask, "  Remove it on %s?" % holder):
            for row in lines:
                self.later("on %s, remove this line from authorized_keys yourself:  %s" % (holder, _clean(row, 2000)))
            return "skipped"
        if holder == self.me:
            if self.change_here("remove", pubkey) == "skipped":
                return "skipped"
            if self.env.get("SSH_CONNECTION"):
                self.say("  this node's authorized_keys was changed from inside an ssh session: before closing this session, "
                         "open a new connection to this node and check that you can still log in")
            return "done"
        return self.confirm_remote(holder, dest, os_name, "remove", pubkey)

    # -- add node ----------------------------------------------------------------

    def add_node(self, name=None):
        """Returns the exit status."""
        done = []
        try:
            self._add_node(name, done)
        except EOFError:
            self.say("\ncancelled")
            return self.finish(done, EXIT_OK)
        except Refused:
            raise
        except (StepFailed, InventoryError, OSError) as exc:     # includes an answer of a node that is not what it should be
            self.err.write("wol: %s\n" % exc)
            return self.finish(done, EXIT_FAIL)
        return self.finish(done, EXIT_OK)

    STEPS = ("installed", "named", "key", "keys registered", "listed")

    def finish(self, done, status):
        if done:
            self.say("done: %s" % ", ".join(done))
        left = [step for step in self.STEPS if step not in done]
        if left and status != EXIT_OK:
            self.say("not done yet: %s" % ", ".join(left))
        if self.todo:
            self.say("left to do by hand:")
            for item in self.todo:
                self.say("  - %s" % item)
        if status != EXIT_OK:
            self.say("not finished; run the same command again to continue (steps already done are skipped)")
        return status

    def _add_node(self, name, done):
        inv = load_inventory_file(self.path, self.now)
        def node_name(value):                     # a node that is already listed may have any name it has
            return check_name(value, "node name") if value in live(inv, "node") else check_new_name(value, "node name")
        if name is None:
            name = _ask_value(self.ask, self.out, "node name", node_name)
        if name == self.me:
            raise Refused("%s is this node" % name)
        existing = live(inv, "node").get(name)
        if existing:
            self.say("%s is already a node in the inventory; checking its setup" % name)
            data = dict(existing)
        else:
            data = self.ask_node(name, inv)
        dest = self.reach(name, data) if existing else data.pop("reach")
        os_name = data["os"]

        self.say("(a) wol on %s" % name)
        seen, why, answered = self.probe_answer(dest, os_name)
        if seen is None and answered:             # something is there and answers, but not as this version expects
            raise StepFailed("wol on %s answered with something this version cannot read (%s); nothing was installed "
                             "over it. Look at what is there; to replace it yourself: wol setup install %s --os %s"
                             % (name, why, dest, os_name))
        if seen is None or seen["sha256"] != file_sha256(self.source):
            if seen is not None and seen["sha256"] is not None:      # wol is there, but not this file: it may be newer
                self.say("  another version of wol is there (it says %s; this node has %s)" % (seen["wol"], VERSION))
                if not _ask_yes(self.ask, "  Replace it with this node's version?"):
                    raise StepFailed("wol on %s is another version; make both the same, then run this command again" % name)
            self.say("  installing (%s)" % ("this version is not there yet" if seen is None or seen["sha256"] is None
                                           else "another version is there"))
            if run_install(install_steps(dest, os_name, "wol", source=self.source),
                           lambda argv, data: self.runner(argv, b"" if data is None else data), self.out) != EXIT_OK:
                raise StepFailed("installing on %s failed; is `ssh %s` possible without typing anything?" % (name, dest))
            seen, why = self.probe(dest, os_name)
            if seen is None:
                raise StepFailed("wol on %s does not answer after the install (%s)" % (name, why))
        else:
            self.say("  already installed (this version)")
        if seen["os"] != os_name:
            raise StepFailed("%s says its OS is %s, not %s" % (name, seen["os"], os_name))
        done.append("installed")

        self.say("(b) node name")
        if seen["node"] == name:
            self.say("  already %s" % name)
        elif seen["node"] is None:
            status, text, err = self.run(dest, os_name, ["name", name])
            if status != EXIT_OK:
                raise StepFailed("could not set the node name on %s (%s)" % (name, err or "exit %s" % status))
            self.say("  set to %s" % name)
        else:
            raise StepFailed("that machine is already the node %s; a node has one name" % seen["node"])
        done.append("named")

        self.say("(c) the wol key of %s" % name)
        if seen["pubkey"] is None:
            self.say("  %s has no wol key yet. The key has no passphrase (nodes use it without a person present);\n"
                     "  what limits it is the restrict,command= line it is registered with." % name)
            if not _ask_yes(self.ask, "  Create it on %s?" % name):
                raise StepFailed("%s has no wol key; nothing further was done" % name)
            status, text, err = self.run(dest, os_name, ["keygen"])
            seen, why = self.probe(dest, os_name)
            if status != EXIT_OK or seen is None or seen["pubkey"] is None:
                raise StepFailed("creating the key on %s failed (%s)" % (name, err or why or "exit %s" % status))
            self.say("  created")
        else:
            self.say("  already there")
        new_key = rewrite_key_comment(seen["pubkey"], name)
        done.append("key")

        self.say("(d) registering the keys (each line is shown first)")
        nodes = live(load_inventory_file(self.path, self.now), "node")
        others = {n: d for n, d in nodes.items() if n != name}
        for holder, holder_data in others.items():          # the new node's key, where requests are accepted
            if holder_data["accept"]:
                self.register(holder, holder_data, new_key, name)
        if data["accept"]:                                  # every other node's key on the new node
            for other, other_data in others.items():
                if other == self.me:
                    key = read_public_key()
                    if key is None:
                        self.later("this node has no wol key: wol setup keygen, then run this command again")
                        continue
                else:
                    seen_other, why = self.probe(self.reach(other, other_data), other_data["os"])
                    if seen_other and seen_other["node"] != other:
                        seen_other, why = None, "the machine at its address says it is the node %s" % (
                            seen_other["node"] or "(no name)")
                    key = seen_other["pubkey"] if seen_other else None
                    if key is None:
                        self.say("  %s: its key could not be read with your normal ssh (%s)" % (other, why or "it has none"))
                        self.later("register %s's key on %s: run this command again when %s can be reached" % (other, name, other))
                        continue
                self.register(name, dict(data, ssh=dest), rewrite_key_comment(key, other), other)
        done.append("keys registered")

        self.say("(f) the inventory")
        if existing:
            self.say("  %s is already in the list" % name)
        else:
            _save_new_entry(self.path, "node", name, data, self.me, self.now)
            self.say("  added node %s" % name)
        self.say("(e) host keys (compare each fingerprint with the one shown on that machine)")
        if data["accept"]:                                  # this node sends requests only to a node that accepts them
            self.trust_here(name)
        _print_sync_problems(self.sync_fn(), self.err)      # sends the list to the new node and the others
        nodes = live(load_inventory_file(self.path, self.now), "node")
        for other, other_data in nodes.items():
            if other == name:
                continue
            if other_data["accept"]:                        # the new node will send requests to it
                self.trust_from(name, dest, os_name, other)
            if data["accept"] and other != self.me:         # and it will send requests to the new node
                self.trust_from(other, self.reach(other, other_data), other_data["os"], name)
        done.append("listed")

        if name not in live(load_inventory_file(self.path, self.now), "dev"):
            if _ask_yes(self.ask, "(g) Also add %s as a device, so that it can be woken?" % name):
                add_device(self.path, self.me, self.ask, self.out, self.now, name=name)
                _print_sync_problems(self.sync_fn(), self.err)
                done.append("device")

    def ask_node(self, name, inv):
        """The questions of add node. Returns node data plus "reach": how this machine's ssh gets there."""
        def destination(value):
            if "@" not in value and not NUMERIC_HOST_RE.fullmatch(value):
                target = (self.alias_target or ssh_alias_target)(check_name(value, "ssh alias"))
                if target:                        # an alias of this machine: other nodes need user@host
                    return (check_ssh_dest("%s@%s" % target if target[0] else target[1]), value)
            return (check_ssh_dest(value), value)
        ssh, reach = _ask_value(self.ask, self.out, "ssh destination (user@host, or an ssh alias of this machine)", destination)
        if ssh != reach:
            self.say("  other nodes will use %s" % ssh)

        def os_word(value):
            _need(value in OS_NAMES, "one of %s" % ", ".join(OS_NAMES))
            return value
        os_name = _ask_value(self.ask, self.out, "OS (%s)" % ", ".join(OS_NAMES), os_word)
        nets = list(live(inv, "net"))
        devs = live(inv, "dev")

        def net_word(value):
            _need(value in nets, "no router named %r (routers: %s)" % (value, ", ".join(nets) or "none"))
            return value
        default = devs[name]["net"] if name in devs else ""
        net = _ask_value(self.ask, self.out, "router it is on", net_word, default,
                         "" if default else "(%s; empty = it moves around)" % (", ".join(nets) or "no routers yet"))
        return {"ssh": ssh, "net": net, "accept": True, "os": os_name, "reach": reach}

    def trust_here(self, name):
        if not os.path.isfile(key_path()):        # nothing to make the first contact with yet
            self.say("  this node has no wol key: no first contact with %s" % name)
            self.later("after wol setup keygen and registering this node's key on %s, run here: wol setup trust %s"
                       % (name, name))
            return
        out, seen = io.StringIO(), {}

        def watching(argv, data):                 # what ssh itself did, apart from anything the other side wrote
            proc = self.runner(argv, data)
            if argv and argv[0] != "ssh-keygen":
                seen["status"], seen["out"], seen["err"] = proc.returncode, proc.stdout or b"", proc.stderr or b""
            return proc
        status = admin_main(["trust", name], out, out, runner=watching, now=self.now)
        for line in out.getvalue().splitlines()[:4]:
            self.say("  %s" % _clean(line))
        if status == EXIT_OK:
            return
        # "The key is not let in (yet)": ssh ended with its own error status, the other side said nothing, and ssh
        # wrote that it was denied. This node's line is not there (declined, refused): a to-do.
        if seen.get("status") == 255 and not seen.get("out", b"").strip() and SSH_DENIED_TEXT in seen.get("err", b""):
            self.say("  this node could not reach %s with the wol key" % name)
            self.later("when this node's key line is on %s, run here: wol setup trust %s" % (name, name))
            return
        # Anything else (the host key is not the one recorded, no answer, an odd answer): nothing is assumed, and no
        # other node is told to make its own first contact with that address before the user has looked.
        said = out.getvalue()
        raise StepFailed("this node's first contact with %s using the wol key failed (%s). If ssh says the host key "
                         "changed, find out why before going on; then run this command again"
                         % (name, _clean(said.strip().splitlines()[-1]) if said.strip() else "no message"))

    def trust_from(self, holder, dest, os_name, target):
        if holder == self.me:
            return self.trust_here(target)
        status, text, err = self.run(dest, os_name, ["trust", target])
        lines = [_clean(line) for line in text.splitlines() if line.strip()][:3]
        if status != EXIT_OK:
            self.say("  %s -> %s: not recorded (%s)" % (holder, target, err or (lines[-1] if lines else "exit %s" % status)))
            self.later("on %s run: wol setup trust %s" % (holder, target))
            return
        for line in lines:
            self.say("  %s" % line)


# ---------------------------------------------------------------------------
# Command line
#
# Actions are words, options start with "-":
#
#   wol <name>                 sync, wake, wait until the device answers its check
#                              (a woken device that is also a node gets one more sync)
#   wol wake <name>            the same; the only way for a name that is a command word
#   wol -n|--no-wait <name>    sync, wake, do not wait
#   wol list                   sync, list the devices that can be woken (and this node)
#   wol status [<name>]        sync, say up / down / no check; sends no magic packet
#   wol nodes                  sync, list the nodes with this run's sync result
#                              (these three mark this node, and on a terminal show the saved
#                              list first: see "a terminal: the saved list first")
#   wol edit                   sync, edit the list as a table, sync again
#   wol add router|device      sync, ask for the values, save, sync again
#   wol add node               sync, ask, then set the other machine up as a node (see NodeSetup)
#   wol remove <kind> <name>   sync, show the entry, ask y/N, mark deleted, sync again
#   wol shutdown|reboot <name> sync, say who is logged in there, ask Y/n and, when anyone is
#                              logged in there, for the name as well, ask the node to shut itself down /
#                              restart, wait until it is down (and up again)
#   wol setup install|keygen|authorize|trust ...   setup steps (no sync)
#   wol help | -h | --help | --version
#   wol serve                  what the restricted key runs (no sync)
#
# Exit status: 0 ok, 1 waited without an answer (status: down), 2 usage/name/format
# error, 3 configuration/send/relay failure (status: no check). 4 (version
# mismatch) exists only between nodes.
# ---------------------------------------------------------------------------

VERSION = "0.8.0"
WAIT_SECONDS = 180
WAIT_INTERVAL = 3
USAGE = """usage: wol [-n|--no-wait] <name>     wake a device and wait until it answers
                                     a dual-boot PC: asks first, then the other OS restarts into it in a minute
       wol wake [-n] <name>          the same (needed when the name is a command word)
       wol list                      devices that can be woken (this node is marked)
       wol status [<name>]           up / down / no check; sends no magic packet
       wol nodes                     nodes and what this run's sync did with each
       wol edit                      edit networks, devices and nodes as a table
       wol add router|node|device    add an entry by answering questions (node: also sets that machine up;
                                     router: also how it is woken from outside, relay or its port forwarding)
       wol remove router|node|device <name>
       wol shutdown <name>           turn off a node that is also a device (asks first; it goes down a minute
                                     later: within it, Enter does it at once and Ctrl-C cancels it)
       wol reboot <name>             restart it and wait until it is back
       wol cancel <name>             cancel the shutdown or restart scheduled on that node
       wol setup install DEST --os macos|windows|linux [--name wol|wol-next] [--replace]
       wol setup keygen | setup authorize PUBLIC-KEY | setup trust NODE | setup path
       wol setup power [on|off]      whether this node takes shutdown and reboot requests (off until turned on)
       wol setup boot [on|off]       whether this node takes requests to restart into another OS of its machine
                                     (off until turned on)
       wol setup boot mode [next|order]   choose a one-time boot, or keep the OS that was started last the UEFI
                                     default, on this node
       wol setup authorize --print|--check|--lines|--apply|--remove [--wait TOKEN] | --candidates NODE
       wol setup confirm [--check] TOKEN | setup probe | setup name NODE
                                     (steps that `wol add node` runs on the other node; key on standard input)
       wol help | --version
       wol serve                     (run by the restricted wol key)"""


def check_up(check, timeout=3.0):
    """True if the device answers its check ('tcp:<host>:<port>')."""
    if not check:
        return False
    _, host, port = check.split(":")
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


SYNC_OK = ("in sync", "pushed")


PENDING = "..."              # in what is shown from the saved list: not synced / not looked at yet


THIS_NODE = "(this node)"    # marks the machine the command was typed on in list, status and nodes


def view_text(action, name, inv, report, me, check_fn):
    """(text, exit status) of wol list, wol nodes and wol status [<name>];
    text None: <name> is not a device. With report and check_fn None it is
    what the saved list alone can say, the rest shown as "...". me (None:
    not known) is marked, and where it is not a device it gets a row of its
    own after the devices, in the same columns."""
    if action == "list":
        return format_device_list(inv, me), EXIT_OK
    if action == "nodes":
        return format_node_list(inv, report, me), EXIT_OK
    devs = live(inv, "dev")
    if name is None:                              # every device; the exit status says only that the list was read
        extra = [me] if me is not None and me not in devs else []
        width = max([len(n) for n in list(devs) + extra] or [0])
        return "".join([format_status(dev_name.ljust(width), dev.get("check", ""), check_fn, dev_name == me)[0]
                        for dev_name, dev in sorted(devs.items())]
                       + ["%s  %s\n" % (n.ljust(width), THIS_NODE) for n in extra]), EXIT_OK
    if name not in devs:
        return None, EXIT_USAGE
    line, state = format_status(name, devs[name].get("check", ""), check_fn, name == me)
    return line, {"up": EXIT_OK, "down": EXIT_TIMEOUT}.get(state, EXIT_FAIL)


# ---- a terminal: the saved list first, then the synced one in its place --------
#
# Every command syncs with the nodes it can reach before it does anything,
# and a node that is off costs its connection timeout. On a terminal that
# understands the ANSI cursor sequences, list, nodes and status therefore
# show at once what the saved list says, with a line that says what is being
# waited for, and put the synced answer in its place when it is there. The
# other commands only get that line while they sync. Anywhere else (a pipe, a
# file, a one-line ssh command) nothing of this is written: the output is the
# synced answer and nothing before it. A saved list that would not fit on the
# terminal is not shown first either: lines that have scrolled away cannot be
# taken back.

SPIN_FRAMES = "|/-\\"
SPIN_INTERVAL = 0.1
SYNC_TEXT = "syncing the list with the other nodes"
SAVED_TEXT = "shown from the saved list; syncing with the other nodes"
CHECK_TEXT = "looking at what is up"


def can_redraw(stream, env=None, os_name=None):
    """True if what was written to stream can be taken back again."""
    try:
        if not stream.isatty():
            return False
    except (AttributeError, ValueError, OSError):
        return False
    if (os.environ if env is None else env).get("TERM") == "dumb":
        return False
    return _windows_vt(stream) if (os_name or this_os()) == "windows" else True


def _windows_vt(stream):
    """The classic Windows console takes ANSI sequences only when asked to
    (ENABLE_VIRTUAL_TERMINAL_PROCESSING). False if this is no console or it
    cannot be turned on."""
    try:
        import ctypes
        import msvcrt
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        k32.SetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        handle, mode = msvcrt.get_osfhandle(stream.fileno()), ctypes.c_uint32()
        if not k32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(mode.value & 0x4) or bool(k32.SetConsoleMode(handle, mode.value | 0x4))
    except (ImportError, AttributeError, OSError, ValueError):
        return False


def screen_rows(text, columns):
    """Rows of the terminal that text (ending in a line end) takes. Wide
    characters (East Asian wide and fullwidth) count as two columns."""
    import unicodedata

    def width(line):
        return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in line)
    return sum(max(1, -(-width(line) // max(1, columns))) for line in text.split("\n")[:-1])


def take_back(stream, text, columns=None):
    """Remove text, which was the last thing written to the terminal, with
    the cursor at the start of the line after it."""
    if text:
        columns = columns or shutil.get_terminal_size((80, 24)).columns
        stream.write("\x1b[%dA\x1b[J" % screen_rows(text, columns))
        stream.flush()


class Spinner:
    """A line that says what is being waited for, with a turning mark; gone
    again when the with-block ends. The waiting itself stays in the calling
    thread, so that an interrupt ends it the way it always did."""

    def __init__(self, stream, text):
        self.stream, self.text = stream, text
        self.room = max(1, shutil.get_terminal_size((80, 24)).columns - 3)     # the line must stay one row: it is
                                                                                # redrawn from its start, and taken back as one
    def say(self, text):
        self.text = text

    def _draw(self, frame):
        try:
            self.stream.write("\r\x1b[2K%s %s" % (self.text[:self.room], SPIN_FRAMES[frame % len(SPIN_FRAMES)]))
            self.stream.flush()
        except (OSError, ValueError):
            return False
        return True

    def _turn(self):
        frame = 1
        while not self._stop.wait(SPIN_INTERVAL) and self._draw(frame):
            frame += 1

    def __enter__(self):
        import threading
        self._stop = threading.Event()
        self._draw(0)                             # there before the waiting begins, whatever the thread does
        self._thread = threading.Thread(target=self._turn, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join()
        try:
            self.stream.write("\r\x1b[2K")
            self.stream.flush()
        except (OSError, ValueError):
            pass
        return False


def _print_sync_problems(report, err):
    problems = [(n, m) for n, m in report if m not in SYNC_OK]
    if problems:
        err.write("sync: %s\n" % "; ".join("%s: %s" % (n, _clean(m)) for n, m in problems))


def _not_found(name, report, err, inv=None, me=None):
    """<name> is not a device in the list; say so, and whether the list may
    be stale. A name that is a node (this one, which wol list shows marked
    whether the list has it as a node or not, or another) is not "not in
    the inventory": say what it is, and where it is shown."""
    failed = [n for n, m in report if m not in SYNC_OK]
    hint = "; the list may be out of date (sync failed: %s)" % ", ".join(failed) if failed else ""
    if name == me or (inv is not None and name in live(inv, "node")):
        err.write("wol: '%s' is %s, not a device (wol %s)%s\n"
                  % (name, "this node" if name == me else "a node", "list" if name == me else "nodes", hint))
    else:
        err.write("wol: '%s' is not in the inventory (wol list)%s\n" % (name, hint))


def _table(rows):
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]) - 1)]
    return "".join("  ".join(c.ljust(w) for c, w in zip(r, widths)) + "  " + r[-1] + "\n" for r in rows)


def format_node_list(inv, report, me):
    """wol nodes: each node and what this run's sync did with it (report
    None: the sync has not been made yet, shown as "...")."""
    results = dict(report or ())
    rows = []
    for name, d in sorted(live(inv, "node").items()):
        if name == me:
            result = THIS_NODE
        elif not d["accept"]:
            result = "not accepting"
        elif report is None:
            result = PENDING
        elif name not in results:
            result = "not synced"
        elif results[name] in SYNC_OK:
            result = results[name]
        else:
            result = "failed: " + results[name]
        rows.append((name, d["net"] or "-", "accept" if d["accept"] else "-", d["os"], _clean(result)))
    return _table(rows) if rows else "(no nodes)\n"


def format_status(name, check, check_fn, this_node=False):
    """(line, state) for wol status; state is up, down or no check
    (check_fn None: not looked at yet, shown as "...")."""
    state = "no check" if not check else PENDING if check_fn is None else "up" if check_fn(check) else "down"
    return "%s  %s%s\n" % (name, state, "  " + THIS_NODE if this_node else ""), state


def format_device_list(inv, me=None):
    """wol list. The machine the command was typed on (me; None: not known)
    is marked; if it is not a device it gets a row of its own after the
    devices, with - where a device has its MAC (it cannot be woken)."""
    devs = live(inv, "dev")
    rows = [(name, d["mac"], d["net"], (d.get("check", "") or "-") + ("  " + THIS_NODE if name == me else ""))
            for name, d in devs.items()]
    text = "" if rows else "(no devices)\n"
    if me is not None and me not in devs:
        rows.append((me, "-", (live(inv, "node").get(me) or {}).get("net") or "-", THIS_NODE))
    if not rows:
        return text
    width = max(len(r[0]) for r in rows)
    return text + "".join("%-*s  %-17s  %-10s  %s\n" % (width, n, mac, net, last) for n, mac, net, last in rows)


SETUP_STEPS = ("install", "keygen", "authorize", "trust", "path", "confirm", "probe", "name", "power", "boot",
               "power-sudoers")


def admin_main(argv, stdout, stderr, runner=None, now=None, stdin=None):
    """wol setup <step> ...  (setup steps, no sync). argv starts at the step."""
    import argparse

    class Parser(argparse.ArgumentParser):
        def error(self, message):
            raise InventoryError(message)
    if not argv or argv[0] not in SETUP_STEPS:
        stderr.write(USAGE + "\n")
        return EXIT_USAGE
    try:
        if argv[0] == "keygen":
            _need(len(argv) == 1, "usage: wol setup keygen")
            existed = os.path.exists(key_path())
            pub = keygen(comment="wol@%s" % (self_name() or "node"),
                         runner=(lambda argv_: runner(argv_, None)) if runner else None)
            stdout.write("wol key: %s (%s)\n" % (key_path(), "already there" if existed else "created"))
            stdout.write("On each node that should accept wol requests from this one, run there:\n\n"
                         "  wol setup authorize %s\n\n"
                         "and add the line it prints to that node's authorized_keys. Do not add the public key by\n"
                         "itself: without the restrict,command= options in front it would allow a full login.\n" % pub)
            return EXIT_OK
        if argv[0] == "path":
            _need(len(argv) == 1, "usage: wol setup path")
            status = EXIT_OK
            for where, result in ensure_path():
                if result == "not seen":
                    stderr.write("wol: the line is in %s, but a non-login shell still has no ~/.local/bin on its PATH "
                                 "(something after it in the startup files resets PATH?)\n" % where)
                    status = EXIT_FAIL
                else:
                    stdout.write("PATH: %s\n" % ("already set in %s" % where if result == "already" else
                                                 "added to %s (a shell or terminal that is already open keeps the old "
                                                 "PATH until it is closed)" % where))
            return status
        if argv[0] == "probe":
            _need(len(argv) == 1, "usage: wol setup probe")
            stdout.write(json.dumps(probe_this_node(), sort_keys=True) + "\n")
            return EXIT_OK
        if argv[0] == "power-sudoers":
            return power_sudoers_root(argv[1:], stdout)
        if argv[:2] == ["boot", "mode"]:
            try:
                return setup_boot_mode(argv[2:], stdout)
            except RequestError as exc:
                stderr.write("wol: %s\n" % exc)
                return exc.status
        if argv[0] in SWITCHES:
            # The switch belongs to the account that runs this, not to the machine: the path is always shown, so that
            # running it as another account (sudo, another administrator) cannot pass for the account that serves.
            which = argv[0]
            what = {"power": "shutdown and reboot requests", "boot": "requests to restart into another OS"}[which]
            noun = {"power": "shutdown and reboot", "boot": "restarts into another OS"}[which]
            _need(argv[1:] in ([], ["on"], ["off"]), "usage: wol setup %s [on|off]" % which)
            path = switch_path(which)
            state, why = power_look(path)
            where = "this account's switch: %s" % path if path else "no switch: %s" % why
            if os.name == "posix" and os.getuid() == 0:
                stderr.write("wol: note: this is the switch of root. Requests are answered by the account whose "
                             "authorized_keys has the wol key lines; run this as that account, without sudo\n")
            sudoers = which == "power" and this_os() in POSIX_POWER and not (os.name == "posix" and os.getuid() == 0)
            if not argv[1:]:
                stdout.write("%s: %s (%s%s)\n" % (
                    what, "on" if state == "on" else "off", where, "; %s" % why if why and path else ""))
                if sudoers:
                    power_sudoers_status(stdout, this_os())
                return EXIT_OK
            if state == "unknown":                # cannot tell what is there: neither "turned on" nor "turned off"
                raise LocalConfigError("%s. wol cannot tell whether %s are on for this account; while that lasts, "
                                       "requests are refused" % (why, noun))
            if argv[1] == "on":
                if state == "in the way":         # not overwritten, not called "on"
                    raise LocalConfigError("%s stay off: %s" % (what, why))
                if sudoers:                       # the rule first: the switch is turned on only once sudo applies it
                    try:
                        power_sudoers_on(stdout, this_os())
                    except LocalConfigError as exc:
                        if state != "on":
                            raise
                        # Already on (an older wol turned it on, or the rule was removed since): the switch is left as
                        # it is, and requests are refused there while sudo would need a password.
                        if isinstance(exc, OldRuleKept):
                            raise LocalConfigError(str(exc).replace(
                                "shutdown and reboot stay off", "the switch was already on and stays on: shutdown and "
                                "reboot in a minute keep working through that rule, cancelling and doing it at once "
                                "are refused (no-sudo-rule)")) from None
                        raise LocalConfigError(str(exc).replace(
                            "shutdown and reboot stay off", "the switch was already on and stays on, but shutdown and "
                            "reboot requests are refused (no-sudo-rule) until the rule is in place")) from None
                if state == "off":
                    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
                    with open(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w", encoding="utf-8") as fh:
                        fh.write("on\n")
                stdout.write("%s: %s (%s)\n%s Turn it off again with: wol setup %s off\n"
                             % (what, "already on" if state == "on" else "on", where, switch_meaning(which, this_os()),
                                which))
                if which == "boot" and this_os() == "linux":
                    stdout.write(linux_boot_setup_text())
                return EXIT_OK
            if state == "on":
                os.unlink(path)                   # first: serve looks at the switch before anything else
            stdout.write("%s: %s (%s%s)\n" % (
                what, "off" if state != "in the way" else "off as far as wol goes", where,
                "; %s: clear that away by hand" % why if state == "in the way" else "" if state == "on" else "; already"))
            if sudoers and not power_sudoers_off(stdout, stderr):
                return EXIT_FAIL
            return EXIT_OK
        if argv[0] == "name":
            _need(len(argv) == 2, "usage: wol setup name NODE-NAME")
            wanted, have = check_new_name(argv[1], "node name"), self_name()
            if have == wanted:
                stdout.write("node name: already %s\n" % wanted)
                return EXIT_OK
            if have is not None:
                raise LocalConfigError("this node is already named %s (%s); not changed to %s"
                                       % (have, os.path.join(config_dir(), "node"), wanted))
            os.makedirs(config_dir(), exist_ok=True)
            with open(os.path.join(config_dir(), "node"), "w", encoding="utf-8") as fh:
                fh.write(wanted + "\n")
            stdout.write("node name: set to %s\n" % wanted)
            return EXIT_OK
        if argv[0] == "confirm" and argv[1:2] == ["--check"]:
            _need(len(argv) == 3, "usage: wol setup confirm --check TOKEN")
            replaced = change_replaced(argv[2])
            stdout.write("replaced\n" if replaced else "not yet\n")
            return EXIT_OK if replaced else EXIT_TIMEOUT
        if argv[0] == "confirm":
            _need(len(argv) == 2, "usage: wol setup confirm TOKEN")
            if confirm_change(argv[1]):
                stdout.write("confirmed\n")
                return EXIT_OK
            stdout.write("not yet\n")
            return EXIT_TIMEOUT
        if argv[0] == "authorize" and len(argv) > 1 and argv[1] in ("--print", "--check", "--lines", "--apply", "--remove",
                                                                    "--candidates"):
            # The forms other nodes use: nothing that came from another node is on the command line.
            mode, rest = argv[1], argv[2:]
            if mode == "--candidates":
                _need(len(rest) == 1, "usage: wol setup authorize --candidates NODE-NAME")
                for key in serve_line_candidates("wol@%s" % check_name(rest[0], "node name")):
                    stdout.write(key + "\n")
                return EXIT_OK
            token = None
            if mode in ("--apply", "--remove") and rest[:1] == ["--wait"]:
                _need(len(rest) == 2, "usage: wol setup authorize %s [--wait TOKEN]  (public key on standard input)" % mode)
                token, rest = rest[1], []
            _need(not rest, "usage: wol setup authorize %s%s  (public key on standard input)"
                  % (mode, " [--wait TOKEN]" if mode in ("--apply", "--remove") else ""))
            raw = (stdin if stdin is not None else sys.stdin.buffer).read(16385)
            _need(len(raw) <= 16384, "the public key on standard input is too long")
            text = raw.decode("utf-8", "replace")
            pubkey = text[:-2] if text.endswith("\r\n") else text[:-1] if text.endswith("\n") else text
            check_safe_pubkey(pubkey)
            if mode == "--lines":
                for row in serve_lines_of(pubkey):
                    stdout.write(_clean(row, 2000) + "\n")
                return EXIT_OK
            if mode in ("--print", "--check"):
                python, body = serve_paths()
                line = authorized_key_line(pubkey, python, body, this_os())
                if mode == "--print":
                    stdout.write(line + "\n")
                    return EXIT_OK
                stdout.write(serve_line_state(pubkey, line) + "\n")     # then, if so, that the key has other lines too
                stdout.write(OTHER_LINES_WORD + "\n" if key_has_other_lines(pubkey) else "")
                return EXIT_OK
            try:                                  # the node that asked goes on only when it is told "not changed"
                return apply_authorized_keys("add" if mode == "--apply" else "remove", pubkey, stdout, token)
            except ChangeNotUndone as exc:
                stdout.write("%s: %s\n" % (NOT_PUT_BACK_TEXT, exc))
            except (LocalConfigError, LockBusy) as exc:        # raised only while the file is as it was
                stdout.write("%s: %s\n" % (UNCHANGED_TEXT, exc))
            except OSError as exc:                # anything else: say neither, so that nobody goes on as if it were known
                stdout.write("authorized_keys: %s: %s; whether the file was changed is not known, look at it\n"
                             % (type(exc).__name__, exc))
            return EXIT_FAIL
        if argv[0] == "authorize":
            pubkey = " ".join(argv[1:]).strip()           # quoted as one argument or split by the shell
            _need(PUBKEY_RE.fullmatch(pubkey) is not None,
                  "usage: wol setup authorize <the public key line printed by wol setup keygen on the other node>")
            python, body = serve_paths()
            stdout.write(authorized_key_line(pubkey, python, body, this_os()) + "\n")
            where = ("C:\\ProgramData\\ssh\\administrators_authorized_keys (administrator accounts) or "
                     "%USERPROFILE%\\.ssh\\authorized_keys" if this_os() == "windows" else "~/.ssh/authorized_keys")
            stderr.write("wol: add the line above to %s on this node; that key can then run only wol serve\n" % where)
            return EXIT_OK
        if argv[0] == "trust":
            ap = Parser(prog="wol setup trust", add_help=False)
            ap.add_argument("node")
            a = ap.parse_args(argv[1:])
            nodes = live(load_inventory_file(inventory_path(), now), "node")
            _need(a.node in nodes, "node %s is not in the inventory" % a.node)
            runner = runner or (lambda argv_, data: run_captured(argv_, data, SSH_REQUEST_TIMEOUT))
            _need(os.path.isfile(key_path()), "wol key %s not found (wol setup keygen)" % key_path())
            dest = nodes[a.node]["ssh"]
            stdout.write("%s: connecting to %s (from the inventory) with the wol key\n" % (a.node, dest))
            host = dest.rsplit("@", 1)[-1]
            before = runner(["ssh-keygen", "-F", host], None)          # prints the entries it finds, nothing if none
            known = before.returncode == 0 and bool((before.stdout or b"").strip())
            proc = runner(trust_argv(dest), b"")
            first = (proc.stdout or b"").split(b"\n", 1)[0].decode("utf-8", "replace")
            if proc.returncode != 0 or not first.startswith("OK "):
                err = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
                stderr.write("%s: %s\n" % (a.node, _clean(first or (err[-1] if err else "ssh exit %s" % proc.returncode))))
                return EXIT_FAIL
            found = runner(["ssh-keygen", "-F", host, "-l"], None)
            prints = [line for line in (found.stdout or b"").decode("utf-8", "replace").splitlines()
                      if line.strip() and not line.startswith("#")]
            stdout.write("%s: host key %s, wol key accepted. Known host key(s) for %s:\n"
                         % (a.node, "already known" if known else "recorded", host))
            for line in prints or ["(none found in ~/.ssh/known_hosts)"]:
                stdout.write("  %s\n" % _clean(line))
            stdout.write("Compare with the fingerprint shown on %s itself:\n"
                         "  ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub                 (macOS, Linux)\n"
                         "  ssh-keygen -l -f C:\\ProgramData\\ssh\\ssh_host_ed25519_key.pub   (Windows)\n"
                         "If they differ, remove it (ssh-keygen -R %s) and find out why before using wol.\n" % (a.node, host))
            return EXIT_OK
        ap = Parser(prog="wol setup install", add_help=False)
        ap.add_argument("dest")
        ap.add_argument("--os", required=True, choices=OS_NAMES)
        ap.add_argument("--name", default="wol", choices=INSTALL_NAMES)
        ap.add_argument("--replace", action="store_true", help="move a non-wol <name> to <name>.bash-bak first")
        a = ap.parse_args(argv[1:])
        return run_install(install_steps(a.dest, a.os, a.name, replace=a.replace), runner, stdout)
    except (LockBusy, LocalConfigError) as exc:
        stderr.write("wol: %s\n" % exc)
        return EXIT_FAIL
    except InventoryError as exc:
        stderr.write("wol: %s\n" % exc)
        return EXIT_USAGE
    except subprocess.TimeoutExpired as exc:
        stderr.write("wol: %s timed out after %s s\n" % (os.path.basename(str(exc.cmd[0])), exc.timeout))
        return EXIT_FAIL
    except (OSError, UnicodeDecodeError) as exc:
        stderr.write("wol: %s: %s\n" % (type(exc).__name__, exc))
        return EXIT_FAIL


def parse_who_answer(first, body):
    """([(name, kind)], unreadable sessions, whether the node takes shutdown
    and reboot) from a node's answer to who. Anything that is not exactly
    the form raises ValueError: an answer that cannot be read is never
    "nobody is logged in"."""
    m = re.fullmatch(r"OK who users ([0-9]{1,5}) unparsed ([0-9]{1,5}) power (on|off)", first)
    if m is None:
        raise ValueError("not an answer to who")
    rows = body.decode("utf-8", "replace").split("\n")
    if rows and rows[-1] == "":
        rows.pop()
    users = []
    for row in rows:
        r = re.fullmatch(r"user (\S{1,64}) (%s)" % "|".join(WHO_KINDS), row)
        if r is None or not _login_name(r.group(1)):
            raise ValueError("odd line in the answer to who")
        users.append((r.group(1), r.group(2)))
    if len(users) != int(m.group(1)):
        raise ValueError("the answer to who does not have the number of lines it announces")
    return users, int(m.group(2)), m.group(3) == "on"


OLD_VERSION_ANSWER = "ERR bad-request not a wol request"      # what a wol from before these requests says to them
DOWN_CHECKS = 2              # checks in a row that have to fail before a machine is called down (one can be a blip)


def _why_not(name, status, first, errtext):
    """One line for an answer that is not OK, with a hint when it looks like an older wol."""
    if first.startswith("ERR "):
        text = "%s refused: %s" % (name, _clean(first[4:]))
        if first == OLD_VERSION_ANSWER:
            text += "\n     the wol on %s may be an older version that does not know this request; update it" % name
        return text
    last = _clean(errtext.splitlines()[-1]) if errtext.strip() else ""
    if status == EXIT_OK:
        return "%s answered with something that is not an answer to this request" % name
    return "%s cannot be reached with the wol key (ssh exit %s)%s" % (name, status, ": " + last if last else "")


class Window:
    """The minute between a node's answer and the shutdown or restart it
    scheduled. Called with (seconds, what): "elapsed", "now" (Enter) or
    "cancel" (Ctrl-C). On a terminal it counts down and reads Enter;
    otherwise it only sleeps, and Ctrl-C (SIGINT) still cancels."""

    def __init__(self, interactive, out, sleep_fn=None, clock=None, stdin=None):
        self.interactive, self.out = interactive, out
        self.sleep_fn, self.clock = sleep_fn or time.sleep, clock or time.monotonic
        self.stdin = stdin

    def __call__(self, seconds, what):
        try:
            if not self.interactive:
                self.sleep_fn(seconds)
                return "elapsed"
            self._flush()                         # an Enter typed ahead (after [Y/n]) is not "now"
            self.out.write("%s in %ds. Press Enter to do it now, Ctrl-C to cancel it.\n" % (what, seconds))
            start = self.clock()
            while True:
                left = seconds - (self.clock() - start)
                if left <= 0:
                    self.out.write("\r%s\r" % (" " * 20))
                    self.out.flush()
                    return "elapsed"
                self.out.write("\r  %2ds left " % int(left + 0.999))
                self.out.flush()
                if self._enter(min(1.0, left)):
                    self.out.write("\n")
                    return "now"
        except KeyboardInterrupt:
            if self.interactive:
                self.out.write("\n")
            return "cancel"

    def _flush(self):
        """Throw away what was typed before the countdown began."""
        stdin = self.stdin or sys.stdin
        if os.name == "nt":
            import msvcrt
            while msvcrt.kbhit():
                msvcrt.getwch()
            return
        import termios
        try:
            termios.tcflush(stdin.fileno(), termios.TCIFLUSH)
        except (termios.error, OSError, ValueError, AttributeError):    # not a terminal (a pipe in the tests)
            pass

    def _enter(self, timeout):
        """True if a line (Enter) was typed within timeout seconds."""
        stdin = self.stdin or sys.stdin
        if os.name == "nt":
            import msvcrt
            end = self.clock() + timeout
            while self.clock() < end:
                if msvcrt.kbhit() and msvcrt.getwch() in ("\r", "\n"):
                    return True
                time.sleep(0.05)
            return False
        import select
        ready = select.select([stdin], [], [], timeout)[0]
        if not ready:
            return False
        if stdin.readline() == "":                # end of input: nothing more will be typed
            time.sleep(timeout)
            return False
        return True


def _who_confirm(name, node, transport, ask, out, err, verb, question):
    """Who is logged in on <name> (shown), then [Y/n] and, when anyone at
    all is listed there - a locked or switched-away session included, and
    sessions that could not be read -, the name typed as well. Returns
    (go, whether the node takes shutdown and reboot), or None when who is
    logged in could not be found out (then nothing goes on)."""
    status, first, body, errtext = transport(node["ssh"], format_request("who"))
    try:
        if status != EXIT_OK:
            raise ValueError("not ok")
        users, unparsed, takes_it = parse_who_answer(first, body)
    except ValueError:
        err.write("wol: could not find out who is logged in on %s: %s\nnothing was sent to %s it\n"
                  % (name, _why_not(name, status, first, errtext), verb))
        return None
    shown = ["%s (%s)" % (_clean(user), kind) for user, kind in users]
    if unparsed:
        shown.append("%d session(s) wol could not read" % unparsed)
    out.write("logged in on %s: %s\n" % (name, ", ".join(shown)) if shown else "nobody is logged in on %s\n" % name)
    if question is None:                          # the caller asks (after its own checks): confirm_go
        return shown, takes_it
    return confirm_go(name, shown, ask, verb, question), takes_it


def confirm_go(name, shown, ask, verb, question):
    """The [Y/n] (an empty answer is yes), then the name when anyone is listed."""
    try:
        go = ask(question).strip().lower() in ("", "y", "yes")
    except EOFError:
        go = False
    if go and shown:
        try:
            typed = ask("Someone is logged in on %s. Programs there are closed without asking and unsaved work is lost. "
                        "Type the name of the machine to %s (%s), or nothing to cancel: " % (name, verb, name)).strip()
        except EOFError:
            typed = ""
        go = typed == name
    return go


def send_cancel(name, node, transport, out, err):
    """wol/1 cancel to <name>. 0 if it cancelled or nothing was scheduled, 3 if not."""
    status, first, _, errtext = transport(node["ssh"], format_request("cancel"))
    if status == EXIT_OK and first.startswith("OK "):
        out.write("%s: %s\n" % (name, _clean(first[3:])))
        return EXIT_OK
    err.write("wol: cancel: %s\n" % _why_not(name, status, first, errtext))
    if first.startswith("ERR no-sudo-rule "):
        err.write("     the sudo rule there may be from an older wol; run there: wol setup power on\n")
    err.write("     what was scheduled there may still happen; look at it (wol status %s)\n" % name)
    return EXIT_FAIL


def send_now(name, node, transport, out, err, request):
    """wol/1 shutdown-now|reboot-now|boot-now <device>. The machine may go
    down before the answer is out: no answer is not taken as a failure.
    True unless the node refused."""
    status, first, _, errtext = transport(node["ssh"], request)
    if status == EXIT_OK and first.startswith("OK "):
        out.write("%s: %s\n" % (name, _clean(first[3:], BOOT_ANSWER_MAX)))
        return True
    if first.startswith("ERR ") or status == SSH_NOT_SENT:
        err.write("wol: %s\n" % _why_not(name, status, first, errtext))
        if first.startswith("ERR no-sudo-rule "):
            err.write("     the sudo rule there may be from an older wol; run there: wol setup power on\n")
        err.write("     what was scheduled there still happens when its minute is up, unless it was cancelled\n")
        return False
    out.write("(no answer from %s: it may be going down now)\n" % name)
    return True


def cancel_command(name, inv, me, out, err, transport=None):
    """wol cancel <name>: cancel what is scheduled on node <name>."""
    nodes = live(inv, "node")
    if name not in nodes:
        err.write("wol: cancel works on a node; %s is %s\n" % (name, "only a device" if name in live(inv, "dev") else
                                                               "not in the inventory"))
        return EXIT_USAGE
    if name == me:
        err.write("wol: %s is this node; wol does not schedule anything on the machine it runs on\n" % name)
        return EXIT_USAGE
    if not nodes[name]["accept"]:
        err.write("wol: %s does not accept requests; it was not asked\n" % name)
        return EXIT_FAIL
    return send_cancel(name, nodes[name], transport or ssh_transport, out, err)


def power_command(op, name, inv, me, ask, out, err, transport=None, check_fn=None, sleep_fn=None, clock=None,
                  wait_seconds=None, sync_fn=None, window=None, hold=None):
    """wol shutdown|reboot <name>. Returns the exit status: 0 done or
    cancelled, 1 waited without seeing it go down (or come back), 2 not a
    thing this can be asked of, 3 it could not be asked or did not do it."""
    transport, check_fn = transport or ssh_transport, check_fn or check_up
    sleep_fn, clock = sleep_fn or time.sleep, clock or time.monotonic
    wait_seconds = WAIT_SECONDS if wait_seconds is None else wait_seconds
    nodes, devs = live(inv, "node"), live(inv, "dev")
    if name not in nodes or name not in devs:     # it has to run wol (to be asked) and be a device (to be woken again)
        what = "only a node" if name in nodes else "only a device" if name in devs else "not in the inventory"
        err.write("wol: %s works on a machine that is both a node and a device; %s is %s\n" % (op, name, what))
        return EXIT_USAGE
    if name == me:
        err.write("wol: %s is this node; wol does not %s the machine it runs on\n" % (name, op))
        return EXIT_USAGE
    node = nodes[name]
    if node["os"] not in ("windows",) + tuple(POSIX_POWER):    # nothing at all is sent, not even who is logged in
        err.write("wol: %s of a %s node is not in this version of wol; %s was not asked anything about it\n"
                  % (op, node["os"], name))
        return EXIT_FAIL
    posix = node["os"] in POSIX_POWER
    delay = POWER_DELAY                           # seconds the node waits before it goes down (every OS)
    if not node["accept"]:
        err.write("wol: %s does not accept requests; it was not asked\n" % name)
        return EXIT_FAIL

    # Who is logged in comes first, and without that answer nothing goes on: the check must not quietly drop out.
    seen = _who_confirm(name, node, transport, ask, out, err, op, None)
    if seen is None:
        return EXIT_FAIL
    shown, takes_it = seen
    if not takes_it:                              # said before anything is asked for or typed
        err.write("wol: %s has shutdown and reboot turned off. To turn them on, run on %s: wol setup power on\n"
                  "     %s was not asked to %s\n" % (name, name, name, op))
        return EXIT_FAIL
    if not confirm_go(name, shown, ask, op, "%s %s? [Y/n]: " % (op.capitalize(), name)):
        out.write("cancelled; nothing was sent\n")
        return EXIT_OK
    # Going down can only be seen from here if the machine answers its check now, before it is asked.
    check = devs[name].get("check", "")
    watched = bool(check) and bool(check_fn(check))
    held = _held_request(hold, transport, node["ssh"], op)
    status, first, _, errtext = held.answer
    if status != EXIT_OK or not first.startswith("OK %s " % op):      # only the answer to this very request counts
        held.close()
        err.write("wol: %s\n" % _why_not(name, status, first, errtext))
        code = first[4:].split(" ", 1)[0] if first.startswith("ERR ") else ""
        err.write({
            "power-off": "     %s did nothing; shutdown and reboot have to be turned on there first\n" % name,
            "no-sudo-rule": "     %s did nothing: sudo there has no rule from wol setup power on for the account wol "
                            "logs in as (removed, changed, or put in place by an older wol). Run there: wol setup "
                            "power on\n" % name,
            # A wol from before 0.5 on a Mac wants the password as the body; on Linux it did not do this at all.
            "bad-body": "     %s did nothing: its wol is older and wants a password. Install this version of wol there, "
                        "then run there: wol setup power on\n" % name,
            "unsupported": "     %s did nothing: its wol is older. Install this version of wol there, then run there: "
                           "wol setup power on\n" % name,
            "password-not-taken": "",
        }.get(code, "     %s was not asked to go down\n" % name if first == OLD_VERSION_ANSWER else
              "     it is not known whether %s is going down; look at it (wol status %s)\n" % (name, name)
              if code == "power-unknown" or not first.startswith("ERR ") else ""))
        return EXIT_FAIL
    out.write("%s: %s\n" % (name, _clean(first[3:])))
    asked_at = clock()
    window = window or Window(False, out, sleep_fn, clock)
    unwatched = ("(no check for %s; not waiting)\n" % name if not check else
                 "(%s did not answer its check from here before it was asked, so it cannot be watched going down; "
                 "not waiting)\n" % name if not watched else "")
    if unwatched and not window.interactive:      # nothing to see and nobody to press a key: as before
        held.close()
        out.write(unwatched)
        return EXIT_OK

    def wait_until(up, what, needed):
        """Seconds until the check gave the wanted answer `needed` times in a row, or None."""
        out.write("Waiting for %s to %s (up to %ds)" % (name, what, wait_seconds))
        out.flush()
        start, in_a_row = clock(), 0
        while clock() - start < wait_seconds:
            in_a_row = in_a_row + 1 if bool(check_fn(check)) == up else 0
            if in_a_row >= needed:
                out.write("\n")
                return int(clock() - start)
            out.write(".")
            out.flush()
            sleep_fn(WAIT_INTERVAL)
        out.write("\n")
        return None
    if not window.interactive:
        out.write("(%s starts going down %d seconds from now)\n" % (name, delay))
        out.flush()
    # It does not go down before the minute is up; a check that fails earlier is not it. Within it, Enter has it done
    # at once and Ctrl-C cancels it.
    choice = window(delay, "%s of %s" % (op.capitalize(), name))
    if choice == "cancel":
        return send_cancel(name, node, held.transport, out, err)
    if choice == "now" and not send_now(name, node, held.transport, out, err, format_request(op + "-now")):
        return EXIT_FAIL
    held.close()
    if unwatched:
        out.write(unwatched)
        return EXIT_OK
    took = wait_until(False, "go down", DOWN_CHECKS)
    if took is None:                              # never seen down: nothing is said about a restart either
        err.write("wol: %s was still answering after %ds; whether it %s is not known.\n"
                  % (name, wait_seconds, "went down" if op == "shutdown" else "restarted"))
        return EXIT_TIMEOUT
    out.write("%s is down (%ds after it was asked).\n" % (name, int(clock() - asked_at)))
    if op == "shutdown":
        return EXIT_OK
    took = wait_until(True, "come back", 1)       # an answer is an answer: one is enough
    if took is None:
        err.write("wol: %s went down and did not come back within %ds.\n" % (name, wait_seconds))
        return EXIT_TIMEOUT
    out.write("%s is up again (%ds after it was down).\n" % (name, took))
    if sync_fn is not None:                       # a node that was off catches up with the list
        try:
            _print_sync_problems(sync_fn(), err)
        except (InventoryError, OSError, UnicodeDecodeError) as exc:
            err.write("wol: sync after the restart of %s: %s\n" % (name, exc))
    return EXIT_OK


# Positional arguments each action takes: (fewest, most).
_ACTION_ARGS = {"wake": (1, 1), "list": (0, 0), "status": (0, 1), "nodes": (0, 0), "edit": (0, 0), "help": (0, 0),
                "version": (0, 0), "add": (1, 1), "remove": (2, 2), "shutdown": (1, 1), "reboot": (1, 1),
                "cancel": (1, 1)}


# ---- one machine with more than one OS (dev "boot") ----
#
# Waking it starts whichever OS the firmware starts first. So `wol <T>` wakes the machine, waits for whichever of
# its OSes answers first, and if that is another OS S, asks the node S to restart into T (`wol/1 boot T`); then it
# waits for T. Which OS is up is told by the checks alone, so only devices whose check differs from T's count.

BOOT_ANSWER_MAX = 1000       # characters of a node's answer to a boot request that are shown (sudoers lines)


def other_oses(name, inv):
    """The other OSes of the machine of device <name>, by name: devices with
    its MAC and router and a check of their own. Empty when <name> has no
    boot entry or no check, or shares its check with one of them (then the
    checks cannot tell which OS is up): then it is woken as any other
    device. Two of the others with the same check are left out."""
    devs = live(inv, "dev")
    target = devs[name]
    if "boot" not in target or not target.get("check"):
        return []
    same = {n: d["check"] for n, d in devs.items()
            if n != name and (d["mac"], d["net"]) == (target["mac"], target["net"]) and d.get("check")}
    checks = list(same.values())
    if target["check"] in checks:
        return []
    return sorted(n for n, c in same.items() if checks.count(c) == 1)


def boot_wake(name, inv, others, wait, wake_fn, transport, check_fn, sleep_fn, clock, wait_seconds, sync_fn, out, err,
              ask=None, window=None, hold=None):
    """wol <name> for a device that is one OS of a machine with others.
    Exit status as for any wake: 0 up (or sent, with -n), 1 not up in
    time, 3 could not be woken or the other OS was not restarted."""
    devs = live(inv, "dev")
    check = devs[name]["check"]

    def wait_for(names, what):
        """The first of names whose check answers, or None after wait_seconds."""
        out.write("Waiting for %s (up to %ds)" % (what, wait_seconds))
        out.flush()
        start = clock()
        while clock() - start < wait_seconds:
            for n in names:
                if check_fn(devs[n]["check"]):
                    out.write("\n%s is up (%ds).\n" % (n, int(clock() - start)))
                    return n
            out.write(".")
            out.flush()
            sleep_fn(WAIT_INTERVAL)
        out.write("\n")
        return None

    def arrived():
        if name in live(inv, "node"):             # a woken node catches up with what it missed while off
            try:
                _print_sync_problems(sync_fn(), err)
            except (InventoryError, OSError, UnicodeDecodeError) as exc:
                err.write("wol: sync after waking %s: %s\n" % (name, exc))
        return EXIT_OK

    def restart_into(other):
        """Ask the node <other> to restart into <name> - after the same
        confirmation as a reboot -, then wait for <name>."""
        node = live(inv, "node").get(other)
        if node is None or not node["accept"]:
            err.write("wol: %s is up instead of %s (the same machine), and %s; it was not asked to restart\n"
                      % (other, name, "it is not a node" if node is None else "it does not accept requests"))
            return EXIT_FAIL
        out.write("%s is up instead of %s (the same machine).\n" % (other, name))
        seen = _who_confirm(other, node, transport, ask or _no_answer, out, err, "restart", None)
        if seen is None:
            return EXIT_FAIL
        status, first, _, errtext = transport(node["ssh"], format_request("boot-mode", name))
        if status == EXIT_OK and first in ("OK boot-mode next", "OK boot-mode order"):
            mode = first.rsplit(" ", 1)[1]
        elif first == OLD_VERSION_ANSWER or first.startswith("ERR boot-off "):
            mode = "next"                         # older versions only offered a one-time restart
        else:
            err.write("wol: could not determine the boot mode of %s: %s\n" %
                      (other, _why_not(other, status, first, errtext)))
            return EXIT_FAIL
        if mode == "order":
            out.write("This will make %s the UEFI default for future boots.\n" % name)
        else:
            out.write("This will select %s for the next boot only.\n" % name)
        if not confirm_go(other, seen[0], ask or _no_answer, "restart", "Restart %s into %s? [Y/n]: " % (other, name)):
            out.write("cancelled; %s was not asked to restart\n" % other)
            return EXIT_FAIL
        out.write("asking %s to restart into %s\n" % (other, name))
        out.flush()
        held = _held_request(hold, transport, node["ssh"], "boot-order" if mode == "order" else "boot", name)
        status, first, _, errtext = held.answer
        if status == SSH_NOT_SENT or (status == 255 and not first and any(
                line.lower().startswith(("ssh: connect to host ", "ssh: could not resolve hostname ",
                                         "host key verification failed.", "kex_exchange_identification:"))
                or ": permission denied (" in line.lower() for line in errtext.splitlines())):
            why = _clean(errtext) if status == SSH_NOT_SENT else _why_not(other, status, first, errtext)
            err.write("wol: restart request was not sent to %s (%s)\n" % (other, why))
            return EXIT_FAIL
        if status == EXIT_OK and first.startswith("OK "):
            out.write("%s: %s\n" % (other, _clean(first[3:], BOOT_ANSWER_MAX)))
            if not wait:
                held.close()
                return EXIT_OK
            # Enter restarts now; Ctrl-C cancels the scheduled restart and its boot selection.
            choice = (window or Window(False, out, sleep_fn, clock))(POWER_DELAY, "Restart of %s into %s" % (other, name))
            if choice == "cancel":
                send_cancel(other, node, held.transport, out, err)
                return EXIT_FAIL                  # <name> is not up, whatever the cancel did
            if choice == "now" and not send_now(other, node, held.transport, out, err,
                                                format_request("boot-now", name)):
                return EXIT_FAIL
            held.close()
        elif first.startswith("ERR "):
            err.write("wol: %s refused: %s\n" % (other, _clean(first[4:], BOOT_ANSWER_MAX)))
            if first == OLD_VERSION_ANSWER:
                err.write("     the wol on %s may be an older version that does not know this request; update it\n"
                          % other)
            elif first.startswith("ERR boot-off "):
                err.write("     to let it, run on %s: wol setup boot on\n" % other)
            return EXIT_FAIL
        else:                                     # the restart can end the connection before the answer is out
            err.write("wol: no answer from %s (%s); it may be restarting\n"
                      % (other, _why_not(other, status, first, errtext)))
            if not wait:
                return EXIT_FAIL
        if not wait:
            return EXIT_OK
        if wait_for([name], name) is None:
            err.write("wol: %s did not come up within %ds.\n" % (name, wait_seconds))
            return EXIT_TIMEOUT
        return arrived()

    up = [n for n in others if check_fn(devs[n]["check"])]
    if up:
        return restart_into(up[0])
    status, log = wake_fn(name, inv)
    for line in log:
        (out if status == EXIT_OK else err).write(line + "\n")
    if status != EXIT_OK or not wait:
        return status
    first = wait_for([name] + others, "%s or another OS of it (%s)" % (name, ", ".join(others)))
    if first is None:
        err.write("wol: %s did not come up within %ds.\n" % (name, wait_seconds))
        return EXIT_TIMEOUT
    return arrived() if first == name else restart_into(first)


def _no_answer(prompt):
    raise EOFError


def main(argv=None, env=None, stdin=None, stdout=None, stderr=None,
         sync_fn=None, wake_fn=None, check_fn=None, sleep_fn=None, clock=None, wait_seconds=None, edit_fn=None,
         ask_fn=None, detect_fn=None, add_node_fn=None, node_keys_fn=None, transport_fn=None, window_fn=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    env = os.environ if env is None else env
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    sync_fn = sync_fn or (lambda: sync(me=self_name()))
    wake_fn = wake_fn or (lambda name, inv: wake_device(name, inv, me=self_name()))
    check_fn = check_fn or check_up
    sleep_fn = sleep_fn or time.sleep
    clock = clock or time.monotonic
    wait_seconds = WAIT_SECONDS if wait_seconds is None else wait_seconds
    edit_fn = edit_fn or (lambda path, me: edit_inventory(path, me, err=stderr))
    if window_fn is None:                         # Enter and the countdown only where someone types at a terminal
        try:
            typing = ask_fn is None and sys.stdin is not None and sys.stdin.isatty()
        except (AttributeError, ValueError, OSError):
            typing = False
        window_fn = Window(typing, stdout, sleep_fn, None if typing else clock)
    ask_fn = ask_fn or input
    add_node_fn = add_node_fn or (lambda name: NodeSetup(self_name(), ask_fn, stdout, stderr, sync_fn=sync_fn).add_node(name))
    node_keys_fn = node_keys_fn or (lambda name, data: NodeSetup(self_name(), ask_fn, stdout, stderr,
                                                                 sync_fn=sync_fn).remove_node_keys(name, data))

    def usage():
        stderr.write(USAGE + "\n")
        return EXIT_USAGE

    if argv == ["serve"]:
        stdin = stdin or sys.stdin.buffer
        out = getattr(stdout, "buffer", stdout)
        return serve(env, stdin, out, serve_inventory_path())
    if argv and argv[0] == "setup":               # its steps have options of their own
        return admin_main(argv[1:], stdout, stderr, stdin=stdin)

    wait, version, words = True, False, []
    for arg in argv:
        if arg in ("-n", "--no-wait"):
            wait = False
        elif arg in ("-h", "--help"):              # as before: usage on stderr, exit 2
            return usage()
        elif arg == "--version":
            version = True
        elif arg.startswith("-"):                  # includes every flag form of the previous version
            return usage()
        else:
            words.append(arg)
    if version:                                    # as before it wins over a name or -n (not over -h or an unknown option)
        wait, words = True, ["version"]
    if not words:
        return usage()
    # A command word is an action wherever a name could stand; a device with
    # such a name is reached through `wol wake <name>`.
    action, args = (words[0], words[1:]) if words[0] in ACTIONS else ("wake", words)
    if action not in _ACTION_ARGS or not _ACTION_ARGS[action][0] <= len(args) <= _ACTION_ARGS[action][1]:
        return usage()
    if not wait and action != "wake":
        return usage()
    if action == "help":
        stdout.write(USAGE + "\n")
        return EXIT_OK
    if action == "version":
        stdout.write("wol %s (inventory format %d, protocol %d)\n" % (VERSION, FORMAT_VERSION, PROTOCOL_VERSION))
        return EXIT_OK
    redraw = can_redraw(stdout, env)              # a terminal: say what is being waited for while a sync runs
    plain_sync = sync_fn
    if redraw:
        def sync_fn():
            with Spinner(stdout, SYNC_TEXT):
                return plain_sync()
    if action == "edit":
        try:
            me = self_name()
            if me is None:
                stderr.write("wol: this node has no name yet (%s)\n" % os.path.join(config_dir(), "node"))
                return EXIT_FAIL
            _print_sync_problems(sync_fn(), stderr)
            status, changes = edit_fn(inventory_path(), me)
        except InventoryError as exc:
            stderr.write("wol: local inventory: %s\n" % exc)
            return EXIT_FAIL
        except (OSError, UnicodeDecodeError) as exc:
            stderr.write("wol: local configuration: %s: %s\n" % (type(exc).__name__, exc))
            return EXIT_FAIL
        for op, kind, nm, _ in changes:
            stdout.write("%s %s %s\n" % (op, kind, nm))
        if status == EXIT_OK and changes:
            _print_sync_problems(sync_fn(), stderr)
        elif status == EXIT_OK:
            stdout.write("no changes\n")
        return status
    if action in ("add", "remove"):
        if args[0] not in KIND_WORDS:
            return usage()
        kind = KIND_WORDS[args[0]]
        if action == "remove":
            try:
                check_name(args[1], "name")
            except InventoryError as exc:
                stderr.write("wol: %s\n" % exc)
                return EXIT_USAGE
        try:
            me = self_name()
            if me is None:
                stderr.write("wol: this node has no name yet (%s)\n" % os.path.join(config_dir(), "node"))
                return EXIT_FAIL
            _print_sync_problems(sync_fn(), stderr)
            if action == "add" and kind == "node":
                return add_node_fn(None)
            path, also_node = inventory_path(), False
            try:
                if action == "remove":
                    changed = remove_entry(path, me, kind, args[1], ask_fn, stdout, node_keys=node_keys_fn)
                    if not changed:
                        stdout.write("nothing changed\n")
                elif kind == "net":
                    changed = add_router(path, me, ask_fn, stdout, detect_fn)
                else:
                    changed = add_device(path, me, ask_fn, stdout)
                    also_node = changed not in live(load_inventory_file(path), "node") and _ask_yes(
                        ask_fn, "Also set %s up as a node (it could then wake others on its network)?" % changed)
            except EOFError:
                stdout.write("\ncancelled; nothing changed\n")
                return EXIT_OK
            if changed:
                _print_sync_problems(sync_fn(), stderr)
            return add_node_fn(changed) if also_node else EXIT_OK
        except Refused as exc:                    # the name exists / is not there / is this node
            stderr.write("wol: %s\n" % exc)
            return EXIT_USAGE
        except StepFailed as exc:                 # a key line could not be removed: the entry stays, to try again
            stderr.write("wol: %s\nnothing was removed from the list; run the same command again\n" % exc)
            return EXIT_FAIL
        except (LockBusy, LocalConfigError) as exc:
            stderr.write("wol: %s\n" % exc)
            return EXIT_FAIL
        except InventoryError as exc:             # as for list and edit: a local file that cannot be used is 3
            stderr.write("wol: local inventory: %s\n" % exc)
            return EXIT_FAIL
        except (OSError, UnicodeDecodeError) as exc:
            stderr.write("wol: local configuration: %s: %s\n" % (type(exc).__name__, exc))
            return EXIT_FAIL
    name = args[0] if args else None
    if name is not None:
        try:
            check_name(name, "device name")
        except InventoryError as exc:
            stderr.write("wol: %s\n" % exc)
            return EXIT_USAGE

    # Exit codes for the user stay 0/1/2/3: a local format mismatch and local
    # file errors are configuration failures (3). Code 4 exists only between
    # nodes (serve), never as a command-line result.
    def quiet_name():                             # this node's name where it only decides what is marked or said
        try:
            return self_name()
        except (InventoryError, OSError, UnicodeDecodeError):
            return None

    if action in ("list", "nodes", "status"):
        def who_am_i():                           # list and status do not need the name: without it nothing is marked
            return self_name() if action == "nodes" else quiet_name()

        def answer(report):
            inv, me = load_inventory_file(inventory_path()), who_am_i()
            return (inv, me) + view_text(action, name, inv, report, me, check_fn)
        saved, report, failure = "", None, None
        try:
            if redraw:                            # at once, from the saved list; taken back when the synced one is there
                try:
                    saved = view_text(action, name, load_inventory_file(inventory_path()), None, who_am_i(), None)[0] or ""
                except (InventoryError, OSError, UnicodeDecodeError):
                    saved = ""                    # (the same error comes again below, where it is reported)
                size = shutil.get_terminal_size((80, 24))
                if screen_rows(saved, size.columns) + 2 > size.lines:      # what has scrolled away cannot be taken
                    saved = ""                                              # back: then only the waiting line
                stdout.write(saved)
                stdout.flush()
            try:
                if redraw:
                    with Spinner(stdout, SAVED_TEXT if saved else SYNC_TEXT) as waiting:
                        report = plain_sync()
                        waiting.say(CHECK_TEXT)
                        inv, me, text, status = answer(report)
                else:
                    report = plain_sync()
                    inv, me, text, status = answer(report)
            finally:
                take_back(stdout, saved)
        except InventoryError as exc:
            failure = "wol: local inventory: %s\n" % exc
        except (OSError, UnicodeDecodeError) as exc:
            failure = "wol: local configuration: %s: %s\n" % (type(exc).__name__, exc)
        if failure:
            stderr.write(failure)
            status = EXIT_FAIL
        elif text is None:
            _not_found(name, report, stderr, inv, me)
        else:
            stdout.write(text)
            try:                                  # (so that what follows on standard error comes after it on a terminal)
                stdout.flush()
            except OSError:                       # nobody reads it any more: what is left to say is still said
                pass
        # What the sync could not do is said last, below the answer: that is where the waiting line was, and the
        # answer keeps the place the saved list had. It is said whatever happened after the sync.
        if report is not None:
            _print_sync_problems(report, stderr)
        return status

    try:
        report = sync_fn()
        _print_sync_problems(report, stderr)
        inv = load_inventory_file(inventory_path())
        me = self_name() if action in POWER_OPS + ("cancel",) else None
    except InventoryError as exc:
        stderr.write("wol: local inventory: %s\n" % exc)
        return EXIT_FAIL
    except (OSError, UnicodeDecodeError) as exc:
        stderr.write("wol: local configuration: %s: %s\n" % (type(exc).__name__, exc))
        return EXIT_FAIL

    if action in POWER_OPS:
        if me is None:                            # then "is it this node" cannot be answered
            stderr.write("wol: this node has no name yet (%s)\n" % os.path.join(config_dir(), "node"))
            return EXIT_FAIL
        return power_command(action, name, inv, me, ask_fn, stdout, stderr, transport_fn, check_fn, sleep_fn, clock,
                             wait_seconds, sync_fn, window_fn, None if transport_fn else ssh_hold)
    if action == "cancel":
        return cancel_command(name, inv, me, stdout, stderr, transport_fn)

    devs = live(inv, "dev")
    if name not in devs:
        _not_found(name, report, stderr, inv, quiet_name())
        return EXIT_USAGE
    check = devs[name].get("check", "")
    if check and check_fn(check):
        stdout.write("%s is already up.\n" % name)
        return EXIT_OK
    others = other_oses(name, inv)
    if others:                                    # one machine, more than one OS: it may have to be restarted into it
        return boot_wake(name, inv, others, wait, wake_fn, transport_fn or ssh_transport, check_fn, sleep_fn, clock,
                         wait_seconds, sync_fn, stdout, stderr, ask_fn, window_fn, None if transport_fn else ssh_hold)

    status, log = wake_fn(name, inv)
    for line in log:
        (stdout if status == EXIT_OK else stderr).write(line + "\n")
    if status != EXIT_OK or not wait:
        return status
    if not check:
        stdout.write("(no check for %s; not waiting)\n" % name)
        return EXIT_OK

    stdout.write("Waiting for %s (up to %ds)" % (name, wait_seconds))
    stdout.flush()
    start = clock()
    while clock() - start < wait_seconds:
        if check_fn(check):
            stdout.write("\n%s is up (%ds).\n" % (name, int(clock() - start)))
            if name in live(inv, "node"):         # a woken node catches up with what it missed while off
                try:
                    _print_sync_problems(sync_fn(), stderr)
                except (InventoryError, OSError, UnicodeDecodeError) as exc:
                    stderr.write("wol: sync after waking %s: %s\n" % (name, exc))
            return EXIT_OK
        stdout.write(".")
        stdout.flush()
        sleep_fn(WAIT_INTERVAL)
    stdout.write("\n")
    stderr.write("wol: %s did not come up within %ds.\n" % (name, wait_seconds))
    return EXIT_TIMEOUT


if __name__ == "__main__":
    sys.exit(main())
