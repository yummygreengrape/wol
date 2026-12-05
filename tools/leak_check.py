#!/usr/bin/env python3
"""Check that no real network identifiers or personal paths are in the repo.

Scans every commit reachable from any ref (file contents, file paths, commit
messages, author/committer identity) plus the current working tree.

Two kinds of checks:
  * Literal values read from OUTSIDE the repo (never stored in it): the local
    wol inventory, legacy wol config, and an optional user pattern file.
  * Generic rules: MAC addresses outside the documentation range
    (RFC 9542 2.1.4, 00-00-5E-00-53-xx), private/CGNAT IPv4 addresses outside
    the documentation ranges (RFC 5737), home-directory paths, and commit
    e-mails that are not GitHub noreply addresses.

Exit status: 0 clean, 1 findings, 2 usage or git error.
Matched values are printed masked so the output itself does not leak them.
"""

import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys

CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".config", "wol")
DEFAULT_VALUE_SOURCES = [
    os.path.join(CONFIG_DIR, "inventory.json"),
    os.path.join(CONFIG_DIR, "hosts"),
    os.path.join(CONFIG_DIR, "relay"),
    os.path.join(CONFIG_DIR, "leak-patterns.txt"),
]

# Six pairs with one separator throughout: ":" or "-", or a blank as in `route print` on Windows.
# Blank-separated pairs are a MAC only when there are exactly six: a longer run is a hex dump.
MAC_RE = re.compile(r"(?<![0-9A-Fa-f])(?:(?:[0-9A-Fa-f]{2}:){5}|(?:[0-9A-Fa-f]{2}-){5}|"
                    r"(?<![^0-9A-Za-z][0-9A-Fa-f]{2} )(?<!\A[0-9A-Fa-f]{2} )(?:[0-9A-Fa-f]{2} ){5}(?![0-9A-Fa-f]{2} [0-9A-Fa-f]{2}(?![0-9A-Fa-f])))"
                    r"[0-9A-Fa-f]{2}(?![0-9A-Fa-f])")
IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
HOME_PATH_RE = re.compile(r"(?:/Users/|/home/|[A-Za-z]:\\\\?Users\\\\?)[A-Za-z0-9._-]+", re.IGNORECASE)
NOREPLY_RE = re.compile(r"^[A-Za-z0-9._+-]+@users\.noreply\.github\.com$")

DOC_MAC_PREFIX = "00005e0053"          # RFC 9542 2.1.4 unicast documentation
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
FLAG_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")]
# Placeholders allowed in docs/tests even though they look like paths.
ALLOWED_HOME_NAMES = {"example", "you", "username", "name", "user-name"}

MIN_LITERAL_LEN = 4
PUBLIC_BOOT_LABELS = {"Windows Boot Manager", "Fedora"}


def mask(value):
    value = str(value)
    if len(value) <= 8:
        return value[:1] + "*" * (len(value) - 1)
    return value[:2] + "*" * (len(value) - 4) + value[-2:]


def norm_mac(text):
    return re.sub(r"[^0-9a-f]", "", text.lower())


def _strings_in(obj):
    """String values only; keys are schema words, not identifiers."""
    if isinstance(obj, dict):
        for field, v in obj.items():
            if field == "boot" and isinstance(v, str) and v in PUBLIC_BOOT_LABELS:
                continue    # public firmware defaults used in the docs and tests
            yield from _strings_in(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _strings_in(v)
    elif isinstance(obj, str):
        yield obj


def load_literal_values(paths):
    """Collect literal strings that must never appear in the repo."""
    values = set()
    for path in paths:
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        if path.endswith(".json"):
            try:
                candidates = list(_strings_in(json.loads(text)))
            except ValueError:
                candidates = text.split()
        else:
            candidates = []
            for line in text.splitlines():
                line = line.split("#", 1)[0].strip()
                if path.endswith("leak-patterns.txt"):
                    if line:
                        candidates.append(line)
                else:
                    candidates.extend(line.split())
        explicit = path.endswith("leak-patterns.txt")
        for c in candidates:
            c = c.strip()
            if explicit:
                if len(c) >= MIN_LITERAL_LEN:
                    values.add(c)
                continue
            for piece in [c] + re.split(r"[@:]", c):
                if _identifier_like(piece):
                    values.add(piece)
    return values


def _identifier_like(text):
    """Keep host names, destinations, addresses; drop short plain words."""
    if len(text) < MIN_LITERAL_LEN or text.isdigit():
        return False
    if re.fullmatch(r"[A-Za-z]+", text) and len(text) < 8:
        return False
    return True


def generic_findings(text):
    found = []
    for m in MAC_RE.finditer(text):
        mac = norm_mac(m.group(0))
        if mac.startswith(DOC_MAC_PREFIX) or mac in ("ffffffffffff", "000000000000"):
            continue
        found.append(("mac", m.group(0)))
    for m in IPV4_RE.finditer(text):
        try:
            ip = ipaddress.ip_address(m.group(0))
        except ValueError:
            continue
        if any(ip in n for n in DOC_NETS):
            continue
        if _is_cidr_base(text, m, ip):
            continue
        if any(ip in n for n in FLAG_NETS):
            found.append(("ip", m.group(0)))
    for m in HOME_PATH_RE.finditer(text):
        name = re.split(r"[/\\]", m.group(0).rstrip("/\\"))[-1]
        if name.lower() in ALLOWED_HOME_NAMES:
            continue
        found.append(("home-path", m.group(0)))
    return found


MAX_ALLOWED_CIDR_PREFIX = 16    # wide ranges only; a concrete LAN (/24) or host (/32) is flagged


def _is_cidr_base(text, match, ip):
    """A wide range written as its base address ("10.0.0.0/8") names no host or LAN."""
    prefix = re.match(r"/(\d{1,2})(?!\d)", text[match.end():])
    if not prefix or int(prefix.group(1)) > MAX_ALLOWED_CIDR_PREFIX:
        return False
    try:
        net = ipaddress.ip_network("%s/%s" % (ip, prefix.group(1)), strict=False)
    except ValueError:
        return False
    return net.network_address == ip


def literal_findings(text, literals):
    low = text.lower()
    return [("value", v) for v in literals if v.lower() in low]


def git(repo, *args, input_bytes=None):
    proc = subprocess.run(["git", "-C", repo] + list(args), input=input_bytes,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), proc.stderr.decode("utf-8", "replace").strip()))
    return proc.stdout


def iter_repo_texts(repo):
    """Yield (location, text) for everything that could leak."""
    commits = git(repo, "rev-list", "--all").decode().split()
    for sha in commits:
        meta = git(repo, "show", "-s", "--format=%an%n%ae%n%cn%n%ce%n%B", sha).decode("utf-8", "replace")
        lines = meta.split("\n", 4)
        yield ("commit %s message" % sha[:7], lines[4] if len(lines) > 4 else "")
        yield ("commit %s author" % sha[:7], "%s %s" % (lines[0], lines[1]))
        yield ("commit %s committer" % sha[:7], "%s %s" % (lines[2], lines[3]))
        for email in (lines[1], lines[3]):
            if not NOREPLY_RE.match(email.strip()):
                yield ("commit %s e-mail" % sha[:7], "\x00email:" + email.strip())
        # Every path of every commit: rev-list --objects names each blob only
        # once, so renamed or duplicated files would hide their other names.
        paths = git(repo, "ls-tree", "-r", "-z", "--name-only", sha).decode("utf-8", "replace")
        for path in filter(None, paths.split("\0")):
            yield ("commit %s path %s" % (sha[:7], path), path)
    for line in git(repo, "for-each-ref", "--format=%(objectname) %(objecttype) %(refname)").decode().splitlines():
        oid, otype, ref = line.split(" ", 2)
        yield ("ref %s" % ref, ref)
        if otype == "tag":
            yield ("tag %s" % ref, git(repo, "cat-file", "tag", oid).decode("utf-8", "replace"))
    seen = set()
    objects = git(repo, "rev-list", "--all", "--objects").decode("utf-8", "replace").splitlines()
    for line in objects:
        parts = line.split(" ", 1)
        if len(parts) != 2:
            continue
        oid, path = parts
        if oid in seen:
            continue
        seen.add(oid)
        if git(repo, "cat-file", "-t", oid).strip() != b"blob":
            continue
        blob = git(repo, "cat-file", "blob", oid)
        yield ("blob %s (%s)" % (oid[:7], path), blob.decode("utf-8", "replace"))
    tracked = git(repo, "ls-files", "-co", "--exclude-standard").decode("utf-8", "replace").splitlines()
    for path in tracked:
        full = os.path.join(repo, path)
        yield ("worktree path %s" % path, path)
        if os.path.isfile(full):
            with open(full, "rb") as fh:
                yield ("worktree %s" % path, fh.read().decode("utf-8", "replace"))


def scan(repo, literals):
    findings = []
    for location, text in iter_repo_texts(repo):
        if text.startswith("\x00email:"):
            findings.append((location, "non-noreply-email", text[len("\x00email:"):]))
            continue
        for kind, value in generic_findings(text) + literal_findings(text, literals):
            findings.append((location, kind, value))
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap.add_argument("--values", action="append", default=None,
                    help="file with real values (default: local wol config files)")
    ap.add_argument("--allow-no-values", action="store_true",
                    help="run only the generic rules when no value file exists (e.g. a fresh clone)")
    args = ap.parse_args(argv)
    sources = args.values if args.values is not None else DEFAULT_VALUE_SOURCES
    literals = load_literal_values(sources)
    if not any(os.path.isfile(p) for p in sources) and not args.allow_no_values:
        print("leak_check: no value file found (%s); the literal check would be off. "
              "Create one or pass --allow-no-values." % ", ".join(sources), file=sys.stderr)
        return 2
    try:
        findings = scan(args.repo, literals)
    except RuntimeError as exc:
        print("leak_check: %s" % exc, file=sys.stderr)
        return 2
    used = [p for p in sources if os.path.isfile(p)]
    print("leak_check: %d literal values from %d source file(s)" % (len(literals), len(used)))
    if not findings:
        print("leak_check: clean")
        return 0
    uniq = sorted(set((loc, kind, mask(val)) for loc, kind, val in findings))
    for loc, kind, val in uniq:
        print("LEAK %-18s %-40s %s" % (kind, loc, val))
    print("leak_check: %d finding(s)" % len(uniq))
    return 1


if __name__ == "__main__":
    sys.exit(main())
