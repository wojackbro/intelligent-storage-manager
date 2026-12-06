#!/usr/bin/env python3
"""
storage-manager - evidence-based macOS disk auditor.

Five commands, one rule: nothing is moved to the Trash without a stated
reason and a measured byte count.

    audit    report what is large, orphaned, duplicated, or regenerable
    plan     dry run; a signed, reviewable list with a reason per item
    apply    re-verify every item, then move it to the Trash and log the move
    restore  move logged items back out of the Trash
    explain  show why freed space can differ from what was removed

Standard library only. No network, no telemetry, no sudo.
"""

from __future__ import annotations

import argparse
import errno
import fnmatch
import glob
import hashlib
import hmac
import json
import os
import plistlib
import stat
import subprocess
import sys
import time
from datetime import datetime

VERSION = "1.2.0"
PROG = "python3 storage_manager.py"

HOME = os.path.expanduser("~")
STATE_DIR = os.path.join(HOME, "Library", "Logs", "StorageManager")
CACHE_DIR = os.path.join(HOME, "Library", "Caches", "StorageManager")
PLAN_DIR = os.path.join(STATE_DIR, "plans")
KEY_FILE = os.path.join(STATE_DIR, ".plan_key")
TRASH = os.path.join(HOME, ".Trash")
LSR = ("/System/Library/Frameworks/CoreServices.framework/Frameworks/"
       "LaunchServices.framework/Support/lsregister")

# The LaunchServices index is cached briefly to keep repeated audits fast.
# Apply never uses the cache: it always re-reads the registry.
LS_CACHE_TTL = 10 * 60

# A plan older than this is refused at apply time.
PLAN_MAX_AGE = 7 * 24 * 3600

SF_DATALESS = 0x40000000  # st_flags bit: file content lives in iCloud only

APPLE_SKIP = ("com.apple.", "group.")


# --------------------------------------------------------------------------
# protection
# --------------------------------------------------------------------------

# Locations that hold irreplaceable or sensitive data. Anchored to the
# current user's home directory, so they never match by accident on a
# username or a folder name.
PROTECTED_HOME_TREES = (
    (".ssh",),
    (".gnupg",),
    (".aws",),
    (".kube",),
    ("Library", "Keychains"),
    ("Library", "Mail"),
    ("Library", "Messages"),
    ("Library", "Calendars"),
    ("Library", "Safari"),
    ("Library", "Application Support", "AddressBook"),
    ("Library", "Mobile Documents"),   # iCloud Drive
    ("Library", "CloudStorage"),       # File Provider sync roots
    ("Library", "Group Containers"),
)

# Media libraries are protected wherever they live.
PROTECTED_LIBRARY_GLOBS = (
    "*.photoslibrary", "*.photoslibrary/*",
    "*.musiclibrary", "*.musiclibrary/*",
    "*.tvlibrary", "*.tvlibrary/*",
    "*.imovielibrary", "*.imovielibrary/*",
)


def default_protect():
    """Generic default protect patterns (fnmatch, matched case-insensitively)."""
    home = glob.escape(HOME)
    pats = []
    for parts in PROTECTED_HOME_TREES:
        base = "/".join((home,) + parts)
        pats.extend([base, base + "/*"])
    pats.extend(PROTECTED_LIBRARY_GLOBS)
    return pats


def load_protect_patterns(extra=None):
    """Defaults + ~/.config/storage-manager/protect.txt + any extra patterns.

    In protect.txt a leading ~ means the home directory, and a line without
    wildcards protects that path and everything beneath it.
    """
    pats = list(default_protect())
    cfg = os.path.join(HOME, ".config", "storage-manager", "protect.txt")
    if os.path.isfile(cfg):
        try:
            with open(cfg, "r", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if line.startswith("~"):
                        line = glob.escape(HOME) + line[1:]
                    pats.append(line)
                    if not any(c in line for c in "*?["):
                        pats.append(line.rstrip("/") + "/*")
        except OSError:
            pass
    if extra:
        pats.extend(extra)
    return pats


def is_protected(path, patterns):
    low = path.lower()
    for pat in patterns:
        if fnmatch.fnmatch(low, pat.lower()):
            return True
    return False


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def human(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024.0 or unit == "TB":
            if unit == "B":
                return "%d B" % int(n)
            return "%.2f %s" % (n, unit)
        n /= 1024.0
    return "%.2f TB" % n


def now_iso():
    return datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


def ensure_dirs():
    for d in (STATE_DIR, PLAN_DIR, CACHE_DIR):
        try:
            os.makedirs(d, exist_ok=True)
        except OSError:
            pass


def run(cmd, timeout=180):
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str), timeout=timeout,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        return p.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def item_id(path):
    return hashlib.sha256(path.encode("utf-8")).hexdigest()[:12]


def default_roots():
    """Where duplicate scanning looks when no --root is given."""
    return [os.path.join(HOME, d) for d in ("Projects", "Desktop", "Documents")]


def allocated(st):
    """Bytes actually allocated on disk for an lstat/stat result."""
    blocks = getattr(st, "st_blocks", None)
    return blocks * 512 if blocks is not None else st.st_size


def disk_usage(path):
    """Return (allocated_bytes, errors) for a file or directory tree.

    Uses allocated blocks, not apparent size, so sparse files are reported at
    what they really occupy. Hard-linked files inside a tree are counted once.
    Unreadable entries are collected in `errors` instead of being ignored, so
    callers can tell a small folder from a folder they could not read.
    """
    errors = []
    try:
        st = os.lstat(path)
    except OSError as e:
        return 0, ["%s: %s" % (path, e.strerror or e)]
    if not stat.S_ISDIR(st.st_mode):
        return allocated(st), errors

    def onerror(e):
        errors.append("%s: %s" % (getattr(e, "filename", path), e.strerror or e))

    total = 0
    seen = set()
    for dirpath, _dirs, filenames in os.walk(path, onerror=onerror):
        for name in filenames:
            p = os.path.join(dirpath, name)
            try:
                s = os.lstat(p)
            except OSError as e:
                errors.append("%s: %s" % (p, e.strerror or e))
                continue
            if s.st_nlink > 1:
                key = (s.st_dev, s.st_ino)
                if key in seen:
                    continue
                seen.add(key)
            total += allocated(s)
    return total, errors


def disk_bytes(path):
    return disk_usage(path)[0]


def is_dataless(st):
    """True for files whose content is not on this disk (iCloud placeholders).

    Reading one would trigger a download, so scanners skip them.
    """
    if getattr(st, "st_flags", 0) & SF_DATALESS:
        return True
    return getattr(st, "st_blocks", 1) == 0 and st.st_size > 0


def docker_running():
    """True if Docker Desktop or its VM backend is active.

    Exact process names, plus one specific backend path. A single loose
    `pgrep -f` alternation can match an unrelated command line that merely
    mentions Docker, which would block a legitimate cleanup for no reason.
    """
    probes = (["pgrep", "-x", "Docker"],
              ["pgrep", "-x", "Docker Desktop"],
              ["pgrep", "-f", "com.docker.backend"])
    for cmd in probes:
        if run(cmd, timeout=10).strip():
            return True
    return False


# --------------------------------------------------------------------------
# plan signing
# --------------------------------------------------------------------------

def _plan_key():
    """Per-user secret used to sign plans. Created on first use, mode 0600."""
    ensure_dirs()
    try:
        with open(KEY_FILE, "rb") as f:
            key = f.read()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = os.urandom(32)
    fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def sign_plan(created_ts, items):
    body = json.dumps({"created_ts": created_ts, "items": items},
                      sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(_plan_key(), body, hashlib.sha256).hexdigest()


# --------------------------------------------------------------------------
# LaunchServices
# --------------------------------------------------------------------------

def launchservices_index(use_cache=True):
    """Bundle ids and app names that still exist on disk.

    This is the whole basis of orphan detection: a folder is orphaned only if
    no app LaunchServices knows about, at a path that still exists, claims it.
    """
    ensure_dirs()
    cache = os.path.join(CACHE_DIR, "ls_index.json")
    if use_cache and os.path.isfile(cache):
        try:
            with open(cache) as f:
                data = json.load(f)
            if time.time() - data.get("generated", 0) < LS_CACHE_TTL:
                return data
        except (OSError, ValueError):
            pass

    ids, names, paths = set(), set(), []
    rec_path, rec_id = None, None

    def flush():
        nonlocal rec_path, rec_id
        if rec_path and os.path.exists(rec_path):
            # An app embedded inside the very data we might purge must not
            # vouch for that data.
            if "/Library/Application Support/" not in rec_path:
                paths.append(rec_path)
                if rec_id:
                    ids.add(rec_id.lower())
                base = os.path.basename(rec_path)
                if base.endswith(".app"):
                    base = base[:-4]
                names.add(base.lower())
        rec_path, rec_id = None, None

    dump = run([LSR, "-dump"], timeout=240)
    for line in dump.splitlines():
        s = line.strip()
        if not s or s.startswith("---"):
            flush()
            continue
        if s.startswith("path:"):
            raw = s[5:].strip()
            if " (0x" in raw:
                raw = raw.rsplit(" (0x", 1)[0]
            rec_path = raw
            continue
        if s.startswith("identifier:"):
            rec_id = s[11:].strip()
    flush()

    # A dump that produced nothing must not be cached as "nothing installed",
    # or every app on the machine would look orphaned.
    if not dump.strip() or not paths:
        return {"ids": [], "names": [], "paths": [],
                "generated": time.time(), "error": "launchservices dump empty"}

    data = {"ids": sorted(ids), "names": sorted(names), "paths": sorted(paths),
            "generated": time.time(), "version": VERSION}
    try:
        with open(cache, "w") as f:
            json.dump(data, f)
    except OSError:
        pass
    return data


SUFFIXES = (".helper", ".shipit", ".xpc", ".loginhelper", ".gpuhelper",
            ".renderer", ".savedstate", ".binarycookies")

ID_TLDS = ("com.", "org.", "io.", "net.", "dev.", "md.", "ch.", "fr.",
           "jp.", "ru.", "co.", "app.", "company.", "us.", "uk.", "de.")

CONF_ORDER = {"low": 0, "medium": 1, "high": 2}


def looks_like_bundle_id(name):
    return any(name.lower().startswith(t) for t in ID_TLDS) and name.count(".") >= 2


def classify(entry, index):
    """Return (installed, confidence, evidence).

    confidence describes OUR certainty that the verdict is right:
      high   - a bundle id was matched or definitively not found
      medium - matched through a vendor prefix or an app name
      low    - a plain folder name with no bundle id to test
    """
    e = entry.lower()
    ids = set(index.get("ids", []))
    names = set(index.get("names", []))

    if not ids:
        return False, "low", "LaunchServices index unavailable"

    if looks_like_bundle_id(entry):
        if e in ids:
            return True, "high", "bundle id registered"
        base = e
        changed = True
        while changed:
            changed = False
            for suf in SUFFIXES:
                if base.endswith(suf):
                    base = base[: -len(suf)]
                    changed = True
        if base in ids:
            return True, "high", "bundle id registered (helper stripped)"
        parts = base.split(".")
        for i in range(len(parts) - 1, 1, -1):
            vendor = ".".join(parts[:i])
            if vendor in ids:
                return True, "medium", "vendor bundle registered (%s)" % vendor
        return False, "high", "no app claims this bundle id"

    if e in names:
        return True, "medium", "app name installed"
    for n in names:
        if len(n) > 3 and (n in e or e in n):
            return True, "medium", "app name similar to '%s'" % n
    return False, "low", "no bundle id; name not matched"


# --------------------------------------------------------------------------
# scanners
# --------------------------------------------------------------------------

ORPHAN_TARGETS = [
    ("Application Support", os.path.join(HOME, "Library", "Application Support"), "dir"),
    ("Containers", os.path.join(HOME, "Library", "Containers"), "dir"),
    ("Preferences", os.path.join(HOME, "Library", "Preferences"), "plist"),
    ("LaunchAgents", os.path.join(HOME, "Library", "LaunchAgents"), "plist"),
    ("HTTPStorages", os.path.join(HOME, "Library", "HTTPStorages"), "dir"),
]
ORPHAN_BASES = {label: base for label, base, _kind in ORPHAN_TARGETS}


def _orphan_key(entry):
    return entry[:-6] if entry.endswith(".plist") else entry


def launch_agent_program(path):
    """The executable a LaunchAgent plist runs, or None if it can't be read."""
    try:
        with open(path, "rb") as f:
            data = plistlib.load(f)
    except Exception:
        return None
    prog = data.get("Program")
    if not prog:
        args = data.get("ProgramArguments") or []
        prog = args[0] if args else None
    return prog if isinstance(prog, str) else None


def scan_orphans(index, patterns, min_bytes=0, skipped=None):
    skipped = skipped if skipped is not None else []
    items = []
    for label, base, kind in ORPHAN_TARGETS:
        if not os.path.isdir(base):
            continue
        try:
            entries = sorted(os.listdir(base))
        except OSError as e:
            skipped.append({"path": base, "reason": "cannot list: %s" % (e.strerror or e)})
            continue
        for entry in entries:
            if entry == ".DS_Store" or entry.startswith("."):
                continue
            if kind == "plist" and not entry.endswith(".plist"):
                continue
            key = _orphan_key(entry)
            if key.lower().startswith(APPLE_SKIP):
                continue
            path = os.path.join(base, entry)
            installed, confidence, evidence = classify(key, index)
            if installed:
                continue
            if is_protected(path, patterns):
                continue

            if label == "LaunchAgents":
                # A launch agent whose program still exists is live, whatever
                # LaunchServices says about apps.
                prog = launch_agent_program(path)
                if prog is None:
                    confidence, evidence = "low", evidence + "; plist unreadable"
                elif os.path.exists(prog):
                    continue
                else:
                    evidence += "; program missing (%s)" % prog
            if label == "Preferences" and CONF_ORDER[confidence] > CONF_ORDER["medium"]:
                # Tiny files, and software without an .app bundle also leaves
                # preferences behind. Never queue these by default.
                confidence = "medium"

            size, errs = disk_usage(path)
            if errs and size == 0:
                skipped.append({"path": path, "reason": "unreadable: %s" % errs[0]})
                continue
            if size < min_bytes:
                continue
            reason = ("%s data for an app LaunchServices does not know: %s"
                      % (label, evidence))
            item = {
                "id": item_id(path),
                "category": "orphan-app-data",
                "path": path,
                "bytes": size,
                "reason": reason,
                "confidence": confidence,
                "risk": "safe" if confidence == "high" else "review",
                "evidence": {"location": label, "entry": entry, "detail": evidence},
            }
            if errs:
                item["confidence"], item["risk"] = "low", "review"
                item["reason"] += " (size is partial: %d unreadable entries)" % len(errs)
                skipped.append({"path": path, "reason": "partially unreadable: %s" % errs[0]})
            items.append(item)
    return items


# (path, description, risk)
DEV_CACHES = [
    ("~/.npm/_cacache", "npm package cache", "safe"),
    ("~/.bun/install/cache", "bun package cache", "safe"),
    ("~/.cache/huggingface", "HuggingFace model cache (large downloads, "
                             "needed for offline use)", "caution"),
    ("~/.cache/uv", "uv package cache", "safe"),
    ("~/.cache/torch", "PyTorch hub cache", "safe"),
    ("~/.cache/pip", "pip wheel cache", "safe"),
    ("~/Library/Caches/ms-playwright", "Playwright browser binaries", "safe"),
    ("~/Library/pnpm/store", "pnpm content store", "safe"),
    ("~/Library/Developer/Xcode/DerivedData", "Xcode build output", "safe"),
    ("~/Library/Developer/Xcode/iOS DeviceSupport", "Xcode device symbols", "safe"),
    ("~/Library/Application Support/Claude/vm_bundles",
     "Claude sandbox VM images (large re-download)", "caution"),
]

DOCKER_DISK = "~/Library/Containers/com.docker.docker/Data/vms/0/data/Docker.raw"
DOCKER_VMS_DIR = "~/Library/Containers/com.docker.docker/Data/vms"


def known_cache_paths():
    paths = {os.path.expanduser(tpl) for tpl, _why, _risk in DEV_CACHES}
    paths.add(os.path.expanduser(DOCKER_DISK))
    paths.add(os.path.expanduser(DOCKER_VMS_DIR))
    return paths


def scan_dev_caches(patterns, skipped=None):
    skipped = skipped if skipped is not None else []
    items = []
    for tpl, why, risk in DEV_CACHES:
        path = os.path.expanduser(tpl)
        if not os.path.exists(path) or is_protected(path, patterns):
            continue
        size, errs = disk_usage(path)
        if errs:
            skipped.append({"path": path, "reason": "partially unreadable: %s" % errs[0]})
        if size <= 0:
            continue
        items.append({
            "id": item_id(path),
            "category": "dev-cache",
            "path": path,
            "bytes": size,
            "reason": "%s; regenerated on next use" % why,
            "confidence": "high",
            "risk": risk,
            "evidence": {"kind": "known cache"},
        })

    # Docker's VM disk is sparse: report real allocation, not apparent size.
    # One item only: the disk file if it exists, else the whole vms folder.
    disk = os.path.expanduser(DOCKER_DISK)
    vms = os.path.expanduser(DOCKER_VMS_DIR)
    path = disk if os.path.exists(disk) else (vms if os.path.exists(vms) else None)
    if path and not is_protected(path, patterns):
        alloc, errs = disk_usage(path)
        try:
            apparent = os.path.getsize(path)
        except OSError:
            apparent = alloc
        if errs:
            skipped.append({"path": path, "reason": "partially unreadable: %s" % errs[0]})
        if alloc > 0:
            items.append({
                "id": item_id(path),
                "category": "dev-cache",
                "path": path,
                "bytes": alloc,
                "reason": "Docker VM disk: %s allocated (%s apparent). Removing it "
                          "erases all Docker images, containers and volumes."
                          % (human(alloc), human(apparent)),
                "confidence": "high",
                "risk": "review",
                "evidence": {"kind": "sparse-vm-disk", "apparent": apparent,
                             "allocated": alloc},
            })
    return items


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(chunk), b""):
                h.update(block)
    except OSError:
        return None
    return h.hexdigest()


DUP_SKIP_DIRS = ("node_modules", ".git", ".venv", "__pycache__")


def scan_duplicates(roots, patterns, min_bytes=1024 * 1024, skipped=None):
    """Byte-identical regular files, largest-first by size, hashed with SHA-256.

    Hard links to the same inode are one file, not duplicates, and a copy that
    still has other hard links would free nothing, so neither is reported.
    iCloud placeholders are skipped because reading them forces a download.
    """
    skipped = skipped if skipped is not None else []
    by_size = {}
    for root in roots:
        root = os.path.expanduser(root)
        if not os.path.isdir(root):
            continue

        def onerror(e):
            skipped.append({"path": getattr(e, "filename", root),
                            "reason": "unreadable: %s" % (e.strerror or e)})

        for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
            dirnames[:] = [d for d in dirnames
                           if d not in DUP_SKIP_DIRS
                           and not is_protected(os.path.join(dirpath, d), patterns)]
            for name in filenames:
                p = os.path.join(dirpath, name)
                if os.path.islink(p) or is_protected(p, patterns):
                    continue
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_size < min_bytes:
                    continue
                if is_dataless(st):
                    continue
                by_size.setdefault(st.st_size, {}).setdefault(
                    (st.st_dev, st.st_ino), (p, st))

    items = []
    for _size, inodes in by_size.items():
        if len(inodes) < 2:
            continue
        by_hash = {}
        for p, st in inodes.values():
            digest = sha256_file(p)
            if digest:
                by_hash.setdefault(digest, []).append((p, st))
        for digest, group in by_hash.items():
            if len(group) < 2:
                continue
            group.sort(key=lambda ps: (ps[0].count(os.sep), ps[0]))
            keeper = group[0][0]
            for dup, st in group[1:]:
                if st.st_nlink > 1:
                    continue
                items.append({
                    "id": item_id(dup),
                    "category": "duplicate",
                    "path": dup,
                    "bytes": allocated(st),
                    "reason": "byte-identical to %s (sha256 %s)" % (keeper, digest[:16]),
                    "confidence": "high",
                    "risk": "caution",
                    "evidence": {"sha256": digest, "keeper": keeper,
                                 "copies": len(group)},
                })
    return items


# --------------------------------------------------------------------------
# filesystem truth
# --------------------------------------------------------------------------

def apfs_info():
    info = {}
    df = run(["df", "-k", "/System/Volumes/Data"])
    lines = [l for l in df.splitlines() if l.strip()]
    if len(lines) >= 2:
        parts = lines[-1].split()
        if len(parts) >= 4:
            try:
                free_b = int(parts[3]) * 1024
                info["free_bytes"] = free_b
                info["free_human"] = human(free_b)
            except ValueError:
                pass

    vol = run(["diskutil", "info", "/System/Volumes/Data"])
    for line in vol.splitlines():
        if "Container Free Space" in line:
            info["container_free_line"] = line.strip()
            try:
                info["container_free_bytes"] = int(line.split("(")[1].split(" ")[0])
            except (IndexError, ValueError):
                pass

    snaps = run(["tmutil", "listlocalsnapshots", "/"])
    info["snapshots"] = [l.strip() for l in snaps.splitlines()
                         if l.strip() and "Snapshots for" not in l]

    tm = run(["tmutil", "destinationinfo"])
    info["time_machine_configured"] = (bool(tm.strip())
                                       and "No destinations configured" not in tm
                                       and "Error" not in tm)
    return info


def explain():
    info = apfs_info()
    t_bytes, t_errs = disk_usage(TRASH)
    info["trash_bytes"] = None if t_errs else t_bytes

    lines = []
    lines.append("Measured")
    lines.append("--------")
    lines.append("free space (df)      : %s" % info.get("free_human", "unknown"))
    if "container_free_bytes" in info:
        lines.append("container free      : %s" % human(info["container_free_bytes"]))
    snaps = info.get("snapshots") or []
    lines.append("local snapshots      : %s" % (
        "none" if not snaps else "%d (%s)" % (len(snaps), ", ".join(snaps))))
    lines.append("time machine         : %s" % (
        "destination configured" if info.get("time_machine_configured")
        else "no destinations"))
    if info["trash_bytes"] is None:
        lines.append("trash                : unknown (grant Full Disk Access to read it)")
    else:
        lines.append("trash                : %s still occupying disk" % human(info["trash_bytes"]))
    lines.append("")
    lines.append("What can make a cleanup free less than it removed")
    lines.append("-------------------------------------------------")
    lines.append("- Items in the Trash still occupy space until the Trash is emptied.")
    lines.append("- APFS clones and hard links share data; removing one copy frees")
    lines.append("  nothing until the last reference is gone.")
    if snaps:
        lines.append("- Local snapshots keep deleted data alive until macOS thins them")
        lines.append("  or they are removed.")
    lines.append("- Sparse files can report a far larger apparent size than the space")
    lines.append("  they occupy. This tool reports allocated bytes.")
    lines.append("- Running apps keep writing during a cleanup, so the net gain can be")
    lines.append("  lower than the bytes removed.")
    lines.append("- Finder's 'available' figure includes purgeable space that macOS can")
    lines.append("  reclaim on demand. This tool does not measure purgeable space.")
    return "\n".join(lines), info


# --------------------------------------------------------------------------
# audit / plan
# --------------------------------------------------------------------------

def audit(roots=None, min_bytes=0, categories=None, include_review=False):
    ensure_dirs()
    patterns = load_protect_patterns()
    index = launchservices_index()
    cats = categories or ["orphans", "devcache", "duplicates"]
    roots = roots if roots else default_roots()

    items, warnings, skipped = [], [], []

    if not index.get("ids"):
        warnings.append("LaunchServices index is empty; orphan detection disabled "
                        "to avoid false positives.")

    if "orphans" in cats and index.get("ids"):
        items.extend(scan_orphans(index, patterns, min_bytes, skipped))
    if "devcache" in cats:
        items.extend(scan_dev_caches(patterns, skipped))
    if "duplicates" in cats:
        items.extend(scan_duplicates(roots, patterns, max(min_bytes, 1024 * 1024),
                                     skipped))

    if skipped:
        warnings.append("%d location(s) could not be fully read, so results may be "
                        "incomplete. Granting Full Disk Access to your terminal "
                        "usually fixes this." % len(skipped))

    if not include_review:
        items = [i for i in items if i["risk"] != "review"]

    items.sort(key=lambda i: -i["bytes"])
    total = sum(i["bytes"] for i in items)

    by_cat = {}
    for i in items:
        b = by_cat.setdefault(i["category"], {"count": 0, "bytes": 0})
        b["count"] += 1
        b["bytes"] += i["bytes"]

    generated = index.get("generated") or time.time()
    return {
        "generated": now_iso(),
        "version": VERSION,
        "launchservices": {
            "apps": len(index.get("paths", [])),
            "bundle_ids": len(index.get("ids", [])),
            "index_age_seconds": max(0, int(time.time() - generated)),
        },
        "duplicate_roots": roots if "duplicates" in cats else [],
        "totals": {"items": len(items), "bytes": total, "human": human(total)},
        "by_category": by_cat,
        "apfs": apfs_info(),
        "warnings": warnings,
        "skipped": skipped,
        "items": items,
    }


def render_audit(result):
    out = []
    out.append("storage-manager audit - %s" % result["generated"])
    out.append("=" * 72)
    ls = result["launchservices"]
    out.append("LaunchServices: %d apps, %d bundle ids (index %ds old)"
               % (ls["apps"], ls["bundle_ids"], ls["index_age_seconds"]))
    if result.get("duplicate_roots"):
        out.append("Duplicate scan roots: %s" % ", ".join(
            r.replace(HOME, "~") for r in result["duplicate_roots"]))
    for w in result.get("warnings", []):
        out.append("WARNING: %s" % w)
    out.append("")
    if not result["items"]:
        out.append("Nothing found by these rules.")
        return "\n".join(out)

    out.append("%-20s %8s %12s" % ("CATEGORY", "ITEMS", "ALLOCATED"))
    out.append("-" * 44)
    for cat, v in sorted(result["by_category"].items(),
                         key=lambda kv: -kv[1]["bytes"]):
        out.append("%-20s %8d %12s" % (cat, v["count"], human(v["bytes"])))
    out.append("-" * 44)
    out.append("%-20s %8d %12s" % ("TOTAL", result["totals"]["items"],
                                   result["totals"]["human"]))
    out.append("Allocated bytes are an upper bound: space is only returned after")
    out.append("the Trash is emptied, and cloned data may free less.")
    out.append("")
    out.append("Top 15 by size")
    out.append("-" * 72)
    for it in result["items"][:15]:
        out.append("%10s  %-18s %-8s %s" % (human(it["bytes"]), it["category"],
                                            it["risk"], it["path"].replace(HOME, "~")))
    out.append("")
    out.append("Run '%s plan' for a reviewable dry run." % PROG)
    return "\n".join(out)


def plan(result, include_review=False):
    ensure_dirs()
    items = [i for i in result["items"]
             if include_review or i["risk"] != "review"]
    total = sum(i["bytes"] for i in items)
    created_ts = int(time.time())
    plan_obj = {
        "created": now_iso(),
        "created_ts": created_ts,
        "version": VERSION,
        "totals": {"items": len(items), "bytes": total, "human": human(total)},
        "items": items,
        "signature": sign_plan(created_ts, items),
    }
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    path = os.path.join(PLAN_DIR, "plan-%s.json" % stamp)
    n = 2
    while os.path.exists(path):
        path = os.path.join(PLAN_DIR, "plan-%s-%d.json" % (stamp, n))
        n += 1
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(plan_obj, f, indent=2)
    plan_obj["plan_path"] = path
    return plan_obj


def render_plan(p):
    out = []
    out.append("storage-manager plan (DRY RUN - nothing moved)")
    out.append("=" * 78)
    out.append("plan file: %s" % p["plan_path"])
    out.append("items: %d    allocated: %s" % (p["totals"]["items"], p["totals"]["human"]))
    out.append("")
    by_cat = {}
    for i in p["items"]:
        by_cat.setdefault(i["category"], []).append(i)
    for cat in sorted(by_cat, key=lambda c: -sum(x["bytes"] for x in by_cat[c])):
        group = by_cat[cat]
        out.append("%s - %d items, %s" % (cat.upper(), len(group),
                                          human(sum(x["bytes"] for x in group))))
        for it in group[:40]:
            out.append("  [%s] %10s %s" % (it["risk"][:4], human(it["bytes"]),
                                           it["path"].replace(HOME, "~")))
            out.append("         reason: %s" % it["reason"])
            out.append("         id: %s  confidence: %s" % (it["id"], it["confidence"]))
        if len(group) > 40:
            out.append("  ... and %d more in this category" % (len(group) - 40))
        out.append("")
    out.append("Nothing was moved. Review the list, then:")
    out.append("  %s apply --plan %s --yes" % (PROG, p["plan_path"]))
    out.append("")
    out.append("Skip individual items with:  --skip <id>[,<id>]")
    return "\n".join(out)


# --------------------------------------------------------------------------
# apply
# --------------------------------------------------------------------------

class CrossVolumeError(OSError):
    pass


def move_to_trash(path):
    """Rename `path` into ~/.Trash. Never copies and never deletes.

    A rename is atomic and cannot lose data. If the item lives on another
    volume a rename is impossible, and the move is refused rather than
    falling back to copy-then-delete.
    """
    base = os.path.basename(path.rstrip("/"))
    root, ext = (base, "") if os.path.isdir(path) and not os.path.islink(path) \
        else os.path.splitext(base)
    dest = os.path.join(TRASH, base)
    n = 2
    while os.path.lexists(dest):
        dest = os.path.join(TRASH, "%s %d%s" % (root, n, ext))
        n += 1
    try:
        os.rename(path, dest)
    except OSError as e:
        if e.errno == errno.EXDEV:
            raise CrossVolumeError(
                e.errno, "item is on a different volume than ~/.Trash")
        raise
    return dest


def ops_log_path():
    return os.path.join(STATE_DIR, "ops-%s.jsonl" % datetime.now().strftime("%Y%m%d"))


def _append_log(entry):
    try:
        with open(ops_log_path(), "a") as f:
            f.write(json.dumps(entry) + "\n")
        return True
    except OSError:
        return False


def check_plan_location(plan_path):
    """Plans are only accepted from the plans folder this tool writes to."""
    real = os.path.realpath(os.path.expanduser(plan_path))
    root = os.path.realpath(PLAN_DIR)
    try:
        inside = os.path.commonpath([real, root]) == root
    except ValueError:
        inside = False
    if not inside:
        return None, "plan must be inside %s" % PLAN_DIR
    return real, None


def reverify(it, get_index):
    """Re-check the evidence behind one planned item against the live system.

    Returns None if the item still qualifies, otherwise the reason it no
    longer does. Plans are a record of what was true when they were written.
    """
    cat = it.get("category")
    ev = it.get("evidence") or {}
    path = it["path"]

    if cat == "orphan-app-data":
        loc, entry = ev.get("location"), ev.get("entry")
        base = ORPHAN_BASES.get(loc)
        if not base or not entry or os.path.join(base, entry) != path:
            return "not a known orphan location"
        index = get_index()
        if not index.get("ids"):
            return "LaunchServices index unavailable; cannot re-verify"
        installed, _conf, why = classify(_orphan_key(entry), index)
        if installed:
            return "an app claims this data now (%s)" % why
        if loc == "LaunchAgents":
            prog = launch_agent_program(path)
            if prog and os.path.exists(prog):
                return "launch agent's program exists"
        return None

    if cat == "dev-cache":
        if path not in known_cache_paths():
            return "not a known cache path"
        if ev.get("kind") == "sparse-vm-disk" and docker_running():
            return "Docker is running; quit Docker Desktop first"
        return None

    if cat == "duplicate":
        keeper, digest = ev.get("keeper"), ev.get("sha256")
        if not keeper or not os.path.isfile(keeper):
            return "the copy it duplicates is gone"
        try:
            a, b = os.stat(path), os.stat(keeper)
        except OSError as e:
            return "cannot stat: %s" % (e.strerror or e)
        if (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino):
            return "same file as the original (hard link); nothing to reclaim"
        if a.st_nlink > 1:
            return "has other hard links; removing it frees nothing"
        if a.st_size != b.st_size:
            return "size differs from the original"
        if sha256_file(path) != digest or sha256_file(keeper) != digest:
            return "content changed since the plan was made"
        return None

    return "unknown category"


def apply_plan(plan_path, yes=False, skip_ids=None, dry=False):
    ensure_dirs()
    skip = set(skip_ids or [])

    real, problem = check_plan_location(plan_path)
    if problem:
        return {"ok": False, "error": problem, "operations": []}
    try:
        with open(real) as f:
            p = json.load(f)
    except (OSError, ValueError) as e:
        return {"ok": False, "error": "cannot read plan: %s" % e, "operations": []}

    items = p.get("items", [])
    created_ts = p.get("created_ts")
    if not isinstance(created_ts, int):
        return {"ok": False, "error": "plan has no creation time", "operations": []}
    expected = sign_plan(created_ts, items)
    if not hmac.compare_digest(str(p.get("signature", "")), expected):
        return {"ok": False, "operations": [],
                "error": "plan signature is invalid: it was not written by this tool "
                         "on this machine, or it was edited. Run 'plan' again."}
    if time.time() - created_ts > PLAN_MAX_AGE:
        return {"ok": False, "operations": [],
                "error": "plan is older than %d days; run 'plan' again"
                         % (PLAN_MAX_AGE // 86400)}

    patterns = load_protect_patterns()
    cache = {}

    def get_index():
        if "index" not in cache:
            cache["index"] = launchservices_index(use_cache=False)
        return cache["index"]

    results, moved, count = [], 0, 0

    for it in items:
        path = it["path"]
        if it["id"] in skip:
            results.append({"path": path, "status": "skipped", "reason": "user skip"})
            continue
        if item_id(path) != it["id"]:
            results.append({"path": path, "status": "refused",
                            "reason": "id mismatch (path changed since plan)"})
            continue
        if is_protected(path, patterns):
            results.append({"path": path, "status": "refused",
                            "reason": "matches a protected pattern"})
            continue
        if not os.path.lexists(path):
            results.append({"path": path, "status": "missing", "reason": "already gone"})
            continue
        why_not = reverify(it, get_index)
        if why_not:
            results.append({"path": path, "status": "refused",
                            "reason": "no longer qualifies: %s" % why_not})
            continue

        real_bytes = disk_bytes(path)
        if dry:
            results.append({"path": path, "status": "would-trash", "bytes": real_bytes,
                            "reason": it["reason"]})
            moved += real_bytes
            continue

        try:
            dest = move_to_trash(path)
        except CrossVolumeError as e:
            results.append({"path": path, "status": "refused",
                            "reason": "%s; not moved (a move would need copy and delete)" % e.strerror})
            continue
        except PermissionError as e:
            results.append({"path": path, "status": "refused",
                            "reason": "permission denied (%s) - macOS/SIP protected" % e})
            continue
        except OSError as e:
            results.append({"path": path, "status": "failed", "reason": str(e)})
            continue

        entry = {"op_id": item_id(path + dest), "ts": now_iso(), "original": path,
                 "trash": dest, "bytes": real_bytes, "category": it["category"],
                 "reason": it["reason"]}
        logged = _append_log(entry)
        res = {"path": path, "status": "trashed", "trash": dest, "bytes": real_bytes,
               "op_id": entry["op_id"], "reason": it["reason"]}
        if not logged:
            res["warning"] = "could not write the operation log; restore by hand from the Trash"
        results.append(res)
        moved += real_bytes
        count += 1

    return {"ok": True, "dry": dry, "moved_bytes": moved, "moved_human": human(moved),
            "count": count, "log": None if dry else ops_log_path(),
            "note": "Items are in the Trash. Disk space is returned only after "
                    "the Trash is emptied.",
            "operations": results}


# --------------------------------------------------------------------------
# restore
# --------------------------------------------------------------------------

def _log_files(log_path=None):
    if log_path:
        return [log_path]
    try:
        return [os.path.join(STATE_DIR, f) for f in sorted(os.listdir(STATE_DIR))
                if f.startswith("ops-") and f.endswith(".jsonl")]
    except OSError:
        return []


def read_ops(log_path=None):
    """Logged moves that have not been restored yet, oldest first."""
    ops, restored = [], set()
    for lg in _log_files(log_path):
        try:
            with open(lg) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(e, dict):
                        continue
                    if "restored" in e:
                        restored.add(e["restored"])
                    elif e.get("op_id"):
                        ops.append(e)
        except OSError:
            continue
    return [e for e in ops if e["op_id"] not in restored]


def restore(log_path=None, op_ids=None, restore_all=False):
    """Move logged items back. Nothing moves unless ids or restore_all is given."""
    ensure_dirs()
    ops = read_ops(log_path)
    want = set(op_ids or [])

    if not want and not restore_all:
        return {"ok": True, "restored": 0, "failed": [], "missing": [], "not_found": [],
                "restorable": [{"op_id": e["op_id"], "original": e.get("original"),
                                "bytes": e.get("bytes", 0), "ts": e.get("ts")}
                               for e in ops if os.path.lexists(e.get("trash", ""))],
                "note": "Nothing was restored. Pass op ids, or all, to choose."}

    selected = ops if not want else [e for e in ops if e["op_id"] in want]
    not_found = sorted(want - {e["op_id"] for e in ops})

    restored, failed, missing = 0, [], []
    for e in selected:
        src, dst = e.get("trash"), e.get("original")
        if not src or not dst:
            continue
        if not os.path.lexists(src):
            missing.append({"op_id": e["op_id"], "path": dst,
                            "reason": "no longer in the Trash (emptied or moved)"})
            continue
        if os.path.lexists(dst):
            failed.append({"op_id": e["op_id"], "path": dst,
                           "reason": "destination exists"})
            continue
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            os.rename(src, dst)
        except OSError as ex:
            failed.append({"op_id": e["op_id"], "path": dst, "reason": str(ex)})
            continue
        restored += 1
        _append_log({"restored": e["op_id"], "ts": now_iso()})
    return {"ok": True, "restored": restored, "failed": failed, "missing": missing,
            "not_found": not_found}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="storage_manager.py",
        description="Evidence-based macOS disk auditor. Nothing is moved to the "
                    "Trash without a reason and a measured byte count.")
    ap.add_argument("--version", action="version", version="storage-manager " + VERSION)
    sub = ap.add_subparsers(dest="cmd")

    def scan_opts(sp):
        sp.add_argument("--json", action="store_true")
        sp.add_argument("--min-size", type=float, default=0,
                        help="ignore items smaller than this many MB")
        sp.add_argument("--category", action="append",
                        choices=["orphans", "devcache", "duplicates"],
                        help="limit the scan (repeatable); default is all three")
        sp.add_argument("--root", action="append", default=[],
                        help="root for duplicate scanning (repeatable); "
                             "default: ~/Projects, ~/Desktop, ~/Documents")
        sp.add_argument("--include-review", action="store_true",
                        help="include items marked 'review' (low confidence or "
                             "potentially destructive)")

    scan_opts(sub.add_parser("audit", help="report orphaned, regenerable and duplicate data"))
    scan_opts(sub.add_parser("plan", help="dry run: signed, reviewable list with reasons"))

    ap_ = sub.add_parser("apply", help="re-verify and move planned items to the Trash")
    ap_.add_argument("--plan", required=True)
    ap_.add_argument("--yes", action="store_true",
                     help="required; without it nothing happens")
    ap_.add_argument("--dry", action="store_true", help="simulate, move nothing")
    ap_.add_argument("--skip", default="", help="comma-separated item ids")
    ap_.add_argument("--json", action="store_true")

    r = sub.add_parser("restore", help="move items back from the Trash using the log")
    r.add_argument("--log")
    r.add_argument("--id", action="append", default=[], help="operation id (repeatable)")
    r.add_argument("--all", action="store_true", help="restore everything still in the Trash")
    r.add_argument("--json", action="store_true")

    e = sub.add_parser("explain", help="why free space differs from bytes removed")
    e.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 1

    if args.cmd in ("audit", "plan"):
        res = audit(roots=args.root or None,
                    min_bytes=int(args.min_size * 1024 * 1024),
                    categories=args.category,
                    include_review=args.include_review)
        if args.cmd == "audit":
            print(json.dumps(res, indent=2) if args.json else render_audit(res))
            return 0
        pl = plan(res, include_review=args.include_review)
        print(json.dumps(pl, indent=2) if args.json else render_plan(pl))
        return 0

    if args.cmd == "apply":
        if not args.yes and not args.dry:
            print("Refusing to apply without --yes. Run 'plan' first, review it, "
                  "then re-run with --yes. Use --dry to simulate without "
                  "confirmation.")
            return 2
        skip = [s.strip() for s in args.skip.split(",") if s.strip()]
        res = apply_plan(args.plan, yes=True, skip_ids=skip, dry=args.dry)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0 if res["ok"] else 1
        if not res["ok"]:
            print("apply failed: %s" % res["error"])
            return 1
        print("storage-manager apply%s" % (" (dry)" if args.dry else ""))
        print("=" * 60)
        for op in res["operations"]:
            status = op["status"]
            shown = op["path"].replace(HOME, "~")
            if status == "trashed":
                print("  trashed  %10s  %s" % (human(op["bytes"]), shown))
            elif status == "would-trash":
                print("  would    %10s  %s" % (human(op.get("bytes", 0)), shown))
            else:
                print("  %-8s            %s  (%s)" % (status, shown, op.get("reason", "")))
        print("")
        label = "would move to Trash" if args.dry else "moved to Trash"
        touched = sum(1 for op in res["operations"]
                      if op["status"] in ("trashed", "would-trash"))
        print("%s: %s   items: %d" % (label, res["moved_human"], touched))
        if not args.dry:
            print("Space is returned only after you empty the Trash.")
            print("log  : %s" % res["log"])
            print("undo : %s restore --all" % PROG)
        return 0

    if args.cmd == "restore":
        res = restore(args.log, args.id, restore_all=args.all)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0
        if "restorable" in res:
            if not res["restorable"]:
                print("Nothing in the Trash to restore.")
                return 0
            print("Restorable items (nothing was restored):")
            for it in res["restorable"]:
                print("  %s  %10s  %s" % (it["op_id"], human(it["bytes"]),
                                         (it["original"] or "").replace(HOME, "~")))
            print("")
            print("Restore one with:  %s restore --id <op_id>" % PROG)
            print("Restore all with:  %s restore --all" % PROG)
            return 0
        print("restored %d item(s)" % res["restored"])
        for m in res["missing"]:
            print("  missing: %s (%s)" % (m["path"], m["reason"]))
        for f in res["failed"]:
            print("  failed: %s (%s)" % (f["path"], f["reason"]))
        for i in res["not_found"]:
            print("  unknown id: %s" % i)
        return 0

    if args.cmd == "explain":
        text, info = explain()
        print(json.dumps(info, indent=2) if args.json else text)
        return 0

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:  # e.g. output piped into `head`
        try:
            sys.stdout.close()
        except Exception:
            pass
        sys.exit(0)
