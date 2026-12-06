#!/usr/bin/env python3
"""
storage-manager - evidence-based macOS disk auditor.

    audit    report what is large, orphaned, duplicated, or regenerable
    plan     dry-run; a reviewable list with exact bytes and a reason per item
    apply    move planned items to the Trash and log every path
    restore  move items back, by batch or by operation id
    explain  why free space differs from the bytes you removed

Everything is stdlib-only. No network, no telemetry, no sudo.

Nothing is deleted. Items move to ~/.Trash, so a cleanup only reclaims space
once the Trash is emptied. The tool says "moved", never "freed".
"""

from __future__ import annotations

import argparse
import fnmatch
import glob
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import time
from datetime import datetime

VERSION = "1.1.0"

HOME = os.path.expanduser("~")
STATE_DIR = os.path.join(HOME, "Library", "Logs", "StorageManager")
CACHE_DIR = os.path.join(HOME, "Library", "Caches", "StorageManager")
PLAN_DIR = os.path.join(STATE_DIR, "plans")
TRASH = os.path.join(HOME, ".Trash")
LSR = ("/System/Library/Frameworks/CoreServices.framework/Frameworks/"
       "LaunchServices.framework/Support/lsregister")

# An installed app looks orphaned until the registry catches up. Short enough
# that installing something and running a plan in the same session is safe,
# long enough that repeated scans stay fast.
LS_CACHE_TTL = 15 * 60

CLI_HINT = "python3 storage_manager.py"

RISK_LEVELS = ("safe", "caution", "review")


def risk_allowed(risk, include_caution=False, include_review=False):
    if risk == "review":
        return include_review
    if risk == "caution":
        return include_caution or include_review
    return True


# Paths that are never touched, whatever else says. fnmatch, case-insensitive.
# Deliberately generic: no usernames, no product titles, no machine-specific
# paths. Single-word substring patterns are avoided on purpose, because one
# also matches unrelated folders and silently disables cleanup for them.
# Add your own in ~/.config/storage-manager/protect.txt.
DEFAULT_PROTECT = [
    "*/Steam/steamapps/*",
    "*/Library/Application Support/Steam/*",
    "*/.wine/*",
    "*/Library/Logs/StorageManager/*",
    "*/Library/Caches/StorageManager/*",
]

APPLE_SKIP = ("com.apple.", "group.")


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


def new_batch_id():
    return datetime.now().strftime("%Y%m%d-%H%M%S") + "-%04d" % (int(time.time() * 1000) % 10000)


def disk_bytes(path, unreachable=None):
    """Physical bytes (st_blocks), counting each inode once.

    A sparse VM disk can report a far larger apparent size than it occupies.
    Reporting the apparent size would be a lie about what emptying the Trash
    returns. Hardlinks are counted once for the same reason: two paths that
    share an inode free nothing when one of them is removed.
    """
    seen = set()

    def one(p):
        try:
            st = os.lstat(p)
        except OSError:
            if unreachable is not None:
                unreachable.append(p)
            return 0
        if getattr(st, "st_nlink", 1) > 1:
            key = (st.st_dev, getattr(st, "st_ino", 0))
            if key in seen:
                return 0
            seen.add(key)
        return getattr(st, "st_blocks", 0) * 512 or st.st_size

    try:
        st = os.lstat(path)
    except OSError:
        if unreachable is not None:
            unreachable.append(path)
        return 0

    if not os.path.isdir(path) or os.path.islink(path):
        return one(path)

    def onerror(e):
        if unreachable is not None:
            unreachable.append(getattr(e, "filename", None) or path)

    total = 0
    for dirpath, dirnames, filenames in os.walk(path, onerror=onerror):
        for name in filenames:
            total += one(os.path.join(dirpath, name))
    return total


def load_protect_patterns(extra=None):
    pats = list(DEFAULT_PROTECT)
    cfg = os.path.join(HOME, ".config", "storage-manager", "protect.txt")
    if os.path.isfile(cfg):
        try:
            with open(cfg, "r", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        pats.append(line)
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


def drop_nested(items):
    """Remove any item whose path sits inside another item in the same list.

    Docker.raw lives inside the vms folder, so listing both double-counts the
    same bytes and lets one apply touch the other's parent.
    """
    items = sorted(items, key=lambda i: len(i["path"]))
    kept = []
    for it in items:
        p = it["path"].rstrip(os.sep)
        if any(p == k or p.startswith(k + os.sep) for k in kept):
            continue
        kept.append(p)
        it["_keep"] = True
    return [i for i in items if i.pop("_keep", False)]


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
            age = time.time() - data.get("generated", 0)
            if age < LS_CACHE_TTL:
                data["from_cache"] = True
                data["age_seconds"] = int(age)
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

    # A dump that produced nothing must not be cached as "nothing installed",
    # or every app on the machine would look orphaned.
    if not dump.strip() or not paths:
        return {"ids": [], "names": [], "paths": [],
                "generated": time.time(), "from_cache": False, "age_seconds": 0,
                "error": "launchservices dump empty"}

    data = {"ids": sorted(ids), "names": sorted(names), "paths": sorted(paths),
            "generated": time.time(), "version": VERSION,
            "from_cache": False, "age_seconds": 0}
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


def scan_orphans(index, patterns, min_bytes=0, unreachable=None):
    items = []
    for label, base, kind in ORPHAN_TARGETS:
        if not os.path.isdir(base):
            continue
        try:
            entries = sorted(os.listdir(base))
        except OSError:
            if unreachable is not None:
                unreachable.append(base)
            continue
        for entry in entries:
            if entry == ".DS_Store" or entry.startswith("."):
                continue
            if kind == "plist" and not entry.endswith(".plist"):
                continue
            key = entry[:-6] if entry.endswith(".plist") else entry
            if key.lower().startswith(APPLE_SKIP):
                continue
            path = os.path.join(base, entry)
            installed, confidence, evidence = classify(key, index)
            if installed:
                continue
            size = disk_bytes(path, unreachable)
            if size < min_bytes:
                continue
            if is_protected(path, patterns):
                continue
            items.append({
                "id": item_id(path),
                "category": "orphan-app-data",
                "path": path,
                "bytes": size,
                "reason": "%s data for an app LaunchServices does not know: %s"
                          % (label, evidence),
                "confidence": confidence,
                "risk": "safe" if confidence == "high" else "review",
                "evidence": {"location": label, "entry": entry, "detail": evidence},
            })
    return items


DEV_CACHES = [
    ("~/.npm/_cacache", "npm package cache", "safe"),
    ("~/.bun/install/cache", "bun package cache", "safe"),
    ("~/.cache/uv", "uv package cache", "safe"),
    ("~/.cache/pip", "pip wheel cache", "safe"),
    ("~/.cache/torch", "PyTorch hub cache", "safe"),
    ("~/Library/Caches/ms-playwright", "Playwright browser binaries", "safe"),
    ("~/Library/pnpm/store", "pnpm content store", "safe"),
    ("~/Library/Developer/Xcode/DerivedData", "Xcode build output", "safe"),
    ("~/Library/Developer/Xcode/iOS DeviceSupport", "Xcode device symbols", "caution"),
    # Re-downloading a model can take an hour or more on a slow connection.
    ("~/.cache/huggingface", "HuggingFace model cache (re-download can be slow)", "caution"),
    ("~/Library/Application Support/Claude*/vm_bundles", "Claude sandbox VM images", "caution"),
]

DOCKER_VMS = "~/Library/Containers/com.docker.docker/Data/vms"

PROJECT_JUNK = ("node_modules", ".venv", "__pycache__", ".pytest_cache",
                ".mypy_cache", "target/debug", "target/release")


def docker_running():
    try:
        p = subprocess.run(["pgrep", "-x", "Docker"], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL)
        return p.returncode == 0
    except Exception:
        return False


def scan_dev_caches(patterns, unreachable=None):
    items = []
    for tpl, why, risk in DEV_CACHES:
        for path in sorted(glob.glob(os.path.expanduser(tpl))):
            if not os.path.exists(path):
                continue
            if is_protected(path, patterns):
                continue
            size = disk_bytes(path, unreachable)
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

    # Docker's disk image is sparse and only reclaimable while Docker is
    # stopped, so it is review-only and listed once, not as folder plus file.
    vms = os.path.expanduser(DOCKER_VMS)
    if os.path.exists(vms) and not is_protected(vms, patterns):
        alloc = disk_bytes(vms, unreachable)
        raw = os.path.join(os.path.expanduser(DOCKER_VMS), "0", "data", "Docker.raw")
        try:
            apparent = os.path.getsize(raw)
        except OSError:
            apparent = alloc
        items.append({
            "id": item_id(vms),
            "category": "dev-cache",
            "path": vms,
            "bytes": alloc,
            "reason": "Docker VM disk: %s allocated (%s apparent); only reclaimable "
                      "if the Docker data is disposable and Docker is quit"
                      % (human(alloc), human(apparent)),
            "confidence": "high",
            "risk": "review",
            "evidence": {"kind": "sparse-vm-disk", "apparent": apparent,
                         "allocated": alloc},
        })

    return drop_nested(items)


def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(chunk), b""):
                h.update(block)
    except OSError:
        return None
    return h.hexdigest()


def scan_duplicates(roots, patterns, min_bytes=1024 * 1024, unreachable=None):
    by_size = {}
    for root in roots:
        root = os.path.expanduser(root)
        if not os.path.isdir(root):
            continue

        def onerror(e, _root=root):
            if unreachable is not None:
                unreachable.append(getattr(e, "filename", None) or _root)

        for dirpath, dirnames, filenames in os.walk(root, onerror=onerror):
            dirnames[:] = [d for d in dirnames
                           if d not in ("node_modules", ".git", ".venv", "__pycache__")]
            for name in filenames:
                p = os.path.join(dirpath, name)
                if os.path.islink(p) or is_protected(p, patterns):
                    continue
                try:
                    st = os.stat(p)
                except OSError:
                    if unreachable is not None:
                        unreachable.append(p)
                    continue
                if st.st_size < min_bytes:
                    continue
                by_size.setdefault(st.st_size, []).append((p, st))

    items = []
    for size, entries in by_size.items():
        if len(entries) < 2:
            continue
        by_inode = {}
        for p, st in entries:
            by_inode.setdefault((st.st_dev, st.st_ino), []).append(p)
        # Two paths on one inode are hardlinks to one file, not duplicates:
        # moving one to the Trash returns zero bytes.
        if len(by_inode) < 2:
            continue
        by_hash = {}
        for p, st in entries:
            digest = sha256_file(p)
            if digest:
                by_hash.setdefault(digest, []).append((p, st))
        for digest, group in by_hash.items():
            inodes = {(st.st_dev, st.st_ino) for _p, st in group}
            if len(inodes) < 2:
                continue
            group.sort(key=lambda x: (x[0].count(os.sep), x[0]))
            keeper = group[0][0]
            seen_inode = {(group[0][1].st_dev, group[0][1].st_ino)}
            for dup, st in group[1:]:
                key = (st.st_dev, st.st_ino)
                if key in seen_inode:
                    continue
                seen_inode.add(key)
                items.append({
                    "id": item_id(dup),
                    "category": "duplicate",
                    "path": dup,
                    "bytes": disk_bytes(dup, unreachable),
                    "reason": "byte-identical to %s (sha256 %s)" % (keeper, digest[:16]),
                    "confidence": "high",
                    "risk": "safe",
                    "evidence": {"sha256": digest, "keeper": keeper,
                                 "copies": len(group)},
                })
    return items


# --------------------------------------------------------------------------
# APFS / filesystem truth
# --------------------------------------------------------------------------

def apfs_info():
    info = {}
    df = run(["df", "-k", "/System/Volumes/Data"])
    lines = [l for l in df.splitlines() if l.strip()]
    if len(lines) >= 2:
        parts = lines[-1].split()
        if len(parts) >= 4:
            free_b = int(parts[3]) * 1024
            info["free_bytes"] = free_b
            info["free_human"] = human(free_b)

    vol = run(["diskutil", "info", "/System/Volumes/Data"])
    for line in vol.splitlines():
        if "Container Free Space" in line:
            info["container_free_line"] = line.strip()
            try:
                info["container_free_bytes"] = int(
                    line.split("(")[1].split(" ")[0])
            except (IndexError, ValueError):
                pass

    snaps = run(["tmutil", "listlocalsnapshots", "/"])
    info["snapshots"] = [l.strip() for l in snaps.splitlines()
                         if l.strip() and "Snapshots for" not in l]

    tm = run(["tmutil", "destinationinfo"])
    info["time_machine_configured"] = "No destinations configured" not in tm \
        and "Error" not in tm

    if "free_bytes" in info and "container_free_bytes" in info:
        delta = abs(info["free_bytes"] - info["container_free_bytes"])
        info["free_space_matches_container"] = delta < (64 * 1024 * 1024)
        info["withheld_bytes"] = max(
            0, info["container_free_bytes"] - info["free_bytes"])
    return info


def explain():
    info = apfs_info()
    lines = []
    lines.append("Filesystem truth")
    lines.append("================")
    lines.append("free space           : %s" % info.get("free_human", "unknown"))
    if "container_free_bytes" in info:
        lines.append("container free       : %s" % human(info["container_free_bytes"]))
    lines.append("apfs snapshots       : %s" % (
        "none" if not info.get("snapshots") else ", ".join(info["snapshots"])))
    lines.append("time machine         : %s" % (
        "configured" if info.get("time_machine_configured") else "no destinations"))
    if info.get("free_space_matches_container"):
        lines.append("verdict              : no space withheld (df == container free)")
    elif info.get("withheld_bytes"):
        lines.append("verdict              : %s not yet reclaimed"
                     % human(info["withheld_bytes"]))
    lines.append("")
    lines.append("What this can and cannot tell you")
    lines.append("---------------------------------")
    lines.append("- It reports free space, container free space, snapshot names and")
    lines.append("  whether Time Machine has a destination.")
    lines.append("- It does not measure how many bytes a snapshot holds, and it does")
    lines.append("  not measure purgeable space. macOS exposes neither number through")
    lines.append("  a command-line tool this code can call, so it does not guess.")
    lines.append("")
    lines.append("Why a deletion can free less than expected")
    lines.append("------------------------------------------")
    lines.append("- Emptying the Trash is what frees space. Moving items there frees")
    lines.append("  nothing yet.")
    lines.append("- APFS clones share blocks; deleting one copy frees nothing until")
    lines.append("  the last reference is gone.")
    lines.append("- Sparse files can report a far larger apparent size than they")
    lines.append("  occupy; this tool reports allocated bytes, so its numbers match")
    lines.append("  what the disk gives back.")
    lines.append("- Running apps keep writing during a cleanup, so net gain can be")
    lines.append("  lower than bytes removed.")
    return "\n".join(lines), info


# --------------------------------------------------------------------------
# audit / plan / apply
# --------------------------------------------------------------------------

def audit(roots=None, min_bytes=0, categories=None, include_review=False,
          include_caution=False):
    ensure_dirs()
    patterns = load_protect_patterns()
    index = launchservices_index()
    cats = categories or ["orphans", "devcache", "duplicates"]
    unreachable = []

    items = []
    warnings = []

    if not index.get("ids"):
        warnings.append("LaunchServices index is empty; orphan detection disabled "
                        "to avoid false positives.")

    if "orphans" in cats and index.get("ids"):
        items.extend(scan_orphans(index, patterns, min_bytes, unreachable))
    if "devcache" in cats:
        items.extend(scan_dev_caches(patterns, unreachable))
    if "duplicates" in cats and roots:
        items.extend(scan_duplicates(roots, patterns,
                                     max(min_bytes, 1024 * 1024), unreachable))

    items = [i for i in items
             if risk_allowed(i["risk"], include_caution, include_review)]

    items.sort(key=lambda i: -i["bytes"])
    total = sum(i["bytes"] for i in items)

    by_cat = {}
    for i in items:
        b = by_cat.setdefault(i["category"], {"count": 0, "bytes": 0})
        b["count"] += 1
        b["bytes"] += i["bytes"]

    skipped = {
        "count": len(unreachable),
        "sample": [p.replace(HOME, "~") for p in unreachable[:10]],
    }
    if unreachable:
        warnings.append("%d path(s) could not be read; sizes for those items may "
                        "be understated. Raise permissions or ignore." % len(unreachable))

    return {
        "generated": now_iso(),
        "version": VERSION,
        "launchservices": {
            "apps": len(index.get("paths", [])),
            "bundle_ids": len(index.get("ids", [])),
            "from_cache": bool(index.get("from_cache")),
            "age_seconds": int(index.get("age_seconds", 0) or 0),
        },
        "duplicate_roots": [r.replace(HOME, "~") for r in (roots or [])],
        "totals": {"items": len(items), "bytes": total, "human": human(total)},
        "by_category": by_cat,
        "apfs": apfs_info(),
        "unreadable": skipped,
        "warnings": warnings,
        "items": items,
    }


def render_audit(result):
    out = []
    out.append("storage-manager audit - %s" % result["generated"])
    out.append("=" * 72)
    ls = result["launchservices"]
    age = ls.get("age_seconds", 0)
    out.append("LaunchServices: %d apps, %d bundle ids%s"
               % (ls["apps"], ls["bundle_ids"],
                  " (cached %dm ago)" % (age // 60) if ls.get("from_cache") else ""))
    if result.get("duplicate_roots"):
        out.append("duplicate scan: %s" % ", ".join(result["duplicate_roots"]))
    for w in result.get("warnings", []):
        out.append("WARNING: %s" % w)
    unreadable = result.get("unreadable") or {}
    if unreadable.get("count"):
        out.append("unreadable    : %d path(s), listed in the JSON output"
                   % unreadable["count"])
    out.append("")
    if not result["items"]:
        out.append("Nothing found. The disk is clean by these rules.")
        return "\n".join(out)

    out.append("%-20s %8s %14s" % ("CATEGORY", "ITEMS", "CANDIDATE SIZE"))
    out.append("-" * 46)
    for cat, v in sorted(result["by_category"].items(),
                         key=lambda kv: -kv[1]["bytes"]):
        out.append("%-20s %8d %14s" % (cat, v["count"], human(v["bytes"])))
    out.append("-" * 46)
    out.append("%-20s %8d %14s" % ("TOTAL", result["totals"]["items"],
                                   result["totals"]["human"]))
    out.append("")
    out.append("Top 15 by size")
    out.append("-" * 72)
    for it in result["items"][:15]:
        out.append("%10s  %-18s %-8s %s" % (human(it["bytes"]), it["category"],
                                            it["risk"], it["path"].replace(HOME, "~")))
    out.append("")
    out.append("These are candidates, not guaranteed reclaim. Hardlinked and sparse")
    out.append("data is counted once, and space returns only when the Trash is empty.")
    out.append("Run '%s plan' for a reviewable dry run." % CLI_HINT)
    return "\n".join(out)


def plan(result, include_review=False, include_caution=False):
    ensure_dirs()
    items = [i for i in result["items"]
             if risk_allowed(i.get("risk", "safe"), include_caution, include_review)]
    enriched = []
    for it in items:
        copy = dict(it)
        try:
            st = os.stat(copy["path"])
            copy["mtime"] = int(st.st_mtime)
        except OSError:
            copy["mtime"] = 0
        copy["planned_bytes"] = copy["bytes"]
        enriched.append(copy)
    items = enriched

    total = sum(i["bytes"] for i in items)
    plan_obj = {
        "created": now_iso(),
        "version": VERSION,
        "plan_id": item_id(now_iso() + "-" + new_batch_id()),
        "totals": {"items": len(items), "bytes": total, "human": human(total)},
        "items": items,
    }
    path = os.path.join(PLAN_DIR, "plan-%s.json"
                        % datetime.now().strftime("%Y%m%d-%H%M%S"))
    with open(path, "w") as f:
        json.dump(plan_obj, f, indent=2)
    plan_obj["plan_path"] = path
    return plan_obj


def render_plan(p):
    out = []
    out.append("storage-manager plan (DRY RUN - nothing deleted)")
    out.append("=" * 78)
    out.append("plan file: %s" % p["plan_path"])
    out.append("items: %d    candidate size: %s" % (p["totals"]["items"],
                                                    p["totals"]["human"]))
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
    out.append("Risk levels: safe = default, caution = needs --include-caution,")
    out.append("review = needs --include-review (Docker image, low-confidence names).")
    out.append("")
    out.append("Nothing was deleted. To proceed:")
    out.append("  %s apply --plan %s --yes" % (CLI_HINT, p["plan_path"]))
    out.append("")
    out.append("Skip individual items with:  --skip <id>[,<id>]")
    out.append("Space is reclaimed only when the Trash is emptied.")
    return "\n".join(out)


def move_to_trash(path):
    base = os.path.basename(path.rstrip("/"))
    dest = os.path.join(TRASH, base)
    i = 2
    while os.path.exists(dest):
        dest = os.path.join(TRASH, "%s %d" % (base, i))
        i += 1
    shutil.move(path, dest)
    return dest


def ops_log_path():
    return os.path.join(STATE_DIR, "ops-%s.jsonl" % datetime.now().strftime("%Y%m%d"))


def plan_dir_real():
    return os.path.realpath(PLAN_DIR)


def plan_is_bound(plan_path):
    """A plan is only accepted from this tool's own plan directory.

    The item ids are checksums of paths, not signatures, so a plan written by
    hand would otherwise be honoured. This check narrows that to "someone who
    can write into the plan folder", and every item is verified again below.
    """
    try:
        target = os.path.realpath(plan_path)
        base = plan_dir_real()
        return os.path.commonpath([target, base]) == base
    except (OSError, ValueError):
        return False


def apply_plan(plan_path, yes=False, skip_ids=None, dry=False,
               include_caution=False, include_review=False):
    ensure_dirs()
    skip = set(skip_ids or [])

    if not plan_is_bound(plan_path):
        return {"ok": False,
                "error": "plan must be a file inside %s, not %s"
                         % (PLAN_DIR.replace(HOME, "~"),
                            str(plan_path).replace(HOME, "~")),
                "operations": []}

    try:
        with open(plan_path) as f:
            p = json.load(f)
    except (OSError, ValueError) as e:
        return {"ok": False, "error": "cannot read plan: %s" % e, "operations": []}

    items = p.get("items", [])
    want_fresh = any(i.get("category") == "orphan-app-data" for i in items)
    fresh = launchservices_index(use_cache=False) if want_fresh else None
    if fresh is not None and not fresh.get("ids"):
        return {"ok": False,
                "error": "could not re-check LaunchServices before applying; "
                         "refusing to move orphan candidates",
                "operations": []}

    patterns = load_protect_patterns()
    results, log_lines = [], []
    moved = 0
    batch = new_batch_id()
    docker_is_running = None

    for it in items:
        path = it["path"]
        rel = path.replace(HOME, "~")

        if it["id"] in skip:
            results.append({"path": path, "status": "skipped", "reason": "user skip"})
            continue
        if not risk_allowed(it.get("risk", "safe"), include_caution, include_review):
            results.append({"path": path, "status": "refused",
                            "reason": "risk level '%s' not enabled for this apply"
                                      % it.get("risk")})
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

        try:
            st = os.stat(path)
        except OSError as e:
            results.append({"path": path, "status": "refused", "reason": str(e)})
            continue

        recorded_m = it.get("mtime") or 0
        if recorded_m and int(st.st_mtime) != int(recorded_m):
            results.append({"path": path, "status": "changed",
                            "reason": "modified since the plan was written; re-run plan"})
            continue
        planned = it.get("planned_bytes")
        if planned is not None and not os.path.isdir(path):
            if int(st.st_size) != int(planned):
                results.append({"path": path, "status": "changed",
                                "reason": "size differs from the plan; re-run plan"})
                continue

        if it.get("category") == "orphan-app-data" and fresh is not None:
            entry = (it.get("evidence") or {}).get("entry") or os.path.basename(path)
            key = entry[:-6] if entry.endswith(".plist") else entry
            installed, _c, evidence = classify(key, fresh)
            if installed:
                results.append({"path": path, "status": "refused",
                                "reason": "an app now claims this data (%s)" % evidence})
                continue

        if "com.docker.docker" in path:
            if docker_is_running is None:
                docker_is_running = docker_running()
            if docker_is_running:
                results.append({"path": path, "status": "refused",
                                "reason": "Docker is running; quit it first"})
                continue

        try:
            if os.stat(path).st_dev != os.stat(TRASH).st_dev:
                results.append({"path": path, "status": "refused",
                                "reason": "on another volume; Trashing it would copy "
                                          "it to this disk"})
                continue
        except OSError:
            pass

        real = disk_bytes(path)
        if dry:
            results.append({"path": path, "status": "would-trash", "bytes": real,
                            "reason": it["reason"]})
            moved += real
            continue

        try:
            dest = move_to_trash(path)
        except PermissionError as e:
            results.append({"path": path, "status": "refused",
                            "reason": "permission denied (%s) - macOS/SIP protected" % e})
            continue
        except OSError as e:
            results.append({"path": path, "status": "failed", "reason": str(e)})
            continue

        entry = {"op_id": item_id(path + dest), "batch": batch, "ts": now_iso(),
                 "original": path, "trash": dest, "bytes": real,
                 "category": it["category"], "reason": it["reason"]}
        log_lines.append(entry)
        results.append({"path": path, "status": "trashed", "trash": dest,
                        "bytes": real, "reason": it["reason"]})
        moved += real

    if log_lines and not dry:
        try:
            with open(ops_log_path(), "a") as f:
                for e in log_lines:
                    f.write(json.dumps(e) + "\n")
        except OSError:
            pass

    return {
        "ok": True,
        "dry": dry,
        "batch": batch,
        "moved_bytes": moved,
        "moved_human": human(moved),
        "count": len(log_lines),
        "log": None if dry else ops_log_path(),
        "note": ("Dry run: nothing was moved." if dry else
                 "Moved to the Trash. This space is reclaimed when the Trash is "
                 "emptied."),
        "operations": results,
    }


def read_ops(log_path=None):
    logs = []
    if log_path:
        logs = [log_path]
    else:
        try:
            logs = [os.path.join(STATE_DIR, f) for f in sorted(os.listdir(STATE_DIR))
                    if f.startswith("ops-") and f.endswith(".jsonl")]
        except OSError:
            logs = []
    entries = []
    for lg in logs:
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
                    e["_log"] = lg
                    entries.append(e)
        except OSError:
            continue
    return entries, logs


def restore(log_path=None, op_ids=None, all_batches=False):
    ensure_dirs()
    entries, logs = read_ops(log_path)
    want = set(op_ids or [])

    if want:
        chosen = [e for e in entries if e.get("op_id") in want]
        label = "selected operations"
    elif all_batches or not entries:
        chosen = entries
        label = "every logged batch"
    else:
        last_batch = entries[-1].get("batch")
        if last_batch:
            chosen = [e for e in entries if e.get("batch") == last_batch]
            label = "batch %s" % last_batch
        else:
            last_log = entries[-1].get("_log")
            chosen = [e for e in entries if e.get("_log") == last_log]
            label = "last log file"

    restored = 0
    failed = []
    for e in reversed(chosen):
        src, dst = e.get("trash"), e.get("original")
        if not src or not dst or not os.path.lexists(src):
            continue
        if os.path.lexists(dst):
            failed.append({"path": dst, "reason": "destination exists"})
            continue
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.move(src, dst)
            restored += 1
        except OSError as ex:
            failed.append({"path": dst, "reason": str(ex)})
    return {"ok": True, "restored": restored, "failed": failed,
            "logs": logs, "scope": label}


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="storage-manager",
        description="Evidence-based macOS disk auditor. Items move to the Trash; "
                    "space is reclaimed when the Trash is emptied.")
    ap.add_argument("--version", action="version", version="storage-manager " + VERSION)
    sub = ap.add_subparsers(dest="cmd")

    a = sub.add_parser("audit", help="report orphaned, regenerable and duplicate data")
    a.add_argument("--json", action="store_true")
    a.add_argument("--min-size", type=float, default=0,
                   help="ignore items smaller than this many MB")
    a.add_argument("--category", action="append",
                   choices=["orphans", "devcache", "duplicates"])
    a.add_argument("--root", action="append", default=[],
                   help="root for duplicate scanning (repeatable); defaults to "
                        "~/Projects, ~/Desktop and ~/Documents")
    a.add_argument("--include-caution", action="store_true",
                   help="include caution items (slow to regenerate)")
    a.add_argument("--include-review", action="store_true",
                   help="include review items (Docker image, low-confidence names)")

    p = sub.add_parser("plan", help="dry run: reviewable list with reasons")
    p.add_argument("--json", action="store_true")
    p.add_argument("--min-size", type=float, default=0)
    p.add_argument("--category", action="append",
                   choices=["orphans", "devcache", "duplicates"])
    p.add_argument("--root", action="append", default=[])
    p.add_argument("--include-caution", action="store_true")
    p.add_argument("--include-review", action="store_true")

    ap_ = sub.add_parser("apply", help="move planned items to the Trash")
    ap_.add_argument("--plan", required=True)
    ap_.add_argument("--yes", action="store_true",
                     help="required; without it this is a dry run")
    ap_.add_argument("--dry", action="store_true")
    ap_.add_argument("--skip", default="", help="comma-separated item ids")
    ap_.add_argument("--include-caution", action="store_true")
    ap_.add_argument("--include-review", action="store_true")
    ap_.add_argument("--json", action="store_true")

    r = sub.add_parser("restore", help="move items back from the Trash using the log")
    r.add_argument("--log")
    r.add_argument("--id", action="append", default=[])
    r.add_argument("--all", action="store_true",
                   help="restore every logged batch, not just the last one")
    r.add_argument("--json", action="store_true")

    e = sub.add_parser("explain", help="why free space differs from bytes deleted")
    e.add_argument("--json", action="store_true")

    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 1

    if args.cmd in ("audit", "plan"):
        roots = args.root or [os.path.join(HOME, "Projects"),
                              os.path.join(HOME, "Desktop"),
                              os.path.join(HOME, "Documents")]
        res = audit(roots=roots, min_bytes=int(args.min_size * 1024 * 1024),
                    categories=args.category,
                    include_review=args.include_review,
                    include_caution=args.include_caution)
        if args.cmd == "audit":
            print(json.dumps(res, indent=2) if args.json else render_audit(res))
            return 0
        pl = plan(res, include_review=args.include_review,
                  include_caution=args.include_caution)
        print(json.dumps(pl, indent=2) if args.json else render_plan(pl))
        return 0

    if args.cmd == "apply":
        if not args.yes and not args.dry:
            print("Refusing to apply without --yes. Run '%s plan', review it, "
                  "then re-run with --yes." % CLI_HINT)
            return 2
        skip = [s.strip() for s in args.skip.split(",") if s.strip()]
        res = apply_plan(args.plan, yes=True, skip_ids=skip, dry=args.dry,
                         include_caution=args.include_caution,
                         include_review=args.include_review)
        if args.json:
            print(json.dumps(res, indent=2))
        elif not res.get("ok"):
            print("refused: %s" % res.get("error"))
            return 1
        else:
            print("storage-manager apply%s" % (" (dry)" if args.dry else ""))
            print("=" * 60)
            for op in res["operations"]:
                status = op["status"]
                if status == "trashed":
                    print("  trashed  %10s  %s" % (human(op["bytes"]),
                                                   op["path"].replace(HOME, "~")))
                elif status == "would-trash":
                    print("  would    %10s  %s" % (human(op.get("bytes", 0)),
                                                   op["path"].replace(HOME, "~")))
                else:
                    print("  %-8s            %s  (%s)" % (status,
                                                          op["path"].replace(HOME, "~"),
                                                          op.get("reason", "")))
            print("")
            touched = sum(1 for op in res["operations"]
                          if op["status"] in ("trashed", "would-trash"))
            if args.dry:
                print("would move to Trash: %s   items: %d"
                      % (res["moved_human"], touched))
                print("Dry run: nothing was moved.")
            else:
                print("moved to Trash: %s   items: %d"
                      % (res["moved_human"], touched))
                print("Space returns when you empty the Trash.")
            if res.get("log"):
                print("log  : %s" % res["log"])
                print("undo : %s restore" % CLI_HINT)
        return 0

    if args.cmd == "restore":
        res = restore(args.log, args.id, all_batches=args.all)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print("restored %d item(s) from %s" % (res["restored"], res["scope"]))
            for f in res["failed"]:
                print("  failed: %s (%s)" % (f["path"], f["reason"]))
        return 0

    if args.cmd == "explain":
        text, info = explain()
        print(json.dumps(info, indent=2) if args.json else text)
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())
