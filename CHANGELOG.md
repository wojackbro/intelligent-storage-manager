# Changelog

## 1.3.0

- Removed all product-specific handling. The devcache scanner is driven only by
  the generic cache list: no process probe, no container path, no special risk
  case. The tool now behaves identically on a Mac that has never had any
  particular app installed.

## 1.2.0

Merged the hardened core with the fixes from the code review.

- Docker detection probes exact process names (`Docker`, `Docker Desktop`) and
  the specific `com.docker.backend` path, instead of one loose `pgrep -f`
  alternation that could match an unrelated command line and block cleanup.
- `apply --dry` no longer demands `--yes`; a dry run moves nothing and prints
  "would move to Trash".
- Tests cover the Docker probes and the CLI confirmation behaviour.

## 1.1.0

Safety
- `apply` accepts only plans this tool signed, from `~/Library/Logs/StorageManager/plans`, less than 7 days old.
- `apply` re-verifies every item against the live system: orphans against a fresh LaunchServices read, caches against the known-cache list (Docker's VM disk is refused while Docker runs), duplicates by re-hashing.
- Items are moved with a plain rename into `~/.Trash`. Cross-volume items are refused instead of being copied. The codebase no longer has any copy or delete call.
- The LaunchServices cache for `audit` and `plan` dropped from 12 hours to 10 minutes; `apply` never uses it.
- A launch agent whose program still exists is no longer reported as an orphan. Orphaned `Preferences` plists are never in a default plan.
- Fixed a missing final flush that dropped the last LaunchServices record.
- The default protect list is now generic and anchored to your home folder (credentials, Mail, Messages, iCloud, media libraries) instead of substring patterns matching anywhere in a path. `protect.txt` accepts `~` and plain paths.
- MCP: `storage_restore` lists by default and needs `op_ids` or `all: true` to move anything. Notifications no longer receive error replies. Tools carry read-only and destructive hints.

Accuracy
- Output says "moved to Trash" and reminds you that space returns when the Trash is emptied. JSON keys `freed_bytes` and `freed_human` are now `moved_bytes` and `moved_human`.
- Hard links are counted once and never reported as duplicates. iCloud placeholders are skipped.
- Unreadable locations are reported under `skipped` instead of silently counting as 0 bytes.
- Docker's VM disk is one item instead of two overlapping ones.
- `explain` reports only what it measures (including Trash size); the misleading "no space withheld" verdict is gone, and a silent `tmutil` no longer reads as "Time Machine configured".
- Duplicates are now `caution`, HuggingFace caches are `caution`.
- `restore` records restored items, so repeated runs stay quiet, and reports items that left the Trash.

Housekeeping
- Removed machine-specific patterns, example numbers and paths from the code and docs.
- Command hints print a command that actually exists.
- Added a unit test suite and this changelog.

## 1.0.0

Initial release.
