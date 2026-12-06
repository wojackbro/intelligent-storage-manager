# Intelligent Storage Manager

A command-line disk auditor for macOS that explains why each item is safe to remove.

Most disk cleaners answer "what can I delete?" This one answers a different question: **what is safe to delete, and how do you know?** Every candidate comes with its size, a reason, a confidence level and a risk level. Nothing is moved without a reviewed plan, every item is re-checked against the live system at the moment it is moved, and nothing is permanently deleted: items are renamed into the Trash and every operation is logged.

## Commands

| Command   | What it does                                                                                  |
| --------- | --------------------------------------------------------------------------------------------- |
| `audit`   | Scan for orphaned, duplicated and regenerable data. Does not modify your files               |
| `plan`    | Dry run: writes a signed plan listing every item with its size and a reason                  |
| `apply`   | Re-verifies each item in a plan, then moves it to the Trash and logs the move                |
| `restore` | Lists what can be restored, or puts items back (`--id` or `--all`)                           |
| `explain` | Shows free space, snapshots and Trash size, and why a cleanup can free less than expected    |

`apply` only ever renames items into `~/.Trash`; it never copies and never deletes. **Moving to the Trash does not free space. Space is returned when you empty the Trash.**

## Requirements

- macOS 11 or newer
- `python3` (if it is missing, run `xcode-select --install`)

No pip packages, no Homebrew, no build step.

## Install

```bash
git clone https://github.com/wojackbro/intelligent-storage-manager.git
cd intelligent-storage-manager
chmod +x storage_manager.py mcp_server.py
python3 storage_manager.py --version
```

Start with a look:

```bash
python3 storage_manager.py audit
```

## Usage

### audit

```bash
python3 storage_manager.py audit
python3 storage_manager.py audit --json
python3 storage_manager.py audit --min-size 100          # megabytes
python3 storage_manager.py audit --category orphans
python3 storage_manager.py audit --include-review
```

`audit` does not modify your files. It writes only its own cache and log files under `~/Library/Caches/StorageManager` and `~/Library/Logs/StorageManager`.

Results fall into three categories:

- **orphans**: data in `~/Library/Application Support`, `Containers`, `Preferences`, `LaunchAgents` and `HTTPStorages` that belongs to apps that are no longer installed. A launch agent whose program still exists is treated as live.
- **devcache**: caches from developer tools: npm, bun, pip, uv, HuggingFace, torch, Playwright, pnpm, Xcode (DerivedData and device symbols), Claude VM bundles, and Docker's VM disk.
- **duplicates**: byte-identical regular files under the scan roots. With no `--root`, the roots are `~/Projects`, `~/Desktop` and `~/Documents`; `audit` prints the roots it used. Hard links to the same file are not duplicates, and iCloud placeholders are skipped so that scanning never triggers a download.

Sizes are allocated bytes (what the file occupies on disk), not apparent size.

#### Confidence and risk

Each item carries a confidence level (how sure the tool is about its verdict) and a risk level:

| Risk      | Meaning                                                                                  | In default plans? |
| --------- | ---------------------------------------------------------------------------------------- | ----------------- |
| `safe`    | High-confidence orphan, or a cache that is rebuilt automatically                          | yes               |
| `caution` | Safe to remove but costly to get back (large re-downloads), or a duplicate that something may still point at | yes               |
| `review`  | Low confidence, or potentially destructive                                                | only with `--include-review` |

Examples of `review` items: a folder with no bundle id whose name matches no installed app (guessing is how cleaners break things), any orphaned `Preferences` plist, anything whose size could only be partly read, and Docker's VM disk.

### plan

```bash
python3 storage_manager.py plan
python3 storage_manager.py plan --min-size 50 --category devcache
python3 storage_manager.py plan --category duplicates --root ~/Projects
```

Writes a plan file to `~/Library/Logs/StorageManager/plans/` (readable only by you) and prints each candidate with its size, reason, confidence and id. Nothing is moved at this stage. The plan is signed with a per-user key, so `apply` can tell a plan this tool wrote from one that was edited or written by hand.

### apply

```bash
python3 storage_manager.py apply --plan ~/Library/Logs/StorageManager/plans/plan-<timestamp>.json --yes
```

`--yes` is required for a real run. Without it, the command stops and prints instructions. `--dry` moves nothing, so it does not need `--yes`.

Before moving anything, `apply` checks the plan itself: it must live in the plans folder, carry a valid signature, and be less than 7 days old. Then, for every item:

1. the id still matches the path,
2. no protected pattern matches,
3. the path still exists,
4. the evidence still holds, checked against the live system:
   - **orphans:** a fresh LaunchServices read (never the cache) must still show that no app claims the data;
   - **caches:** the path must be a known cache location, and Docker's VM disk is refused while Docker is running;
   - **duplicates:** both files must still be byte-identical, and not hard-linked to each other.

An item that fails a check is reported with the reason and the rest continue. Items on a different volume than `~/.Trash` are refused instead of being copied.

Useful flags:

```bash
--skip ab12cd34ef56,99aabbccddee    # leave specific items alone
--dry                               # simulate, move nothing
```

### restore

```bash
python3 storage_manager.py restore            # list what can be restored; moves nothing
python3 storage_manager.py restore --id <op_id>
python3 storage_manager.py restore --all
```

`restore` moves nothing until you pass `--id` or `--all`. Items already emptied from the Trash are reported as missing. The operation log is plain JSONL, one file per day (`ops-YYYYMMDD.jsonl`) in `~/Library/Logs/StorageManager`, with one line per move or restore. There is no database and no state that can get corrupted.

### explain

```bash
python3 storage_manager.py explain
```

Reports free space, APFS container free space, local snapshots, whether Time Machine has a destination, and how much is sitting in the Trash, followed by the common reasons a cleanup frees less than it removed. It does not measure purgeable space.

## Why freed space can differ from what you removed

Removing 6 GB of files does not always return 6 GB of free space. Common reasons on macOS:

- **The Trash**: items moved to the Trash still occupy disk until it is emptied.
- **Sparse files**: a file can report a large apparent size while using far less on disk.
- **Shared APFS blocks**: clones, hard links and snapshots share data blocks, and a block is only freed when nothing else references it.
- **Concurrent writes**: apps keep writing to disk while you measure, so before and after numbers are never perfectly comparable.
- **Purgeable space**: Finder's "available" figure includes space macOS can reclaim on demand.

`python3 storage_manager.py explain` reports what applies to your machine.

## Use with an AI agent (MCP)

`mcp_server.py` speaks MCP over stdio. It is a single file with no SDK and no dependencies. It exposes five tools: `storage_audit`, `storage_plan`, `storage_apply`, `storage_restore` and `storage_explain`. The tools carry read-only and destructive hints, so clients that honor them can prompt appropriately.

Get the absolute path first; every config below needs it:

```bash
cd intelligent-storage-manager && pwd
```

### Claude Desktop

Edit `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "storage-manager": {
      "command": "python3",
      "args": ["/Users/you/intelligent-storage-manager/mcp_server.py"]
    }
  }
}
```

Quit Claude Desktop with Cmd+Q and reopen it. Closing the window is not enough.

### Claude Code

```bash
claude mcp add storage-manager -- python3 /Users/you/intelligent-storage-manager/mcp_server.py
claude mcp list
```

### Cursor

Add this to `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "storage-manager": {
      "command": "python3",
      "args": ["/Users/you/intelligent-storage-manager/mcp_server.py"]
    }
  }
}
```

### Checking the server without a client

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
  | python3 mcp_server.py
```

If the output contains `"name": "storage-manager"` and five tools, the server is working.

### Example prompts

- "Audit my disk and show me what's orphaned."
- "Make a cleanup plan. Don't move anything."
- "Show me the plan. After I've reviewed it, apply it but skip the duplicates."
- "What's in the Trash, and why didn't my free space go up?"

### What protects you when an agent is connected

`storage_apply` requires `plan_path` and `confirm: true`, but `confirm` is a deliberate-action flag that the agent sets itself. It is **not** proof that a human reviewed anything. The protections that do not depend on the agent's behavior are:

- only plans this tool signed, from its own plans folder, are accepted;
- every item is re-verified against the live system when it is applied;
- items are only ever renamed into the Trash, and `storage_restore` can undo that;
- `storage_restore` with no arguments lists items and moves nothing.

Keep your MCP client's per-call approval turned on for `storage_apply` so that you see each call before it runs.

## How orphan detection works

The tool asks LaunchServices, the same database macOS uses to know which apps exist:

```
lsregister -dump
  -> every registered app path
  -> keep the ones that still exist on disk
  -> build the set of live bundle ids and app names
  -> a data folder is orphaned only if nothing claims it
```

`audit` and `plan` may reuse an index up to 10 minutes old (shown in the audit output). `apply` always reads a fresh one.

Safeguards built into detection:

- An app bundled inside the data being scanned cannot vouch for that data.
- If the LaunchServices dump comes back empty, orphan detection disables itself, both at audit time and at apply time. Otherwise every installed app would look orphaned.
- Bundle ids are normalised, so `com.vendor.app.helper` still matches `com.vendor.app`.
- A folder with no bundle id is matched against installed app names. If it matches nothing, it is reported as low confidence and marked `review`, so it is never in a default plan.
- Software without an `.app` bundle (daemons, command-line tools) can leave bundle-id-style data behind that no app claims. The checks above cannot tell that apart from a real orphan, which is why `apply` is a separate, reviewed step.

## Safety guarantees

- **Trash only.** Items are renamed into `~/.Trash`. The tool never copies, never deletes, and has no `rm` or `rmtree` call.
- **Two steps, always.** `plan` first, `apply` second, and `apply` re-verifies everything.
- **Plans are signed and expire.** Hand-edited, forged, misplaced or week-old plans are refused.
- **Protected paths are respected**, both when scanning and when applying (see below).
- **Honest failures.** SIP-protected folders are reported as refused, not as moved. Locations that could not be read are listed under `skipped` in `audit --json` and summarised as a warning.

As with any tool that touches your files: read the plan before you apply it.

### Protected paths

A default protect list ships with the tool. It is anchored to your home folder and covers `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, Keychains, Mail, Messages, Calendars, Safari, Address Book data, iCloud Drive and other synced folders, Group Containers, and Photos, Music, TV and iMovie libraries wherever they live.

Add your own in `~/.config/storage-manager/protect.txt`, one pattern per line:

```
# Comments are whole lines starting with #.
# A path with no wildcards protects it and everything under it:
~/Work/client-data
# Shell-style wildcards are matched case-insensitively:
*/secrets-*
```

## Compatibility

The tool is designed to work on any Mac. There is no hardcoded username or folder layout; every path is built from `$HOME` at runtime, and installed apps are detected from the machine's own LaunchServices database.

Results will vary between machines:

- Without Full Disk Access, some `~/Library/Containers` entries cannot be read. They are listed under `skipped`, and an unreadable folder is never reported as empty.
- External drives are not scanned unless you pass `--root /Volumes/YourDisk`. Duplicates found there are refused at apply time, because they cannot be renamed into your Mac's Trash.
- The devcache list is curated. It covers common tools, not every tool.
- A fresh Mac with no developer setup will simply find fewer things.

**Testing status:** developed on a single machine (macOS 27.2.1, Python 3.9.6). Other macOS versions and hardware have not been tested. The unit tests stub the macOS-specific commands (`lsregister`, `diskutil`, `tmutil`), so parsing of their real output is not covered by the suite. If something misbehaves on your setup, please open an issue.

## Development

```bash
python3 -m unittest discover -s tests -v
```

The tests run on any platform against a throwaway home folder and never touch real files.

## Limitations

- **No "not opened in a year" feature.** Access times (`atime`) are unreliable on macOS, so age is based on modification time (`mtime`) only.
- **Sizes can overstate.** Sizes are allocated bytes. Hard links are counted once, but APFS clones cannot be detected, so removing one clone can free less than its reported size.
- **SIP-protected containers.** SIP protects a metadata file inside every container, so some `~/Library/Containers` folders cannot be removed without admin rights. These are reported rather than failing silently.
- **Docker's VM disk is sparse.** Its apparent size can be many times its real size. It is always marked `review`, it is refused while Docker is running, and removing it erases all Docker images, containers and volumes.
- **Duplicate scanning skips library internals.** `node_modules`, `.git`, `.venv` and `__pycache__` are ignored so they never show up as duplicates of your documents.
- **Not sandboxed.** The tool needs access to `~/Library`, which the Mac App Store does not allow, so it is distributed directly.

## License

MIT
