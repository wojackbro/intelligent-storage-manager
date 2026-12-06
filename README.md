# Intelligent Storage Manager

A command-line disk auditor for macOS that explains why each item is safe to remove.

Most disk cleaners answer "what can I delete?" This one answers a different question: **what is safe to delete, and how do you know?** Every candidate comes with its size, a reason, a confidence level and a risk level. Nothing moves without a reviewed plan, and nothing is permanently deleted: items go to the Trash and every operation is logged. Moving to the Trash frees nothing yet, so the output says "moved", never "freed", and tells you to empty the Trash.

## Commands

| Command   | What it does                                                                       |
| --------- | ---------------------------------------------------------------------------------- |
| `audit`   | Read-only scan: what is large, orphaned, duplicated or regenerable                 |
| `plan`    | Dry run: writes a plan file listing every item with its size and a reason          |
| `apply`   | Moves the items in a plan to the Trash and logs each operation                     |
| `restore` | Puts items back using the operation log                                            |
| `explain` | Reports free space, container free space, snapshots, and why numbers can disagree  |

`apply` never calls `rm`. Everything lands in `~/.Trash`, and `restore` can undo it as long as the items are still there.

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

Start with a read-only look:

```bash
python3 storage_manager.py audit
```

## Usage

### audit

```bash
python3 storage_manager.py audit
python3 storage_manager.py audit --json
python3 storage_manager.py audit --min-size 100
python3 storage_manager.py audit --category orphans
```

Results fall into three categories:

- **orphans**: folders in `~/Library` that belong to apps that are no longer installed.
- **devcache**: caches from developer tools such as npm, bun, pip, uv, HuggingFace, torch, Playwright, pnpm, Xcode DerivedData, Claude VM bundles and Docker's disk image.
- **duplicates**: byte-identical files.

Duplicate scanning defaults to `~/Projects`, `~/Desktop` and `~/Documents`. Pass `--root` one or more times to scan somewhere else; the audit output always prints which roots it used.

Each item has a confidence and a risk level.

Confidence is the tool's certainty about the verdict:

- **high**: a bundle id was matched, or definitively not found.
- **medium**: matched by app name or vendor prefix.
- **low**: a plain folder name with no bundle id to check.

Risk is what the item means for you:

| Risk      | Meaning                                                      | Included by             |
| --------- | ------------------------------------------------------------ | ----------------------- |
| `safe`    | Regenerates automatically, or evidence is unambiguous         | default                 |
| `caution` | Rebuilds, but slowly: model caches, Xcode device symbols      | `--include-caution`     |
| `review`  | Docker's image, or a low-confidence name                      | `--include-review`      |

Folders that cannot be read are counted and reported in the output rather than silently sized as zero. Their reported size can be understated, and the audit says so.

### plan

```bash
python3 storage_manager.py plan
python3 storage_manager.py plan --min-size 50 --category devcache
python3 storage_manager.py plan --category duplicates --root ~/Projects
```

Writes a plan file into `~/Library/Logs/StorageManager/plans/` and prints each candidate with its exact allocated size, the reason it was selected and an id. Nothing is deleted at this stage. The plan records each item's size and modification time.

### apply

```bash
python3 storage_manager.py apply --plan ~/Library/Logs/StorageManager/plans/plan-<timestamp>.json --yes
```

`--yes` is required. Without it, the command stops and prints instructions.

Plans are only accepted from the plan directory the tool writes to. Before moving anything, `apply` re-checks each item:

- the id still matches the path;
- the file still exists, and its size and modification time match the plan;
- no protected pattern matches;
- an app has not started claiming orphaned data since the plan was written (LaunchServices is re-read fresh, bypassing the cache);
- Docker is not running, if the item is a Docker path;
- the item is on the same volume as the Trash.

Anything that fails is reported with a reason and skipped; the rest continue. A `caution` or `review` item needs the same `--include-caution` or `--include-review` flag at apply time that it needed at plan time.

Useful flags:

```bash
--skip ab12cd34ef56,99aabbccddee    # leave specific items alone
--dry                               # simulate, move nothing
--include-caution                   # allow caution-risk items
--include-review                    # allow review-risk items
```

### restore

```bash
python3 storage_manager.py restore            # undo the most recent apply batch
python3 storage_manager.py restore --all      # undo every logged batch
python3 storage_manager.py restore --id <op_id>
```

By default only the most recent apply batch is restored, newest item first. `--all` walks every log file. Each apply stamps its entries with a batch id, so entries from an earlier cleanup the same day are left alone.

The operation log is a plain JSONL file with one line per operation. There is no database and no state that can get corrupted.

### explain

```bash
python3 storage_manager.py explain
```

Reports free space, APFS container free space, local snapshot names, whether Time Machine has a destination, and the reasons a deletion can return less space than expected.

It does not measure how many bytes a snapshot holds, and it does not measure purgeable space: macOS exposes neither through a command-line tool this code can call. It says so instead of estimating.

## Why freed space can differ from what you deleted

Deleting 6 GB of files does not always return 6 GB of free space. Common reasons on macOS:

- **The Trash is not empty.** Moving items there frees nothing. Empty it to reclaim the space. The tool reports "moved to Trash" for exactly this reason.
- **Sparse files**: a file can report a large apparent size while using far less on disk, so its "size" overstates what you get back.
- **Shared APFS blocks**: clones and snapshots share data blocks, and a block is only freed when nothing else references it.
- **Hardlinks**: several paths can point at one file. Removing one path frees nothing, so the tool counts each inode once.
- **Concurrent writes**: apps keep writing to disk while you measure, so before and after numbers are never perfectly comparable.

`python3 storage_manager.py explain` reports what applies to your machine.

## Use with an AI agent (MCP)

`mcp_server.py` speaks MCP over stdio. It is a single file with no SDK and no dependencies. It exposes five tools: `storage_audit`, `storage_plan`, `storage_apply`, `storage_restore` and `storage_explain`.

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
- "Make a cleanup plan. Don't delete anything."
- "Apply the duplicates section of that plan."

`storage_apply` refuses to run without `confirm: true`, and refuses plans that live outside the plan folder. That is a speed bump, not proof that a person read the plan: `confirm` is supplied by the agent, and nothing in the protocol can verify a human. Read the plan before you ask an agent to apply it.

## How orphan detection works

The tool asks LaunchServices, the same database macOS uses to know which apps exist:

```
lsregister -dump
  -> every registered app path
  -> keep the ones that still exist on disk
  -> build the set of live bundle ids and app names
  -> a data folder is orphaned only if nothing claims it
```

Safeguards built into detection:

- An app bundled inside the data being scanned cannot vouch for that data.
- If the LaunchServices dump comes back empty, orphan detection disables itself. Otherwise every installed app would look orphaned.
- Bundle ids are normalised, so `com.vendor.app.helper` still matches `com.vendor.app`.
- The app index is cached for 15 minutes during a scan, but `apply` always re-reads it fresh, so an app installed after the plan cannot have its data moved.

## Safety guarantees

- **No `rm`.** There is no delete call in the codebase. Items only move to the Trash.
- **Two steps, always.** `plan` first, `apply` second.
- **Plans are bound to the plan folder.** `apply` rejects any plan file outside `~/Library/Logs/StorageManager/plans/`. Item ids are checksums of paths, not signatures, so a plan you write by hand into that folder is still re-checked item by item: id, size, modification time, protect list, fresh app index, volume.
- **Protected paths are respected.** A default protect list ships with the tool, and you can add your own patterns in `~/.config/storage-manager/protect.txt`.
- **Nothing is moved while it is in use.** Docker paths are refused while Docker is running.
- **No silent failures.** Unreadable folders are counted and reported. SIP-refused moves are reported as refused, not as deleted.

As with any tool that touches your files: read the plan before you apply it.

## Compatibility

The tool is designed to work on any Mac. There is no hardcoded username or folder layout; every path is built from `$HOME` at runtime, and installed apps are detected from the machine's own LaunchServices database.

Results will vary between machines:

- Without Full Disk Access, some `~/Library/Containers` entries cannot be read. They are counted and reported, and their sizes may be understated.
- External drives are not scanned unless you pass `--root /Volumes/YourDisk`. Duplicates found on another volume are refused at apply time, because moving them would copy the data onto your internal disk.
- The devcache list is curated. It covers common tools, not every tool.
- A fresh Mac with no developer setup will simply find fewer things.

**Testing status:** developed and tested on a single machine (macOS 27.2.1, Python 3.9.6). Other macOS versions and hardware have not been tested yet. If something misbehaves on your setup, please open an issue.

## Limitations

- **No "not opened in a year" feature.** Access times (`atime`) are unreliable on macOS, so age is based on modification time (`mtime`) only.
- **SIP-protected containers.** SIP protects a metadata file inside every container, so some `~/Library/Containers` folders cannot be removed without admin rights. These are reported rather than failing silently.
- **Docker's disk image is sparse.** Its apparent size can be many times its real size, and it is only reclaimable while Docker is stopped, so it is review-only, listed once (not as both folder and file), and refused while Docker is running.
- **Duplicate scanning skips library internals.** `node_modules`, `.git`, `.venv` and `__pycache__` are ignored so they never show up as duplicates of your documents.
- **Not sandboxed.** The tool needs access to `~/Library`, which the Mac App Store does not allow, so it is distributed directly.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The suite redirects `HOME`, the plan directory and the Trash into a temporary folder, so running it cannot touch your real files.

## License

MIT
