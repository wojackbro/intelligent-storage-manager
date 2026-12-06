#!/usr/bin/env python3
"""
storage-manager MCP server.

Speaks the Model Context Protocol over stdio with no dependencies, so the
whole thing is auditable in one file. stdout carries protocol messages only;
all diagnostics go to stderr.

Tools exposed
  storage_audit    what is large, orphaned, duplicated or regenerable
  storage_plan     dry run: signed plan with exact bytes and a reason per item
  storage_apply    re-verify and move planned items to the Trash (confirm: true)
  storage_restore  list, or put back, Trashed items using the operation log
  storage_explain  filesystem truth: snapshots, Trash, sparse files

Safety model: storage_apply only accepts plans this tool signed, re-checks
every item against the live system, and only ever renames items into the
Trash. `confirm: true` is a deliberate-action flag, not a substitute for
human review: keep your MCP client's per-call approval turned on for
storage_apply.
"""

from __future__ import annotations

import json
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import storage_manager as core  # noqa: E402

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "storage-manager"
SERVER_VERSION = core.VERSION

MAX_AUDIT_ITEMS = 200
MAX_PLAN_ITEMS = 300


def log(msg):
    sys.stderr.write("[storage-manager-mcp] %s\n" % msg)
    sys.stderr.flush()


# --------------------------------------------------------------------------
# tool implementations
# --------------------------------------------------------------------------

def _id_list(value):
    if isinstance(value, str):
        return [s.strip() for s in value.split(",") if s.strip()]
    if isinstance(value, list):
        return [str(v) for v in value]
    return []


def _scan(args):
    return core.audit(
        roots=args.get("roots") or None,
        min_bytes=int(float(args.get("min_size_mb", 0)) * 1024 * 1024),
        categories=args.get("categories"),
        include_review=bool(args.get("include_review", False)),
    )


def _truncate(result, limit):
    total = len(result["items"])
    result["items"] = result["items"][:limit]
    if total > limit:
        result["items_truncated"] = total - limit
    return result


def tool_audit(args):
    return _truncate(_scan(args), MAX_AUDIT_ITEMS)


def tool_plan(args):
    p = core.plan(_scan(args), include_review=bool(args.get("include_review", False)))
    # The plan file on disk always holds every item; only this reply is trimmed.
    return _truncate(p, MAX_PLAN_ITEMS)


def tool_apply(args):
    plan_path = args.get("plan_path")
    if not plan_path:
        return {"ok": False, "error": "plan_path is required; run storage_plan first"}
    if args.get("confirm") is not True:
        return {"ok": False,
                "error": "refusing to move anything without confirm: true",
                "hint": "run storage_plan, have the user review the items, then "
                        "call again with confirm: true and the same plan_path"}
    return core.apply_plan(plan_path, yes=True, skip_ids=_id_list(args.get("skip_ids")),
                           dry=bool(args.get("dry_run", False)))


def tool_restore(args):
    return core.restore(args.get("log_path"), _id_list(args.get("op_ids")),
                        restore_all=args.get("all") is True)


def tool_explain(_args):
    text, info = core.explain()
    info["report"] = text
    return info


TOOLS = {
    "storage_audit": {
        "fn": tool_audit,
        "annotations": {"readOnlyHint": True},
        "description": (
            "Audit this Mac's disk usage with evidence. Finds application data "
            "whose app is no longer installed (verified against the LaunchServices "
            "registry), regenerable developer/AI caches, and byte-identical duplicate "
            "files. Does not modify your files. Returns items with allocated bytes, "
            "a reason, a confidence level and a risk level."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "min_size_mb": {"type": "number",
                                "description": "ignore items smaller than this"},
                "categories": {"type": "array",
                               "items": {"type": "string",
                                         "enum": ["orphans", "devcache", "duplicates"]},
                               "description": "limit the scan; default is all three"},
                "roots": {"type": "array", "items": {"type": "string"},
                          "description": "roots for duplicate scanning; default is "
                                         "~/Projects, ~/Desktop and ~/Documents"},
                "include_review": {"type": "boolean",
                                   "description": "include low-confidence or "
                                                  "potentially destructive items"},
            },
        },
    },
    "storage_plan": {
        "fn": tool_plan,
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "description": (
            "Produce a dry-run cleanup plan: every candidate with allocated bytes, a "
            "human-readable reason, confidence and risk. Writes a signed plan file "
            "and returns its path. Nothing is moved. Show the plan to the user "
            "before ever calling storage_apply."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "min_size_mb": {"type": "number"},
                "categories": {"type": "array",
                               "items": {"type": "string",
                                         "enum": ["orphans", "devcache", "duplicates"]}},
                "roots": {"type": "array", "items": {"type": "string"}},
                "include_review": {"type": "boolean"},
            },
        },
    },
    "storage_apply": {
        "fn": tool_apply,
        "annotations": {"readOnlyHint": False, "destructiveHint": True},
        "description": (
            "Move items from a signed, user-reviewed plan to the Trash and log every "
            "original and Trash path for undo. Each item is re-verified first, and "
            "protected, changed or no-longer-qualifying items are refused. Requires "
            "plan_path and confirm: true. Space is returned only after the Trash is "
            "emptied. Reversible with storage_restore."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["plan_path", "confirm"],
            "properties": {
                "plan_path": {"type": "string",
                              "description": "path returned by storage_plan"},
                "confirm": {"type": "boolean",
                            "description": "must be true to move anything"},
                "skip_ids": {"type": "array", "items": {"type": "string"},
                             "description": "item ids to leave alone"},
                "dry_run": {"type": "boolean",
                            "description": "simulate but do not move anything"},
            },
        },
    },
    "storage_restore": {
        "fn": tool_restore,
        "annotations": {"readOnlyHint": False, "destructiveHint": False},
        "description": (
            "Undo a previous apply by moving items from the Trash back to their "
            "original paths. With no arguments it only lists what can be restored. "
            "Pass op_ids to restore specific items, or all: true to restore "
            "everything still in the Trash."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "log_path": {"type": "string"},
                "op_ids": {"type": "array", "items": {"type": "string"}},
                "all": {"type": "boolean",
                        "description": "restore everything still in the Trash"},
            },
        },
    },
    "storage_explain": {
        "fn": tool_explain,
        "annotations": {"readOnlyHint": True},
        "description": (
            "Explain filesystem reality: free space, local snapshots, Time Machine, "
            "what is sitting in the Trash, and why removing N bytes can return less "
            "than N bytes of free space."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
}


# --------------------------------------------------------------------------
# JSON-RPC plumbing
# --------------------------------------------------------------------------

def ok(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def err(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def handle(req):
    method = req.get("method")
    req_id = req.get("id")
    params = req.get("params") or {}

    # Notifications carry no id and never get a reply.
    if "id" not in req or (isinstance(method, str) and method.startswith("notifications/")):
        return None

    if method == "initialize":
        requested = params.get("protocolVersion") or PROTOCOL_VERSION
        return ok(req_id, {
            "protocolVersion": requested if isinstance(requested, str)
                               else PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": (
                "Evidence-based disk auditor. Call storage_audit to inspect, "
                "storage_plan for a dry run, show the plan to the user, and only "
                "then call storage_apply with confirm:true. Never claim bytes the "
                "tool did not report, and remind the user that space returns only "
                "after the Trash is emptied."
            ),
        })

    if method == "ping":
        return ok(req_id, {})

    if method == "tools/list":
        listing = []
        for name, spec in TOOLS.items():
            listing.append({
                "name": name,
                "description": spec["description"],
                "inputSchema": spec["inputSchema"],
                "annotations": spec["annotations"],
            })
        return ok(req_id, {"tools": listing})

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        spec = TOOLS.get(name)
        if not spec:
            return err(req_id, -32602, "unknown tool: %s" % name)
        if not isinstance(args, dict):
            return err(req_id, -32602, "arguments must be an object")
        try:
            payload = spec["fn"](args)
            text = json.dumps(payload, indent=2, default=str)
            is_error = isinstance(payload, dict) and payload.get("ok") is False
        except Exception as exc:  # noqa: BLE001 - surface, never crash the server
            log(traceback.format_exc())
            text = json.dumps({"ok": False, "error": str(exc)})
            is_error = True
        return ok(req_id, {"content": [{"type": "text", "text": text}],
                           "isError": bool(is_error)})

    if method == "resources/list":
        return ok(req_id, {"resources": []})
    if method == "prompts/list":
        return ok(req_id, {"prompts": []})

    return err(req_id, -32601, "method not found: %s" % method)


def handle_one(req):
    if not isinstance(req, dict):
        return None
    try:
        return handle(req)
    except Exception as exc:  # noqa: BLE001
        log(traceback.format_exc())
        if "id" not in req:
            return None
        return err(req.get("id"), -32603, "internal error: %s" % exc)


def main():
    log("storage-manager MCP server %s starting (python %s)"
        % (SERVER_VERSION, sys.version.split()[0]))
    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except ValueError:
            log("malformed JSON ignored")
            continue

        # JSON-RPC batch
        if isinstance(req, list):
            responses = [r for r in (handle_one(x) for x in req) if r]
            if responses:
                sys.stdout.write(json.dumps(responses) + "\n")
                sys.stdout.flush()
            continue

        resp = handle_one(req)
        if resp:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
