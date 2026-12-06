#!/usr/bin/env python3
"""
storage-manager MCP server.

Speaks the Model Context Protocol over stdio with no dependencies, so the
whole thing is auditable in one file. stdout carries protocol messages only;
all diagnostics go to stderr.

Tools exposed
  storage_audit    what is large, orphaned, duplicated or regenerable
  storage_plan     dry run: items, exact bytes, a reason for each
  storage_apply    move planned items to the Trash (requires confirm: true)
  storage_restore  put Trashed items back using the operation log
  storage_explain  filesystem truth: snapshots, withheld space, sparse files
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


def log(msg):
    sys.stderr.write("[storage-manager-mcp] %s\n" % msg)
    sys.stderr.flush()


# --------------------------------------------------------------------------
# tool implementations
# --------------------------------------------------------------------------

def tool_audit(args):
    roots = args.get("roots") or [
        os.path.join(core.HOME, "Projects"),
        os.path.join(core.HOME, "Desktop"),
        os.path.join(core.HOME, "Documents"),
    ]
    result = core.audit(
        roots=roots,
        min_bytes=int(float(args.get("min_size_mb", 0)) * 1024 * 1024),
        categories=args.get("categories"),
        include_review=bool(args.get("include_review", False)),
        include_caution=bool(args.get("include_caution", False)),
    )
    # keep the payload readable for an agent
    result["items"] = result["items"][:200]
    return result


def tool_plan(args):
    roots = args.get("roots") or [
        os.path.join(core.HOME, "Projects"),
        os.path.join(core.HOME, "Desktop"),
        os.path.join(core.HOME, "Documents"),
    ]
    audit_result = core.audit(
        roots=roots,
        min_bytes=int(float(args.get("min_size_mb", 0)) * 1024 * 1024),
        categories=args.get("categories"),
        include_review=bool(args.get("include_review", False)),
        include_caution=bool(args.get("include_caution", False)),
    )
    p = core.plan(audit_result,
                  include_review=bool(args.get("include_review", False)),
                  include_caution=bool(args.get("include_caution", False)))
    p["items"] = p["items"][:300]
    return p


def tool_apply(args):
    plan_path = args.get("plan_path")
    if not plan_path:
        return {"ok": False, "error": "plan_path is required; run storage_plan first"}
    if args.get("confirm") is not True:
        return {"ok": False,
                "error": "refusing to delete without confirm: true",
                "hint": "run storage_plan, review items, then call again with "
                        "confirm: true and the same plan_path"}
    skip = args.get("skip_ids") or []
    if isinstance(skip, str):
        skip = [s.strip() for s in skip.split(",") if s.strip()]
    return core.apply_plan(plan_path, yes=True, skip_ids=skip,
                           dry=bool(args.get("dry_run", False)),
                           include_caution=bool(args.get("include_caution", False)),
                           include_review=bool(args.get("include_review", False)))


def tool_restore(args):
    ids = args.get("op_ids") or []
    if isinstance(ids, str):
        ids = [i.strip() for i in ids.split(",") if i.strip()]
    return core.restore(args.get("log_path"), ids)


def tool_explain(_args):
    text, info = core.explain()
    info["report"] = text
    return info


TOOLS = {
    "storage_audit": {
        "fn": tool_audit,
        "description": (
            "Audit this Mac's disk usage with evidence. Finds application data "
            "whose app is no longer installed (verified against the LaunchServices "
            "registry), regenerable developer/AI caches, and byte-identical duplicate "
            "files. Read-only: nothing is modified. Returns items with exact allocated "
            "bytes, a reason, a confidence level and a risk level."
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
                          "description": "roots for duplicate scanning"},
                "include_review": {"type": "boolean",
                                   "description": "include review-only items "
                                                  "(Docker image, low confidence)"},
                "include_caution": {"type": "boolean",
                                    "description": "include items that are slow to "
                                                   "regenerate, such as model caches"},
            },
        },
    },
    "storage_plan": {
        "fn": tool_plan,
        "description": (
            "Produce a dry-run cleanup plan: every candidate with exact bytes, a "
            "human-readable reason, confidence and risk. Writes a plan file and "
            "returns its path. Nothing is deleted. Always run this before apply."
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
                "include_caution": {"type": "boolean"},
            },
        },
    },
    "storage_apply": {
        "fn": tool_apply,
        "description": (
            "Move items from a reviewed plan to the Trash and log every original and "
            "Trash path for undo. Requires plan_path and confirm: true. The plan must "
            "come from storage_plan (plans outside the plan folder are refused), and "
            "every item is re-verified before it moves: id, size, modification time, "
            "the protect list, a fresh LaunchServices check, and whether Docker is "
            "running. Moving to the Trash does not reclaim space until the Trash is "
            "emptied. Reversible with storage_restore."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["plan_path", "confirm"],
            "properties": {
                "plan_path": {"type": "string",
                              "description": "path returned by storage_plan"},
                "confirm": {"type": "boolean",
                            "description": "must be true to delete anything"},
                "skip_ids": {"type": "array", "items": {"type": "string"},
                             "description": "item ids to leave alone"},
                "dry_run": {"type": "boolean",
                            "description": "simulate but do not move anything"},
                "include_caution": {"type": "boolean",
                                    "description": "allow caution-risk items "
                                                   "(slow to regenerate)"},
                "include_review": {"type": "boolean",
                                   "description": "allow review-risk items "
                                                  "(Docker image, low confidence)"},
            },
        },
    },
    "storage_restore": {
        "fn": tool_restore,
        "description": (
            "Undo a previous apply by moving items from the Trash back to their "
            "original paths, using the operation log."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "log_path": {"type": "string"},
                "op_ids": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
    "storage_explain": {
        "fn": tool_explain,
        "description": (
            "Explain filesystem reality: free space versus APFS container free space, "
            "local snapshots, Time Machine, sparse files and why deleting N bytes can "
            "return less than N bytes of free space."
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

    # JSON-RPC notifications carry no id and get no reply, including the
    # cancellation notices clients send when they give up on a request.
    if isinstance(method, str) and method.startswith("notifications/"):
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
                "storage_plan for a dry run, then storage_apply with "
                "confirm:true. Items move to the Trash; say so, and never claim "
                "space was freed or report bytes the tool did not measure."
            ),
        })

    if method in ("notifications/initialized", "initialized"):
        return None

    if method == "ping":
        return ok(req_id, {})

    if method == "tools/list":
        listing = []
        for name, spec in TOOLS.items():
            listing.append({
                "name": name,
                "description": spec["description"],
                "inputSchema": spec["inputSchema"],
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

    if method in ("resources/list", "prompts/list"):
        return ok(req_id, {"resources": []} if method == "resources/list"
                  else {"prompts": []})

    if req_id is None:
        return None
    return err(req_id, -32601, "method not found: %s" % method)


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


def handle_one(req):
    if not isinstance(req, dict):
        return None
    try:
        return handle(req)
    except Exception as exc:  # noqa: BLE001
        log(traceback.format_exc())
        return err(req.get("id"), -32603, "internal error: %s" % exc)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
