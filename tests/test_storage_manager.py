#!/usr/bin/env python3
"""Tests for storage_manager.

Run with:  python3 -m unittest discover -s tests -v

Every test redirects HOME, the state directory, the plan directory and the
Trash into a temporary folder, so nothing here touches the real machine.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import storage_manager as sm  # noqa: E402


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sm-test-")
        self.saved = {}
        for k in ("HOME", "STATE_DIR", "CACHE_DIR", "PLAN_DIR", "TRASH"):
            self.saved[k] = getattr(sm, k)
        sm.HOME = self.tmp
        sm.STATE_DIR = os.path.join(self.tmp, "Library", "Logs", "StorageManager")
        sm.CACHE_DIR = os.path.join(self.tmp, "Library", "Caches", "StorageManager")
        sm.PLAN_DIR = os.path.join(sm.STATE_DIR, "plans")
        sm.TRASH = os.path.join(self.tmp, ".Trash")
        sm.ensure_dirs()
        os.makedirs(sm.TRASH, exist_ok=True)

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(sm, k, v)
        shutil.rmtree(self.tmp, ignore_errors=True)

    # helpers ---------------------------------------------------------------
    def make_file(self, rel, size=4096):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(b"x" * size)
        return path

    def plan_item(self, path, risk="safe", category="dev-cache"):
        st = os.stat(path)
        return {
            "id": sm.item_id(path),
            "category": category,
            "path": path,
            "bytes": sm.disk_bytes(path),
            "planned_bytes": sm.disk_bytes(path),
            "mtime": int(st.st_mtime),
            "reason": "test item",
            "confidence": "high",
            "risk": risk,
            "evidence": {"kind": "test"},
        }

    def write_plan(self, items, name="plan-test.json"):
        path = os.path.join(sm.PLAN_DIR, name)
        with open(path, "w") as f:
            json.dump({"version": sm.VERSION, "items": items}, f)
        return path


class ProtectPatterns(Base):
    def test_defaults_contain_no_personal_paths(self):
        for pat in sm.DEFAULT_PROTECT:
            self.assertTrue(pat.startswith("*/"), pat)
            self.assertGreaterEqual(pat.count("/"), 2, pat)
            self.assertNotIn("/Users/", pat)
            self.assertNotIn("\u007e", pat)

    def test_ordinary_documents_folder_is_not_protected(self):
        pats = sm.load_protect_patterns()
        doc = os.path.join(sm.HOME, "Documents", "Work", "policy.pdf")
        self.assertFalse(sm.is_protected(doc, pats))

    def test_steam_library_is_protected(self):
        pats = sm.load_protect_patterns()
        self.assertTrue(sm.is_protected(
            os.path.join(sm.HOME, "Library", "Application Support", "Steam",
                         "steamapps", "common", "game"),
            pats))

    def test_user_file_can_add_patterns(self):
        cfg_dir = os.path.join(sm.HOME, ".config", "storage-manager")
        os.makedirs(cfg_dir, exist_ok=True)
        with open(os.path.join(cfg_dir, "protect.txt"), "w") as f:
            f.write("# keep this\n*/Documents/Keep/*\n")
        pats = sm.load_protect_patterns()
        self.assertTrue(sm.is_protected(
            os.path.join(sm.HOME, "Documents", "Keep", "a.txt"), pats))


class PlanBinding(Base):
    def test_plan_outside_plan_dir_is_refused(self):
        outside = os.path.join(self.tmp, "elsewhere.json")
        with open(outside, "w") as f:
            json.dump({"items": []}, f)
        res = sm.apply_plan(outside, yes=True)
        self.assertFalse(res["ok"])
        self.assertIn("must be a file inside", res["error"])

    def test_plan_inside_plan_dir_is_accepted(self):
        p = self.make_file("cache/a.bin", 8192)
        plan = self.write_plan([self.plan_item(p)])
        res = sm.apply_plan(plan, yes=True)
        self.assertTrue(res["ok"], res.get("error"))
        self.assertFalse(os.path.exists(p))

    def test_wrong_id_is_rejected(self):
        p = self.make_file("cache/b.bin", 8192)
        item = self.plan_item(p)
        item["id"] = "000000000000"
        plan = self.write_plan([item])
        res = sm.apply_plan(plan, yes=False)
        self.assertEqual(res["operations"][0]["status"], "refused")
        self.assertIn("id mismatch", res["operations"][0]["reason"])
        self.assertTrue(os.path.exists(p))

    def test_file_modified_after_plan_is_rejected(self):
        p = self.make_file("cache/c.bin", 8192)
        plan = self.write_plan([self.plan_item(p)])
        with open(p, "wb") as f:
            f.write(b"y" * 8192)
        os.utime(p, (0, 0))
        res = sm.apply_plan(plan, yes=True)
        self.assertEqual(res["operations"][0]["status"], "changed")
        self.assertTrue(os.path.exists(p))

    def test_review_risk_needs_its_own_flag(self):
        p = self.make_file("cache/d.bin", 8192)
        plan = self.write_plan([self.plan_item(p, risk="review")])
        res = sm.apply_plan(plan, yes=True)
        self.assertEqual(res["operations"][0]["status"], "refused")
        self.assertIn("risk level", res["operations"][0]["reason"])
        res2 = sm.apply_plan(plan, yes=True, include_review=True)
        self.assertEqual(res2["operations"][0]["status"], "trashed")


class Accounting(Base):
    def test_hardlinked_files_are_counted_once(self):
        a = self.make_file("hl/a.bin", 1 << 20)
        b = os.path.join(self.tmp, "hl", "b.bin")
        os.link(a, b)
        folder = os.path.join(self.tmp, "hl")
        self.assertLess(sm.disk_bytes(folder), int(1.5 * (1 << 20)))
        self.assertGreaterEqual(sm.disk_bytes(folder), 1 << 20)

    def test_hardlinks_are_not_reported_as_duplicates(self):
        a = self.make_file("dup/a.bin", 1 << 20)
        os.link(a, os.path.join(self.tmp, "dup", "b.bin"))
        items = sm.scan_duplicates([os.path.join(self.tmp, "dup")],
                                   sm.load_protect_patterns())
        self.assertEqual(items, [])

    def test_apply_reports_moved_not_freed(self):
        p = self.make_file("cache/e.bin", 8192)
        plan = self.write_plan([self.plan_item(p)])
        res = sm.apply_plan(plan, yes=True)
        self.assertIn("moved_bytes", res)
        self.assertNotIn("freed_bytes", res)
        self.assertIn("Trash", res["note"])
        self.assertIn("reclaimed when the Trash is emptied", res["note"])

    def test_sparse_style_file_uses_allocated_bytes(self):
        p = os.path.join(self.tmp, "sparse.bin")
        with open(p, "wb") as f:
            f.seek(50 << 20)
            f.write(b"z")
        allocated = sm.disk_bytes(p)
        self.assertLess(allocated, 8 << 20)


class NestedItems(Base):
    def test_child_of_another_item_is_dropped(self):
        items = [
            {"path": os.path.join(self.tmp, "vms"), "id": "1"},
            {"path": os.path.join(self.tmp, "vms", "0", "data", "Docker.raw"), "id": "2"},
        ]
        kept = sm.drop_nested(items)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["id"], "1")


class Restore(Base):
    def _log(self, entries):
        path = os.path.join(sm.STATE_DIR, "ops-20260101.jsonl")
        with open(path, "a") as f:
            for e in entries:
                f.write(json.dumps(e) + "\n")

    def _staged(self, name, batch):
        original = os.path.join(self.tmp, "original", name)
        os.makedirs(os.path.dirname(original), exist_ok=True)
        trash = os.path.join(sm.TRASH, name)
        with open(trash, "wb") as f:
            f.write(b"data")
        return {"op_id": name, "batch": batch, "original": original, "trash": trash}

    def test_default_restores_only_the_last_batch(self):
        first = self._staged("first.bin", "b1")
        second = self._staged("second.bin", "b2")
        self._log([first, second])
        res = sm.restore()
        self.assertEqual(res["restored"], 1)
        self.assertFalse(os.path.exists(first["original"]))
        self.assertTrue(os.path.exists(second["original"]))

    def test_all_flag_restores_every_batch(self):
        first = self._staged("first.bin", "b1")
        second = self._staged("second.bin", "b2")
        self._log([first, second])
        res = sm.restore(all_batches=True)
        self.assertEqual(res["restored"], 2)

    def test_specific_op_id(self):
        first = self._staged("first.bin", "b1")
        second = self._staged("second.bin", "b2")
        self._log([first, second])
        res = sm.restore(op_ids=["first.bin"])
        self.assertEqual(res["restored"], 1)
        self.assertTrue(os.path.exists(first["original"]))


class Classification(unittest.TestCase):
    """classify() must not call an unverifiable folder installed or safe."""

    index = {"ids": ["com.tinyspeck.slackmacgap", "com.vendor.app"],
             "names": ["slack", "thing"], "paths": []}

    def test_bundle_id_match_is_high_confidence(self):
        installed, conf, _ = sm.classify("com.tinyspeck.slackmacgap", self.index)
        self.assertTrue(installed)
        self.assertEqual(conf, "high")

    def test_name_match_is_medium_confidence(self):
        installed, conf, _ = sm.classify("Slack", self.index)
        self.assertTrue(installed)
        self.assertEqual(conf, "medium")

    def test_unknown_plain_name_is_low_confidence(self):
        installed, conf, _ = sm.classify("SomeRandomFolder", self.index)
        self.assertFalse(installed)
        self.assertEqual(conf, "low")

    def test_unknown_bundle_id_is_high_confidence_orphan(self):
        installed, conf, _ = sm.classify("com.gone.app", self.index)
        self.assertFalse(installed)
        self.assertEqual(conf, "high")

    def test_missing_index_never_claims_orphan_status(self):
        installed, conf, _ = sm.classify("com.anything.here", {"ids": []})
        self.assertFalse(installed)
        self.assertEqual(conf, "low")


class McpProtocol(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, HERE)
        import mcp_server
        self.mcp = mcp_server

    def test_cancellation_notice_gets_no_reply(self):
        self.assertIsNone(self.mcp.handle_one(
            {"jsonrpc": "2.0", "method": "notifications/cancelled",
             "params": {"requestId": 1}}))

    def test_initialized_notice_gets_no_reply(self):
        self.assertIsNone(self.mcp.handle_one(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_unknown_request_still_errors(self):
        resp = self.mcp.handle_one({"jsonrpc": "2.0", "id": 7,
                                    "method": "does/not/exist"})
        self.assertEqual(resp["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main()
