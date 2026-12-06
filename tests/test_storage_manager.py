"""Tests for storage_manager and mcp_server.

Every test runs against a throwaway HOME. macOS-only commands (lsregister,
diskutil, tmutil, df, pgrep) are stubbed, so the suite runs on any platform and
never touches real files. It does not exercise the real output formats of those
commands.

Run with:  python3 -m unittest discover -s tests -v
"""

import contextlib
import errno
import glob
import importlib
import io
import json
import os
import plistlib
import shutil
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import storage_manager as sm  # noqa: E402
import mcp_server  # noqa: E402


def write(path, data=None, size=128 * 1024):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data if data is not None else os.urandom(size))
    return path


class TmpHome(unittest.TestCase):
    """Fresh HOME, stubbed system commands, and an editable fake app index."""

    def setUp(self):
        self.home = os.path.realpath(tempfile.mkdtemp(prefix="sm-test-"))
        self._old_home = os.environ.get("HOME")
        os.environ["HOME"] = self.home
        importlib.reload(sm)
        os.makedirs(sm.TRASH)
        self.addCleanup(self._cleanup)

        self.index = {"ids": ["com.example.keep"], "names": ["keep"],
                      "paths": ["/Applications/Keep.app"]}
        for p in (
            mock.patch.object(sm, "launchservices_index",
                              side_effect=lambda use_cache=True: dict(
                                  self.index, generated=time.time())),
            mock.patch.object(sm, "run", return_value=""),
        ):
            p.start()
            self.addCleanup(p.stop)

    def _cleanup(self):
        for dirpath, dirnames, _files in os.walk(self.home):
            for d in dirnames:
                try:
                    os.chmod(os.path.join(dirpath, d), 0o755)
                except OSError:
                    pass
        shutil.rmtree(self.home, ignore_errors=True)
        if self._old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._old_home
        importlib.reload(sm)

    # helpers
    def app_support(self, *parts):
        return os.path.join(self.home, "Library", "Application Support", *parts)

    def make_orphan(self, name="com.example.gone"):
        write(self.app_support(name, "data.bin"))
        return self.app_support(name)

    def make_plan(self, **audit_kwargs):
        return sm.plan(sm.audit(**audit_kwargs),
                       include_review=audit_kwargs.get("include_review", False))

    def write_plan(self, items, created_ts=None, name="plan-test.json", sign=True):
        created_ts = int(time.time()) if created_ts is None else created_ts
        obj = {"created_ts": created_ts, "items": items,
               "signature": sm.sign_plan(created_ts, items) if sign else "bad"}
        sm.ensure_dirs()
        path = os.path.join(sm.PLAN_DIR, name)
        with open(path, "w") as f:
            json.dump(obj, f)
        return path


class ProtectTests(TmpHome):
    def test_defaults_are_anchored_never_substring_patterns(self):
        home = glob.escape(sm.HOME)
        for pat in sm.default_protect():
            self.assertTrue(pat.startswith(home) or pat in sm.PROTECTED_LIBRARY_GLOBS, pat)

    def test_ordinary_names_are_not_protected(self):
        pats = sm.load_protect_patterns()
        self.assertFalse(sm.is_protected(
            "/Users/someone/Library/Application Support/Foo", pats))
        self.assertFalse(sm.is_protected(
            os.path.join(self.home, "Documents", "Acme Insurance", "policy.pdf"), pats))

    def test_sensitive_locations_are_protected(self):
        pats = sm.load_protect_patterns()
        for rel in (".ssh/id_ed25519", "Library/Mail/V10/x.emlx",
                    "Library/Keychains/login.keychain-db",
                    "Pictures/Trip.photoslibrary/database/Photos.sqlite"):
            self.assertTrue(sm.is_protected(os.path.join(self.home, rel), pats), rel)

    def test_user_protect_file(self):
        cfg = os.path.join(self.home, ".config", "storage-manager", "protect.txt")
        os.makedirs(os.path.dirname(cfg))
        with open(cfg, "w") as f:
            f.write("# comment\n~/Keepers\n*/secret-*\n")
        pats = sm.load_protect_patterns()
        self.assertTrue(sm.is_protected(os.path.join(self.home, "Keepers"), pats))
        self.assertTrue(sm.is_protected(os.path.join(self.home, "Keepers", "a", "b"), pats))
        self.assertTrue(sm.is_protected("/tmp/secret-notes.txt", pats))
        self.assertFalse(sm.is_protected(os.path.join(self.home, "Other"), pats))


class MeasurementTests(TmpHome):
    def test_hard_links_inside_a_tree_count_once(self):
        a = write(os.path.join(self.home, "t", "a.bin"), size=256 * 1024)
        os.link(a, os.path.join(self.home, "t", "b.bin"))
        usage, errs = sm.disk_usage(os.path.join(self.home, "t"))
        self.assertEqual(errs, [])
        self.assertEqual(usage, sm.allocated(os.lstat(a)))

    def test_sparse_file_reports_allocated_not_apparent(self):
        p = os.path.join(self.home, "sparse.bin")
        with open(p, "wb") as f:
            f.truncate(50 * 1024 * 1024)
        if sm.allocated(os.lstat(p)) >= 50 * 1024 * 1024:
            self.skipTest("filesystem does not support sparse files")
        self.assertLess(sm.disk_bytes(p), 50 * 1024 * 1024)

    @unittest.skipIf(hasattr(os, "getuid") and os.getuid() == 0,
                     "permissions are not enforced for root")
    def test_unreadable_tree_is_reported_not_hidden(self):
        d = os.path.join(self.home, "locked")
        write(os.path.join(d, "x.bin"))
        os.chmod(d, 0o000)
        usage, errs = sm.disk_usage(d)
        self.assertTrue(errs)


class ScanTests(TmpHome):
    def test_orphan_found_and_installed_app_ignored(self):
        gone = self.make_orphan("com.example.gone")
        self.make_orphan("com.example.keep")
        res = sm.audit()
        paths = {i["path"]: i for i in res["items"]}
        self.assertIn(gone, paths)
        self.assertNotIn(self.app_support("com.example.keep"), paths)
        self.assertEqual(paths[gone]["risk"], "safe")
        self.assertEqual(paths[gone]["confidence"], "high")

    def test_unmatched_plain_name_is_hidden_unless_review_requested(self):
        write(self.app_support("SomeFolder", "x.bin"))
        self.assertEqual([i for i in sm.audit()["items"]
                          if i["path"].endswith("SomeFolder")], [])
        shown = [i for i in sm.audit(include_review=True)["items"]
                 if i["path"].endswith("SomeFolder")]
        self.assertEqual(shown[0]["confidence"], "low")
        self.assertEqual(shown[0]["risk"], "review")

    def test_preferences_are_never_queued_by_default(self):
        prefs = os.path.join(self.home, "Library", "Preferences")
        os.makedirs(prefs)
        with open(os.path.join(prefs, "com.example.gone.plist"), "wb") as f:
            plistlib.dump({"a": 1}, f)
        self.assertEqual(sm.audit()["items"], [])
        shown = sm.audit(include_review=True)["items"]
        self.assertEqual(shown[0]["risk"], "review")

    def test_launch_agent_with_existing_program_is_live(self):
        agents = os.path.join(self.home, "Library", "LaunchAgents")
        os.makedirs(agents)
        for name, prog in (("com.example.live", sys.executable),
                           ("com.example.stale", "/nonexistent/program")):
            with open(os.path.join(agents, name + ".plist"), "wb") as f:
                plistlib.dump({"Label": name, "Program": prog}, f)
        found = [os.path.basename(i["path"])
                 for i in sm.audit(include_review=True)["items"]]
        self.assertIn("com.example.stale.plist", found)
        self.assertNotIn("com.example.live.plist", found)

    def test_empty_app_index_disables_orphan_detection(self):
        self.index["ids"] = []
        self.make_orphan()
        res = sm.audit()
        self.assertEqual([i for i in res["items"] if i["category"] == "orphan-app-data"], [])
        self.assertTrue(any("LaunchServices" in w for w in res["warnings"]))

    def test_docker_disk_is_one_item(self):
        disk = os.path.expanduser(sm.DOCKER_DISK)
        write(disk, size=64 * 1024)
        items = [i for i in sm.scan_dev_caches([]) if "docker" in i["path"].lower()]
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["risk"], "review")

    def test_duplicates_skip_hard_links_and_report_real_copies(self):
        data = os.urandom(1_500_000)
        a = write(os.path.join(self.home, "Projects", "a", "big.bin"), data)
        b = write(os.path.join(self.home, "Projects", "b", "deeper", "big.bin"), data)
        write(os.path.join(self.home, "Projects", "c", "other.bin"), os.urandom(1_500_000))
        h1 = write(os.path.join(self.home, "Projects", "h1", "link.bin"), os.urandom(1_500_000))
        os.link(h1, os.path.join(self.home, "Projects", "h2.bin"))
        items = sm.scan_duplicates([os.path.join(self.home, "Projects")], [])
        self.assertEqual([i["path"] for i in items], [b])
        self.assertEqual(items[0]["evidence"]["keeper"], a)
        self.assertEqual(items[0]["risk"], "caution")

    def test_default_roots_are_reported(self):
        res = sm.audit()
        self.assertEqual(res["duplicate_roots"], sm.default_roots())


class PlanApplyTests(TmpHome):
    def test_round_trip_apply_then_restore(self):
        gone = self.make_orphan()
        doc = write(os.path.join(self.home, "Documents", "thesis.txt"), b"keep me")
        plan = self.make_plan()
        res = sm.apply_plan(plan["plan_path"], yes=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual([o["status"] for o in res["operations"]], ["trashed"])
        self.assertFalse(os.path.exists(gone))
        self.assertTrue(os.path.exists(doc))
        self.assertIn("Trash", res["note"])
        self.assertEqual(res["count"], 1)
        self.assertNotIn("freed_bytes", res)

        listing = sm.restore()
        self.assertEqual(listing["restored"], 0)
        self.assertEqual(len(listing["restorable"]), 1)
        self.assertFalse(os.path.exists(gone))

        back = sm.restore(restore_all=True)
        self.assertEqual(back["restored"], 1)
        self.assertTrue(os.path.exists(os.path.join(gone, "data.bin")))

        again = sm.restore(restore_all=True)
        self.assertEqual((again["restored"], again["missing"], again["failed"]), (0, [], []))

    def test_restore_by_id_and_unknown_id(self):
        self.make_orphan()
        res = sm.apply_plan(self.make_plan()["plan_path"], yes=True)
        op_id = res["operations"][0]["op_id"]
        out = sm.restore(op_ids=[op_id, "nope"])
        self.assertEqual(out["restored"], 1)
        self.assertEqual(out["not_found"], ["nope"])

    def test_restore_reports_items_gone_from_trash(self):
        self.make_orphan()
        res = sm.apply_plan(self.make_plan()["plan_path"], yes=True)
        shutil.rmtree(res["operations"][0]["trash"])
        out = sm.restore(restore_all=True)
        self.assertEqual(out["restored"], 0)
        self.assertEqual(len(out["missing"]), 1)

    def test_unsigned_plan_is_refused(self):
        doc = write(os.path.join(self.home, "Documents", "thesis.txt"), b"keep me")
        item = {"id": sm.item_id(doc), "path": doc, "category": "orphan-app-data",
                "reason": "forged", "bytes": 1, "evidence": {}}
        res = sm.apply_plan(self.write_plan([item], sign=False), yes=True)
        self.assertFalse(res["ok"])
        self.assertIn("signature", res["error"])
        self.assertTrue(os.path.exists(doc))

    def test_edited_plan_is_refused(self):
        self.make_orphan()
        doc = write(os.path.join(self.home, "Documents", "thesis.txt"), b"keep me")
        plan = self.make_plan()
        with open(plan["plan_path"]) as f:
            obj = json.load(f)
        obj["items"][0]["path"] = doc
        obj["items"][0]["id"] = sm.item_id(doc)
        with open(plan["plan_path"], "w") as f:
            json.dump(obj, f)
        res = sm.apply_plan(plan["plan_path"], yes=True)
        self.assertFalse(res["ok"])
        self.assertTrue(os.path.exists(doc))

    def test_plan_outside_plan_dir_is_refused(self):
        self.make_orphan()
        plan = self.make_plan()
        copy = os.path.join(self.home, "plan.json")
        shutil.copy(plan["plan_path"], copy)
        res = sm.apply_plan(copy, yes=True)
        self.assertFalse(res["ok"])
        self.assertIn("plan must be inside", res["error"])

    def test_old_plan_is_refused(self):
        self.make_orphan()
        items = self.make_plan()["items"]
        old = int(time.time()) - 8 * 24 * 3600
        res = sm.apply_plan(self.write_plan(items, created_ts=old), yes=True)
        self.assertFalse(res["ok"])
        self.assertIn("older", res["error"])

    def test_orphan_is_reverified_against_a_fresh_index(self):
        gone = self.make_orphan()
        plan = self.make_plan()
        self.index["ids"].append("com.example.gone")  # app installed after the plan
        res = sm.apply_plan(plan["plan_path"], yes=True)
        op = res["operations"][0]
        self.assertEqual(op["status"], "refused")
        self.assertIn("no longer qualifies", op["reason"])
        self.assertTrue(os.path.exists(gone))

    def test_empty_index_at_apply_time_refuses_orphans(self):
        gone = self.make_orphan()
        plan = self.make_plan()
        self.index["ids"] = []
        res = sm.apply_plan(plan["plan_path"], yes=True)
        self.assertEqual(res["operations"][0]["status"], "refused")
        self.assertTrue(os.path.exists(gone))

    def test_docker_disk_refused_while_docker_runs(self):
        self.index["ids"].append("com.docker.docker")  # Docker itself is installed
        disk = write(os.path.expanduser(sm.DOCKER_DISK), size=64 * 1024)
        plan = self.make_plan(include_review=True)
        with mock.patch.object(sm, "docker_running", return_value=True):
            res = sm.apply_plan(plan["plan_path"], yes=True)
        self.assertEqual(res["operations"][0]["status"], "refused")
        self.assertIn("Docker is running", res["operations"][0]["reason"])
        self.assertTrue(os.path.exists(disk))

    def test_duplicate_that_changed_after_planning_is_refused(self):
        data = os.urandom(1_500_000)
        write(os.path.join(self.home, "Projects", "a", "big.bin"), data)
        b = write(os.path.join(self.home, "Projects", "b", "deeper", "big.bin"), data)
        plan = self.make_plan(categories=["duplicates"])
        write(b, os.urandom(1_500_000))
        res = sm.apply_plan(plan["plan_path"], yes=True)
        self.assertEqual(res["operations"][0]["status"], "refused")
        self.assertIn("content changed", res["operations"][0]["reason"])

    def test_duplicate_is_trashed_when_still_identical(self):
        data = os.urandom(1_500_000)
        a = write(os.path.join(self.home, "Projects", "a", "big.bin"), data)
        b = write(os.path.join(self.home, "Projects", "b", "deeper", "big.bin"), data)
        res = sm.apply_plan(self.make_plan(categories=["duplicates"])["plan_path"], yes=True)
        self.assertEqual(res["operations"][0]["status"], "trashed")
        self.assertTrue(os.path.exists(a))
        self.assertFalse(os.path.exists(b))

    def test_protect_pattern_added_after_planning_is_honoured(self):
        gone = self.make_orphan()
        plan = self.make_plan()
        cfg = os.path.join(self.home, ".config", "storage-manager", "protect.txt")
        os.makedirs(os.path.dirname(cfg))
        with open(cfg, "w") as f:
            f.write(gone + "\n")
        res = sm.apply_plan(plan["plan_path"], yes=True)
        self.assertEqual(res["operations"][0]["status"], "refused")
        self.assertTrue(os.path.exists(gone))

    def test_skip_and_dry_run_move_nothing(self):
        gone = self.make_orphan()
        plan = self.make_plan()
        dry = sm.apply_plan(plan["plan_path"], yes=True, dry=True)
        self.assertEqual(dry["operations"][0]["status"], "would-trash")
        self.assertTrue(os.path.exists(gone))
        skip = sm.apply_plan(plan["plan_path"], yes=True,
                             skip_ids=[plan["items"][0]["id"]])
        self.assertEqual(skip["operations"][0]["status"], "skipped")
        self.assertTrue(os.path.exists(gone))

    def test_cross_volume_move_is_refused_not_copied(self):
        gone = self.make_orphan()
        plan = self.make_plan()
        with mock.patch("os.rename", side_effect=OSError(errno.EXDEV, "cross-device")):
            res = sm.apply_plan(plan["plan_path"], yes=True)
        self.assertEqual(res["operations"][0]["status"], "refused")
        self.assertIn("different volume", res["operations"][0]["reason"])
        self.assertTrue(os.path.exists(gone))

    def test_trash_names_do_not_collide(self):
        a = write(os.path.join(self.home, "a", "x.txt"), b"1")
        b = write(os.path.join(self.home, "b", "x.txt"), b"2")
        self.assertEqual(os.path.basename(sm.move_to_trash(a)), "x.txt")
        self.assertEqual(os.path.basename(sm.move_to_trash(b)), "x 2.txt")


class ExplainTests(TmpHome):
    def test_explain_mentions_trash_and_has_no_personal_numbers(self):
        write(os.path.join(sm.TRASH, "old.bin"))
        text, info = sm.explain()
        self.assertIn("Trash", text)
        self.assertGreater(info["trash_bytes"], 0)
        self.assertNotIn("Docker", text)

    def test_time_machine_is_not_reported_when_tmutil_is_silent(self):
        self.assertFalse(sm.apfs_info()["time_machine_configured"])


class McpTests(TmpHome):
    def call(self, method, params=None, req_id=1):
        return mcp_server.handle({"jsonrpc": "2.0", "id": req_id, "method": method,
                                  "params": params or {}})

    def test_initialize_and_tools(self):
        init = self.call("initialize", {"protocolVersion": "2024-11-05"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "storage-manager")
        tools = self.call("tools/list")["result"]["tools"]
        self.assertEqual([t["name"] for t in tools],
                         ["storage_audit", "storage_plan", "storage_apply",
                          "storage_restore", "storage_explain"])
        self.assertTrue(all("annotations" in t for t in tools))

    def test_notifications_get_no_reply(self):
        for method in ("notifications/initialized", "notifications/cancelled"):
            self.assertIsNone(mcp_server.handle({"jsonrpc": "2.0", "method": method}))

    def test_unknown_method_with_id_is_an_error(self):
        self.assertEqual(self.call("nope")["error"]["code"], -32601)

    def tool(self, name, args):
        res = self.call("tools/call", {"name": name, "arguments": args})["result"]
        return res["isError"], json.loads(res["content"][0]["text"])

    def test_apply_requires_confirm_true(self):
        gone = self.make_orphan()
        plan = self.make_plan()
        for confirm in (None, False, "true", 1):
            args = {"plan_path": plan["plan_path"]}
            if confirm is not None:
                args["confirm"] = confirm
            is_error, body = self.tool("storage_apply", args)
            self.assertTrue(is_error)
            self.assertTrue(os.path.exists(gone))

    def test_apply_rejects_plans_outside_the_plan_folder(self):
        doc = write(os.path.join(self.home, "Documents", "thesis.txt"), b"keep me")
        item = {"id": sm.item_id(doc), "path": doc, "category": "duplicate",
                "reason": "x", "bytes": 1, "evidence": {}}
        elsewhere = os.path.join(self.home, "evil.json")
        with open(elsewhere, "w") as f:
            json.dump({"created_ts": int(time.time()), "items": [item],
                       "signature": "x"}, f)
        is_error, body = self.tool("storage_apply",
                                   {"plan_path": elsewhere, "confirm": True})
        self.assertTrue(is_error)
        self.assertTrue(os.path.exists(doc))

    def test_full_flow_and_restore(self):
        gone = self.make_orphan()
        _, plan = self.tool("storage_plan", {})
        is_error, applied = self.tool("storage_apply",
                                      {"plan_path": plan["plan_path"], "confirm": True})
        self.assertFalse(is_error, applied)
        self.assertFalse(os.path.exists(gone))
        _, listing = self.tool("storage_restore", {})
        self.assertEqual(listing["restored"], 0)
        self.assertEqual(len(listing["restorable"]), 1)
        _, back = self.tool("storage_restore", {"all": True})
        self.assertEqual(back["restored"], 1)
        self.assertTrue(os.path.exists(gone))


class DockerProbeTests(TmpHome):
    def test_probes_use_exact_names_not_a_loose_alternation(self):
        seen = []

        def fake(cmd, timeout=180):
            seen.append(cmd)
            return ""

        with mock.patch.object(sm, "run", side_effect=fake):
            self.assertFalse(sm.docker_running())
        flat = " ".join(" ".join(c) for c in seen)
        self.assertIn("-x Docker", flat)
        self.assertIn("com.docker.backend", flat)
        self.assertNotIn("-f Docker Desktop", flat)

    def test_backend_process_is_detected(self):
        def fake(cmd, timeout=180):
            return "4242\n" if "com.docker.backend" in cmd else ""

        with mock.patch.object(sm, "run", side_effect=fake):
            self.assertTrue(sm.docker_running())


class CliTests(TmpHome):
    def run_cli(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = sm.main(argv)
        return rc, buf.getvalue()

    def test_dry_run_does_not_require_yes(self):
        gone = self.make_orphan()
        plan = self.make_plan()
        rc, out = self.run_cli(["apply", "--plan", plan["plan_path"], "--dry"])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.exists(gone))
        self.assertIn("would move to Trash", out)

    def test_real_run_still_requires_yes(self):
        gone = self.make_orphan()
        plan = self.make_plan()
        rc, out = self.run_cli(["apply", "--plan", plan["plan_path"]])
        self.assertEqual(rc, 2)
        self.assertTrue(os.path.exists(gone))
        self.assertIn("--yes", out)


class HygieneTests(unittest.TestCase):
    def test_no_machine_specific_paths_in_shipped_files(self):
        import re
        pattern = re.compile(r"/Users/(?!you\b)[A-Za-z0-9._-]+")
        for name in ("storage_manager.py", "mcp_server.py", "README.md", "CHANGELOG.md"):
            path = os.path.join(ROOT, name)
            with open(path, encoding="utf-8") as f:
                text = f.read()
            self.assertIsNone(pattern.search(text), "%s contains a user path" % name)


if __name__ == "__main__":
    unittest.main()
