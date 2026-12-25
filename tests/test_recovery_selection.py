import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("selection", ROOT / "scripts/recovery-selection.py")
selection = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selection)


class SelectionTests(unittest.TestCase):
    def setUp(self):
        directory = ROOT / "docs/recovery"
        self.inventory, self.graph, self.data = (
            json.loads((directory / name).read_text()) for name in
            ("gway-001.resources.json", "gway-001.dependencies.json", "gway-001.selection.json"))

    def row(self, key):
        return next(r for r in self.data["bindings"] if r["id"] == key)

    def verify(self):
        return selection.validate(self.inventory, self.graph, self.data)

    def test_candidate_inventory_complete_as_review_only(self):
        result = self.verify()
        self.assertEqual(result["resource_count"], 23)
        self.assertEqual(result["group_count"], 9)
        self.assertEqual(result["resources_with_candidate_paths"], 12)
        self.assertEqual(result["resources_without_paths"], 11)
        self.assertEqual(result["candidate_path_count"], 12)
        for flag in ("inventory_complete", "installed_paths_verified", "owner_contracts_verified",
                     "backup_admitted", "restore_verified", "activation_authorized"):
            self.assertIs(result[flag], False)

    def test_missing_or_duplicate_binding(self):
        original = self.data["bindings"].pop()
        with self.assertRaises(ValueError):
            self.verify()
        self.data["bindings"].append(original)
        self.data["bindings"].append(copy.deepcopy(original))
        with self.assertRaises(ValueError):
            self.verify()

    def test_shared_pre_push_is_explicit_direct_and_exact(self):
        row=self.row("worktrees")
        row.update(basis={"kind":"owner-source","repository":"fixture/repo","revision":"a"*40},
                   selectors=[{"path":"/home/fixture/Repos/example","id":"example","kind":"git-worktree"}])
        layout={"inactive":[],"owner":[1000,1000],"transfer":"direct-v1",
                "shared_pre_push":{"path":"/home/fixture/.config/git/arthexis/pre-push",
                                   "sha256":"b"*64,"members":["example"]}}
        row["git_layout"]=layout
        self.verify()
        for change in ({"path":"/home/fixture/.config/git/arthexis/post-commit"},
                       {"members":["missing"]},{"members":["example","example"]},{"sha256":"invalid"}):
            old=copy.deepcopy(layout["shared_pre_push"])
            layout["shared_pre_push"].update(change)
            with self.assertRaises(ValueError):self.verify()
            layout["shared_pre_push"]=old
        del layout["transfer"]
        with self.assertRaises(ValueError):self.verify()

    def test_kindle_archive_only_explicit_owner_selection(self):
        row = self.row("kindle-state")
        row["kindle_disposition"] = "archive-only-v1"
        with self.assertRaises(ValueError):
            self.verify()
        row.update(basis={"kind":"owner-source","repository":"fixture/kindle","revision":"a"*40},
                   selectors=[{"path":"/home/fixture/kindle/inbox","id":"inbox","kind":"directory"}])
        self.verify()
        row["kindle_disposition"] = "replay-unverified"
        with self.assertRaises(ValueError):
            self.verify()
        del row["kindle_disposition"]
        self.row("remote-jobs")["kindle_disposition"] = "archive-only-v1"
        with self.assertRaises(ValueError):
            self.verify()

    def test_inventory_graph_drift(self):
        self.inventory["unresolved"].append("additional required review")
        with self.assertRaises(ValueError):
            self.verify()
        self.data["inventory_sha256"] = selection.canonical_digest(self.inventory)
        self.graph["groups"].reverse()
        with self.assertRaises(ValueError):
            self.verify()

    def test_owner_or_method_mismatch(self):
        self.row("remote-jobs")["owner"] = "other"
        with self.assertRaises(ValueError):
            self.verify()
        self.row("remote-jobs")["owner"] = "gway-remote"
        self.row("remote-jobs")["method"] = "stable-tree"
        with self.assertRaises(ValueError):
            self.verify()

    def test_unsafe_noncanonical_or_volatile_path(self):
        selector = self.row("remote-jobs")["selectors"][0]
        for invalid in ("/", "/tmp/test", "/run/owner", "/dev/sda", "/proc/test",
                        "/var/tmp/private", "/media/test", "/mnt/test", "//var/lib/test",
                        "/var/lib//test", "/var/lib/../test", "/var/lib/./test",
                        "/var/lib/test/", "/var/lib/*.sqlite", "var/lib/test"):
            with self.subTest(invalid=invalid):
                selector["path"] = invalid
                with self.assertRaises(ValueError):
                    self.verify()

    def test_overlapping_candidate_scope(self):
        self.row("executor-jobs")["selectors"][0]["path"] = self.row("remote-jobs")["selectors"][0]["path"]
        with self.assertRaises(ValueError):
            self.verify()
        self.row("executor-jobs")["selectors"][0]["path"] = "/home/arthe/.codex/overlap.db"
        with self.assertRaises(ValueError):
            self.verify()

    def test_no_parent_as_single_worktree_or_raw_db_tree(self):
        self.row("worktrees")["selectors"][0]["kind"] = "directory"
        with self.assertRaises(ValueError):
            self.verify()
        self.row("worktrees")["selectors"][0]["kind"] = "repository-parent"
        self.row("remote-jobs")["selectors"][0]["kind"] = "directory"
        with self.assertRaises(ValueError):
            self.verify()

    def test_unresolved_cannot_be_empty_or_claim_admission(self):
        self.row("kindle-state")["unresolved"] = []
        with self.assertRaises(ValueError):
            self.verify()
        self.row("kindle-state")["unresolved"] = ["owner review"]
        self.data["backup_admitted"] = True
        with self.assertRaises(ValueError):
            self.verify()

    def test_private_selection_can_have_exact_owner_pin(self):
        row = self.row("kindle-state")
        row["basis"] = {"kind": "owner-source", "repository": "fixture/owner", "revision": "a"*40}
        row["selectors"] = [{"id": "inbox", "kind": "directory", "path": "/private/fixture/inbox"}]
        self.assertEqual(self.verify()["candidate_path_count"], 13)
        row["basis"]["revision"] = "main"
        with self.assertRaises(ValueError):
            self.verify()

    def test_owner_selected_exact_databases_and_worktrees(self):
        basis = {"kind": "owner-source", "repository": "fixture/owner", "revision": "a"*40}
        for key, selectors in (
            ("codex-primary", [
                {"id": "ledger", "kind": "sqlite", "path": "/private/codex/ledger.db"},
                {"id": "history", "kind": "sqlite", "path": "/private/codex/history.db"}]),
            ("worktrees", [
                {"id": "ordinary", "kind": "git-worktree", "path": "/private/repos/ordinary"},
                {"id": "linked", "kind": "git-worktree", "path": "/private/repos/linked"}])):
            row = self.row(key)
            row["selectors"] = selectors
            with self.assertRaises(ValueError):
                self.verify()  # Historical candidates cannot assert exact selection.
            row["basis"] = dict(basis)
            self.assertFalse(self.verify()["installed_paths_verified"])
        self.assertEqual(self.verify()["candidate_path_count"], 14)
        self.row("worktrees")["selectors"].append(
            {"id": "parent", "kind": "repository-parent", "path": "/other/repos"})
        with self.assertRaises(ValueError):
            self.verify()
        self.row("worktrees")["selectors"].pop()
        self.row("codex-primary")["selectors"].append(
            {"id": "root", "kind": "discovery-root", "path": "/other/codex"})
        with self.assertRaises(ValueError):
            self.verify()

    def test_no_live_filesystem_observation(self):
        # Success does not depend on a user's machine or any actual node.
        self.row("remote-jobs")["selectors"][0]["path"] = "/does-not-exist/fixture.db"
        self.assertFalse(self.verify()["installed_paths_verified"])
