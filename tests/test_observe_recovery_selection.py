import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("observation", ROOT / "scripts/observe-recovery-selection.py")
observation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(observation)


class ObserveSelectionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        data = ROOT / "docs/recovery"
        self.inventory, self.graph, self.plan = (
            json.loads((data / name).read_text()) for name in
            ("gway-001.resources.json", "gway-001.dependencies.json", "gway-001.selection.json"))

    def path(self, resource):
        row = next(r for r in self.plan["bindings"] if r["id"] == resource)
        return self.root / row["selectors"][0]["path"].lstrip("/")

    def file(self, path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"not a real database or private material")

    def run_observation(self, **kwargs):
        return observation.observe(self.root, self.inventory, self.graph, self.plan, **kwargs)

    def result(self, outcome, resource):
        row = next(r for r in outcome["resources"] if r["resource"] == resource)
        return row["selectors"][0]

    def test_observations_and_no_claims(self):
        self.file(self.path("remote-jobs"))
        self.path("executor-jobs").mkdir(parents=True)
        self.path("reports-auth").parent.mkdir(parents=True)
        (self.path("reports-auth")).symlink_to(self.path("remote-jobs"))
        result = self.run_observation()
        self.assertEqual(self.result(result, "remote-jobs")["status"], "present-metadata-only")
        self.assertEqual(self.result(result, "executor-jobs")["status"], "wrong-type")
        self.assertEqual(self.result(result, "reports-auth")["status"], "symlink-not-followed")
        self.assertEqual(self.result(result, "reports-warehouse")["status"], "missing")
        self.assertEqual(result["selection_sha256"], observation.selection.canonical_digest(self.plan))
        self.assertEqual(len(result["resources"]), 22)
        for flag in ("node_identity_verified", "installed_paths_verified", "inventory_complete",
                     "owner_contracts_verified", "backup_admitted", "restore_verified",
                     "activation_authorized"):
            self.assertIs(result[flag], False)
        self.assertTrue(all(not row["resource_resolved"] for row in result["resources"]))

    def test_metadata_only_database_and_repo_candidates(self):
        home = self.path("codex-primary")
        self.file(home / "nested" / "private-name.sqlite")
        self.file(home / "nested" / "private-name.sqlite-wal")
        self.file(home / "other.db")
        repos = self.path("worktrees")
        (repos / "private-repository" / ".git").mkdir(parents=True)
        self.file(repos / "linked-repository" / ".git")
        (repos / "plain").mkdir()
        # No regular resource file should be opened. os.open is only invoked
        # for directory descriptors (metadata document reads happen separately).
        original = os.open
        def only_dirs(path, flags, *args, **kwargs):
            self.assertTrue(flags & os.O_DIRECTORY)
            return original(path, flags, *args, **kwargs)
        with patch.object(observation.os, "open", side_effect=only_dirs):
            result = self.run_observation()
        discovered = self.result(result, "codex-primary")["enumeration"]
        self.assertEqual(discovered["counts"], {
            "database_name_candidates": 2, "sidecar_name_candidates": 1})
        self.assertFalse(discovered["owner_discovery_verified"])
        self.assertTrue(discovered["bounded_enumeration_complete"])
        git = self.result(result, "worktrees")["enumeration"]["counts"]
        self.assertEqual(git, {"git_directory_candidates": 1, "git_file_candidates": 1,
                               "other_directories": 1})
        public = json.dumps(result)
        for private in ("private-name", "private-repository", "linked-repository", str(self.root)):
            self.assertNotIn(private, public)

    def test_inaccessible_is_not_missing(self):
        self.file(self.path("mail-index"))
        with patch.object(observation, "access_hint", return_value=False):
            result = self.run_observation()
        self.assertEqual(self.result(result, "mail-index")["status"], "inaccessible")

    def test_no_symlink_ancestors(self):
        p = self.root / "var"
        p.symlink_to("/var", target_is_directory=True)
        result = self.run_observation()
        self.assertEqual(self.result(result, "remote-jobs")["status"], "symlink-not-followed")

    def test_enumeration_partial_on_bounds(self):
        root = self.path("codex-primary")
        for i in range(4):
            self.file(root / ("item%d.db" % i))
        result = self.run_observation(max_entries=2)
        discovered = self.result(result, "codex-primary")["enumeration"]
        self.assertFalse(discovered["bounded_enumeration_complete"])
        self.assertEqual(discovered["limits_or_uncertainties"]["enumeration-bound"], 1)

    def test_enumeration_budget_shared_and_exact_paths_probed_first(self):
        for i in range(12):
            (self.path("worktrees") / ("repo%d" % i) / ".git").mkdir(parents=True)
            self.file(self.path("codex-primary") / ("primary%d.db" % i))
            self.file(self.path("codex-agent") / ("agent%d.db" % i))
        self.file(self.path("mail-index"))
        result = self.run_observation(max_entries=6)
        for resource, kind in (("worktrees", "git_directory_candidates"),
                               ("codex-primary", "database_name_candidates"),
                               ("codex-agent", "database_name_candidates")):
            found = self.result(result, resource)["enumeration"]
            self.assertEqual(found["counts"][kind], 2)
            self.assertEqual(found["limits_or_uncertainties"], {"enumeration-bound": 1})
            self.assertFalse(found["bounded_enumeration_complete"])
        self.assertEqual(self.result(result, "mail-index")["status"], "present-metadata-only")

    def test_unused_quota_passes_to_following_roots(self):
        (self.path("worktrees") / "repo" / ".git").mkdir(parents=True)
        for i in range(8):
            self.file(self.path("codex-agent") / ("item%d.db" % i))
        result = self.run_observation(max_entries=9)
        first = self.result(result, "worktrees")["enumeration"]
        last = self.result(result, "codex-agent")["enumeration"]
        self.assertEqual(first["counts"], {"git_directory_candidates": 1})
        self.assertEqual(last["counts"], {"database_name_candidates": 8})
        self.assertTrue(last["bounded_enumeration_complete"])
        self.assertEqual(self.result(result, "codex-primary")["status"], "missing")

    def test_tiny_budget_remains_a_global_bound(self):
        for i in range(4):
            (self.path("worktrees") / ("repo%d" % i) / ".git").mkdir(parents=True)
            self.file(self.path("codex-primary") / ("primary%d.db" % i))
            self.file(self.path("codex-agent") / ("agent%d.db" % i))
        result = self.run_observation(max_entries=1)
        found = [self.result(result, resource)["enumeration"] for resource in
                 ("worktrees", "codex-primary", "codex-agent")]
        self.assertEqual(sum(sum(row["counts"].values()) for row in found), 1)
        self.assertTrue(all(not row["bounded_enumeration_complete"] for row in found))

    def test_timeout_slices_leave_time_for_later_roots(self):
        clock = [0.0]
        with patch.object(observation.time, "monotonic", side_effect=lambda: clock[0]):
            total = observation.Budget(12, 10)
            first = total.share(3)
            self.assertEqual(first.deadline, 4)
            first.check(entry=True)
            clock[0] = 4
            with self.assertRaisesRegex(observation.ObservationError, "deadline-exceeded"):
                first.check(entry=True)
            later = total.share(2)
            self.assertEqual(later.deadline, 8)
            self.assertEqual(later.max_entries, 5)
            later.check(entry=True)
            self.assertEqual(total.entries, 2)

    def test_explicit_owner_selected_database_and_worktree_metadata(self):
        basis = {"kind": "owner-source", "repository": "fixture/owner", "revision": "a"*40}
        for row in self.plan["bindings"]:
            if row["id"] == "codex-primary":
                row["basis"] = dict(basis)
                row["selectors"] = [
                    {"id": "ledger", "kind": "sqlite", "path": "/private/primary/ledger.db"},
                    {"id": "history", "kind": "sqlite", "path": "/private/primary/history.db"}]
            elif row["id"] == "worktrees":
                row["basis"] = dict(basis)
                row["selectors"] = [
                    {"id": "ordinary", "kind": "git-worktree", "path": "/private/repos/ordinary"},
                    {"id": "linked", "kind": "git-worktree", "path": "/private/repos/linked"},
                    {"id": "invalid", "kind": "git-worktree", "path": "/private/repos/invalid"},
                    {"id": "symlink", "kind": "git-worktree", "path": "/private/repos/symlink"}]
        self.file(self.root / "private/primary/ledger.db")
        (self.root / "private/repos/ordinary/.git").mkdir(parents=True)
        self.file(self.root / "private/repos/linked/.git")
        (self.root / "private/repos/invalid").mkdir()
        (self.root / "private/repos/symlink").mkdir()
        (self.root / "private/repos/symlink/.git").symlink_to("/outside")
        original = os.open
        def only_dirs(path, flags, *args, **kwargs):
            self.assertTrue(flags & os.O_DIRECTORY)
            return original(path, flags, *args, **kwargs)
        with patch.object(observation.os, "open", side_effect=only_dirs):
            result = self.run_observation(max_entries=1)
        rows = {row["resource"]: row["selectors"] for row in result["resources"]}
        self.assertEqual([s["status"] for s in rows["codex-primary"]],
                         ["present-metadata-only", "missing"])
        self.assertEqual([s["status"] for s in rows["worktrees"]],
                         ["present-metadata-only", "present-metadata-only",
                          "wrong-type", "symlink-not-followed"])
        self.assertNotIn("enumeration", rows["worktrees"][0])
        self.assertNotIn("/private/", json.dumps(result))

    def test_discovery_symlink_partial(self):
        root = self.path("codex-primary")
        root.mkdir(parents=True)
        (root / "private-link").symlink_to("/home", target_is_directory=True)
        found = self.result(self.run_observation(), "codex-primary")["enumeration"]
        self.assertFalse(found["bounded_enumeration_complete"])
        self.assertEqual(found["limits_or_uncertainties"]["symlink-not-followed"], 1)

    def test_cross_device_and_changed_metadata(self):
        self.file(self.path("remote-jobs"))
        actual = observation.inspected_stat
        def changed(fd, name, device):
            if name == "jobs.sqlite3":
                raise observation.ObservationError("cross-device-not-inspected")
            return actual(fd, name, device)
        with patch.object(observation, "inspected_stat", side_effect=changed):
            self.assertEqual(self.result(self.run_observation(), "remote-jobs")["status"],
                             "cross-device-not-inspected")
        actual = observation.access_hint
        target = self.path("remote-jobs")
        def replace(fd, name, directory):
            if name == "jobs.sqlite3":
                target.unlink()
                target.write_bytes(b"replacement")
            return actual(fd, name, directory)
        with patch.object(observation, "access_hint", side_effect=replace):
            self.assertEqual(self.result(self.run_observation(), "remote-jobs")["status"],
                             "metadata-changed")

    def test_explicit_installed_flag_and_private_fixture(self):
        with self.assertRaises(ValueError):
            observation.observe(Path("/"), self.inventory, self.graph, self.plan)
        with self.assertRaises(ValueError):
            self.run_observation(installed=True)
        self.root.chmod(0o755)
        with self.assertRaises(ValueError):
            self.run_observation()

    def test_reject_invalid_plan_before_open(self):
        self.plan["bindings"].pop()
        with patch.object(observation.os, "open") as opened:
            with self.assertRaises(ValueError):
                self.run_observation()
            opened.assert_not_called()


if __name__ == "__main__":
    unittest.main()
