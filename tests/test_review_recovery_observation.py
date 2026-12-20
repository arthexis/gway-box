import contextlib
from copy import deepcopy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


observer = load("observe-recovery-selection")
reviewer = load("review-recovery-observation")


class ObservationReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        d = ROOT / "docs/recovery"
        self.data, self.graph, self.plan = (
            json.loads((d / name).read_text()) for name in
            ("gway-001.resources.json", "gway-001.dependencies.json", "gway-001.selection.json"))
        self.paths = {
            row["id"]: self.root / row["selectors"][0]["path"].lstrip("/")
            for row in self.plan["bindings"] if row["selectors"]
        }

    def observed(self, **kwargs):
        return observer.observe(self.root, self.data, self.graph, self.plan, **kwargs)

    def review(self, obs):
        return reviewer.review(self.data, self.graph, self.plan, obs)

    def row(self, report, resource):
        return next(row for group in report["groups"] for row in group["resources"]
                    if row["resource"] == resource)

    def test_observation_routes_all_resources_and_never_resolves(self):
        path = self.paths["remote-jobs"]
        path.parent.mkdir(parents=True)
        path.write_text("fixture content must not appear")
        result = self.review(self.observed())
        self.assertEqual(result["resource_review_counts"], {
            "selector-required": 12, "candidate-reconciliation-required": 10,
            "owner-review-required": 1})
        self.assertEqual(self.row(result, "remote-jobs")["owner"], "gway-remote")
        self.assertEqual(self.row(result, "remote-jobs")["review_state"], "owner-review-required")
        self.assertEqual(self.row(result, "kindle-state")["review_state"], "selector-required")
        self.assertEqual(self.row(result, "reports-auth")["review_state"],
                         "candidate-reconciliation-required")
        self.assertEqual(len(result["groups"]), 9)
        self.assertEqual(sum(len(g["resources"]) for g in result["groups"]), 23)
        self.assertTrue(all(not g["group_resolved"] for g in result["groups"]))
        self.assertTrue(all(not r["resource_resolved"] for g in result["groups"]
                            for r in g["resources"]))
        self.assertIs(result["observation_structure_verified"], True)
        self.assertIs(result["observation_attested"], False)
        for flag in reviewer.FALSE_FLAGS:
            self.assertIs(result[flag], False)
        output = json.dumps(result)
        self.assertNotIn(str(self.root), output)
        self.assertNotIn("fixture content", output)

    def test_partial_enumeration_is_reconciliation_not_present_review(self):
        repos = self.paths["worktrees"]
        repos.mkdir(parents=True)
        for n in range(5):
            (repos / ("private-repo-" + str(n))).mkdir()
        result = self.review(self.observed(max_entries=1))
        self.assertEqual(self.row(result, "worktrees")["review_state"],
                         "candidate-reconciliation-required")
        self.assertNotIn("private-repo", json.dumps(result))

    def test_present_bounded_enumeration_still_requires_owner_review(self):
        repos = self.paths["worktrees"]
        (repos / "private-name" / ".git").mkdir(parents=True)
        result = self.review(self.observed())
        self.assertEqual(self.row(result, "worktrees")["review_state"], "owner-review-required")
        self.assertFalse(result["inventory_complete"])
        self.assertNotIn("private-name", json.dumps(result))

    def test_reject_rebinding_or_overclaimed_status(self):
        result = self.observed()
        changes = (
            ("box_id", "other-node"), ("scope", "unknown"),
            ("selection_sha256", "0" * 64), ("inventory_complete", True),
            ("owner_contracts_verified", 0), ("observation_attested", True),
            ("observed_at", "2000-01-01T00:00:00+00:00"),
            ("elapsed_ms", True),
        )
        for key, value in changes:
            with self.subTest(key=key):
                obs = deepcopy(result)
                obs[key] = value
                with self.assertRaises(ValueError):
                    self.review(obs)

    def test_reject_incomplete_duplicate_and_reordered_resources(self):
        result = self.observed()
        for mutate in (
            lambda r: r["resources"].pop(),
            lambda r: r["resources"].__setitem__(1, r["resources"][0]),
            lambda r: r["resources"].reverse(),
        ):
            obs = deepcopy(result)
            mutate(obs)
            with self.assertRaises(ValueError):
                self.review(obs)

    def test_reject_missing_altered_and_untrusted_selector_fields(self):
        original = self.observed()
        index = next(i for i, r in enumerate(original["resources"]) if r["selectors"])
        for field, value in (
            ("id", "wrong-candidate"), ("kind", "file"),
            ("status", "untrusted-private-text"), ("path", "/secret/path"),
            ("enumeration", {}),
        ):
            obs = deepcopy(original)
            obs["resources"][index]["selectors"][0][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.review(obs)
        obs = deepcopy(original)
        obs["resources"][index]["selectors"] = []
        with self.assertRaises(ValueError):
            self.review(obs)

    def test_reject_tampered_totals_and_enum_claims(self):
        repos = self.paths["worktrees"]
        (repos / "fixture" / ".git").mkdir(parents=True)
        original = self.observed()
        for totals in ({}, {"missing": True}, {"unknown": 1}):
            obs = deepcopy(original)
            obs["candidate_status_counts"] = totals
            with self.assertRaises(ValueError):
                self.review(obs)
        index = next(i for i, r in enumerate(original["resources"])
                     if r["resource"] == "worktrees")
        for key, value in (
            ("bounded_enumeration_complete", False),
            ("owner_discovery_verified", True),
            ("counts", {"git_directory_candidates": True}),
            ("counts", {"secret-path": 1}),
            ("counts", {"git_directory_candidates": 10001}),
            ("limits_or_uncertainties", {"unverified": 1}),
        ):
            obs = deepcopy(original)
            obs["resources"][index]["selectors"][0]["enumeration"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.review(obs)

    def test_cli_rejects_untrusted_text_without_exporting(self):
        d = ROOT / "docs/recovery"
        bad = self.root / "bad.json"
        result = self.observed()
        result["scope"] = "secret arbitrary text"
        bad.write_text(json.dumps(result))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = reviewer.main([str(d / "gway-001.resources.json"),
                                str(d / "gway-001.dependencies.json"),
                                str(d / "gway-001.selection.json"), str(bad)])
        self.assertEqual(rc, 2)
        self.assertNotIn("secret", out.getvalue())


if __name__ == "__main__":
    unittest.main()
