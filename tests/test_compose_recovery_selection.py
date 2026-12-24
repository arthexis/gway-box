import contextlib
import copy
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "compose", ROOT / "scripts/compose-recovery-selection.py")
compose = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compose)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class PrivateSelectionTests(unittest.TestCase):
    def setUp(self):
        d = ROOT / "docs/recovery"
        self.inputs = [d / name for name in ("gway-001.resources.json",
                      "gway-001.dependencies.json", "gway-001.selection.json")]
        self.data, self.graph, self.baseline = [json.loads(p.read_text()) for p in self.inputs]
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.private = Path(temp.name).resolve()
        self.handoff = {
            "schema_version": 1, "box_id": self.data["box_id"],
            "base_selection_sha256": compose.selection.canonical_digest(self.baseline),
            "owner": "kindle-postbox", "repository": "fixture/owner", "revision": "a"*40,
            "changes": [{"resource": "kindle-state",
                         "selectors": [{"id": "inbox", "kind": "directory",
                                        "path": "/private/synthetic-inbox"}],
                         "reason": "fixture-private-reason"}],
        }

    def build(self, *handoffs):
        return compose.compose(self.data, self.graph, self.baseline, list(handoffs))

    def write_handoff(self, content=None, name="handoff.json"):
        path = self.private / name
        path.write_text(json.dumps(content if content is not None else self.handoff))
        path.chmod(0o600)
        return path

    def cli(self, handoff, out):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = compose.main([*map(str, self.inputs), "--handoff", str(handoff),
                                   "--output", str(out)])
        return result, json.loads(stdout.getvalue())

    def test_private_plan_preserves_all_required_resources_and_obligations(self):
        original = copy.deepcopy(self.baseline)
        result, receipt = self.build(self.handoff)
        self.assertEqual(self.baseline, original)
        self.assertEqual(len(result["bindings"]), 23)
        old = next(row for row in original["bindings"] if row["id"] == "kindle-state")
        new = next(row for row in result["bindings"] if row["id"] == "kindle-state")
        self.assertEqual(new["owner"], old["owner"])
        self.assertEqual(new["method"], old["method"])
        self.assertEqual(new["unresolved"][:-1], old["unresolved"])
        self.assertEqual(new["basis"]["revision"], "a"*40)
        self.assertEqual(receipt["amended_resource_count"], 1)
        self.assertEqual(receipt["resources_without_paths"], 10)
        for flag in ("inventory_complete", "owner_contracts_verified", "backup_admitted",
                     "restore_verified", "activation_authorized", "owner_handoffs_authenticated"):
            self.assertIs(receipt[flag], False)
        self.assertNotIn("synthetic-inbox", json.dumps(receipt))
        self.assertNotIn("fixture-private-reason", json.dumps(receipt))

    def test_replace_historical_selector_and_retain_review_obligations(self):
        h = copy.deepcopy(self.handoff)
        h.update(owner="gway-agent-ops", repository="fixture/agent")
        h["changes"] = [
            {"resource": "codex-primary", "reason": "owner-reviewed selection candidate",
             "selectors": [{"id": "ledger", "kind": "sqlite", "path": "/private/ledger.db"},
                           {"id": "history", "kind": "sqlite", "path": "/private/history.db"}]}]
        new, receipt = self.build(self.handoff, h)
        self.assertEqual(receipt["amended_resource_count"], 2)
        row = next(row for row in new["bindings"] if row["id"] == "codex-primary")
        self.assertEqual(len(row["selectors"]), 2)
        self.assertNotIn("discovery-root", [s["kind"] for s in row["selectors"]])
        self.assertGreaterEqual(len(row["unresolved"]), 2)

    def test_composed_plan_observed_and_reviewed_without_authority(self):
        exact = copy.deepcopy(self.handoff)
        exact.update(owner="repository-owners", repository="fixture/worktrees")
        exact["changes"] = [{
            "resource": "worktrees", "reason": "explicit owner-selected fixture worktree",
            "selectors": [{"id": "repo", "kind": "git-worktree", "path": "/private/repos/repo"}]}]
        plan, receipt = self.build(self.handoff, exact)
        root = self.private / "root"
        root.mkdir(mode=0o700)
        (root / "private/synthetic-inbox").mkdir(parents=True)
        (root / "private/repos/repo/.git").mkdir(parents=True)
        observer = load("observe-recovery-selection")
        reviewer = load("review-recovery-observation")
        observation = observer.observe(root, self.data, self.graph, plan)
        reviewed = reviewer.review(self.data, self.graph, plan, observation)
        self.assertEqual(receipt["selection_sha256"], reviewed["selection_sha256"])
        self.assertTrue(reviewed["observation_structure_verified"])
        self.assertFalse(reviewed["observation_attested"])
        self.assertFalse(reviewed["backup_admitted"])
        rows = {row["resource"]: row for group in reviewed["groups"] for row in group["resources"]}
        for key in ("kindle-state", "worktrees"):
            self.assertEqual(rows[key]["review_state"], "owner-review-required")
            self.assertFalse(rows[key]["resource_resolved"])
        self.assertNotIn("/private/", json.dumps(reviewed))

    def test_reject_foreign_stale_duplicate_unknown_and_omissions(self):
        for field, value in (("owner", "gway-box"), ("revision", "main"),
                             ("base_selection_sha256", "0"*64), ("box_id", "other-box")):
            with self.subTest(field=field):
                bad = {**self.handoff, field: value}
                with self.assertRaises(ValueError):
                    self.build(bad)
        for field, value in (("resource", "unknown"), ("selectors", []),
                             ("reason", "")):
            with self.subTest(field=field):
                h = copy.deepcopy(self.handoff)
                h["changes"][0][field] = value
                with self.assertRaises(ValueError):
                    self.build(h)
        with self.assertRaises(ValueError):
            self.build(self.handoff, self.handoff)
        bad = copy.deepcopy(self.handoff)
        bad["changes"][0]["selectors"][0]["path"] = "/home/arthe/.codex/overlap"
        with self.assertRaises(ValueError):
            self.build(bad)
        bad = copy.deepcopy(self.handoff)
        bad["authenticated"] = True
        with self.assertRaises(ValueError):
            self.build(bad)

    def test_cli_private_exclusive_output_non_sensitive_receipt(self):
        h = self.write_handoff()
        out = self.private / "selection.json"
        code, receipt = self.cli(h, out)
        self.assertEqual(code, 0)
        self.assertEqual(out.stat().st_mode & 0o777, 0o600)
        self.assertEqual(receipt["selection_sha256"],
                         compose.selection.canonical_digest(json.loads(out.read_text())))
        self.assertNotIn("synthetic-inbox", json.dumps(receipt))
        content = out.read_bytes()
        self.assertEqual(self.cli(h, out)[0], 2)
        self.assertEqual(out.read_bytes(), content)
        self.assertEqual(sorted(p.name for p in self.private.iterdir()), ["handoff.json", "selection.json"])

    def test_private_inputs_and_output_reject_links_and_public_permissions(self):
        h = self.write_handoff()
        out = self.private / "selection.json"
        h.chmod(0o644)
        self.assertEqual(self.cli(h, out)[0], 2)
        h.chmod(0o600)
        link = self.private / "link.json"
        link.symlink_to(h)
        self.assertEqual(self.cli(link, out)[0], 2)
        out.symlink_to(h)
        content = h.read_bytes()
        self.assertEqual(self.cli(h, out)[0], 2)
        self.assertEqual(h.read_bytes(), content)
        out.unlink()
        public = self.private / "public"
        public.mkdir(mode=0o755)
        self.assertEqual(self.cli(h, public / "selection.json")[0], 2)
        self.assertFalse((public / "selection.json").exists())


if __name__ == "__main__":
    unittest.main()
