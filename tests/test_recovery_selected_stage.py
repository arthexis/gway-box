import contextlib
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("selected_stage", ROOT / "scripts/recovery-selected-stage.py")
selected = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selected)
digest = selected._digest


class Proof:
    def recheck(self):
        return True


class SelectedStageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir(mode=0o700)
        self.dest = self.root / "stage"
        for name in ("config-one", "config-two"):
            folder = self.source / name
            folder.mkdir(mode=0o700)
            (folder / "epoch").write_text("17")
        self.db = self.source / "state.db"
        with contextlib.closing(sqlite3.connect(self.db)) as db, db:
            db.execute("create table state(epoch integer)")
            db.execute("insert into state values(17)")
        self.history = self.source / "history"
        self.history.write_text("17")
        self.inventory = {"schema_version": 1, "box_id": "gway-fixture-selected",
            "resources": [
                {"id": "config", "owner": "box", "method": "stable-tree", "scope": "disposable config"},
                {"id": "database", "owner": "agent", "method": "sqlite", "scope": "disposable database"},
                {"id": "history", "owner": "agent", "method": "owner-contract", "scope": "disposable history"}],
            "groups": [
                {"id": "system-rebuild", "members": ["config"], "required_evidence": "config restored"},
                {"id": "developer-continuation", "members": ["database", "history"],
                 "required_evidence": "matching restored epoch"}],
            "unresolved": ["fixture only; not installed owner evidence"]}
        self.graph = {"schema_version": 1, "box_id": self.inventory["box_id"], "groups": [
            {"id": "developer-continuation", "requires": ["system-rebuild"]},
            {"id": "system-rebuild", "requires": []}]}
        paths = {"config": [("one", "directory", self.source / "config-one"),
                            ("two", "directory", self.source / "config-two")],
                 "database": [("db", "sqlite", self.db)],
                 "history": [("data", "file", self.history)]}
        self.selection = {"schema_version": 1, "box_id": self.inventory["box_id"],
            "inventory_sha256": digest(self.inventory), "dependencies_sha256": digest(self.graph),
            "bindings": [{"id": row["id"], "owner": row["owner"], "method": row["method"],
                          "basis": {"kind": "owner-source", "repository": "fixture/data", "revision": "a"*40},
                          "selectors": [{"id": i, "kind": k, "path": str(p)} for i, k, p in paths[row["id"]]],
                          "unresolved": ["reviewed fixture constraints"]} for row in self.inventory["resources"]],
            "unresolved": ["independent fixture review"]}
        self.approval = {"schema_version": 1, "box_id": self.selection["box_id"],
            "selection_sha256": digest(self.selection), "inventory_review_sha256": "a"*64,
            "resources": [{"id": b["id"], "binding_sha256": digest(b), "owner_evidence_sha256": "b"*64}
                          for b in self.selection["bindings"]],
            "groups": [{"id": row["id"], "owner_restore_evidence_sha256": "c"*64} for row in self.graph["groups"]]}
        self.policy = json.loads((ROOT / "docs/recovery/gway-001.example.json").read_text())
        self.policy["storage"].update(generation_strategy="independent-media", preserve_last_good=True)
        self.policy.update(box_id=self.selection["box_id"], enabled=True)
        self.policy["schedule"].update(time="12:00", window_end="16:00")
        self.policy["content"]["include"] = [str(self.source)]
        self.clock = patch.object(selected, "datetime", wraps=datetime)
        self.clock.start().now.return_value = datetime(2026, 12, 20, 18, 5, tzinfo=timezone.utc)
        self.addCleanup(self.clock.stop)
        self.events = []
        self.witness = {}
        self.exit_effect = lambda: None
        self.kw = dict(inventory=self.inventory, dependencies=self.graph, selection=self.selection,
            approval=self.approval, approved_sha256=digest(self.approval), request_id="d"*32,
            estimated_seconds=120, minimum_free_bytes=1, admission=self.admission,
            scopes={row["id"]: lambda directory, attempt, key=row["id"]: self.scope(key) for row in self.graph["groups"]},
            verifiers={"system-rebuild": self.config_replay, "developer-continuation": self.coupled_replay},
            owner_adapters={"history": selected.SelectedOwnerAdapter("agent", "owner-contract",
                digest(self.selection["bindings"][2]), self.capture_history)})
        self.policy_pins()

    def policy_pins(self):
        self.kw["policy_raw"] = selected.supervisor.canonical_json(self.policy)
        self.kw["policy_sha256"] = selected.supervisor.digest(self.kw["policy_raw"])

    def refresh_review(self):
        self.approval["selection_sha256"] = digest(self.selection)
        for approval, binding in zip(self.approval["resources"], self.selection["bindings"]):
            approval["binding_sha256"] = digest(binding)
        self.kw["approved_sha256"] = digest(self.approval)

    @contextlib.contextmanager
    def admission(self, pins, stage_binding):
        self.events.append("outer-enter")
        owner = self
        class Held:
            def recheck(self):
                return {**pins, "staging_binding": stage_binding,
                        **{key: True for key in selected.REQUIRED_HELD_CHECKS}, **owner.witness}
        yield Held()
        self.events.append("outer-exit")
        self.exit_effect()

    @contextlib.contextmanager
    def scope(self, key):
        self.events.append(("enter", key))
        yield Proof()
        self.events.append(("exit", key))

    def capture_history(self, binding, captured, restored, remaining, proof):
        self.assertTrue(proof.recheck())
        self.assertGreater(remaining, 0)
        shutil.copyfile(binding["selectors"][0]["path"], captured)
        shutil.copyfile(captured, restored)

    def config_replay(self, restored, deps):
        return not deps and all((restored["config"] / name / "epoch").read_text() == "17"
                                for name in ("one", "two"))

    def coupled_replay(self, restored, deps):
        with contextlib.closing(sqlite3.connect((restored["database"] / "db").as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            epoch = db.execute("select epoch from state").fetchone()[0]
        return str(epoch) == restored["history"].read_text() == (
            deps["system-rebuild"]["config"] / "one" / "epoch").read_text()

    def stage(self):
        return selected.execute_selected_stage(self.dest, **self.kw)

    def assert_deferred_before_stage(self):
        with self.assertRaises((ValueError, OSError)):
            self.stage()
        self.assertFalse(self.dest.exists())

    def test_real_selected_native_and_owner_capture(self):
        result = self.stage()
        self.assertEqual(result["status"], "selected-stage-verified")
        self.assertTrue(result["outer_scope_exit_verified"])
        self.assertFalse(result["backup_admitted"])
        self.assertFalse(result["production_last_good"])
        self.assertFalse(result["boot_tested"])
        self.assertEqual(result["execution_receipt_sha256"],
                         selected.supervisor.digest((self.dest / "execution.json").read_bytes()))
        self.assertEqual(self.events, ["outer-enter", ("enter", "system-rebuild"), ("exit", "system-rebuild"),
                                      ("enter", "developer-continuation"), ("exit", "developer-continuation"), "outer-exit"])
        with self.assertRaises(ValueError):
            self.stage()

    def test_no_private_review(self):
        self.kw["approved_sha256"] = "0"*64
        self.assert_deferred_before_stage()

    def test_missing_resource_review(self):
        self.approval["resources"].pop()
        self.kw["approved_sha256"] = digest(self.approval)
        self.assert_deferred_before_stage()

    def test_historical_candidates_are_not_authority(self):
        self.selection["bindings"][0]["basis"] = {"kind": "historical-inventory"}
        self.refresh_review()
        self.assert_deferred_before_stage()

    def test_unavailable_owner_adapter(self):
        self.kw["owner_adapters"] = {}
        self.assert_deferred_before_stage()

    def test_partial_owner_guard_cannot_admit(self):
        self.witness["root_package_lock_held"] = False
        self.assert_deferred_before_stage()

    def test_policy_pin_mismatch(self):
        self.kw["policy_sha256"] = "0"*64
        self.assert_deferred_before_stage()

    def test_policy_scope_exclusion(self):
        self.policy["content"]["exclude"].append(str(self.source / "config-one" / "*"))
        self.policy_pins()
        self.assert_deferred_before_stage()

    def test_policy_scope_include_missing(self):
        self.policy["content"]["include"] = [str(self.source / "config-one")]
        self.policy_pins()
        self.assert_deferred_before_stage()

    def test_outside_window(self):
        selected.datetime.now.return_value = datetime(2026, 12, 20, 17, 59, tzinfo=timezone.utc)
        self.assert_deferred_before_stage()

    def test_insufficient_staging_capacity(self):
        self.kw["minimum_free_bytes"] = 10**30
        self.assert_deferred_before_stage()

    def test_outer_proof_lost_after_capture(self):
        def capture(*args):
            self.capture_history(*args)
            self.witness["customer_impact_clear"] = False
        self.kw["owner_adapters"]["history"].execute = capture
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.dest / "receipt.json").exists())
        self.assertFalse((self.dest / "execution.json").exists())

    def test_source_replaced_during_capture(self):
        def capture(*args):
            self.capture_history(*args)
            self.history.rename(self.source / "old")
            self.history.write_text("17")
        self.kw["owner_adapters"]["history"].execute = capture
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.dest / "execution.json").exists())

    def test_outer_exit_failure_cannot_publish_execution(self):
        def failure():
            raise RuntimeError("uncertain owner cleanup")
        self.exit_effect = failure
        with self.assertRaises(RuntimeError):
            self.stage()
        self.assertTrue((self.dest / "receipt.json").exists())
        self.assertFalse((self.dest / "execution.json").exists())

    def test_outer_exit_mutation_detected(self):
        self.exit_effect = lambda: (self.dest / "developer-continuation/history/restored").write_text("18")
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.dest / "execution.json").exists())


if __name__ == "__main__":
    unittest.main()
