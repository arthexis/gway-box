import contextlib
import hashlib
import importlib.util
import json
from pathlib import Path
import os
import shutil
import sqlite3
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


supervisor = load("recovery-supervisor")
quiescence = load("recovery-quiescence")


class Proof:
    valid = True

    def recheck(self):
        return self.valid


class Adapter:
    def __init__(self):
        self.states = {"fixture-worker.service": "active", "fixture-trigger.timer": "active",
                       "fixture-disabled.path": "inactive"}
        self.effects = []
        self.break_stop = False
        self.break_start = False
        self.exit_stop = False

    def observe(self, unit):
        return self.states[unit]

    def stop(self, unit):
        self.effects.append(("stop", unit))
        self.states[unit] = "inactive"
        if self.exit_stop:
            os._exit(73)
        if self.break_stop:
            raise RuntimeError("stop returned error after effect")

    def start(self, unit):
        self.effects.append(("start", unit))
        if self.break_start:
            raise RuntimeError("start failed")
        self.states[unit] = "active"


class QuiescenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.adapter = Adapter()
        self.proof = Proof()
        self.plan = {"fixture-worker.service": [], "fixture-trigger.timer": ["fixture-worker.service"],
                     "fixture-disabled.path": ["fixture-worker.service"]}
        self.kw = dict(attempt="a"*64, plan=self.plan, allowed=set(self.plan),
                       adapter=self.adapter, proof=self.proof)

    def read(self):
        return json.loads((self.root / "quiescence.json").read_text())

    def test_dependency_order_and_original_state(self):
        with quiescence.pause(self.root, **self.kw):
            self.assertEqual(set(self.adapter.states.values()), {"inactive"})
            self.assertEqual(self.read()["status"], "pending")
        self.assertEqual(self.adapter.effects, [
            ("stop", "fixture-trigger.timer"), ("stop", "fixture-worker.service"),
            ("start", "fixture-worker.service"), ("start", "fixture-trigger.timer")])
        self.assertEqual(self.adapter.states["fixture-disabled.path"], "inactive")
        self.assertEqual(self.read()["status"], "reconciled")
        quiescence.reconcile(self.root, **self.kw)
        self.assertEqual(len(self.adapter.effects), 4)
        with self.assertRaises(FileExistsError):
            with quiescence.pause(self.root, **self.kw):
                self.fail()

    def test_stop_uncertain_after_effect(self):
        self.adapter.break_stop = True
        with self.assertRaises(RuntimeError):
            with quiescence.pause(self.root, **self.kw):
                self.fail()
        self.assertEqual(self.read()["status"], "reconciled")
        self.assertEqual(self.adapter.effects, [("stop", "fixture-trigger.timer"),
                                                ("start", "fixture-trigger.timer")])

    def test_fresh_owner_reconcile_after_proof_loss(self):
        with self.assertRaises(ValueError):
            with quiescence.pause(self.root, **self.kw):
                self.proof.valid = False
        self.assertEqual(self.read()["status"], "pending")
        self.assertEqual(len(self.adapter.effects), 2)
        with self.assertRaises(ValueError):
            quiescence.reconcile(self.root, **self.kw)
        self.kw["proof"] = Proof()
        quiescence.reconcile(self.root, **self.kw)
        self.assertEqual(self.read()["status"], "reconciled")
        self.assertEqual(len(self.adapter.effects), 4)

    def test_restart_failure_is_reconcilable(self):
        self.adapter.break_start = True
        with self.assertRaises(RuntimeError):
            with quiescence.pause(self.root, **self.kw):
                pass
        self.assertEqual(self.read()["status"], "pending")
        self.adapter.break_start = False
        quiescence.reconcile(self.root, **self.kw)
        self.assertEqual(self.read()["status"], "reconciled")

    @unittest.skipUnless(hasattr(os, "fork"), "requires fork")
    def test_process_exit_retains_stop_intent(self):
        pid = os.fork()
        if pid == 0:
            self.adapter.exit_stop = True
            with quiescence.pause(self.root, **self.kw):
                os._exit(99)
            os._exit(98)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 73)
        record = self.read()
        self.assertEqual(record["status"], "pending")
        self.assertEqual(record["stop_intent"], ["fixture-trigger.timer"])
        # Simulate the independently observed synthetic manager post-exit.
        self.adapter.states["fixture-trigger.timer"] = "inactive"
        quiescence.reconcile(self.root, **self.kw)
        self.assertEqual(self.adapter.effects, [("start", "fixture-trigger.timer")])
        self.assertEqual(self.read()["status"], "reconciled")

    def test_invalid_unit_or_state_never_stops(self):
        self.adapter.states["fixture-trigger.timer"] = "activating"
        with self.assertRaises(ValueError):
            with quiescence.pause(self.root, **self.kw):
                self.fail()
        self.assertFalse((self.root / "quiescence.json").exists())
        self.kw.update(plan={"sshd.service": []}, allowed={"sshd.service"})
        with self.assertRaises(ValueError):
            with quiescence.pause(self.root, **self.kw):
                self.fail()
        self.assertEqual(self.adapter.effects, [])

    def test_changed_attempt_or_unattributed_transition_defers(self):
        with self.assertRaises(ValueError):
            with quiescence.pause(self.root, **self.kw):
                self.proof.valid = False
        self.kw["proof"] = Proof()
        with self.assertRaises(ValueError):
            quiescence.reconcile(self.root, **{**self.kw, "attempt": "b"*64})
        self.adapter.states["fixture-disabled.path"] = "active"
        with self.assertRaises(ValueError):
            quiescence.reconcile(self.root, **self.kw)
        self.assertEqual(len(self.adapter.effects), 2)
        self.assertEqual(self.read()["status"], "pending")

    def test_oneshot_drains_after_triggers_and_is_never_stopped_or_started(self):
        original_observe = self.adapter.observe
        observed = []
        def observe(unit):
            if (unit == "fixture-worker.service"
                    and self.adapter.states["fixture-trigger.timer"] == "inactive"
                    and self.adapter.states[unit] == "active"):
                self.adapter.states[unit] = "inactive"
                observed.append("natural-completion")
            return original_observe(unit)
        self.adapter.observe = observe
        self.kw["drain_only"] = ["fixture-worker.service"]
        with quiescence.pause(self.root, **self.kw) as witness:
            self.assertTrue(witness.recheck())
            self.assertEqual(observed, ["natural-completion"])
            self.assertEqual(self.read()["stop_intent"], ["fixture-trigger.timer"])
        self.assertEqual(self.adapter.effects, [
            ("stop", "fixture-trigger.timer"), ("start", "fixture-trigger.timer")])
        self.assertEqual(self.adapter.states["fixture-worker.service"], "inactive")
        self.assertEqual(self.read()["status"], "reconciled")
        # Reconciliation cannot substitute the old persistent-unit role.
        wrong = {**self.kw, "drain_only": []}
        with self.assertRaises(ValueError):
            quiescence.reconcile(self.root, **wrong)

    def test_drain_timeout_restores_triggers_without_interrupting_worker(self):
        self.kw.update(drain_only=["fixture-worker.service"], drain_timeout=0.001)
        with self.assertRaisesRegex(ValueError, "drain deadline"):
            with quiescence.pause(self.root, **self.kw):
                self.fail("capture admitted before natural drain")
        self.assertEqual(self.adapter.states["fixture-worker.service"], "active")
        self.assertEqual(self.adapter.effects, [
            ("stop", "fixture-trigger.timer"), ("start", "fixture-trigger.timer")])
        self.assertEqual(self.read()["status"], "reconciled")

    def test_lost_quiet_witness_invalidates_normal_capture_exit(self):
        self.kw["drain_only"] = ["fixture-worker.service"]
        self.adapter.states["fixture-worker.service"] = "inactive"
        with self.assertRaisesRegex(ValueError, "quiescence lost"):
            with quiescence.pause(self.root, **self.kw):
                # Simulate a producer independently reactivated mid-copy.
                self.adapter.states["fixture-worker.service"] = "active"
        self.assertEqual(self.adapter.effects, [
            ("stop", "fixture-trigger.timer"), ("start", "fixture-trigger.timer")])
        self.assertEqual(self.read()["status"], "reconciled")

    def test_drain_only_role_must_be_reviewed_service(self):
        self.kw["drain_only"] = ["fixture-trigger.timer"]
        with self.assertRaises(ValueError):
            with quiescence.pause(self.root, **self.kw):
                self.fail()
        self.assertEqual(self.adapter.effects, [])
        self.assertFalse((self.root / "quiescence.json").exists())


class EffectGroupTests(unittest.TestCase):
    anchor = "fixture-ingest.service"
    reader = "fixture-reader.service"
    trigger = "fixture-timer.timer"
    inactive = "fixture-disabled.path"
    dependency = "fixture-dependency.service"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.plan = {self.anchor: [self.reader], self.reader: [self.dependency],
                     self.dependency: [], self.trigger: [self.anchor],
                     self.inactive: [self.anchor]}
        self.adapter = Adapter()
        self.adapter.states = {unit: "active" for unit in self.plan}
        self.adapter.states[self.inactive] = "inactive"
        self.proof = Proof()
        self.groups = {self.anchor: [self.reader, self.anchor]}
        self.kw = dict(attempt="e"*64, plan=self.plan, allowed=set(self.plan),
                       adapter=self.adapter, proof=self.proof, effect_groups=self.groups)
        self.stop = self.adapter.stop
        self.start = self.adapter.start
        def group_stop(unit):
            if unit == self.anchor:
                self.assertEqual(self.read()["stop_intent"],
                                 [self.trigger, self.anchor, self.reader])
                self.adapter.states[self.reader] = "inactive"
            self.stop(unit)
        def group_start(unit):
            self.start(unit)
            if unit == self.anchor:
                self.adapter.states[self.reader] = "active"
        self.adapter.stop = group_stop
        self.adapter.start = group_start

    def read(self):
        return json.loads((self.root / "quiescence.json").read_text())

    def test_complete_intent_and_coordinated_effect(self):
        with quiescence.pause(self.root, **self.kw) as witness:
            self.assertTrue(witness.recheck())
            self.assertEqual(self.read()["stop_intent"],
                             [self.trigger, self.anchor, self.reader, self.dependency])
        self.assertEqual(self.adapter.effects, [
            ("stop", self.trigger), ("stop", self.anchor), ("stop", self.dependency),
            ("start", self.dependency), ("start", self.anchor), ("start", self.trigger)])
        self.assertEqual(self.read()["status"], "reconciled")
        quiescence.reconcile(self.root, **self.kw)
        self.assertEqual(len(self.adapter.effects), 6)

    def test_inactive_group_never_acted_on(self):
        for unit in self.groups[self.anchor]:
            self.adapter.states[unit] = "inactive"
        self.adapter.states[self.trigger] = "inactive"
        with quiescence.pause(self.root, **self.kw):
            self.assertEqual(self.read()["stop_intent"], [self.dependency])
        self.assertEqual(self.adapter.effects, [
            ("stop", self.dependency), ("start", self.dependency)])

    def test_mixed_original_refuses_before_journal_or_effect(self):
        self.adapter.states[self.reader] = "inactive"
        with self.assertRaisesRegex(ValueError, "mixed original"):
            with quiescence.pause(self.root, **self.kw):
                self.fail("mixed group admitted")
        self.assertEqual(self.adapter.effects, [])
        self.assertFalse((self.root / "quiescence.json").exists())

    def test_legacy_plan_digest_is_unchanged(self):
        order, digest = quiescence.reviewed_plan(self.plan, self.plan)
        graph = {unit: sorted(deps) for unit, deps in self.plan.items()}
        self.assertEqual(digest, supervisor.digest(supervisor.canonical_json(graph)))
        self.assertEqual(quiescence.reviewed_plan(self.plan, self.plan, effect_groups={}),
                         (order, digest))

    def test_group_roles_and_contracted_cycle_rejected(self):
        invalid = [
            {self.anchor: [self.anchor, self.reader], self.reader: [self.reader, self.dependency]},
            {self.anchor: [self.anchor, self.trigger]},
            {self.anchor: [self.reader, self.dependency]},
            {self.anchor: [self.anchor, "fixture-unknown.service"]},
            {self.anchor: [self.anchor, self.dependency]},  # cycle after contraction
        ]
        for groups in invalid:
            with self.subTest(groups=groups), self.assertRaises(ValueError):
                with quiescence.pause(self.root, **{**self.kw, "effect_groups": groups}):
                    self.fail("invalid group admitted")
        with self.assertRaises(ValueError):
            with quiescence.pause(self.root, **self.kw, drain_only=[self.reader]):
                self.fail("grouped transient admitted")
        self.assertEqual(self.adapter.effects, [])
        self.assertFalse((self.root / "quiescence.json").exists())

    def test_uncertain_manager_defers_without_effect(self):
        self.adapter.states[self.reader] = "unknown"
        with self.assertRaisesRegex(ValueError, "state uncertain"):
            with quiescence.pause(self.root, **self.kw):
                self.fail("unavailable manager admitted")
        self.assertEqual(self.adapter.effects, [])
        self.assertFalse((self.root / "quiescence.json").exists())

    @unittest.skipUnless(hasattr(os, "fork"), "requires fork")
    def test_process_exit_after_propagation_restores_anchor_only(self):
        stop = self.adapter.stop
        def crash(unit):
            stop(unit)
            if unit == self.anchor:
                os._exit(74)
        self.adapter.stop = crash
        pid = os.fork()
        if pid == 0:
            with quiescence.pause(self.root, **self.kw):
                os._exit(99)
            os._exit(98)
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 74)
        self.assertEqual(self.read()["stop_intent"], [self.trigger, self.anchor, self.reader])
        self.assertEqual(self.read()["status"], "pending")
        for unit in self.read()["stop_intent"]:
            self.adapter.states[unit] = "inactive"
        quiescence.reconcile(self.root, **self.kw)
        self.assertEqual(self.adapter.effects, [("start", self.anchor), ("start", self.trigger)])
        self.assertEqual(self.read()["status"], "reconciled")

    def test_unconfirmed_stop_effect_restores_no_unrelated_unit(self):
        # Anchor stopped but its peer did not: no capture; restoring the
        # reviewed inactive anchor may restore its already-active peer.
        self.adapter.stop = self.stop
        with self.assertRaisesRegex(ValueError, "unattributed"):
            with quiescence.pause(self.root, **self.kw):
                self.fail("partial stop admitted")
        self.assertEqual(self.adapter.effects, [
            ("stop", self.trigger), ("stop", self.anchor),
            ("start", self.anchor), ("start", self.trigger)])
        self.assertEqual(self.read()["status"], "reconciled")

    def test_unconfirmed_start_keeps_journal_pending(self):
        self.adapter.start = self.start  # peer would remain stopped
        with self.assertRaisesRegex(ValueError, "unattributed"):
            with quiescence.pause(self.root, **self.kw):
                pass
        self.assertEqual(self.read()["status"], "pending")
        effects = self.adapter.effects.copy()
        with self.assertRaisesRegex(ValueError, "active anchor"):
            quiescence.reconcile(self.root, **self.kw)
        self.assertEqual(self.adapter.effects, effects)
        # Owner independently establishes the missing peer's original state.
        self.adapter.states[self.reader] = "active"
        quiescence.reconcile(self.root, **self.kw)
        self.assertEqual(self.adapter.effects[-1], ("start", self.trigger))
        self.assertEqual(self.read()["status"], "reconciled")

    def test_unreviewed_propagation_is_not_repaired(self):
        stop = self.adapter.stop
        def unexpected(unit):
            stop(unit)
            if unit == self.anchor:
                self.adapter.states[self.dependency] = "inactive"
        self.adapter.stop = unexpected
        with self.assertRaisesRegex(ValueError, "unattributed"):
            with quiescence.pause(self.root, **self.kw):
                self.fail("unexpected propagation admitted")
        self.assertEqual(self.read()["status"], "pending")
        self.assertEqual(self.adapter.effects, [
            ("stop", self.trigger), ("stop", self.anchor)])

    def test_journal_binds_anchor_and_rejects_partial_group_intent(self):
        with self.assertRaises(ValueError):
            with quiescence.pause(self.root, **self.kw):
                self.proof.valid = False
        self.proof.valid = True
        with self.assertRaises(ValueError):
            quiescence.reconcile(self.root, **{**self.kw, "effect_groups": {
                self.reader: [self.anchor, self.reader]}})
        with self.assertRaises(ValueError):
            quiescence.reconcile(self.root, **{**self.kw, "effect_groups": {}})
        record = self.read()
        record["stop_intent"] = [self.trigger, self.anchor]
        quiescence.persist(self.root / "quiescence.json", record)
        with self.assertRaisesRegex(ValueError, "stop intent"):
            quiescence.reconcile(self.root, **self.kw)
        self.assertEqual(self.adapter.effects, [
            ("stop", self.trigger), ("stop", self.anchor), ("stop", self.dependency)])


class GenerationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir(mode=0o700)
        self.destination = self.root / "generation"
        self.config = self.source / "config"
        self.config.mkdir()
        (self.config / "epoch").write_text("17")
        self.database = self.source / "state.db"
        with sqlite3.connect(self.database) as con:
            con.execute("create table state(epoch integer)")
            con.execute("insert into state values(17)")
        self.inventory = {"schema_version": 1, "box_id": "gway-fixture-supervisor",
                          "resources": [
                              {"id": "config", "owner": "box", "method": "stable-tree", "scope": "fixture config"},
                              {"id": "database", "owner": "agent", "method": "sqlite", "scope": "fixture database"},
                              {"id": "history", "owner": "agent", "method": "owner-contract", "scope": "fixture history"}],
                          "groups": [
                              {"id": "system-rebuild", "members": ["config"], "required_evidence": "config restored"},
                              {"id": "developer-continuation", "members": ["database", "history"],
                               "required_evidence": "matching epoch across dependencies"}],
                          "unresolved": ["disposable sources; no production inventory claim"]}
        self.dependencies = {"schema_version": 1, "box_id": self.inventory["box_id"], "groups": [
            {"id": "developer-continuation", "requires": ["system-rebuild"]},
            {"id": "system-rebuild", "requires": []}]}
        self.proofs = {g["id"]: Proof() for g in self.inventory["groups"]}
        self.events = []
        def capture(dest, remaining):
            dest.write_text("17")
        def restore(source, dest, remaining):
            shutil.copyfile(source, dest)
        owner = supervisor.OwnerAdapter("agent", "owner-contract", capture, restore)
        self.kw = dict(source_root=self.source, inventory=self.inventory, dependencies=self.dependencies,
                       sources={"config": self.config, "database": self.database},
                       owner_adapters={"history": owner},
                       scopes={key: lambda directory, attempt, k=key: self.scope(k) for key in self.proofs},
                       verifiers={"system-rebuild": lambda restored, deps:
                                  (restored["config"] / "epoch").read_text() == "17",
                                  "developer-continuation": self.coupled})

    @contextlib.contextmanager
    def scope(self, group):
        self.events.append(("enter", group))
        try:
            yield self.proofs[group]
        finally:
            self.events.append(("exit", group))

    def coupled(self, restored, deps):
        with sqlite3.connect(restored["database"].as_uri() + "?mode=ro&immutable=1", uri=True) as con:
            epoch = con.execute("select epoch from state").fetchone()[0]
        return str(epoch) == restored["history"].read_text() == (
            deps["system-rebuild"]["config"] / "epoch").read_text()

    def stage(self):
        return supervisor.stage_fixture_generation(self.destination, **self.kw)

    def test_full_graph(self):
        result = self.stage()
        self.assertTrue(result["fixture_selected_graph_verified"])
        for flag in ("production_last_good", "backup_admitted", "restore_verified",
                     "install_authorized", "production_inventory_complete", "boot_tested"):
            self.assertIs(result[flag], False)
        path = self.destination / "receipt.json"
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), result["receipt_sha256"])
        self.assertEqual(self.events, [("enter", "system-rebuild"), ("exit", "system-rebuild"),
                                      ("enter", "developer-continuation"), ("exit", "developer-continuation")])
        with self.assertRaises(FileExistsError):
            self.stage()

    def test_denies_incomplete_preflight(self):
        self.kw["sources"].pop("database")
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse(self.destination.exists())
        self.assertEqual(self.events, [])

    def test_owner_adapter_mismatch(self):
        self.kw["owner_adapters"]["history"].owner = "other"
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse(self.destination.exists())

    def test_divergent_epoch_does_not_seal(self):
        with sqlite3.connect(self.database) as con:
            con.execute("update state set epoch=18")
        with self.assertRaises(ValueError):
            self.stage()
        self.assertTrue((self.destination / "system-rebuild/receipt.json").exists())
        self.assertFalse((self.destination / "receipt.json").exists())

    def test_lost_proof_does_not_seal(self):
        def verify(restored, deps):
            self.proofs["system-rebuild"].valid = False
            return True
        self.kw["verifiers"]["system-rebuild"] = verify
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.destination / "system-rebuild/receipt.json").exists())

    def test_prior_output_changed_by_later_group(self):
        def verify(restored, deps):
            (deps["system-rebuild"]["config"] / "epoch").write_text("99")
            return True
        self.kw["verifiers"]["developer-continuation"] = verify
        with self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.destination / "receipt.json").exists())

    def test_scope_reconciliation_failure_does_not_seal(self):
        @contextlib.contextmanager
        def scope(directory, attempt):
            yield Proof()
            raise RuntimeError("owner reconciliation failed")
        self.kw["scopes"]["system-rebuild"] = scope
        with self.assertRaises(RuntimeError):
            self.stage()
        self.assertFalse((self.destination / "system-rebuild/receipt.json").exists())

    def test_scope_can_compose_quiescence(self):
        adapter = Adapter()
        plan = {unit: [] for unit in adapter.states}
        self.kw["scopes"]["system-rebuild"] = lambda directory, attempt: quiescence.pause(
            directory, attempt=attempt, plan=plan, allowed=plan, adapter=adapter, proof=Proof())
        self.stage()
        group = self.destination / "system-rebuild"
        journal = group / "quiescence.json"
        self.assertEqual(json.loads(journal.read_text())["status"], "reconciled")
        self.assertEqual(json.loads((group / "receipt.json").read_text())["quiescence_journal_sha256"],
                         hashlib.sha256(journal.read_bytes()).hexdigest())


    def test_group_restoration_failure_prevents_generation_seal(self):
        adapter = Adapter()
        anchor, peer = "fixture-ingest.service", "fixture-reader.service"
        adapter.states = {anchor: "active", peer: "active"}
        plan = {anchor: [peer], peer: []}
        stop = adapter.stop
        def propagated_stop(unit):
            stop(unit)
            adapter.states[peer] = "inactive"
        adapter.stop = propagated_stop
        self.kw["scopes"]["system-rebuild"] = lambda directory, attempt: quiescence.pause(
            directory, attempt=attempt, plan=plan, allowed=plan, adapter=adapter,
            proof=Proof(), effect_groups={anchor: [anchor, peer]})
        with self.assertRaisesRegex(ValueError, "unattributed"):
            self.stage()
        group = self.destination / "system-rebuild"
        self.assertEqual(json.loads((group / "quiescence.json").read_text())["status"], "pending")
        self.assertFalse((group / "receipt.json").exists())
        self.assertFalse((self.destination / "receipt.json").exists())
        self.assertEqual(adapter.effects, [("stop", anchor), ("start", anchor)])
