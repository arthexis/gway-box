"""Nine groups on disposable data. No installed owner or block device access."""
from contextlib import ExitStack, closing, contextmanager
import copy
from io import BytesIO
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import test_recovery_provider as wiring

installed = wiring.installed
runtime = installed.coordinator
sv = runtime.supervisor
selected = runtime.selected
digest = runtime.digest
ROOT = wiring.ROOT
COMPONENTS = ROOT / "owners/components"
A, B, C = "a" * 64, "b" * 64, "c" * 64
principal = wiring.load("group_root", COMPONENTS / "root.py")


def doc(name):
    return json.loads((ROOT / "docs/recovery" / ("gway-001." + name + ".json")).read_text())


def sha(data):
    return hashlib.sha256(data).hexdigest()


SOURCE = sha(b"fixture")
PAYLOAD = sha(b"content")
EMPTY = sha(b"[]")
EVENTS = sha(b"ocpp-events-v1\n" + SOURCE.encode() + b'\n{"id":6}\n{"id":7}\n')
COMBINED = sha(json.dumps({SOURCE: EVENTS}, separators=(",", ":")).encode())


def projections():
    restart = {"states": {A: "pending", B: "uncertain"}, "resume": [A]}
    delivery = {"expected": {A: B, B: C}, "pending": {A: B}, "delivered": {B: C}}
    return {
        "system-rebuild": dict(boot_root={"item": A}, identity={"item": A},
                               peripherals={"item": B}, ownership=C),
        "developer-continuation": {"worktrees": {"item": A}, "codex-primary": {"item": B},
                                   "codex-agent": {"item": C}, "sessions": EMPTY, "tasks": restart},
        "remote-continuation": {"remote-jobs": restart, "executor-jobs": restart,
                                "deployment_receipts": {A: B}, "registration": A},
        "charging-recovery": dict(csms_schema=A, source_heads={SOURCE: 7}, databases={A: B},
                                  globals=A, roles=B, extensions=C),
        "reports-replay": dict(warehouse=B, auth=C, cursors={SOURCE: 6}, replayed={SOURCE: 7}, events=COMBINED),
        "artifact-recovery": dict(index=A, required={A: PAYLOAD}, retained={A: PAYLOAD}, omission_review=B),
        "mail-replay": dict(index=EMPTY, deliveries=dict(expected={}, pending={}, delivered={})),
        "arthexis-recovery": dict(local=A, app=B, local_refs={A: PAYLOAD}, app_refs={B: PAYLOAD},
                                  payloads={A: PAYLOAD, B: PAYLOAD}),
        "kindle-replay": dict(inbox=EMPTY, producer_inbox=EMPTY, producer_receipt=B, unfinished=[],
                              triggers=B, registry=C, tome=A, deliveries=delivery),
    }


class Outer:
    def recheck(self):
        return True


class GroupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(tmp.cleanup)
        self.workspace = Path(tmp.name).resolve()
        self.source = self.workspace / "inputs"
        self.source.mkdir(mode=0o700)
        self.request = "d"*32
        self.base = self.workspace / ("attempt-" + self.request)
        self.base.mkdir(mode=0o700)
        inv, graph = doc("resources"), doc("dependencies")
        self.order = sv.contract.order_groups(inv, graph)
        self.groups = {row["id"]: row["members"] for row in inv["groups"]}
        selection = doc("selection")
        for binding in selection["bindings"]:
            key = binding["id"]
            path = self.source / key
            method = binding["method"]
            if method in ("sqlite", "sqlite-discovery"):
                kind = "sqlite"
                with closing(sqlite3.connect(path)) as db, db:
                    if key == "mail-index":
                        db.execute("CREATE TABLE mail_receipt(principal,request_id,state,created,"
                                   "PRIMARY KEY(principal,request_id))")
                    if key == "reports-warehouse":
                        db.execute("CREATE TABLE sources(source_id,cursor)")
                        db.execute("CREATE TABLE events(source_id,event_id,payload)")
                        db.execute("INSERT INTO sources VALUES ('fixture',7)")
                        for i in (6, 7):
                            db.execute("INSERT INTO events VALUES ('fixture',?,?)",
                                       (i, json.dumps({"id":i}, separators=(",", ":"))))
                    db.execute("CREATE TABLE records(name TEXT)")
                    db.execute("INSERT INTO records VALUES (?)", (key,))
            elif method in ("git-worktree", "stable-tree"):
                kind = "git-worktree" if method == "git-worktree" else "directory"
                path.mkdir(mode=0o700)
                (path / "content").write_text(key)
                if kind == "git-worktree":
                    (path / ".git").mkdir()
                    (path / ".git/HEAD").write_text("ref: refs/heads/main\n")
            else:
                kind = "file"
                path.write_text(key)
            binding.update(basis=dict(kind="owner-source", repository="test/fixture", revision="a"*40),
                           selectors=[dict(id="item", kind=kind, path=str(path))])
        approval = dict(schema_version=1, box_id="gway-001", selection_sha256=digest(selection),
                        inventory_review_sha256=A,
                        resources=[dict(id=row["id"], binding_sha256=digest(row), owner_evidence_sha256=B)
                                   for row in selection["bindings"]],
                        groups=[dict(id=g, owner_restore_evidence_sha256=C) for g in self.order])
        self.bindings = selected._review(inv, graph, selection, approval, digest(approval))
        self.raw = {key: (COMPONENTS / (key+".py")).read_bytes()
                    for key in ["root", "media", "group-adapters", *("group-"+g for g in self.order)]}
        self.raw["site"] = b"# disposable site only"
        self.provider = (ROOT / "owners/recovery-provider.py").read_bytes()
        policy = doc("example")
        policy["storage"].update(generation_strategy="independent-media", preserve_last_good=True)
        policy["enabled"] = True
        policy["schedule"].update(time="12:00", window_end="16:00")
        policy["content"]["include"] = [str(self.source)]
        self.policy = sv.canonical_json(policy)
        plan = {"mappings": [dict(group=g, resource=k, source=".", volume="root", destination=k)
                             for g, members in self.groups.items() for k in members]}
        self.review = dict(box_id="gway-001", request_id=self.request, selection_sha256=digest(selection),
                           approval_sha256=digest(approval), policy_sha256=sv.digest(self.policy),
                           assembly_plan_sha256=digest(plan), owner_runtime_sha256=C)
        self.bundle = dict(schema_version=2, review=self.review, inventory=inv, dependencies=graph,
                           selection=selection, approval=approval, workspace=str(self.workspace),
                           provider_components={k: hashlib.sha256(v).hexdigest() for k,v in self.raw.items()},
                           system_reviews={}, plan=plan, custody={}, owner_import_paths=[],
                           provider_sha256=hashlib.sha256(self.provider).hexdigest())
        self.source_rows, self.restore_rows, self.assembled_rows = projections(), projections(), projections()
        self.live = self.held = True
        self.calls = []
        self.capture_fault = None
        self.deadline = time.monotonic() + 120
        clock = patch.object(selected, "datetime", wraps=datetime)
        clock.start().now.return_value = datetime(2026, 12, 20, 18, 5, tzinfo=timezone.utc)
        self.addCleanup(clock.stop)

    def site(self, bundle, *, group):
        outer = self

        @contextmanager
        def admission(pins, deadline):
            class Guard:
                system_snapshot_v1 = getattr(outer, "system_snapshot", False)
                kindle_archive_v1 = getattr(outer, "kindle_archive", False)

                def archive_boundary_recheck(self):
                    return getattr(outer, "archive_boundary", True)

                def prepare_archive_installation(self, root, deadline, guard):
                    if getattr(outer, "archive_prepare", False) and guard() is True:
                        outer.archive_masks(root)
                        return True
                    return False

                def verify_archive_installation(self, root, deadline):
                    return {"original_unit_configuration_preserved": True,
                            "no_automatic_import_route": getattr(outer, "archive_installation", True)}

                def recheck(self):
                    return dict(**pins, installed_identity_verified=True,
                                owner_coverage_verified=True, customer_impact_clear=outer.live)

                def verify_dispositions(self, rows, deadline):
                    outer.assertEqual(group, "system-rebuild")
                    return dict(request_id=pins["request_id"],
                                policy_sha256=outer.review["policy_sha256"],
                                dispositions_sha256=digest(rows),
                                evidence=[{**row, "owner_verified":
                                           getattr(outer, "disposition_live", True)} for row in rows])

                def assembled_measurement(self, paths, result, deadline):
                    outer.assertEqual(set(paths), set(outer.groups[group]))
                    volume = (outer.target_root if result.get("status") == "direct-candidate"
                              else outer.base / "assembly/root")
                    if result.get("status") == "direct-candidate":
                        outer.assertEqual(result["direct_root"], volume)
                    for key in paths:
                        if key == "worktrees" and getattr(outer, "direct_mode", False):
                            relative = (outer.source/key).relative_to("/")
                            outer.assertEqual(paths[key], {"item": volume / relative})
                            if result.get("status") == "direct-candidate":
                                outer.assertEqual((paths[key]["item"]/"content").read_text(), key)
                            else:
                                outer.assertTrue((paths[key]["item"]/".gway-direct-v1").is_file())
                        else:
                            outer.assertEqual(paths[key], {".": volume / getattr(outer, "prefix", "") / key})
                    return outer.assembled_rows[group]
            yield Guard()

        @contextmanager
        def capture(pins, directory, held, deadline):
            class Lease:
                system_snapshot_v1 = getattr(outer, "system_snapshot", False)
                kindle_archive_v1 = getattr(outer, "kindle_archive", False)

                def archive_boundary_recheck(self):
                    return getattr(outer, "archive_boundary", True)

                def verify_archive_snapshot(self, binding, captured, restored, deadline, proof):
                    proof.recheck()
                    outer.calls.append(binding["id"])
                    original = Path(binding["selectors"][0]["path"])
                    for path in (captured/"item", restored/"item"):
                        outer.assertEqual(path.read_bytes(), original.read_bytes())
                    checks = dict.fromkeys(("capture_verified", "isolated_restore_verified",
                                  "archive_stable_verified", "importer_inactive_verified",
                                  "archive_only_verified"), True)
                    if outer.capture_fault in checks:
                        checks[outer.capture_fault] = False
                    return dict(group=group, resource=binding["id"], attempt_sha256=pins["attempt_sha256"],
                                binding_sha256=digest(binding), owner_evidence_sha256=B, checks=checks)

                def verify_snapshot(self, binding, captured, restored, deadline, proof):
                    proof.recheck()
                    key = binding["id"]
                    outer.assertEqual(key, "peripheral-config")
                    outer.calls.append(key)
                    source = Path(binding["selectors"][0]["path"])
                    for path in (captured/"item", restored/"item"):
                        outer.assertEqual(path.read_bytes(), source.read_bytes())
                        outer.assertEqual(path.stat().st_mode, source.stat().st_mode)
                    return dict(group=group, resource=key, attempt_sha256=pins["attempt_sha256"],
                                binding_sha256=digest(binding), owner_evidence_sha256=B,
                                checks=dict(capture_verified=True, isolated_restore_verified=True))

                def recheck(self):
                    return dict(**pins, capture_scope_held=outer.held)

                def capture_restore(self, binding, captured, restored, deadline, proof):
                    # Only disposable fixture content here. Never an installed
                    # database, private inbox or actual logical export.
                    proof.recheck()
                    outer.calls.append(binding["id"])
                    shutil.copyfile(binding["selectors"][0]["path"], captured)
                    shutil.copyfile(captured, restored)
                    key = binding["id"]
                    extra = {
                        "csms": ["active_store_verified", "schema_handoff_excluded",
                                 "compatible_capture_verified", "charging_available"],
                        "postgres": ["logical_dump_verified", "roles_restored", "globals_restored",
                                     "extensions_restored", "consumers_verified"],
                        "kindle-state": ["producer_authenticated", "upload_complete", "triggers_reviewed"]}
                    checks = dict.fromkeys(["capture_verified", "isolated_restore_verified",
                                            *extra.get(key, [])], True)
                    if outer.capture_fault in checks:
                        checks[outer.capture_fault] = False
                    return dict(group=group, resource=key, attempt_sha256=pins["attempt_sha256"],
                                binding_sha256=digest(binding), owner_evidence_sha256=B, checks=checks)

                @contextmanager
                def restore_inputs(self, restored, deadline):
                    page = dict(schema="ocpp-csms/export/v1", data=dict(source_id="fixture",
                        cursor=dict(after=0, more=False, next=7), events=[dict(id=6), dict(id=7)]))
                    records = [(A, "pending"), (B, "uncertain")]
                    yield {
                        "charging-recovery": dict(exports=[("fixture", 7, [page])]),
                        "reports-replay": {},
                        "remote-continuation": {"remote-jobs": records, "executor-jobs": records},
                        "developer-continuation": dict(selected={}, streams=[]),
                        "mail-replay": dict(reviewed_holds={}),
                        "kindle-replay": dict(producer_receipt=B, producer_inbox=EMPTY, entries=[]),
                        "arthexis-recovery": dict(payloads=[(k, BytesIO(b"content")) for k in (A, B)]),
                        "artifact-recovery": dict(payloads=[(A, BytesIO(b"content"))]),
                    }[group]

                def source_measurement(self, deadline):
                    return outer.source_rows[group]

                def restore_measurement(self, restored, prior, deadline):
                    for key, path in restored.items():
                        kind = outer.bindings[key]["selectors"][0]["kind"]
                        if kind == "sqlite":
                            uri = (path/"item").as_uri() + "?mode=ro&immutable=1"
                            with closing(sqlite3.connect(uri, uri=True)) as db:
                                outer.assertEqual(db.execute("SELECT name FROM records").fetchall(), [(key,)])
                        elif key == "worktrees" and getattr(outer, "direct_mode", False):
                            outer.assertTrue((path/"item"/".gway-direct-v1").is_file())
                        elif kind == "file":
                            outer.assertEqual(path.read_text(), key)
                        else:
                            outer.assertEqual((path/"item/content").read_text(), key)
                    return outer.restore_rows[group]

                def restoration_recheck(self, pins):
                    return {**pins, **dict.fromkeys(installed.RESTORE_FLAGS, True)}
            yield Lease()

        @contextmanager
        def reconcile(pins, directory, deadline):
            class Fresh:
                def recheck(self):
                    return {**pins, **dict.fromkeys(installed.FRESH_FLAGS, True)}
            yield Fresh()

        result = {"hold_admission": admission, "capture_scope": capture}
        if group in bundle["system_reviews"]:
            result["reconcile"] = reconcile
        return result

    def build(self):
        original = installed._compile_builder
        def builder(raw, path):
            if path.stem == "site":
                return self.site
            if path.stem == "root":
                def receive(bundle, *, runtime, guards, hold_custody):
                    self.guards = guards
                    return {"root_scope": self.hold, "assembled_verifier": self.verify_assembly}
                return receive
            return original(raw, path)
        with patch.object(installed, "_read", side_effect=lambda path,**kw: self.raw[
                "group-adapters" if path == installed.ADAPTER_FILE else path.stem]), \
             patch.object(installed, "_compile_builder", side_effect=builder):
            def capture_builder(bundle):
                self.provider_api = installed._provider(self.provider)(bundle)
                return self.provider_api
            self.auth = installed._authorities(self.bundle, self.bindings, capture_builder,
                                               lambda: True, A)

    @contextmanager
    def hold(self):
        with ExitStack() as stack:
            for group in self.order:
                pins = principal._owner_pins(self.bundle, group, runtime)
                stack.enter_context(self.guards[group][0](pins, self.deadline))
            yield

    def verify_assembly(self, tamper=None):
        target = self.base / "assembly"
        (target/"root").mkdir(parents=True)
        for group in self.order:
            for key in self.groups[group]:
                source = self.base/"stage"/group/key/"restored"
                (shutil.copytree if source.is_dir() else shutil.copyfile)(source, target/"root"/key)
        if tamper is not None:
            tamper(target/"root")
        for group in self.order:
            result = dict(request_id=self.request, plan_sha256=self.review["assembly_plan_sha256"])
            self.assertTrue(self.guards[group][1](target, result, self.deadline))

    def stage(self, direct=None):
        @contextmanager
        def admission(pins, binding):
            class Held:
                def recheck(self):
                    return {**pins, "staging_binding": binding, **dict.fromkeys(selected.REQUIRED_HELD_CHECKS, True)}
            yield Held()
        scopes = {g: lambda directory, attempt, g=g: self.auth["group_scope_factory"](
                  g, directory, attempt, Outer()) for g in self.order}
        return selected.execute_selected_stage(
            self.base/"stage", policy_raw=self.policy, policy_sha256=sv.digest(self.policy),
            inventory=self.bundle["inventory"], dependencies=self.bundle["dependencies"],
            selection=self.bundle["selection"], approval=self.bundle["approval"],
            approved_sha256=self.review["approval_sha256"], request_id=self.request, estimated_seconds=120,
            minimum_free_bytes=1, admission=admission, scopes=scopes, verifiers=self.auth["verifiers"],
            owner_adapters=self.auth["owner_adapters"], direct=direct)

    def test_interleaved_commit_cannot_seal_remote_group(self):
        self.build()
        actual = selected.supervisor.native_roundtrip
        commits = []

        def interleave(method, source, *args, **kwargs):
            actual(method, source, *args, **kwargs)
            if source.name == "remote-jobs":
                with closing(sqlite3.connect(source, timeout=0)) as db:
                    with db:
                        db.execute("UPDATE records SET name='changed'")
                    with db:
                        db.execute("UPDATE records SET name='remote-jobs'")
                commits.append(source)

        with self.hold(), patch.object(selected.supervisor, "native_roundtrip", interleave):
            with self.assertRaisesRegex(ValueError, "coupled SQLite generation changed"):
                self.stage()
        self.assertEqual(commits, [self.source / "remote-jobs"])
        self.assertFalse((self.base / "stage/remote-continuation/receipt.json").exists())
        self.assertFalse((self.base / "stage/execution.json").exists())

    def test_nine_groups_real_selected_stage_and_assembly_checks(self):
        self.build()
        self.assertEqual(len(self.guards), 9)
        self.assertEqual(len(self.bindings), 23)
        with self.hold():
            receipt = self.stage()
            self.assertEqual(receipt["status"], "selected-stage-verified")
            self.assertFalse(receipt["backup_admitted"])
            self.verify_assembly()
        self.assertEqual(set(self.calls), {k for k,v in self.bindings.items()
                         if v["method"] in ("postgres-logical", "owner-contract")})

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("rsync"),
                         "root and rsync required for mixed numeric owners")
    def test_system_snapshot_restores_mixed_numeric_ownership(self):
        adapters = wiring.load("root_mixed_owner", COMPONENTS/"group-adapters.py")
        bindings = {key: copy.deepcopy(self.bindings[key]) for key in
                    ("boot-root", "node-identity", "peripheral-config")}
        directory = self.source/"peripheral-config"
        directory.unlink()
        directory.mkdir(mode=0o700)
        (directory/"user-config").write_text("fixture")
        (directory/"root-config").write_text("fixture-root")
        os.chown(directory, 1000, 1000)
        os.chown(directory/"user-config", 1000, 1000)
        (directory/"user-config").chmod(0o600)
        bindings["peripheral-config"]["selectors"][0]["kind"] = "directory"
        snapshot = adapters.SystemSnapshot(runtime, bindings)
        captured, restored = self.base/"capture", self.base/"restore"
        snapshot.roundtrip("peripheral-config", captured, restored, self.deadline,
                           lambda: True)
        for name in ("user-config", "root-config"):
            original = directory/name
            for target in (captured/"item"/name, restored/"item"/name):
                self.assertEqual(original.read_bytes(), target.read_bytes())
                self.assertEqual((original.stat().st_uid, original.stat().st_gid),
                                 (target.stat().st_uid, target.stat().st_gid))
        self.assertEqual(restored.joinpath("item").stat().st_uid,1000)
        self.assertEqual(snapshot.measure(directory,"directory",self.deadline),
                         snapshot.measure(restored/"item","directory",self.deadline))

    def test_system_snapshot_through_coordinator(self):
        import test_recovery_coordinator as coordinator
        fixture = coordinator.IntegrationTests("test_end_to_end_real_capture_assembly_payload_and_journal")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.system_snapshot = True
        self.prefix = "var/lib/recovery"
        self.base.rmdir()
        for key, mode in (("node-identity/content", 0o600), ("peripheral-config", 0o640),
                          ("boot-root/content", 0o644)):
            (self.source/key).chmod(mode)
        plan = self.bundle["plan"]
        plan.update({k:v for k,v in fixture.plan.items() if k != "mappings"})
        for row in plan["mappings"]:
            row["destination"] = self.prefix + "/" + row["resource"]
        for key in ("inventory", "dependencies", "selection", "approval"):
            plan[key+"_sha256"] = digest(self.bundle[key])
        self.review.update({k:v for k,v in fixture.review.items() if k not in self.review})
        self.review.update(inventory_sha256=plan["inventory_sha256"],
                           dependencies_sha256=plan["dependencies_sha256"],
                           assembly_plan_sha256=digest(plan))
        self.build()
        adapter = coordinator.c.selected.SelectedOwnerAdapter
        owners = {key:adapter(obj.owner, obj.method, obj.binding_sha256, obj.execute)
                  for key,obj in self.auth["owner_adapters"].items()}

        def verify(directory, result):
            for name in self.order:
                self.assertTrue(self.guards[name][1](directory, result, self.deadline))
            return True

        fixture.review = self.review
        fixture.kw.update({k:self.bundle[k] for k in ("inventory", "dependencies", "selection",
                                                       "approval", "plan", "review")})
        fixture.kw.update(workspace=self.workspace, policy_raw=self.policy,
                          group_scope_factory=self.auth["group_scope_factory"],
                          owner_adapters=owners, verifiers=self.auth["verifiers"],
                          assembled_verifier=verify)
        with self.hold():
            result = fixture.run_fixture()
        self.assertEqual(result["status"], "candidate-offline-verified")
        self.assertFalse(result["boot_tested"])
        self.assertEqual(self.calls.count("peripheral-config"), 1)
        for key, relative in (("boot-root", "item/content"), ("node-identity", "item/content"),
                              ("peripheral-config", "item")):
            src = self.source/key
            if src.is_dir():
                src = src/"content"
            dst = fixture.w.dst_root/self.prefix/key/relative
            self.assertEqual(src.read_bytes(), dst.read_bytes())
            self.assertEqual(src.stat().st_mode, dst.stat().st_mode)
            self.assertEqual((src.stat().st_uid, src.stat().st_gid),
                             (dst.stat().st_uid, dst.stat().st_gid))

    def add_system_sqlite(self):
        self.system_snapshot = True
        inv, selection, approval = (self.bundle[k] for k in
                                    ("inventory", "selection", "approval"))
        system = next(row for row in inv["groups"] if row["id"] == "system-rebuild")
        for key in ("sound-event-history", "lcd-event-history"):
            source = self.source / key
            with closing(sqlite3.connect(source)) as db, db:
                db.execute("CREATE TABLE records(name TEXT)")
                db.execute("INSERT INTO records VALUES (?)", (key,))
            # Preserve the same resource schema as the existing native fault DB.
            resource = copy.deepcopy(next(row for row in inv["resources"]
                                              if row["id"] == "remote-fault-history"))
            resource.update(id=key, owner="gway-lcd-sound")
            inv["resources"].append(resource)
            system["members"].append(key)
            binding = copy.deepcopy(next(row for row in selection["bindings"]
                                            if row["id"] == "remote-fault-history"))
            binding.update(id=key, owner="gway-lcd-sound",
                           selectors=[dict(id="item", kind="sqlite", path=str(source))])
            selection["bindings"].append(binding)
            approval["resources"].append(dict(id=key, binding_sha256=digest(binding),
                                              owner_evidence_sha256=B))
            self.bundle["plan"]["mappings"].append(dict(group="system-rebuild", resource=key,
                source=".", volume="root", destination=key))
        selection["inventory_sha256"] = digest(inv)
        approval["selection_sha256"] = self.review["selection_sha256"] = digest(selection)
        self.review["approval_sha256"] = digest(approval)
        self.review["assembly_plan_sha256"] = digest(self.bundle["plan"])
        self.bindings = selected._review(inv, self.bundle["dependencies"], selection,
                                         approval, digest(approval))

    def test_system_native_sqlite_roundtrip(self):
        self.add_system_sqlite()
        self.build()
        with self.hold():
            self.assertEqual(self.stage()["status"], "selected-stage-verified")
            self.verify_assembly()
        self.assertNotIn("sound-event-history", self.calls)
        self.assertNotIn("lcd-event-history", self.calls)

    def test_system_native_sqlite_rejects_sidecar(self):
        self.add_system_sqlite()
        self.build()
        with self.hold():
            self.stage()
            with self.assertRaises(ValueError):
                self.verify_assembly(lambda root:
                    (root/"lcd-event-history/item-wal").write_bytes(b"invalid"))

    def test_system_native_sqlite_rejects_raw_file(self):
        self.add_system_sqlite()
        binding = next(row for row in self.bundle["selection"]["bindings"]
                       if row["id"] == "lcd-event-history")
        binding["selectors"][0]["kind"] = "file"
        with self.assertRaises(ValueError):
            self.build()

    def set_client_only_charging(self, *, absent_forwarder=False):
        inv, selection, approval = (self.bundle[k] for k in
                                    ("inventory", "selection", "approval"))
        if absent_forwarder:
            reports = next(row for row in inv["groups"] if row["id"] == "reports-replay")
            reports["members"].remove("reports-cursors")
            for rows, key in ((inv["resources"], "id"), (selection["bindings"], "id"),
                              (approval["resources"], "id"), (self.bundle["plan"]["mappings"], "resource")):
                rows[:] = [row for row in rows if row[key] != "reports-cursors"]
        group = next(row for row in inv["groups"] if row["id"] == "charging-recovery")
        group["members"].remove("postgres")
        inv["resources"] = [row for row in inv["resources"] if row["id"] != "postgres"]
        selection["bindings"] = [row for row in selection["bindings"] if row["id"] != "postgres"]
        approval["resources"] = [row for row in approval["resources"] if row["id"] != "postgres"]
        self.bundle["plan"]["mappings"] = [row for row in self.bundle["plan"]["mappings"]
                                              if row["resource"] != "postgres"]
        selection["inventory_sha256"] = digest(inv)
        approval["selection_sha256"] = self.review["selection_sha256"] = digest(selection)
        self.review["approval_sha256"] = digest(approval)
        self.review["assembly_plan_sha256"] = digest(self.bundle["plan"])
        self.bindings = selected._review(inv, self.bundle["dependencies"], selection,
                                         approval, digest(approval))
        for data in (self.source_rows, self.restore_rows, self.assembled_rows):
            data["charging-recovery"] = dict(
                csms_schema=A, source_heads={SOURCE: 7}, consumer_inventory=B,
                postgresql=dict(role="client-only", local_server_absent=True,
                                local_data_absent=True, local_consumers_absent=True))

    def test_client_only_charging_native_group_roundtrip(self):
        self.set_client_only_charging()
        self.add_system_sqlite()
        self.build()
        with self.hold():
            self.assertEqual(self.stage()["status"], "selected-stage-verified")
            self.verify_assembly()
        self.assertNotIn("postgres", self.calls)
        self.assertIn("csms", self.calls)

    def test_client_only_charging_rejects_unverified_local_data(self):
        self.set_client_only_charging()
        self.source_rows["charging-recovery"]["postgresql"]["local_data_absent"] = False
        self.build()
        with self.hold(), self.assertRaises(ValueError):
            self.stage()
        self.assertFalse((self.base/"stage/charging-recovery/receipt.json").exists())

    def test_canonical_root_and_groups_check_direct_candidate(self):
        self.canonical_direct_candidate(tamper=False)

    def test_client_only_system_sqlite_and_direct_candidate_in_one_attempt(self):
        self.set_client_only_charging()
        self.add_system_sqlite()
        self.canonical_direct_candidate(tamper=False)

    def test_direct_candidate_without_forwarder_preserves_ingestion(self):
        self.set_client_only_charging(absent_forwarder=True)
        self.add_system_sqlite()
        self.canonical_direct_candidate(tamper=False)
        self.assertTrue((self.target_root/"reports-warehouse").exists())
        self.assertFalse((self.target_root/"reports-cursors").exists())

    def test_absent_forwarder_cannot_hide_incomplete_warehouse_replay(self):
        self.set_client_only_charging(absent_forwarder=True)
        self.add_system_sqlite()
        self.restore_rows["reports-replay"]["replayed"] = {SOURCE: 6}
        with self.assertRaises(ValueError):
            self.canonical_direct_candidate(tamper=False)

    def test_client_only_disposition_owner_denial_blocks_candidate(self):
        self.set_client_only_charging()
        self.add_system_sqlite()
        self.disposition_live = False
        with self.assertRaises(ValueError):
            self.canonical_direct_candidate(tamper=False)
        self.assertFalse((self.base/"stage").exists())

    def test_canonical_root_rejects_changed_native_sqlite_on_direct_candidate(self):
        self.canonical_direct_candidate(tamper=True)

    def canonical_direct_candidate(self, *, tamper):
        # Disposable target: the real owner callbacks run; only OS/media
        # authority and the root image measurement are synthetic here.
        import subprocess
        self.direct_mode = True
        repo = self.source/"worktrees"
        shutil.rmtree(repo/".git")
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=Fixture",
                        "-c", "user.email=fixture@example.invalid", "commit",
                        "--allow-empty", "-qm", "fixture"], check=True)
        work = next(x for x in self.bundle["selection"]["bindings"] if x["id"] == "worktrees")
        mapping = next(row for row in self.bundle["plan"]["mappings"] if row["resource"] == "worktrees")
        mapping.update(source="item", destination=str(repo.relative_to("/")))
        self.review["assembly_plan_sha256"] = digest(self.bundle["plan"])
        work["git_layout"] = dict(inactive=[], transfer="direct-v1")
        approval = self.bundle["approval"]
        next(x for x in approval["resources"] if x["id"] == "worktrees")["binding_sha256"] = digest(work)
        approval["selection_sha256"] = self.review["selection_sha256"] = digest(self.bundle["selection"])
        self.review["approval_sha256"] = digest(approval)
        self.bindings = selected._review(self.bundle["inventory"], self.bundle["dependencies"],
                                        self.bundle["selection"], approval, digest(approval))
        self.review.update(enrollment_sha256=A, prior_generation_sha256=B, estimated_seconds=120)
        self.bundle["custody"]["max_temperature_millicelsius"] = 80000
        self.bundle["enrollment"] = {}
        self.build()
        target_tmp = tempfile.TemporaryDirectory(dir="/dev/shm")
        self.addCleanup(target_tmp.cleanup)
        self.target_root = Path(target_tmp.name).resolve()/"target-root"
        target_firmware = self.workspace / "target-firmware"
        outer = self
        class Media:
            binding = None
            def recheck(self):
                return dict(prior_device_number="1:1", target_device_number="1:2",
                            partition_device_numbers=["1:3", "1:4"], protected_device_numbers=["1:1"])
            def bind_assembly(self, result, observed):
                self.binding = dict(result)
            def verify_candidate_paths(self, root, firmware, result):
                if root != outer.target_root or firmware != target_firmware or self.binding is None:
                    raise ValueError("wrong target")
                return True
        @contextmanager
        def custody(deadline, guard):
            yield Media()
        auth = principal.build_authorities(self.bundle, runtime=runtime,
                                           hold_custody=custody, guards=self.guards)
        pins = {key: self.review[key] for key in ("owner_runtime_sha256", "enrollment_sha256",
                                                 "prior_generation_sha256")}
        pins["review_sha256"] = digest(self.review)
        observed = {"fixture": True}
        result = dict(status="assembled-selected-candidate", request_id=self.request,
                      plan_sha256=self.review["assembly_plan_sha256"],
                      policy_sha256=self.review["policy_sha256"],
                      selection_sha256=self.review["selection_sha256"],
                      approval_sha256=self.review["approval_sha256"], execution_sha256=A,
                      assembly_sha256=digest(observed), boot_reference_verified=True,
                      production_last_good=False)
        verify = auth["assembled_verifier"]
        client = "postgres" not in self.bindings
        content = {"postgres_client_only": True, "dispositions": [
            dict(path="/home/example/.cache/uv", reason="uv-cache", evidence_sha256=A)]} if client else {}
        with patch.object(principal, "_identity"), patch.object(principal, "_power"), \
             patch.object(principal, "_reviewed_policy", return_value=content), \
             patch.object(principal, "_client_only", return_value=True), \
             patch.object(runtime.card, "assembly", return_value=observed), auth["root_scope"](pins) as held:
            if client:
                flags = held.recheck()
                self.assertTrue(flags["postgres_client_only_verified"])
                self.assertTrue(flags["disposition_evidence_verified"])
            direct_git = selected.DirectGit(self.bindings, self.bundle["plan"]["mappings"], None, ())
            self.stage(direct=direct_git)
            assembled = self.base / "assembly"
            (assembled/"root").mkdir(parents=True)
            (assembled/"firmware").mkdir()
            for group in self.order:
                for key in self.groups[group]:
                    source = self.base/"stage"/group/key/"restored"
                    if key == "worktrees":
                        destination = assembled/"root"/repo.relative_to("/")
                        destination.parent.mkdir(parents=True)
                        shutil.copytree(source/"item", destination)
                    else:
                        (shutil.copytree if source.is_dir() else shutil.copyfile)(source, assembled/"root"/key)
            shutil.copytree(assembled/"root", self.target_root)
            shutil.copytree(assembled/"firmware", target_firmware)
            direct = dict(result, status="direct-candidate", firmware=target_firmware)
            with self.assertRaises(ValueError):
                verify(self.target_root, direct)
            self.assertTrue(verify(assembled, result))
            deadline = self.deadline
            info = self.target_root.stat()
            def check(): return True
            def manifest(path): return runtime.card.manifest(path, firmware=False, deadline=deadline)
            overlays = direct_git.transfer(self.target_root, (info.st_dev, info.st_ino),
                                           deadline, check, manifest)
            direct_git.verify(self.target_root, overlays, deadline, check, manifest)
            with self.assertRaises(ValueError):
                verify(assembled/"root", direct)
            with self.assertRaises(ValueError):
                verify(self.target_root, dict(direct, execution_sha256=B))
            if tamper:
                (self.target_root/"remote-fault-history/item").write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    verify(self.target_root, direct)
            else:
                self.assertTrue(verify(self.target_root, direct))
                with self.assertRaises(ValueError):
                    verify(self.target_root, direct)

    def test_every_group_has_a_replay_rejection(self):
        cases = [
            ("system-rebuild", "identity", {}),
            ("developer-continuation", "tasks", {"states": {A:"uncertain"}, "resume":[A]}),
            ("remote-continuation", "remote-jobs", {"states": {B:"terminal"}, "resume":[B]}),
            ("charging-recovery", "source_heads", {A:True}),
            ("reports-replay", "cursors", {A:8}),
            ("reports-replay", "replayed", {A:6}),
            ("artifact-recovery", "retained", {}),
            ("artifact-recovery", "omission_review", C),
            ("mail-replay", "deliveries", {"pending":{A:B}, "delivered":{A:B}, "expected":{A:B}}),
            ("arthexis-recovery", "payloads", {A:C}),
            ("kindle-replay", "unfinished", [A]),
            ("kindle-replay", "producer_inbox", B)]
        self.build()
        for group, key, invalid in cases:
            with self.subTest(group=group, key=key), self.assertRaises(ValueError):
                adapter = self.guards[group][0].__self__
                row = copy.deepcopy(self.source_rows[group])
                row[key] = invalid
                adapter.validate(adapter.rules, row, self.source_rows)


    def archive_fixture(self):
        self.kindle_archive = True
        row = next(b for b in self.bundle["selection"]["bindings"] if b["id"]=="kindle-state")
        row["kindle_disposition"] = "archive-only-v1"
        Path(row["selectors"][0]["path"]).write_bytes(b"unfinished upload bytes, not a receipt")
        self.review["selection_sha256"] = self.bundle["approval"]["selection_sha256"] = digest(self.bundle["selection"])
        next(r for r in self.bundle["approval"]["resources"] if r["id"]=="kindle-state")["binding_sha256"] = digest(row)
        self.review["approval_sha256"] = digest(self.bundle["approval"])
        self.bindings = selected._review(self.bundle["inventory"], self.bundle["dependencies"],
            self.bundle["selection"], self.bundle["approval"], self.review["approval_sha256"])

    def archive_masks(self, root):
        units = root/"etc/systemd/system"
        units.mkdir(parents=True)
        for unit in ("kindle-postbox.service", "kindle-ftp-import.service",
                     "kindle-ftp-import.timer", "kindle-ftp-import.path"):
            (units/unit).symlink_to("/dev/null")

    def test_archive_only_preserves_uncertified_bytes_and_requires_masks(self):
        self.archive_fixture()
        self.build()
        with self.hold():
            self.stage()
            adapter = self.guards["kindle-replay"][0].__self__
            facts = adapter.sealed["kindle-replay"]["facts"]
            self.assertEqual(facts["mode"], "archive-only-v1")
            self.assertIs(facts["replay_certified"], False)
            self.assertIs(facts["producer_completion_attested"], False)
            src = self.base/"stage/kindle-replay/kindle-state/restored/item"
            self.assertEqual(src.read_bytes(), b"unfinished upload bytes, not a receipt")
            self.verify_assembly(self.archive_masks)

    def test_disposable_archive_only_accepts_owner_verified_assembly(self):
        self.archive_fixture()
        self.bundle["review"].update(disposable_target=True,single_reader=True,prior_generation_sha256=None)
        self.bundle["plan"]={"base_capture":{}}
        target=self.base/"assembly/root"
        target.mkdir(parents=True)
        self.build()
        name="kindle-replay"
        pins=principal._owner_pins(self.bundle,name,runtime)
        self.archive_prepare=True
        with self.guards[name][0](pins,self.deadline) as owner:
            def guard():return True
            for path in (self.source,target):
                with self.assertRaises(ValueError):
                    owner.prepare_archive_base(path,self.deadline,guard)
            guard.archive_mount=lambda path:False
            with self.assertRaises(ValueError):
                owner.prepare_archive_base(target,self.deadline,guard)
            guard.archive_mount=lambda path:path==target
            self.assertTrue(owner.prepare_archive_base(target,self.deadline,guard))
            with self.assertRaises(ValueError):
                owner.prepare_archive_base(self.source,self.deadline,guard)

    def test_autonomous_archive_preparation_uses_held_owner_and_exact_path(self):
        self.archive_fixture()
        target=self.workspace/"private-root"
        target.mkdir()
        self.bundle["base_root"]=str(target)
        self.bundle["plan"]={"base_capture":{}}
        self.build()
        name="kindle-replay"
        pins=principal._owner_pins(self.bundle,name,runtime)
        with self.guards[name][0](pins,self.deadline) as owner:
            with self.assertRaises(ValueError):
                owner.prepare_archive_base(target,self.deadline,lambda:True)
            self.archive_prepare=True
            with self.assertRaises(ValueError):
                owner.prepare_archive_base(self.source,self.deadline,lambda:True)
            self.assertTrue(owner.prepare_archive_base(target,self.deadline,lambda:True))
        self.assertTrue((target/"etc/systemd/system/kindle-postbox.service").is_symlink())

    def test_archive_missing_mask_refused(self):
        self.archive_fixture()
        self.build()
        with self.hold():
            self.stage()
            with self.assertRaises((OSError, ValueError)):
                self.verify_assembly()

    def test_archive_masks_cannot_be_overridden_and_site_must_preserve_configuration(self):
        archive = wiring.load("archive_masks", COMPONENTS/"group-adapters.py").KindleArchiveSnapshot
        root = self.base/"candidate"
        root.mkdir()
        self.archive_masks(root)
        archive.verify_import_disabled(root)
        override = root/"run/systemd/generator.early"
        override.mkdir(parents=True)
        (override/"kindle-postbox.service").write_text("fixture")
        with self.assertRaises(ValueError):
            archive.verify_import_disabled(root)
        (override/"kindle-postbox.service").unlink()
        unit = root/"etc/systemd/system/kindle-postbox.service"
        unit.unlink()
        unit.symlink_to("/other")
        with self.assertRaises(ValueError):
            archive.verify_import_disabled(root)

    def test_archive_site_installation_evidence_required(self):
        self.archive_fixture()
        self.archive_installation = False
        self.build()
        with self.hold():
            self.stage()
            with self.assertRaises(ValueError):
                self.verify_assembly(self.archive_masks)

    def test_archive_production_boundary_and_evidence_required(self):
        self.archive_fixture()
        self.archive_boundary = False
        self.build()
        with self.assertRaises(ValueError), self.hold():
            self.fail("unheld archive boundary accepted")
        self.archive_boundary = True
        self.capture_fault = "importer_inactive_verified"
        self.build()
        with self.assertRaises(ValueError), self.hold():
            self.stage()
        self.assertFalse((self.base/"stage/kindle-replay/receipt.json").exists())

    def test_normal_replay_still_requires_authenticated_producer(self):
        self.capture_fault = "producer_authenticated"
        self.build()
        with self.assertRaises(ValueError), self.hold():
            self.stage()
        self.assertFalse((self.base/"stage/kindle-replay/receipt.json").exists())

    def test_missing_postgres_role_restore_leaves_charging_unsealed(self):
        self.capture_fault = "roles_restored"
        self.build()
        with self.assertRaises(ValueError), self.hold():
            self.stage()
        self.assertIn("postgres", self.calls)
        self.assertFalse((self.base/"stage/charging-recovery/receipt.json").exists())
        self.assertFalse((self.base/"stage/execution.json").exists())

    def test_held_compensation_survives_loss_of_customer_impact_guard(self):
        group = "system-rebuild"
        # Isolate the compensation witness with a fixture prerequisite.
        self.bundle["system_reviews"]["kindle-replay"] = {"sha256": B}
        self.build()
        adapter = self.guards["kindle-replay"][0].__self__
        directory = self.base/"stage/kindle-replay"
        directory.mkdir(mode=0o700, parents=True)
        pins = installed._restore_pins(self.bundle, A, "kindle-replay", adapter.attempt)
        with self.assertRaisesRegex(RuntimeError, "interrupted"), self.hold():
            adapter.sealed[group] = {"facts": self.source_rows[group]}
            with self.assertRaises(ValueError), adapter.scope(directory, adapter.attempt, Outer()):
                self.fail("Kindle started without the restored worktree")
            adapter.sealed["developer-continuation"] = {"facts": self.source_rows["developer-continuation"]}
            with adapter.scope(directory, adapter.attempt, Outer()) as proof:
                self.live = False
                with self.assertRaises(ValueError):
                    proof.recheck()
                restored = proof.restoration_recheck(pins)
                self.assertTrue(all(restored[k] for k in installed.RESTORE_FLAGS))
                raise RuntimeError("interrupted")
        with self.assertRaises(ValueError):
            proof.restoration_recheck(pins)

    def test_missing_interior_event_rejected_despite_matching_projections(self):
        with closing(sqlite3.connect(self.source/"reports-warehouse")) as db, db:
            db.execute("DELETE FROM events WHERE event_id=6")
        self.build()
        with self.assertRaisesRegex(ValueError, "incomplete or divergent replay"), self.hold():
            self.stage()
        self.assertFalse((self.base/"stage/reports-replay/receipt.json").exists())

    def test_unreviewed_receipt_cannot_pass_with_matching_projections(self):
        with closing(sqlite3.connect(self.source/"mail-index")) as db, db:
            db.execute("INSERT INTO mail_receipt VALUES ('user',?,'uncertain',1)", (A[:32],))
        self.build()
        with self.assertRaisesRegex(ValueError, "independent reconciliation"), self.hold():
            self.stage()

    def test_pinned_sources(self):
        pins = json.loads((ROOT/"docs/recovery/owner-sources.json").read_bytes())
        self.assertEqual(set(pins), set(self.groups) - {"system-rebuild"})
        for group, pin in pins.items():
            self.assertEqual(sha(self.raw["group-"+group]), pin["sha256"])

    def test_restore_divergence_leaves_no_seal(self):
        self.restore_rows["reports-replay"]["events"] = C
        self.build()
        with self.assertRaises(ValueError), self.hold():
            self.stage()
        self.assertFalse((self.base/"stage/execution.json").exists())
        self.assertFalse((self.base/"stage/reports-replay/receipt.json").exists())

    def test_final_mapping_is_remeasured(self):
        self.assembled_rows["kindle-replay"]["registry"] = B
        self.build()
        with self.hold():
            self.stage()
            with self.assertRaises(ValueError):
                self.verify_assembly()

    def test_changed_codex_database_cannot_pass_assembly(self):
        self.build()
        with self.hold():
            self.stage()
            with self.assertRaises(ValueError):
                self.verify_assembly(lambda root:(root/"codex-primary/item").write_bytes(b"changed"))

    def test_fault_database_cannot_pass_assembly_with_sidecar(self):
        self.build()
        with self.hold():
            self.stage()
            with self.assertRaises(ValueError):
                self.verify_assembly(lambda root:(root/"remote-fault-history/item-wal").write_bytes(b"sidecar"))

    def test_missing_site_or_changed_profile_rejected_before_compilation(self):
        for key in ("site", "group-adapters", "group-charging-recovery"):
            with self.subTest(key=key), patch.dict(self.bundle["provider_components"]):
                del self.bundle["provider_components"][key]
                with self.assertRaises(ValueError):
                    self.build()
        self.raw["site"] += b"# drift"
        with self.assertRaises(ValueError):
            self.build()
        self.assertFalse(self.calls)

    def test_foreign_owner_and_missing_dependency_are_rejected(self):
        self.bundle["inventory"]["resources"][0]["owner"] = "foreign"
        with self.assertRaises(ValueError):
            self.build()
        self.bundle["inventory"] = doc("resources")
        next(g for g in self.bundle["dependencies"]["groups"] if g["id"]=="artifact-recovery")["requires"].pop()
        with self.assertRaises(ValueError):
            self.build()

    def test_admission_and_capture_loss_cannot_seal(self):
        self.build()
        self.live = False
        with self.assertRaises(ValueError), self.hold():
            self.fail("admitted")
        self.live, self.held = True, False
        self.build()
        with self.assertRaises(ValueError), self.hold():
            self.stage()
        self.assertFalse(self.calls)
        self.assertFalse((self.base/"stage/execution.json").exists())

    def test_independent_restoration_and_fresh_reconciliation(self):
        group = "kindle-replay"
        self.bundle["system_reviews"][group] = {"sha256": B}
        self.build()
        adapter = self.guards[group][0].__self__
        directory = self.base/"stage"/group
        directory.mkdir(mode=0o700, parents=True)
        pins = installed._restore_pins(self.bundle, A, group, adapter.attempt)
        with self.provider_api["reconciliation_scope_factory"](pins, directory, self.deadline) as fresh:
            runtime._proof(fresh, pins, installed.FRESH_FLAGS)
        with self.assertRaises(ValueError):
            with self.provider_api["reconciliation_scope_factory"]({**pins, "attempt_sha256": B}, directory,
                                                           self.deadline):
                self.fail("foreign attempt")
        self.assertFalse(self.calls)
