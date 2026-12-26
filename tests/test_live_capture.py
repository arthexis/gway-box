"""No installed authorities, real devices, unit operations or physical boot."""
from contextlib import contextmanager, closing, nullcontext
from datetime import datetime
import fcntl
import os
import shutil
from test_recovery_owner_reservation import reservation
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

import test_recovery_installed as fixture

installed = fixture.installed
coordinator = installed.coordinator


class LiveCapture(unittest.TestCase):
    def setUp(self):
        case = fixture.InstalledTests("test_manual_dispatch_real_coordinator")
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.legacy_fixture = False
        self.boundary = nullcontext
        self.blocked = lambda: None
        self.case = case
        self.f = case.f
        self.raw = self.f.f.kw["policy_raw"]

    def prepare(self, mode):
        case, f = self.case, self.f
        if mode == "scheduled":
            case.scheduled()
        f.enable_autonomous_base()
        self.cursor = f.w.root / "etc/cursor"
        self.cursor.write_bytes(b"1")
        f.plan["base_capture"]["mutable_files"] = ["/etc/cursor"]
        self.operator = f.f.root / "operator"
        self.operator.mkdir(mode=0o700)
        self.lock = self.operator / "deploy.lock"
        self.lock.touch(mode=0o600)
        self.pending = self.operator / "publication.pending"
        self.archive = f.w.root / "var/lib/recovery/fixture-history"
        self.archive.write_bytes(b"preserved fixture bytes")
        # Compatibility checks opt in to the old external fixture explicitly.
        if self.legacy_fixture or self.boundary is not nullcontext:
            self.original_root = f.root_scope
            f.root_scope = self.owner
        self.native_build = coordinator.assembly.base_capture.build
        bundle = case.bundle
        bundle.update(schema_version=2, base_root=str(f.kw["base_root"]),
                      base_firmware=str(f.kw["base_firmware"]))
        case.custody_review()
        bundle["provider_components"] = {name: "e"*64 for name in
            ("root", "media", "group-system-rebuild", "group-developer-continuation")}
        gen = f.plan["generation_evidence"]
        b = gen["baseline"]
        db = f.f.db.relative_to("/").as_posix()
        f.plan["mappings"][1]["destination"] = db
        (f.w.root / db).parent.mkdir(parents=True, exist_ok=True)
        b["resources"].append(dict(id="database", owner="agent", category="databases",
            stage="offline", kind="sqlite", selector={"path": db}, disposition="required", expected=None))
        spec = {k: b[k] for k in ("schema_version", "source_node", "generation", "scope")}
        spec["resources"] = [{k:v for k,v in row.items() if k != "expected"} for row in b["resources"]]
        audit = coordinator.assembly.generation.audit
        b["spec_sha256"] = audit.digest(spec)
        gen["baseline_sha256"] = audit.digest(b)
        bundle["custody"].update(machine_id_sha256=b["source_identity"]["machine_sha256"],
                                runtime_manifest_sha256=gen["runtime_manifest_sha256"])
        f.review["budget"]["capacity_projection"]["metadata_bytes"] = 65536
        f.review["assembly_plan_sha256"] = installed.digest(f.plan)
        case.refresh()
        return installed.capture_requirements(bundle, self.raw, case.provider, mode)

    @contextmanager
    def owner(self, pins, **options):
        # Real Box operator lock. The disposable publisher below is the only
        # writer of its intent. Remote/AgentOps stay fixture authorities.
        fd = os.open(self.operator, os.O_RDONLY | os.O_DIRECTORY)
        try:
            with reservation._hold_operator_lock(fd, os.geteuid()) as check, self.boundary() as remote, self.original_root(pins, **options) as scope:
                original = scope.recheck
                def verify():
                    check()
                    if remote is not None:
                        remote.recheck()
                    try:
                        self.pending.lstat()
                    except FileNotFoundError:
                        return original()
                    raise ValueError("fixture publication unresolved")
                scope.recheck = verify
                verify()
                yield scope
                verify()
        finally:
            os.close(fd)

    def build(self, *args, **options):
        f = self.f
        self.assertIn("root-enter", f.events)
        self.assertNotIn("media-enter", f.events)
        f.events.append("base-build")
        self.blocked()
        if self.legacy_fixture or self.boundary is not nullcontext:
            with self.lock.open("rb") as competitor, self.assertRaises(BlockingIOError):
                fcntl.flock(competitor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        def copy(argv, guard, deadline):
            self.assertTrue(guard())
            src, dst = map(Path, argv[-2:])
            omitted = {a.split("=",1)[1].strip("/") for a in argv if a.startswith("--exclude=")}
            def skip(directory, names):
                rel = Path(directory).relative_to(src)
                return [n for n in names if str(rel/n) in omitted or str(rel/n)+"/***" in omitted]
            if "--dry-run" in argv:
                # Fixture-only rsync transport. Native manifest and writer
                # verification still run on the disposable root and firmware.
                return 0, 0
            shutil.copytree(src,dst,dirs_exist_ok=True,symlinks=True,ignore=skip)
            return 0, 0
        options.update(source_root=f.w.root, source_firmware=f.w.firmware, runner=copy)
        return self.native_build(*args, **options)

    def dispatch(self, mode):
        case, f = self.case, self.f
        with patch.object(installed, "_installed_inputs", return_value=(case.bundle,self.raw,case.provider)), \
             patch.object(installed, "OPPORTUNITIES", case.slot), \
             patch.object(installed, "_provider", case.loader), \
             patch.object(installed.systemd, "verify_legacy_inactive", case.legacy_check), \
             patch.object(installed, "datetime", wraps=datetime) as clock, \
             patch.object(coordinator, "execute_recovery", case.execute), \
             patch.object(coordinator.assembly, "verify_generation_source",
                          side_effect=fixture.fixture.c.assembly.verify_generation_source), \
             patch.object(coordinator.assembly.base_capture, "build", side_effect=self.build):
            clock.now.return_value = f.now
            return installed.run(case.pin, mode)

    def success(self, mode):
        f = self.f
        plan = self.prepare(mode)
        self.assertFalse(plan["backup_admitted"])
        self.assertEqual(plan["base"]["strategy"], "local-system-v1")
        dev = plan["groups"]["developer-continuation"]
        self.assertEqual(dev["requires"], ("system-rebuild",))
        self.assertEqual(dev["members"]["database"]["proof"], "native-backup-restore")
        self.assertEqual(dev["members"]["history"]["proof"], "owner-capture-restore")
        with closing(sqlite3.connect(f.f.db)) as db:
            self.assertEqual(db.execute("pragma journal_mode=wal").fetchone(), ("wal",))
            db.execute("create table live(value)")
            db.execute("insert into live values(42)")
            db.commit()
            self.assertGreater(Path(str(f.f.db)+"-wal").stat().st_size, 0)
            if self.boundary is nullcontext:
                # An unrelated publisher remains busy for the entire installed run.
                self.pending.write_bytes(b"private publisher state")
                with self.lock.open("rb") as other:
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    result = self.dispatch(mode)
                self.assertEqual(self.pending.read_bytes(), b"private publisher state")
            else:
                result = self.dispatch(mode)
        self.assertEqual(result["status"], "candidate-offline-verified")
        self.assertFalse(result["production_last_good"])
        self.assertFalse(result["boot_tested"])
        self.assertEqual(self.archive.read_bytes(), b"preserved fixture bytes")
        self.assertEqual((f.w.dst_root/self.archive.relative_to(f.w.root)).read_bytes(), self.archive.read_bytes())
        self.assertEqual((f.w.dst_root/"etc/cursor").read_bytes(), b"1")
        with self.lock.open("rb") as other:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertEqual(f.events.count("root-enter"), 1)
        self.assertLess(f.events.index("base-build"), f.events.index("write"))
        with closing(sqlite3.connect((f.w.dst_root/f.f.db.relative_to("/")).as_uri()+"?mode=ro&immutable=1",uri=True)) as restored:
            self.assertEqual(restored.execute("select value from live").fetchall(), [(42,)])
            self.assertEqual(restored.execute("pragma integrity_check").fetchone(), ("ok",))

    def test_manual(self):
        self.success("manual")

    def test_scheduled(self):
        self.success("scheduled")

    def test_legacy_fixture_conflicting_publication(self):
        self.legacy_fixture = True
        self.prepare("manual")
        with self.lock.open("rb") as other:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(reservation.Deferred, "lock busy"):
                self.dispatch("manual")
        self.assertNotIn("base-build", self.f.events)
        self.assertNotIn("write", self.f.events)

    def test_legacy_fixture_unknown_effect_without_active_writer(self):
        self.legacy_fixture = True
        self.prepare("scheduled")
        self.pending.touch()
        with self.assertRaisesRegex(ValueError, "publication unresolved"):
            self.dispatch("scheduled")
        self.assertTrue(self.pending.exists())
        self.assertNotIn("base-build", self.f.events)

    def test_wrong_burner(self):
        self.prepare("scheduled")
        self.f.observation["blockdevices"][-1]["serial"] = "different"
        with self.assertRaises(ValueError):
            self.dispatch("scheduled")
        self.assertNotIn("base-build", self.f.events)
        self.assertNotIn("write", self.f.events)

    def test_mutable_file_changed_before_set_seal(self):
        self.prepare("manual")
        base = coordinator.assembly.base_capture
        copy = base._copy_file
        def change(src, *args):
            result = copy(src, *args)
            if src == self.cursor:
                src.write_bytes(b"changed")
            return result
        with patch.object(base,"_copy_file",side_effect=change), self.assertRaisesRegex(base.Deferred,"mutable base set changed"):
            self.dispatch("manual")
        self.assertNotIn("write", self.f.events)

    def test_interrupted_after_reservation(self):
        self.prepare("manual")
        ledger = coordinator.journal.Journal(self.f.w.state)
        def interrupt(*args):
            raise InterruptedError("capture interrupted")
        self.f.f.capture_history = interrupt
        with self.assertRaisesRegex(InterruptedError,"capture interrupted"):
            self.dispatch("manual")
        self.assertNotIn("write", self.f.events)
        self.assertEqual(ledger.status()["active_count"], 1)
        with self.assertRaises(coordinator.journal.Busy):
            ledger.require_available("a"*32)
        self.assertEqual(self.archive.read_bytes(), b"preserved fixture bytes")

    def test_tampered_scope(self):
        self.prepare("manual")
        self.f.plan["base_capture"]["mutable_files"].clear()
        with self.assertRaises(installed.Deferred):
            installed.capture_requirements(self.case.bundle,self.raw,self.case.provider,"manual")
        self.assertFalse(self.case.calls)

    def test_legacy_fixture_effect_appears_after_base_before_group_seal(self):
        self.legacy_fixture = True
        self.prepare("scheduled")
        capture = self.f.f.capture_history
        def race(*args):
            capture(*args)
            self.pending.write_bytes(b"unsettled")
        self.f.f.capture_history = race
        with self.assertRaisesRegex(ValueError, "publication unresolved"):
            self.dispatch("scheduled")
        self.assertNotIn("write", self.f.events)
        self.assertEqual(self.pending.read_bytes(), b"unsettled")

    def test_no_release_by_foreign_reservation_after_interruption(self):
        self.prepare("scheduled")
        ledger = coordinator.journal.Journal(self.f.w.state)
        old = "f"*32
        token = ledger.reserve(old, "maintenance")
        with self.assertRaises(coordinator.journal.Busy):
            self.dispatch("scheduled")
        self.assertNotIn("base-build", self.f.events)
        with self.assertRaises(ValueError):
            ledger.finish(old, "0"*64, "failed")
        ledger.require_active_maintenance(old)
        # Only this test owns the deliberately empty reservation.
        ledger.finish(old, token, "failed")
        self.assertEqual(ledger.status()["active_count"], 0)
        self.assertNotIn("write", self.f.events)
