"""Disposable system recovery integration. Never consult installed identity."""
import importlib.util
from pathlib import Path
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runtime = load(ROOT / "scripts/recovery-coordinator.py")
adapters = load(ROOT / "owners/components/group-adapters.py")


class SystemSnapshotTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.deadline = time.monotonic()+30
        self.bindings = {}
        for key in adapters.SystemSnapshot.fields:
            path = self.root / key
            if key == "boot-root":
                path.mkdir(mode=0o700)
                (path/"config.txt").write_bytes(b"arm_64bit=1")
            else:
                path.write_bytes(key.encode())
                path.chmod(0o600)
            self.bindings[key] = {"selectors": [dict(id="part", path=str(path),
                                                     kind="directory" if path.is_dir() else "file")]}
        self.snapshot = adapters.SystemSnapshot(runtime, self.bindings)

    def test_capture_restore_and_assembled_paths(self):
        expected = self.snapshot.projection(self.deadline)
        restored = {}
        for key in self.bindings:
            restored[key] = self.root / (key+"-restored")
            self.snapshot.roundtrip(key, self.root/(key+"-saved"), restored[key], self.deadline, lambda: None)
        self.assertEqual(expected, self.snapshot.projection(self.deadline, restored=restored))
        outputs = {k: {"part": p/"part"} for k, p in restored.items()}
        outputs["node-identity"] = {".": restored["node-identity"]}
        self.assertEqual(expected, self.snapshot.projection(self.deadline, outputs=outputs))
        (restored["node-identity"]/"part").chmod(0o644)
        self.assertNotEqual(expected, self.snapshot.projection(self.deadline, outputs=outputs))
        (restored["node-identity"]/"part").chmod(0o600)
        (restored["boot-root"]/"part"/"config.txt").write_bytes(b"changed")
        self.assertNotEqual(expected, self.snapshot.projection(self.deadline, restored=restored))

    def test_scope_loss_prevents_capture(self):
        def stop():
            raise ValueError("guard lost")
        with self.assertRaisesRegex(ValueError, "guard lost"):
            self.snapshot.roundtrip("node-identity", self.root/"capture", self.root/"restore",
                                    self.deadline, stop)
        self.assertFalse((self.root/"capture").exists())

    def test_refuse_aliases_and_incomplete_output(self):
        with self.assertRaises(ValueError):
            self.snapshot.projection(self.deadline, outputs={})
        path = self.root/"node-identity"
        path.unlink()
        path.symlink_to(self.root/"peripheral-config")
        with self.assertRaises(ValueError):
            self.snapshot.projection(self.deadline)

    def test_reject_source_change_during_copy(self):
        def mutate():
            if (self.root/"capture"/"part").exists():
                (self.root/"node-identity").write_bytes(b"modified")
        with self.assertRaises(ValueError):
            self.snapshot.roundtrip("node-identity", self.root/"capture", self.root/"restore",
                                    self.deadline, mutate)

    def test_sqlite_restored_and_assembled_payloads(self):
        import sqlite3
        import shutil
        bindings = {"mail-index": {"method":"sqlite","selectors":[{"kind":"sqlite","id":"db"}]}}
        restored = self.root/"sqlite-restored"
        restored.mkdir()
        db = restored/"db"
        conn = sqlite3.connect(db)
        try:
            conn.execute("CREATE TABLE messages (id INTEGER)")
            conn.commit()
        finally:
            conn.close()
        expected = adapters.sqlite_payloads(runtime, bindings, self.deadline,
                                             restored={"mail-index":restored})
        unexpected=restored/"unreviewed.sqlite3"
        unexpected.touch()
        with self.assertRaises(ValueError):
            adapters.sqlite_payloads(runtime, bindings, self.deadline, restored={"mail-index":restored})
        unexpected.unlink()
        target = self.root/"receipts.sqlite3"
        shutil.copyfile(db, target)
        def observed():
            return adapters.sqlite_payloads(runtime, bindings, self.deadline,
                                             outputs={"mail-index":{"db":target}})
        self.assertEqual(expected, observed())
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(target)+suffix)
            sidecar.touch()
            with self.assertRaises(ValueError):
                observed()
            sidecar.unlink()
        target.write_bytes(b"changed")
        self.assertNotEqual(expected, observed())
        target.unlink()
        target.symlink_to(db)
        with self.assertRaises(ValueError):
            observed()

    def test_fat_projection_only_for_mapped_firmware(self):
        import shutil
        snap = self.snapshot
        mapping = dict(group="system-rebuild", resource="boot-root", volume="firmware")
        labels = snap.firmware_labels([dict(mapping, source="part")])
        self.assertEqual(labels, {"part"})
        self.assertEqual(labels, snap.firmware_labels([dict(mapping, source=".")]))
        with self.assertRaises(ValueError):
            snap.firmware_labels([dict(mapping, resource="node-identity", source=".")])
        outputs = {k: {"part": self.root/k} for k in self.bindings}
        target = self.root/"firmware"
        shutil.copytree(self.root/"boot-root", target)
        outputs["boot-root"]["part"] = target
        file = target/"config.txt"
        file.chmod(0o600 if file.stat().st_mode & 0o077 else 0o644)
        expected = snap.projection(self.deadline, firmware=labels)
        def assembled():
            return snap.projection(self.deadline, outputs=outputs, firmware=labels)
        self.assertEqual(expected, assembled())
        self.assertNotEqual(snap.projection(self.deadline),
                            snap.projection(self.deadline, outputs=outputs))
        (self.root/"node-identity").chmod(0o644)
        self.assertNotEqual(expected, assembled())
        (self.root/"node-identity").chmod(0o600)
        file.write_bytes(b"wrong payload")
        self.assertNotEqual(expected, assembled())

    def test_system_capture_requires_bound_owner_receipt(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        key = "peripheral-config"
        binding = self.bindings[key]
        expected = dict(group="system-rebuild", resource=key, attempt_sha256="a"*64,
                        binding_sha256=runtime.digest(binding), owner_evidence_sha256="b"*64,
                        checks=dict(capture_verified=True, isolated_restore_verified=True))
        guard = Mock()
        guard.recheck.return_value = True
        owner = Mock()
        group = SimpleNamespace(name="system-rebuild", runtime=runtime, bindings=self.bindings,
                                attempt="a"*64, rules=SimpleNamespace(evidence={key:"b"*64}),
                                snapshot=self.snapshot, archive=False, active=owner, deadline=self.deadline,
                                witness=guard)
        execute = adapters.Group.capture(group, key)
        def run(receipt, index):
            owner.verify_snapshot.return_value = receipt
            group.directory = self.root/str(index)
            base = group.directory/key
            base.mkdir(parents=True)
            execute(binding, base/"captured", base/"restored", 20, guard)
        for i, invalid in enumerate([None, {}, dict(expected, attempt_sha256="c"*64),
                                     dict(expected, owner_evidence_sha256="c"*64),
                                     dict(expected, binding_sha256="c"*64),
                                     dict(expected, checks={"capture_verified":True}),
                                     dict(expected, checks=dict(capture_verified=True,
                                                                 isolated_restore_verified=False))]):
            with self.subTest(i=i), self.assertRaises(ValueError):
                run(invalid, i)
        run(expected, "valid")
        owner.capture_restore.assert_not_called()
        self.assertEqual(owner.verify_snapshot.call_count, 8)

    def test_interruption_mid_stream_leaves_no_published_partial_file(self):
        source = self.root/"node-identity"
        payload = b"x" * (2 * 1024 * 1024 + 1)
        source.write_bytes(payload)
        for phase in ("capture", "restore"):
            saved = self.root/(phase+"-saved")
            restored = self.root/(phase+"-restored")
            interrupted = saved if phase == "capture" else restored
            def guard():
                if any(p.stat().st_size > 0 for p in interrupted.glob("*/payload")):
                    raise InterruptedError("reservation lost mid-stream")
            with self.subTest(phase=phase), self.assertRaises(InterruptedError):
                self.snapshot.roundtrip("node-identity", saved, restored, self.deadline, guard)
            self.assertEqual(list(interrupted.iterdir()), [])
            self.assertEqual(list(restored.iterdir()), [])
            self.assertEqual(source.read_bytes(), payload)
            if phase == "restore":
                self.assertEqual((saved/"part").read_bytes(), payload)

    def test_regular_file_limit_is_inclusive(self):
        source = self.root/"node-identity"
        limit = 64 * 1024 * 1024
        with source.open("wb") as stream:
            stream.truncate(limit)
        self.snapshot.measure(source, "file", self.deadline)
        with source.open("ab") as stream:
            stream.write(b"x")
        with self.assertRaises(ValueError):
            self.snapshot.measure(source, "file", self.deadline)
        with self.assertRaises(ValueError):
            self.snapshot.copy_file(source, self.root/"oversize", self.deadline, lambda: None)
        self.assertFalse((self.root/"oversize").exists())
