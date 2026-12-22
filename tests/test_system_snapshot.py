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
        db = self.root/"db"
        conn = sqlite3.connect(db)
        try:
            conn.execute("CREATE TABLE messages (id INTEGER)")
            conn.commit()
        finally:
            conn.close()
        expected = adapters.sqlite_payloads(runtime, bindings, self.deadline,
                                             restored={"mail-index":self.root})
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
