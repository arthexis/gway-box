from contextlib import closing
import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


snapshot = load("snapshot-sqlite")
restore = load("restore-sqlite")
codex = load("verify-codex-index")
A = "11111111-1111-1111-1111-111111111111"
B = "22222222-2222-2222-2222-222222222222"


class CodexIndexTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "fixture.sqlite"

    def recover(self, rows):
        with closing(sqlite3.connect(self.source)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE threads(id TEXT, attached_thread_parent_id TEXT, archived INTEGER)")
            db.executemany("INSERT INTO threads VALUES (?,?,?)", rows)
        staged = self.root / "snapshot.sqlite"
        receipt = snapshot.snapshot(self.source, staged)
        result = self.root / "restored.sqlite"
        restore.restore(staged, result, receipt["sha256"])
        return result, receipt["sha256"]

    def test_restored_index_preserves_topology_without_resumption(self):
        path, digest = self.recover([(A, None, 1), (B, A, 0)])
        before = path.read_bytes()
        result = codex.verify(path, digest)
        self.assertEqual(result["thread_count"], 2)
        self.assertEqual(result["unarchived_count"], 1)
        for flag in ("session_rollouts_verified", "resume_authorized", "lease_reconciled",
                     "production_last_good", "backup_admitted"):
            self.assertFalse(result[flag])
        self.assertNotIn(A, str(result))
        self.assertEqual(path.read_bytes(), before)

    def test_missing_parent(self):
        with self.assertRaises(ValueError):
            codex.verify(*self.recover([(B, A, 0)]))

    def test_cycle(self):
        with self.assertRaises(ValueError):
            codex.verify(*self.recover([(A, B, 0), (B, A, 0)]))

    def test_duplicate(self):
        with self.assertRaises(ValueError):
            codex.verify(*self.recover([(A, None, 0), (A, None, 1)]))

    def test_digest_mismatch(self):
        path, _ = self.recover([(A, None, 0)])
        with self.assertRaises(ValueError):
            codex.verify(path, "0" * 64)

    def test_sidecar_rejected(self):
        path, digest = self.recover([(A, None, 0)])
        Path(str(path) + "-wal").write_bytes(b"fixture")
        with self.assertRaises(ValueError):
            codex.verify(path, digest)


if __name__ == "__main__":
    unittest.main()
