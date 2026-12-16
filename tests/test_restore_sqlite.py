import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import unittest

root = Path(__file__).resolve().parents[1]
def load(name):
    spec = importlib.util.spec_from_file_location(name, root / "scripts" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

snapshot = load("snapshot-sqlite")
restore = load("restore-sqlite")


class RestoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "source.db"
        self.copy = self.root / "snapshot.db"
        self.target = self.root / "restored.db"
        with sqlite3.connect(self.source) as db:
            db.execute("CREATE TABLE test (value TEXT)")
            db.execute("INSERT INTO test VALUES ('before')")
        self.receipt = snapshot.snapshot(self.source, self.copy)

    def test_roundtrip(self):
        with sqlite3.connect(self.source) as db:
            db.execute("UPDATE test SET value='after'")
        result = restore.restore(self.copy, self.target, self.receipt["sha256"])
        self.assertTrue(result["restore_tested"])
        self.assertFalse(result["live_restore"])
        with sqlite3.connect(self.target) as db:
            self.assertEqual(db.execute("SELECT value FROM test").fetchall(), [("before",)])

    def test_bad_digest_no_destination(self):
        with self.assertRaises(ValueError):
            restore.restore(self.copy, self.target, "0" * 64)
        self.assertFalse(self.target.exists())

    def test_no_overwrite(self):
        self.target.write_bytes(b"last-good")
        with self.assertRaises(FileExistsError):
            restore.restore(self.copy, self.target, self.receipt["sha256"])
        self.assertEqual(self.target.read_bytes(), b"last-good")

    def test_reject_sidecars(self):
        Path(str(self.target) + "-wal").write_bytes(b"keep")
        with self.assertRaises(ValueError):
            restore.restore(self.copy, self.target, self.receipt["sha256"])
        self.assertFalse(self.target.exists())

    def test_reject_non_database_even_with_valid_digest(self):
        import hashlib
        self.copy.write_bytes(b"not a database")
        with self.assertRaises(sqlite3.Error):
            restore.restore(self.copy, self.target, hashlib.sha256(b"not a database").hexdigest())
        self.assertFalse(self.target.exists())


if __name__ == "__main__":
    unittest.main()
