import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "snapshot", Path(__file__).resolve().parents[1] / "scripts/snapshot-sqlite.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.source = Path(self.tmp.name) / "source.db"
        self.target = Path(self.tmp.name) / "snapshot.db"
        self.conn = sqlite3.connect(self.source)
        self.addCleanup(self.conn.close)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("CREATE TABLE data(value TEXT)")
        self.conn.execute("INSERT INTO data VALUES ('committed')")
        self.conn.commit()

    def test_committed_wal_snapshot(self):
        self.conn.execute("INSERT INTO data VALUES ('uncommitted')")
        result = module.snapshot(self.source, self.target)
        self.assertEqual(result["status"], "sqlite-snapshot-verified")
        self.assertFalse(result["cross_component_consistency"])
        self.assertFalse(result["restore_tested"])
        with sqlite3.connect(self.target) as target:
            self.assertEqual(target.execute("SELECT value FROM data").fetchall(), [("committed",)])
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)

    def test_preserve_existing_snapshot(self):
        self.target.write_bytes(b"last-good")
        with self.assertRaises(FileExistsError):
            module.snapshot(self.source, self.target)
        self.assertEqual(self.target.read_bytes(), b"last-good")

    def test_reject_existing_sidecar(self):
        wal = Path(str(self.target) + "-wal")
        wal.write_bytes(b"keep")
        with self.assertRaises(ValueError):
            module.snapshot(self.source, self.target)
        self.assertEqual(wal.read_bytes(), b"keep")
        self.assertFalse(self.target.exists())

    def test_invalid_database(self):
        bad = self.source.with_name("bad.db")
        bad.write_bytes(b"not SQLite")
        with self.assertRaises(sqlite3.Error):
            module.snapshot(bad, self.target)
        self.assertFalse(self.target.exists())

    def test_no_source_overwrite(self):
        with self.assertRaises(ValueError):
            module.snapshot(self.source, self.source)


if __name__ == "__main__":
    unittest.main()
