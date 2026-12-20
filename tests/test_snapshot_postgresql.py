import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("postgres_snapshot",
    Path(__file__).resolve().parents[1] / "scripts/snapshot-postgresql.py")
pg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pg)


class GlobalsTests(unittest.TestCase):
    def test_native_globals_private_no_password_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "globals.sql"
            calls = []
            def run(argv, timeout, *, output=None):
                calls.append(argv)
                output.write(b"fixture globals")
            args = ["--host", tmp, "--port", "5432", "--username", "fixture",
                    "--dbname", "postgres", "--no-password"]
            with (patch.object(pg, "connection", return_value=args),
                  patch.object(pg, "tools", return_value="/fixture/pg_dumpall"),
                  patch.object(pg, "run", side_effect=run)):
                receipt = pg.snapshot_globals(tmp, 5432, "fixture", "postgres", path, "/fixture")
                self.assertTrue(receipt["globals_included"])
                self.assertFalse(receipt["role_passwords_included"])
                self.assertFalse(receipt["restore_tested"])
                self.assertEqual(receipt["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertIn("--globals-only", calls[0])
                self.assertIn("--no-role-passwords", calls[0])
                self.assertIn("--no-password", calls[0])
                self.assertIn("--database", calls[0])
                with self.assertRaises(FileExistsError):
                    pg.snapshot_globals(tmp, 5432, "fixture", "postgres", path, "/fixture")
                self.assertEqual(len(calls), 1)

    def test_failed_writer_never_publishes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "globals.sql"
            def writer(out, remaining):
                out.write(b"partial")
                raise RuntimeError("failed")
            with self.assertRaises(RuntimeError):
                pg.publish_snapshot(path, 20, writer)
            self.assertFalse(path.exists())
