"""Native standalone observations only, with disposable synthetic sources."""
from contextlib import closing
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import patch

import test_recovery_audit as fixtures

a = fixtures.a
spec = importlib.util.spec_from_file_location("installed", fixtures.BASE/"scripts/recovery-installed.py")
installed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installed)


class NativeAuditTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root/"private.sqlite"
        self.tree = a.Tree(self.root, self.root)
        scratch = tempfile.TemporaryDirectory(dir="/dev/shm")
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.addCleanup(self.check_clean)
        self.use(a, "SQLITE_SCRATCH", self.scratch)
        self.deadline = time.monotonic()+10

    def check_clean(self):
        self.assertEqual(list(self.scratch.iterdir()), [])

    def use(self, obj, name, value):
        change = patch.object(obj, name, value)
        change.start()
        self.addCleanup(change.stop)

    def create(self, mode="delete"):
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("pragma journal_mode="+mode).fetchone(), (mode,))
            db.execute("create table records(payload text)")
            db.execute("insert into records values('private payload')")
            db.commit()
        self.assertEqual(list(self.root.iterdir()), [self.path])
        raw = self.path.read_bytes()
        self.assertEqual(raw[18:20], bytes([2 if mode=="wal" else 1])*2)
        return raw

    def inspect(self):
        return a.sqlite_check(self.tree, self.path.name, self.deadline)

    def assert_native(self, mode):
        raw = self.create(mode)
        before = a.stamp(self.path.stat())
        connect = sqlite3.connect
        opened = []

        def native(database, **kwargs):
            # Reproduce a deserialize backend that cannot open either image.
            if database == ":memory:":
                raise sqlite3.OperationalError("unable to open database file")
            copy = next(self.scratch.glob("*/standalone.db"))
            self.assertEqual(copy.stat().st_mode & 0o777, 0o600)
            self.assertEqual(copy.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(database, copy.as_uri()+"?mode=ro&immutable=1")
            self.assertTrue(kwargs["uri"])
            self.assertEqual(copy.read_bytes(), raw)
            opened.append(copy)
            return connect(database, **kwargs)

        with patch.object(a.sqlite3, "connect", side_effect=native):
            self.assertEqual(self.inspect(), dict(integrity="ok", content_sha256=hashlib.sha256(raw).hexdigest()))
        self.assertEqual(len(opened), 1)
        self.assertEqual(a.stamp(self.path.stat()), before)
        self.assertEqual(self.path.read_bytes(), raw)
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_wal_without_auxiliaries(self):
        self.assert_native("wal")

    def test_rollback_without_deserialize(self):
        self.assert_native("delete")

    def test_corrupt_btree_and_not_a_database(self):
        data = bytearray(self.create())
        data[100] = 0xff  # damage only the disposable fixture's root b-tree
        for bad in (data, b"invalid"*1024):
            self.path.write_bytes(bad)
            self.assertEqual(self.inspect()["integrity"], "failed")
            self.check_clean()

    def test_live_sidecars_including_broken_links_refused(self):
        self.create("wal")
        for suffix in ("-wal", "-shm", "-journal"):
            sidecar = Path(str(self.path)+suffix)
            sidecar.symlink_to("absent")
            with patch.object(a.sqlite3, "connect", side_effect=AssertionError), \
                    self.assertRaisesRegex(a.Unknown, "snapshot-required"):
                self.inspect()
            self.assertTrue(sidecar.is_symlink())
            sidecar.unlink()

    def test_change_during_copy(self):
        self.create()
        read = os.read

        def racing_read(fd, size):
            data = read(fd, size)
            with self.path.open("ab") as out:
                out.write(b"changed")
            return data

        with patch.object(a.os, "read", side_effect=racing_read), \
                patch.object(a.sqlite3, "connect", side_effect=AssertionError), \
                self.assertRaisesRegex(a.Unknown, "source-changed"):
            self.inspect()

    def test_replacement_or_sidecar_during_check(self):
        raw = self.create()
        native = a._quick_check
        for action in ("replace", "wal"):
            def race(path, deadline):
                result = native(path, deadline)
                if action == "replace":
                    self.path.rename(self.root/"previous")
                    self.path.write_bytes(raw)
                else:
                    Path(str(self.path)+"-wal").touch()
                return result
            with patch.object(a, "_quick_check", side_effect=race), self.assertRaises(a.Unknown):
                self.inspect()
            self.check_clean()

    def test_unavailable_tmpfs_capacity_size_and_deadline(self):
        raw = self.create()
        with patch.object(a, "_tmpfs", return_value=False), self.assertRaisesRegex(a.Unknown, "tmpfs"):
            self.inspect()
        with patch.object(a, "SQLITE_RESERVE", 2**62), self.assertRaisesRegex(a.Unknown, "tmpfs"):
            self.inspect()
        with patch.object(a, "MAX_READ", len(raw)-1), self.assertRaisesRegex(a.Unknown, "source"):
            self.inspect()
        with patch.object(a, "SQLITE_SCRATCH", self.root/"missing"), self.assertRaisesRegex(a.Unknown, "tmpfs"):
            self.inspect()
        self.deadline = time.monotonic()-1
        with self.assertRaisesRegex(a.Unknown, "deadline"):
            self.inspect()

    def test_operational_error_is_unknown_and_scratch_sidecars_removed(self):
        self.create()
        def fail(*args, **kwargs):
            copy = next(self.scratch.glob("*/standalone.db"))
            for suffix in ("-wal", "-shm", "-journal"):
                Path(str(copy)+suffix).touch()
            raise sqlite3.OperationalError("private diagnostic")
        row = dict(fixtures.path("database", "databases", self.path.name, "sqlite"), expected=None)
        with patch.object(a.sqlite3, "connect", side_effect=fail):
            result = a.inspect_row(self.tree, row, None, self.deadline, False, None)
        self.assertEqual((result["state"], result["reason"]), ("unknown", "sqlite-check-unavailable"))
        self.assertNotIn("private", json.dumps(result))

    def test_missing_file_is_still_a_final_failure(self):
        row = dict(fixtures.path("database", "databases", self.path.name, "sqlite"), expected=None)
        result = a.inspect_row(self.tree, row, None, self.deadline, False, None)
        self.assertEqual((result["state"], result["reason"]), ("missing-failure", "not-present"))

    def test_deadline_during_native_call(self):
        self.create()
        connect = sqlite3.connect
        def delayed(*args, **kwargs):
            db = connect(*args, **kwargs)
            clock.return_value = self.deadline
            return db
        with patch.object(a.time, "monotonic", return_value=self.deadline-1) as clock, \
                patch.object(a.sqlite3, "connect", side_effect=delayed), \
                self.assertRaisesRegex(a.Unknown, "deadline"):
            self.inspect()

    def test_install_refresh_historical_failures_and_redacted_refusal(self):
        audit = installed.coordinator.assembly.generation.audit
        self.create("wal")
        rows = [fixtures.path("secret-owner-"+str(i), "databases", self.path.name, "sqlite")
                for i in range(5)]
        spec = dict(schema_version=1, source_node="gway-001", generation="1"*32,
                    scope="partial", resources=rows)
        identity = dict(machine_sha256="a"*64, root_uuid="root", root_partuuid="root-id",
                        boot_uuid="boot", boot_partuuid="boot-id")
        evidence = dict(baseline=dict(spec, spec_sha256=audit.digest(spec), source_identity=identity,
            resources=[dict(row, expected={"integrity":"failed"}) for row in rows]))
        with patch.object(audit, "Tree", return_value=self.tree), \
                patch.object(audit, "SQLITE_SCRATCH", self.scratch):
            installed.refresh_baseline(evidence, "2"*32, self.deadline)
            self.assertTrue(all(r["expected"]["integrity"] == "ok" for r in evidence["baseline"]["resources"]))
            saved = evidence["baseline_sha256"]
            for code in ("snapshot-required", "integrity-failed", "tmpfs-unavailable"):
                if code == "snapshot-required":
                    Path(str(self.path)+"-wal").touch()
                elif code == "integrity-failed":
                    Path(str(self.path)+"-wal").unlink()
                    self.path.write_bytes(b"corrupted database"*100)
                else:
                    self.use(audit, "_tmpfs", lambda fd: False)
                with self.assertRaises(installed.Refused) as error:
                    installed.refresh_baseline(evidence, "3"*32, self.deadline)
                self.assertEqual(installed.public_reason(error.exception),
                                 "installed-recovery-sqlite-"+code+"-resource-0")
                self.assertEqual(evidence["baseline_sha256"], saved)
        unsafe = installed.SQLiteBaselineRefused(1, "private path")
        self.assertNotIn("private", installed.public_reason(unsafe))
