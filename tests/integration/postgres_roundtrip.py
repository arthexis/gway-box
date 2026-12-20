"""Disposable PostgreSQL integration test. Run as non-root with networking disabled."""
import argparse
import importlib.util
import os
from pathlib import Path
import socket
import sqlite3
import threading
from contextlib import closing
import subprocess
import tempfile
import unittest

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("pg_snapshot", root / "scripts/snapshot-postgresql.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def load(name):
    spec = importlib.util.spec_from_file_location(name, root / "scripts" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--bindir", required=True, type=Path)
    args = p.parse_args()
    if os.geteuid() == 0 or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("integration requires non-root isolated network namespace")
    with tempfile.TemporaryDirectory(prefix="box-pg-") as tmp:
        root = Path(tmp)
        data, sock, stage = root / "data", root / "socket", root / "stage"
        sock.mkdir(mode=0o700)
        stage.mkdir(mode=0o700)
        port = 55432
        def run(name, *argv, capture=False):
            return subprocess.run([str(args.bindir / name), *map(str, argv)], check=True,
                                  timeout=60, text=True, capture_output=capture)
        run("initdb", "-D", data, "--auth=trust", "--username=fixture_owner", "--no-locale")
        run("pg_ctl", "-D", data, "-l", root / "postgres.log",
            "-o", f"-c listen_addresses='' -k {sock} -p {port}", "-w", "start")
        try:
            connect = ("-h", sock, "-p", port, "-U", "fixture_owner")
            run("createdb", *connect, "original")
            run("psql", *connect, "-d", "original", "-v", "ON_ERROR_STOP=1", "-c",
                "CREATE TABLE sample (value text); INSERT INTO sample VALUES ('before');")
            target = stage / "backup.dump"
            receipt = module.snapshot(sock, port, "fixture_owner", "original", target, args.bindir)
            assert receipt["status"] == "postgresql-archive-inspected"
            assert not receipt["restore_tested"]
            run("psql", *connect, "-d", "original", "-v", "ON_ERROR_STOP=1", "-c",
                "UPDATE sample SET value='after';")
            run("createdb", *connect, "restored")
            run("pg_restore", *connect, "-d", "restored", "--exit-on-error",
                "--no-owner", "--no-privileges", target)
            value = run("psql", *connect, "-d", "restored", "-At", "-c",
                        "SELECT value FROM sample;", capture=True).stdout.strip()
            assert value == "before", value
            try:
                module.snapshot(sock, port, "fixture_owner", "original", target, args.bindir)
            except FileExistsError:
                pass
            else:
                raise AssertionError("existing archive was not protected")
            print("PostgreSQL offline archive/restore round-trip passed")
            # Exercise native globals and ownership/ACL restoration on a
            # different empty, disposable local cluster. No real passwords
            # are introduced or exported.
            run("psql", *connect, "-d", "original", "-v", "ON_ERROR_STOP=1", "-c",
                "CREATE ROLE fixture_reader NOLOGIN; "
                "CREATE ROLE fixture_member LOGIN; "
                "GRANT fixture_reader TO fixture_member; "
                "GRANT SELECT ON sample TO fixture_reader;")
            globals_path = stage / "globals.sql"
            globals_receipt = module.snapshot_globals(sock, port, "fixture_owner",
                "original", globals_path, args.bindir)
            assert globals_receipt["globals_included"]
            assert not globals_receipt["role_passwords_included"]
            assert not globals_receipt["restore_tested"]
            acl_archive = stage / "owned.dump"
            module.snapshot(sock, port, "fixture_owner", "original", acl_archive, args.bindir)
            second_data, second_sock = root / "second-data", root / "second-socket"
            second_sock.mkdir(mode=0o700)
            second_port = 55433
            run("initdb", "-D", second_data, "--auth=trust", "--username=fixture_owner", "--no-locale")
            run("pg_ctl", "-D", second_data, "-l", root / "second-postgres.log",
                "-o", f"-c listen_addresses='' -k {second_sock} -p {second_port}", "-w", "start")
            try:
                second = ("-h", second_sock, "-p", second_port, "-U", "fixture_owner")
                # Preserve the bootstrap grantor identity (OID 10) on the
                # disposable destination. pg_dumpall emits CREATE ROLE for
                # that already-existing role, too. Reconcile only that exact
                # known duplicate, preserving ALTER ROLE and all grants;
                # fail on any other SQL error. Never alter the captured dump.
                bootstrap = b"CREATE ROLE fixture_owner;\n"
                raw = globals_path.read_bytes()
                lines = raw.splitlines(keepends=True)
                assert lines.count(bootstrap) == 1, "unexpected bootstrap role declaration"
                replay = stage / "fixture-globals-replay.sql"
                fd = os.open(replay, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as out:
                    out.write(b"".join(line for line in lines if line != bootstrap))
                run("psql", *second, "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-f", replay)
                run("createdb", *second, "-O", "fixture_owner", "owned_restored")
                run("pg_restore", *second, "-d", "owned_restored", "--exit-on-error", acl_archive)
                checked = run("psql", *second, "-d", "owned_restored", "-At", "-c",
                    "SELECT pg_get_userbyid(relowner), "
                    "has_table_privilege('fixture_reader', 'sample', 'SELECT'), "
                    "pg_has_role('fixture_member', 'fixture_reader', 'MEMBER') "
                    "FROM pg_class WHERE oid = 'sample'::regclass;", capture=True).stdout.strip()
                assert checked == "fixture_owner|t|t", checked
                grantor = run("psql", *second, "-d", "owned_restored", "-At", "-c",
                    "SELECT pg_get_userbyid(grantor) FROM pg_auth_members "
                    "WHERE roleid = 'fixture_reader'::regrole AND member = 'fixture_member'::regrole;",
                    capture=True).stdout.strip()
                assert grantor == "fixture_owner", grantor
                assert run("psql", *second, "-d", "owned_restored", "-At", "-c",
                           "SELECT value FROM sample;", capture=True).stdout.strip() == "after"
            finally:
                run("pg_ctl", "-D", second_data, "-m", "fast", "-w", "stop")
            print("PostgreSQL globals, roles, membership, owner and ACL restore passed")
            # A coupled application fixture: both stores encode the same
            # committed epoch. All fixture writes use one shared boundary.
            sqlite_snapshot = load("snapshot-sqlite")
            sqlite_restore = load("restore-sqlite")
            coordinated = load("coordinated-snapshot-fixture")
            gate = threading.Lock()
            source = root / "coupled.db"
            with closing(sqlite3.connect(source)) as db:
                db.execute("CREATE TABLE epoch (value INTEGER)")
                db.execute("INSERT INTO epoch VALUES (7)")
                db.commit()
            run("psql", *connect, "-d", "original", "-v", "ON_ERROR_STOP=1", "-c",
                "CREATE TABLE epoch (value integer); INSERT INTO epoch VALUES (7);")
            def capture_sqlite(path):
                assert gate.locked()
                return sqlite_snapshot.snapshot(source, path)
            def capture_pg(path):
                assert gate.locked()
                return module.snapshot(sock, port, "fixture_owner", "original", path, args.bindir)
            def validate(paths):
                assert gate.locked()
                digest = coordinated.digest_file(paths["sqlite"])[1]
                destination = stage / "coupled-restored.db"
                sqlite_restore.restore(paths["sqlite"], destination, digest)
                with closing(sqlite3.connect(destination)) as db:
                    left = db.execute("SELECT value FROM epoch").fetchone()[0]
                run("createdb", *connect, "coupled_restored")
                run("pg_restore", *connect, "-d", "coupled_restored", "--exit-on-error",
                    "--no-owner", "--no-privileges", paths["postgres"])
                right = int(run("psql", *connect, "-d", "coupled_restored", "-At", "-c",
                                "SELECT value FROM epoch", capture=True).stdout.strip())
                return left == right == 7
            receipt = coordinated.capture_fixture_set(stage / "set",
                {"sqlite": capture_sqlite, "postgres": capture_pg},
                boundary=gate, verify_restored=validate)
            assert receipt["fixture_restore_invariant_verified"]
            assert not receipt["production_quiescence_verified"]
            assert (stage / "set/receipt.json").exists()
            with gate:
                with closing(sqlite3.connect(source)) as db:
                    db.execute("UPDATE epoch SET value=8")
                    db.commit()
            # Deliberately create a divergent fixture. Both database snapshots
            # are valid, but a set with incompatible epochs must not be sealed.
            def reject_divergence(paths):
                with closing(sqlite3.connect(paths["sqlite"])) as db:
                    left = db.execute("SELECT value FROM epoch").fetchone()[0]
                run("createdb", *connect, "divergent_restored")
                run("pg_restore", *connect, "-d", "divergent_restored", "--exit-on-error",
                    "--no-owner", "--no-privileges", paths["postgres"])
                right = int(run("psql", *connect, "-d", "divergent_restored", "-At", "-c",
                                "SELECT value FROM epoch", capture=True).stdout.strip())
                return left == right
            try:
                coordinated.capture_fixture_set(stage / "divergent",
                    {"sqlite": capture_sqlite, "postgres": capture_pg},
                    boundary=gate, verify_restored=reject_divergence)
            except ValueError:
                pass
            else:
                raise AssertionError("divergent coupled snapshots sealed")
            assert not (stage / "divergent/receipt.json").exists()
            print("Coupled SQLite/PostgreSQL restore invariant and rejection passed")
        finally:
            run("pg_ctl", "-D", data, "-m", "fast", "-w", "stop")


if __name__ == "__main__":
    main()
