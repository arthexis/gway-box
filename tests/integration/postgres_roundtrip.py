"""Disposable PostgreSQL integration test. Run as non-root with networking disabled."""
import argparse
import importlib.util
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("pg_snapshot", root / "scripts/snapshot-postgresql.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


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
        finally:
            run("pg_ctl", "-D", data, "-m", "fast", "-w", "stop")


if __name__ == "__main__":
    main()
