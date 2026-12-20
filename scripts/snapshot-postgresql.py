"""PostgreSQL logical snapshot primitive for an explicitly authorized local socket.

No node discovery, remote host, credentials in argv, or automatic live restore.
Only a trusted local database and private staging directory are supported.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,62}\Z")


def private_dir(path):
    path = Path(path)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ValueError("private owner-controlled directory required")
    if not path.is_absolute():
        raise ValueError("absolute directory required")
    return path


def connection(socket_dir, port, user, database):
    socket_dir = private_dir(socket_dir)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("invalid local port")
    if not all(type(x) is str and NAME.fullmatch(x) for x in (user, database)):
        raise ValueError("invalid database or user name")
    # A libpq host string may otherwise select multiple or TCP hosts.
    if "," in str(socket_dir) or "\n" in str(socket_dir):
        raise ValueError("invalid Unix socket path")
    sock = socket_dir / f".s.PGSQL.{port}"
    st = sock.lstat()
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.geteuid():
        raise ValueError("owner-local PostgreSQL socket required")
    return ["--host", str(socket_dir), "--port", str(port), "--username", user,
            "--dbname", database, "--no-password"]


def tools(bindir, name):
    bindir = Path(bindir)
    if not bindir.is_absolute():
        raise ValueError("absolute reviewed PostgreSQL binary directory required")
    path = bindir / name
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError("PostgreSQL tool unavailable")
    return str(path)


def run(argv, timeout, *, output=None):
    # Ignore inherited PGHOST, PGSERVICE, PGPASSWORD, PGOPTIONS, and
    # password files. Authentication must already work locally.
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "PGPASSFILE": "/dev/null",
           "PGCONNECT_TIMEOUT": "5"}
    subprocess.run(argv, check=True, timeout=timeout, env=env,
                   stdin=subprocess.DEVNULL, stdout=output or subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL)


def publish_snapshot(destination, timeout, writer, inspector=None):
    if type(timeout) not in (int, float) or not 0 < timeout <= 600:
        raise ValueError("invalid timeout")
    destination = Path(destination)
    private_dir(destination.parent)
    if os.path.lexists(destination):
        raise FileExistsError("destination already exists")
    started = time.monotonic()
    def remaining():
        left = timeout - (time.monotonic() - started)
        if left <= 0:
            raise TimeoutError("snapshot deadline exceeded")
        return left
    # Publish only a completed, inspected archive; never overwrite.
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".pg-snapshot-") as tmp:
        staged = Path(tmp) / "archive"
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as out:
            writer(out, remaining())
            out.flush()
            os.fsync(out.fileno())
        if inspector is not None:
            inspector(staged, remaining())
        digest = hashlib.sha256()
        size = 0
        with staged.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                remaining()
                digest.update(block)
                size += len(block)
        if not size:
            raise ValueError("empty archive")
        remaining()
        os.link(staged, destination, follow_symlinks=False)
        staged.unlink()
        fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return digest.hexdigest(), size


def snapshot(socket_dir, port, user, database, destination, bindir, timeout=120):
    args = list(connection(socket_dir, port, user, database))
    dump, restore = tools(bindir, "pg_dump"), tools(bindir, "pg_restore")
    digest, size = publish_snapshot(destination, timeout,
        lambda out, left: run([dump, *args, "--format=custom"], left, output=out),
        lambda staged, left: run([restore, "--list", str(staged)], left))
    return {"status": "postgresql-archive-inspected", "sha256": digest,
            "bytes": size, "single_database": True, "globals_included": False,
            "restore_tested": False, "cross_component_consistency": False,
            "production_last_good": False}



def snapshot_globals(socket_dir, port, user, database, destination, bindir, timeout=120):
    """Capture roles, memberships and other globals, excluding password verifiers.

    Requires an explicitly authorized owner-local socket and sufficient
    privilege. The complete database/globals set still needs an owner
    consistency boundary and a restore into a disposable cluster. Actual
    authentication material must use a separate protected owner contract.
    """
    args = list(connection(socket_dir, port, user, database))
    args[args.index("--dbname")] = "--database"
    dumpall = tools(bindir, "pg_dumpall")
    digest, size = publish_snapshot(destination, timeout,
        lambda out, left: run([dumpall, *args, "--globals-only", "--no-role-passwords"],
                              left, output=out))
    return {"status": "postgresql-globals-captured", "sha256": digest, "bytes": size,
            "globals_included": True, "role_passwords_included": False,
            "restore_tested": False, "cross_component_consistency": False,
            "production_last_good": False}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--socket-directory", required=True, type=Path)
    p.add_argument("--port", required=True, type=int)
    p.add_argument("--user", required=True)
    p.add_argument("--database", required=True)
    p.add_argument("--bindir", required=True, type=Path)
    p.add_argument("--destination", required=True, type=Path)
    p.add_argument("--timeout", type=float, default=120)
    a = p.parse_args(argv)
    try:
        result = snapshot(a.socket_directory, a.port, a.user, a.database,
                          a.destination, a.bindir, a.timeout)
    except (OSError, ValueError, subprocess.SubprocessError):
        print(json.dumps({"status": "rejected", "reason": "local PostgreSQL snapshot failed"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
