"""SQLite snapshot primitive for explicitly authorized local staging paths.

Not a node backup orchestrator. Callers must supply a reviewed consistency
plan for coupled state; this snapshot is only consistent for one database.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import time


def snapshot(source, destination, timeout=30):
    source, destination = Path(source), Path(destination)
    if source.is_symlink() or not stat.S_ISREG(source.stat().st_mode):
        raise ValueError("source must be a regular database")
    if not destination.parent.is_dir() or destination.parent.is_symlink():
        raise ValueError("invalid destination parent")
    if not 0 < timeout <= 600:
        raise ValueError("invalid timeout")
    source = source.resolve()
    destination = destination.parent.resolve() / destination.name
    if source == destination:
        raise ValueError("source and destination coincide")
    if any(os.path.lexists(str(destination) + suffix) for suffix in ("-wal", "-shm", "-journal")):
        raise ValueError("destination sidecar already exists")
    # Caller owns a private destination directory. Exclusive creation protects
    # any previous snapshot and avoids truncating an existing file.
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    start = time.monotonic()
    def progress(status, remaining, total):
        if time.monotonic() - start > timeout:
            raise TimeoutError("snapshot deadline exceeded")
    try:
        from contextlib import closing
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=min(timeout, 5))) as src:
            with closing(sqlite3.connect(str(destination), timeout=min(timeout, 5))) as dst:
                src.backup(dst, pages=128, progress=progress, sleep=0.05)
                if dst.execute("PRAGMA journal_mode=DELETE").fetchone() != ("delete",):
                    raise ValueError("cannot finalize standalone snapshot")
                dst.set_progress_handler(
                    lambda: int(time.monotonic() - start > timeout), 1000)
                if dst.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                    raise ValueError("snapshot integrity check failed")
        if any(Path(str(destination) + suffix).exists() for suffix in ("-wal", "-shm", "-journal")):
            raise ValueError("unexpected destination sidecar")
        digest = hashlib.sha256()
        with destination.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            os.fsync(stream.fileno())
        dirfd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        return {"status": "sqlite-snapshot-verified", "sha256": digest.hexdigest(),
                "bytes": destination.stat().st_size, "cross_component_consistency": False,
                "restore_tested": False, "last_good_committed": False}
    except BaseException:
        # A failed newly-created staging file is not a valid generation.
        # Do not remove arbitrary sidecars or touch source files.
        destination.unlink(missing_ok=True)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args(argv)
    try:
        result = snapshot(args.source, args.destination, args.timeout)
    except (OSError, ValueError, sqlite3.Error):
        print(json.dumps({"status": "rejected", "reason": "snapshot failed or invalid paths"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
