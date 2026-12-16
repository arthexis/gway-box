"""Restore one verified standalone SQLite snapshot into a new staging file."""
import argparse
from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import time

spec = importlib.util.spec_from_file_location(
    "builder", Path(__file__).with_name("build-offline-bundle.py"))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def restore(source, destination, expected_sha256, timeout=30):
    source, destination = Path(source), Path(destination)
    if not isinstance(expected_sha256, str) or not builder.bundle.HEX.fullmatch(expected_sha256):
        raise ValueError("invalid trusted digest")
    if not 0 < timeout <= 600:
        raise ValueError("invalid timeout")
    # Trusted, quiescent source and private staging directory are prerequisites.
    st = destination.parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ValueError("private destination required")
    for path in (source, destination):
        if any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")):
            raise ValueError("standalone database required; existing sidecar")
    if os.path.lexists(destination):
        raise FileExistsError("destination already exists")
    started = time.monotonic()
    # Stage under a new private directory; the destination appears only
    # after copy, digest and integrity validation. link() never overwrites.
    import tempfile
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".restore-") as temp:
        staged = Path(temp) / "database"
        size, digest = builder.copy_payload(source.parent, source.name, staged)
        if digest != expected_sha256:
            raise ValueError("snapshot digest mismatch")
        with closing(sqlite3.connect(staged.absolute().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            db.set_progress_handler(lambda: int(time.monotonic() - started > timeout), 1000)
            if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise ValueError("snapshot integrity check failed")
        if time.monotonic() - started > timeout:
            raise TimeoutError("restore deadline exceeded")
        if any(os.path.lexists(str(destination) + suffix) for suffix in ("-wal", "-shm", "-journal")):
            raise ValueError("destination sidecar appeared")
        os.link(staged, destination, follow_symlinks=False)
        staged.unlink()
        builder.sync_dir(destination.parent)
    return {"status": "sqlite-staging-restored", "sha256": digest, "bytes": size,
            "restore_tested": True, "live_restore": False,
            "cross_component_consistency": False, "boot_tested": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--timeout", type=float, default=30)
    args = parser.parse_args(argv)
    try:
        result = restore(args.source, args.destination, args.sha256, args.timeout)
    except (OSError, ValueError, sqlite3.Error):
        print(json.dumps({"status": "rejected", "reason": "restore failed or invalid staging paths"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
