"""Read-only integrity and parent topology of an explicitly staged Codex index.

Only the owner-reviewed state_5.sqlite thread metadata fields are inspected.
No live CODEX_HOME discovery, credentials, session execution or lease mutation.
"""
import importlib.util
from contextlib import closing
from pathlib import Path
import re
import sqlite3

spec = importlib.util.spec_from_file_location(
    "bundle", Path(__file__).with_name("verify-offline-bundle.py"))
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)
THREAD = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\Z")
MAX_THREADS = 10000


def verify(path, expected_digest):
    """Inspect only a private, immutable restored standalone SQLite snapshot."""
    import os
    import stat
    path = Path(path)
    if (not path.is_absolute() or path.resolve(strict=True) != path
            or not isinstance(expected_digest, str) or not bundle.HEX.fullmatch(expected_digest)):
        raise ValueError("invalid staged index or digest")
    parent = path.parent.lstat()
    info = path.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != os.geteuid()
            or parent.st_mode & 0o077 or not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1):
        raise ValueError("private staged index required")
    def verify_bytes():
        if any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")):
            raise ValueError("standalone staged index required")
        if bundle.read_regular(path.parent, path.name)[1] != expected_digest:
            raise ValueError("index digest mismatch")
    verify_bytes()
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("invalid index integrity")
        rows = db.execute("SELECT id,attached_thread_parent_id,archived FROM threads "
                          "LIMIT ?", (MAX_THREADS + 1,)).fetchall()
    if len(rows) > MAX_THREADS:
        raise ValueError("thread inventory bound exceeded")
    parents = {}
    active = 0
    for thread, parent_id, archived in rows:
        if (type(thread) is not str or not THREAD.fullmatch(thread) or thread in parents
                or parent_id is not None and (type(parent_id) is not str or not THREAD.fullmatch(parent_id))
                or type(archived) is not int or archived not in (0, 1)):
            raise ValueError("invalid thread metadata")
        parents[thread] = parent_id
        active += int(not archived)
    # An absent parent is unresolved; do not infer another home or invent a row.
    done = set()
    for thread in parents:
        pending = set()
        current = thread
        while current is not None and current not in done:
            if current not in parents or current in pending:
                raise ValueError("unresolved or cyclic thread ancestry")
            pending.add(current)
            current = parents[current]
        done.update(pending)
    verify_bytes()
    return {"status": "staged-thread-topology-verified", "thread_count": len(rows),
            "unarchived_count": active, "index_sha256": expected_digest,
            "session_rollouts_verified": False, "resume_authorized": False,
            "lease_reconciled": False, "production_last_good": False,
            "backup_admitted": False}
