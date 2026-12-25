"""Reference cooperative local journal; not a live-node admission adapter.

All participating dispatchers must use this same private local database before
effects. Uninstrumented producers are not excluded. No expiry or forced release.
The CLI does not expose reservation or execution operations.
"""
from contextlib import contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time

KINDS = {"maintenance", "work"}
OUTCOMES = {"completed", "failed", "deferred", "skipped"}
# Stable redacted codes only; no arbitrary exception text, paths or credentials.
DEFERRAL_REASONS = frozenset({
    "policy-disabled", "outside-window", "insufficient-window",
    "local-reservation-unavailable", "owner-state-unknown",
    "resource-pressure", "media-unavailable", "capacity-insufficient",
    "consistency-unavailable",
})
ID = re.compile(r"[a-zA-Z0-9_-]{1,96}\Z")


class Busy(ValueError):
    pass


class Journal:
    def __init__(self, directory):
        self.directory = Path(directory)
        st = self.directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError("private owner-controlled state directory required")
        self.path = self.directory / "recovery-journal.sqlite3"

    def initialize(self):
        # A trusted local directory and same owner are prerequisites; never
        # overwrite a database or silently migrate an unknown schema.
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with self.transaction(check_schema=False) as db:
            db.execute("CREATE TABLE schema_version (version INTEGER NOT NULL)")
            db.execute("INSERT INTO schema_version VALUES (2)")
            db.execute("""CREATE TABLE requests (
                seq INTEGER PRIMARY KEY, request_id TEXT UNIQUE NOT NULL,
                kind TEXT NOT NULL, state TEXT NOT NULL, created_ns INTEGER NOT NULL,
                finished_ns INTEGER, token_digest TEXT, reason TEXT)""")
        fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    def _validate_path(self):
        st = self.path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
            raise ValueError("unsafe journal")

    @contextmanager
    def transaction(self, *, check_schema=True, read_only=False):
        self._validate_path()
        db = sqlite3.connect(self.path.absolute().as_uri() + ("?mode=ro" if read_only else "?mode=rw"),
                             uri=True, isolation_level=None, timeout=2)
        try:
            if not read_only:
                db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN" if read_only else "BEGIN IMMEDIATE")
            if check_schema:
                self._version(db)
            yield db
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    @staticmethod
    def _version(db):
        rows = db.execute("SELECT version FROM schema_version").fetchall()
        if rows not in ([(1,)], [(2,)]):
            raise ValueError("unknown journal schema")
        return rows[0][0]

    @staticmethod
    def _request(request_id):
        if type(request_id) is not str or not ID.fullmatch(request_id):
            raise ValueError("invalid request ID")

    def require_available(self, request_id):
        """Read-only preflight while a process-bound deployment lease is held."""
        self._request(request_id)
        with self.transaction(read_only=True) as db:
            if db.execute("SELECT 1 FROM requests WHERE request_id=?", (request_id,)).fetchone():
                raise Busy("request already recorded; reconcile before further work")
            if db.execute("SELECT 1 FROM requests WHERE state='active' LIMIT 1").fetchone():
                raise Busy("local cooperative reservation busy or unreconciled")

    def reserve(self, request_id, kind):
        """Reserve exclusively among cooperating participants in one transaction.

        Active rows survive crashes; no time-based release. This is NOT proof
        of real-host coverage or authorization. Trusted participants must
        retain ownership until independently established termination.
        """
        self._request(request_id)
        if kind not in KINDS:
            raise ValueError("invalid reservation kind")
        with self.transaction() as db:
            if db.execute("SELECT 1 FROM requests WHERE request_id=?", (request_id,)).fetchone():
                raise ValueError("request already recorded")
            if db.execute("SELECT 1 FROM requests WHERE state='active' LIMIT 1").fetchone():
                raise Busy("local cooperative reservation busy or unreconciled")
            token = secrets.token_hex(32)
            digest = hashlib.sha256(token.encode()).hexdigest()
            db.execute("INSERT INTO requests(request_id,kind,state,created_ns,token_digest) VALUES (?,?,?,?,?)",
                       (request_id, kind, "active", time.time_ns(), digest))
        return token

    def require_active_maintenance(self, request_id):
        """Read only: never infer process death or release a reservation."""
        self._request(request_id)
        with self.transaction(read_only=True) as db:
            rows=db.execute("SELECT request_id,kind FROM requests WHERE state='active'").fetchall()
        if rows!=[(request_id,"maintenance")]:
            raise Busy("exact active maintenance reservation unavailable")

    def finish(self, request_id, token, outcome):
        self._request(request_id)
        if outcome not in {"completed", "failed"} or type(token) is not str:
            raise ValueError("invalid terminal outcome")
        with self.transaction() as db:
            row = db.execute("SELECT token_digest,state FROM requests WHERE request_id=?", (request_id,)).fetchone()
            if row is None or row[1] != "active" or not hmac.compare_digest(
                    row[0], hashlib.sha256(token.encode()).hexdigest()):
                raise ValueError("reservation identity mismatch")
            db.execute("UPDATE requests SET state=?, finished_ns=?, token_digest=NULL WHERE request_id=?",
                       (outcome, time.time_ns(), request_id))

    def record_deferral(self, request_id, outcome, *, reason=None):
        self._request(request_id)
        if outcome not in {"deferred", "skipped"}:
            raise ValueError("invalid deferral outcome")
        if reason is not None and (type(reason) is not str or reason not in DEFERRAL_REASONS):
            raise ValueError("invalid deferral reason")
        with self.transaction() as db:
            version = self._version(db)
            if version == 1 and reason is not None:
                raise ValueError("legacy journal cannot store reasons; no implicit migration")
            field = "reason" if version == 2 else "NULL"
            existing = db.execute(
                f"SELECT kind,state,{field} FROM requests WHERE request_id=?", (request_id,)).fetchone()
            if existing is not None:
                if existing != ("maintenance", outcome, reason):
                    raise ValueError("request already recorded with different outcome or reason")
                return False
            now = time.time_ns()
            if version == 2:
                db.execute("INSERT INTO requests(request_id,kind,state,created_ns,finished_ns,reason) VALUES (?,?,?,?,?,?)",
                           (request_id, "maintenance", outcome, now, now, reason))
            else:
                db.execute("INSERT INTO requests(request_id,kind,state,created_ns,finished_ns) VALUES (?,?,?,?,?)",
                           (request_id, "maintenance", outcome, now, now))
        return True

    def history(self, limit=50):
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("invalid history limit")
        with self.transaction(read_only=True) as db:
            field = "reason" if self._version(db) == 2 else "NULL"
            rows = db.execute(f"""SELECT request_id,kind,state,created_ns,finished_ns,{field}
                                 FROM requests ORDER BY seq DESC LIMIT ?""", (limit,)).fetchall()
        result = []
        for request_id, kind, state, created_ns, finished_ns, reason in rows:
            if reason is not None and (reason not in DEFERRAL_REASONS or kind != "maintenance"
                                       or state not in {"deferred", "skipped"}):
                raise ValueError("invalid persisted deferral reason")
            result.append(dict(request_id=request_id, kind=kind, state=state, created_ns=created_ns,
                               finished_ns=finished_ns, reason=reason))
        return result

    def status(self):
        with self.transaction(read_only=True) as db:
            count = db.execute("SELECT count(*) FROM requests WHERE state='active'").fetchone()[0]
        return {"state": "busy-or-unreconciled" if count else "cooperative-idle",
                "active_count": count, "coverage_verified": False,
                "live_admission": False}
