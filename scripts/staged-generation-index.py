"""Local staging generation receipts; never a bootable-media last-good pointer.

A generation is a verified immutable private bundle under a trusted staging root.
No production media, formatting, deletion, automatic fallback or installation.
"""
from contextlib import contextmanager
import importlib.util
import os
from pathlib import Path
import re
import sqlite3
import stat
import time

spec = importlib.util.spec_from_file_location(
    "bundle", Path(__file__).with_name("verify-offline-bundle.py"))
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)
GENERATION = re.compile(r"[a-zA-Z0-9_-]{1,96}\Z")


class Index:
    def __init__(self, state, staging):
        self.state = Path(state)
        self.staging = Path(staging)
        for path in (self.state, self.staging):
            st = path.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise ValueError("trusted private directories required")
        self.state = self.state.resolve()
        self.staging = self.staging.resolve()
        if self.state == self.staging or self.staging in self.state.parents or self.state in self.staging.parents:
            raise ValueError("state and staging must be separate")
        self.path = self.state / "staged-generations.sqlite3"

    def initialize(self):
        fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        with self.transaction(check_schema=False) as db:
            db.execute("CREATE TABLE version (number INTEGER NOT NULL)")
            db.execute("INSERT INTO version VALUES (1)")
            db.execute("""CREATE TABLE generations (
                seq INTEGER PRIMARY KEY, generation TEXT UNIQUE NOT NULL,
                digest TEXT NOT NULL, mode TEXT NOT NULL, architecture TEXT NOT NULL,
                node TEXT NOT NULL, verified_ns INTEGER NOT NULL)""")
        fd = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    @contextmanager
    def transaction(self, *, check_schema=True, readonly=False):
        st = self.path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077 or st.st_nlink != 1:
            raise ValueError("unsafe index file")
        db = sqlite3.connect(self.path.as_uri() + ("?mode=ro" if readonly else "?mode=rw"),
                             uri=True, isolation_level=None, timeout=2)
        try:
            if not readonly:
                db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN" if readonly else "BEGIN IMMEDIATE")
            if check_schema and db.execute("SELECT number FROM version").fetchall() != [(1,)]:
                raise ValueError("unknown index schema")
            yield db
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    @staticmethod
    def identity(mode, architecture, node):
        if mode not in {"provision", "recover"} or architecture not in {"arm64", "amd64"}:
            raise ValueError("invalid generation identity")
        if mode == "recover":
            if type(node) is not str or not bundle.BOX.fullmatch(node):
                raise ValueError("original node required")
        elif node is not None:
            raise ValueError("provision cannot bind existing identity")
        return mode, architecture, node or ""

    @staticmethod
    def generation_id(value):
        if type(value) is not str or not GENERATION.fullmatch(value):
            raise ValueError("invalid generation ID")

    def record(self, generation, digest, mode, architecture, node=None):
        self.generation_id(generation)
        identity = self.identity(mode, architecture, node)
        # Caller must guarantee immutable staged data; never hold a database
        # write transaction while hashing a potentially large bundle.
        bundle.verify(self.staging / generation, digest, mode, architecture, node)
        with self.transaction() as db:
            existing = db.execute(
                "SELECT digest,mode,architecture,node FROM generations WHERE generation=?", (generation,)).fetchone()
            if existing is not None:
                if existing != (digest, *identity):
                    raise ValueError("generation already committed with different identity")
                return False
            db.execute("""INSERT INTO generations(generation,digest,mode,architecture,node,verified_ns)
                          VALUES (?,?,?,?,?,?)""", (generation, digest, *identity, time.time_ns()))
        return True

    def latest(self, mode, architecture, node=None):
        identity = self.identity(mode, architecture, node)
        with self.transaction(readonly=True) as db:
            row = db.execute("""SELECT generation,digest,verified_ns FROM generations
                                WHERE mode=? AND architecture=? AND node=?
                                ORDER BY seq DESC LIMIT 1""", identity).fetchone()
        if row is None:
            return None
        generation, digest, verified_ns = row
        self.generation_id(generation)
        # The latest receipt is not sufficient if its payload changed. Fail
        # closed, do not silently choose an older generation.
        bundle.verify(self.staging / generation, digest, mode, architecture, node)
        return {"generation": generation, "manifest_sha256": digest,
                "verified_ns": verified_ns, "status": "staged-integrity-verified",
                "boot_tested": False, "production_last_good": False,
                "install_authorized": False}

    def history(self, limit=50):
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("invalid history limit")
        with self.transaction(readonly=True) as db:
            rows = db.execute("""SELECT generation,digest,mode,architecture,node,verified_ns
                                FROM generations ORDER BY seq DESC LIMIT ?""", (limit,)).fetchall()
        return [dict(zip(("generation","manifest_sha256","mode","architecture","source_node","verified_ns"), row))
                for row in rows]
