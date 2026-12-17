"""Local staging generation receipts; never a bootable-media last-good pointer.

A generation is a verified immutable private bundle under a trusted staging root.
No production media, formatting, deletion, automatic fallback or installation.
"""
from contextlib import contextmanager
import hashlib
import json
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
contract_spec = importlib.util.spec_from_file_location(
    "restore_contract", Path(__file__).with_name("verify-recovery-contract.py"))
contract = importlib.util.module_from_spec(contract_spec)
contract_spec.loader.exec_module(contract)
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

    def verify_generation(self, generation, digest, mode, architecture, node=None):
        """Reverify an explicitly named retained receipt, not a fallback selection.

        The expected digest is independently supplied by the caller. The
        historical receipt, identity and current staged bytes must all match.
        Never alter receipts, select another generation, or authorize recovery.
        """
        self.generation_id(generation)
        identity = self.identity(mode, architecture, node)
        if type(digest) is not str or not bundle.HEX.fullmatch(digest):
            raise ValueError("independent manifest digest required")
        with self.transaction(readonly=True) as db:
            row = db.execute(
                "SELECT digest,mode,architecture,node,verified_ns FROM generations WHERE generation=?",
                (generation,)).fetchone()
        if row is None or row[:4] != (digest, *identity):
            raise ValueError("matching historical receipt required")
        bundle.verify(self.staging / generation, digest, mode, architecture, node)
        return {"generation": generation, "manifest_sha256": digest,
                "verified_ns": row[4], "status": "staged-integrity-verified",
                "selection": "explicit", "boot_tested": False,
                "production_last_good": False, "restore_verified": False,
                "backup_admitted": False, "install_authorized": False}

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

    def validate_fixture_evidence(self, source, generation, digest, architecture, node,
                                  evidence_raw, expected_evidence_digest):
        self.generation_id(generation)
        self.identity("recover", architecture, node)
        checked = contract.verify(source, digest, architecture, node)
        return self._validate_fixture_payload(generation, digest, architecture, node,
                                              evidence_raw, expected_evidence_digest,
                                              checked["declared_restore_order"])

    @staticmethod
    def _validate_fixture_payload(generation, digest, architecture, node,
                                  evidence_raw, expected_evidence_digest, restore_order):
        if (type(evidence_raw) is not bytes or not 0 < len(evidence_raw) <= 1024 * 1024
                or not isinstance(expected_evidence_digest, str)
                or not bundle.HEX.fullmatch(expected_evidence_digest)
                or hashlib.sha256(evidence_raw).hexdigest() != expected_evidence_digest):
            raise ValueError("invalid detached evidence digest")
        evidence = json.loads(evidence_raw, object_pairs_hook=bundle.unique_object)
        fields = {"schema_version", "scope", "generation", "manifest_sha256",
                  "source_node", "architecture", "group_id", "fixture_id",
                  "source_revision", "outcome"}
        if (type(evidence) is not dict or set(evidence) != fields
                or type(evidence["schema_version"]) is not int or evidence["schema_version"] != 1
                or evidence["scope"] != "disposable-fixture"
                or evidence["generation"] != generation or evidence["manifest_sha256"] != digest
                or evidence["source_node"] != node or evidence["architecture"] != architecture
                or evidence["outcome"] != "passed"
                or type(evidence["source_revision"]) is not str
                or not re.fullmatch(r"[0-9a-f]{40}", evidence["source_revision"])):
            raise ValueError("invalid fixture evidence identity")
        for key in ("group_id", "fixture_id"):
            contract.inventory.identifier(evidence[key])
        if evidence["group_id"] not in restore_order:
            raise ValueError("evidence group not in generation contract")
        return evidence

    def retain_fixture_export(self, source, generation, digest, architecture, node,
                              expected_evidence_digest):
        """Copy a verified detached fixture export into existing owner storage.

        The independent manifest and receipt digests are mandatory. This is
        durable local staging, not admission; no new store or retention timer.
        """
        source = Path(source)
        if not source.is_absolute() or source.resolve(strict=True) != source or not source.is_dir():
            raise ValueError("canonical fixture export required")
        if {p.name for p in source.iterdir()} != {"generation","receipt.json","receipt.sha256"}:
            raise ValueError("unexpected export entries")
        raw = bundle.read_regular(source,"receipt.json",1024*1024)
        side = bundle.read_regular(source,"receipt.sha256",65)
        if not isinstance(expected_evidence_digest,str) or not bundle.HEX.fullmatch(expected_evidence_digest):
            raise ValueError("independent receipt digest required")
        if side != (expected_evidence_digest+"\n").encode("ascii"):
            raise ValueError("export receipt digest mismatch")
        self.validate_fixture_evidence(source/"generation",generation,digest,architecture,node,
                                       raw,expected_evidence_digest)
        # Reject an existing conflicting receipt before any new writes.
        with self.transaction(readonly=True) as db:
            previous = db.execute("SELECT digest,mode,architecture,node FROM generations WHERE generation=?",
                                  (generation,)).fetchone()
            if previous is not None and previous != (digest,*self.identity("recover",architecture,node)):
                raise ValueError("existing generation identity conflict")
        spec = importlib.util.spec_from_file_location("importer", Path(__file__).with_name("import-offline-bundle.py"))
        importer = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(importer)
        importer.import_bundle(source/"generation",self.staging/generation,digest,"recover",architecture,node)
        self.record(generation,digest,"recover",architecture,node)
        self.attach_fixture_evidence(generation,digest,architecture,node,raw,expected_evidence_digest)
        return self.fixture_evidence(generation,digest,architecture,node)

    def attach_fixture_evidence(self, generation, digest, architecture, node,
                                evidence_raw, expected_evidence_digest):
        """Append independently digest-pinned fixture evidence to an existing generation.

        The caller authenticates the detached digest externally. No signature,
        owner approval or real restore is inferred from a JSON assertion.
        Existing integrity receipts are never replaced or promoted.
        """
        self.generation_id(generation)
        identity = self.identity("recover", architecture, node)
        evidence = self.validate_fixture_evidence(self.staging / generation, generation, digest,
                                                  architecture, node, evidence_raw, expected_evidence_digest)
        with self.transaction() as db:
            row = db.execute("SELECT digest,mode,architecture,node FROM generations WHERE generation=?",
                             (generation,)).fetchone()
            if row != (digest, *identity):
                raise ValueError("existing matching integrity receipt required")
            # Additive index-local evidence table; no independent authority.
            # Existing v1 indexes can attach evidence without rewriting rows.
            db.execute("""CREATE TABLE IF NOT EXISTS fixture_evidence (
                generation TEXT NOT NULL, group_id TEXT NOT NULL, fixture_id TEXT NOT NULL,
                evidence_digest TEXT NOT NULL, raw BLOB NOT NULL, recorded_ns INTEGER NOT NULL,
                PRIMARY KEY(generation,group_id,fixture_id))""")
            key = (generation, evidence["group_id"], evidence["fixture_id"])
            old = db.execute("SELECT evidence_digest,raw FROM fixture_evidence "
                             "WHERE generation=? AND group_id=? AND fixture_id=?", key).fetchone()
            if old is not None:
                if old != (expected_evidence_digest, evidence_raw):
                    raise ValueError("fixture evidence cannot be overwritten")
                return False
            db.execute("INSERT INTO fixture_evidence VALUES (?,?,?,?,?,?)",
                       (*key, expected_evidence_digest, evidence_raw, time.time_ns()))
        return True

    def fixture_evidence(self, generation, digest, architecture, node):
        """Read attached references; reverify generation and detached bytes."""
        self.generation_id(generation)
        identity = self.identity("recover", architecture, node)
        checked = contract.verify(self.staging / generation, digest, architecture, node)
        with self.transaction(readonly=True) as db:
            row = db.execute("SELECT digest,mode,architecture,node FROM generations WHERE generation=?",
                             (generation,)).fetchone()
            if row != (digest, *identity):
                raise ValueError("existing matching integrity receipt required")
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='fixture_evidence'").fetchone():
                entries = []
            else:
                entries = db.execute(
                    "SELECT group_id,fixture_id,evidence_digest,"
                    "CASE WHEN typeof(raw)='blob' AND length(raw)<=1048576 THEN raw END "
                    "FROM fixture_evidence WHERE generation=? ORDER BY group_id,fixture_id",
                    (generation,)).fetchall()
        refs = []
        for group, fixture, sha, raw in entries:
            data = self._validate_fixture_payload(generation, digest, architecture, node,
                                                  raw, sha, checked["declared_restore_order"])
            if (data["group_id"], data["fixture_id"]) != (group, fixture):
                raise ValueError("stored evidence identity mismatch")
            refs.append({"group_id": group, "fixture_id": fixture, "evidence_sha256": sha})
        return {"generation": generation, "manifest_sha256": digest, "fixture_evidence": refs,
                "restore_verified": False, "owner_contracts_verified": False,
                "production_last_good": False, "backup_admitted": False}

    def history(self, limit=50, *, mode=None, architecture=None, node=None):
        """Historical receipt metadata, not a current integrity or restore check."""
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("invalid history limit")
        scoped = any(value is not None for value in (mode, architecture, node))
        identity = self.identity(mode, architecture, node) if scoped else None
        with self.transaction(readonly=True) as db:
            if scoped:
                rows = db.execute("""SELECT generation,digest,mode,architecture,node,verified_ns
                                     FROM generations WHERE mode=? AND architecture=? AND node=?
                                     ORDER BY seq DESC LIMIT ?""", (*identity, limit)).fetchall()
            else:
                rows = db.execute("""SELECT generation,digest,mode,architecture,node,verified_ns
                                     FROM generations ORDER BY seq DESC LIMIT ?""", (limit,)).fetchall()
        for generation, digest, stored_mode, arch, stored_node, verified_ns in rows:
            self.generation_id(generation)
            if (type(digest) is not str or not bundle.HEX.fullmatch(digest)
                    or type(verified_ns) is not int or verified_ns <= 0
                    or type(stored_node) is not str
                    or self.identity(stored_mode, arch, stored_node or None) !=
                       (stored_mode, arch, stored_node)):
                raise ValueError("invalid historical receipt")
        return [dict(zip(("generation","manifest_sha256","mode","architecture","source_node","verified_ns"), row))
                for row in rows]
