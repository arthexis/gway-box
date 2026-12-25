"""Read-only, generation-bound recovery completeness audit (#97).

Inputs are independently pinned private review records. The audit never
launches an application, restores a database, or mounts a writable filesystem.
Only explicit, bounded selectors are observed; private paths and values are
not printed by the audit. Capture prints a private baseline to stdout.
"""
import argparse
import ctypes
from contextlib import ExitStack
import tempfile
from contextlib import contextmanager, closing
import hashlib
import json
import os
import posixpath
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat
import subprocess
import sys
import time

SHA = re.compile(r"[0-9a-f]{64}\Z")
ID = re.compile(r"[a-z][a-z0-9-]{0,79}\Z")
GEN = re.compile(r"[0-9a-f]{32}\Z")
UNIT = re.compile(r"[A-Za-z0-9_.@:-]{1,200}\.(service|timer|socket|path|mount)\Z")
PG_CACHE = re.compile(r"var/lib/postgresql/([0-9]+/[A-Za-z0-9_-]+)/(?:base/[0-9]+|global)/pg_internal\.init\Z")
MAX_INPUT = 4 * 1024 * 1024
MAX_READ = 64 * 1024 * 1024
MAX_RESOURCES = 4096
STATES = ("verified", "present-unverified", "expected-exclusion", "changed-after-restore", "missing-failure", "unknown")
STAGES = ("offline", "live", "next-backup")
DISPOSABLE = {"desktop-trash", "uv-cache", "pip-cache", "retired-archive", "obsolete-toolchain",
    "sdk-cache", "inactive-codex", "inactive-voice", "runner-installer", "runner-update",
    "inactive-vscode", "incomplete-download", "obsolete-kernel", "runner-diagnostic",
    "systemd-temporary", "inactive-temporary", "apt-cache", "guestfs-cache", "journal-history"}
KINDS = {"postgres-client", "path", "file-hash", "packages", "git-head", "sqlite", "unit", "timer", "owner-evidence", "exclusion"}
EVIDENCE_TYPES = {"snapshot", "postgres-logical", "owner-restore", "fault-continuity", "remote-registration", "release", "physical-boot", "safe-removal", "offline-integrity"}
CATEGORIES = {"boot", "packages", "units", "worktrees", "releases", "databases", "owner-state", "identity", "backup-tools", "excluded", "health", "schedule"}
REQUIRED_CATEGORIES = {
    "offline": {"boot", "packages", "units", "worktrees", "releases", "databases", "owner-state", "identity", "excluded"},
    "live": {"health"}, "next-backup": {"backup-tools", "schedule"}}
REMEDIATION = {
    "excluded-dependency": "Materialize the retained dependency independently of the excluded path.",
    "not-present": "Restore the selected resource or correct the reviewed inventory.",
    "metadata-mismatch": "Compare the recorded metadata and the restored resource.",
    "value-mismatch": "Restore the recorded version or document an independently verified post-boot change.",
    "not-checked": "Supply the missing independent proof or run the bounded probe.",
    "source-unverified": "Capture the intended source scope before the next backup.",
    "integrity-failed": "Investigate the consistent snapshot; do not repair the original.",
    "snapshot-unproven": "Supply owner-confirmed consistent snapshot and restore evidence.",
    "unit-failed": "Investigate the failed unit; do not restart during audit.",
    "unit-settling": "Recheck once the unit settles.",
    "timer-no-future": "Reconcile the timer without initiating a backup.",
    "evidence-missing": "Supply a pinned, generation-bound owner receipt.",
    "evidence-failed": "Resolve the reported owner verification failure.",
    "unsafe-or-unavailable": "Obtain a bounded read-only observation; do not bypass custody.",
    "expected-exclusion": "No recovery required for the reviewed regenerable resource.",
    "verified-post-boot-change": "Retain the independent change receipt.",
    "journal-needs-replay": "Inspect a disposable copy after isolated journal recovery; do not replay the original.",
}

class Unknown(ValueError):
    pass

def pairs(pairs_):
    result = {}
    for key, val in pairs_:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = val
    return result

def canonical(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def exact(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        raise ValueError("unexpected fields")

def match(regex, value):
    if not isinstance(value, str) or not regex.fullmatch(value):
        raise ValueError("invalid identifier")
    return value

def relative(value):
    if (not isinstance(value, str) or not value or len(value)>1024 or
            any(ord(c)<32 for c in value) or "\\" in value or
            str(PurePosixPath(value)) != value or
            PurePosixPath(value).is_absolute() or
            any(p in ("", ".", "..") for p in value.split("/"))):
        raise ValueError("unsafe selector")
    return value

def stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)

def read_fd(fd, limit):
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= limit:
        raise Unknown("bounded regular file required")
    data = bytearray()
    while len(data) <= limit:
        part = os.read(fd, min(1024*1024, limit+1-len(data)))
        if not part:
            break
        data.extend(part)
    if len(data) != before.st_size or stamp(os.fstat(fd)) != stamp(before):
        raise Unknown("file changed during observation")
    return bytes(data)

def read_pinned(path, pin):
    match(SHA, pin)
    path=Path(path)
    if path.resolve(strict=True)!=path.absolute():
        raise ValueError("canonical review path required")
    fd=os.open(path, os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC|os.O_NOATIME)
    try:
        raw=read_fd(fd, MAX_INPUT)
    finally:
        os.close(fd)
    if hashlib.sha256(raw).hexdigest()!=pin:
        raise ValueError("review digest mismatch")
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid constant")))

def validate_spec(spec):
    exact(spec, ("schema_version","source_node","generation","scope","resources"))
    if type(spec["schema_version"]) is not int or spec["schema_version"]!=1:
        raise ValueError("unsupported spec")
    match(ID, spec["source_node"]); match(GEN, spec["generation"])
    if spec["scope"] not in ("complete","partial","legacy"):
        raise ValueError("invalid scope")
    rows=spec["resources"]
    if type(rows) is not list or not 1<=len(rows)<=MAX_RESOURCES:
        raise ValueError("resource bound")
    seen=set()
    for row in rows:
        exact(row, ("id","owner","category","stage","kind","selector","disposition"))
        rid=match(ID,row["id"]); match(ID,row["owner"])
        if rid in seen or row["category"] not in CATEGORIES or row["stage"] not in STAGES or row["kind"] not in KINDS:
            raise ValueError("invalid resource")
        if rid in ("candidate-identity","boot-references","ext4-journal"):
            raise ValueError("reserved audit resource id")
        seen.add(rid)
        s=row["selector"]
        if row["kind"]=="owner-evidence":
            exact(s, ("proof",))
            if s["proof"] not in EVIDENCE_TYPES: raise ValueError("invalid owner proof")
            if s["proof"] in ("physical-boot","remote-registration") and row["stage"]!="live":
                raise ValueError("live proof requires live stage")
            if s["proof"] in ("offline-integrity","safe-removal") and row["stage"]!="offline":
                raise ValueError("offline proof requires offline stage")
        elif row["kind"] in ("unit","timer"):
            exact(s, ("name","manager"))
            match(UNIT,s["name"])
            if s["manager"] not in ("system","user") or row["stage"]=="offline":
                raise ValueError("invalid manager or stage")
            if row["kind"]=="timer" and not s["name"].endswith(".timer"): raise ValueError("timer required")
        elif row["kind"]=="exclusion":
            exact(s, ("path","reason"))
            p=relative(s["path"])
            if s["reason"] not in DISPOSABLE | {"ephemeral","generated","pg-cache"} or row["disposition"]!="excluded":
                raise ValueError("invalid exclusion")
            if s["reason"]=="pg-cache" and not PG_CACHE.fullmatch(p):
                raise ValueError("not a PostgreSQL relation cache")
            # Do not label arbitrary PostgreSQL durability files as ephemeral.
            if p.startswith("var/lib/postgresql/") and s["reason"]!="pg-cache":
                raise ValueError("PostgreSQL durable state cannot be excluded here")
        elif row["kind"]=="postgres-client":
            if s != {"path":"var/lib/dpkg/status"} or row["stage"] != "offline" or row["category"] != "databases":
                raise ValueError("explicit offline client inventory required")
        elif row["kind"]=="git-head":
            if set(s)=={"path"}:
                relative(s["path"])
            else:
                exact(s, ("path","companion","worktree"))
                for key in ("path","companion","worktree"): relative(s[key])
        else:
            exact(s, ("path",))
            relative(s["path"])
        if row["disposition"] != ("excluded" if row["kind"]=="exclusion" else "required"):
            raise ValueError("invalid disposition")
    if spec["scope"]=="complete":
        for stage, categories in REQUIRED_CATEGORIES.items():
            actual={r["category"] for r in rows if r["stage"]==stage}
            if not categories<=actual:
                raise ValueError("complete scope lacks mandatory categories")
        # Require actual corresponding probes, not merely category labels.
        if not {"packages","git-head","sqlite","owner-evidence","unit","timer","exclusion"} <= {r["kind"] for r in rows}:
            raise ValueError("complete scope lacks mandatory probes")
        proofs={r["selector"]["proof"] for r in rows if r["kind"]=="owner-evidence"}
        if any(r["kind"]=="postgres-client" for r in rows):
            if "postgres-logical" in proofs or any(r["selector"].get("reason")=="pg-cache" for r in rows):
                raise ValueError("conflicting PostgreSQL roles")
        elif "postgres-logical" not in proofs:
            raise ValueError("complete scope lacks PostgreSQL disposition")
        if not {"snapshot","owner-restore","fault-continuity","remote-registration","physical-boot","offline-integrity","release","safe-removal"}<=proofs:
            raise ValueError("complete scope lacks required owner proof roles")
    return spec

class Tree:
    """Traverse only the selected mounted roots, never symlink parents."""
    def __init__(self, root, firmware):
        self.root=Path(root); self.firmware=Path(firmware)
        for path in (self.root,self.firmware):
            if not path.is_absolute() or path.resolve(strict=True)!=path or not path.is_dir():
                raise ValueError("canonical root required")
    @contextmanager
    def parent(self, selector):
        p=relative(selector).split("/")
        base=self.root
        if p[:2]==["boot","firmware"]:
            base=self.firmware; p=p[2:]
            if not p: raise Unknown("select a firmware child")
        fd=os.open(base, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NOATIME)
        dev=os.fstat(fd).st_dev
        try:
            for name in p[:-1]:
                child=os.open(name, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NOATIME, dir_fd=fd)
                if os.fstat(child).st_dev!=dev:
                    os.close(child); raise Unknown("unexpected nested mount")
                os.close(fd);fd=child
            yield fd,p[-1],dev
        finally:
            os.close(fd)
    def meta(self,p):
        with self.parent(p) as (fd,name,dev):
            info=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if info.st_dev!=dev: raise Unknown("unexpected nested mount")
            kind=("file" if stat.S_ISREG(info.st_mode) else "directory" if stat.S_ISDIR(info.st_mode)
                  else "symlink" if stat.S_ISLNK(info.st_mode) else "special")
            result={"type":kind}
            if not p.startswith("boot/firmware/"):
                result.update(mode=stat.S_IMODE(info.st_mode),uid=info.st_uid,gid=info.st_gid)
            if kind=="symlink":
                result["target_sha256"]=hashlib.sha256(os.fsencode(os.readlink(name,dir_fd=fd))).hexdigest()
            return result
    def read(self,p,limit=MAX_READ):
        with self.parent(p) as (fd,name,dev):
            data=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC|os.O_NOATIME,dir_fd=fd)
            try:
                before=os.fstat(data)
                if before.st_dev!=dev: raise Unknown("unexpected nested mount")
                raw=read_fd(data,limit)
                if stamp(os.stat(name,dir_fd=fd,follow_symlinks=False))!=stamp(before):
                    raise Unknown("selector changed")
                return raw
            finally: os.close(data)
    def link_dependency(self, p, exclusions):
        # Interpret absolute links relative to the candidate, never the host.
        with self.parent(p) as (fd,name,dev):
            before = os.stat(name,dir_fd=fd,follow_symlinks=False)
            if before.st_dev != dev:
                raise Unknown("unexpected nested mount")
            if not stat.S_ISLNK(before.st_mode):
                return False
            target = os.readlink(name,dir_fd=fd)
            if stamp(before) != stamp(os.stat(name,dir_fd=fd,follow_symlinks=False)):
                raise Unknown("link changed")
        path = posixpath.normpath(posixpath.join("/",posixpath.dirname(p),target)).lstrip("/")
        return any(path == root or path.startswith(root + "/") for root in exclusions)

    def exists(self,p):
        try: self.meta(p); return True
        except FileNotFoundError: return False
    def names(self,p,limit=512):
        with self.parent(p) as (fd,name,dev):
            child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NOATIME,dir_fd=fd)
            try:
                if os.fstat(child).st_dev!=dev: raise Unknown("unexpected nested mount")
                names=[]
                with os.scandir(child) as entries:
                    for entry in entries:
                        names.append(entry.name)
                        if len(names)>limit: raise Unknown("directory bound exceeded")
                return names
            finally: os.close(child)

def package_records(tree,p):
    records=[]
    for paragraph in tree.read(p,32*1024*1024).decode("utf-8").split("\n\n"):
        fields=dict(line.split(": ",1) for line in paragraph.splitlines() if ": " in line and not line.startswith((" ","\t")))
        if fields.get("Status")=="install ok installed":
            records.append(tuple(fields[k] for k in ("Package","Architecture","Version")))
    if not records or len(records)!=len(set(records)):
        raise Unknown("package inventory unavailable")
    return records

def packages(tree,p):
    records = package_records(tree,p)
    return {"count":len(records),"inventory_sha256":digest(sorted(records))}

def _postgres_config_only(tree):
    """Only version/cluster/conf.d regular fragments, never a cluster config."""
    base = "etc/postgresql"
    if not tree.exists(base):
        return True
    for version in tree.names(base):
        ver = base + "/" + version
        if not re.fullmatch(r"[0-9]+", version) or tree.meta(ver)["type"] != "directory":
            return False
        for name in tree.names(ver):
            cluster = ver + "/" + name
            if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or tree.meta(cluster)["type"] != "directory":
                return False
            for entry in tree.names(cluster):
                path = cluster + "/" + entry
                if entry != "conf.d" or tree.meta(path)["type"] != "directory":
                    return False
                for fragment in tree.names(path):
                    if (not re.fullmatch(r"[A-Za-z0-9_.-]+\.conf", fragment)
                            or tree.meta(path + "/" + fragment)["type"] != "file"):
                        return False
    return True


def postgres_client(tree):
    names = {r[0] for r in package_records(tree,"var/lib/dpkg/status")}
    client = any(re.fullmatch(r"postgresql-client-[0-9]+", n) for n in names)
    server = any(re.fullmatch(r"postgresql(?:-[0-9]+)?", n) for n in names)
    for path in ("var/lib/postgresql", "usr/lib/postgresql"):
        if not tree.exists(path):
            continue
        for name in tree.names(path):
            if path == "usr/lib/postgresql":
                server |= tree.exists(path+"/"+name+"/bin/postgres")
            else:
                server = True
    # A retained, inert conf.d fragment is not a server, a cluster or data.
    # Reject any complete cluster configuration, link or unexpected entry.
    return {"client_only": client and not server and _postgres_config_only(tree)}

def git_pointer(base,value):
    if not value or any(ord(c)<32 for c in value): raise Unknown("invalid Git pointer")
    p=posixpath.normpath(value.lstrip("/") if value.startswith("/") else posixpath.join(base,value))
    return relative(p)

def git_head(tree,selector):
    p=selector["path"];common=p
    if "companion" in selector:
        common=selector["companion"]
        worktree=selector["worktree"]
        pointer=tree.read(worktree+"/.git",4096).decode("utf8").strip()
        if not pointer.startswith("gitdir: ") or git_pointer(worktree,pointer[8:])!=p:
            raise Unknown("worktree companion binding changed")
        if git_pointer(p,tree.read(p+"/commondir",4096).decode("utf8").strip())!=common:
            raise Unknown("common Git directory changed")
    head=tree.read(p+"/HEAD",4096).decode("ascii").strip()
    if head.startswith("ref: "):
        ref=relative(head[5:])
        if not ref.startswith("refs/"): raise Unknown("invalid symbolic ref")
        try: head=tree.read(common+"/"+ref,4096).decode("ascii").strip()
        except FileNotFoundError:
            packed=tree.read(common+"/packed-refs",MAX_INPUT).decode("ascii")
            hits=[line.split(" ",1)[0] for line in packed.splitlines() if line.endswith(" "+ref) and not line.startswith(("#","^"))]
            if len(hits)!=1: raise Unknown("missing Git ref")
            head=hits[0]
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}",head): raise Unknown("invalid Git head")
    loose=common+"/objects/"+head[:2]+"/"+head[2:]
    if tree.exists(loose):
        if tree.meta(loose)["type"]!="file":raise Unknown("invalid loose Git object")
        return {"head":head,"object_present":True}
    try: names=tree.names(common+"/objects/pack")
    except FileNotFoundError: names=[]
    name=bytes.fromhex(head); width=len(name)
    for idx in sorted(n for n in names if re.fullmatch(r"pack-[0-9a-f]{40,64}\.idx",n)):
        raw=tree.read(common+"/objects/pack/"+idx,MAX_READ)
        if raw[:8]!=b"\xfftOc\x00\x00\x00\x02" or len(raw)<1032:
            raise Unknown("unsupported Git pack index")
        count=int.from_bytes(raw[1028:1032],"big")
        if 1032+count*width>len(raw):raise Unknown("invalid Git pack index")
        low=0;high=count
        while low<high:
            mid=(low+high)//2
            value=raw[1032+mid*width:1032+(mid+1)*width]
            if value<name:low=mid+1
            else:high=mid
        if low<count and raw[1032+low*width:1032+(low+1)*width]==name:
            pack=common+"/objects/pack/"+idx[:-4]+".pack"
            if tree.meta(pack)["type"]!="file":raise Unknown("pack missing")
            return {"head":head,"object_present":True}
    if tree.exists(common+"/objects/info/alternates"):
        raise Unknown("alternate Git object source requires owner proof")
    raise FileNotFoundError("selected Git HEAD object unavailable")

# SQLite may create auxiliaries even on read-only connections. Only the
# private copy is ever opened by SQLite. No fallback to a persistent volume.
SQLITE_SCRATCH = Path("/dev/shm")
SQLITE_RESERVE = 4 * 1024 * 1024
SQLITE_REASONS = {
    "sqlite-snapshot-required": "Use the coordinated owner snapshot for an active SQLite database.",
    "sqlite-source-changed": "Recheck standalone identity and writer exclusion.",
    "sqlite-source-unavailable": "Check the reviewed regular file, access and size bound.",
    "sqlite-tmpfs-unavailable": "Check private writable tmpfs capacity and permissions.",
    "sqlite-deadline": "Review the observation time budget and resource pressure.",
    "sqlite-check-unavailable": "Check native SQLite availability and schema support.",
}
REMEDIATION.update(SQLITE_REASONS)


class SQLiteUnknown(Unknown):
    """Only fixed reason codes, never private SQLite diagnostics."""


def _sqlite_time(deadline):
    if not time.monotonic() < deadline:
        raise SQLiteUnknown("sqlite-deadline")


def _tmpfs(fd):
    # Linux fstatfs returns the filesystem magic in its first native word.
    # Use a generously sized aligned buffer, including on 32-bit systems.
    info = (ctypes.c_long * 64)()
    return ctypes.CDLL(None).fstatfs(fd, ctypes.byref(info)) == 0 and info[0] == 0x01021994


@contextmanager
def _sqlite_directory(size):
    try:
        with _private_tmpfs(size) as directory:
            yield directory
    except (OSError, AttributeError):
        raise SQLiteUnknown("sqlite-tmpfs-unavailable") from None


@contextmanager
def _private_tmpfs(size):
    root = SQLITE_SCRATCH
    denied = "sqlite-tmpfs-unavailable"
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise SQLiteUnknown(denied)
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        parent = os.fstat(fd)
        space = os.fstatvfs(fd)
        if (not _tmpfs(fd) or parent.st_uid not in (0, os.geteuid())
                or (parent.st_mode & 0o022 and not parent.st_mode & stat.S_ISVTX)
                or space.f_flag & os.ST_RDONLY
                or space.f_frsize * space.f_bavail < size + SQLITE_RESERVE
                or (space.f_files and space.f_favail < 3)):
            raise SQLiteUnknown(denied)
        with tempfile.TemporaryDirectory(dir=root, prefix="box-sqlite-") as name:
            directory = Path(name)
            info = directory.lstat()
            if (not os.path.samestat(root.lstat(), parent) or info.st_dev != parent.st_dev
                    or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o700):
                raise SQLiteUnknown(denied)
            yield directory
    finally:
        os.close(fd)


def _quick_check(path, deadline):
    _sqlite_time(deadline)
    try:
        # immutable is valid only for this closed, standalone private copy.
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1",
                                     uri=True, timeout=0)) as db:
            db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA temp_store=MEMORY")
            rows = db.execute("PRAGMA quick_check(1)").fetchmany(2)
    except sqlite3.Error as exc:
        _sqlite_time(deadline)
        code = getattr(exc, "sqlite_errorcode", 0) & 0xff
        if code in (sqlite3.SQLITE_CORRUPT, sqlite3.SQLITE_NOTADB):
            return False
        raise SQLiteUnknown("sqlite-check-unavailable") from None
    _sqlite_time(deadline)
    if not rows:
        raise SQLiteUnknown("sqlite-check-unavailable")
    return rows == [("ok",)]


def _sqlite_source(tree, p, deadline):
    """Keep the original inode open and re-resolve its complete selector."""
    _sqlite_time(deadline)
    with tree.parent(p) as (parent, name, dev):
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOATIME
        fd = os.open(name, flags, dir_fd=parent)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_dev != dev
                    or not 0 < before.st_size <= MAX_READ):
                raise SQLiteUnknown("sqlite-source-unavailable")

            def stable():
                _sqlite_time(deadline)
                if any(tree.exists(p+s) for s in ("-wal", "-shm", "-journal")):
                    raise SQLiteUnknown("sqlite-snapshot-required")
                try:
                    with tree.parent(p) as (current, leaf, _):
                        named = os.stat(leaf, dir_fd=current, follow_symlinks=False)
                except OSError:
                    raise SQLiteUnknown("sqlite-source-changed") from None
                if stamp(named) != stamp(before) or stamp(os.fstat(fd)) != stamp(before):
                    raise SQLiteUnknown("sqlite-source-changed")

            stable()
            digest = hashlib.sha256()
            with _sqlite_directory(before.st_size) as directory:
                copy = directory / "standalone.db"
                out = os.open(copy, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                with os.fdopen(out, "wb") as stream:
                    left = before.st_size
                    while left:
                        _sqlite_time(deadline)
                        try:
                            block = os.read(fd, min(left, 1024*1024))
                        except OSError:
                            raise SQLiteUnknown("sqlite-source-unavailable") from None
                        if not block:
                            raise SQLiteUnknown("sqlite-source-changed")
                        stream.write(block)
                        digest.update(block)
                        left -= len(block)
                stable()
                info = copy.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_size != before.st_size or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600):
                    raise SQLiteUnknown("sqlite-tmpfs-unavailable")
                sealed = stamp(info)
                ok = _quick_check(copy, deadline)
                if stamp(copy.lstat()) != sealed:
                    raise SQLiteUnknown("sqlite-check-unavailable")
            stable()
            _sqlite_time(deadline)
            return {"integrity": "ok" if ok else "failed", "content_sha256": digest.hexdigest()}
        finally:
            os.close(fd)


def sqlite_check(tree, p, deadline):
    try:
        return _sqlite_source(tree, p, deadline)
    except (SQLiteUnknown, FileNotFoundError):
        raise
    except (OSError, ValueError, AttributeError, MemoryError):
        raise SQLiteUnknown("sqlite-source-unavailable") from None


def unit_probe(row,deadline):
    s=row["selector"]; remaining=deadline-time.monotonic()
    if remaining<=0: raise Unknown("deadline")
    properties=["LoadState","ActiveState","SubState","UnitFileState"]
    if row["kind"]=="timer": properties.append("NextElapseUSecRealtime")
    r=subprocess.run(["/usr/bin/systemctl","--"+s["manager"],"--no-pager","--no-ask-password","show","--property="+",".join(properties),"--",s["name"]],
                     stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,stdout=subprocess.PIPE,
                     timeout=min(5,remaining),check=False)
    if r.returncode or len(r.stdout)>16384: raise Unknown("system manager unavailable")
    result=pairs([line.split("=",1) for line in r.stdout.decode("ascii").splitlines()])
    if set(result)!=set(properties): raise Unknown("system manager incomplete")
    return result

def observe(tree,row,deadline,live=False,probe=unit_probe):
    if time.monotonic()>deadline: raise Unknown("audit deadline")
    k=row["kind"]; s=row["selector"]; p=s.get("path")
    if k=="path": return tree.meta(p)
    if k=="file-hash": return {"meta":tree.meta(p),"sha256":hashlib.sha256(tree.read(p,MAX_INPUT)).hexdigest()}
    if k=="packages": return packages(tree,p)
    if k=="postgres-client": return postgres_client(tree)
    if k=="git-head": return git_head(tree,s)
    if k=="sqlite": return sqlite_check(tree,p,deadline)
    if k in ("unit","timer"):
        if not live: raise Unknown("live manager unavailable")
        return probe(row,deadline)
    if k=="exclusion":
        if s["reason"]=="pg-cache":
            m=PG_CACHE.fullmatch(p)
            if not m or tree.read("var/lib/postgresql/"+m[1]+"/PG_VERSION",64).strip() != m[1].split("/")[0].encode():
                raise Unknown("cluster identity unavailable")
        return {"exclusion":s["reason"]}
    raise Unknown("owner proof required")

def capture(spec,tree,*,identity,deadline,live=False,probe=unit_probe):
    validate_spec(spec)
    rows=[]
    for row in spec["resources"]:
        if row["kind"]=="owner-evidence":
            expected={"proof":row["selector"]["proof"]}
        else:
            try: expected=observe(tree,row,deadline,live,probe)
            except (OSError,ValueError,KeyError,subprocess.SubprocessError): expected=None
        rows.append({**row,"expected":expected})
    return {"schema_version":1,"source_node":spec["source_node"],"generation":spec["generation"],
            "scope":spec["scope"],"source_identity":identity,"spec_sha256":digest(spec),"resources":rows}

def validate_baseline(b):
    exact(b, ("schema_version","source_node","generation","scope","source_identity","spec_sha256","resources"))
    match(SHA,b["spec_sha256"])
    validate_identity(b["source_identity"])
    rows=b["resources"]
    if type(rows) is not list: raise ValueError("invalid baseline")
    spec={k:b[k] for k in ("schema_version","source_node","generation","scope")}
    spec["resources"]=[]
    for r in rows:
        if type(r) is not dict or "expected" not in r: raise ValueError("missing baseline observation")
        spec["resources"].append({k:v for k,v in r.items() if k!="expected"})
        if r["expected"] is not None and type(r["expected"]) is not dict: raise ValueError("invalid observation")
    validate_spec(spec)
    if digest(spec)!=b["spec_sha256"]: raise ValueError("baseline inventory binding mismatch")
    return b

def validate_identity(identity):
    exact(identity, ("machine_sha256","root_uuid","root_partuuid","boot_uuid","boot_partuuid"))
    match(SHA,identity["machine_sha256"])
    for key in ("root_uuid","root_partuuid","boot_uuid","boot_partuuid"):
        if not isinstance(identity[key],str) or not re.fullmatch(r"[A-Za-z0-9-]{1,64}",identity[key]):
            raise ValueError("invalid filesystem identity")
    if identity["root_uuid"]==identity["boot_uuid"] or identity["root_partuuid"]==identity["boot_partuuid"]:
        raise ValueError("ambiguous filesystem identity")

def evidence(data,baseline):
    exact(data, ("schema_version","source_node","generation","baseline_sha256","candidate_identity","observations"))
    if (type(data["schema_version"]) is not int or data["schema_version"]!=1 or data["source_node"]!=baseline["source_node"]
            or data["generation"]!=baseline["generation"] or data["baseline_sha256"]!=digest(baseline)):
        raise ValueError("evidence generation mismatch")
    validate_identity(data["candidate_identity"])
    obs=data["observations"]
    if type(obs) is not dict or not set(obs)<={r["id"] for r in baseline["resources"]}: raise ValueError("unknown resource proof")
    for k,v in obs.items():
        exact(v, ("status","proof","receipt_sha256","observed_sha256"))
        if v["status"] not in ("verified","failed","changed-after-restore","live-copy-only"): raise ValueError("invalid proof status")
        match(SHA,v["receipt_sha256"])
        if v["observed_sha256"] is not None: match(SHA,v["observed_sha256"])
        if v["proof"] not in EVIDENCE_TYPES|{"post-boot-change"}: raise ValueError("invalid proof kind")
    return data

def outcome(row,state,reason,observed=None):
    # Only safe well-known counts, type and states are reported. No hashes of
    # private state, filesystem identifiers, pathnames or raw owner messages.
    def safe(value):
        if not isinstance(value,dict): return None
        return {k:v for k,v in value.items() if k in ("count","type","integrity","LoadState","ActiveState","SubState","UnitFileState","exclusion")}
    return {"id":row["id"],"owner":row["owner"],"stage":row["stage"],"category":row["category"],
            "state":state,"reason":reason,"expected":safe(row.get("expected")),"observed":safe(observed),
            "locator":"reviewed-resource:"+row["id"],"remediation":REMEDIATION.get(reason)}

def inspect_row(tree,row,proof,deadline,live,probe):
    k=row["kind"]; expected=row["expected"]
    if proof and proof["status"]=="failed": return outcome(row,"missing-failure","evidence-failed")
    if k=="owner-evidence":
        if proof and proof["status"]=="verified" and proof["proof"]==row["selector"]["proof"]:
            return outcome(row,"verified","owner-proof")
        return outcome(row,"unknown","evidence-missing")
    try: found=observe(tree,row,deadline,live,probe)
    except SQLiteUnknown as exc: return outcome(row,"unknown",str(exc))
    except FileNotFoundError: return outcome(row,"missing-failure","not-present")
    except (OSError,ValueError,KeyError,subprocess.SubprocessError): return outcome(row,"unknown","unsafe-or-unavailable")
    if k=="postgres-client" and (found != {"client_only": True} or found != expected):
        return outcome(row,"missing-failure","value-mismatch",found)
    if k=="exclusion":
        if not live and found["exclusion"] in DISPOSABLE:
            try:
                if tree.exists(row["selector"]["path"]):
                    return outcome(row,"missing-failure","value-mismatch",found)
            except (OSError, ValueError):
                return outcome(row,"unknown","unsafe-or-unavailable")
        return outcome(row,"expected-exclusion","expected-exclusion",found)
    if k=="sqlite":
        if found["integrity"]!="ok": return outcome(row,"missing-failure","integrity-failed",found)
        if (not proof or proof["status"]!="verified" or proof["proof"]!="snapshot"
                or proof["observed_sha256"]!=digest(found)):
            return outcome(row,"present-unverified","snapshot-unproven",found)
        if expected is None or expected.get("integrity")!="ok":
            return outcome(row,"present-unverified","source-unverified",found)
        return outcome(row,"verified","snapshot-and-integrity",found)
    if k in ("unit","timer"):
        if found["LoadState"]!="loaded" or found["ActiveState"]=="failed":
            return outcome(row,"missing-failure","unit-failed",found)
        if found["ActiveState"] in ("activating","deactivating","reloading"):
            return outcome(row,"unknown","unit-settling",found)
        if k=="timer" and (found["ActiveState"]!="active" or found["NextElapseUSecRealtime"] in ("","0","n/a","infinity")):
            return outcome(row,"missing-failure","timer-no-future",found)
        if expected is None: return outcome(row,"present-unverified","source-unverified",found)
        fields=("LoadState","ActiveState","UnitFileState")
        if any(found[x]!=expected.get(x) for x in fields):
            return outcome(row,"missing-failure","value-mismatch",found)
        return outcome(row,"verified","metadata-match",found)
    if expected is None: return outcome(row,"present-unverified","source-unverified",found)
    if found!=expected:
        if live and proof and proof["status"]=="changed-after-restore" and proof["proof"]=="post-boot-change" and proof["observed_sha256"]==digest(found):
            return outcome(row,"changed-after-restore","verified-post-boot-change",found)
        return outcome(row,"missing-failure","value-mismatch",found)
    return outcome(row,"verified","metadata-match",found)

def result_for(rows,scope,identity_verified):
    counts={s:sum(r["state"]==s for r in rows) for s in STATES}
    counts["expected"]=len(rows)
    if counts["missing-failure"]: verdict="INCOMPLETE"
    elif scope!="complete" or not identity_verified or counts["unknown"] or counts["present-unverified"]:
        verdict="UNVERIFIED"
    else: verdict="PERFECT"
    return {"verdict":verdict,"counts":counts,"resources":rows}

def audit(baseline,tree,*,stage,identity,proof=None,seconds=30,probe=unit_probe,boot_valid=None,journal_clean=None,boot_id_sha256=None,progress=None):
    validate_baseline(baseline); validate_identity(identity)
    if stage not in ("offline","live") or not 0<seconds<=900: raise ValueError("invalid audit budget")
    if proof is not None: evidence(proof,baseline)
    identity_verified=bool(proof and proof["candidate_identity"]==identity and identity["machine_sha256"]==baseline["source_identity"]["machine_sha256"])
    deadline=time.monotonic()+seconds
    rows=[]; readiness=[]
    excluded = {r["selector"]["path"] for r in baseline["resources"]
                if r["kind"]=="exclusion" and r["selector"]["reason"] in DISPOSABLE}
    for r in baseline["resources"]:
        if r["stage"]=="live" and stage=="offline" or r["stage"]=="next-backup" and stage=="offline":
            continue
        target=readiness if r["stage"]=="next-backup" else rows
        entry=(proof or {}).get("observations",{}).get(r["id"])
        # Live boot evidence must be bound to the current boot, not another
        # successful boot of the same card. Offline cannot certify a boot.
        if r["kind"]=="owner-evidence" and r["selector"]["proof"]=="physical-boot":
            if stage!="live" or boot_id_sha256 is None or not entry or entry["observed_sha256"]!=boot_id_sha256:
                entry=None
        result = inspect_row(tree,r,entry,deadline,stage=="live",probe)
        if (excluded and r["kind"]=="path" and result["state"]=="verified"
                and (result["observed"] or {}).get("type")=="symlink"):
            try:
                if tree.link_dependency(r["selector"]["path"], excluded):
                    result = outcome(r,"missing-failure","excluded-dependency")
            except (OSError, ValueError):
                result = outcome(r,"unknown","unsafe-or-unavailable")
        target.append(result)
        if progress: progress(len(rows)+len(readiness),len(baseline["resources"]))
    # Stage and identity are distinct from file checks. A mismatch is confirmed
    # only with independent evidence; missing evidence is not proof of loss.
    ident={"id":"candidate-identity","owner":"gway-box","stage":stage,"category":"identity","expected":None}
    rows.append(outcome(ident,"verified" if identity_verified else "missing-failure" if proof else "unknown",
                        "identity-match" if identity_verified else "value-mismatch" if proof else "evidence-missing"))
    boot={"id":"boot-references","owner":"gway-box","stage":stage,"category":"boot","expected":None}
    rows.append(outcome(boot,"verified" if boot_valid is True else "missing-failure" if boot_valid is False else "unknown",
                        "boot-references-match" if boot_valid is True else "value-mismatch" if boot_valid is False else "not-checked"))
    if stage=="offline":
        journal={"id":"ext4-journal","owner":"gway-box","stage":stage,"category":"boot","expected":None}
        rows.append(outcome(journal,"verified" if journal_clean is True else "unknown",
                            "journal-clean" if journal_clean is True else "journal-needs-replay"))
    result=result_for(rows,baseline["scope"],identity_verified)
    ready=result_for(readiness,baseline["scope"],identity_verified) if readiness else None
    # A device that cannot make its next backup is not an overall perfect
    # live recovery; preserve the separate restored-data verdict as well.
    recovery_verdict=result["verdict"]
    recovery_counts=dict(result["counts"])
    if ready and ready["verdict"]=="INCOMPLETE": result["verdict"]="INCOMPLETE"
    elif ready and ready["verdict"]=="UNVERIFIED" and result["verdict"]=="PERFECT": result["verdict"]="UNVERIFIED"
    boot_ids={r["id"] for r in baseline["resources"] if r["kind"]=="owner-evidence" and r["selector"]["proof"]=="physical-boot"}
    boot_verified=any(r["state"]=="verified" and r["id"] in boot_ids for r in rows)
    overall_counts={k:recovery_counts[k]+(ready["counts"][k] if ready else 0) for k in recovery_counts}
    return {"schema_version":1,"stage":stage,"scope":baseline["scope"],"generation":baseline["generation"],
            "identity_verified":identity_verified,"recovered_data_verdict":recovery_verdict,
            **result,"counts":overall_counts,"recovered_data_counts":recovery_counts,"next_backup":ready,"backup_admitted":False,"boot_tested":stage=="live" and identity_verified and boot_valid is True and boot_verified,
            "media_written":False}

def find_mount(path):
    result=subprocess.run(["/usr/bin/findmnt","--json","--mountpoint",str(path),"-o","TARGET,FSTYPE,OPTIONS,UUID,PARTUUID,SOURCE"],
                          stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,stdout=subprocess.PIPE,timeout=5,check=True)
    records=json.loads(result.stdout)["filesystems"]
    if len(records)!=1 or records[0]["target"]!=str(path): raise Unknown("exact mount required")
    return records[0]

def filesystem_identity(tree,stage):
    root=find_mount(tree.root);boot=find_mount(tree.firmware)
    if root["fstype"]!="ext4" or boot["fstype"]!="vfat": raise Unknown("unexpected partitions")
    if stage=="offline":
        for row,ext in ((root,True),(boot,False)):
            opts=set(row["options"].split(","))
            if "ro" not in opts or not {"nosuid","nodev","noexec"}<=opts or ext and not {"noload","norecovery"}&opts:
                raise Unknown("candidate must be mounted read-only without journal replay")
            # Kernel RO also protects against an accidental replay/remount.
            s=os.stat(row["source"]); dev=f"{os.major(s.st_rdev)}:{os.minor(s.st_rdev)}"
            if not stat.S_ISBLK(s.st_mode) or Path("/sys/dev/block",dev,"ro").read_text().strip()!="1":
                raise Unknown("kernel read-only block device required")
    ident={"machine_sha256":hashlib.sha256(tree.read("etc/machine-id",256).strip()).hexdigest(),
           "root_uuid":root["uuid"],"root_partuuid":root["partuuid"],
           "boot_uuid":boot["uuid"],"boot_partuuid":boot["partuuid"]}
    validate_identity(ident)
    return ident

def boot_references(tree,identity):
    try:
        cmd=tree.read("boot/firmware/cmdline.txt",16384).decode("ascii").split()
        roots=[x[5:] for x in cmd if x.startswith("root=")]
        fstab=[line.split() for line in tree.read("etc/fstab",65536).decode("utf8").splitlines() if line.strip() and not line.lstrip().startswith("#")]
        expected=lambda name: {"UUID="+identity[name+"_uuid"],"PARTUUID="+identity[name+"_partuuid"]}
        return len(roots)==1 and roots[0] in expected("root") and all(
            len([row for row in fstab if len(row)>1 and row[1]==where and row[0] in expected(name)])==1
            for name,where in (("root","/"),("boot","/boot/firmware")))
    except (OSError,ValueError): return None

def ext4_clean(device):
    """Observe ext4 recovery flag without invoking fsck or any journal replay."""
    result=subprocess.run(["/usr/sbin/dumpe2fs","-h",str(device)],stdin=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,stdout=subprocess.PIPE,timeout=10,check=True,
                          env={"PATH":"/usr/sbin:/usr/bin:/bin","LC_ALL":"C"})
    if len(result.stdout)>131072: raise Unknown("superblock report too large")
    raw=result.stdout.decode("ascii")
    state=[line.split(":",1)[1].strip() for line in raw.splitlines() if line.startswith("Filesystem state:")]
    features=[line.split(":",1)[1].split() for line in raw.splitlines() if line.startswith("Filesystem features:")]
    if len(state)!=1 or len(features)!=1: raise Unknown("superblock unavailable")
    return state[0]=="clean" and "needs_recovery" not in features[0]

def legacy_result(record):
    """Import only a pinned aggregate receipt, not private rsync output."""
    exact(record,("schema_version","source_node","generation","copy_exit_code","copied_entries",
                  "verified_file_checksums","verified_symlinks"))
    if type(record["schema_version"]) is not int or record["schema_version"]!=1: raise ValueError("legacy schema")
    match(ID,record["source_node"]); match(GEN,record["generation"])
    for name in ("copy_exit_code","copied_entries","verified_file_checksums","verified_symlinks"):
        if type(record[name]) is not int or not 0<=record[name]<=2**63-1: raise ValueError("legacy counters")
    state="INCOMPLETE" if record["copy_exit_code"] else "UNVERIFIED"
    return {"schema_version":1,"stage":"legacy-copy","scope":"legacy","verdict":state,
            "recovered_data_verdict":state,"counts":{},"resources":[],"next_backup":None,
            "copy_evidence":{k:record[k] for k in ("copy_exit_code","copied_entries","verified_file_checksums","verified_symlinks")},
            "reason":"copy evidence cannot establish the intended source inventory",
            "backup_admitted":False,"boot_tested":False,"media_written":False}

def _read_only_mount(fd,path,fs):
    # Require an open, kernel-RO block FD. Linux mount(2) does not run a
    # filesystem helper. No replay, no write, no executable or device access.
    info=os.fstat(fd)
    if not stat.S_ISBLK(info.st_mode) or fs not in ("ext4","vfat"): raise Unknown("block partition required")
    dev=f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
    if Path("/sys/dev/block",dev,"ro").read_text().strip()!="1": raise Unknown("kernel read-only required")
    lib=ctypes.CDLL(None,use_errno=True)
    flags=1|2|4|8|1024 # MS_RDONLY|NOSUID|NODEV|NOEXEC|NOATIME
    lib.mount.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_char_p]
    if lib.mount(f"/proc/self/fd/{fd}".encode(),os.fsencode(path),fs.encode(),flags,b"noload" if fs=="ext4" else None):
        raise OSError(ctypes.get_errno(),"read-only mount failed")

def _unmount(path):
    if ctypes.CDLL(None,use_errno=True).umount2(os.fsencode(path),0):
        raise OSError(ctypes.get_errno(),"read-only unmount failed")

def check_device(disk,expected):
    if not disk.is_absolute() or disk.resolve(strict=True)!=disk or not str(disk).startswith("/dev/"):
        raise Unknown("canonical device required")
    result=subprocess.run(["/usr/bin/lsblk","--bytes","--json","--paths","-o",
                          "PATH,TYPE,RO,FSTYPE,UUID,PARTUUID,MOUNTPOINTS,MAJ:MIN",str(disk)],
                          stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,stdout=subprocess.PIPE,timeout=5,check=True)
    if len(result.stdout)>65536: raise Unknown("block topology unavailable")
    disks=json.loads(result.stdout)["blockdevices"]
    if len(disks)!=1: raise Unknown("ambiguous disk")
    root=disks[0]; parts=root.get("children",[])
    if root["path"]!=str(disk) or root["type"]!="disk" or len(parts)!=2: raise Unknown("exact two-partition disk required")
    for row in [root,*parts]:
        node=Path(row["path"])
        info=node.stat()
        actual=f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
        if (not stat.S_ISBLK(info.st_mode) or actual!=row["maj:min"] or row.get("ro") not in (True,1)
                or row.get("mountpoints") != [None] or Path("/sys/dev/block",actual,"ro").read_text().strip()!="1"
                or list(Path("/sys/dev/block",actual,"holders").iterdir())
                or node.resolve(strict=True)!=node):
            raise Unknown("kernel read-only unmounted card without holders required")
    selected={}
    for kind,fs in (("root","ext4"),("boot","vfat")):
        hits=[p for p in parts if p["type"]=="part" and p["fstype"]==fs and p["uuid"]==expected[kind+"_uuid"] and p["partuuid"]==expected[kind+"_partuuid"]]
        if len(hits)!=1: raise Unknown("candidate partition identity mismatch")
        selected[kind]=hits[0]
    return root,selected

@contextmanager
def mounted_candidate(disk,expected):
    """Only in a private mount namespace and on a separately made-RO disk."""
    if os.geteuid()!=0 or os.stat("/proc/self/ns/mnt").st_ino==os.stat("/proc/1/ns/mnt").st_ino:
        raise Unknown("private privileged mount namespace required")
    # Require no shared mount propagation, preventing namespace leakage.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        if any(x.startswith("shared:") for x in line.split(" - ",1)[0].split()[6:]):
            raise Unknown("private mount propagation required")
    root,parts=check_device(disk,expected)
    if not Path("/run").is_dir() or find_mount(Path("/run"))["fstype"]!="tmpfs":
        raise Unknown("temporary mountpoints must be in RAM")
    with ExitStack() as stack:
        parent=Path(tempfile.mkdtemp(prefix="gway-box-audit-",dir="/run"))
        stack.callback(parent.rmdir)
        paths={}
        # Open exact block objects before mounting, re-observe the topology.
        fds={}
        for kind,p in parts.items():
            fd=os.open(p["path"],os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
            stack.callback(os.close,fd)
            st=os.fstat(fd)
            if f"{os.major(st.st_rdev)}:{os.minor(st.st_rdev)}"!=p["maj:min"]: raise Unknown("device changed")
            fds[kind]=fd
        if check_device(disk,expected)!=(root,parts): raise Unknown("device changed")
        clean=ext4_clean(parts["root"]["path"])
        for kind,fs in (("root","ext4"),("boot","vfat")):
            path=parent/kind
            path.mkdir(mode=0o700);stack.callback(path.rmdir)
            _read_only_mount(fds[kind],path,fs)
            stack.callback(_unmount,path)
            paths[kind]=path
        yield Tree(paths["root"],paths["boot"]),clean

def live_boot_id():
    try:
        return hashlib.sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes().strip()).hexdigest()
    except OSError: return None

def print_report(result,as_json):
    if as_json: print(json.dumps(result,sort_keys=True))
    else:
        print("RECOVERY "+result["verdict"]+" ("+result["stage"]+")")
        print("Recovered data: "+result["recovered_data_verdict"])
        print("Counts: "+", ".join(f"{k}={v}" for k,v in result["counts"].items()))
        if result["next_backup"]: print("Next backup readiness: "+result["next_backup"]["verdict"])
        for r in result["resources"]+(result["next_backup"] or {}).get("resources",[]):
            if r["state"]!="verified":
                print(f"{r['id']} ({r['owner']}): {r['state']} / {r['reason']}. {r['remediation'] or ''}")
        if "copy_evidence" in result: print("Legacy copy evidence: "+", ".join(f"{k}={v}" for k,v in result["copy_evidence"].items()))
        if result["scope"]!="complete": print("Independent complete source baseline is not available.")

def main(argv=None):
    parser=argparse.ArgumentParser(prog="gway-box backup audit",description=__doc__)
    parser.add_argument("--root",type=Path,default=Path("/"))
    parser.add_argument("--firmware",type=Path,default=Path("/boot/firmware"))
    parser.add_argument("--stage",choices=("offline","live"),default="live")
    parser.add_argument("--seconds",type=int,default=30)
    parser.add_argument("-j","--json",action="store_true")
    selector=parser.add_mutually_exclusive_group()
    selector.add_argument("--capture-spec",type=Path)
    selector.add_argument("--baseline",type=Path)
    selector.add_argument("--legacy-receipt",type=Path)
    parser.add_argument("--legacy-sha256")
    parser.add_argument("--device",type=Path,help="unmounted candidate disk; requires kernel read-only and pinned candidate evidence")
    parser.add_argument("--private-mount-worker",action="store_true",help=argparse.SUPPRESS)
    parser.add_argument("--progress",action="store_true",help="emit bounded progress counts to stderr")
    parser.add_argument("--baseline-sha256")
    parser.add_argument("--spec-sha256")
    parser.add_argument("--evidence",type=Path)
    parser.add_argument("--evidence-sha256")
    arguments=list(sys.argv[1:] if argv is None else argv)
    args=parser.parse_args(arguments)
    try:
        if args.legacy_receipt:
            if any((args.device,args.evidence,args.baseline_sha256,args.spec_sha256,args.evidence_sha256,args.private_mount_worker)):
                raise ValueError("legacy receipt cannot grant candidate identity")
            result=legacy_result(read_pinned(args.legacy_receipt,args.legacy_sha256))
            print_report(result,args.json)
            return 3 if result["verdict"]=="INCOMPLETE" else 4
        if not args.capture_spec and not args.baseline: raise Unknown("missing independent baseline")
        if args.device:
            if args.stage!="offline" or not args.baseline or not args.evidence or not args.evidence_sha256 or args.root!=Path("/") or args.firmware!=Path("/boot/firmware"):
                raise ValueError("offline device requires the pinned candidate identity")
            if not args.private_mount_worker:
                result=subprocess.run(["/usr/bin/unshare","--mount","--propagation","private","--",
                                       sys.executable,"-I","-B",str(Path(__file__).resolve()),*arguments,"--private-mount-worker"],
                                      stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,timeout=args.seconds+35,check=False)
                if not result.stdout or result.returncode not in (0,3,4):
                    raise Unknown("private read-only mount worker unavailable")
                sys.stdout.buffer.write(result.stdout)
                return result.returncode
            b=validate_baseline(read_pinned(args.baseline,args.baseline_sha256))
            p=evidence(read_pinned(args.evidence,args.evidence_sha256),b)
            with mounted_candidate(args.device,p["candidate_identity"]) as (tree,clean):
                result=audit(b,tree,stage="offline",identity=filesystem_identity(tree,"offline"),proof=p,
                             seconds=args.seconds,boot_valid=boot_references(tree,p["candidate_identity"]),journal_clean=clean,
                             progress=(lambda n,t: print(f"Audit {n}/{t}",file=sys.stderr)) if args.progress else None)
            print_report(result,args.json)
            return {"PERFECT":0,"INCOMPLETE":3,"UNVERIFIED":4}[result["verdict"]]
        if args.private_mount_worker: raise ValueError("unexpected mount worker")
        if not 0<args.seconds<=900: raise ValueError("invalid audit budget")
        if args.stage=="live" and (args.root!=Path("/") or args.firmware!=Path("/boot/firmware")):
            raise ValueError("live stage requires running root")
        tree=Tree(args.root,args.firmware)
        identity=filesystem_identity(tree,args.stage)
        if args.capture_spec:
            if args.evidence or args.evidence_sha256 or args.baseline_sha256: raise ValueError("unexpected capture parameters")
            spec=read_pinned(args.capture_spec,args.spec_sha256)
            baseline=capture(spec,tree,identity=identity,deadline=time.monotonic()+args.seconds,live=args.stage=="live")
            print(json.dumps(baseline,sort_keys=True))
            return 0
        if args.spec_sha256 or bool(args.evidence)!=bool(args.evidence_sha256): raise ValueError("invalid audit parameters")
        b=read_pinned(args.baseline,args.baseline_sha256)
        p=read_pinned(args.evidence,args.evidence_sha256) if args.evidence else None
        clean=None
        if args.stage=="offline":
            try: clean=ext4_clean(find_mount(tree.root)["source"])
            except (OSError,ValueError,subprocess.SubprocessError): pass
        result=audit(b,tree,stage=args.stage,identity=identity,proof=p,seconds=args.seconds,
                     boot_valid=boot_references(tree,identity),journal_clean=clean,boot_id_sha256=live_boot_id() if args.stage=="live" else None,
                     progress=(lambda n,t: print(f"Audit {n}/{t}",file=sys.stderr)) if args.progress else None)
        print_report(result,args.json)
        return {"PERFECT":0,"INCOMPLETE":3,"UNVERIFIED":4}[result["verdict"]]
    except (OSError,ValueError,KeyError,TypeError,OverflowError,RecursionError,subprocess.SubprocessError):
        if args.json or args.capture_spec:
            print(json.dumps({"verdict":"UNVERIFIED","reason":"baseline, evidence or read-only filesystem identity unavailable","media_written":False}))
        else:
            print("RECOVERY UNVERIFIED: baseline, evidence or read-only filesystem identity unavailable")
        return 4

if __name__=="__main__":
    sys.exit(main())
