"""Generate one private recovery base inside the admitted backup transaction.

The persistent contract declares policy, not a predicted manifest. The actual
base is sealed by the coordinator before selected-resource capture and handed
to assembly without a second payload copy. No block device operations here.
"""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import stat
import subprocess
import tempfile
import selectors
import time

MAX_ITEMS = 4096
RUNTIME_DIRS = ("dev", "proc", "sys", "run", "tmp", "boot/firmware",
                "var/lib/gway-box/staging")


ARCHIVE_STATE_EXCLUSIONS = frozenset({
    "etc/gway-box/recovery-run-authority.json",
    "etc/gway-box/owner-delegation-candidate.json",
    "var/lib/gway-box-owner-once",
    "var/lib/gway-box-opportunities/owner-001-start.json",
})
ARCHIVE_VOLATILE = ["/tmp/*"]
ARCHIVE_MANIFEST = "etc/gway-box/archive-manifest.json"
ARCHIVE_MANIFEST_BYTES = b'{"volatile_contents_excluded": ["/tmp/*"]}\n'


class Deferred(ValueError):
    pass


class UnsupportedArchiveSpecials(Deferred):
    """Report the bounded complete inventory without exposing source paths."""

    def __init__(self, counts):
        super().__init__("unsupported archive special objects")
        self.counts = counts


class TransferFailure(Deferred):
    def __init__(self, status, *, verifying):
        super().__init__("base verification failed" if verifying else "base copy failed")
        self.status = status
        self.verifying = verifying


def require(ok, reason):
    if not ok:
        raise Deferred(reason)


def path(value):
    require(type(value) is str and value.startswith("/") and value != "/"
            and str(Path(value)) == value and ".." not in Path(value).parts
            and not value.startswith("//") and not any(c in value for c in "\0\n\r*?[]\\") and len(os.fsencode(value))<=1024,
            "invalid base capture path")
    return Path(value)


def validate(spec):
    require(type(spec) is dict and set(spec) - {"codex_homes", "codex_preserve"} == {
        "schema_version", "strategy", "native_sqlite", "raw_sqlite_archives", "mutable_files",
        "runtime_ipc", "swap", "retries", "max_bytes", "max_inodes"},
        "exact base capture policy required")
    require(type(spec["schema_version"]) is int and spec["schema_version"] == 1
            and spec["strategy"] == "local-system-v1", "unsupported base capture strategy")
    for name in ("native_sqlite", "raw_sqlite_archives", "mutable_files", "runtime_ipc", "swap"):
        rows = spec[name]
        require(type(rows) is list and len(rows) <= MAX_ITEMS
                and all(type(p) is str for p in rows) and len(rows) == len(set(rows)),
                "invalid base capture resource list")
        for row in rows:
            path(row)
    homes = spec.get("codex_homes", [])
    require(type(homes) is list and len(homes) <= 32 and all(type(item) is str for item in homes) and len(set(homes)) == len(homes),
            "invalid Codex runtime roots")
    roots = [path(p) for p in homes]
    require(all(len(home.parts) >= 3 and ".git" not in home.parts for home in roots)
            and not any(a in b.parents for a in roots for b in roots if a != b),
            "invalid Codex runtime roots")
    preserve = spec.get("codex_preserve", [])
    require(type(preserve) is list and len(preserve) <= MAX_ITEMS
            and all(type(item) is str for item in preserve)
            and len(set(preserve)) == len(preserve)
            and all(any(home in path(item).parents for home in roots) for item in preserve),
            "invalid durable selection inside Codex home")
    rows = [path(p) for name in ("native_sqlite", "raw_sqlite_archives", "mutable_files", "runtime_ipc", "swap") for p in spec[name]]
    require(all(_codex_visible(row, roots, tuple(map(Path, preserve))) for row in rows),
            "Codex runtime overlaps a typed capture resource")
    require(len(rows)<=MAX_ITEMS and sum(len(os.fsencode(p)) for p in rows)<=512*1024 and len(rows) == len(set(rows)) and not any(
        a != b and a in b.parents for a in rows for b in rows),
        "overlapping typed base capture resources")
    require(type(spec["retries"]) is int and 1 <= spec["retries"] <= 4
            and type(spec["max_bytes"]) is int and 0 < spec["max_bytes"] <= 2**40
            and type(spec["max_inodes"]) is int and 0 < spec["max_inodes"] <= 8_000_000,
            "invalid autonomous base capacity or retry bound")
    return spec


def exact_pattern(relative):
    # The pathname is literal, not an arbitrary rsync filter expression.
    return "/" + "".join("\\" + ch if ch in "*?[\\" else ch for ch in relative)


def verify_ipc(spec, source_root=Path("/")):
    # A reviewed pathname may disappear, but it may never silently turn
    # into durable data (including a symlink) behind a persistent exclude.
    for p in spec["runtime_ipc"]:
        item=Path(source_root)/path(p).relative_to("/")
        require(item.parent.resolve(strict=False)==item.parent,
                "runtime IPC parent changed")
        try:
            info=item.lstat()
        except FileNotFoundError:
            continue
        require(stat.S_ISSOCK(info.st_mode) or stat.S_ISFIFO(info.st_mode),
                "runtime IPC became durable file")
    return True


def _check(guard, deadline):
    require(time.monotonic() < deadline, "base capture deadline exceeded")
    require(guard() is True, "base capture custody unavailable")


def _rsync(args, guard, deadline):
    # Keep subprocess in the normal bounded execution lifecycle; never detach.
    # Count verification changes without retaining paths or spooling to disk.
    size = 0
    transfer = getattr(guard,"transfer",None) if "--out-format=%i %l %b" in args else None
    pending=b""
    with selectors.DefaultSelector() as events:
        with subprocess.Popen(["/usr/bin/nice", "-n", "10", "/usr/bin/rsync", *args], stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as proc:
            # A local rsync can fork sender/receiver workers. Keep them in the
            # unit cgroup, and stop the entire private group before waiting.
            paused = False
            def pause():
                nonlocal paused
                if not paused:
                    os.killpg(proc.pid, signal.SIGSTOP)
                    paused = True
            try:
                poll_guard = getattr(guard, "copy_guard", None)
                events.register(proc.stdout, selectors.EVENT_READ)
                while events.get_map() or proc.poll() is None:
                    if poll_guard is None:
                        _check(guard, deadline)
                    else:
                        _check(lambda: poll_guard(pause), deadline)
                    if paused:
                        require(time.monotonic()<deadline, "base capture deadline exceeded")
                        os.killpg(proc.pid, signal.SIGCONT)
                        paused = False
                    until = min(deadline, time.monotonic() + .2)
                    while time.monotonic() < until:
                        if not events.get_map():
                            time.sleep(.02)
                            break
                        if not events.select(max(0, until - time.monotonic())):
                            break
                        block = os.read(proc.stdout.fileno(), 65536)
                        if not block:
                            events.unregister(proc.stdout)
                            break
                        if transfer:
                            *lines,pending=(pending+block).split(b"\n")
                            if len(pending)>256:
                                pending=b""
                            count=0
                            for line in lines:
                                fields=line.split()
                                if len(fields)==3 and fields[0].startswith((b">f",b"<f")) and fields[1].isdigit() and len(fields[1])<=20:
                                    count+=int(fields[1])
                            if count:
                                transfer(count)
                            continue
                        size += len(block)
                        require(size <= 16 * 1024**2, "base verification output bound exceeded")
            finally:
                if proc.returncode is None:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
            code = proc.returncode
        return code, size


def _stamp(p):
    s = p.lstat()
    return (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
            s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def _copy_file(src, dst, guard, deadline):
    before = _stamp(src)
    require(stat.S_ISREG(before[2]) and before[5] == 1 and src.resolve(strict=True) == src,
            "typed base file is not independent and regular")
    require(dst.parent.resolve(strict=True) == dst.parent and not os.path.lexists(dst),
            "typed base destination unavailable")
    expected=hashlib.sha256()
    with os.fdopen(os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME), "rb") as inp:
        require(_stamp(src) == before and os.path.samestat(os.fstat(inp.fileno()), src.lstat()),
                "typed base source changed")
        with dst.open("xb") as output:
            for block in iter(lambda: inp.read(1024 * 1024), b""):
                _check(guard, deadline)
                expected.update(block)
                output.write(block)
            output.flush()
            os.fsync(output.fileno())
    require(_stamp(src) == before, "typed base source changed during capture")
    os.chown(dst, before[3], before[4])
    shutil.copystat(src, dst, follow_symlinks=False)
    with dst.open("rb") as copied:
        require(hashlib.file_digest(copied,"sha256").digest()==expected.digest() and _stamp(src)==before,
                "typed base copy verification failed")
    return before


def _sqlite_schema_incompatible(error):
    """Detect a schema rejected by the untrusted SQLite engine, including error 11."""
    return (isinstance(error, sqlite3.Error)
            and getattr(error, "sqlite_errorcode", None) in (sqlite3.SQLITE_ERROR, sqlite3.SQLITE_CORRUPT)
            and re.fullmatch(r"(?:malformed database schema \([^\r\n]*\) - )?"
                             r"unsafe use of (?:jsonb?_[a-z0-9_]+|jsonb?)\(\)", str(error))
            is not None)


def _sqlite(src, dst, guard, deadline):
    # Capture the DB and its sidecars as a stable local set in RAM; SQLite
    # recovery never opens live source databases or creates source auxiliaries.
    def family():
        members=[src]
        for suffix in ("-wal","-shm","-journal"):
            member=Path(str(src)+suffix)
            try:
                member.lstat()
            except FileNotFoundError:
                continue
            members.append(member)
        return members
    files = family()
    before = {p: _stamp(p) for p in files}
    size = sum(s[6] for s in before.values())
    require(src in before and size <= 512 * 1024**2 and shutil.disk_usage("/dev/shm").free >= size + 16 * 1024**2,
            "native SQLite shadow exceeds RAM bound")
    with tempfile.TemporaryDirectory(prefix="gway-base-db-", dir="/dev/shm") as tmp:
        shadow = Path(tmp)
        for p in files:
            _copy_file(p, shadow/p.name, guard, deadline)
        require(family() == files and all(_stamp(p) == s for p,s in before.items()),
                "native SQLite source set changed")
        stage = "shadow-open"
        try:
            database = shadow / src.name
            # A hot rollback journal needs writable recovery on the disposable
            # shadow. Reading the header lets the pager finish that work first.
            if Path(str(database) + "-journal").exists():
                stage = "shadow-recovery"
                with closing(sqlite3.connect(database)) as recovery:
                    recovery.execute("PRAGMA trusted_schema=OFF")
                    recovery.execute("PRAGMA user_version").fetchone()
            # SQLite 3.40 rejects valid json_valid() CHECK constraints when
            # parsing a writable schema with trusted_schema disabled. mode=ro
            # keeps the schema untrusted and still reads committed WAL frames.
            stage = "shadow-open"
            with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as inp:
                inp.execute("PRAGMA trusted_schema=OFF")
                inp.set_progress_handler(lambda: int(time.monotonic() >= deadline), 10000)
                stage = "shadow-integrity"
                require(inp.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",),
                        "native SQLite source integrity failed")
                stage = "destination-open"
                with closing(sqlite3.connect(dst)) as out:
                    out.set_progress_handler(lambda: int(time.monotonic() >= deadline), 10000)
                    stage = "backup"
                    inp.backup(out, pages=128, progress=lambda *_: _check(guard, deadline), sleep=.05)
                    stage = "destination-integrity"
                    require(out.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",),
                            "native SQLite restored integrity failed")
                    out.commit()
                with closing(sqlite3.connect(dst.as_uri() + "?mode=ro", uri=True)) as restored:
                    restored.execute("PRAGMA trusted_schema=OFF")
                    restored.set_progress_handler(lambda: int(time.monotonic() >= deadline), 10000)
                    require(restored.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",),
                            "native SQLite restored integrity failed")
                stage = "close"
        except (sqlite3.Error, Deferred) as error:
            error.sqlite_stage = stage
            error.sqlite_schema_incompatible = _sqlite_schema_incompatible(error)
            raise
        require(family() == files and all(_stamp(p) == s for p,s in before.items()),
                "native SQLite source changed during capture")
    require(not any(os.path.lexists(str(dst)+s) for s in ("-wal","-shm","-journal")),
            "native SQLite restored sidecar remains")
    os.chown(dst,before[src][3],before[src][4])
    shutil.copystat(src,dst,follow_symlinks=False)


ARCHIVE_TARGET = "gway-box-archive.target"
ARCHIVE_UNIT = b"[Unit]\nDescription=Offline archive - application recovery not certified\nDefaultDependencies=no\n# reports-cursors: continuity-unknown-review-before-forwarding\n# Kindle archive only. No application replay.\n"


def archive_command(source):
    """Refuse alternate init paths, extra systemd transactions and ambiguous commands."""
    config = source.with_name("config.txt")
    require(config.resolve(strict=True) == config and config.is_file() and config.stat().st_size <= 65536,
            "archive boot command unavailable")
    for line in config.read_text(encoding="ascii").splitlines():
        directive = line.partition("#")[0].strip().lower()
        require(not re.match(r"^(?:include\b|cmdline\s*=|os_prefix\s*=|kernel\s*=)", directive),
                "ambiguous archive boot command")
    before = _stamp(source)
    require(source.resolve(strict=True) == source and stat.S_ISREG(before[2])
            and before[5] == 1 and 0 < before[6] <= 65536, "archive boot command unavailable")
    command = source.read_bytes().decode("ascii")
    require(before == _stamp(source) and len(command.splitlines()) == 1
            and all(32 <= ord(c) <= 126 for c in command.rstrip("\n"))
            and not any(c in command for c in ("'", '"', "\\"))
            and not any(t.startswith(("init=", "rdinit=", "systemd.", "rd.systemd.", "SYSTEMD_"))
                        or t in ("--", "single", "emergency", "rescue", "s", "S", "b")
                        or t.isdigit() for t in command.split()), "ambiguous archive boot command")
    return command.rstrip("\n") + " systemd.unit=" + ARCHIVE_TARGET + "\n"


def _archive_write(path, data):
    require(path.parent.resolve(strict=True) == path.parent and not os.path.lexists(path),
            "unsafe archive publication")
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    require(path.read_bytes() == data, "archive publication changed")


def _rewrite_boot(root, firmware, enrollment, source_identity, *, archive_line=None):
    # Only the two source mount references and the single root= token change.
    boot, ext = enrollment["partitions"]
    fstab = root/"etc/fstab"
    cmdline = firmware/"cmdline.txt"
    for p in ((fstab,cmdline) if archive_line is None else (fstab,)):
        require(p.resolve(strict=True) == p and stat.S_ISREG(p.lstat().st_mode)
                and p.lstat().st_nlink == 1 and p.stat().st_size <= 65536,
                "unsafe boot reference file")
    mapping = {"/": (ext, "root"), "/boot/firmware": (boot, "boot")}
    found = set()
    lines = []
    for line in fstab.read_text().splitlines(keepends=True):
        fields = line.split("#",1)[0].split()
        if not fields or len(fields) < 2 or fields[1] not in mapping:
            lines.append(line)
            continue
        mount = fields[1]
        part, name = mapping[mount]
        require(len(fields) == 6 and mount not in found
                and fields[0] in {"UUID="+source_identity[name+"_uuid"], "PARTUUID="+source_identity[name+"_partuuid"]},
                "source fstab identity differs")
        found.add(mount)
        lines.append(re.sub(r"^(\s*)\S+", lambda m: m[1]+"PARTUUID="+part["partuuid"], line, count=1))
    require(found == set(mapping), "source fstab mount references missing")
    command = cmdline.read_text() if archive_line is None else archive_line
    tokens = command.split()
    roots = [t for t in tokens if t.startswith("root=")]
    require(len(command.splitlines()) == 1 and len(roots) == 1 and roots[0] in {
        "root=UUID="+source_identity["root_uuid"], "root=PARTUUID="+source_identity["root_partuuid"]},
        "source firmware root reference differs")
    fstab.write_text("".join(lines))
    line = re.sub(r"(?<!\S)root=\S+", "root=PARTUUID="+ext["partuuid"], command, count=1)
    if archive_line is None:
        cmdline.write_text(line)
    else:
        _archive_write(cmdline, line.encode("ascii"))


def verify_source_closure(source_root, exclusions, guard, deadline):
    return _package_closure(Path(source_root), None, exclusions, guard, deadline)


def verify_package_closure(source_root, candidate_root, exclusions, guard, deadline):
    return _package_closure(Path(source_root), Path(candidate_root), exclusions, guard, deadline)


def _package_closure(source_root, candidate_root, exclusions, guard, deadline):
    """Revalidate actual dpkg list ownership and candidate package inventory.

    Independent from any predicted base digest. A disposition may not erase
    package-owned data. The caller also verifies complete boot closure and
    the full candidate's actual payload before writing media.
    """
    roots={path(str(p)) for p in exclusions}
    if not roots:
        return True
    info=Path("var/lib/dpkg/info")
    src=source_root/info;dst=candidate_root/info if candidate_root else None
    require(src.resolve(strict=True)==src and (dst is None or dst.resolve(strict=True)==dst),
            "package ownership closure unavailable")
    source_names=sorted(p.name for p in src.glob("*.list"))
    require(source_names and len(source_names)<=100_000
            and (dst is None or source_names==sorted(p.name for p in dst.glob("*.list"))),
            "candidate package file-list inventory differs")
    def read(p):
        require(p.resolve(strict=True)==p and p.is_file() and not p.is_symlink()
                and p.stat().st_size<=16*1024**2,"package ownership manifest unavailable")
        before=_stamp(p)
        with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NOATIME),"rb") as f:
            data=f.read(16*1024**2+1)
        require(len(data)<=16*1024**2 and _stamp(p)==before,"package ownership manifest changed")
        return data
    status=read(source_root/"var/lib/dpkg/status")
    require(dst is None or status==read(candidate_root/"var/lib/dpkg/status"),
            "candidate package status differs")
    last=0.0
    for name in source_names:
        require(time.monotonic()<deadline,"package ownership closure deadline exceeded")
        if time.monotonic()-last>=5:
            _check(guard,deadline);last=time.monotonic()
        raw=read(src/name)
        require(dst is None or raw==read(dst/name),"candidate package file-list differs")
        for line in raw.splitlines():
            require(line.startswith(b"/"),"invalid package ownership record")
            value=Path(os.fsdecode(line))
            require(".." not in value.parts and
                    value not in roots and roots.isdisjoint(value.parents),
                    "reviewed disposition intersects package ownership")
    _check(guard,deadline)
    return True


def _independent_databases(root, source, native, guard, deadline, resumed, record, *, archive_only=False):
    """Only database-local read failures may omit a resource.

    SQLite works on a shadow and writes into a private temporary directory.
    Publish verified files only after all handles close. A failure in the
    guard, cleanup, publication, storage or destination integrity always escapes.
    """
    for rel in sorted(native):
        _check(guard,deadline)
        src,dst=source/rel,root/rel
        for suffix in ("","-wal","-shm","-journal"):
            item=Path(str(dst)+suffix)
            if resumed:
                _remove_partial_file(root,item)
            require(not os.path.lexists(item),"typed base destination unavailable")
        require(dst.parent.resolve(strict=True)==dst.parent,"unsafe private typed destination")
        parent=dst.parent.stat()
        guarding=False
        def checked():
            nonlocal guarding
            guarding=True
            _check(guard,deadline)
            guarding=False
            return True
        issue=None
        with tempfile.TemporaryDirectory(dir=dst.parent,prefix=".sqlite-") as name:
            scratch=Path(name)
            tmp=scratch/"snapshot"
            try:
                # Separate missing live input from actual scratch exhaustion.
                src.lstat()
                _sqlite(src,tmp,checked,deadline)
            except (FileNotFoundError, PermissionError, Deferred, sqlite3.Error) as exc:
                if guarding or exc.__context__ is not None:
                    raise
                stage = getattr(exc, "sqlite_stage", None)
                if stage is not None:
                    exc.sqlite_resource = str(rel)
                    code = getattr(exc, "sqlite_errorcode", None)
                    incompatible = getattr(exc, "sqlite_schema_incompatible", False)
                    if archive_only and incompatible and stage in (
                            "shadow-open", "shadow-recovery", "shadow-integrity"):
                        issue = {"reason":"sqlite-schema-engine-incompatible", "stage":stage,
                                 "sqlite_version":sqlite3.sqlite_version}
                    elif (archive_only and stage == "shadow-integrity"
                          and (code == sqlite3.SQLITE_CORRUPT or
                               exc.args == ("native SQLite source integrity failed",))):
                        issue = {"reason":"sqlite-shadow-integrity", "stage":stage, "sqlite_code":code}
                    else:
                        raise
                elif isinstance(exc, sqlite3.Error):
                    raise
                elif isinstance(exc,OSError):
                    if exc.filename not in {str(src)+suffix for suffix in ("","-wal","-shm","-journal")}:
                        raise
                    issue={"reason":"source-unavailable","errno":exc.errno,
                           "member":str(Path(exc.filename).relative_to(source))}
                else:
                    if type(exc) is not Deferred or str(exc) not in ("native SQLite source set changed",
                                        "native SQLite source changed during capture",
                                        "typed base source changed during capture"):
                        raise
                    issue={"reason":"source-changed"}
                issue["exception"]=type(exc).__name__[:64]
                trace=exc.__traceback__
                lines=[]
                while trace:
                    if trace.tb_frame.f_globals is globals():
                        lines.append(trace.tb_lineno)
                    trace=trace.tb_next
                issue["lines"]=lines[-6:]
            if issue is None:
                _check(guard,deadline)
                require(os.path.samestat(parent,dst.parent.lstat()),"private typed destination changed")
                os.link(tmp,dst,follow_symlinks=False)
        require(not os.path.lexists(scratch) and os.path.samestat(parent,dst.parent.lstat()),
                "private typed destination changed")
        _check(guard,deadline)
        if issue is not None:
            require(not os.path.lexists(dst),"private typed destination changed")
        record.append({"resource":str(rel),"status":"omitted" if issue else "verified",**(issue or {})})


def _checkpoint(root, firmware, pin):
    """Read a sealed ownership record, never adopt arbitrary existing trees."""
    root,firmware=map(Path,(root,firmware))
    parent=root.parent
    require(type(pin) is str and re.fullmatch(r"[0-9a-f]{64}",pin)
            and root==parent/"root" and firmware==parent/"firmware"
            and parent.name.startswith("base-once-")
            and parent.parent.resolve(strict=True)==parent.parent,
            "base checkpoint binding unavailable")
    checkpoint=parent.with_name(parent.name+".capture.json")
    holder=parent.parent.lstat()
    require(stat.S_ISDIR(holder.st_mode) and holder.st_uid==os.geteuid()
            and not holder.st_mode&0o077,"private base checkpoint parent required")
    if not os.path.lexists(parent):
        require(not os.path.lexists(checkpoint),"base checkpoint exists without its pair")
        return checkpoint,None
    require(parent.resolve(strict=True)==parent and parent.is_dir()
            and {p.name for p in parent.iterdir()}=={"root","firmware"},
            "unsafe existing base pair")
    info=checkpoint.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid()
            and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1 and 0<info.st_size<=4096,
            "base checkpoint is not private")
    with os.fdopen(os.open(checkpoint,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC),"rb") as f:
        require(os.path.samestat(os.fstat(f.fileno()),info),"base checkpoint changed")
        row=json.load(f)
    expected={"schema_version":1,"capture_authority_sha256":pin,
              "parent":list((parent.stat().st_dev,parent.stat().st_ino)),
              "root":list((root.stat().st_dev,root.stat().st_ino)),
              "firmware":list((firmware.stat().st_dev,firmware.stat().st_ino))}
    require(row==expected,"base checkpoint does not belong to approved plan")
    for item in (parent,root,firmware):
        st=item.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid()
                and item.resolve(strict=True)==item and st.st_dev==holder.st_dev,
                "base pair identity changed")
    return checkpoint,row


def partial_allocation(root,firmware,pin):
    """Bounded accounting of already allocated private bytes and inodes."""
    checkpoint, row=_checkpoint(root,firmware,pin)
    if row is None:
        return 0,0
    seen=set();bytes_=entries=0
    def error(exc):raise Deferred("private base accounting unavailable") from exc
    for volume in (Path(root),Path(firmware)):
        dev=volume.stat().st_dev
        for directory,dirs,files in os.walk(volume,topdown=True,followlinks=False,onerror=error):
            for p in (Path(directory),*(Path(directory)/n for n in files),
                      *(Path(directory)/n for n in dirs if (Path(directory)/n).is_symlink())):
                st=p.lstat();key=(st.st_dev,st.st_ino)
                require(st.st_dev==dev and (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode)),
                        "private base contains unsupported object")
                linked=stat.S_ISREG(st.st_mode) and st.st_nlink>1
                if not linked or key not in seen:
                    if linked:seen.add(key)
                    bytes_+=st.st_blocks*512;entries+=1
                    require(entries<=8_000_000,"private base accounting entry bound exceeded")
    return bytes_,entries


def _make_pair(root,firmware,pin):
    checkpoint,row=_checkpoint(root,firmware,pin)
    if row is not None:
        return True
    parent=root.parent
    parent.mkdir(mode=0o700)
    root.mkdir(mode=0o700)
    firmware.mkdir(mode=0o700)
    row={"schema_version":1,"capture_authority_sha256":pin,
         "parent":[parent.stat().st_dev,parent.stat().st_ino],
         "root":[root.stat().st_dev,root.stat().st_ino],
         "firmware":[firmware.stat().st_dev,firmware.stat().st_ino]}
    fd=os.open(checkpoint,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"w") as out:
        json.dump(row,out,sort_keys=True);out.flush();os.fsync(out.fileno())
    holder=os.open(parent.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(holder)
    finally:os.close(holder)
    return False


def _remove_partial_file(root,dst):
    """Only discard exact generated private typed copies, never live data."""
    require(root in dst.parents and dst.parent.resolve(strict=True)==dst.parent,
            "unsafe private typed destination")
    if os.path.lexists(dst):
        st=dst.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_dev==root.stat().st_dev,
                "private typed destination changed")
        dst.unlink()


def selected_databases(bindings):
    return tuple(row["path"] for binding in bindings.values() for row in binding["selectors"]
                 if row["kind"] == "sqlite" or (binding["id"] == "csms" and row["id"] == "active-store"))


def _codex_visible(absolute, homes, preserved):
    if not any(home == absolute or home in absolute.parents for home in homes):
        return True
    return any(keep == absolute or keep in absolute.parents or absolute in keep.parents
               for keep in preserved)


def _codex_transfer_filters(spec):
    retained = [Path(value).relative_to("/") for value in spec.get("codex_preserve", ())]
    filters = []
    for home in map(lambda value: Path(value).relative_to("/"), spec.get("codex_homes", ())):
        branches = [branch for branch in retained if home in branch.parents]
        ancestors = {parent for branch in branches for parent in branch.parents
                     if parent == home or home in parent.parents}
        filters.extend("--include=" + exact_pattern(str(parent)) + "/" for parent in sorted(ancestors))
        filters.extend("--include=" + exact_pattern(str(branch)) + "/***" for branch in sorted(branches))
        # A leaf can also be an explicitly selected persistent file.
        filters.extend("--include=" + exact_pattern(str(branch)) for branch in sorted(branches))
        filters.append("--exclude=" + exact_pattern(str(home)) + "/***")
    return filters


def capture_filters(spec, source_root, parent, exclusions, mappings, selected_sqlite):
    """Shared static capture boundaries, before live database discovery."""
    root_excluded={str(Path(p).relative_to("/")) for p in exclusions}
    disposables={Path(p) for p in root_excluded}
    firmware_excluded=set()
    # Overlay destinations are known from the authenticated assembly mapping.
    for row in mappings:
        relative=Path(row["destination"])
        require(not relative.is_absolute() and relative!=Path(".") and ".." not in relative.parts,
                "unsafe base overlay")
        (root_excluded if row["volume"]=="root" else firmware_excluded).add(str(relative))
    typed=[path(p).relative_to("/") for name in ("native_sqlite","raw_sqlite_archives","mutable_files","runtime_ipc","swap") for p in spec[name]]
    require(not any(t==Path(e) or Path(e) in t.parents or t in Path(e).parents
                    for t in typed for e in root_excluded), "typed base resource overlaps reviewed exclusion/overlay")
    root_excluded.update(str(path(p).relative_to("/")) for name in ("native_sqlite","mutable_files","runtime_ipc","swap")
                         for p in spec[name])
    sidecars=("-wal","-shm","-journal")
    for p in selected_sqlite:
        db=path(p).relative_to("/")
        require(any(db==Path(e) or Path(e) in db.parents for e in root_excluded),
                "selected SQLite database is not omitted by reviewed base mapping")
        root_excluded.update(str(db)+suffix for suffix in sidecars)
    for p in spec["native_sqlite"]:
        root_excluded.update(str(path(p+s).relative_to("/")) for s in sidecars)
    # Keep ordinary directories as mount points; omit only their contents.
    for p in RUNTIME_DIRS:
        if p not in ("boot/firmware",):
            root_excluded.add(p+"/*")
    root_excluded.update(("boot/firmware/*","lost+found", "var/lib/gway-box/recovery", "var/lib/gway-box/recovery-state"))
    # Exclude the private output and staging tree even on a nonstandard path.
    if source_root in parent.parents:
        root_excluded.add(str(parent.relative_to(source_root)))
    return root_excluded, firmware_excluded, disposables


def retain_static(root, source, excludes, previous, guard, deadline):
    """Keep only ordinary ext4 inodes from the completed static transfer.

    No database, link, boot edit, overlay or file modified after the sealed
    interval can satisfy this check. Never follow a destination or source link.
    Rsync still reconciles the live namespace, owner, ACLs and xattrs.
    """
    start = previous["start"]
    end = previous["end"]
    skip = {Path(p) for p in excludes if not p.endswith("/*")}
    skip.update(Path(p[:-2]) for p in excludes if p.endswith("/*"))
    skip.add(Path("etc/fstab"))
    flags = os.O_DIRECTORY|os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC
    target_device = root.stat().st_dev
    source_device = source.stat().st_dev
    used = count = visited = 0

    def walk(dst, src, relative):
        nonlocal used, count, visited
        require(os.fstat(dst).st_dev == target_device,"mount changed during transfer")
        retained = False
        with os.scandir(dst) as entries:
            for entry in entries:
                visited += 1
                if visited % 256 == 1:
                    _check(guard,deadline)
                rel = relative/entry.name
                info = entry.stat(follow_symlinks=False)
                require(info.st_dev == target_device,"mount changed during transfer")
                original = None
                if src is not None and rel not in skip:
                    try:
                        original = os.stat(entry.name,dir_fd=src,follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    if original and original.st_dev != source_device:
                        original = None
                if stat.S_ISDIR(info.st_mode):
                    child = os.open(entry.name,flags,dir_fd=dst)
                    other = None
                    try:
                        require(os.path.samestat(info,os.fstat(child)),"transfer directory changed")
                        if original and stat.S_ISDIR(original.st_mode):
                            other = os.open(entry.name,flags,dir_fd=src)
                            require(os.path.samestat(original,os.fstat(other)),"source directory changed")
                        keep = walk(child,other,rel)
                    finally:
                        os.close(child)
                        if other is not None:
                            os.close(other)
                    if not keep:
                        os.rmdir(entry.name,dir_fd=dst)
                    retained |= keep
                elif (original and stat.S_ISREG(info.st_mode) and stat.S_ISREG(original.st_mode)
                      and info.st_nlink == original.st_nlink == 1
                      and original.st_ctime_ns < start <= info.st_ctime_ns <= end
                      and info.st_size == original.st_size and info.st_mtime_ns == original.st_mtime_ns):
                    used += min(info.st_size,info.st_blocks*512)
                    count += 1
                    retained = True
                else:
                    os.unlink(entry.name,dir_fd=dst)
        return retained

    dst = os.open(root,flags)
    try:
        src = os.open(source,flags)
        try:
            require(target_device != source_device,"separate transfer volume required")
            walk(dst,src,Path("."))
        finally:
            os.close(src)
    finally:
        os.close(dst)
    _check(guard,deadline)
    return used,count


def _discover_base(spec, source_root, root_excluded, disposables, mappings,
                   selected_sqlite, guard, deadline, on_target, archive_only):
    sidecars=("-wal","-shm","-journal")
    homes = tuple(map(Path, spec.get("codex_homes", ())))
    preserved = tuple(map(Path, spec.get("codex_preserve", ())))
    home_paths = {home.relative_to("/") for home in homes}
    preserved_paths = {item.relative_to("/") for item in preserved}
    header_seconds = guard_seconds = 0.0

    def check_inventory(current_guard):
        nonlocal guard_seconds
        started = time.monotonic()
        try:
            _check(current_guard, deadline)
        finally:
            guard_seconds += time.monotonic() - started

    def record_deadline(error, stage, walk_seconds, family_seconds):
        if archive_only and error.args == ("base capture deadline exceeded",):
            error.source_plan_timing = (stage, *(int(seconds * 1000) for seconds in
                (walk_seconds, header_seconds, guard_seconds, family_seconds)))

    verify_ipc(spec,source_root)
    for p in spec["swap"]:
        item=source_root/path(p).relative_to("/")
        require(item.is_file() and not item.is_symlink() and item.stat().st_size>0,
                "reviewed swap file differs")
    native={path(p).relative_to("/") for p in spec["native_sqlite"]}
    archive={path(p).relative_to("/") for p in spec["raw_sqlite_archives"]}
    def sqlite_header(item, info, parent_fd=None):
        # SQLite pages are at least 512 bytes and power-of-two sized.
        # Also check familiar extensions for malformed/zero-page files.
        # Avoid opening every tiny ordinary file while still recognizing
        # database payloads with arbitrary names.
        if info.st_size<16 or (info.st_size%512 and item.suffix.lower() not in (".db",".sqlite",".sqlite3")):
            return False
        nonlocal header_seconds
        started = time.monotonic()
        try:
            fd=os.open(item if parent_fd is None else item.name,
                       os.O_RDONLY|os.O_NOFOLLOW|os.O_NOATIME|os.O_CLOEXEC,dir_fd=parent_fd)
            with os.fdopen(fd,"rb",buffering=0) as stream:
                require(os.path.samestat(os.fstat(stream.fileno()),info),"base source identity changed")
                os.posix_fadvise(fd,0,16,os.POSIX_FADV_RANDOM)
                return stream.read(16)==b"SQLite format 3\0"
        finally:
            header_seconds += time.monotonic() - started
    def verify_link(item,relative,parent_fd):
        target=os.readlink(item.name,dir_fd=parent_fd)
        # Lexical source namespace: never follow the live link.
        value=Path(os.path.normpath("/"+str(relative.parent/target).lstrip("/"))).relative_to("/")
        require(not any(value==p or p in value.parents for p in disposables),
                "retained symlink depends on an excluded disposition")
        # The archive stores the link text. A Codex operational target is
        # restored by provisioning and must never be followed or copied.
        return not _codex_visible(Path("/") / value, homes, preserved)
    vanished=0
    required={path(p).relative_to("/") for name in ("native_sqlite","raw_sqlite_archives",
              "mutable_files","swap") for p in spec[name]}
    required.update(path(p).relative_to("/") for p in selected_sqlite)
    required.update(Path(row["destination"]) for row in mappings if row["volume"]=="root")
    required.add(Path("etc/fstab"))

    def confirm_missing(rel, ancestors):
        for attempt in range(3):
            try:
                return confirm_once(rel, ancestors)
            except _AncestorGone:
                # Only a relative component lookup can race. Loss of the
                # absolute source root or a guard input is never churn.
                if attempt==2:
                    raise

    class _AncestorGone(FileNotFoundError):
        pass

    def confirm_once(rel, ancestors):
        """Re-walk the live namespace only. Never infer absence from a failed open."""
        nonlocal vanished
        check_inventory(guard)
        flags=os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY|os.O_CLOEXEC
        fd=os.open(source_root,flags)
        try:
            for depth,name in enumerate(rel.parts):
                require(os.path.samestat(os.fstat(fd),ancestors[depth]),"base source identity changed")
                try:
                    info=os.stat(name,dir_fd=fd,follow_symlinks=False)
                except FileNotFoundError:
                    missing=Path(*rel.parts[:depth+1])
                    require(not any(p==missing or missing in p.parents for p in required|native),
                            "required base source disappeared")
                    vanished+=1
                    require(vanished<=MAX_ITEMS,"base discovery churn limit exceeded")
                    return
                require(depth+1<len(rel.parts) and stat.S_ISDIR(info.st_mode),
                        "base source identity changed")
                try:
                    child=os.open(name,flags,dir_fd=fd)
                except FileNotFoundError as exc:
                    raise _AncestorGone(exc.errno,exc.strerror,exc.filename) from exc
                os.close(fd)
                fd=child
        finally:
            os.close(fd)
        raise Deferred("base source identity changed")

    def open_chain(src,relative,chain):
        flags=os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY|os.O_CLOEXEC
        fd=os.open(src,flags)
        try:
            require(os.path.samestat(os.fstat(fd),chain[0]),"base source identity changed")
            for depth,name in enumerate(relative.parts,1):
                child=os.open(name,flags,dir_fd=fd)
                os.close(fd)
                fd=child
                require(os.path.samestat(os.fstat(fd),chain[depth]),"base source identity changed")
            return fd
        except BaseException:
            os.close(fd)
            raise

    total=0
    links=set()
    possible_sidecars={}
    source_entries = 0
    family_bytes = 0
    specials = {}
    def scan_specials(src, guard=guard):
        nonlocal total, source_entries
        root_info=src.lstat()
        dev=root_info.st_dev
        exact={Path(p) for p in root_excluded if not p.endswith("/*")}
        contents={Path(p[:-2]) for p in root_excluded if p.endswith("/*")}
        last=0.0
        codex_links = 0
        # Stream directory entries instead of retaining every filename in a
        # wide directory. Keep only pending directories and the SQLite set.
        pending=[(src,(root_info,),False)]
        while pending:
            directory,chain,filter_codex=pending.pop()
            relative=directory.relative_to(src)
            if time.monotonic()-last>=5:
                check_inventory(guard)
                last=time.monotonic()
            require(time.monotonic()<deadline,"base capture deadline exceeded")
            try:
                fd=open_chain(src,relative,chain)
            except FileNotFoundError:
                if src!=source_root or directory==src:
                    raise
                confirm_missing(relative,chain[:-1])
                continue
            try:
                with os.scandir(fd) as entries:
                    for index,entry in enumerate(entries,1):
                        if index%256==0 and time.monotonic()-last>=5:
                            check_inventory(guard)
                            last=time.monotonic()
                        rel=relative/entry.name
                        if rel in exact:
                            continue
                        # Outside a Codex home, only its exact entry can start
                        # filtering. A retained subtree needs no further checks.
                        codex_entry = filter_codex or rel in home_paths
                        if codex_entry and not _codex_visible(Path("/") / rel, homes, preserved):
                            continue
                        item=directory/entry.name
                        try:
                            info=entry.stat(follow_symlinks=False)
                        except FileNotFoundError:
                            if src!=source_root:
                                raise
                            confirm_missing(rel,chain)
                            continue
                        if src == source_root:
                            source_entries += 1
                        if stat.S_ISDIR(info.st_mode):
                            if rel not in contents and info.st_dev==dev:
                                pending.append((item,chain+(info,),codex_entry and rel not in preserved_paths))
                            continue
                        if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
                            kind = ("socket" if stat.S_ISSOCK(info.st_mode) else
                                    "fifo" if stat.S_ISFIFO(info.st_mode) else "device")
                            if not archive_only or src != source_root:
                                raise Deferred("unclassified base " + kind)
                            if kind == "fifo":
                                if info.st_nlink != 1:
                                    kind = "linked-fifo"
                                elif re.fullmatch(r"\.lgd-nfy[0-9]+", rel.name):
                                    # lgpio creates these notification endpoints in its working directory.
                                    kind = "runtime-fifo"
                            require(len(specials) < MAX_ITEMS, "archive special object inventory exceeded")
                            specials[rel] = kind, info
                            continue
                        try:
                            if stat.S_ISLNK(info.st_mode) and verify_link(item,rel,fd):
                                codex_links += 1
                            database=stat.S_ISREG(info.st_mode) and rel not in archive and sqlite_header(item,info,fd)
                        except FileNotFoundError:
                            if src!=source_root:
                                raise
                            confirm_missing(rel,chain)
                            continue
                        if on_target and src==source_root and stat.S_ISREG(info.st_mode) and not database and rel not in native:
                            if info.st_nlink==1 or info.st_ino not in links:
                                total+=info.st_size
                                if info.st_nlink>1:
                                    links.add(info.st_ino)
                                if rel.name.endswith(sidecars):
                                    possible_sidecars[rel]=info.st_size
                        if database:
                            native.add(rel)
                            require(len(native)<=MAX_ITEMS,"native base SQLite count exceeds reviewed bound")
            finally:
                os.close(fd)
        return codex_links
    walk_started = time.monotonic()
    try:
        codex_links = scan_specials(source_root)
        counts = {kind: sum(row[0] == kind for row in specials.values())
                  for kind in ("socket", "fifo", "runtime-fifo", "device", "linked-fifo")}
        if counts["device"] or counts["linked-fifo"]:
            raise UnsupportedArchiveSpecials(counts)
        if homes:
            counts["codex-links"] = codex_links
        root_excluded.update(map(str, specials))
        for rel in native:
            root_excluded.add(str(rel))
            root_excluded.update(str(rel)+suffix for suffix in sidecars)
        total-=sum(n for p,n in possible_sidecars.items() if str(p) in root_excluded)
        check_inventory(guard)
    except Deferred as error:
        record_deadline(error, "walk", time.monotonic() - walk_started, 0)
        raise
    walk_seconds = time.monotonic() - walk_started
    family_started = time.monotonic()
    try:
        if archive_only:
            require(total <= spec["max_bytes"],
                    "base allocation below reviewed bound")
            for rel in native:
                src = source_root/rel
                info = src.lstat()
                require(stat.S_ISREG(info.st_mode) and sqlite_header(src, info),
                        "base SQLite inventory changed during copy")
                size = info.st_size
                for suffix in sidecars:
                    try:
                        member = Path(str(src)+suffix).lstat()
                    except FileNotFoundError:
                        continue
                    require(stat.S_ISREG(member.st_mode), "base SQLite inventory changed during copy")
                    size += member.st_size
                family_bytes += size
                require(size <= 512*1024**2 and shutil.disk_usage("/dev/shm").free >= size + 16*1024**2,
                        "native SQLite shadow exceeds RAM bound")
            check_inventory(guard)
    except Deferred as error:
        record_deadline(error, "families", walk_seconds, time.monotonic() - family_started)
        raise
    return native, total, vanished, scan_specials, sqlite_header, specials, dict(bytes=total + family_bytes, entries=source_entries), counts


def _same_special(source, relative, kind, original):
    item = source / relative
    require(item.parent.resolve(strict=True) == item.parent, "archive special parent changed")
    try:
        current = item.lstat()
    except FileNotFoundError:
        require(kind in ("socket", "runtime-fifo"), "archive fifo changed")
        return False
    require(os.path.samestat(original, current) and current.st_mode == original.st_mode
            and current.st_uid == original.st_uid and current.st_gid == original.st_gid,
            "archive special object changed")
    return True


def archive_manifest(spec, counts):
    result = dict(volatile_contents_excluded=ARCHIVE_VOLATILE,
                sockets_omitted=counts["socket"], fifos_recreated=counts["fifo"],
                runtime_fifos_omitted=counts["runtime-fifo"],
                runtime_ipc_excluded=spec["runtime_ipc"])
    if spec.get("codex_homes"):
        result["codex_runtime_roots_excluded"] = len(spec["codex_homes"])
        result["codex_links_with_omitted_targets"] = counts["codex-links"]
    return result


def _archive_generated_exclusions(source_root):
    # An activated archive can retain these generated files. Replace only
    # recognized bytes and keep the previous copy and its receipt intact.
    generated = {ARCHIVE_MANIFEST: ARCHIVE_MANIFEST_BYTES,
                 "etc/systemd/system/" + ARCHIVE_TARGET: ARCHIVE_UNIT}
    exclusions = set(ARCHIVE_STATE_EXCLUSIONS)
    for name, content in generated.items():
        original = source_root / name
        if os.path.lexists(original):
            info = original.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_size <= 65536
                    and original.resolve(strict=True) == original,
                    "unknown prior archive artifact")
            raw = original.read_bytes()
            if name == ARCHIVE_MANIFEST and raw != content:
                prior = json.loads(raw)
                require(type(prior) is dict and set(prior) - {
                    "codex_runtime_roots_excluded", "codex_links_with_omitted_targets"} == {
                    "volatile_contents_excluded", "sockets_omitted", "fifos_recreated",
                    "runtime_fifos_omitted", "runtime_ipc_excluded"}
                    and prior["volatile_contents_excluded"] == ARCHIVE_VOLATILE
                    and all(type(prior[k]) is int and 0 <= prior[k] <= MAX_ITEMS
                            for k in ("sockets_omitted", "fifos_recreated", "runtime_fifos_omitted"))
                    and type(prior.get("codex_links_with_omitted_targets", 0)) is int
                    and 0 <= prior.get("codex_links_with_omitted_targets", 0) <= 8_000_000
                    and type(prior.get("codex_runtime_roots_excluded", 0)) is int
                    and 0 <= prior.get("codex_runtime_roots_excluded", 0) <= 32
                    and type(prior["runtime_ipc_excluded"]) is list
                    and len(prior["runtime_ipc_excluded"]) <= MAX_ITEMS,
                    "unknown prior archive artifact")
                for entry in prior["runtime_ipc_excluded"]:
                    path(entry)
            else:
                require(raw == content, "unknown prior archive artifact")
            exclusions.add(name)
    return exclusions


def prepare_archive_source(spec, *, source_root, source_firmware, parent, exclusions, guard, deadline):
    """Run the real archive source discovery before entering writable custody."""
    validate(spec)
    source_root, source_firmware = Path(source_root), Path(source_firmware)
    for src in (source_root, source_firmware):
        require(src.is_absolute() and src.resolve(strict=True) == src and src.is_dir(),
                "canonical source filesystem required")
    archive_command(source_firmware / "cmdline.txt")
    tmp = source_root / "tmp"
    if os.path.lexists(tmp):
        require(stat.S_ISDIR(tmp.lstat().st_mode), "archive temporary directory is not a directory")
    for name in spec.get("codex_homes", ()):
        home = source_root / path(name).relative_to("/")
        if os.path.lexists(home):
            require(stat.S_ISDIR(home.lstat().st_mode) and home.resolve(strict=True) == home,
                    "Codex runtime root is not a canonical directory")
    omit, _, disposables = capture_filters(spec, source_root, parent, exclusions, (), ())
    omit.update(_archive_generated_exclusions(source_root))
    return _discover_base(spec, source_root, omit, disposables, (), (), guard, deadline, True, True), omit


def build(spec, *, root, firmware, source_root, source_firmware, exclusions, mappings,
          enrollment, source_identity, guard, deadline, capture_pin, selected_sqlite=(), runner=_rsync, on_target=False, progress=None,
          checkpoint=None, sync_root=None, capacity=None, archive_only=False, prepare_archive=None, source_plan=None):
    """Copy into private mounts or a reviewed legacy base, then verify.

    A fresh direct mount is empty. Explicit restarts admit only unchanged
    ext4 regular files after renewed custody and a sealed transfer interval.
    """
    validate(spec)
    if archive_only:
        require(on_target and not mappings and not selected_sqlite and checkpoint is None,
                "archive requires a fresh direct target")
        boot_command = archive_command(Path(source_firmware)/"cmdline.txt")
    root,firmware,source_root,source_firmware=map(Path,(root,firmware,source_root,source_firmware))
    parent=root.parent
    require(root==parent/"root" and firmware==parent/"firmware"
            and (parent.name=="assembly" if on_target else parent.name.startswith("base-once-"))
            and parent.parent.resolve(strict=True)==parent.parent,
            "private base pair required")
    used_bytes,used_inodes=(0,0) if on_target else partial_allocation(root,firmware,capture_pin)
    if on_target:
        _check(guard,deadline)
        if prepare_archive is None:
            require((checkpoint is not None and checkpoint.previous is not None or not any(root.iterdir()))
                    and not any(firmware.iterdir()),"nonempty direct mount")
        else:
            require(archive_only and callable(prepare_archive), "archive requires a fresh direct target")
    require(used_bytes<=spec["max_bytes"] and used_inodes<=spec["max_inodes"], "partial base exceeds capacity")
    for src in (source_root,source_firmware):
        require(src.is_absolute() and src.resolve(strict=True)==src and src.is_dir(),
                "canonical source filesystem required")
    root_excluded, firmware_excluded, disposables = capture_filters(
        spec, source_root, parent, exclusions, mappings, selected_sqlite)
    if archive_only:
        root_excluded.update(_archive_generated_exclusions(source_root))
    if source_plan is None:
        source_plan = _discover_base(spec, source_root, root_excluded, disposables, mappings,
                                     selected_sqlite, guard, deadline, on_target, archive_only), root_excluded
    else:
        require(archive_only, "archive source plan outside archive")
    (native, total, vanished, scan_specials, sqlite_header, specials, _, counts), root_excluded = source_plan
    sidecars = ("-wal", "-shm", "-journal")
    if prepare_archive is not None:
        for relative, (kind, original) in specials.items():
            _same_special(source_root, relative, kind, original)
        prepare_archive()
        _check(guard,deadline)
        require(not any(root.iterdir()) and not any(firmware.iterdir()), "nonempty direct mount")
    restarting = on_target and checkpoint is not None and checkpoint.previous is not None
    if restarting:
        used_bytes,used_inodes = retain_static(root,source_root,root_excluded,checkpoint.previous,guard,deadline)
        require(used_bytes<=spec["max_bytes"] and used_inodes<=spec["max_inodes"],"resume capacity exceeded")
        capacity((used_bytes,used_inodes))
    resumed=False if on_target else _make_pair(root,firmware,capture_pin)
    fs=os.statvfs(root if on_target else parent)
    require(fs.f_bavail*fs.f_frsize>=spec["max_bytes"]-used_bytes and fs.f_favail>=spec["max_inodes"]-used_inodes,
            "base allocation below reviewed bound")
    def copy(src,dst,omits,fat):
        filters=[]
        for p in sorted(omits):
            filters.append("--exclude="+(exact_pattern(p[:-2])+"/***" if p.endswith("/*") else exact_pattern(p)))
        if not fat:
            filters.extend(_codex_transfer_filters(spec))
        opts=["-rt" if fat else "-aHAXxS","--numeric-ids","--open-noatime","--no-devices","--no-specials",*filters]
        if on_target:
            if restarting and not fat:
                opts.extend(("--modify-window=-1","--delete-before","--delete-excluded"))
            if fat:
                opts[0] = "-rx"
            if progress is not None:
                progress.phase("firmware" if fat else "copy", None if fat else total or None)
                if not fat:
                    guard.transfer = progress.advance
                    opts.append("--out-format=%i %l %b")
            _check(guard, deadline)
            code, _ = runner([*opts, str(src)+"/", str(dst)+"/"], guard, deadline)
            if code != 0:
                # Exit 24 formerly depended on a clean checksum convergence pass.
                raise TransferFailure(code, verifying=False)
            _check(guard, deadline)
            return
        for retry in range(spec["retries"]):
            _check(guard,deadline)
            code,_=runner([*opts,"--delete",*(["--checksum"] if retry or resumed else []),str(src)+"/",str(dst)+"/"],guard,deadline)
            if code not in (0,24):
                raise TransferFailure(code, verifying=False)
            code,changes=runner([*opts,"--dry-run","--checksum","--delete","--itemize-changes","--out-format=%i",
                                 str(src)+"/",str(dst)+"/"],guard,deadline)
            if code==0 and changes==0:
                return
        if code:
            raise TransferFailure(code, verifying=True)
        raise Deferred("base source did not stabilize within reviewed retry bound")
    phase_started = time.monotonic()
    copy(source_root,root,root_excluded,False)
    root_copy_ms = int((time.monotonic() - phase_started) * 1000)
    if on_target and checkpoint is not None:
        sync_root(root)
        _check(guard,deadline)
        checkpoint.save("root")
    if on_target and progress is not None:
        progress.phase("classify")
    # Reconcile the actual static payload: a new database introduced after
    # discovery must not slip through as an ordinary flat copy.
    phase_started = time.monotonic()
    known=set(native)
    codex_links = scan_specials(root, guard)
    added=native-known
    if added:
        for rel in added:
            live=source_root/rel
            try:
                info=live.lstat()
                require(stat.S_ISREG(info.st_mode) and sqlite_header(live,info),
                        "base SQLite inventory changed during copy")
            except FileNotFoundError as exc:
                if exc.filename!=str(live):
                    raise
                # Never retain the flat copy. The independent native capture
                # will either verify this resource or record its omission.
                _check(guard,deadline)
            for suffix in ("",*sidecars):
                _remove_partial_file(root,Path(str(root/rel)+suffix))
                root_excluded.add(str(rel)+suffix)
        # All new families have been removed from the destination and
        # scheduled for native capture. Never replay the whole live tree.
        if not on_target:
            copy(source_root,root,root_excluded,False)
        known=set(native)
        codex_links = scan_specials(root, guard)
        require(native==known,"base SQLite inventory did not stabilize")
    classify_ms = int((time.monotonic() - phase_started) * 1000)
    if "codex-links" in counts:
        counts["codex-links"] = codex_links
    if archive_only:
        firmware_excluded.add("cmdline.txt")
    phase_started = time.monotonic()
    copy(source_firmware,firmware,firmware_excluded,True)
    firmware_copy_ms = int((time.monotonic() - phase_started) * 1000)
    if on_target and checkpoint is not None:
        checkpoint.save("firmware")
    for rel in RUNTIME_DIRS:
        target=root/rel
        if rel in root_excluded:continue
        if not os.path.lexists(target):
            target.mkdir(parents=True,mode=0o700)
            original=source_root/rel
            if original.is_dir() and not original.is_symlink():
                info=original.lstat()
                os.chown(target,info.st_uid,info.st_gid)
                shutil.copystat(original,target,follow_symlinks=False)
        require(target.is_dir() and target.resolve(strict=True)==target, "invalid base mountpoint")
    # Capture the approved mutable set as a coherent small set. No generic
    # omission of changed paths: a concurrent modification fails this attempt.
    mutable=[source_root/path(p).relative_to("/") for p in spec["mutable_files"]]
    prior={}
    errors=[]
    def missing_input(exc,p):
        if exc.filename!=str(p):
            raise exc
        _check(guard,deadline)
        errors.append({"resource":str(p.relative_to(source_root)),"reason":"source-unavailable","errno":2})
    for p in mutable:
        try:
            prior[p]=_stamp(p)
        except FileNotFoundError as exc:
            missing_input(exc,p)
    for p in list(prior):
        dst=root/p.relative_to(source_root)
        if resumed:_remove_partial_file(root,dst)
        guarding=False
        def checked():
            nonlocal guarding
            guarding=True
            _check(guard,deadline)
            guarding=False
            return True
        try:
            _copy_file(p,dst,checked,deadline)
        except FileNotFoundError as exc:
            if guarding or exc.filename!=str(p) or exc.__context__ is not None:
                raise
            if os.path.lexists(dst):
                _remove_partial_file(root,dst)
            missing_input(exc,p)
            del prior[p]
    for p,s in prior.items():
        try:
            require(_stamp(p)==s, "mutable base set changed")
        except FileNotFoundError as exc:
            missing_input(exc,p)
    if on_target and progress is not None:
        progress.phase("database")
    record=[]
    phase_started = time.monotonic()
    _independent_databases(root,source_root,native,guard,deadline,resumed,record,archive_only=archive_only)
    phase_ms = dict(root_copy=root_copy_ms, destination_classify=classify_ms,
                    firmware_copy=firmware_copy_ms,
                    database_capture=int((time.monotonic()-phase_started)*1000))
    if archive_only:
        for relative, (kind, original) in sorted(specials.items()):
            _check(guard, deadline)
            if not _same_special(source_root, relative, kind, original) or kind in ("socket", "runtime-fifo"):
                continue
            target = root / relative
            require(target.parent.resolve(strict=True) == target.parent, "archive special parent changed")
            os.mkfifo(target, stat.S_IMODE(original.st_mode))
            os.chown(target, original.st_uid, original.st_gid, follow_symlinks=False)
            shutil.copystat(source_root / relative, target, follow_symlinks=False)
            require(stat.S_ISFIFO(target.lstat().st_mode), "archive fifo changed")
        _check(guard, deadline)
        require(not os.path.lexists(firmware/"cmdline.txt")
                and boot_command == archive_command(source_firmware/"cmdline.txt"),
                "archive command changed")
        if not errors and not any(r["status"] == "omitted" for r in record):
            verify_package_closure(source_root, root, [*exclusions, *spec.get("codex_homes", ())], guard, deadline)
            unit = root/"etc/systemd/system"/ARCHIVE_TARGET
            for directory in ("etc/systemd/system", "run/systemd/system", "usr/lib/systemd/system",
                              "usr/local/lib/systemd/system"):
                for suffix in ("", ".wants", ".requires", ".d", ".upholds"):
                    require(not os.path.lexists(root/directory/(ARCHIVE_TARGET + suffix)),
                            "archive target already defined")
            require((firmware/"config.txt").read_bytes() == (source_firmware/"config.txt").read_bytes(),
                    "archive command changed")
            _archive_write(unit, ARCHIVE_UNIT)
            manifest = root / ARCHIVE_MANIFEST
            manifest.parent.mkdir(mode=0o755, exist_ok=True)
            _archive_write(manifest, (json.dumps(archive_manifest(spec, counts), sort_keys=True) + "\n").encode())
            for name in ("gway-box-backup.timer", "gway-001-recovery-backup.timer"):
                timer = unit.parent / name
                if timer.is_symlink() and os.readlink(timer) == "/dev/null":
                    continue
                if os.path.lexists(timer):
                    previous = timer.with_name(name + ".saved")
                    require((timer.is_symlink() or stat.S_ISREG(timer.lstat().st_mode))
                            and not os.path.lexists(previous), "unsafe archive publication")
                    timer.rename(previous)
                timer.symlink_to("/dev/null")
                require(os.readlink(timer) == "/dev/null", "archive unit changed")
            if sync_root is not None:
                sync_root(root)
            _check(guard, deadline)
            require(unit.read_bytes() == ARCHIVE_UNIT, "archive unit changed")
        else:
            return dict(status="partial", mutable_errors=errors, vanished_entries=vanished,
                        databases=record, media_written=True, restore_verified=False, phase_ms=phase_ms)
    _rewrite_boot(root,firmware,enrollment,source_identity, archive_line=boot_command if archive_only else None)
    verify_ipc(spec,source_root)
    _check(guard,deadline)
    if errors or any(row["status"]=="omitted" for row in record):
        return {"status":"partial","mutable_errors":errors,"vanished_entries":vanished,"databases":record,"media_written":on_target,"restore_verified":False}
    return {"status":"base-generated","vanished_entries":vanished,"resumed":resumed,"source_untouched":True,"media_written":on_target,
            **({"archive_specials":archive_manifest(spec, counts), "phase_ms":phase_ms} if archive_only else {})}
