"""Generate one private recovery base inside the admitted backup transaction.

The persistent contract declares policy, not a predicted manifest. The actual
base is sealed by the coordinator before selected-resource capture and handed
to assembly without a second payload copy. No block device operations here.
"""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time

MAX_ITEMS = 4096
RUNTIME_DIRS = ("dev", "proc", "sys", "run", "boot/firmware",
                "var/lib/gway-box/staging")


class Deferred(ValueError):
    pass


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
    require(type(spec) is dict and set(spec) == {
        "schema_version", "strategy", "native_sqlite", "mutable_files",
        "runtime_ipc", "swap", "retries", "max_bytes", "max_inodes"},
        "exact base capture policy required")
    require(type(spec["schema_version"]) is int and spec["schema_version"] == 1
            and spec["strategy"] == "local-system-v1", "unsupported base capture strategy")
    for name in ("native_sqlite", "mutable_files", "runtime_ipc", "swap"):
        rows = spec[name]
        require(type(rows) is list and len(rows) <= MAX_ITEMS
                and all(type(p) is str for p in rows) and len(rows) == len(set(rows)),
                "invalid base capture resource list")
        for row in rows:
            path(row)
    rows = [path(p) for name in ("native_sqlite", "mutable_files", "runtime_ipc", "swap") for p in spec[name]]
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


def _check(guard, deadline):
    require(time.monotonic() < deadline, "base capture deadline exceeded")
    require(guard() is True, "base capture custody unavailable")


def _rsync(args, guard, deadline):
    # Keep subprocess in the normal bounded execution lifecycle; never detach.
    # The verification output is captured to a bounded local temporary file,
    # never reported verbatim (source names can be private).
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        with subprocess.Popen(["/usr/bin/rsync", *args], stdin=subprocess.DEVNULL,
                              stdout=out, stderr=err,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as proc:
            try:
                while proc.poll() is None:
                    _check(guard, deadline)
                    time.sleep(.2)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait()
            code = proc.returncode
        size = out.tell()
        require(size <= 16 * 1024 * 1024, "base verification output bound exceeded")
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


def _sqlite(src, dst, guard, deadline):
    # Capture the DB and its sidecars as a stable local set in RAM; SQLite
    # recovery never opens live source databases or creates source auxiliaries.
    def family():
        return [p for p in [src, *(Path(str(src)+s) for s in ("-wal", "-shm", "-journal"))]
                if os.path.lexists(p)]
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
        with closing(sqlite3.connect(shadow/src.name)) as inp, closing(sqlite3.connect(dst)) as out:
            inp.execute("PRAGMA trusted_schema=OFF")
            inp.set_progress_handler(lambda: int(time.monotonic() >= deadline), 10000)
            out.set_progress_handler(lambda: int(time.monotonic() >= deadline), 10000)
            require(inp.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",),
                    "native SQLite source integrity failed")
            inp.backup(out, pages=128, progress=lambda *_: _check(guard, deadline), sleep=.05)
            require(out.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
                    and out.execute("PRAGMA integrity_check(1)").fetchone() == ("ok",),
                    "native SQLite restored integrity failed")
            out.commit()
        require(family() == files and all(_stamp(p) == s for p,s in before.items()),
                "native SQLite source changed during capture")
    require(not any(os.path.lexists(str(dst)+s) for s in ("-wal","-shm","-journal")),
            "native SQLite restored sidecar remains")
    os.chown(dst,before[src][3],before[src][4])
    shutil.copystat(src,dst,follow_symlinks=False)


def _rewrite_boot(root, firmware, enrollment, source_identity):
    # Only the two source mount references and the single root= token change.
    boot, ext = enrollment["partitions"]
    fstab = root/"etc/fstab"
    cmdline = firmware/"cmdline.txt"
    for p in (fstab,cmdline):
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
    command = cmdline.read_text()
    tokens = command.split()
    roots = [t for t in tokens if t.startswith("root=")]
    require(len(command.splitlines()) == 1 and len(roots) == 1 and roots[0] in {
        "root=UUID="+source_identity["root_uuid"], "root=PARTUUID="+source_identity["root_partuuid"]},
        "source firmware root reference differs")
    fstab.write_text("".join(lines))
    cmdline.write_text(re.sub(r"(?<!\S)root=\S+", "root=PARTUUID="+ext["partuuid"], command, count=1))


def build(spec, *, root, firmware, source_root, source_firmware, exclusions, mappings,
          enrollment, source_identity, guard, deadline, runner=_rsync):
    """Build privately during one admitted run; return only after stable copy.

    Existing private partial trees are never accepted automatically. No
    unreviewed broad exclusions, media access or production files are written.
    """
    validate(spec)
    root,firmware,source_root,source_firmware=map(Path,(root,firmware,source_root,source_firmware))
    parent=root.parent
    require(root==parent/"root" and firmware==parent/"firmware"
            and parent.name.startswith("base-once-") and parent.parent.resolve(strict=True)==parent.parent
            and not os.path.lexists(parent), "new private base pair required")
    require(not os.path.lexists(root) and not os.path.lexists(firmware), "base already exists")
    for src in (source_root,source_firmware):
        require(src.is_absolute() and src.resolve(strict=True)==src and src.is_dir(),
                "canonical source filesystem required")
    root_excluded={str(Path(p).relative_to("/")) for p in exclusions}
    firmware_excluded=set()
    # Overlay destinations are known from the authenticated assembly mapping.
    for row in mappings:
        relative=Path(row["destination"])
        require(not relative.is_absolute() and relative!=Path(".") and ".." not in relative.parts,
                "unsafe base overlay")
        (root_excluded if row["volume"]=="root" else firmware_excluded).add(str(relative))
    typed=[path(p).relative_to("/") for name in ("native_sqlite","mutable_files","runtime_ipc","swap") for p in spec[name]]
    require(not any(t==Path(e) or Path(e) in t.parents or t in Path(e).parents
                    for t in typed for e in root_excluded), "typed base resource overlaps reviewed exclusion/overlay")
    root_excluded.update(str(path(p).relative_to("/")) for name in ("native_sqlite","mutable_files","runtime_ipc","swap")
                         for p in spec[name])
    for p in spec["native_sqlite"]:
        root_excluded.update(str(path(p+s).relative_to("/")) for s in ("-wal","-shm","-journal"))
    # Keep ordinary directories as mount points; omit only their contents.
    for p in RUNTIME_DIRS:
        if p not in ("boot/firmware",):
            root_excluded.add(p+"/*")
    root_excluded.update(("boot/firmware/*","lost+found", "var/lib/gway-box/recovery", "var/lib/gway-box/recovery-state"))
    # Exclude the private output and staging tree even on a nonstandard path.
    if source_root in parent.parents:
        root_excluded.add(str(parent.relative_to(source_root)))
    for p in spec["runtime_ipc"]:
        item=source_root/path(p).relative_to("/")
        if os.path.lexists(item):
            s=item.lstat()
            require(stat.S_ISSOCK(s.st_mode) or stat.S_ISFIFO(s.st_mode), "runtime IPC became durable file")
    for p in spec["swap"]:
        item=source_root/path(p).relative_to("/")
        require(item.is_file() and not item.is_symlink() and item.stat().st_size>0,
                "reviewed swap file differs")
    def scan_specials(src):
        dev=src.stat().st_dev
        exact={Path(p) for p in root_excluded if not p.endswith("/*")}
        contents={Path(p[:-2]) for p in root_excluded if p.endswith("/*")}
        last=0.0
        def error(exc):raise Deferred("source traversal unavailable") from exc
        for directory,dirs,files in os.walk(src,topdown=True,followlinks=False,onerror=error):
            require(time.monotonic()<deadline,"base capture deadline exceeded")
            if time.monotonic()-last>=5:
                _check(guard,deadline)
                last=time.monotonic()
            relative=Path(directory).relative_to(src)
            dirs[:]=[name for name in dirs if relative/name not in exact
                     and relative/name not in contents and (Path(directory)/name).lstat().st_dev==dev]
            for name in files:
                rel=relative/name
                if rel in exact:continue
                info=(Path(directory)/name).lstat()
                require(stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode),
                        "unclassified special object in base capture")
    scan_specials(source_root)
    _check(guard, deadline)
    parent.mkdir(mode=0o700)
    root.mkdir(mode=0o700)
    firmware.mkdir(mode=0o700)
    fs=os.statvfs(parent)
    require(fs.f_bavail*fs.f_frsize>=spec["max_bytes"] and fs.f_favail>=spec["max_inodes"],
            "base allocation below reviewed bound")
    def copy(src,dst,omits,fat):
        filters=[]
        for p in sorted(omits):
            filters.append("--exclude="+(exact_pattern(p[:-2])+"/***" if p.endswith("/*") else exact_pattern(p)))
        opts=["-rt" if fat else "-aHAXxS","--numeric-ids","--open-noatime","--no-devices","--no-specials",*filters]
        for _ in range(spec["retries"]):
            _check(guard,deadline)
            code,_=runner([*opts,"--delete",str(src)+"/",str(dst)+"/"],guard,deadline)
            require(code in (0,24), "base copy failed")
            code,changes=runner([*opts,"--dry-run","--checksum","--delete","--itemize-changes",
                                 str(src)+"/",str(dst)+"/"],guard,deadline)
            if code==0 and changes==0:
                return
        raise Deferred("base source did not stabilize within reviewed retry bound")
    copy(source_root,root,root_excluded,False)
    copy(source_firmware,firmware,firmware_excluded,True)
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
    prior={p:_stamp(p) for p in mutable}
    for p in mutable:
        _copy_file(p,root/p.relative_to(source_root),guard,deadline)
    require(all(_stamp(p)==s for p,s in prior.items()), "mutable base set changed")
    for p in spec["native_sqlite"]:
        rel=path(p).relative_to("/")
        _sqlite(source_root/rel,root/rel,guard,deadline)
    _rewrite_boot(root,firmware,enrollment,source_identity)
    _check(guard,deadline)
    return {"status":"base-generated","source_untouched":True,"media_written":False}
