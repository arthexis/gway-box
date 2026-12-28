"""Write and verify an assembled two-filesystem recovery candidate.

The caller supplies an independently reviewed, fully assembled private root
and firmware tree and holds the existing media owner boundary. Rotation
retains an independent prior. Single-reader mode requires an exact target
digest, explicit risk acceptance and live media custody. No format or mount.
"""
import ctypes
import hashlib
import importlib.util
import os
from pathlib import Path
import re
import stat
import subprocess
import time

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

supervisor = load("recovery-supervisor")
media = load("recovery-media")
SHA = re.compile(r"[0-9a-f]{64}\Z")
REQUEST = re.compile(r"[0-9a-f]{32}\Z")
DEVNO = re.compile(r"[0-9]+:[0-9]+\Z")
MAX_ENTRIES = 2_000_000  # Bounded full-system recovery (001 exceeds one million entries).
MAX_BYTES = 2**41
CHUNK = 1024 * 1024
BINDINGS = ("request_id", "policy_sha256", "selection_sha256", "execution_sha256",
            "enrollment_sha256", "prior_generation_sha256", "assembly_sha256")
HELD = ("owner_media_scope_held", "complete_admission_verified", "prior_generation_independent",
        "all_namespace_mounts_holders_swap_clear", "board_power_health_clear",
        "target_health_verified", "assembled_owner_restore_verified", "source_staging_immutable", "isolated_mount_namespace_held")


class Deferred(ValueError):
    pass


def _sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise ValueError("exact private SHA-256 required")
    return value


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_nlink)


def _syncfs(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.syncfs(fd) != 0:
            raise OSError(ctypes.get_errno(), "candidate filesystem sync failed")
    finally:
        os.close(fd)


def _tree_root(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise Deferred("canonical tree path required")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise Deferred("tree root unavailable")
    return path, info


def _xattrs(path):
    # POSIX ACLs and file capabilities are included in Linux xattrs.
    names = sorted(os.listxattr(path, follow_symlinks=False))
    if len(names) > 256:
        raise Deferred("resource metadata bound exceeded")
    result = []
    for name in names:
        value = os.getxattr(path, name, follow_symlinks=False)
        if len(value) > 65536:
            raise Deferred("resource metadata bound exceeded")
        result.append((name, hashlib.sha256(value).hexdigest()))
    return result


def _file_hash(path, before, deadline, progress=None):
    h, count = hashlib.sha256(), 0
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if _stamp(os.fstat(stream.fileno())) != _stamp(before):
            raise Deferred("tree file changed")
        while True:
            supervisor.remaining(deadline)
            block = stream.read(CHUNK)
            if not block:
                break
            count += len(block)
            if count > before.st_size:
                raise Deferred("tree file changed")
            h.update(block)
            if progress:
                progress.advance(len(block))
        if count != before.st_size or _stamp(os.fstat(stream.fileno())) != _stamp(before):
            raise Deferred("tree file changed")
    return h.hexdigest()


def manifest(path, *, firmware, deadline, allow_empty_lost_found=False, progress=None):
    return _manifest(path, firmware=firmware, deadline=deadline,
                     allow_empty_lost_found=allow_empty_lost_found, delegated=(), progress=progress)


def worktree_manifest(path, *, deadline):
    if Path(path).name != "kindle-postbox":
        raise Deferred("unexpected delegated worktree")
    return _manifest(path, firmware=False, deadline=deadline,
                     allow_empty_lost_found=False, delegated=("state", "devices"))


def _manifest(path, *, firmware, deadline, allow_empty_lost_found, delegated, progress=None, direct_paths=(), replacement=False, metadata_only=False):
    """Hash actual payloads incrementally, including root metadata and links.

    FAT has no Unix xattrs/ACLs/ownership. Compare exact paths/types/contents,
    not invented Unix metadata; reject symlinks and case-fold collisions.
    The ext4 root tree must exclude live mounts, device nodes, sockets, FIFOs,
    and links outside the assembled tree's hardlink set.
    """
    path, start = _tree_root(path)
    h = hashlib.sha256()
    count, size = 0, 0
    links = {}
    names = set()
    def emit(row):
        h.update(supervisor.canonical_json(row))
    def walk(node, relative, depth):
        nonlocal count, size
        if progress and count % 256 == 0:
            progress.advance(0)
        supervisor.remaining(deadline)
        if depth > 128:
            raise Deferred("tree depth exceeded")
        before = node.lstat()
        if before.st_dev != start.st_dev:
            raise Deferred("candidate tree crosses filesystem")
        count += 1
        if count > MAX_ENTRIES:
            raise Deferred("candidate entry bound exceeded")
        if firmware:
            name = relative.casefold()
            if name in names or any(ord(ch) < 32 or ch in '<>:"|?*\\' for ch in relative):
                raise Deferred("ambiguous FAT pathname")
            names.add(name)
        row = {"path": relative}
        if not firmware:
            row.update(mode=stat.S_IMODE(before.st_mode), uid=before.st_uid, gid=before.st_gid,
                       mtime_ns=before.st_mtime_ns, xattrs=_xattrs(node))
        if stat.S_ISDIR(before.st_mode):
            row.update(kind="directory")
            emit(row)
            for child in sorted(node.iterdir(), key=lambda p: os.fsencode(p.name)):
                if relative == "." and child.name in delegated:
                    if not stat.S_ISDIR(child.lstat().st_mode):
                        raise Deferred("delegated directory replaced")
                    continue
                if allow_empty_lost_found and relative == "." and child.name == "lost+found":
                    lost = child.lstat()
                    if not stat.S_ISDIR(lost.st_mode) or lost.st_dev != start.st_dev or any(child.iterdir()):
                        raise Deferred("unexpected lost+found content")
                    continue
                name = child.name if relative == "." else relative+"/"+child.name
                if name not in direct_paths:
                    walk(child, name, depth+1)
        elif stat.S_ISREG(before.st_mode):
            size += before.st_size
            if size > MAX_BYTES:
                raise Deferred("candidate byte bound exceeded")
            row.update(kind="file", bytes=before.st_size)
            if not metadata_only:
                row["sha256"] = _file_hash(node, before, deadline, progress)
            if before.st_nlink > 1:
                if firmware:
                    raise Deferred("FAT hardlinks unsupported")
                key = (before.st_dev, before.st_ino)
                link = links.setdefault(key, [relative, before.st_nlink, 0])
                if link[1] != before.st_nlink:
                    raise Deferred("changed hardlink set")
                link[2] += 1
                row["hardlink_first"] = link[0]
            emit(row)
        elif stat.S_ISLNK(before.st_mode) and not firmware:
            row.update(kind="symlink", target=os.readlink(node))
            emit(row)
        elif replacement and not firmware and (stat.S_ISFIFO(before.st_mode) or
                stat.S_ISSOCK(before.st_mode) or stat.S_ISCHR(before.st_mode) or stat.S_ISBLK(before.st_mode)):
            # An obsolete, explicitly authorized target may contain historical
            # special inodes. Bind their metadata without ever opening them.
            # This exception is NOT available to a newly assembled candidate.
            row.update(kind="replacement-special", file_type=stat.S_IFMT(before.st_mode))
            if stat.S_ISCHR(before.st_mode) or stat.S_ISBLK(before.st_mode):
                row["device"] = [os.major(before.st_rdev), os.minor(before.st_rdev)]
            if before.st_nlink > 1:
                key = (before.st_dev, before.st_ino)
                link = links.setdefault(key, [relative, before.st_nlink, 0])
                if link[1] != before.st_nlink:
                    raise Deferred("changed replacement hardlink set")
                link[2] += 1
                row["hardlink_first"] = link[0]
            emit(row)
        else:
            raise Deferred("unsupported staged filesystem object")
        if _stamp(node.lstat()) != _stamp(before):
            raise Deferred("candidate tree changed during verification")
    walk(path, ".", 0)
    if any(expected != seen for _, expected, seen in links.values()):
        raise Deferred("hardlink set extends outside assembled tree")
    key = "metadata_sha256" if metadata_only else "sha256"
    return {key: h.hexdigest(), "entries": count, "bytes": size}


def mounted_base(root, firmware, deadline):
    """One structural pass for safety and capacity, no ordinary payload reads."""
    return {name: _manifest(path, firmware=name=="firmware", deadline=deadline,
                            allow_empty_lost_found=False, delegated=(), metadata_only=True)
            for name, path in (("root",root), ("firmware",firmware))}


def check_projection(projection, root, firmware, enrollment, pin):
    """Bind the already measured projection to the held directories."""
    if (not isinstance(projection, dict) or projection.get("kind") != "mounted-projection-v1"
            or supervisor.digest(supervisor.canonical_json(projection)) != pin
            or projection["enrollment_sha256"] != media.digest(media.normalize_enrollment(enrollment))):
        raise Deferred("mounted projection changed")
    for name, path in (("root",root), ("firmware",firmware)):
        info = path.lstat()
        part = projection[name]
        if ([info.st_dev, info.st_ino] != part["binding"] or not stat.S_ISDIR(info.st_mode)
                or not 0 < part["entries"] <= MAX_ENTRIES or not 0 <= part["bytes"] <= MAX_BYTES):
            raise Deferred("mounted projection binding or capacity changed")
    boot_references(root, firmware, enrollment)
    return projection


def _boot_file(root, relative, limit=65536):
    path = root / relative
    if path.resolve(strict=True) != path:
        raise Deferred("boot reference must be a regular file")
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > limit:
        raise Deferred("boot reference unavailable")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(limit + 1)
        if _stamp(os.fstat(stream.fileno())) != _stamp(st) or len(raw) > limit:
            raise Deferred("boot reference changed")
    return raw


def boot_references(root, firmware, enrollment):
    """Require exact target boot/root references, not /dev/sdX or source IDs."""
    target = media.normalize_enrollment(enrollment)
    fat, ext = target["partitions"]
    cmdline = _boot_file(firmware, "cmdline.txt").decode("ascii")
    if len(cmdline.splitlines()) != 1 or "\x00" in cmdline:
        raise Deferred("ambiguous firmware command line")
    roots = [token for token in cmdline.split() if token.startswith("root=")]
    if roots != ["root=PARTUUID=" + ext["partuuid"]]:
        raise Deferred("firmware root reference does not identify enrolled root")
    entries = {}
    for line in _boot_file(root, "etc/fstab").decode("utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) != 6 or fields[1] in entries:
            raise Deferred("invalid or ambiguous fstab")
        entries[fields[1]] = fields
    for mount, part, fs in (("/", ext, "ext4"), ("/boot/firmware", fat, "vfat")):
        row = entries.get(mount)
        if (not row or row[0] != "PARTUUID=" + part["partuuid"] or row[2] != fs
                or set(row[3].split(",")) & {"bind", "rbind", "noauto"}):
            raise Deferred("fstab does not identify the enrolled boot/root partitions")
    if not _boot_file(firmware, "config.txt").strip():
        raise Deferred("firmware config missing")
    # Raspberry Pi ARM64 requires a kernel payload. A file is not a boot test.
    kernel = firmware / "kernel8.img"
    info = kernel.lstat()
    if not stat.S_ISREG(info.st_mode) or not info.st_size:
        raise Deferred("ARM64 kernel payload unavailable")
    init = root / "usr/lib/systemd/systemd"
    if init.resolve(strict=True) != init:
        raise Deferred("assembled ARM64 init unavailable")
    data = _boot_file(root, "usr/lib/systemd/systemd", limit=32*1024*1024)
    if (len(data) < 20 or data[:6] != b"\x7fELF\x02\x01" or int.from_bytes(data[18:20], "little") != 183
            or not init.lstat().st_mode & 0o111):
        raise Deferred("assembled ARM64 init unavailable")
    return {"boot_reference_verified": True, "boot_tested": False}


def _mount_unescape(value):
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)


def _mounts():
    with open("/proc/self/mountinfo", "rt", encoding="utf-8", errors="strict") as stream:
        rows = stream.read(2*1024*1024+1)
    if len(rows) > 2*1024*1024:
        raise Deferred("mount namespace observation too large")
    result = []
    for line in rows.splitlines():
        left, sep, right = line.partition(" - ")
        a, b = left.split(), right.split()
        if not sep or len(a) < 6 or len(b) < 3 or not DEVNO.fullmatch(a[2]):
            raise Deferred("invalid mount namespace observation")
        result.append({"devno": a[2], "root": _mount_unescape(a[3]),
                       "mount": _mount_unescape(a[4]), "options": a[5].split(","),
                       "fstype": b[0], "superoptions": b[2].split(",")})
    return result


def _target_mount(path, expected, kind, rows):
    path, info = _tree_root(path)
    devno = f"{os.major(info.st_dev)}:{os.minor(info.st_dev)}"
    hits = [row for row in rows if row["mount"] == str(path)]
    if (devno != expected or len(hits) != 1 or hits[0]["devno"] != expected
            or hits[0]["fstype"] != kind or hits[0]["root"] != "/"
            or "rw" not in hits[0]["options"] or "rw" not in hits[0]["superoptions"]
            or any(path in Path(row["mount"]).parents for row in rows)
            or sum(row["devno"] == expected for row in rows) != 1):
        raise Deferred("target is not the exact isolated mounted partition")
    return (info.st_dev, info.st_ino)


def _capacity(path, expected, reserve, reserve_inodes, *, firmware):
    fs = os.statvfs(path)
    # Account for allocation rounding pessimistically for every entry.
    if fs.f_frsize <= 0:
        raise Deferred("target filesystem capacity unknown")
    needed = expected["bytes"] + expected["entries"] * fs.f_frsize
    if fs.f_bavail * fs.f_frsize < needed + reserve:
        raise Deferred("target filesystem capacity insufficient")
    if not firmware and fs.f_favail < expected["entries"] + reserve_inodes:
        raise Deferred("target filesystem inode capacity insufficient")


def _empty(path, *, firmware):
    for child in path.iterdir():
        if (not firmware and child.name == "lost+found" and not child.is_symlink()
                and child.is_dir() and child.lstat().st_dev == path.lstat().st_dev
                and not any(child.iterdir())):
            continue
        raise Deferred("target is not empty; no implicit removal of a prior generation")


def _restore_mtimes(src_fd, dst_fd, deadline):
    """Preserve exact nanosecond mtime where rsync/filesystem granularity differs.

    Walk both pinned directory descriptors, never follow a staged symlink
    or traverse a different mount. Other metadata must still compare exactly.
    """
    src_dev, dst_dev = os.fstat(src_fd).st_dev, os.fstat(dst_fd).st_dev
    def walk(source, target, depth):
        supervisor.remaining(deadline)
        if depth > 128:
            raise Deferred("timestamp replay depth exceeded")
        before, dest = os.fstat(source), os.fstat(target)
        if before.st_dev != src_dev or dest.st_dev != dst_dev:
            raise Deferred("timestamp replay crossed filesystem")
        for name in os.listdir(source):
            supervisor.remaining(deadline)
            original = os.stat(name, dir_fd=source, follow_symlinks=False)
            copied = os.stat(name, dir_fd=target, follow_symlinks=False)
            if (original.st_dev != src_dev or copied.st_dev != dst_dev
                    or stat.S_IFMT(original.st_mode) != stat.S_IFMT(copied.st_mode)):
                raise Deferred("timestamp replay type or binding mismatch")
            if stat.S_ISDIR(original.st_mode):
                sfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=source)
                try:
                    dfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=target)
                    try:
                        walk(sfd, dfd, depth+1)
                    finally:
                        os.close(dfd)
                finally:
                    os.close(sfd)
            elif stat.S_ISREG(original.st_mode) or stat.S_ISLNK(original.st_mode):
                if original.st_mtime_ns != copied.st_mtime_ns:
                    # dir_fd + nofollow preserve the link's own timestamp.
                    os.utime(name, ns=(copied.st_atime_ns, original.st_mtime_ns),
                             dir_fd=target, follow_symlinks=False)
            else:
                raise Deferred("unsupported timestamp replay entry")
        if before.st_mtime_ns != os.fstat(target).st_mtime_ns:
            os.utime(target, ns=(dest.st_atime_ns, before.st_mtime_ns))
    walk(src_fd,dst_fd,0)


def _copy(source, target, firmware, remaining, source_binding, target_binding, *, incremental=False):
    args = (["--recursive", "--checksum", "--one-file-system"] if firmware else
            ["--archive", "--hard-links", "--acls", "--xattrs", "--numeric-ids",
             "--one-file-system", "--no-devices", "--no-specials", "--modify-window=-1"])
    if incremental:
        args += ["--checksum", "--delete-before"]
        if not firmware:
            args += ["--exclude=/lost+found/"]
    # Never use --inplace. A failed transfer cannot publish success.
    descriptors = []
    deadline = time.monotonic() + remaining
    try:
        for path, binding in ((source, source_binding), (target, target_binding)):
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            descriptors.append(fd)
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) != binding:
                raise Deferred("copy root binding changed")
        # Keep the exact mounted directory handles open across rsync. A
        # detach/hotplug cannot redirect the pathname to the host mountpoint.
        src, dst = (f"/proc/self/fd/{fd}/" for fd in descriptors)
        subprocess.run(["/usr/bin/rsync", *args, "--", src, dst], pass_fds=tuple(descriptors),
                       timeout=remaining, check=True, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        if not firmware:
            _restore_mtimes(*descriptors, deadline)
        supervisor.remaining(deadline)
    finally:
        for fd in reversed(descriptors):
            os.close(fd)


def assembly(root, firmware, enrollment, deadline):
    boot_references(root, firmware, enrollment)
    return {"root": manifest(root, firmware=False, deadline=deadline),
            "firmware": manifest(firmware, firmware=True, deadline=deadline),
            "enrollment_sha256": media.digest(media.normalize_enrollment(enrollment))}


REPORTS_WARNING = {"reports-cursors": "continuity-unknown-review-before-forwarding"}


def recovery_limits(selection):
    # A local warehouse proves neither Collector acknowledgement nor delivery.
    # Preserve this limit even if an acknowledgement file later reappears.
    if any(row.get("id") == "reports-warehouse" for row in selection.get("bindings", ())):
        return {"restore_exceptions": dict(REPORTS_WARNING)}
    return {}


def read_limits(receipt):
    if "restore_exceptions" not in receipt:
        return {}
    if receipt["restore_exceptions"] != REPORTS_WARNING:
        raise Deferred("unexpected restore exception")
    return {"restore_exceptions": dict(REPORTS_WARNING)}


def compare_copy(device, reference_root, reference_firmware, status_file, cancelled):
    """A fresh read-only session. Never promote or change the completed copy."""
    import json
    audit = load("recovery-audit")
    if status_file.name != "copy-status.json":
        raise Deferred("completed copy status required")
    parent = supervisor.private_directory(status_file.parent)
    status = json.loads(_boot_file(parent, status_file.name))
    if (not isinstance(status, dict) or status.get("schema_version") != 2
            or status.get("status") != "copy-completed-pending-boot"
            or not all(status.get(k) is True for k in ("copy_complete","flushed","unmounted","boot_reference_verified"))
            or parent.name != "attempt-" + str(status.get("request_id"))
            or not REQUEST.fullmatch(str(status.get("request_id")))):
        raise Deferred("completed copy required")
    limits = read_limits(status)
    class Review:
        def advance(self, count):
            if cancelled():
                raise KeyboardInterrupt

    progress = Review()
    progress.advance(0)
    expected_id = status.get("candidate_identity")
    audit.validate_identity(expected_id)
    if (reference_root is None) != (reference_firmware is None):
        raise Deferred("both frozen reference volumes required")
    with audit.mounted_candidate(device,expected_id) as (tree,clean):
        if not clean:
            raise Deferred("unclean recovery filesystem")
        root, firmware = tree.root, tree.firmware
        paths = (root, firmware)
        if reference_root is not None:
            paths += (reference_root, reference_firmware)
        identities = []
        for i, path in enumerate(paths):
            _, info = _tree_root(path)
            if not os.statvfs(path).f_flag & os.ST_RDONLY or supervisor.overlaps(path, parent):
                raise Deferred("independent read-only comparison trees required")
            if any(supervisor.overlaps(path, other) for other in paths[:i]):
                raise Deferred("overlapping comparison roots")
            identities.append((info.st_dev, info.st_ino))
        if len(set(identities)) != len(paths):
            raise Deferred("aliased comparison roots")
        raw = _boot_file(root, "var/lib/gway-box/recovery/provenance.json", 16384)
        marker = json.loads(raw)
        if (not isinstance(marker,dict) or marker.get("generation") != status["request_id"]
                or marker.get("candidate_identity") != expected_id
                or hashlib.sha256(raw).hexdigest() != status.get("marker_sha256")):
            raise Deferred("wrong copy generation")
        deadline = time.monotonic() + 86400
        for destination, reference, fat in ((root, reference_root, False),
                                            (firmware, reference_firmware, True)):
            observed = manifest(destination, firmware=fat, deadline=deadline, progress=progress)
            if observed["entries"] < 2:
                raise Deferred("empty copy")
            if reference is not None and manifest(reference, firmware=fat, deadline=deadline,
                                                  progress=progress) != observed:
                raise Deferred("content or metadata differs")
        for path, identity in zip(paths, identities):
            _, info = _tree_root(path)
            if (info.st_dev, info.st_ino) != identity or not os.statvfs(path).f_flag & os.ST_RDONLY:
                raise Deferred("comparison root changed")
    progress.advance(0)
    matched = reference_root is not None
    return {**limits, "status":"matches-supplied-reference" if matched else "readable-without-reference",
            "exhaustive_verified":matched, "scope":"root-and-firmware-manifests",
            "boot_tested":False, "production_last_good":False}


def replacement_digest(root, firmware, enrollment, deadline):
    """Pin both existing trees and their exact enrollment before preparation."""
    observed = {
        "root": _manifest(root, firmware=False, deadline=deadline, allow_empty_lost_found=True,
                          delegated=(), replacement=True),
        "firmware": manifest(firmware, firmware=True, deadline=deadline),
        "enrollment_sha256": media.digest(media.normalize_enrollment(enrollment)),
    }
    return supervisor.digest(supervisor.canonical_json(observed))


def required_flags(single, disposable=False):
    if not single:
        return HELD
    return tuple(k for k in HELD if k != "prior_generation_independent") + ("single_reader_authorized",) + (("disposable_target_authorized",) if disposable else ())


def _write_candidate(state, root, firmware, target_root, target_firmware, *, enrollment,
                     pins, partition_device_numbers, protected_device_numbers, prior_devno,
                     proof, timeout, reserve_bytes, reserve_inodes,
                     mount_rows, copy, sync, replacement_sha256=None, single_reader=False, disposable_target=False, progress=None, direct=None, verify_direct=None, on_target=False, projection=None):
    """Trusted internal engine. Public wrapper fixes OS observations/actions."""
    if (set(pins) != set(BINDINGS) or not isinstance(pins["request_id"], str)
            or not REQUEST.fullmatch(pins["request_id"])):
        raise ValueError("exact attempt binding required")
    if type(disposable_target) is not bool or (disposable_target and (not single_reader or replacement_sha256 is not None or pins["prior_generation_sha256"] is not None)):
        raise Deferred("explicit disposable target without prior generation required")
    for key in BINDINGS[1:]:
        if not (disposable_target and key == "prior_generation_sha256"):
            _sha(pins[key])
    pins = dict(pins)
    partition_device_numbers = tuple(partition_device_numbers)
    protected_device_numbers = tuple(protected_device_numbers)
    enrollment = media.normalize_enrollment(enrollment)
    if pins["enrollment_sha256"] != media.digest(enrollment):
        raise Deferred("media enrollment pin mismatch")
    if type(single_reader) is not bool or single_reader != (prior_devno is None):
        raise Deferred("inconsistent prior device mode")
    if single_reader and replacement_sha256 is None and not disposable_target:
        raise Deferred("single-reader target pin missing")
    if (type(timeout) is not int or not 0 < timeout <= 86400
            or any(type(x) is not int or x <= 0 for x in (reserve_bytes, reserve_inodes))
            or len(partition_device_numbers) != 2 or len(set(partition_device_numbers)) != 2
            or not all(isinstance(x, str) and DEVNO.fullmatch(x)
                       for x in (*partition_device_numbers, *protected_device_numbers, *((prior_devno,) if not single_reader else ())))
            or not protected_device_numbers or prior_devno in partition_device_numbers
            or prior_devno in protected_device_numbers
            or set(partition_device_numbers) & set(protected_device_numbers)):
        raise Deferred("independent target/protected/prior binding required")
    state = supervisor.private_directory(state)
    root, root_info = _tree_root(root)
    firmware, fat_info = _tree_root(firmware)
    target_root, target_firmware = Path(target_root), Path(target_firmware)
    if on_target:
        if not disposable_target or (root,firmware)!=(target_root,target_firmware):
            raise Deferred("in-place finalization requires the exact disposable mounts")
        all_paths = (state,target_root,target_firmware)
    else:
        all_paths = (state, root, firmware, target_root, target_firmware)
    if any(supervisor.overlaps(a, b) for i, a in enumerate(all_paths) for b in all_paths[i+1:]):
        raise Deferred("overlapping source, target or journal paths")
    deadline = time.monotonic() + timeout
    expected_devs = tuple(partition_device_numbers)
    initial = mount_rows()
    bindings = (_target_mount(target_firmware, expected_devs[0], "vfat", initial),
                _target_mount(target_root, expected_devs[1], "ext4", initial))
    state_info = state.lstat()
    state_binding = (state_info.st_dev, state_info.st_ino)
    if (state_info.st_dev in {x[0] for x in bindings} or
            (not on_target and any(info.st_dev in {x[0] for x in bindings} for info in (root_info, fat_info)))):
        raise Deferred("candidate device overlaps protected staging or journal")
    reuse = replacement_sha256 is not None
    if reuse:
        _sha(replacement_sha256)
        if single_reader != (replacement_sha256 == pins["prior_generation_sha256"]):
            raise Deferred("cannot replace protected generation")
    def check():
        supervisor.remaining(deadline)
        observe = getattr(proof, "recheck", None)
        witness = observe() if callable(observe) else None
        if (type(witness) is not dict or any(witness.get(k) != v for k, v in pins.items())
                or witness.get("partition_device_numbers") != expected_devs
                or witness.get("protected_device_numbers") != tuple(protected_device_numbers)
                or witness.get("prior_device_number") != prior_devno
                or any(witness.get(k) is not True for k in required_flags(single_reader, disposable_target))):
            raise Deferred("held complete media authority unavailable")
        if disposable_target and (witness.get("disposable_target") is not True
                or witness.get("post_prepare_capacity_verified") is not True
                or "prior_generation_sha256" not in witness):
            raise Deferred("explicit disposable target authority missing")
        if reuse and (witness.get("replacement_sha256") != replacement_sha256
                      or witness.get("replacement_authorized") is not True
                      or witness.get("post_prepare_capacity_verified") is not True):
            raise Deferred("independent replacement approval required")
        current = mount_rows()
        if ((_target_mount(target_firmware, expected_devs[0], "vfat", current),
             _target_mount(target_root, expected_devs[1], "ext4", current)) != bindings):
            raise Deferred("mounted candidate binding changed")
        for source, info in ((root, root_info), (firmware, fat_info), (state, state_info)):
            observed = source.lstat()
            if (observed.st_dev, observed.st_ino) != (info.st_dev, info.st_ino):
                raise Deferred("source or journal binding changed")
        if (state.lstat().st_dev, state.lstat().st_ino) != state_binding:
            raise Deferred("journal binding changed")
    check()
    expected = (check_projection(projection, root, firmware, enrollment, pins["assembly_sha256"])
                if on_target else assembly(root, firmware, enrollment, deadline))
    if supervisor.digest(supervisor.canonical_json(expected)) != pins["assembly_sha256"]:
        raise Deferred("assembled tree digest mismatch")
    root_capacity = dict(expected["root"])
    if direct is not None:
        if not callable(verify_direct):
            raise Deferred("direct owner restore verifier required")
        for key, value in direct.capacity().items():
            root_capacity[key] += value
        root_capacity["entries"] += 1
        if root_capacity["entries"] > MAX_ENTRIES or root_capacity["bytes"] > MAX_BYTES:
            raise Deferred("direct Git exceeds candidate bounds")
    def require_empty_capacity():
        _empty(target_firmware, firmware=True)
        _empty(target_root, firmware=False)
        _capacity(target_firmware, expected["firmware"], reserve_bytes, reserve_inodes, firmware=True)
        _capacity(target_root, root_capacity, reserve_bytes, reserve_inodes, firmware=False)

    intent = {}
    if direct is not None:
        # Include the complete measured Git payload even for an in-place
        # rotation. Reclaimable blocks are checked again after base transfer.
        check()
        fs = os.statvfs(target_root)
        if (fs.f_frsize <= 0 or root_capacity["entries"] + reserve_inodes > fs.f_files
                or root_capacity["bytes"] + root_capacity["entries"] * fs.f_frsize
                + reserve_bytes > fs.f_blocks * fs.f_frsize):
            raise Deferred("direct Git exceeds target capacity")
        if not on_target:
            direct.recheck_sources(deadline, check)
    if disposable_target:
        prepare = getattr(proof, "prepare_disposable", None)
        if not callable(prepare):
            raise Deferred("reviewed disposable preparation unavailable")
        intent = {"disposable_target": True, "single_reader": True, "prior_generation_preserved": False}
    elif reuse:
        prepare = getattr(proof, "prepare_replacement", None)
        if not single_reader and not callable(prepare):
            raise Deferred("reviewed media preparation unavailable")
        if replacement_digest(target_root, target_firmware, enrollment, deadline) != replacement_sha256:
            raise Deferred("replacement tree changed")
        intent = {"replacement_sha256": replacement_sha256}
        if single_reader:
            intent.update(single_reader=True, prior_generation_preserved=False)
    else:
        require_empty_capacity()
    check()
    # Private exclusive marker precedes any candidate write. No auto retry,
    # cleanup, or reuse of a partially written tree on failure.
    name = "candidate-" + pins["request_id"]
    journal = state / name
    if on_target:
        if not proof.started or supervisor.private_directory(journal)!=journal:
            raise Deferred("candidate write was not admitted")
        if direct is not None:
            if progress:
                progress.phase("git")
            supervisor.write_receipt(journal, "direct-intent.json", {
                "assembly_sha256": pins["assembly_sha256"], "direct_git": direct.capacity()})
            _capacity(root, direct.capacity(), reserve_bytes, reserve_inodes + 1, firmware=False)
            def subtree(path):
                return manifest(path, firmware=False, deadline=deadline)
            # transfer compares each source stream with its sealed owner state.
            overlays = direct.transfer(root, bindings[1], deadline, check, subtree, fast=True)
            check()
            if verify_direct(root, firmware) is not True:
                raise Deferred("direct owner restore not verified")
            intent.update(direct.verify(root, overlays, deadline, check, subtree, transferred=True))
        if progress:
            progress.phase("boot")
        boot_references(root, firmware, enrollment)
        if progress:
            progress.phase("flush")
        for volume in (target_root,target_firmware):
            check()
            sync(volume)
            _capacity(volume, {"bytes":0,"entries":0}, reserve_bytes, reserve_inodes,
                      firmware=volume==target_firmware)
        check()
        return {**pins, **intent, "status":"candidate-flushed", "boot_reference_verified":True,
                "prior_generation_preserved":False, "production_last_good":False,
                "exhaustive_verified":False, "boot_tested":False}
    else:
        journal.mkdir(mode=0o700)
        supervisor.tree.sync_dir(state)
        supervisor.write_receipt(journal, "intent.json", {"schema_version": 1, **pins, **intent,
                                  "operation": "disposable-target-candidate" if disposable_target else ("single-reader-update" if single_reader else "independent-prepared-media-candidate")})
        check()
        if disposable_target or (reuse and not single_reader):
            # Only the independently installed media owner may prepare the held
            # mounts. Never accept a command, path or callable from a policy.
            prepare(pins["enrollment_sha256"] if disposable_target else replacement_sha256, check, deadline)
            check()
            for volume in (target_root, target_firmware):
                sync(volume)
                check()
            require_empty_capacity()
            check()
        if progress:
            progress.phase("copy")
        for source, target, is_firmware in ((root, target_root, False), (firmware, target_firmware, True)):
            check()
            if not single_reader or disposable_target:
                _empty(target, firmware=is_firmware)
            source_info = fat_info if is_firmware else root_info
            source_binding = (source_info.st_dev, source_info.st_ino)
            copy(source, target, is_firmware, supervisor.remaining(deadline),
                 source_binding, bindings[0 if is_firmware else 1], **({"incremental": True} if single_reader and not disposable_target else {}))
            check()
            sync(target)
            check()
    # Verify actual destination bytes and metadata, not command exit status.
    if progress:
        progress.phase("check", expected["root"]["bytes"] + expected["firmware"]["bytes"])
    observed = {"root": manifest(target_root, firmware=False, deadline=deadline,
                                 allow_empty_lost_found=True, progress=progress),
                "firmware": manifest(target_firmware, firmware=True, deadline=deadline, progress=progress),
                "enrollment_sha256": pins["enrollment_sha256"]}
    if progress:
        progress.phase("recheck")
    if observed != expected or assembly(root, firmware, enrollment, deadline) != expected:
        raise Deferred("candidate copy or assembled source verification failed")
    if direct is not None:
        check()
        # The ordinary assembly has been read back in full, including seals
        # and separately restored owner overlays. Only these slots may change.
        supervisor.write_receipt(journal, "direct-intent.json", {
            "assembly_sha256": pins["assembly_sha256"], "direct_git": direct.capacity()})
        def outside(path):
            return _manifest(path, firmware=False, deadline=deadline,
                             allow_empty_lost_found=True, delegated=(), direct_paths=direct.paths)
        def subtree(path):
            return manifest(path, firmware=False, deadline=deadline)
        _capacity(target_root, direct.capacity(), reserve_bytes, reserve_inodes + 1, firmware=False)
        outside_before = outside(root)
        overlays = direct.transfer(target_root, bindings[1], deadline, check, subtree)
        check()
        sync(target_root)
        check()
        if verify_direct(target_root, target_firmware) is not True:
            raise Deferred("direct owner restore not verified")
        check()
        intent.update(direct.verify(target_root, overlays, deadline, check, subtree))
        if (outside_before != outside(target_root)
                or manifest(target_firmware, firmware=True, deadline=deadline) != expected["firmware"]
                or assembly(root, firmware, enrollment, deadline) != expected):
            raise Deferred("candidate changed outside authorized Git slots")
        _capacity(target_root, {"bytes": 0, "entries": 0}, reserve_bytes, reserve_inodes, firmware=False)
        intent["final_root"] = manifest(target_root, firmware=False, deadline=deadline,
                                        allow_empty_lost_found=True)
        check()
    boot_references(target_root, target_firmware, enrollment)
    check()
    outcome = {"schema_version": 1, **pins, **intent, "status": "candidate-filesystems-verified",
               "prior_generation_preserved": not single_reader, "boot_reference_verified": True,
               "offline_fs_check_verified": False, "boot_tested": False,
               "production_last_good": False, "backup_admitted": False}
    return {**outcome, "receipt_sha256": supervisor.digest(supervisor.canonical_json(outcome))}


def write_candidate(state, root, firmware, target_root, target_firmware, **kwargs):
    """Requires existing root authority; does not mount or obtain permissions."""
    if os.getuid() != 0 or os.geteuid() != 0:
        raise Deferred("existing root-side media authority required")
    return _write_candidate(state, root, firmware, target_root, target_firmware,
                            mount_rows=_mounts, copy=_copy, sync=_syncfs, **kwargs)
