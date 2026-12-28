"""Held Linux custody for rotation or digest-bound single-reader replacement.

The caller runs in a dedicated service mount namespace. No formatting, forced
unmount or fallback. Reuse requires separately pinned, disposable contents.
"""
from contextlib import ExitStack, contextmanager
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time

LIMIT = 2 * 1024 * 1024


def require(value):
    if not value:
        raise ValueError("recovery media custody unavailable")


def _number(dev):
    return f"{os.major(dev)}:{os.minor(dev)}"


def _text(path):
    with Path(path).open("rt", encoding="utf-8", errors="strict") as stream:
        data = stream.read(LIMIT + 1)
    require(0 < len(data) <= LIMIT)
    return data


def _mountinfo(raw):
    rows = []
    for line in raw.splitlines():
        left, sep, right = line.partition(" - ")
        a, b = left.split(), right.split()
        require(sep and len(a) >= 6 and len(b) >= 3 and re.fullmatch(r"[0-9]+:[0-9]+", a[2]))
        def decode(value):
            return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), value)
        rows.append((a[2], decode(a[4]), decode(a[3]), b[0], set(a[5].split(",")),
                     set(b[2].split(",")), a[0], any(s.startswith("shared:") for s in a[6:])))
    require(rows)
    return rows


def _private(path, rows):
    ancestors = [r for r in rows if Path(r[1]) in path.parents or Path(r[1]) == path]
    require(ancestors)
    nearest = max(len(Path(r[1]).parts) for r in ancestors)
    hits = [r for r in ancestors if len(Path(r[1]).parts) == nearest]
    require(len(hits) == 1 and not hits[0][7] and hits[0][1] != str(path))


def _check_mounts(rows, numbers, allowed, *, allow_shared=False):
    seen = {}
    for dev, path, root, kind, flags, fsflags, mount_id, shared in rows:
        if dev in numbers:
            require(dev in allowed and dev not in seen)
            expected, fs, mode, ident = allowed[dev]
            require(path == str(expected) and root == "/" and fs == kind and (allow_shared or not shared) and
                    mode in flags and mode in fsflags and {"nosuid","nodev","noexec"} <= flags and
                    (ident is None or ident == mount_id))
            seen[dev] = mount_id
        for directory, _, _, _ in allowed.values():
            require(directory not in Path(path).parents)
            if str(directory) == path:
                require(dev in allowed and allowed[dev][0] == directory)
    require(set(seen) == set(allowed))
    return seen


def _proc_gone(path):
    try:
        path.lstat()
    except (FileNotFoundError, ProcessLookupError):
        return True
    return False


def _exited_task(task):
    # A zombie/exiting thread may retain its proc directory after release
    # of its mount namespace. Only a positively observed dead task (or a
    # vanished proc entry) can explain a missing namespace.
    try:
        raw=_text(task/"stat")
    except (FileNotFoundError, ProcessLookupError):
        return _proc_gone(task)
    tail=raw.rpartition(") ")[2].split()
    return len(tail)>0 and tail[0] in ("Z","X","x")


def _namespaces(numbers, allowed, namespace, deadline):
    # A task may still have a running stat during namespace teardown.
    # Discard all partial observations. Never skip an unreadable live task.
    for attempt in range(3):
        require(time.monotonic() < deadline)
        try:
            return _namespace_scan(numbers, allowed, namespace, deadline)
        except (FileNotFoundError, ProcessLookupError) as exc:
            path = str(exc.filename or "")
            task = re.fullmatch(r"/proc/[0-9]+/task(?:/[0-9]+/(?:ns/mnt|mountinfo|stat))?", path)
            if not task:
                raise
            delay = 0.025 * (attempt + 1)
            if attempt == 2 or time.monotonic() + delay >= deadline:
                raise
            time.sleep(delay)


def _namespace_scan(numbers, allowed, namespace, deadline):
    require(os.readlink("/proc/self/ns/mnt") == namespace != os.readlink("/proc/1/ns/mnt"))
    # A hidden process list cannot prove exclusion. Look at each distinct
    # mount namespace, including threads which unshared their mount table.
    rows = _mountinfo(_text("/proc/self/mountinfo"))
    require(any(r[1] == "/proc" and r[3] == "proc" and
                not any(x.startswith("hidepid=") and x != "hidepid=0" for x in r[5]) for r in rows))
    _check_mounts(rows, numbers, allowed)
    seen = {namespace}
    count = 0
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal():
            continue
        try:
            tasks = list((proc / "task").iterdir())
        except (FileNotFoundError, ProcessLookupError):
            if not _proc_gone(proc):
                raise
            continue
        for task in tasks:
            count += 1
            require(count <= 65536 and time.monotonic() < deadline)
            try:
                ns = os.readlink(task / "ns/mnt")
                if ns in seen:
                    continue
                data = _text(task / "mountinfo")
                require(os.readlink(task / "ns/mnt") == ns)
                _check_mounts(_mountinfo(data), numbers, {})
                seen.add(ns)
            except (FileNotFoundError, ProcessLookupError):
                # Never ignore a live task with an unreadable namespace.
                if not _exited_task(task):
                    raise
    require(os.readlink("/proc/1/ns/mnt") in seen and count > 0)


def _holders_swap(numbers):
    for number in numbers:
        require(not any((Path("/sys/dev/block") / number / "holders").iterdir()))
    lines = _text("/proc/swaps").splitlines()
    require(lines and lines[0].split() == ["Filename","Type","Size","Used","Priority"])
    for line in lines[1:]:
        fields = line.split()
        require(len(fields) == 5 and fields[1] in ("file", "partition"))
        path = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), fields[0]))
        require(path.is_absolute())
        info = path.stat()
        require(stat.S_ISBLK(info.st_mode) if fields[1] == "partition" else stat.S_ISREG(info.st_mode))
        require(_number(info.st_rdev if fields[1] == "partition" else info.st_dev) not in numbers)


def _probe(fd, partition, timeout):
    # Probe the held block device directly, bypassing cached udev identities.
    result = subprocess.run(["/usr/sbin/blkid", "-p", "-o", "export", f"/proc/self/fd/{fd}"],
                            pass_fds=(fd,), timeout=min(timeout, 6), check=True,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
    require(len(result.stdout) <= 65536)
    fields = {}
    for line in result.stdout.decode("ascii").splitlines():
        key, sep, value = line.partition("=")
        require(sep and key not in fields)
        fields[key] = value
    require(fields["TYPE"] == partition["fstype"] and
            fields["UUID"].lower() == partition["uuid"] and
            fields["PART_ENTRY_UUID"].lower() == partition["partuuid"] and
            fields["PART_ENTRY_NUMBER"] == str(partition["number"]))


def _block(fd, path, number, size):
    st = os.fstat(fd)
    named = path.lstat()
    require(stat.S_ISBLK(st.st_mode) and _number(st.st_rdev) == number and
            (st.st_dev, st.st_ino, st.st_rdev) == (named.st_dev, named.st_ino, named.st_rdev))
    # Linux arm64 BLKGETSIZE64 and BLKGETDISKSEQ include the open disk
    # instance, so hotplug with reused major/minor cannot revive an old lease.
    def read_u64(request):
        return int.from_bytes(fcntl.ioctl(fd, request, bytes(8)), "little")
    require(read_u64(0x80081272) == size)
    seq = read_u64(0x80081280)
    require(seq > 0)
    return seq


def _prior_device(runtime, prior, device, observation, rows):
    require(prior.is_absolute() and prior.resolve(strict=True) == prior)
    info = prior.lstat()
    require(stat.S_ISDIR(info.st_mode))
    number = _number(info.st_dev)
    hits = [r for r in rows if r[1] == str(prior) or r[0] == number]
    require(len(hits) == 1 and hits[0][0] == number and hits[0][1] == str(prior) and
            hits[0][2] == "/" and hits[0][3] == "ext4" and
            "ro" in hits[0][4] and "ro" in hits[0][5] and
            not any(prior in Path(r[1]).parents for r in rows))
    items = runtime.card.media.flatten(observation)
    matches = [(row, root) for row, root, depth in items if row["maj:min"] == number
               and row["type"] == "part" and depth == 1]
    require(len(matches) == 1)
    part, parent = matches[0]
    disks = [row for row, root, depth in items if root == parent and depth == 0]
    # A different partition on the source disk or unlock USB is not independent.
    protected = {x["disk"] for x in device["protected_devices"].values()}
    require(len(disks) == 1 and disks[0]["type"] == "disk" and
            parent not in protected | {device["device"]} and
            part["mountpoints"] == [str(prior)] and part["fstype"] == "ext4" and
            part["ro"] is True and disks[0]["ro"] is True)
    return number, parent, hits[0][6], info.st_ino, disks[0]["maj:min"], disks[0]["size"]


def _legacy_binding(runtime, bundle, archive, deadline):
    """Measure a separately preserved pre-Box generation for owner review.

    The existing owner independently authenticates the old verification
    receipt and the protected export. No legacy data chooses an executable,
    an alternative location or a target. Never infer approval from this hash.
    """
    evidence = runtime.card._boot_file(archive, "legacy-receipt", limit=1024 * 1024)
    require(evidence.strip())
    assembly = runtime.card.assembly(archive / "root", archive / "firmware",
                                     bundle["custody"]["prior_enrollment"], deadline)
    return {"schema_version": 1, "scope": "independent-reviewed-legacy-generation",
            "box_id": bundle["review"]["box_id"],
            "machine_id_sha256": bundle["custody"]["machine_id_sha256"],
            "legacy_receipt_sha256": hashlib.sha256(evidence).hexdigest(),
            "assembly_sha256": runtime.digest(assembly)}


def _verify_prior(runtime, bundle, deadline):
    prior = Path(bundle["custody"]["prior_mount"])
    kind = bundle["custody"]["prior_format"]
    if kind == "reviewed-legacy-v1":
        # Compare to an independently authorized commitment, never a digest
        # read from this archive or computed as an implicit first-use pin.
        binding = _legacy_binding(runtime, bundle, prior, deadline)
        require(runtime.digest(binding) == bundle["review"]["prior_generation_sha256"])
        return
    require(kind == "box-completion-v1")
    receipt = runtime.card._boot_file(prior, "completion.json")
    require(hashlib.sha256(receipt).hexdigest() == bundle["review"]["prior_generation_sha256"])
    record = json.loads(receipt, object_pairs_hook=runtime.selected.inv.unique_pairs)
    require(type(record) is dict and set(record) == {
            "schema_version", "request_id", "review_sha256", "execution_sha256",
            "assembly_sha256", "assembly_receipt_sha256", "candidate_receipt_sha256",
            "status", "offline_fs_check_verified", "boot_tested", "production_last_good"} and
            type(record.get("schema_version")) is int and
            record["schema_version"] == 1 and record["status"] == "candidate-offline-verified" and
            record["offline_fs_check_verified"] is True and record["boot_tested"] is False and
            record["production_last_good"] is False and
            runtime.selected.REQUEST.fullmatch(record["request_id"]) and
            record["request_id"] != bundle["review"]["request_id"])
    for name in ("review_sha256","execution_sha256","assembly_sha256",
                 "assembly_receipt_sha256","candidate_receipt_sha256"):
        runtime.selected._sha(record[name])
    assembly = runtime.card.assembly(prior / "root", prior / "firmware",
                                     bundle["custody"]["prior_enrollment"], deadline)
    require(runtime.digest(assembly) == record["assembly_sha256"])


def _mount(fd, path, fs, mode):
    # Linux mount(2), never a shell, helper executable or fstab entry.
    require(fs in ("vfat", "ext4") and mode in ("ro", "rw"))
    flags = 2 | 4 | 8 | 1024  # nosuid,nodev,noexec,noatime
    if mode == "ro":
        flags |= 1
    options = b"noload" if fs == "ext4" and mode == "ro" else None
    mount = ctypes.CDLL(None, use_errno=True).mount
    mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
    if mount(f"/proc/self/fd/{fd}".encode(), os.fsencode(path), fs.encode(), flags, options):
        raise OSError(ctypes.get_errno(), "candidate mount failed")


def _require_clean(fd, fs):
    """Check clean shutdown flags through the held fd after normal unmount."""
    if fs == "ext4":
        block = os.pread(fd, 1024, 1024)
        require(len(block) == 1024 and block[56:58] == bytes.fromhex("53ef")
                and int.from_bytes(block[58:60],"little") == 1
                and not int.from_bytes(block[96:100],"little") & 4)
    else:
        block = os.pread(fd, 512, 0)
        require(fs == "vfat" and len(block) == 512 and block[510:512] == bytes.fromhex("55aa"))
        # Linux FAT dirty state lives alongside the drive number.
        require(not block[37 if any(block[22:24]) else 65] & 1)


def _unmount(path):
    unmount = ctypes.CDLL(None, use_errno=True).umount2
    unmount.argtypes = [ctypes.c_char_p, ctypes.c_int]
    if unmount(os.fsencode(path), 0):
        raise OSError(ctypes.get_errno(), "normal candidate unmount failed")


def _walk_volume(fd, device, check, *, remove=False, root=True, seen=None, allow_special=False, disposable=False):
    """Account for allocated regular files or clear a held, reviewed volume."""
    if seen is None:
        seen = set()
    require(os.fstat(fd).st_dev == device)
    allocated = 0
    for index, name in enumerate(os.listdir(fd)):
        if index % 64 == 0:
            check()
        entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
        require(entry.st_dev == device)
        if stat.S_ISDIR(entry.st_mode):
            child = os.open(name, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=fd)
            try:
                require(os.path.samestat(entry, os.fstat(child)))
                if root and name == "lost+found":
                    if disposable and remove:
                        _walk_volume(child, device, check, remove=True, root=False, seen=seen, allow_special=allow_special, disposable=True)
                    else:
                        require(not os.listdir(child))
                    continue
                allocated += _walk_volume(child, device, check, remove=remove, root=False, seen=seen, allow_special=allow_special, disposable=disposable)
            finally:
                os.close(child)
            if remove:
                os.rmdir(name, dir_fd=fd)
        else:
            require(stat.S_ISREG(entry.st_mode) or stat.S_ISLNK(entry.st_mode) or
                    (allow_special and (stat.S_ISFIFO(entry.st_mode) or stat.S_ISSOCK(entry.st_mode)
                                        or stat.S_ISCHR(entry.st_mode) or stat.S_ISBLK(entry.st_mode))))
            # Special files in the obsolete root are accounted by metadata only.
            # Unlink after the exact replacement pin/intent; never open them.
            if stat.S_ISREG(entry.st_mode) and entry.st_ino not in seen:
                seen.add(entry.st_ino)
                allocated += entry.st_blocks * 512
            if remove:
                os.unlink(name, dir_fd=fd)
    return allocated


def _volume(path, number, check, *, remove=False, allow_special=False, disposable=False):
    fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        device = os.fstat(fd).st_dev
        require(_number(device) == number)
        check()
        return _walk_volume(fd, device, check, remove=remove, allow_special=allow_special, disposable=disposable)
    finally:
        os.close(fd)


def _check_capacity(runtime, bundle, paths, projection, owner=None):
    review = bundle["review"]
    if review.get("disposable_target") is True:
        require(owner is not None and owner.disposable and review["prior_generation_sha256"] is None)
        # No old-tree scan: use filesystem capacity conservatively, then
        # recheck actual empty capacity after the authenticated intent and clear.
        for volume, path in paths.items():
            fs = os.statvfs(path)
            size = projection[volume]
            spec = bundle.get("plan",{}).get("base_capture")
            if volume=="root" and spec is not None:
                # Account for both ceilings before any destructive preparation.
                require((fs.f_blocks-(fs.f_bfree-fs.f_bavail))*fs.f_frsize >=
                        spec["max_bytes"]+review["target_reserve_bytes"])
                require(fs.f_files>=spec["max_inodes"]+review["target_reserve_inodes"])
            require(fs.f_frsize > 0 and (fs.f_blocks - (fs.f_bfree - fs.f_bavail)) * fs.f_frsize
                    >= size["bytes"] + size["entries"] * fs.f_frsize + review["target_reserve_bytes"])
            if volume == "root":
                require(fs.f_files >= size["entries"] + review["target_reserve_inodes"])
        return
    if "replacement_sha256" in review:
        require(owner is not None and owner.single == (review["replacement_sha256"] == review["prior_generation_sha256"]))
        require(runtime.card.replacement_digest(paths["root"], paths["firmware"], owner.enrollment,
                                                owner.deadline) == review["replacement_sha256"])
        for volume, number in zip(("firmware", "root"), owner.parts):
            path = paths[volume]
            reclaim = _volume(path, number, lambda: runtime.supervisor.remaining(owner.deadline),
                              allow_special=(volume == "root"))
            fs = os.statvfs(path)
            size = projection[volume]
            require(fs.f_frsize > 0 and fs.f_bavail * fs.f_frsize + reclaim >=
                    size["bytes"] + size["entries"] * fs.f_frsize + review["target_reserve_bytes"])
            if volume == "root":
                require(fs.f_favail >= size["entries"] + review["target_reserve_inodes"])
        return
    for volume, path in paths.items():
        fat = volume == "firmware"
        runtime.card._empty(path, firmware=fat)
        runtime.card._capacity(path, projection[volume], review["target_reserve_bytes"],
                               review["target_reserve_inodes"], firmware=fat)


def _normalized_observation(runtime, enrollment, device, observation, allowed):
    # Only mask the custodian's own already-verified, exact private mounts.
    for row, _, _ in runtime.card.media.flatten(observation):
        if row["maj:min"] in allowed:
            path = allowed[row["maj:min"]][0]
            require(row["mountpoints"] == [str(path)])
            row["mountpoints"] = [None]
    runtime.card.media.recheck(device, enrollment, observation)


def _staging_evidence(bundle):
    """Validate existing or future private base paths without creating a base."""
    autonomous = "base_capture" in bundle.get("plan", {})
    base_root, base_firmware = (Path(bundle[k]) for k in ("base_root", "base_firmware"))
    if autonomous and bundle.get("review",{}).get("disposable_target") is True:
        for key in ("state","workspace"):
            directory=Path(bundle[key])
            require(directory.resolve(strict=True)==directory and directory.is_dir())
            yield directory,directory
        return
    virtual_base = autonomous and not os.path.lexists(base_root.parent)
    if virtual_base:
        staging=base_root.parent.parent
        workspace=Path(bundle["workspace"])
        require(base_root == base_root.parent/"root" and base_firmware == base_root.parent/"firmware"
                and base_root.parent.name.startswith("base-once-")
                and staging.resolve(strict=True)==staging and staging.is_dir()
                and staging.stat().st_dev==workspace.stat().st_dev
                and not (workspace==base_root.parent or workspace in base_root.parent.parents
                         or base_root.parent in workspace.parents))
    for key in ("state", "workspace", "base_root", "base_firmware"):
        directory=Path(bundle[key])
        evidence=directory.parent.parent if virtual_base and key in ("base_root", "base_firmware") else directory
        require(evidence.resolve(strict=True)==evidence and evidence.is_dir())
        yield directory,evidence


class Custody:
    """One transaction, from empty-target preflight to normal unmount."""

    isolated = True

    def __init__(self, runtime, bundle, deadline, guard):
        self.runtime, self.bundle = runtime, bundle
        self.deadline, self.guard = deadline, guard
        self.enrollment = runtime.card.media.normalize_enrollment(bundle["enrollment"])
        self.disposable = bundle["custody"]["prior_format"] == "disposable-target-v1"
        self.single = self.disposable or bundle["custody"]["prior_format"] == "single-reader-v1"
        if self.disposable:
            require(bundle["review"].get("single_reader") is True and bundle["review"].get("disposable_target") is True
                    and bundle["review"]["prior_generation_sha256"] is None
                    and "replacement_sha256" not in bundle["review"])
        elif self.single:
            require(bundle["review"].get("single_reader") is True and
                    bundle["review"].get("replacement_sha256") == bundle["review"]["prior_generation_sha256"])
        self.prior = None if self.single else Path(bundle["custody"]["prior_mount"])
        self.opened, self.allowed = {}, {}
        self.ready = self.used = self.live = False
        self.binding = None

    def _observe(self):
        return self.runtime._observe(self.deadline)

    def _inspect(self, probe=False):
        require(self.live and self.guard() is True)
        self.runtime.supervisor.remaining(self.deadline)
        if not self.single:
            require(_block(self.prior_fd, Path(self.previous[1]), self.previous[4],
                           self.previous[5]) == self.prior_seq)
        for number, (fd, path, size, seq) in self.opened.items():
            require(_block(fd, path, number, size) == seq)
        if self.isolated:
            _namespaces(self.numbers, self.allowed, self.namespace, self.deadline)
        else:
            _check_mounts(_mountinfo(_text("/proc/self/mountinfo")), self.numbers,
                          self.allowed, allow_shared=True)
        _holders_swap(self.numbers)
        observation = self._observe()
        if not self.single:
            require(_prior_device(self.runtime, self.prior, self.device, observation,
                                  _mountinfo(_text("/proc/self/mountinfo"))) == self.previous)
        _normalized_observation(self.runtime, self.enrollment, self.device, observation, self.allowed)
        if probe:
            for part, number in zip(self.enrollment["partitions"], self.parts):
                _probe(self.opened[number][0], part, self.runtime.supervisor.remaining(self.deadline))
        self.runtime.supervisor.remaining(self.deadline)
        return True

    def recheck(self):
        require(self.ready)
        self._inspect()
        return dict(self.devices)

    def bind_assembly(self, result, observed):
        early = self.disposable and self.used and getattr(self, "streaming", False)
        if early:
            require("assembly_sha256" not in self.binding and set(self.allowed)==set(self.parts))
        else:
            require(self.binding is None and not self.used)
        require(self.recheck() == self.devices)
        require(self.runtime.digest(observed) == result["assembly_sha256"])
        for volume, bound in self.bundle["custody"]["target_projection"].items():
            for key in ("bytes", "entries"):
                require(observed[volume][key] <= bound[key])
        keys = ("request_id", "policy_sha256", "selection_sha256",
                "enrollment_sha256", "prior_generation_sha256")
        self.binding = {**self.devices, **{k: self.bundle["review"][k] for k in keys},
                        "execution_sha256": result["execution_sha256"],
                        "assembly_sha256": result["assembly_sha256"]}
        if self.disposable:
            self.binding["disposable_target"] = True
        if "replacement_sha256" in self.bundle["review"]:
            self.binding["replacement_sha256"] = self.bundle["review"]["replacement_sha256"]
        self.actual = observed

    def verify_candidate_paths(self, root, firmware, result):
        """Only the active writable mounts of this exact admitted attempt."""
        require(self.used and self.binding is not None and
                set(self.allowed) == set(self.parts))
        require(result["assembly_sha256"] == self.binding["assembly_sha256"] and
                result["execution_sha256"] == self.binding["execution_sha256"])
        require(all(result[key] == self.binding[key] for key in
                    ("request_id", "policy_sha256", "selection_sha256")))
        for volume, path, number in zip(("firmware", "root"),
                                        (Path(firmware), Path(root)), self.parts):
            require(path == self.paths[volume] == path.resolve(strict=True))
            allowed = self.allowed[number]
            require(allowed[0] == path and allowed[2] == "rw" and
                    _number(path.lstat().st_dev) == number)
        self.recheck()
        return True

    @contextmanager
    def _partition(self, number, fs, mode, path):
        self._inspect(probe=True)
        require(path.resolve(strict=True) == path and not any(path.iterdir()))
        if self.isolated:
            _private(path, _mountinfo(_text("/proc/self/mountinfo")))
        before = path.lstat()
        if mode == "rw":
            require(self.mount_guard() is True)
            self._inspect(probe=True)
        _mount(self.opened[number][0], path, fs, mode)
        # Unmount only our own mount ID. An uncertain replacement is left
        # to namespace teardown and must never be force-unmounted.
        try:
            matches = [row for row in _mountinfo(_text("/proc/self/mountinfo"))
                       if row[0] == number and row[1] == str(path) and row[3] == fs]
            require(len(matches) == 1)
            self.allowed[number] = (path, fs, mode, matches[0][6])
            self._inspect()
            yield
        finally:
            current = _mountinfo(_text("/proc/self/mountinfo"))
            require(number in self.allowed and os.readlink("/proc/self/ns/mnt") == self.namespace)
            rows = [row for row in current if row[1] == str(path)]
            require(len(rows) == 1 and rows[0][0] == number and
                    rows[0][6] == self.allowed[number][3] and _number(path.lstat().st_dev) == number)
            _unmount(path)
            del self.allowed[number]
            require(os.path.samestat(before, path.lstat()))
            if mode == "rw" and getattr(self, "streaming", False):
                _require_clean(self.opened[number][0], fs)

    @contextmanager
    def _pair(self, mode):
        with ExitStack() as stack:
            for idx, volume in enumerate(("firmware", "root")):
                part = self.enrollment["partitions"][idx]
                stack.enter_context(self._partition(self.parts[idx], part["fstype"], mode, self.paths[volume]))
            self._inspect()
            yield self.paths
            self._inspect()
        self._inspect(probe=True)

    def _preflight(self, projection):
        self._inspect(probe=True)
        require(self.runtime._offline(self.device, self.enrollment, self.deadline,
                                      self._inspect, self.runtime._observe) is True)
        with self._pair("ro") as paths:
            _check_capacity(self.runtime, self.bundle, paths, projection, self)

    @contextmanager
    def hold(self):
        require(os.getresuid() == (0, 0, 0) and not self.live and self.guard() is True)
        self.namespace = os.readlink("/proc/self/ns/mnt")
        if self.isolated:
            require(self.namespace != os.readlink("/proc/1/ns/mnt"))
        observation = self._observe()
        device = self.device = self.runtime.card.media.match(self.enrollment, observation)
        require(device["device"] not in {"/dev/sda", "/dev/mmcblk0"})
        self.parts = tuple(device["partition_device_numbers"])
        self.numbers = (device["device_number"], *self.parts)
        self.previous = None
        if not self.single:
            self.previous = _prior_device(self.runtime, self.prior, device, observation,
                                          _mountinfo(_text("/proc/self/mountinfo")))
        protected = tuple(sorted({r[k] for r in device["protected_devices"].values()
                                  for k in ("disk_number", "mounted_number")}))
        self.devices = {"prior_device_number": None if self.single else self.previous[0], "target_device_number": self.numbers[0],
                        "partition_device_numbers": self.parts, "protected_device_numbers": protected}
        state = self.runtime.supervisor.private_directory(self.bundle["state"])
        for directory, evidence in _staging_evidence(self.bundle):
            require((self.single or not self.runtime.supervisor.overlaps(self.prior, directory)) and
                    _number(evidence.lstat().st_dev) not in (*self.numbers, self.devices["prior_device_number"]))
        sizes = [self.enrollment["size_bytes"], *(p["size_bytes"] for p in self.enrollment["partitions"])]
        with ExitStack() as stack:
            if not self.single:
                prior_path = Path(self.previous[1])
                self.prior_fd = os.open(prior_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
                stack.callback(os.close, self.prior_fd)
                fcntl.flock(self.prior_fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                self.prior_seq = _block(self.prior_fd, prior_path, self.previous[4], self.previous[5])
            for index, (number, size) in enumerate(zip(self.numbers, sizes)):
                path = Path(device["device"] + (str(index) if index else ""))
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
                stack.callback(os.close, fd)
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.opened[number] = (fd, path, size, _block(fd, path, number, size))
            sequences = {row[3] for row in self.opened.values()}
            require(len(sequences) == 1 and (self.single or self.prior_seq not in sequences))
            # Never recursively delete a mount or payload on an error.
            self.paths = {}
            for volume in ("root", "firmware"):
                path = Path(tempfile.mkdtemp(prefix=".custody-", dir=state))
                self.paths[volume] = path
                stack.callback(path.rmdir)
            self.live = True
            try:
                self._inspect(probe=True)
                if not self.single:
                    _verify_prior(self.runtime, self.bundle, self.deadline)
                self._preflight(self.bundle["custody"]["target_projection"])
                self.ready = True
                self.recheck()
                yield self
                require(not self.allowed)
                self.recheck()
            finally:
                self.live = self.ready = False

    @contextmanager
    def writable(self, pins, deadline, guard):
        require(self.live and self.ready and not self.used)
        self.streaming = self.disposable and "base_capture" in self.bundle.get("plan", {})
        if self.streaming:
            require(self.binding is None)
            review = self.bundle["review"]
            self.binding = {**self.devices, "disposable_target": True, **{k:review[k] for k in
                ("request_id","policy_sha256","selection_sha256","enrollment_sha256","prior_generation_sha256")}}
            self.actual = self.bundle["custody"]["target_projection"]
        require(self.binding is not None)
        require(dict(pins) == self.binding)
        require(callable(guard) and guard() is True)
        self.mount_guard = guard
        self.used = True
        self.deadline = min(self.deadline, deadline)
        # Recheck after the potentially long staging interval, still read-only.
        if not self.streaming:
            self._preflight(self.actual)
        with ExitStack() as stack:
            if self.streaming:
                workspace = self.runtime.supervisor.private_directory(self.bundle["workspace"])
                attempt = self.runtime.supervisor.private_directory(workspace/("attempt-"+review["request_id"]))
                directory = attempt/"assembly"
                directory.mkdir(mode=0o700)
                stack.callback(directory.rmdir)
                old = self.paths
                stack.callback(setattr,self,"paths",old)
                self.paths = {name:directory/name for name in ("root","firmware")}
                for path in self.paths.values():
                    path.mkdir(mode=0o700)
                    stack.callback(path.rmdir)
            paths = stack.enter_context(self._pair("rw"))
            _check_capacity(self.runtime, self.bundle, paths, self.actual, self)
            proof = Mounted(self, paths)
            try:
                proof.recheck()
                yield proof
                proof.recheck()
            finally:
                proof.live = False


class Mounted:
    def __init__(self, custodian, paths):
        self.custodian, self.live = custodian, True
        self.target_firmware = paths["firmware"]
        self.target_root = paths["root"]
        self.started = False

    def transfer_identity(self):
        require(self.copy_boundary())
        return [[n,size,seq] for n,(_,_,size,seq) in sorted(self.custodian.opened.items())]

    def prepare_resume(self, pin, check, deadline):
        owner = self.custodian
        require(owner.disposable and not self.started and pin == owner.binding["enrollment_sha256"]
                and owner.binding["disposable_target"] is True)
        self.recheck()
        owner.runtime.supervisor.remaining(deadline)
        self.started = True
        check()
        # FAT timestamps cannot establish continuity. Rebuild firmware.
        _volume(self.target_firmware,owner.parts[0],check,remove=True,disposable=True)
        check()

    def require_capacity(self, retained=None):
        owner=self.custodian
        require(self.started and self.copy_boundary())
        review=owner.bundle["review"]
        for volume,path in owner.paths.items():
            fat=volume=="firmware"
            expected = owner.actual[volume]
            if retained is None or fat:
                owner.runtime.card._empty(path,firmware=fat)
            else:
                expected = dict(bytes=max(0,expected["bytes"]-retained[0]),
                                entries=max(0,expected["entries"]-retained[1]))
            owner.runtime.card._capacity(path,expected,review["target_reserve_bytes"],
                                         review["target_reserve_inodes"],firmware=fat)
        spec=owner.bundle["plan"]["base_capture"]
        fs=os.statvfs(self.target_root)
        used, count = retained or (0,0)
        require(fs.f_bavail*fs.f_frsize>=spec["max_bytes"]-used+review["target_reserve_bytes"]
                and fs.f_favail>=spec["max_inodes"]-count+review["target_reserve_inodes"])
        # An empty filesystem-created directory is not part of the source.
        lost=self.target_root/"lost+found"
        if os.path.lexists(lost):
            lost.rmdir()

    def copy_health(self):
        owner=self.custodian
        require(self.copy_boundary())
        for volume,path in owner.paths.items():
            owner.runtime.card._capacity(path, {"bytes":0, "entries":0},
                owner.bundle["review"]["target_reserve_bytes"],
                owner.bundle["review"]["target_reserve_inodes"],firmware=volume=="firmware")
        return True

    def copy_boundary(self):
        """Only live descriptor identity and private mount bindings during transfer."""
        owner = self.custodian
        require(self.live and owner.streaming and owner.used and owner.live)
        owner.runtime.supervisor.remaining(owner.deadline)
        for number, (fd, path, size, seq) in owner.opened.items():
            require(_block(fd, path, number, size) == seq)
        rows = _mountinfo(_text("/proc/self/mountinfo"))
        _check_mounts(rows, owner.numbers, owner.allowed, allow_shared=not owner.isolated)
        for volume,number in zip(("firmware","root"),owner.parts):
            path=owner.paths[volume]
            require(owner.allowed[number][:3]==(path,owner.enrollment["partitions"][owner.parts.index(number)]["fstype"],"rw")
                    and _number(path.lstat().st_dev)==number)
        return True

    def prepare_replacement(self, pin, check, deadline):
        owner = self.custodian
        require(not self.started and pin == owner.binding["replacement_sha256"])
        self.recheck()
        require(owner.runtime.card.replacement_digest(self.target_root, self.target_firmware,
                                                      owner.enrollment, deadline) == pin)
        self.started = True
        for path, number in zip((self.target_firmware, self.target_root), owner.parts):
            check()
            _volume(path, number, check, remove=True, allow_special=(path == self.target_root))
            check()

    def prepare_disposable(self, pin, check, deadline):
        owner = self.custodian
        require(owner.disposable and not self.started and pin == owner.binding["enrollment_sha256"]
                and owner.binding["disposable_target"] is True)
        self.recheck()
        owner.runtime.supervisor.remaining(deadline)
        self.started = True
        for path, number in zip((self.target_firmware, self.target_root), owner.parts):
            check()
            _volume(path, number, check, remove=True, allow_special=(path == self.target_root), disposable=True)
            check()

    def recheck(self):
        owner = self.custodian
        require(self.live and set(owner.allowed) == set(owner.parts) and
                all(row[2] == "rw" for row in owner.allowed.values()))
        owner.recheck()
        reuse = "replacement_sha256" in owner.binding
        return {**owner.binding, "replacement_authorized": reuse, "post_prepare_capacity_verified": reuse or owner.disposable, "disposable_target_authorized": owner.disposable, "owner_media_scope_held": True, "isolated_mount_namespace_held": owner.isolated,
                "all_namespace_mounts_holders_swap_clear": owner.isolated, "target_health_verified": True,
                "prior_generation_independent": not owner.single, "single_reader_authorized": owner.single,
                "board_power_health_clear": True}


class ArchiveCustody(Custody):
    """Check the caller's mount table for a dedicated archive destination."""

    isolated = False


def build_authorities(bundle, *, runtime):
    return _authorities(Custody, bundle, runtime)


def build_archive_authorities(bundle, *, runtime):
    require(bundle["custody"]["prior_format"] == "disposable-target-v1")
    return _authorities(ArchiveCustody, bundle, runtime)


def _authorities(custody_type, bundle, runtime):
    active = []

    @contextmanager
    def hold_custody(deadline, guard):
        require(not active)
        with custody_type(runtime, bundle, deadline, guard).hold() as custody:
            active.append(custody)
            try:
                yield custody
            finally:
                active.clear()

    @contextmanager
    def media_scope(pins, deadline, *, guard):
        require(len(active) == 1)
        with active[0].writable(pins, deadline, guard) as mounted:
            yield mounted

    return {"media_scope": media_scope, "hold_custody": hold_custody}
