"""Held Debian package exclusion and bounded local resource admission.

This root-side primitive acquires existing POSIX lock inodes used by apt/dpkg;
it never creates locks, stops a package manager, changes privileges, or
asserts the separate Remote/AgentOps/customer/physical-media authority.
A trusted coordinator must compose both sides and retain their lifetimes.
"""
from contextlib import contextmanager
import fcntl
import math
import os
from pathlib import Path
import re
import stat

PACKAGE_LOCKS = (
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/apt/lists/lock",
    "/var/cache/apt/archives/lock",
)
LIMIT = 256 * 1024


class Deferred(ValueError):
    pass


def _read(path):
    with Path(path).open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if not raw or len(raw) > LIMIT:
        raise Deferred("local observation unavailable or oversized")
    try:
        return raw.decode("ascii")
    except UnicodeError:
        raise Deferred("invalid local observation") from None


def _safe_parent(path, uid):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise Deferred("canonical package lock parent required")
    for item in (path, *path.parents):
        info = item.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, uid} or info.st_mode & 0o022:
            raise Deferred("unsafe package lock parent")


def _named(path, fd, uid):
    named, held = path.lstat(), os.fstat(fd)
    if (not stat.S_ISREG(held.st_mode) or held.st_uid != uid
            or held.st_mode & 0o022 or held.st_nlink != 1
            or (named.st_dev, named.st_ino) != (held.st_dev, held.st_ino)):
        raise Deferred("existing package lock identity changed")
    return held


def _posix_held(raw, bindings, pid):
    """Require an exact full-file POSIX WRITE record for every locked inode."""
    live = set()
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) != 8 or parts[1:4] != ["POSIX", "ADVISORY", "WRITE"]:
            continue
        if parts[4] != str(pid) or parts[6:] != ["0", "EOF"]:
            continue
        try:
            major, minor, inode = parts[5].split(":")
            live.add((int(major, 16), int(minor, 16), int(inode)))
        except ValueError:
            raise Deferred("package lock observation malformed") from None
    return all((os.major(dev), os.minor(dev), ino) in live for dev, ino in bindings)


class _PackageWitness:
    def __init__(self, recheck):
        self._recheck = recheck
        self._live = True

    def recheck(self):
        if not self._live:
            raise Deferred("package locks no longer held")
        self._recheck()
        return {"root_package_lock_held": True, "whole_box_admitted": False}

    def close(self):
        self._live = False


@contextmanager
def _hold_package_locks(paths, *, uid, safe_parent, observe_locks):
    """Internal fixture seam; public API fixes root and the Debian paths."""
    if os.geteuid() != uid or len(paths) != len(set(paths)) or not paths:
        raise Deferred("exact package lock owner required")
    fds, bindings = [], []
    pid = os.getpid()
    witness = None
    try:
        for path in map(Path, paths):
            safe_parent(path.parent, uid)
            fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            fds.append((path, fd))
            info = _named(path, fd, uid)
            binding = (info.st_dev, info.st_ino)
            if binding in bindings:
                raise Deferred("duplicate package lock inode")
            try:
                # apt/dpkg use process-associated POSIX fcntl locks, not flock.
                fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Deferred("package manager busy") from None
            bindings.append(binding)

        def check():
            if os.getpid() != pid or os.geteuid() != uid:
                raise Deferred("package lock process changed")
            for (path, fd), binding in zip(fds, bindings):
                safe_parent(path.parent, uid)
                info = _named(path, fd, uid)
                if (info.st_dev, info.st_ino) != binding:
                    raise Deferred("package lock inode changed")
            # POSIX locks can be lost by closing another fd to the same inode.
            # An open fd alone is insufficient; require the kernel lock record.
            if not _posix_held(observe_locks(), bindings, pid):
                raise Deferred("package lock no longer observed")

        witness = _PackageWitness(check)
        witness.recheck()
        yield witness
        witness.recheck()
    finally:
        if witness is not None:
            witness.close()
        for _, fd in reversed(fds):
            os.close(fd)


@contextmanager
def hold_debian_packages():
    """Run only in the reviewed root-side coordinator, never in a node job."""
    if os.getuid() != 0 or os.geteuid() != 0:
        raise Deferred("root package exclusion requires the existing root authority")
    with _hold_package_locks(PACKAGE_LOCKS, uid=0, safe_parent=_safe_parent,
                             observe_locks=lambda: _read("/proc/locks")) as proof:
        yield proof


def _positive_int(value):
    if type(value) is not int or not 0 < value <= 2**63 - 1:
        raise ValueError("positive capacity bound required")
    return value


def _pressure(raw):
    found = {}
    for line in raw.splitlines():
        fields = line.split()
        if len(fields) != 5 or fields[0] not in {"some", "full"} or fields[0] in found:
            raise Deferred("pressure observation malformed")
        values = {}
        for field in fields[1:]:
            try:
                key, value = field.split("=", 1)
                if key in values or key not in {"avg10", "avg60", "avg300", "total"}:
                    raise ValueError()
                if key == "total":
                    if not value.isascii() or not value.isdigit():
                        raise ValueError()
                    values[key] = int(value)
                else:
                    n = float(value)
                    if not math.isfinite(n) or not 0 <= n <= 100:
                        raise ValueError()
                    values[key] = n
            except ValueError:
                raise Deferred("pressure observation malformed") from None
        if len(values) != 4:
            raise Deferred("pressure observation incomplete")
        found[fields[0]] = values
    if "some" not in found:
        raise Deferred("pressure observation incomplete")
    return found


def _memory(raw):
    values = re.findall(r"^MemAvailable:\s+([0-9]+) kB$", raw, flags=re.M)
    if len(values) != 1:
        raise Deferred("available memory unknown")
    return int(values[0]) * 1024


class ResourceBudget:
    """Independent reviewed bounds, not inferred from nominal media size.

    The caller must obtain fresh board power/thermal and customer-impact
    evidence from their owners; this class measures local PSI/memory/space.
    """
    def __init__(self, *, min_memory_bytes, cpu_some_avg10, io_some_avg10,
                 io_full_avg10, memory_full_avg10, required_bytes,
                 reserve_bytes, required_inodes, reserve_inodes):
        self.min_memory = _positive_int(min_memory_bytes)
        self.required_bytes = _positive_int(required_bytes)
        self.reserve_bytes = _positive_int(reserve_bytes)
        self.required_inodes = _positive_int(required_inodes)
        self.reserve_inodes = _positive_int(reserve_inodes)
        self.limits = {"cpu": {"some": cpu_some_avg10},
                       "io": {"some": io_some_avg10, "full": io_full_avg10},
                       "memory": {"full": memory_full_avg10}}
        for kinds in self.limits.values():
            for value in kinds.values():
                if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 100:
                    raise ValueError("invalid pressure limit")

    def observe(self, staging, *, binding=None, initial=False, read=_read, statvfs=os.statvfs):
        directory = Path(staging)
        info = directory.lstat()
        if (not directory.is_absolute() or directory.resolve(strict=True) != directory
                or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise Deferred("private staging filesystem unavailable")
        current = (info.st_dev, info.st_ino)
        if binding is not None and current != binding:
            raise Deferred("private staging binding changed")
        if _memory(read("/proc/meminfo")) < self.min_memory:
            raise Deferred("available memory below reviewed bound")
        for resource, limits in self.limits.items():
            observed = _pressure(read("/proc/pressure/" + resource))
            for kind, maximum in limits.items():
                if kind not in observed or observed[kind]["avg10"] > maximum:
                    raise Deferred("resource pressure exceeds reviewed bound")
        fs = statvfs(directory)
        available_bytes = fs.f_bavail * fs.f_frsize
        available_inodes = fs.f_favail
        if (fs.f_frsize <= 0 or available_bytes < self.reserve_bytes + (self.required_bytes if initial else 0)
                or available_inodes < self.reserve_inodes + (self.required_inodes if initial else 0)):
            raise Deferred("measured staging capacity below reviewed bound")
        after = directory.lstat()
        if (after.st_dev, after.st_ino) != current:
            raise Deferred("private staging binding changed")
        return {"resource_pressure_clear": True, "private_staging_storage_verified": True,
                "staging_binding": current, "initial_budget_verified": initial,
                "power_verified": False, "customer_impact_clear": False,
                "whole_box_admitted": False}
