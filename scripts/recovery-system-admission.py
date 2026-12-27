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
import time

PACKAGE_LOCKS = (
    "/var/lib/dpkg/lock-frontend",
    "/var/lib/dpkg/lock",
    "/var/lib/apt/lists/lock",
    "/var/cache/apt/archives/lock",
)
LIMIT = 256 * 1024


class Deferred(ValueError):
    pass


class LoadPressure(Deferred):
    """A valid observation exceeded a load limit. Never an identity or capacity error."""


class PagingDeferred(LoadPressure):
    """Record all simultaneous limit violations without exporting process data."""
    def __init__(self, faults, reclaim, reads, writes):
        super().__init__("memory paging activity exceeds reviewed bound")
        self.counters = (faults, reclaim, reads, writes)


class SwapReadDeferred(LoadPressure):
    """Only swap reads exceeded their limit. No swap writes or direct reclaim."""


class AggregateCPUDeferred(LoadPressure):
    """The reviewed whole-node CPU activity bound was exceeded."""


def pressure_sample(exc):
    # Public fields are fixed. No exception strings, paths or process names.
    names = ("pgmajfault","pgscan_direct","pswpin","pswpout")
    if type(exc) is PagingDeferred:
        reason = "+".join(k for k,v in zip(names,exc.counters) if v)
    elif type(exc) is SwapReadDeferred:
        reason = "pswpin"
    elif type(exc) is AggregateCPUDeferred:
        reason = "cpu"
    else:
        reason = {"CPU I/O wait exceeds reviewed bound":"iowait",
                  "block activity exceeds reviewed bound":"block",
                  "instantaneous activity exceeds reviewed bound":"run-queue-or-disk",
                  "resource pressure exceeds reviewed bound":"psi"}.get(
                      exc.args[0] if exc.args and type(exc.args[0]) is str else "", "load")
    result = {"reason":reason}
    sample = getattr(exc,"sample",{})
    for key in (*names,"sample_us","available_bytes","swap_used_bytes"):
        if type(sample) is dict and type(sample.get(key)) is int and 0<=sample[key]<2**64:
            result[key] = sample[key]
    return result


def _read(path):
    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(LIMIT + 1)
    except OSError:
        raise Deferred("local observation unavailable") from None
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


def _counter(value):
    if not isinstance(value,str) or not value.isascii() or not value.isdigit() or len(value)>20:
        raise Deferred("invalid kernel activity counter")
    number=int(value)
    if number>=2**64:
        raise Deferred("kernel activity counter outside bound")
    return number


def _activity_snapshot(read):
    """Whole-node Linux counters. Not PSI or a measurement of stall time."""
    cpus, tasks = {}, {}
    for line in read("/proc/stat").splitlines():
        fields=line.split()
        if not fields:
            continue
        key=fields[0]
        if re.fullmatch(r"cpu[0-9]+",key):
            if key in cpus or len(fields)<9:
                raise Deferred("CPU activity observation incomplete")
            # guest/guest_nice are already included in user/nice.
            cpus[key]=tuple(_counter(v) for v in fields[1:9])
        elif key in ("procs_running","procs_blocked"):
            if key in tasks or len(fields)!=2:
                raise Deferred("task activity observation malformed")
            tasks[key]=_counter(fields[1])
    if not cpus or set(tasks)!={"procs_running","procs_blocked"}:
        raise Deferred("CPU/task activity unavailable")
    vm={}
    names={"pgmajfault","pswpin","pswpout","pgscan_direct"}
    for line in read("/proc/vmstat").splitlines():
        fields=line.split()
        if fields and fields[0] in names:
            if len(fields)!=2 or fields[0] in vm:
                raise Deferred("memory activity observation malformed")
            vm[fields[0]]=_counter(fields[1])
    if set(vm)!=names:
        raise Deferred("memory activity unavailable")
    disks={}
    devnos=set()
    for line in read("/proc/diskstats").splitlines():
        fields=line.split()
        if len(fields)<14 or not re.fullmatch(r"[A-Za-z0-9_.!+-]+",fields[2]):
            raise Deferred("block activity observation malformed")
        key=(_counter(fields[0]),_counter(fields[1]),fields[2])
        if key[:2] in devnos:
            raise Deferred("ambiguous block activity")
        devnos.add(key[:2])
        # in-flight, milliseconds doing I/O, weighted milliseconds doing I/O.
        disks[key]=tuple(_counter(fields[i]) for i in (11,12,13))
    if not disks:
        raise Deferred("block activity unavailable")
    return cpus,tasks,vm,disks


def _activity_delta(before,after,elapsed,limits,*,continuity_only=False):
    cpus,_,vm,disks=before
    next_cpus,_,next_vm,next_disks=after
    if set(cpus)!=set(next_cpus) or set(disks)!=set(next_disks):
        raise Deferred("kernel activity topology changed")
    if not 0<elapsed or (elapsed>3 and not continuity_only):
        raise Deferred("kernel activity sample interval unavailable")
    busy_ticks=total_ticks=0
    for key,old in cpus.items():
        change=[b-a for a,b in zip(old,next_cpus[key])]
        total=sum(change)
        if any(v<0 for v in change):
            raise Deferred("CPU activity counter reset")
        if elapsed>=1 and not continuity_only:
            if not total:
                raise Deferred("CPU activity sample did not advance")
            busy_ticks+=total-change[3]-change[4]
            total_ticks+=total
            wait=100*change[4]/total
            # A core blocked on I/O is still independent pressure.
            if wait>limits["cpu_iowait_pct"]:
                raise LoadPressure("CPU I/O wait exceeds reviewed bound")
    # Busy time is a whole-node capacity observation, not an individual
    # core veto. Weight by real counter advancement, not the mean of ratios.
    if elapsed>=1 and not continuity_only and 100*busy_ticks>limits["cpu_busy_pct"]*total_ticks:
        raise AggregateCPUDeferred("aggregate CPU activity exceeds reviewed bound")
    delta={k:next_vm[k]-v for k,v in vm.items()}
    if any(v<0 for v in delta.values()):
        raise Deferred("memory activity counter reset")
    for key,old in disks.items():
        new=next_disks[key]
        busy,weighted=new[1]-old[1],new[2]-old[2]
        if busy<0 or weighted<0:
            raise Deferred("block activity counter reset")
        if elapsed>=1 and not continuity_only and (busy/(elapsed*10)>limits["disk_busy_pct"]
                or weighted/(elapsed*1000)>limits["disk_queue"]):
            raise LoadPressure("block activity exceeds reviewed bound")
    if elapsed>=1 and not continuity_only:
        faults = delta["pgmajfault"]/elapsed > limits["major_faults_per_second"]
        reclaim = delta["pgscan_direct"]/elapsed > limits["direct_reclaim_pages_per_second"]
        swap = (delta["pswpin"]+delta["pswpout"])/elapsed > limits["swap_pages_per_second"]
        if faults or reclaim or swap:
            if not (reclaim or faults or delta["pswpout"] or delta["pgscan_direct"]):
                error = SwapReadDeferred("swap reads exceed reviewed bound")
            else:
                error = PagingDeferred(faults, reclaim, swap and delta["pswpin"] > 0,
                                       swap and delta["pswpout"] > 0)
            error.sample = dict(delta,sample_us=round(elapsed*1_000_000))
            raise error


# Only isolated, low-rate paging is eligible for one additional measurement.
# 64 KiB/s includes one 64 KiB page or sixteen 4 KiB pages per second.
PAGING_CONFIRM_BYTES_PER_SECOND = 64 * 1024
PAGING_HEADROOM = 512 * 1024**2


def _small_paging_burst(exc):
    if isinstance(exc, PagingDeferred) and exc.counters[0]:
        return False  # A major fault rate violation still pauses immediately.
    delta = exc.sample
    pages = delta["pswpin"] + delta["pswpout"] + delta["pgscan_direct"]
    return (pages * os.sysconf("SC_PAGE_SIZE") * 1_000_000
            <= PAGING_CONFIRM_BYTES_PER_SECOND * delta["sample_us"])


class ActivityGuard:
    """Explicit independent alternative for hosts without enabled PSI.

    Samples all visible CPUs and block devices, root/stage block identity,
    run queue, blocked tasks, swap/reclaim and major faults. The thresholds
    are independently reviewed activity limits, never converted PSI limits.
    """
    FIELDS={"cpu_busy_pct","cpu_iowait_pct","disk_busy_pct","disk_queue",
            "runnable_per_cpu","blocked_tasks","major_faults_per_second",
            "swap_pages_per_second","direct_reclaim_pages_per_second"}

    def __init__(self, limits):
        if type(limits) is not dict or set(limits)!=self.FIELDS:
            raise ValueError("exact independent activity bounds required")
        for k,v in limits.items():
            maximum=100 if k.endswith("_pct") else 10**9
            if type(v) not in (int,float) or not math.isfinite(v) or not 0<=v<=maximum:
                raise ValueError("invalid independent activity bound")
        self.limits=dict(limits)
        self.last=None
        self.rejected=None

    def _sample(self,read,clock,required_devices):
        start=clock()
        result=_activity_snapshot(read)
        end=clock()
        if not math.isfinite(start) or not math.isfinite(end) or not 0<=end-start<=0.5:
            raise Deferred("kernel activity snapshot too slow")
        cpus,tasks,_,disks=result
        if not required_devices<={k[:2] for k in disks}:
            raise Deferred("root/staging block activity unavailable")
        if (tasks["procs_running"]/len(cpus)>self.limits["runnable_per_cpu"]
                or tasks["procs_blocked"]>self.limits["blocked_tasks"]
                or any(v[0]>self.limits["disk_queue"] for v in disks.values())):
            previous = self.rejected or self.last
            if previous is not None:
                then, old = previous
                _activity_delta(old,result,end-then,self.limits,continuity_only=True)
            self.rejected=(end,result)
            raise LoadPressure("instantaneous activity exceeds reviewed bound")
        return end,result

    def observe(self,read,staging_device,*,clock=time.monotonic,sleep=time.sleep):
        required={(os.major(d),os.minor(d)) for d in (staging_device,os.stat("/").st_dev)}
        now,sample=self._sample(read,clock,required)
        # A rejected sample can prove continuity only. Never use it as
        # a recent successful observation or skip the next full interval.
        if self.rejected is not None:
            then,old=self.rejected
            _activity_delta(old,sample,now-then,self.limits,continuity_only=True)
        elif self.last is not None:
            then,old=self.last
            elapsed=now-then
            # Reject topology/counter discontinuity even for rapid rechecks.
            # A long idle gap requires a fresh short sample, not an average
            # across the whole gap.
            if elapsed<=0 or not math.isfinite(elapsed):
                raise Deferred("kernel activity clock did not advance")
            if elapsed<=3:
                try:
                    _activity_delta(old,sample,elapsed,self.limits)
                except LoadPressure:
                    self.rejected=(now,sample)
                    raise
                if elapsed>=1:
                    self.last=(now,sample)
                # The previous verified window is at most one second old.
                return
            # Verify continuity without treating a long-window average as
            # evidence about current activity.
            _activity_delta(old,sample,elapsed,self.limits,continuity_only=True)
        self._window(now, sample, read, required, clock, sleep)

    def confirm(self, read, staging_device, clock, sleep):
        # Start at the rejected observation itself so the two intervals
        # are contiguous. Only a completely clear window can admit work.
        required = {(os.major(d), os.minor(d)) for d in (staging_device, os.stat("/").st_dev)}
        self._window(*self.rejected, read, required, clock, sleep)

    def _window(self, now, sample, read, required, clock, sleep):
        sleep(1.05)
        later,new=self._sample(read,clock,required)
        if later-now<1:
            raise Deferred("kernel activity sample too short")
        try:
            _activity_delta(sample,new,later-now,self.limits)
        except LoadPressure:
            self.rejected=(later,new)
            raise
        self.rejected=None
        self.last=(later,new)


class ResourceBudget:
    """Independent reviewed bounds, not inferred from nominal media size.

    PSI is the default. The explicit activity mode is a different measured
    admission policy: never automatically fall back when PSI is unavailable.
    The caller still needs actual board/power and customer-impact authority.
    """
    def __init__(self, *, min_memory_bytes, required_bytes, reserve_bytes,
                 required_inodes, reserve_inodes, cpu_some_avg10=None,
                 io_some_avg10=None, io_full_avg10=None, memory_full_avg10=None,
                 pressure_mode="psi", activity_limits=None, capacity_projection=None):
        self.min_memory = _positive_int(min_memory_bytes)
        self.required_bytes = _positive_int(required_bytes)
        self.reserve_bytes = _positive_int(reserve_bytes)
        self.required_inodes = _positive_int(required_inodes)
        self.reserve_inodes = _positive_int(reserve_inodes)
        self.pressure_mode=pressure_mode
        self.capacity_projection=capacity_projection
        self.activity=None
        self.limits = {"cpu": {"some": cpu_some_avg10},
                       "io": {"some": io_some_avg10, "full": io_full_avg10},
                       "memory": {"full": memory_full_avg10}}
        if pressure_mode=="psi":
            if activity_limits is not None:
                raise ValueError("no implicit activity fallback for PSI")
            for kinds in self.limits.values():
                for value in kinds.values():
                    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 100:
                        raise ValueError("invalid pressure limit")
        elif pressure_mode=="activity":
            if any(v is not None for kinds in self.limits.values() for v in kinds.values()):
                raise ValueError("activity and PSI thresholds must not be mixed")
            self.activity=ActivityGuard(activity_limits)
        else:
            raise ValueError("unknown pressure admission policy")

    def validate_projection(self, bindings):
        """Validate all owner-supplied resource bounds before provider import."""
        p=self.capacity_projection
        if (type(p) is not dict or set(p)!={"resources","metadata_bytes","metadata_inodes"}
                or type(p["resources"]) is not dict or set(p["resources"])!=set(bindings)):
            raise Deferred("complete reviewed staging projection unavailable")
        payload=_positive_int(p["metadata_bytes"])
        entries=_positive_int(p["metadata_inodes"])
        for name, row in p["resources"].items():
            if type(row) is not dict or set(row)!={"capture_bytes","capture_inodes","restore_bytes",
                                                  "restore_inodes","temporary_bytes","temporary_inodes"}:
                raise Deferred("resource capacity projection incomplete")
            if (name == "worktrees" and
                    bindings[name].get("git_layout", {}).get("transfer") == "direct-v1"):
                n = len(bindings[name]["selectors"])
                if (any(_positive_int(row[k+"_bytes"]) < 512*n or
                        _positive_int(row[k+"_inodes"]) < 2*n+1 for k in ("capture","restore"))
                        or row["temporary_bytes"] < 512 or row["temporary_inodes"] < 1):
                    raise Deferred("staging projection omits direct Git seals")
            payload+=_positive_int(row["capture_bytes"])+2*_positive_int(row["restore_bytes"])
            entries+=_positive_int(row["capture_inodes"])+2*_positive_int(row["restore_inodes"])
            for key in ("temporary_bytes","temporary_inodes"):
                if type(row[key]) is not int or not 0<=row[key]<=2**63-1:
                    raise Deferred("invalid temporary peak projection")
            payload+=row["temporary_bytes"]
            entries+=row["temporary_inodes"]
        return payload,entries

    def verify_projection(self, bindings, base, staging, *, statvfs=os.statvfs, consume_base=False):
        """Bind reviewed capture/restore peaks to actual base allocation.

        Only a caller with an authenticated single-use base plan and a
        verified same-filesystem handoff may omit the additional base copy.
        The existing base occupies storage before this free-space check.
        """
        if type(consume_base) is not bool:
            raise Deferred("invalid base staging strategy")
        payload,entries=self.validate_projection(bindings)
        if set(base)!={"root","firmware"}:
            raise Deferred("base capacity evidence unavailable")
        for part in base.values():
            if (type(part) is not dict or type(part.get("bytes")) is not int or part["bytes"]<0
                    or type(part.get("entries")) is not int or part["entries"]<=0):
                raise Deferred("base capacity evidence unavailable")
            if not consume_base:
                payload+=part["bytes"]
                entries+=part["entries"]
        fs=statvfs(staging)
        if fs.f_frsize<=0:
            raise Deferred("staging allocation unit unavailable")
        # Conservative allocation rounding per entry, plus independently
        # reviewed metadata and temporary peak allowance.
        required=payload+entries*fs.f_frsize
        if self.required_bytes<required or self.required_inodes<entries:
            raise Deferred("reviewed staging budget below generation projection")
        return {"projection_verified":True,"minimum_projected_bytes":required,
                "minimum_projected_inodes":entries}

    def observe(self, staging, *, binding=None, initial=False, read=_read, statvfs=os.statvfs,
                clock=time.monotonic,sleep=time.sleep):
        directory = Path(staging)
        info = directory.lstat()
        if (not directory.is_absolute() or directory.resolve(strict=True) != directory
                or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise Deferred("private staging filesystem unavailable")
        current = (info.st_dev, info.st_ino)
        if binding is not None and current != binding:
            raise Deferred("private staging binding changed")

        def check_capacity():
            fs = statvfs(directory)
            available_bytes = fs.f_bavail * fs.f_frsize
            available_inodes = fs.f_favail
            if (fs.f_frsize <= 0 or available_bytes < self.reserve_bytes + (self.required_bytes if initial else 0)
                    or available_inodes < self.reserve_inodes + (self.required_inodes if initial else 0)):
                raise Deferred("measured staging capacity below reviewed bound")
            after = directory.lstat()
            if (after.st_dev, after.st_ino) != current:
                raise Deferred("private staging binding changed")

        def check_memory():
            available = _memory(read("/proc/meminfo"))
            if available < self.min_memory:
                raise Deferred("available memory below reviewed bound")
            return available

        available = check_memory()
        pressure = None
        try:
            if self.activity is not None:
                recovering = self.activity.rejected is not None
                try:
                    self.activity.observe(read, info.st_dev, clock=clock, sleep=sleep)
                except (PagingDeferred, SwapReadDeferred) as burst:
                    # During a pause, require the usual fresh clear sample.
                    # Keep hard failures and higher rates immediate.
                    floor = self.min_memory + PAGING_HEADROOM
                    if (recovering or available < floor or not _small_paging_burst(burst)
                            or check_memory() < floor):
                        raise
                    check_capacity()
                    self.activity.confirm(read, info.st_dev, clock, sleep)
                    if check_memory() < floor:
                        self.activity.rejected = self.activity.last
                        raise
                else:
                    check_memory()
            else:
                for resource, limits in self.limits.items():
                    observed = _pressure(read("/proc/pressure/" + resource))
                    for kind, maximum in limits.items():
                        if kind not in observed:
                            raise Deferred("pressure observation incomplete")
                        if observed[kind]["avg10"] > maximum:
                            raise LoadPressure("resource pressure exceeds reviewed bound")
        except LoadPressure as exc:
            pressure = exc
            raw = read("/proc/meminfo")
            available = _memory(raw)
            pressure.sample = dict(getattr(exc,"sample",{}),available_bytes=available)
            swap = dict(re.findall(r"^(SwapTotal|SwapFree):\s+([0-9]{1,18}) kB$",raw,re.M))
            if len(swap)==2:
                pressure.sample["swap_used_bytes"] = (int(swap["SwapTotal"])-int(swap["SwapFree"]))*1024
            if available < self.min_memory:
                raise Deferred("available memory below reviewed bound") from None
        check_capacity()
        if pressure is not None:
            raise pressure
        return {"resource_pressure_clear": True, "private_staging_storage_verified": True,
                "pressure_mode":self.pressure_mode,
                "staging_binding": current, "initial_budget_verified": initial,
                "power_verified": False, "customer_impact_clear": False,
                "whole_box_admitted": False}
