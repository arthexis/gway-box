"""Immutable scheduled deferral receipts; not an admission or lease authority.

Only a validated launch may call this adapter. A slot is the UTC opening
instant, independent of policy revisions or daily/one-shot presentation.
An incomplete record is deliberately not repaired or retried automatically.
The directory must be pre-existing private state under a trusted local parent.
"""
import json
import os
from pathlib import Path
import re
import stat
import time

SLOT = re.compile(r"scheduled-[0-9]{8}T[0-9]{6}Z\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
REASONS = frozenset({"local-reservation-unavailable", "insufficient-window"})
LIMIT = 4096


def _expected(slot, digest, estimate, reason):
    if (type(slot) is not str or not SLOT.fullmatch(slot)
            or type(digest) is not str or not DIGEST.fullmatch(digest)
            or type(estimate) is not int or not 0 < estimate <= 86400
            or type(reason) is not str or reason not in REASONS):
        raise ValueError("invalid opportunity receipt")
    return {"schema_version": 1, "opportunity_id": slot,
            "policy_sha256": digest, "estimated_seconds": estimate,
            "status": "deferred", "reason": reason, "backup_admitted": False,
            "live_runner_available": False}


def _private(info, *, directory=False):
    kind = stat.S_ISDIR if directory else stat.S_ISREG
    if (not kind(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600)
            or (not directory and info.st_nlink != 1)):
        raise ValueError("unsafe opportunity state")


def _read(dirfd, name, expected):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dirfd)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        _private(info)
        raw = stream.read(LIMIT + 1)
        after = os.fstat(stream.fileno())
        if (len(raw) > LIMIT or len(raw) != info.st_size
                or (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                != (after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
            raise ValueError("changed or incomplete opportunity receipt")
        record = json.loads(raw)
        # Require canonical encoding: rejects duplicate keys, extra fields,
        # type confusion, partial records and arbitrary diagnostic text.
        if type(record) is not dict:
            raise ValueError("invalid opportunity receipt")
        recorded = record.get("recorded_ns")
        if type(recorded) is not int or recorded <= 0:
            raise ValueError("invalid opportunity timestamp")
        if raw != _encode({**expected, "recorded_ns": recorded}):
            raise ValueError("opportunity receipt conflicts with current request")
        # A racing reader must not report a durable duplicate before the
        # writer's file sync. Sync this same verified descriptor.
        os.fsync(stream.fileno())
        return record


def _encode(record):
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def record_deferral(directory, *, slot, policy_sha256, estimated_seconds, reason):
    """Create one immutable terminal deferral per opening, or verify a duplicate.

    O_EXCL protects against cooperating concurrent processes. If a process
    crashes after creation, the existing partial file is a permanent blocker
    pending independent reconciliation. Never replace, remove, or treat it
    as an admitted or retryable slot. No service or device access occurs.
    """
    expected = _expected(slot, policy_sha256, estimated_seconds, reason)
    directory = Path(directory)
    if not directory.is_absolute() or directory.resolve(strict=True) != directory:
        raise ValueError("canonical private opportunity state required")
    dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _private(os.fstat(dirfd), directory=True)
        name = slot + ".json"
        try:
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=dirfd)
        except FileExistsError:
            record = _read(dirfd, name, expected)
            os.fsync(dirfd)
            return {"outcome": "already-recorded", **record}
        with os.fdopen(fd, "wb") as stream:
            _private(os.fstat(stream.fileno()))
            # Persist the existence of the slot before writing its record.
            # After this sync, interruption leaves an unreconciled slot.
            os.fsync(dirfd)
            record = {**expected, "recorded_ns": time.time_ns()}
            stream.write(_encode(record))
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(dirfd)
        return {"outcome": "recorded", **record}
    finally:
        os.close(dirfd)


def claim_dispatch(directory, *, slot, policy_sha256, estimated_seconds, dispatch_sha256, request_id):
    """Consume the same immutable opening as the development deferral path.

    A successful claim is only a durable intent, not admission or a result.
    Existing deferrals, claims, corrupt records and interrupted creations all
    prohibit this dispatch; no duplicate call may acquire the same opening.
    """
    expected = _expected(slot, policy_sha256, estimated_seconds, "local-reservation-unavailable")
    if (type(dispatch_sha256) is not str or not DIGEST.fullmatch(dispatch_sha256)
            or type(request_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", request_id)):
        raise ValueError("invalid exact dispatch binding")
    record = {k:v for k,v in expected.items() if k not in ("reason","status")}
    record.update(status="dispatch-intent", dispatch_sha256=dispatch_sha256,
                  request_id=request_id, recorded_ns=time.time_ns())
    directory = Path(directory)
    if not directory.is_absolute() or directory.resolve(strict=True) != directory:
        raise ValueError("canonical private opportunity state required")
    dirfd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        _private(os.fstat(dirfd), directory=True)
        fd = os.open(slot+".json", os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,
                     0o600, dir_fd=dirfd)
        with os.fdopen(fd,"wb") as stream:
            _private(os.fstat(stream.fileno()))
            os.fsync(dirfd)
            stream.write(_encode(record))
            stream.flush()
            os.fsync(stream.fileno())
        os.fsync(dirfd)
        return {"opportunity_id":slot,"outcome":"claimed","backup_admitted":False}
    finally:
        os.close(dirfd)
