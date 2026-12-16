"""Disposable coordinated snapshot-set acceptance, not live backup admission.

The fixture owner supplies a trusted boundary and the application-specific
restore invariant. A callback or receipt is not production authority.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

ID = re.compile(r"[a-zA-Z0-9_-]{1,96}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")


def digest_file(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size <= 0:
            raise ValueError("unsafe staged snapshot")
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("staged snapshot changed")
        return before.st_size, digest.hexdigest()


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def capture_fixture_set(destination, captures, *, boundary, verify_restored):
    """Capture and validate a disposable set, publishing a receipt only at end.

    The supplied boundary must exclude *all* fixture writers for its lifetime.
    Each capture writes one new snapshot and returns size and digest. The
    supplied verifier must restore into separate fixture paths and independently
    check the coupled invariant. Neither is callable from an operational CLI.
    """
    destination = Path(destination)
    st = destination.parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ValueError("private staging parent required")
    if (type(captures) is not dict or not 2 <= len(captures) <= 64
            or not all(type(k) is str and ID.fullmatch(k) and callable(v)
                       for k, v in captures.items())):
        raise ValueError("invalid component captures")
    destination.mkdir(mode=0o700)
    sync_dir(destination.parent)
    records = {}
    # Only the fixture owner supplies this context; no new reservation store.
    with boundary:
        for name, capture in captures.items():
            path = destination / (name + ".snapshot")
            receipt = capture(path)
            actual = digest_file(path)
            if (type(receipt) is not dict or type(receipt.get("bytes")) is not int
                    or not isinstance(receipt.get("sha256"), str)
                    or not HEX.fullmatch(receipt["sha256"])
                    or actual != (receipt["bytes"], receipt["sha256"])):
                raise ValueError("capture receipt mismatch")
            records[name] = {"path": path.name, "bytes": actual[0], "sha256": actual[1]}
        # The verifier gets paths only, not mutable receipt objects.
        if verify_restored({name: destination / row["path"] for name, row in records.items()}) is not True:
            raise ValueError("coupled restore invariant failed")
        for row in records.values():
            if digest_file(destination / row["path"]) != (row["bytes"], row["sha256"]):
                raise ValueError("snapshot changed during restore validation")
    # A failed boundary exit must not publish a receipt.
    receipt = {"schema_version": 1, "scope": "disposable-fixture",
               "components": records, "verified_ns": time.time_ns(),
               "fixture_restore_invariant_verified": True,
               "production_quiescence_verified": False,
               "production_last_good": False, "install_authorized": False}
    raw = (json.dumps(receipt, sort_keys=True) + "\n").encode()
    pending = destination / ".receipt.pending"
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.link(pending, destination / "receipt.json", follow_symlinks=False)
    pending.unlink()
    sync_dir(destination)
    return {**receipt, "receipt_sha256": hashlib.sha256(raw).hexdigest()}
