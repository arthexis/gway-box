"""Offline profile adapters. Caller owns trusted paths and authenticated imports."""
from pathlib import Path
import hashlib
import os
import stat


def private(path):
    path = Path(path)
    st = path.lstat()
    if (path.resolve(strict=True) != path or not stat.S_ISDIR(st.st_mode)
            or st.st_uid != os.geteuid() or st.st_mode & 0o077):
        raise ValueError("private isolated directory required")
    return path


class Evidence:
    """One database snapshot via the installed CSMS owner. Never open the live DB."""
    def __init__(self, owner, restore_sqlite, storage, capture, replay, timeout):
        self.owner = owner
        self.restore_sqlite = restore_sqlite
        self.storage = storage
        self.source = private(capture)/"csms.sqlite3"
        self.target = private(replay)/"csms.sqlite3"
        self.timeout = timeout
        self.expected = None

    def capture(self):
        proof = self.owner.snapshot_active_evidence(self.storage,self.source,timeout=self.timeout)
        if (proof.get("canonical_schema_handoff_verified") is not True
                or proof.get("active_schema_rechecked") is not True):
            raise ValueError("CSMS active storage not confirmed")
        self.expected = proof["sha256"]
        return self.expected

    def restore(self, pin):
        if self.expected is None or self.expected != pin:
            raise ValueError("wrong CSMS snapshot")
        self.owner.reconcile_snapshot(self.source,expected_sha256=pin,timeout=self.timeout)
        self.restore_sqlite(self.source,self.target,pin,timeout=self.timeout)

    def verify(self):
        if self.expected is None:
            return False
        self.owner.reconcile_snapshot(self.target,expected_sha256=self.expected,timeout=self.timeout)
        return True


class Discovery:
    """Restore the owner's durable redirect record only. No network changes."""
    def __init__(self, owner, state, capture, replay):
        self.owner = owner
        self.state = Path(state)
        self.stage = private(capture)
        self.target = private(replay)
        self.expected = None

    def _read(self, directory):
        path = self.owner.discovered_path(directory)
        info = path.lstat()
        if (path.resolve(strict=True)!=path or not stat.S_ISREG(info.st_mode)
                or info.st_size>1024*1024 or info.st_mode & 0o022):
            raise ValueError("invalid Discover receipt")
        receipt = self.owner.load_discovered(directory)
        self.owner.validate_discovered_redirect(receipt)
        after = path.lstat()
        if not os.path.samestat(info,after) or info.st_ctime_ns!=after.st_ctime_ns:
            raise ValueError("Discover receipt changed")
        return receipt

    def capture(self):
        receipt = self._read(self.state)
        self.owner.persist_discovered(self.stage,receipt)
        if self._read(self.stage)!=receipt:
            raise ValueError("Discover capture mismatch")
        self.expected = receipt
        return hashlib.sha256(self.owner.discovered_path(self.stage).read_bytes()).hexdigest()

    def restore(self, pin):
        receipt = self._read(self.stage)
        if (receipt!=self.expected or
                hashlib.sha256(self.owner.discovered_path(self.stage).read_bytes()).hexdigest()!=pin):
            raise ValueError("Discover capture changed")
        self.owner.persist_discovered(self.target,receipt)

    def verify(self):
        return self.expected is not None and self._read(self.target)==self.expected
