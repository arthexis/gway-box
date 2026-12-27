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


def isolated(capture, replay):
    stage, target = private(capture), private(replay)
    if (stage.is_relative_to(target) or target.is_relative_to(stage)
            or os.path.samefile(stage,target)):
        raise ValueError("separate staging and replay directories required")
    return stage,target


class Evidence:
    """One database snapshot via the installed CSMS owner. Never open the live DB."""
    def __init__(self, owner, restore_sqlite, storage, capture, replay, timeout):
        self.owner = owner
        self.restore_sqlite = restore_sqlite
        self.storage = storage
        stage, target = isolated(capture,replay)
        self.source = stage/"csms.sqlite3"
        self.target = target/"csms.sqlite3"
        if os.path.lexists(self.target):
            raise FileExistsError("existing replay")
        self.timeout = timeout
        self.expected = None
        self.restored = False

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
        self.restored = True

    def verify(self):
        if not self.restored or self.expected is None:
            return False
        self.owner.reconcile_snapshot(self.target,expected_sha256=self.expected,timeout=self.timeout)
        return True


class Discovery:
    """Restore the owner's durable redirect record only. No network changes."""
    def __init__(self, owner, state, capture, replay):
        self.owner = owner
        self.state = Path(state)
        self.stage, self.target = isolated(capture,replay)
        if os.path.lexists(owner.discovered_path(self.target)):
            raise FileExistsError("existing replay")
        self.expected = None
        self.restored = False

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
        self.restored = True

    def verify(self):
        return self.restored and self.expected is not None and self._read(self.target)==self.expected
