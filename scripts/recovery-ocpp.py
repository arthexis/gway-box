"""Profile and installed owner adapters. Caller owns trusted paths and authenticated imports."""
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
    def __init__(self, owner, restore_sqlite, storage, capture, replay, timeout, *, installed=False):
        self.owner = owner
        self.restore_sqlite = restore_sqlite
        self.storage = storage
        stage, target = isolated(capture,replay)
        self.source = stage/"csms.sqlite3"
        self.target = target/("active-store" if installed else "csms.sqlite3")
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


def installed_group(bundle, group, *, owner, admission, restore_sqlite=None, forwarder_id=None, before_first_ack=False):
    """Compose inside a reviewed owner component, never from profile-supplied code.

    admission is the site's own held application witness (including service
    health). Standalone components supply their native API and that witness.
    """
    from contextlib import contextmanager
    import time

    def require(ok):
        if not ok:
            raise ValueError("OCPP owner binding or replay differs")

    db = group == "ocpp-csms"
    reports = group=="ocpp-reports"
    require(db or reports or group=="ocpp-discover")
    name = group.removeprefix("ocpp-")
    require(callable(admission) and (not db or callable(restore_sqlite)))
    members = {row["id"]:row["members"] for row in bundle["inventory"]["groups"]}
    require(members[group]==[name] and group not in bundle["system_reviews"])
    dependencies = next(row["requires"] for row in bundle["dependencies"]["groups"]
                        if row["id"]==group)
    binding, = [row for row in bundle["selection"]["bindings"] if row["id"]==name]
    require(binding["owner"]==group and binding["method"]=="owner-contract"
            and binding["basis"]["kind"]=="owner-source")
    sources = {row["id"]:Path(row["path"]) for row in binding["selectors"]}
    require(len(sources)==len(binding["selectors"]))
    for path in sources.values():
        require(path.is_absolute() and path.resolve(strict=True)==path
                and path.is_file() and path.stat().st_nlink==1)
    if reports:
        require(set(sources)=={"warehouse","forwarder"} and isinstance(forwarder_id,str)
                and forwarder_id.strip() and len(set(sources.values()))==2
                and all(item["kind"]=="sqlite" for item in binding["selectors"]))
    else:
        selector, = binding["selectors"]
        source = sources[selector["id"]]
        if db:
            require(selector["kind"]=="sqlite" and selector["id"]=="active-store"
                    and source.name==owner.DATABASE_FILENAME and source.parent.parent.name=="schemas")
            storage = source.parents[2]
        else:
            require(selector["kind"]=="file" and owner.discovered_path(source.parent)==source)
            sources = {source.name:source}
    mappings = [m for m in bundle["plan"]["mappings"] if m["resource"]==name]
    require(len(mappings)==len(sources))
    for label,path in sources.items():
        require(dict(group=group,resource=name,source=label,destination=str(path.relative_to("/")),
                     volume="root") in mappings)
    review = bundle["review"]
    snapshot = None
    checked = False
    active = None
    deadline = 0

    def identity(source):
        info = source.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and not info.st_mode & 0o7002
                and "system.posix_acl_access" not in os.listxattr(source,follow_symlinks=False))
        return info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode

    original = {key:identity(path) for key,path in sources.items()}

    def check():
        require(all(identity(path)==original[key] for key,path in sources.items()))
        require(active is not None and time.monotonic()<deadline)
        proof = active.recheck()
        require(isinstance(proof,dict) and proof.get("group")==group
                and proof.get("request_id")==review["request_id"]
                and all(proof.get(key) is True for key in (
                    "installed_identity_verified","owner_coverage_verified","customer_impact_clear")))
        return proof

    @contextmanager
    def hold(pins, limit):
        nonlocal active, deadline
        require(active is None and pins["group"]==group and pins["request_id"]==review["request_id"])
        with admission(pins,limit) as witness:
            active,deadline = witness,limit
            try:
                check()
                yield witness
            finally:
                active = None

    @contextmanager
    def scope(directory,attempt,held):
        check()
        require(snapshot is None and held.recheck())
        yield active
        check()

    def capture(row,captured,restored,remaining,proof):
        nonlocal snapshot
        require(row==binding and snapshot is None and proof.recheck())
        check()
        limit = min(deadline,time.monotonic()+min(30,remaining))
        if reports:
            pin = owner.capture_pair(sources["warehouse"],sources["forwarder"],captured,
                                     node_id=forwarder_id,deadline=limit,before_first_ack=before_first_ack)
            require(proof.recheck())
            owner.restore_pair(captured,restored,node_id=forwarder_id,expected=pin,deadline=limit)
            for label in sources:
                (restored/(label+".sqlite")).rename(restored/label)
            adapter = None
        else:
            captured.mkdir(mode=0o700)
            restored.mkdir(mode=0o700)
            if db:
                require(owner.active_storage(storage_root=storage,deadline=limit)==source.parent)
                adapter = Evidence(owner,restore_sqlite,storage,captured,restored,limit-time.monotonic(),
                                   installed=True)
            else:
                adapter = Discovery(owner,source.parent,captured,restored)
            pin = adapter.capture()
            if db:
                require(owner.active_storage(storage_root=storage,deadline=limit)==source.parent)
                adapter.timeout = limit-time.monotonic()
            require(time.monotonic()<limit and proof.recheck())
            adapter.restore(pin)
            require(time.monotonic()<limit and proof.recheck())
            if db:
                adapter.timeout = min(30,limit-time.monotonic())
            require(adapter.verify())
        check()
        for label,path in sources.items():
            meta = original[label]
            with (restored/label).open("rb") as handle:
                os.fchown(handle.fileno(),meta[2],meta[3])
                os.fchmod(handle.fileno(),stat.S_IMODE(meta[4]))
                os.fsync(handle.fileno())
        snapshot = (adapter,pin,restored)

    def verify(restored,prior):
        nonlocal checked
        check()
        adapter,pin,path = snapshot
        require(dict(restored)=={name:path} and set(prior)==set(dependencies))
        verify_files({key:path/key for key in sources},pin,deadline)
        require(reports or adapter.restored)
        checked = True
        return True

    def verify_files(files,pin,limit):
        for key,path in files.items():
            meta = path.lstat()
            require(identity(sources[key])==original[key] and stat.S_ISREG(meta.st_mode)
                    and meta.st_nlink==1 and (meta.st_uid,meta.st_gid,meta.st_mode)==original[key][2:])
        if reports:
            owner.verify_pair(files["warehouse"],files["forwarder"],node_id=forwarder_id,
                              expected=pin,deadline=limit)
            return
        path, = files.values()
        if db:
            require(not any(os.path.lexists(str(path)+suffix) for suffix in ("-wal","-shm","-journal")))
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            require(os.path.samestat(os.fstat(stream.fileno()),meta))
            while block := stream.read(1024*1024):
                require(time.monotonic()<limit)
                digest.update(block)
        require(path.lstat().st_ctime_ns==meta.st_ctime_ns and digest.hexdigest()==pin)

    def assembled(directory,result,limit):
        require(checked and result["request_id"]==review["request_id"]
                and result["plan_sha256"]==review["assembly_plan_sha256"])
        direct = result.get("status")=="direct-candidate"
        if direct:
            require(Path(result["direct_root"])==Path(directory))
        root = Path(directory) if direct else Path(directory)/"root"
        files = {key:root/path.relative_to("/") for key,path in sources.items()}
        for key,destination in files.items():
            require(destination.resolve(strict=True)==destination and destination.is_file()
                    and not os.path.samefile(sources[key],destination))
        adapter,pin,_ = snapshot
        require(time.monotonic()<min(deadline,limit))
        verify_files(files,pin,min(deadline,limit))
        if group=="ocpp-discover":
            require(adapter._read(files[source.name].parent)==adapter.expected)
        return time.monotonic()<min(deadline,limit)

    return dict(hold_admission=hold,scope=scope,captures={name:capture},sqlite_sets=[],
                verify=verify,verify_assembled=assembled)


def build_authorities(bundle):
    """Installed component entry point for an authenticated OCPP package.

    A separately reviewed site fragment supplies owner_services in these
    same pinned bytes. Never resolve code from a profile or a selector.
    """
    group = Path(__file__).stem.removeprefix("group-")
    services = globals().get("owner_services")
    if group not in ("ocpp-csms","ocpp-discover","ocpp-reports") or not callable(services):
        raise ValueError("reviewed OCPP owner services required")
    return installed_group(bundle,group,**services(bundle,group))


def unconfigured_discover_verifier(owner, *, persistent_dir, runtime_dir, receipt_expected, live_table):
    """Optional site guard for an explicitly reviewed receipt-free installation."""
    def check():
        decision = owner.inspect_recovery(persistent_dir=persistent_dir,runtime_dir=runtime_dir,
                                          receipt_expected=receipt_expected,live_table=live_table)
        if decision!="unconfigured":
            raise ValueError("Discover absence is not authorized")
    check()

    def verify(root):
        check()
        return owner.verify_unconfigured_copy(root)

    return verify
