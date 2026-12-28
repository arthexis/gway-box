"""One guarded source-to-candidate recovery transaction.

Trusted installed owner code supplies authenticated review and live scopes,
not JSON callbacks. No activation, media preparation, or promotion. A failed
or uncertain transaction leaves its durable reservation for reconciliation.
"""
from contextlib import contextmanager, ExitStack
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import time
from types import MappingProxyType

from importlib.util import spec_from_file_location, module_from_spec


def load(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name+".py"))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


notices = load("recovery-notices")
selected = load("recovery-selected-stage")
assembly = load("recovery-assembly")
card = assembly.card
system = load("recovery-system-admission")
bridge = load("recovery-owner-bridge")
timer = load("recovery-timer")
journal = load("recovery-journal")
supervisor = selected.supervisor
digest = selected._digest
RESTORATION_SECONDS = 180

ROOT_FLAGS = ("installed_identity_verified", "owner_coverage_verified",
              "customer_impact_clear", "board_power_health_clear",
              "prior_generation_independent", "target_health_verified",
              "all_namespace_mounts_holders_swap_clear", "target_capacity_verified", "target_empty_preflight_verified")
MEDIA_FLAGS = ("owner_media_scope_held", "isolated_mount_namespace_held",
               "all_namespace_mounts_holders_swap_clear", "target_health_verified",
               "prior_generation_independent", "board_power_health_clear")


class Deferred(ValueError):
    pass


def _proof(held, pins, flags):
    recheck = getattr(held, "recheck", None)
    value = recheck() if callable(recheck) else None
    if (type(value) is not dict or any(value.get(k)!=v for k,v in pins.items())
            or any(value.get(k) is not True for k in flags)):
        raise Deferred("live recovery authority unavailable")
    return value


@contextmanager
def _private_base_writer(parent):
    """Protect only this resumable checkpoint, including before pair creation."""
    directory = supervisor.private_directory(parent.parent)
    path = directory / (".base-writer-" + digest(parent.name))
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise Deferred("unsafe private base writer")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Deferred("private base already being built") from exc
        if not os.path.samestat(info, path.lstat()):
            raise Deferred("private base writer changed")
        yield
    finally:
        os.close(fd)


def _prepare_archive_base(root, bindings, base_root, deadline, guard):
    # Only a reviewed archive-only Kindle binding can invoke this fixed
    # owner callback; no configuration-selected code or arbitrary command.
    if bindings.get("kindle-state", {}).get("kindle_disposition") != "archive-only-v1":
        return
    prepare = getattr(root, "prepare_archive_base", None)
    if not callable(prepare) or guard() is not True or prepare(base_root, deadline, guard) is not True:
        raise Deferred("autonomous archive base preparation unavailable")
    if guard() is not True:
        raise Deferred("archive base custody unavailable")


def _observe(deadline):
    result = subprocess.run(
        ["/usr/bin/lsblk", "--json", "--bytes", "--tree", "--output",
         "PATH,TYPE,TRAN,SIZE,RO,MODEL,SERIAL,FSTYPE,UUID,PARTUUID,MAJ:MIN,MOUNTPOINTS"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        timeout=min(8,supervisor.remaining(deadline)), check=True,
        env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
    if len(result.stdout)>1024*1024:
        raise Deferred("device observation exceeds bound")
    return json.loads(result.stdout,object_pairs_hook=selected.inv.unique_pairs)


def _offline(evidence, enrollment, deadline, guard, observe):
    """No repair. Pin the actual open block devices and require clean checks."""
    for number, (kind, executable, args) in enumerate(
            (("vfat","/usr/sbin/fsck.vfat",["-n"]),
             ("ext4","/usr/sbin/e2fsck",["-f","-n"])),1):
        guard()
        card.media.recheck(evidence,enrollment,observe(deadline))
        path=evidence["device"]+str(number)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
        try:
            info=os.fstat(fd)
            if (not stat.S_ISBLK(info.st_mode)
                    or f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}" != evidence["partition_device_numbers"][number-1]):
                raise Deferred("offline device binding changed")
            result=subprocess.run([executable,*args,f"/proc/self/fd/{fd}"],
                    pass_fds=(fd,),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,timeout=supervisor.remaining(deadline),
                    env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})
            if result.returncode!=0:
                raise Deferred("offline filesystem check not clean")
        finally:
            os.close(fd)
        card.media.recheck(evidence,enrollment,observe(deadline))
        guard()
    return True


def restoration_binding(review, dispatch_sha256):
    return {"schema_version":1,"scope":"installed-service-restoration",
            "request_id":review["request_id"],"dispatch_sha256":dispatch_sha256,
            "review_sha256":digest(review),"owner_runtime_sha256":review["owner_runtime_sha256"]}


def _paced_sample(budget, directory, deadline, revalidate, *, pause=None, progress=None, clock=time.monotonic,
                  sleep=time.sleep, **options):
    """Back off at a safe checkpoint. Never re-enter an effect or renew the deadline."""
    delay = 1.0
    waited = False
    while True:
        try:
            measured = budget.observe(directory, **options)
        except system.LoadPressure as exc:
            if pause is not None:
                pause()
            if clock() + delay + 2.1 >= deadline:
                raise
            waited = True
            if progress is not None:
                progress.pacing_waits = min(999999, getattr(progress, "pacing_waits", 0) + 1)
                progress.waiting(system.pressure_sample(exc), delay)
            sleep(delay)
            revalidate()
            if clock() >= deadline:
                raise
            delay = min(delay * 2, 10.0)
        else:
            if clock() >= deadline:
                raise Deferred("reviewed run window ended")
            if waited and progress is not None:
                progress.resumed()
            return measured


def _initial_budget(budget, workspace, *, deadline, window_open, progress=None,
                    clock=time.monotonic, sleep=time.sleep):
    """Wait only on measured pressure. No work or authority is replayed."""
    def validate():
        if not window_open() or clock() >= deadline:
            raise Deferred("reviewed run window ended")
    validate()
    info = Path(workspace).lstat()
    binding = (info.st_dev, info.st_ino)
    result = _paced_sample(budget,workspace,deadline,validate,progress=progress,binding=binding,
                           clock=clock,sleep=sleep,initial=True)
    validate()
    return result


def transfer_contract(dispatch_sha256,review,plan,generation):
    return digest(dict(pid_namespace=os.readlink("/proc/self/ns/pid"),boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            dispatch=dispatch_sha256,source=generation["source_identity"],
            target=generation["candidate_identity"],spec=plan["base_capture"],mappings=plan["mappings"],
            pins={k:review[k] for k in ("policy_sha256","owner_runtime_sha256","selection_sha256",
                                        "enrollment_sha256","approval_sha256","inventory_sha256","dependencies_sha256")}))


class Transfer:
    """One replaceable restart cursor under the private state-directory lock."""

    def __init__(self, state, prior, request, contract):
        self.state = state
        self.path = state/"transfer.json"
        self.request = request
        self.contract = contract
        self.prior = prior
        self.previous = None
        self.pid = os.getpid()
        self.reservation = None
        if prior is None:
            return
        if not isinstance(prior,str) or not selected.REQUEST.fullmatch(prior) or prior == request:
            raise Deferred("fresh request required")
        raw = card._boot_file(state, self.path.name, 4096)
        saved = json.loads(raw, object_pairs_hook=selected.inv.unique_pairs)
        row = saved["cursor"]
        if (saved["seal"] != digest(row) or row["request"] != prior or
                row["contract"] != contract or row["phase"] not in
                ("root", "firmware", "base", "between-groups", "providers-restored", "assembly", "git", "boot", "flush")
                or not 0 < row["start"] < row["end"] <= time.time_ns()
                or type(row["pid"]) is not int or row["pid"] <= 0):
            raise Deferred("unsafe transfer checkpoint")
        try:
            os.kill(row["pid"], 0)
        except ProcessLookupError:
            pass
        else:
            raise Deferred("previous process still present")
        self.previous = row

    def available(self, ledger):
        if self.previous is None:
            return ledger.require_available(self.request)
        with ledger.transaction(read_only=True) as db:
            self._check_rows(db)

    def _check_rows(self, db):
        rows = db.execute("SELECT request_id,kind,state FROM requests WHERE "
                          "state='active' OR request_id IN (?,?)",
                          (self.request,self.prior)).fetchall()
        if self.previous["phase"] in ("root","firmware","base"):
            valid = not rows
        else:
            valid = rows == [(self.prior,"maintenance","active")]
            if valid:
                old, = db.execute("SELECT token_digest FROM requests WHERE request_id=?", (self.prior,)).fetchone()
                valid = bool(old) and digest(old) == self.previous["reservation"]
        if not valid:
            raise Deferred("transfer reservation differs")

    def bind(self, media, ledger):
        self.disk = media.transfer_identity()
        self.start = self.previous["start"] if self.previous else time.time_ns()
        if self.previous is not None:
            if self.disk != self.previous["disk"]:
                raise Deferred("transfer device changed")
            # Only after fresh admission, package locks, clean preflight,
            # exclusive media custody and checking the exact disk instance.
            with ledger.transaction() as db:
                self._check_rows(db)
                db.execute("UPDATE requests SET state='failed', finished_ns=?, token_digest=NULL "
                           "WHERE request_id=? AND kind='maintenance' AND state='active'",
                           (time.time_ns(),self.prior))
        ledger.require_available(self.request)
        if self.previous:
            # If interrupted again, keep the original static interval, never
            # widen it to admit files from an incomplete overlay or transfer.
            self.save("root")
        else:
            self.remove()

    def remove(self):
        self.path.unlink(missing_ok=True)
        supervisor.tree.sync_dir(self.state)

    def save(self, phase):
        if phase == "root":
            self.end = self.previous["end"] if self.previous else time.time_ns()
            if self.end <= self.start:
                raise Deferred("transfer clock changed")
        row = dict(request=self.request, contract=self.contract, disk=self.disk,
                   pid=self.pid, start=self.start, end=self.end, phase=phase, reservation=self.reservation)
        self.binding = digest(row)
        pending = self.path.with_suffix(".next")
        pending.unlink(missing_ok=True)
        fd = os.open(pending,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as stream:
            stream.write(supervisor.canonical_json(dict(cursor=row,seal=self.binding)))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending,self.path)
        supervisor.tree.sync_dir(self.state)


def _execute(**kwargs):
    if not kwargs.get("review",{}).get("disposable_target"):
        return _locked_execute(**kwargs)
    with transfer_lock(kwargs["state"]):
        return _locked_execute(**kwargs)


@contextmanager
def transfer_lock(state):
    state = supervisor.private_directory(state)
    fd = os.open(state, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _locked_execute(**kwargs):
    episode = notices.Episode()
    try:
        result = _transaction(episode=episode, **kwargs)
    except BaseException as exc:
        # Retain the original phase for the redacted installed CLI receipt.
        failure_phase = getattr(episode, "phase_name", None)  # read from traceback
        episode.finish("failed" if isinstance(exc, Exception) else "interrupted")
        raise
    episode.finish("pending" if result["status"] == "copy-completed-pending-boot" else
                   "verified" if result["status"] == "candidate-offline-verified"
                   and result["offline_fs_check_verified"] is True else "failed")
    return result


def _transaction(*, episode, state, workspace, policy_raw, inventory, dependencies, selection,
             approval, plan, enrollment, base_root, base_firmware, review, review_sha256,
             root_scope, media_scope, assembled_verifier, group_scope_factory,
             verifiers, owner_adapters, owner_import_paths, package_scope,
             observe, offline, assemble, writer, budget_factory, dispatch_sha256=None,
             guarded_mounts=False, resume_from=None, owner_target_check=None):
    review,inventory,dependencies,selection,approval,plan,enrollment=(
        selected._freeze(v) for v in (review,inventory,dependencies,selection,approval,plan,enrollment))
    selected._sha(review_sha256)
    if dispatch_sha256 is not None:
        selected._sha(dispatch_sha256)
    fields=("schema_version","box_id","request_id","policy_sha256","inventory_sha256",
            "dependencies_sha256","selection_sha256","approval_sha256","assembly_plan_sha256",
            "enrollment_sha256","prior_generation_sha256","owner_runtime_sha256",
            "scheduled_date","mode","estimated_seconds","capture_seconds","selected_user","owner_import_paths_sha256",
            "budget","target_reserve_bytes","target_reserve_inodes")
    reuse = "replacement_sha256" in review
    single = review.get("single_reader") is True
    disposable = review.get("disposable_target") is True
    if disposable and (not single or reuse or not guarded_mounts or review["prior_generation_sha256"] is not None):
        raise Deferred("explicit disposable target without prior generation required")
    if disposable:
        fields += ("disposable_target",)
    root_flags = ROOT_FLAGS
    if single:
        if not reuse and not disposable:
            raise Deferred("single reader requires pinned target")
        fields += ("single_reader",)
        root_flags = tuple(k for k in ROOT_FLAGS if k not in
                           ("prior_generation_independent","target_empty_preflight_verified"))
        root_flags += ("single_reader_authorized", "disposable_target_authorized" if disposable else "target_digest_verified")
    if reuse:
        fields += ("replacement_sha256",)
        selected._sha(review["replacement_sha256"])
        if not guarded_mounts or single != (review["replacement_sha256"] == review["prior_generation_sha256"]):
            raise Deferred("replacement requires guarded independent media")
    selected.inv.fields(review,fields)
    if digest(review)!=review_sha256 or review["schema_version"]!=1 or type(review["schema_version"]) is not int:
        raise Deferred("exact independently authenticated run review required")
    selected._sha(review["owner_runtime_sha256"])
    if not disposable:
        selected._sha(review["prior_generation_sha256"])
    owner_import_paths=tuple(Path(p) for p in owner_import_paths)
    if digest([str(p) for p in owner_import_paths])!=review["owner_import_paths_sha256"]:
        raise Deferred("reviewed owner runtime paths differ")
    enrollment=card.media.normalize_enrollment(enrollment)
    exact={"box_id":inventory["box_id"],"policy_sha256":hashlib.sha256(policy_raw).hexdigest(),
           "inventory_sha256":digest(inventory),"dependencies_sha256":digest(dependencies),
           "selection_sha256":digest(selection),"approval_sha256":digest(approval),
           "assembly_plan_sha256":digest(plan),"enrollment_sha256":card.media.digest(enrollment)}
    if any(review[k]!=v for k,v in exact.items()) or enrollment["box_id"]!=review["box_id"]:
        raise Deferred("run review pins differ")
    request=review["request_id"]
    estimate,capture=review["estimated_seconds"],review["capture_seconds"]
    if (not isinstance(request,str) or not selected.REQUEST.fullmatch(request)
            or not all(type(v) is int and 0<v<=86400 for v in (estimate,capture)) or capture>=estimate
            or review["mode"] not in ("scheduled","manual") or not isinstance(review["selected_user"],str)
            or not all(type(review[k]) is int and review[k]>0 for k in ("target_reserve_bytes","target_reserve_inodes"))):
        raise Deferred("bounded exact run required")
    bindings=selected._review(inventory,dependencies,selection,approval,review["approval_sha256"])
    selected.git_owner(bindings,review["selected_user"])
    policy=selected.schedule.policy_module.parse(policy_raw)
    if single != (policy["storage"]["generation_strategy"] == "single-reader"):
        raise Deferred("single-reader policy mismatch")
    if not policy["enabled"] or policy["profile"]!="operational-recovery" or policy["box_id"]!=review["box_id"]:
        raise Deferred("private recovery policy not enabled")
    exclusions = selected._policy_paths(policy,bindings)
    client = policy["content"].get("postgres_client_only") is True
    if client:
        root_flags += ("postgres_client_only_verified",)
    if exclusions:
        root_flags += ("disposition_evidence_verified",)
    direct = None
    if selected.is_direct(bindings):
        direct = selected.DirectGit(bindings, plan["mappings"],
                                    selected.git_owner(bindings, review["selected_user"]), exclusions)
    now=datetime.now(timezone.utc)
    local,opening,closing,_,_=selected.schedule.window(policy,now)
    opening,closing=opening.astimezone(timezone.utc),closing.astimezone(timezone.utc)
    if (local.date().isoformat()!=review["scheduled_date"] or not opening<=now<closing
            or (closing-now).total_seconds()<estimate):
        raise Deferred("outside reviewed run window")
    if review["mode"]=="scheduled":
        gate=timer.launch_guard(policy_raw,now,estimated_seconds=estimate,
                    policy_sha256=review["policy_sha256"],scheduled_date=review["scheduled_date"])
        if not gate["eligible"] or request!=hashlib.sha256(gate["opportunity_id"].encode()).hexdigest()[:32]:
            raise Deferred("scheduled opportunity missed or mismatched")
    groups={g["id"] for g in inventory["groups"]}
    verifiers,owner_adapters=dict(verifiers),dict(owner_adapters)
    if (set(verifiers)!=groups or not all(callable(v) for v in verifiers.values())
            or set(owner_adapters)!={k for k,v in bindings.items() if not selected._native(v)}
            or not all(callable(v) for v in (root_scope,media_scope,assembled_verifier,group_scope_factory))):
        raise Deferred("installed owner coverage unavailable")
    for name,adapter in owner_adapters.items():
        row=bindings[name]
        if (not isinstance(adapter,selected.SelectedOwnerAdapter)
                or (adapter.owner,adapter.method,adapter.binding_sha256)!=(row["owner"],row["method"],digest(row))):
            raise Deferred("owner adapter review differs")
    # Reject invalid or mismatched assembly plans before any owner effects.
    assembly.validate_plan(plan,enrollment=enrollment,request_id=request)
    if any(plan[k]!=exact[k] for k in ("box_id","inventory_sha256","dependencies_sha256",
                        "selection_sha256","approval_sha256","enrollment_sha256")):
        raise Deferred("assembly review differs")
    autonomous = "base_capture" in plan
    stream = autonomous and disposable
    if resume_from is not None and (not stream or not dispatch_sha256):
        raise Deferred("installed disposable transfer required")
    early = None
    if not autonomous:
        selected._sha(plan["base_sha256"])
    # The independently pinned base, state and workspace may not overlap.
    state,workspace=map(supervisor.private_directory,(state,workspace))
    base_root,base_firmware=map(Path,(base_root,base_firmware))
    paths=(state,workspace,base_root,base_firmware)
    if any(supervisor.overlaps(a,b) for i,a in enumerate(paths) for b in paths[i+1:]):
        raise Deferred("recovery path overlap")
    consume_base=assembly.consumes_base(plan)
    if consume_base and not autonomous:
        assembly.private_base_parent(base_root,base_firmware,workspace)
    if stream and not consume_base:
        raise Deferred("disposable live backup requires single-use assembly")
    if autonomous and not stream:
        parent=base_root.parent
        if (base_root!=parent/"root" or base_firmware!=parent/"firmware"
                or not parent.name.startswith("base-once-")
                or supervisor.overlaps(parent, workspace) or supervisor.overlaps(parent, state)
                or supervisor.private_directory(parent.parent).stat().st_dev!=workspace.stat().st_dev):
            raise Deferred("autonomous base requires a disjoint private location")
    deadline=time.monotonic()+estimate
    # Allow bounded time for group-specific service recovery.
    # Work checks still use only the original deadline/window.
    restoration_deadline=deadline+RESTORATION_SECONDS
    ledger=journal.Journal(state)
    cursor = None
    if stream:
        generation, *_ = assembly.validate_plan(plan,enrollment=enrollment,request_id=request)
        contract = transfer_contract(dispatch_sha256,review,plan,generation)
        cursor = Transfer(state,resume_from,request,contract)
        if resume_from:
            prior_attempt = supervisor.private_directory(workspace/("attempt-"+resume_from))
            if any(p.name.startswith("closed-") and p.suffix == ".json" for p in prior_attempt.iterdir()):
                raise Deferred("finish closed copy publication first")
    def available():
        if cursor is None:
            ledger.require_available(request)
        else:
            cursor.available(ledger)
    available()
    episode.start(review, initial_phase="admission")
    budget=budget_factory(**review["budget"])
    initial=_initial_budget(budget,workspace,deadline=deadline,progress=episode,
                            window_open=lambda: opening<=datetime.now(timezone.utc)<closing)
    if any(initial.get(k) is not True for k in ("initial_budget_verified","resource_pressure_clear","private_staging_storage_verified")):
        raise Deferred("initial staging capacity not verified")
    workspace_binding=initial["staging_binding"]
    # All follow-up checks use frozen exact values, not caller-owned dictionaries.
    root_pins={"review_sha256":review_sha256,"owner_runtime_sha256":review["owner_runtime_sha256"],
               "enrollment_sha256":exact["enrollment_sha256"],"prior_generation_sha256":review["prior_generation_sha256"]}
    with package_scope() as packages, root_scope(MappingProxyType(root_pins)) as root, ExitStack() as direct_scope:
        pause_copy = None
        device_pins = None
        in_group = False
        def authority():
            supervisor.remaining(deadline)
            if not opening<=datetime.now(timezone.utc)<closing:
                raise Deferred("reviewed run window ended")
            _proof(packages,{},("root_package_lock_held",))
            return _proof(root,root_pins,root_flags)

        def measure(path, on_resume=None, **options):
            # A provider scope may have stopped services. Do not hold it
            # through a long wait: unwind through its restoration guard.
            limit = min(deadline,time.monotonic()+6) if in_group else deadline
            def revalidate():
                fresh = authority()
                if device_pins is not None:
                    stable_evidence(fresh)
                if on_resume is not None:
                    on_resume(fresh)
            return _paced_sample(budget,path,limit,revalidate,pause=pause_copy,progress=episode,**options)

        def check():
            value=authority()
            def update(fresh):
                nonlocal value
                if any(value.get(k)!=fresh.get(k) for k in (
                        "target_device_number","partition_device_numbers",
                        "protected_device_numbers","prior_device_number")):
                    raise Deferred("prior generation binding changed")
                value=fresh
            measured=measure(workspace,update,binding=workspace_binding)
            if any(measured.get(k) is not True for k in ("resource_pressure_clear","private_staging_storage_verified")):
                raise Deferred("staging budget not held")
            return value
        root_evidence=check()
        observation=observe(deadline)
        device=card.media.match(enrollment,observation)
        if owner_target_check is not None:
            owner_target_check(device, observation)
        assembly.verify_generation_source(plan,enrollment,request,observation)
        protected=tuple(sorted({v[k] for v in device["protected_devices"].values()
                                for k in ("disk_number","mounted_number")}))
        partitions=tuple(device["partition_device_numbers"])
        prior=root_evidence.get("prior_device_number")
        if single:
            if prior is not None:
                raise Deferred("unexpected prior device")
        elif (not isinstance(prior,str) or not card.DEVNO.fullmatch(prior)
                or prior in (*partitions,*protected,device["device_number"])):
            raise Deferred("independent prior generation missing")
        device_pins={"target_device_number":device["device_number"],"partition_device_numbers":partitions,
                     "protected_device_numbers":protected,"prior_device_number":prior}
        def stable_evidence(value):
            if any(value.get(k)!=v for k,v in device_pins.items()):
                raise Deferred("prior generation binding changed")
            return True

        def stable_root():
            return stable_evidence(check())
        def verify_source_and_media():
            if autonomous:
                assembly.base_capture.verify_ipc(plan["base_capture"])
            observation=observe(deadline)
            card.media.recheck(device,enrollment,observation)
            assembly.verify_generation_source(plan,enrollment,request,observation)
            return True
        def mounted_boundary():
            stable_root()
            transfer_guard()
            assembly.base_capture.verify_ipc(plan["base_capture"])
            assembly.verify_generation_source(plan,enrollment,request,observe(deadline))
            return True

        def unmounted():
            if early is not None:
                return transfer_guard()
            stable_root()
            return verify_source_and_media()
        unmounted()
        available()
        if autonomous:
            if not stream:
                direct_scope.enter_context(_private_base_writer(base_root.parent))
            available()
            episode.phase("base")
            generation_review,_,_,_=assembly.validate_plan(plan,enrollment=enrollment,request_id=request)
            spec=plan["base_capture"]
            if stream:
                attempt=workspace/("attempt-"+request)
                attempt.mkdir(mode=0o700)
                supervisor.tree.sync_dir(workspace)
                start_pins={**device_pins, "disposable_target": True, **{k:review[k] for k in
                    ("request_id","policy_sha256","selection_sha256","enrollment_sha256","prior_generation_sha256")}}
                media_stack=direct_scope.enter_context(ExitStack())
                target_may_have_changed=True
                early=media_stack.enter_context(media_scope(MappingProxyType(start_pins),deadline,guard=stable_root))
                base_root,base_firmware=map(Path,(early.target_root,early.target_firmware))
                if (base_root!=attempt/"assembly/root" or base_firmware!=attempt/"assembly/firmware"
                        or any(path.resolve(strict=True)!=path for path in (base_root,base_firmware))):
                    raise Deferred("candidate paths differ from isolated mounts")
                target_flags=tuple(k for k in MEDIA_FLAGS if k!="prior_generation_independent")+(
                    "single_reader_authorized","disposable_target_authorized","post_prepare_capacity_verified")
                _proof(early,start_pins,target_flags)
                def transfer_guard():
                    supervisor.remaining(deadline)
                    if not opening<=datetime.now(timezone.utc)<closing or early.copy_boundary() is not True:
                        raise Deferred("candidate mount or window lost")
                    return True
                mounted_boundary()
                journal_dir=state/("candidate-"+request)
                journal_dir.mkdir(mode=0o700)
                supervisor.tree.sync_dir(state)
                supervisor.write_receipt(journal_dir,"intent.json",{
                    "schema_version":1,"operation":"disposable-target-candidate",
                    "review_sha256":review_sha256,**start_pins})
                transfer_guard()
                cursor.bind(early,ledger)
                if cursor.previous is None:
                    early.prepare_disposable(exact["enrollment_sha256"],transfer_guard,deadline)
                    early.require_capacity()
                else:
                    early.prepare_resume(exact["enrollment_sha256"],transfer_guard,deadline)
                transfer_guard()
                partial_bytes,partial_inodes=0,0
            else:
                partial_bytes,partial_inodes=assembly.base_capture.partial_allocation(base_root,base_firmware,review_sha256)
            if partial_bytes>spec["max_bytes"] or partial_inodes>spec["max_inodes"]:
                raise Deferred("private partial base exceeds reviewed capacity")
            free=os.statvfs(workspace)
            if not stream and (free.f_bavail*free.f_frsize<spec["max_bytes"]-partial_bytes+budget.required_bytes+budget.reserve_bytes
                    or free.f_favail<spec["max_inodes"]-partial_inodes+budget.required_inodes+budget.reserve_inodes):
                raise Deferred("autonomous base and selected staging capacity unavailable")
            next_sample=0.
            def transfer_health():
                supervisor.remaining(deadline)
                if (not opening<=datetime.now(timezone.utc)<closing
                        or early.copy_health() is not True or root.copy_health() is not True):
                    raise Deferred("unsafe live transfer")
            if stream:
                # Keep the continuation in the owning process. Never recreate
                # quiescence, SQLite handles or mount authority from a pathname.
                notices_sink = episode
                class Checkpoints:
                    def __getattr__(self, name):
                        return getattr(notices_sink, name)

                    def phase(self, name, total=None):
                        notices_sink.phase(name, total)
                        if name in ("git","boot","flush"):
                            cursor.save(name)
                        # Always let cleanup proceed after the final sync.
                        if name == "unmount":
                            return
                        def validate():
                            transfer_health()
                            _proof(packages, {}, ("root_package_lock_held",))
                            assembly.base_capture.verify_ipc(plan["base_capture"])
                        validate()
                        limit = min(deadline,time.monotonic()+6) if in_group else deadline
                        measured = _paced_sample(budget, workspace, limit, validate,
                            progress=notices_sink, binding=workspace_binding)
                        if not all(measured.get(k) is True for k in
                                   ("resource_pressure_clear","private_staging_storage_verified")):
                            raise Deferred("checkpoint budget unavailable")
                        validate()
                episode = Checkpoints()
            def base_guard():
                nonlocal next_sample
                if stream:
                    supervisor.remaining(deadline)
                    if time.monotonic()>=next_sample:
                        transfer_health()
                        _paced_sample(budget,workspace,deadline,transfer_health,pause=pause_copy,
                                      progress=episode,binding=workspace_binding)
                        next_sample=time.monotonic()+15
                    return True
                unmounted()
                resumed = False
                def waited(_):
                    nonlocal resumed
                    resumed = True
                measured=measure(workspace,waited,binding=workspace_binding,initial=True)
                if resumed:
                    verify_source_and_media()
                current=os.statvfs(workspace)
                return (measured.get("initial_budget_verified") is True
                        and partial_bytes+(free.f_bfree-current.f_bfree)*free.f_frsize<=spec["max_bytes"]
                        and partial_inodes+free.f_ffree-current.f_ffree<=spec["max_inodes"])
            def copy_guard(pause):
                nonlocal pause_copy
                pause_copy = pause
                try:
                    return base_guard()
                finally:
                    pause_copy = None
            base_guard.copy_guard = copy_guard
            selected_sqlite=assembly.base_capture.selected_databases(bindings)
            ledger.require_available(request)
            base_result=assembly.base_capture.build(spec, root=base_root,firmware=base_firmware,
                source_root=Path("/"),source_firmware=Path("/boot/firmware"),exclusions=exclusions,
                mappings=plan["mappings"],enrollment=enrollment,
                source_identity=generation_review["source_identity"],guard=base_guard,deadline=deadline,
                capture_pin=review_sha256,selected_sqlite=selected_sqlite,
                **({"on_target":True,"progress":episode,"checkpoint":cursor,
                    "sync_root":card._syncfs,"capacity":early.require_capacity} if stream else {}))
            if stream:
                mounted_boundary()
            if base_result["status"] == "partial":
                rows=base_result["databases"]
                missing=[row for row in rows if row["status"]=="omitted"]
                mutable_errors=base_result.get("mutable_errors",[])
                if not (missing or mutable_errors) or not base_guard():
                    raise Deferred("partial base custody unavailable")
                summary={"schema_version":1,"status":"partial","request_id":request,
                         "phase":"base","review_required":True,"media_written":stream,
                         "restore_verified":False,"verified_databases":len(rows)-len(missing),
                         "omitted_databases":len(missing),
                         "blocked":["selected-stage","assembly","verification" if stream else "media","restore"]}
                return {**summary,**card.recovery_limits(selection),"mutable_errors":len(mutable_errors),
                        "pacing_waits":getattr(episode,"pacing_waits",0)}
            if base_result["status"]!="base-generated":
                raise Deferred("unverified base result")
            if not stream:
                assembly.private_base_parent(base_root,base_firmware,workspace)
            if stream:
                cursor.save("base")
            _prepare_archive_base(root,bindings,base_root,deadline,base_guard)
        if stream:
            episode.phase("metadata")
            base=card.mounted_base(base_root,base_firmware,deadline)
        else:
            base={"root":card.manifest(base_root,firmware=False,deadline=deadline),
                  "firmware":card.manifest(base_firmware,firmware=True,deadline=deadline)}
        base_seal=digest(base)
        if not autonomous and base_seal!=plan["base_sha256"]:
            raise Deferred("reviewed base content differs")
        if autonomous:
            if sum(p["bytes"] for p in base.values())>spec["max_bytes"] or sum(p["entries"] for p in base.values())>spec["max_inodes"]:
                raise Deferred("generated base exceeds reviewed capacity")
        card.boot_references(base_root,base_firmware,enrollment)
        selected.verify_boot_closure(base_root, base_firmware, policy)
        if direct:
            direct.verify_hooks(base_root,deadline)
        # The authenticated budget must cover simultaneous capture, restored
        # staging, assembled base/overlays and owner temporary peak. Recheck
        # measured capacity after hashing the actual base and before the first
        # selected group effect.
        if consume_base:
            if not stream:
                assembly.private_base_parent(base_root,base_firmware,workspace)
            projection=budget.verify_projection(bindings,base,workspace,consume_base=True)
        else:
            projection=budget.verify_projection(bindings,base,workspace)
        measured=measure(workspace,binding=workspace_binding,initial=True)
        if (projection.get("projection_verified") is not True
                or any(measured.get(k) is not True for k in ("initial_budget_verified",
                         "resource_pressure_clear","private_staging_storage_verified"))):
            raise Deferred("staging generation projection unavailable")
        unmounted()
        ledger.require_available(request)
        token=ledger.reserve(request,"maintenance")
        if stream:
            cursor.reservation = digest(hashlib.sha256(token.encode()).hexdigest())
            cursor.save("between-groups")
        if not stream:
            attempt=workspace/("attempt-"+request)
            attempt.mkdir(mode=0o700)
            supervisor.tree.sync_dir(workspace)
        if dispatch_sha256 is not None:
            supervisor.write_receipt(attempt,"restoration-binding.json",
                restoration_binding(review,dispatch_sha256))
        pins={k:review[k] for k in ("request_id","policy_sha256","selection_sha256","approval_sha256")}
        active=[]
        @contextmanager
        def admit(stage_pins, staging_binding):
            if dict(stage_pins)!=pins:
                raise Deferred("selected stage pins differ")
            class Held:
                def restoration_recheck(self):
                    # RestoreProof verifies the affected group's exact
                    # attempt, unit review and installed identity separately.
                    # A failed capture must not veto this compensation.
                    supervisor.remaining(restoration_deadline)
                    _proof(packages,{},("root_package_lock_held",))
                    ledger.require_active_maintenance(request)
                    return True
                def recheck(self):
                    unmounted()
                    measured=measure(attempt,binding=staging_binding)
                    if any(measured.get(k) is not True for k in ("resource_pressure_clear","private_staging_storage_verified")):
                        raise Deferred("selected staging budget not held")
                    return {**pins,"staging_binding":measured["staging_binding"],
                            **dict.fromkeys(selected.REQUIRED_HELD_CHECKS,True)}
            held=Held()
            active.append(held)
            try:
                held.recheck()
                episode.phase("prepare")
                yield held
                held.recheck()
            finally:
                active.clear()
        @contextmanager
        def group_scope(name,directory,attempt_digest):
            nonlocal in_group
            if len(active)!=1:
                raise Deferred("selected provider evidence unavailable")
            if stream:
                mounted_boundary()
            active[0].recheck()
            in_group = True
            try:
                if stream:
                    cursor.save("providers-active")
                with group_scope_factory(name,directory,attempt_digest,active[0]) as scope:
                    yield scope
                if stream:
                    cursor.save("between-groups")
            finally:
                in_group = False
        seals = {}
        result=selected.execute_selected_stage(attempt/"stage",seals=seals,policy_raw=policy_raw,
                policy_sha256=exact["policy_sha256"],inventory=inventory,dependencies=dependencies,
                selection=selection,approval=approval,approved_sha256=exact["approval_sha256"],
                request_id=request,estimated_seconds=min(capture,int(supervisor.remaining(deadline))),
                minimum_free_bytes=budget.required_bytes,admission=admit,
                scopes={g:lambda d,a,g=g:group_scope(g,d,a) for g in groups},
                verifiers=verifiers,owner_adapters=owner_adapters,selected_user=review["selected_user"],
                progress=episode, **({"direct":direct} if direct else {}))
        execution=result["execution_receipt_sha256"]
        if stream:
            cursor.save("providers-restored")
        unmounted()
        if stream:
            mounted_boundary()
        episode.phase("assemble")
        assembled=assemble(attempt/"assembly",stage=attempt/"stage",execution_sha256=execution,
                pins=pins,inventory=inventory,dependencies=dependencies,plan=plan,
                plan_sha256=review["assembly_plan_sha256"],base_root=base_root,
                base_firmware=base_firmware,enrollment=enrollment,deadline=deadline,guard=unmounted,seals=seals,
                **({"on_target":early,"mounted_base":base} if stream else {}),
                **({"base_seal_sha256":base_seal} if autonomous else {}))
        del seals
        if plan["schema_version"]==2 and assembled.get("generation_evidence",{}).get("status")!="generation-evidence-prepared":
            raise Deferred("sealed generation evidence unavailable")
        selected.verify_boot_closure(attempt/"assembly/root", attempt/"assembly/firmware", policy)
        if autonomous and exclusions:
            if assembly.base_capture.verify_package_closure(Path("/"),attempt/"assembly/root",
                    exclusions,unmounted,deadline) is not True:
                raise Deferred("generated candidate disposition closure unavailable")
        if direct:
            direct.verify_hooks(attempt/"assembly/root",deadline)
        if exclusions or client:
            tree = selected.audit.Tree(attempt/"assembly/root", attempt/"assembly/firmware")
            if client and not selected.audit.postgres_client(tree)["client_only"]:
                raise Deferred("assembled PostgreSQL role differs")
            if any(tree.exists(str(path.relative_to("/"))) for path in exclusions):
                raise Deferred("disposable path present in assembly")
        if assembled_verifier(attempt/"assembly",MappingProxyType(dict(assembled))) is not True:
            raise Deferred("assembled owner restoration not verified")
        unmounted()
        if stream:
            cursor.save("assembly")
        writer_pins={k:review[k] for k in ("request_id","policy_sha256","selection_sha256",
                                        "enrollment_sha256","prior_generation_sha256")}
        writer_pins.update(execution_sha256=execution,assembly_sha256=assembled["assembly_sha256"])
        media_pins={**writer_pins,**device_pins}
        replacement = {}
        flags = MEDIA_FLAGS
        if single:
            flags = tuple(k for k in flags if k != "prior_generation_independent") + ("single_reader_authorized",)
        if disposable:
            replacement = {"disposable_target": True}
            media_pins.update(replacement)
            flags += ("disposable_target_authorized", "post_prepare_capacity_verified")
        if reuse:
            replacement = {"replacement_sha256": review["replacement_sha256"]}
            media_pins.update(replacement)
            flags += ("replacement_authorized", "post_prepare_capacity_verified")
        # The actual media owner must acquire an exclusive isolated mount
        # scope for the exact already-enrolled target. No formatting.
        # Schema 2 repeats full live admission immediately before each
        # writable mount, including after the read-only filesystem checks.
        mount_options={"guard":stable_root} if guarded_mounts else {}
        with ExitStack() as stack:
            if direct:
                def verify_direct(root, firmware):
                    return assembled_verifier(root, MappingProxyType(dict(assembled,
                        status="direct-candidate", firmware=firmware)))
                replacement_options = {"direct":direct, "verify_direct":verify_direct}
            else:
                replacement_options = {}
            mounted = early if stream else stack.enter_context(media_scope(MappingProxyType(media_pins),deadline,**mount_options))
            class WriterProof:
                def recheck(self):
                    stable_root()
                    _proof(mounted,media_pins,flags)
                    held = card.required_flags(single, disposable)
                    return {**media_pins,**dict.fromkeys(held + flags,True)}

                def prepare_replacement(self, pin, check, limit):
                    prepare = getattr(mounted, "prepare_replacement", None)
                    if not reuse or pin != replacement["replacement_sha256"] or not callable(prepare):
                        raise Deferred("media owner cannot prepare replacement")
                    check()
                    prepare(pin, check, limit)
                    check()
                def prepare_disposable(self, pin, check, limit):
                    prepare = getattr(mounted, "prepare_disposable", None)
                    if not disposable or pin != media_pins["enrollment_sha256"] or not callable(prepare):
                        raise Deferred("media owner cannot prepare disposable target")
                    check()
                    prepare(pin, check, limit)
                    check()
            proof=WriterProof()
            if stream:
                proof.started=mounted.started
                replacement_options.update(on_target=True,projection=assembled["mounted_projection"])
            proof.recheck()
            written=writer(state,attempt/"assembly/root",attempt/"assembly/firmware",
                mounted.target_root,mounted.target_firmware,enrollment=enrollment,pins=writer_pins,
                partition_device_numbers=partitions,protected_device_numbers=protected,
                prior_devno=prior,single_reader=single,proof=proof,timeout=int(supervisor.remaining(deadline)),
                reserve_bytes=review["target_reserve_bytes"],reserve_inodes=review["target_reserve_inodes"],
                progress=episode,**replacement,**replacement_options)
            proof.recheck()
        if stream:
            episode.phase("unmount")
            media_stack.close()
            early=None
        unmounted()
        required_status = "candidate-flushed" if stream else "candidate-filesystems-verified"
        if (written.get("status")!=required_status
                or (stream and written.get("boot_reference_verified") is not True)
                or any(written.get(k)!=v for k,v in {**writer_pins,**replacement}.items())
                or written.get("prior_generation_preserved") is not (not single)
                or written.get("production_last_good") is not False):
            raise Deferred("candidate writer proof incomplete")
        if stream:
            outcome={"schema_version":2,"request_id":request,"review_sha256":review_sha256,
                     "status":"copy-completed-pending-boot","copy_complete":True,
                     "flushed":True,"unmounted":True,"boot_reference_verified":True,
                     "boot_tested":False,"restore_verified":False,"exhaustive_verified":False,
                     "offline_fs_check_verified":False,"production_last_good":False,
                     "enrollment_sha256":exact["enrollment_sha256"],
                     "candidate_identity":generation_review["candidate_identity"],
                     "marker_sha256":assembled["generation_evidence"]["marker_sha256"]}
        else:
            episode.phase("offline")
            if offline(device,enrollment,deadline,unmounted,observe) is not True:
                raise Deferred("candidate offline verification unavailable")
            unmounted()
            outcome={"schema_version":1,"request_id":request,"review_sha256":review_sha256,
                     "execution_sha256":execution,"assembly_sha256":assembled["assembly_sha256"],
                     "assembly_receipt_sha256":assembled["receipt_sha256"],
                     "candidate_receipt_sha256":written["receipt_sha256"],
                     "status":"candidate-offline-verified","offline_fs_check_verified":True,
                     "boot_tested":False,"production_last_good":False}
            if autonomous:
                outcome["generated_base_sha256"]=base_seal
            if single:
                outcome.update(single_reader=True, prior_generation_preserved=False, **replacement)
            if plan["schema_version"]==2:
                outcome["generation_evidence"]=assembled["generation_evidence"]
    # Include recovery limits before sealing the receipt, including resumed publication.
    outcome.update(card.recovery_limits(selection))
    # Not terminal until all held owner boundaries exited normally.
    supervisor.remaining(deadline)
    if datetime.now(timezone.utc)>=closing:
        raise Deferred("run ended before terminal reconciliation")
    if stream:
        # One private inode. Publish only after the ledger commit. A crash
        # between commit and publication can be resumed without media access.
        # Bind the final status to this exact flush and lease, after all
        # owners exited. A flush checkpoint alone cannot authorize completion.
        outcome["closure_sha256"] = cursor.binding
        seal = digest(outcome)
        prepared = attempt/("closed-"+seal+".json")
        supervisor.write_receipt(attempt,prepared.name,outcome)
        ledger.finish(request,token,"completed")
        cursor.remove()
        return publish_closed(attempt, outcome)
    ledger.finish(request,token,"completed")
    return {**outcome,"receipt_sha256":supervisor.write_receipt(attempt,"completion.json",outcome)}


def publish_closed(attempt, outcome):
    seal = digest(outcome)
    prepared = attempt/("closed-"+seal+".json")
    final = attempt/"copy-status.json"
    fd = os.open(attempt, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        raw = supervisor.canonical_json(outcome)
        if not os.path.lexists(final):
            if card._boot_file(attempt,prepared.name) != raw:
                raise Deferred("closed checkpoint changed")
            os.rename(prepared, final)
        if card._boot_file(attempt,final.name) != raw:
            raise Deferred("published status changed")
        os.fsync(fd)
    finally:
        os.close(fd)
    return {**outcome,"receipt_sha256":seal}


def execute_recovery(**kwargs):
    """Fixed native primitives; installed trusted owner scopes are required."""
    if os.getresuid()!=(0,0,0):
        raise Deferred("existing root supervisor required")
    return _execute(**kwargs,package_scope=system.hold_debian_packages,
                    observe=_observe,offline=_offline,
                    assemble=assembly.assemble,writer=card.write_candidate,budget_factory=system.ResourceBudget)
