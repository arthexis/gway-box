"""Assemble reviewed boot/root trees from an immutable base and selected restores.

No raw live filesystem clone, automatic destination discovery, overwrite of
a base path, device access, installation or boot claim. The owner-reviewed
base must be prepared with each overlay scope absent and exact enrolled boot
references already set. All restored resource outputs must be explicitly
mapped once; an unresolved/omitted artifact fails before assembly.
"""
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


card = load("recovery-card-writer")
generation = load("recovery-generation")
base_capture = load("recovery-base")
selected = load("recovery-selected-stage")
supervisor = selected.supervisor
inv = supervisor.contract.inventory
SHA = re.compile(r"[0-9a-f]{64}\Z")
PART = re.compile(r"[A-Za-z0-9_.@+-]{1,255}\Z")


class Deferred(ValueError):
    pass


def digest(value):
    return supervisor.digest(supervisor.canonical_json(value))


def sha(value):
    if type(value) is not str or not SHA.fullmatch(value):
        raise ValueError("exact assembly digest required")
    return value


def _metadata(directory, name, expected=None, seals=None):
    raw = (supervisor.contract.bundle.read_regular(directory, name, inv.LIMIT)
           if seals is None else seals[directory / name])
    actual = hashlib.sha256(raw).hexdigest()
    if expected is not None and actual != sha(expected):
        raise Deferred("selected execution evidence changed")
    return json.loads(raw, object_pairs_hook=inv.unique_pairs), actual


def verify_execution(stage, *, pins, execution_sha256, inventory, dependencies, deadline, seals=None):
    """Reverify the actual entire selected stage after owner release."""
    stage = supervisor.private_directory(stage)
    info = stage.lstat()
    identity = (info.st_dev, info.st_ino)
    execution, actual = _metadata(stage, "execution.json", execution_sha256, seals)
    expected_flags = {"schema_version":1, "status":"selected-stage-verified",
                      "outer_scope_exit_verified":True, "backup_admitted":False,
                      "production_last_good":False, "boot_tested":False}
    if (set(execution) != set(pins) | set(expected_flags) | {"stage_receipt_sha256"}
            or any(execution.get(k) != v for k,v in pins.items())
            or any(execution.get(k) is not v if type(v) is bool else execution.get(k) != v
                   for k,v in expected_flags.items())):
        raise Deferred("selected execution binding unavailable")
    receipt, receipt_digest = _metadata(stage, "receipt.json", execution["stage_receipt_sha256"], seals)
    attempt, attempt_digest = _metadata(stage, "attempt.json", receipt["attempt_sha256"])
    order = supervisor.contract.order_groups(inventory, dependencies)
    expected_attempt = {"schema_version":1, "scope":"selected-resource-stage", "box_id":inventory["box_id"],
                        **pins, "inventory_sha256":digest(inventory), "dependencies_sha256":digest(dependencies),
                        "order":order, "production_last_good":False, "backup_admitted":False}
    groups = {row["id"]:row["members"] for row in inventory["groups"]}
    resources = {row["id"]:row for row in inventory["resources"]}
    requires = {row["id"]:row["requires"] for row in dependencies["groups"]}
    if (attempt != expected_attempt or any(receipt.get(k) != v for k,v in attempt.items())
            or receipt.get("selected_resource_stage_verified") is not True
            or receipt.get("production_inventory_complete") is not False
            or receipt.get("restore_verified") is not False
            or receipt.get("install_authorized") is not False or receipt.get("boot_tested") is not False
            or type(receipt.get("groups")) is not dict or set(receipt["groups"]) != set(groups)
            or set(p.name for p in stage.iterdir()) != set(groups)|{"attempt.json"}|({"receipt.json","execution.json"} if seals is None else set())):
        raise Deferred("selected stage graph changed")
    paths = {}
    for group in order:
        directory = supervisor.private_directory(stage/group)
        row, _ = _metadata(directory,"receipt.json",receipt["groups"][group],seals)
        if (row.get("schema_version") != 1 or row.get("scope") != "selected-resource-group"
                or row.get("attempt_sha256") != attempt_digest or row.get("group") != group
                or row.get("owner_restore_invariant_verified") is not True
                or row.get("production_last_good") is not False or row.get("backup_admitted") is not False
                or row.get("requires") != {name:receipt["groups"][name] for name in requires[group]}
                or type(row.get("members")) is not dict or set(row["members"]) != set(groups[group])):
            raise Deferred("selected group binding unavailable")
        names = set(groups[group])|({"receipt.json"} if seals is None else set())
        journal = row.get("quiescence_journal_sha256")
        if journal is not None:
            names.add("quiescence.json")
            reconciliation,_ = _metadata(directory,"quiescence.json",journal)
            if reconciliation.get("status") != "reconciled" or reconciliation.get("attempt_sha256") != attempt_digest:
                raise Deferred("selected group cleanup uncertain")
        if {p.name for p in directory.iterdir()} != names:
            raise Deferred("unexpected selected group entry")
        for resource in groups[group]:
            member = row["members"][resource]
            if (member.get("owner") != resources[resource]["owner"] or member.get("method") != resources[resource]["method"]
                    or set(member) != {"owner","method","capture","restored"}):
                raise Deferred("selected resource owner changed")
            path = supervisor.private_directory(directory/resource)
            if {p.name for p in path.iterdir()} != {"captured","restored"}:
                raise Deferred("unexpected selected resource entry")
            paths[(group,resource)] = path/"restored"
    # Existing source-owned verifier hashes all captured/restored payloads
    # and journal/receipt bindings, not just metadata assertions.
    selected._verify_stage_after_exit(stage,{**receipt,"receipt_sha256":receipt_digest},identity,deadline,seals)
    if seals is None and _metadata(stage,"execution.json",actual)[0] != execution:
        raise Deferred("selected execution changed")
    return paths


def _relative(value):
    if type(value) is not str or not value or len(value)>1024:
        raise ValueError("invalid assembly relative path")
    path=PurePosixPath(value)
    if path.is_absolute() or value!=path.as_posix() or any(not PART.fullmatch(p) or p in {".",".."} for p in path.parts):
        raise ValueError("unsafe assembly relative path")
    return path


def kindle_overlays(rows):
    """Return only paired root overlays, ordered after their worktree."""
    parents = {}
    children = {}
    for row in rows:
        inv.fields(row, ("group", "resource", "source", "volume", "destination"))
        if row["volume"] != "root":
            continue
        path = _relative(row["destination"])
        key = row["group"], row["resource"]
        if key == ("developer-continuation", "worktrees") and path.name == "kindle-postbox" and row["source"] != ".":
            parents[path] = row["source"]
        if (key == ("kindle-replay", "kindle-state") and path.parent in parents
                and path.name in ("state", "devices") and row["source"] == path.name):
            children[path] = parents[path.parent]
    return {path: label for path, label in children.items()
            if all(path.parent / name in children for name in ("state", "devices"))}


def _mapping(plan, paths):
    rows = plan["mappings"]
    if type(rows) is not list or not 0<len(rows)<=4096:
        raise Deferred("exact assembly mapping required")
    overlays = kindle_overlays(rows)
    covered={}
    destinations={"root":[],"firmware":[]}
    output=[]
    for row in rows:
        inv.fields(row,("group","resource","source","volume","destination"))
        key=(row["group"],row["resource"])
        if key not in paths or row["volume"] not in destinations:
            raise Deferred("unknown assembly resource or volume")
        parent=paths[key]
        part=row["source"]
        if part==".":
            source=parent
        elif type(part) is str and PART.fullmatch(part) and part not in {".",".."} and parent.is_dir() and not parent.is_symlink():
            source=parent/part
        else:
            raise Deferred("invalid assembly source selector")
        if not os.path.lexists(source):
            raise Deferred("selected restore output missing")
        if source.is_symlink():
            raise Deferred("top-level restore symlinks are not portable assembly inputs")
        previous=covered.setdefault(key,set())
        if part in previous or "." in previous or (part=="." and previous):
            raise Deferred("selected restore output mapped more than once")
        previous.add(part)
        destination=_relative(row["destination"])
        if destination == PurePosixPath(".") or any(destination==old or destination in old.parents or (old in destination.parents and not (row["volume"]=="root" and destination in overlays and old==destination.parent))
                                                  for old in destinations[row["volume"]]):
            raise Deferred("overlapping assembly destinations")
        destinations[row["volume"]].append(destination)
        output.append((source,row["volume"],destination))
    if set(covered)!=set(paths):
        raise Deferred("required restored resource not mapped")
    for key, names in covered.items():
        if names=={"."}:
            continue
        if {entry.name for entry in paths[key].iterdir()}!=names:
            raise Deferred("not every restored resource output mapped")
    return output


def _copy_tree(source,target,firmware,deadline):
    a,b=source.lstat(),target.lstat()
    card._copy(source,target,firmware,supervisor.remaining(deadline),(a.st_dev,a.st_ino),(b.st_dev,b.st_ino))


def _file_evidence(path,firmware,deadline):
    before=path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1:
        raise Deferred("unsupported standalone restore output")
    result={"bytes":before.st_size,"sha256":card._file_hash(path,before,deadline)}
    if not firmware:
        result.update(mode=stat.S_IMODE(before.st_mode),uid=before.st_uid,gid=before.st_gid,
                      mtime_ns=before.st_mtime_ns,xattrs=card._xattrs(path))
    if card._stamp(path.lstat())!=card._stamp(before):
        raise Deferred("standalone restore output changed")
    return result


def _copy_file(source,target,firmware,deadline):
    before=source.lstat()
    if not stat.S_ISREG(before.st_mode):
        raise Deferred("invalid standalone restore output")
    input_fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        if card._stamp(os.fstat(input_fd))!=card._stamp(before):
            raise Deferred("standalone source changed")
        output_fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        with os.fdopen(output_fd,"wb") as output:
            with os.fdopen(os.dup(input_fd),"rb") as stream:
                while True:
                    supervisor.remaining(deadline)
                    block=stream.read(card.CHUNK)
                    if not block:
                        break
                    output.write(block)
            output.flush()
            if not firmware:
                os.fchown(output.fileno(),before.st_uid,before.st_gid)
                os.fchmod(output.fileno(),stat.S_IMODE(before.st_mode))
                # Copy Linux ACLs and capabilities explicitly; independent
                # evidence compares actual destination xattrs afterwards.
                for key in os.listxattr(input_fd):
                    os.setxattr(output.fileno(),key,os.getxattr(input_fd,key))
                os.utime(output.fileno(),ns=(before.st_atime_ns,before.st_mtime_ns))
            os.fsync(output.fileno())
        if card._stamp(os.fstat(input_fd))!=card._stamp(before):
            raise Deferred("standalone source changed")
    finally:
        os.close(input_fd)
    supervisor.tree.sync_dir(target.parent)


BASE_TRANSFER = "single-use-private-v1"


def consumes_base(plan):
    """An authenticated v2 plan may consume one private staged base."""
    return plan.get("base_transfer") == BASE_TRANSFER


def private_base_parent(base_root, base_firmware, destination_parent):
    """Require a single private same-filesystem pair, never a live root."""
    root,firmware=Path(base_root),Path(base_firmware)
    parent=supervisor.private_directory(root.parent)
    dst=supervisor.private_directory(destination_parent)
    if (not parent.name.startswith("base-once-") or root != parent/"root"
            or firmware != parent/"firmware" or set(p.name for p in parent.iterdir()) != {"root","firmware"}
            or supervisor.overlaps(parent,dst) or parent.stat().st_dev != dst.stat().st_dev):
        raise Deferred("single-use base requires a private isolated same-filesystem pair")
    for item in (root,firmware):
        _,info=card._tree_root(item)
        if info.st_dev != parent.stat().st_dev or info.st_uid != os.geteuid():
            raise Deferred("private base tree binding differs")
    return parent


def _consume_base(base_root,base_firmware,destination,base,plan_sha256,deadline,guard):
    """Move the sealed pair atomically, leaving an intent on any uncertainty."""
    parent=private_base_parent(base_root,base_firmware,destination.parent)
    flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
    old_fd=os.open(parent.parent,flags)
    try:
        new_fd=os.open(destination.parent,flags)
        src_fd=None
        try:
            src_fd=os.open(parent.name,flags,dir_fd=old_fd)
            source_info=os.fstat(src_fd)
            children={name:os.stat(name,dir_fd=src_fd,follow_symlinks=False)
                      for name in ("root","firmware")}
            def verify_children():
                return (set(os.listdir(src_fd)) == {"root","firmware"} and
                        all(os.path.samestat(os.stat(name,dir_fd=src_fd,follow_symlinks=False),info)
                            for name,info in children.items()))
            def verify_named():
                if (not os.path.samestat(os.fstat(old_fd),parent.parent.lstat())
                        or not os.path.samestat(os.fstat(new_fd),destination.parent.lstat())
                        or not os.path.samestat(os.stat(parent.name,dir_fd=old_fd,follow_symlinks=False),source_info)
                        or not verify_children() or os.path.lexists(destination)):
                    raise Deferred("private base handoff path changed")
            verify_named()
            supervisor.write_receipt(destination.parent,"base-handoff-intent.json",
                {"schema_version":1,"plan_sha256":plan_sha256,"base_sha256":digest(base),
                 "source_parent_device":source_info.st_dev,"source_parent_inode":source_info.st_ino})
            if guard() is not True:
                raise Deferred("private base handoff custody unavailable")
            verify_named()
            # The entire pair moves in one atomic no-replace operation; the
            # path remains on source staging, never on candidate media.
            try:
                rename=ctypes.CDLL(None,use_errno=True).renameat2
            except AttributeError:
                raise Deferred("atomic no-replace base handoff unavailable") from None
            rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
            rename.restype=ctypes.c_int
            if rename(old_fd,os.fsencode(parent.name),new_fd,os.fsencode(destination.name),1)!=0:
                error=ctypes.get_errno()
                raise OSError(error,os.strerror(error))
            os.fsync(old_fd)
            os.fsync(new_fd)
            if (os.path.lexists(parent) or not os.path.samestat(destination.lstat(),source_info)
                    or not os.path.samestat(os.fstat(new_fd),destination.parent.lstat())
                    or not verify_children()):
                raise Deferred("private base handoff outcome uncertain")
        finally:
            if src_fd is not None:
                os.close(src_fd)
            os.close(new_fd)
    finally:
        os.close(old_fd)
    if guard() is not True:
        raise Deferred("private base handoff custody unavailable")
    observed={v:card.manifest(destination/v,firmware=v=="firmware",deadline=deadline)
              for v in ("root","firmware")}
    if observed!=base:
        raise Deferred("moved private base manifest mismatch")
    return digest(
        {"schema_version":1,"plan_sha256":plan_sha256,"base_sha256":digest(base),
         "status":"single-use-private-base-moved"})


PLAN_FIELDS=("schema_version","box_id","inventory_sha256","dependencies_sha256",
             "selection_sha256","approval_sha256","base_sha256","enrollment_sha256","mappings")


def validate_plan(plan, *, enrollment, request_id):
    """Legacy v1 remains readable; v2 binds a generation to the reviewed run."""
    version=plan.get("schema_version")
    if type(version) is not int or version not in (1,2):
        raise Deferred("unsupported assembly plan")
    if "base_transfer" in plan and (version!=2 or not consumes_base(plan)):
        raise Deferred("unsupported base handoff")
    live = "base_capture" in plan
    if live:
        if version != 2 or not consumes_base(plan) or plan.get("base_sha256") is not None:
            raise Deferred("autonomous base requires a consumable v2 plan without a precomputed digest")
        base_capture.validate(plan["base_capture"])
    inv.fields(plan,PLAN_FIELDS+(("generation_evidence",) if version==2 else ())
               +(("base_transfer",) if consumes_base(plan) else ())+(("base_capture",) if live else ()))
    if version==1:
        return None
    row=plan["generation_evidence"]
    a=generation.audit
    a.exact(row,("baseline","baseline_sha256","parent_marker","parent_marker_sha256",
                 "runtime_manifest","runtime_manifest_sha256"))
    baseline=a.validate_baseline(row["baseline"])
    raw=a.canonical(baseline)
    generation.require(hashlib.sha256(raw).hexdigest()==row["baseline_sha256"] and
                       baseline["generation"]==request_id and baseline["source_node"]==plan["box_id"])
    source=baseline["source_identity"]
    boot,root=card.media.normalize_enrollment(enrollment)["partitions"]
    candidate={"machine_sha256":source["machine_sha256"],
               "root_uuid":root["uuid"],"root_partuuid":root["partuuid"],
               "boot_uuid":boot["uuid"],"boot_partuuid":boot["partuuid"]}
    parent=None
    if row["parent_marker"] is not None:
        generation.require(type(row["parent_marker"]) is str)
        parent_raw=row["parent_marker"].encode("utf8")
        generation.require(len(parent_raw)<=generation.MAX_MARKER and
                           hashlib.sha256(parent_raw).hexdigest()==row["parent_marker_sha256"])
        parent=generation.validate_marker(json.loads(parent_raw,object_pairs_hook=a.pairs))
        generation.require(parent["source_node"]==baseline["source_node"] and
                           generation.same_media(parent["candidate_identity"],source))
    else:
        generation.require(row["parent_marker_sha256"] is None)
    review=dict(schema_version=1,source_node=baseline["source_node"],generation=request_id,
                parent_generation=parent["generation"] if parent else None,
                source_identity=source,candidate_identity=candidate,baseline_sha256=row["baseline_sha256"],
                parent_marker_sha256=row["parent_marker_sha256"],runtime_manifest=row["runtime_manifest"],
                runtime_manifest_sha256=row["runtime_manifest_sha256"],
                staging_root="/private-stage/root",staging_firmware="/private-stage/firmware")
    generation.validate_review(review)
    return review,raw,baseline,parent


def verify_generation_source(plan, enrollment, request_id, observation, *, tree=None):
    evidence=validate_plan(plan,enrollment=enrollment,request_id=request_id)
    if evidence is None:
        return
    review,_,_,parent=evidence
    tree=tree or generation.audit.Tree(Path("/"),Path("/boot/firmware"))
    rows=card.media.flatten(observation)
    roots=[(row,disk) for row,disk,_ in rows if "/" in row["mountpoints"]]
    boots=[(row,disk) for row,disk,_ in rows if "/boot/firmware" in row["mountpoints"]]
    if len(roots)!=1 or len(boots)!=1 or roots[0][1]!=boots[0][1] or roots[0][0]["fstype"]!="ext4" or boots[0][0]["fstype"]!="vfat":
        raise Deferred("source root and boot topology differs")
    root,boot=roots[0][0],boots[0][0]
    observed=dict(machine_sha256=hashlib.sha256(tree.read("etc/machine-id",256).strip()).hexdigest(),
                  root_uuid=root["uuid"],root_partuuid=root["partuuid"],
                  boot_uuid=boot["uuid"],boot_partuuid=boot["partuuid"])
    generation.audit.validate_identity(observed)
    for part in (root,boot):
        for key in ("uuid","partuuid"):
            if sum((row[key] or "").lower()==part[key].lower() for row,_,_ in rows)!=1:
                raise Deferred("source partition identity duplicated")
    if not generation.same_media(observed,review["source_identity"]):
        raise Deferred("generation baseline does not belong to mounted source")
    if tree.exists(generation.MARKER):
        meta=tree.meta(generation.MARKER)
        raw=tree.read(generation.MARKER,generation.MAX_MARKER)
        if (parent is None or meta["type"]!="file" or meta["mode"]!=0o600 or meta["uid"]!=os.geteuid()
                or hashlib.sha256(raw).hexdigest()!=review["parent_marker_sha256"]):
            raise Deferred("source generation marker differs")
    elif parent is not None:
        raise Deferred("reviewed source generation marker unavailable")


def assemble(destination, *, stage, execution_sha256, pins, inventory, dependencies, plan,
             plan_sha256, base_root, base_firmware, enrollment, deadline, guard,
             copy_tree=_copy_tree, base_seal_sha256=None, seals=None, on_target=False, mounted_base=None):
    """Create a private, new boot/root tree; verify every mapped artifact."""
    if digest(plan)!=sha(plan_sha256):
        raise Deferred("assembly plan not authenticated")
    plan=json.loads(supervisor.canonical_json(plan),object_pairs_hook=inv.unique_pairs)
    validate_plan(plan,enrollment=enrollment,request_id=pins["request_id"])
    if (plan["box_id"]!=inventory["box_id"] or plan["inventory_sha256"]!=digest(inventory)
            or plan["dependencies_sha256"]!=digest(dependencies)
            or plan["selection_sha256"]!=pins["selection_sha256"] or plan["approval_sha256"]!=pins["approval_sha256"]
            or plan["enrollment_sha256"]!=card.media.digest(card.media.normalize_enrollment(enrollment))):
        raise Deferred("assembly plan binding differs")
    def check():
        supervisor.remaining(deadline)
        if guard() is not True:
            raise Deferred("assembly custody unavailable")
    check()
    paths=verify_execution(stage,pins=pins,execution_sha256=execution_sha256,
                           inventory=inventory,dependencies=dependencies,deadline=deadline,seals=seals)
    mappings=_mapping(plan,paths)
    overlays = kindle_overlays(plan["mappings"])
    worktrees = {dest: src for src, vol, dest in mappings if vol == "root"}
    destination=Path(destination)
    parent=supervisor.private_directory(destination.parent)
    base_root,base_firmware=Path(base_root),Path(base_firmware)
    if on_target:
        if ("base_capture" not in plan or not consumes_base(plan)
                or base_root!=destination/"root" or base_firmware!=destination/"firmware"
                or destination!=supervisor.private_directory(destination)
                or supervisor.overlaps(destination,Path(stage))):
            raise Deferred("invalid mounted assembly")
    elif (not destination.is_absolute() or os.path.lexists(destination)
            or any(supervisor.overlaps(destination,p) for p in (Path(stage),base_root,base_firmware))
            or supervisor.overlaps(base_root,base_firmware)):
        raise Deferred("unsafe assembly destination/base")
    base = mounted_base if on_target else {
        "root":card.manifest(base_root,firmware=False,deadline=deadline),
        "firmware":card.manifest(base_firmware,firmware=True,deadline=deadline)}
    live = "base_capture" in plan
    if live != (base_seal_sha256 is not None):
        raise Deferred("autonomous base seal binding unavailable")
    expected_base = base_seal_sha256 if live else plan["base_sha256"]
    if digest(base)!=sha(expected_base):
        raise Deferred("immutable base manifest mismatch")
    # Check every overlay path before writing even the private assembly.
    bases={"root":base_root,"firmware":base_firmware}
    for source,volume,relative in mappings:
        if volume == "root" and relative in overlays:
            worktree = worktrees[relative.parent]
            if not source.is_dir() or not worktree.is_dir() or os.path.lexists(worktree / relative.name):
                raise Deferred("Kindle overlay requires an empty worktree slot")
            continue
        dest=bases[volume]/relative
        if dest.parent.resolve(strict=True)!=dest.parent or not dest.parent.is_dir() or os.path.lexists(dest):
            raise Deferred("reviewed base must omit overlay target and retain canonical parent")
        if volume=="firmware" and any(p in ("cmdline.txt","config.txt","kernel8.img") for p in relative.parts):
            raise Deferred("overlay may not replace base boot-critical files")
        if volume=="root" and str(relative) in ("etc/fstab","usr/lib/systemd/systemd"):
            raise Deferred("overlay may not replace base boot-critical files")
    check()
    roots={name:destination/name for name in bases}
    handoff=None
    if on_target:
        check()
    elif consumes_base(plan):
        handoff=_consume_base(base_root,base_firmware,destination,base,plan_sha256,deadline,guard)
    else:
        destination.mkdir(mode=0o700)
        supervisor.tree.sync_dir(parent)
        for volume,source in bases.items():
            target=roots[volume]
            target.mkdir(mode=0o700)
            copy_tree(source,target,volume=="firmware",deadline)
            if card.manifest(target,firmware=volume=="firmware",deadline=deadline)!=base[volume]:
                raise Deferred("base tree copy mismatch")
            check()
    modified={}
    expected=[]
    for source,volume,relative in mappings:
        check()
        firmware=volume=="firmware"
        target=roots[volume]/relative
        if target.parent.resolve(strict=True)!=target.parent or os.path.lexists(target):
            raise Deferred("assembly overlay parent changed")
        modified.setdefault(target.parent,target.parent.lstat())
        if source.is_dir():
            evidence=card.manifest(source,firmware=firmware,deadline=deadline)
            target.mkdir(mode=0o700)
            copy_tree(source,target,firmware,deadline)
            observe=lambda p:card.manifest(p,firmware=firmware,deadline=deadline)
        else:
            evidence=_file_evidence(source,firmware,deadline)
            _copy_file(source,target,firmware,deadline)
            observe=lambda p:_file_evidence(p,firmware,deadline)
        if not on_target and (observe(target)!=evidence or observe(source)!=evidence):
            raise Deferred("assembled selected output mismatch")
        expected.append((source,target,firmware,source.is_dir(),evidence))
    # Preserve base parent directory mtime, not incidental assembly time.
    for directory,info in modified.items():
        if directory==roots["firmware"] or roots["firmware"] in directory.parents:
            continue
        os.utime(directory,ns=(info.st_atime_ns,info.st_mtime_ns),follow_symlinks=False)
        supervisor.tree.sync_dir(directory)
    for source,target,firmware,is_dir,evidence in expected:
        for path in ((target,) if on_target else (source,target)):
            if path == target and not firmware and (target / "state").relative_to(roots["root"]) in overlays:
                # Each delegated directory is checked independently below.
                actual = card.worktree_manifest(target, deadline=deadline)
            else:
                actual=(card.manifest(path,firmware=firmware,deadline=deadline) if is_dir else _file_evidence(path,firmware,deadline))
            if actual!=evidence:
                raise Deferred("assembled output changed")
    # Verify no mutation of the validated stage or base, and exact target-
    # specific boot references before the writer can receive the result.
    verify_execution(stage,pins=pins,execution_sha256=execution_sha256,
                     inventory=inventory,dependencies=dependencies,deadline=deadline,seals=seals)
    if on_target:
        # Overlay paths were absent before the copy. Account for each
        # verified addition once, including nested delegated resources.
        actual = {"kind":"mounted-projection-v1", "base_metadata_sha256":digest(base),
                  "execution_sha256":execution_sha256, "plan_sha256":plan_sha256,
                  "enrollment_sha256":plan["enrollment_sha256"]}
        for name, path in roots.items():
            info = path.lstat()
            actual[name] = {"binding":[info.st_dev,info.st_ino],
                            "bytes":base[name]["bytes"], "entries":base[name]["entries"]}
        for _,_,fat,_,evidence in expected:
            part = actual["firmware" if fat else "root"]
            part["bytes"] += evidence["bytes"]
            part["entries"] += evidence.get("entries", 1)
    elif handoff is not None:
        # The original base was consumed, not copied. Compare the actual
        # resulting base projection, omitting only authenticated overlays;
        # overlap and exact overlay content were independently checked above.
        for volume in roots:
            omitted=tuple(str(relative) for _,vol,relative in mappings if vol==volume)
            observed=card._manifest(roots[volume],firmware=volume=="firmware",deadline=deadline,
                                    allow_empty_lost_found=False,delegated=(),direct_paths=omitted)
            if observed!=base[volume]:
                raise Deferred("consumed base changed outside reviewed overlays")
    elif {"root":card.manifest(base_root,firmware=False,deadline=deadline),
          "firmware":card.manifest(base_firmware,firmware=True,deadline=deadline)}!=base:
        raise Deferred("base changed during assembly")
    prepared=None
    if plan["schema_version"]==2:
        check()
        reviewed,raw,baseline,parent=validate_plan(plan,enrollment=enrollment,request_id=pins["request_id"])
        reviewed.update(staging_root=str(roots["root"]),staging_firmware=str(roots["firmware"]))
        if on_target:
            new_parent = not (roots["root"]/"var/lib/gway-box").exists()
        prepared=generation.prepare_verified(roots["root"],roots["firmware"],reviewed,plan_sha256,raw,baseline,parent,
                                             **({"mounted":on_target} if on_target else {}))
        check()
    if on_target:
        if prepared is not None:
            actual["root"]["entries"] += 4 + int(new_parent)
            for name in (generation.BASELINE, generation.RUNTIME_MANIFEST, generation.MARKER):
                actual["root"]["bytes"] += (roots["root"]/name).lstat().st_size
        card.boot_references(roots["root"],roots["firmware"],enrollment)
    else:
        actual=card.assembly(roots["root"],roots["firmware"],enrollment,deadline)
    check()
    outcome={"schema_version":1,**pins,"execution_sha256":execution_sha256,"plan_sha256":plan_sha256,
             "assembly_sha256":digest(actual),"status":"assembled-selected-candidate",
             "boot_reference_verified":True,"boot_tested":False,"production_last_good":False}
    if handoff is not None:
        outcome["base_handoff_sha256"]=handoff
    if on_target:
        outcome["mounted_projection"] = actual
    elif live:
        outcome["generated_base_sha256"]=base_seal_sha256
    if prepared is not None:
        outcome["generation_evidence"]=prepared
    return {**outcome,"receipt_sha256":supervisor.digest(supervisor.canonical_json(outcome))}
