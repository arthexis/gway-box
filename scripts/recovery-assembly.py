"""Assemble reviewed boot/root trees from an immutable base and selected restores.

No raw live filesystem clone, automatic destination discovery, overwrite of
a base path, device access, installation or boot claim. The owner-reviewed
base must be prepared with each overlay scope absent and exact enrolled boot
references already set. All restored resource outputs must be explicitly
mapped once; an unresolved/omitted artifact fails before assembly.
"""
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


def _metadata(directory, name, expected=None):
    raw = supervisor.contract.bundle.read_regular(directory, name, inv.LIMIT)
    actual = hashlib.sha256(raw).hexdigest()
    if expected is not None and actual != sha(expected):
        raise Deferred("selected execution evidence changed")
    return json.loads(raw, object_pairs_hook=inv.unique_pairs), actual


def verify_execution(stage, *, pins, execution_sha256, inventory, dependencies, deadline):
    """Reverify the actual entire selected stage after owner release."""
    stage = supervisor.private_directory(stage)
    info = stage.lstat()
    identity = (info.st_dev, info.st_ino)
    execution, actual = _metadata(stage, "execution.json", execution_sha256)
    expected_flags = {"schema_version":1, "status":"selected-stage-verified",
                      "outer_scope_exit_verified":True, "backup_admitted":False,
                      "production_last_good":False, "boot_tested":False}
    if (set(execution) != set(pins) | set(expected_flags) | {"stage_receipt_sha256"}
            or any(execution.get(k) != v for k,v in pins.items())
            or any(execution.get(k) is not v if type(v) is bool else execution.get(k) != v
                   for k,v in expected_flags.items())):
        raise Deferred("selected execution binding unavailable")
    receipt, receipt_digest = _metadata(stage, "receipt.json", execution["stage_receipt_sha256"])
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
            or set(p.name for p in stage.iterdir()) != set(groups)|{"attempt.json","receipt.json","execution.json"}):
        raise Deferred("selected stage graph changed")
    paths = {}
    for group in order:
        directory = supervisor.private_directory(stage/group)
        row, _ = _metadata(directory,"receipt.json",receipt["groups"][group])
        if (row.get("schema_version") != 1 or row.get("scope") != "selected-resource-group"
                or row.get("attempt_sha256") != attempt_digest or row.get("group") != group
                or row.get("owner_restore_invariant_verified") is not True
                or row.get("production_last_good") is not False or row.get("backup_admitted") is not False
                or row.get("requires") != {name:receipt["groups"][name] for name in requires[group]}
                or type(row.get("members")) is not dict or set(row["members"]) != set(groups[group])):
            raise Deferred("selected group binding unavailable")
        names = set(groups[group])|{"receipt.json"}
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
    selected._verify_stage_after_exit(stage,{**receipt,"receipt_sha256":receipt_digest},identity,deadline)
    if _metadata(stage,"execution.json",actual)[0] != execution:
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


def assemble(destination, *, stage, execution_sha256, pins, inventory, dependencies, plan,
             plan_sha256, base_root, base_firmware, enrollment, deadline, guard,
             copy_tree=_copy_tree):
    """Create a private, new boot/root tree; verify every mapped artifact."""
    if digest(plan)!=sha(plan_sha256):
        raise Deferred("assembly plan not authenticated")
    plan=json.loads(supervisor.canonical_json(plan),object_pairs_hook=inv.unique_pairs)
    inv.fields(plan,("schema_version","box_id","inventory_sha256","dependencies_sha256",
                     "selection_sha256","approval_sha256","base_sha256","enrollment_sha256","mappings"))
    if (type(plan["schema_version"]) is not int or plan["schema_version"]!=1
            or plan["box_id"]!=inventory["box_id"] or plan["inventory_sha256"]!=digest(inventory)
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
                           inventory=inventory,dependencies=dependencies,deadline=deadline)
    mappings=_mapping(plan,paths)
    overlays = kindle_overlays(plan["mappings"])
    worktrees = {dest: src for src, vol, dest in mappings if vol == "root"}
    destination=Path(destination)
    parent=supervisor.private_directory(destination.parent)
    base_root,base_firmware=Path(base_root),Path(base_firmware)
    if (not destination.is_absolute() or os.path.lexists(destination)
            or any(supervisor.overlaps(destination,p) for p in (Path(stage),base_root,base_firmware))
            or supervisor.overlaps(base_root,base_firmware)):
        raise Deferred("unsafe assembly destination/base")
    base={"root":card.manifest(base_root,firmware=False,deadline=deadline),
          "firmware":card.manifest(base_firmware,firmware=True,deadline=deadline)}
    if digest(base)!=sha(plan["base_sha256"]):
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
    destination.mkdir(mode=0o700)
    supervisor.tree.sync_dir(parent)
    roots={name:destination/name for name in bases}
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
        if observe(target)!=evidence or observe(source)!=evidence:
            raise Deferred("assembled selected output mismatch")
        expected.append((source,target,firmware,source.is_dir(),evidence))
    # Preserve base parent directory mtime, not incidental assembly time.
    for directory,info in modified.items():
        if directory==roots["firmware"] or roots["firmware"] in directory.parents:
            continue
        os.utime(directory,ns=(info.st_atime_ns,info.st_mtime_ns),follow_symlinks=False)
        supervisor.tree.sync_dir(directory)
    for source,target,firmware,is_dir,evidence in expected:
        for path in (source,target):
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
                     inventory=inventory,dependencies=dependencies,deadline=deadline)
    if {"root":card.manifest(base_root,firmware=False,deadline=deadline),
        "firmware":card.manifest(base_firmware,firmware=True,deadline=deadline)}!=base:
        raise Deferred("base changed during assembly")
    actual=card.assembly(roots["root"],roots["firmware"],enrollment,deadline)
    check()
    outcome={"schema_version":1,**pins,"execution_sha256":execution_sha256,"plan_sha256":plan_sha256,
             "assembly_sha256":digest(actual),"status":"assembled-selected-candidate",
             "boot_reference_verified":True,"boot_tested":False,"production_last_good":False}
    return {**outcome,"receipt_sha256":supervisor.write_receipt(destination,"receipt.json",outcome)}
