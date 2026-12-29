"""Offline compilation of a private, independently pinned node release."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


if "discovery" not in globals():
    discovery = load("recovery_discovery")
    media = load("recovery-media")
contract = discovery.contract
require = contract.require


def decode(raw):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=contract.unique)


def read(root, name):
    return discovery.read_file(root, name, discovery.MIB)


def profile_plan(root, system, pin, mode, observation, *, candidate=None):
    """Both descriptors are trusted directory roots. No live authorization."""
    meta = os.fstat(root)
    require(meta.st_uid == os.geteuid() and not meta.st_mode & 0o077, "private release required")
    raw = read(root, "profile.json") if candidate is None else candidate
    require(len(raw) <= discovery.MIB, "oversize profile")
    require(contract.digest(raw) == pin, "profile pin")
    profile = decode(raw)
    contract.fields(profile, "version box_id purpose modes machine_sha256 root_partuuid "
                             "protected_mounts inventory_sha256 enrollment exclusions stage"
                             + (" direct" if "direct" in profile else "")
                             + (" node_profile_sha256" if "node_profile_sha256" in profile else ""))
    if "node_profile_sha256" in profile:
        require(type(profile["node_profile_sha256"]) is str and
                re.fullmatch("[0-9a-f]{64}",profile["node_profile_sha256"]), "invalid node pin")
    if "direct" in profile:
        direct = profile["direct"]
        contract.fields(direct, "scope base_capture_sha256 paths")
        require(direct["scope"]=="root-and-firmware" and type(direct["paths"]) is dict
                and type(direct["base_capture_sha256"]) is str
                and re.fullmatch("[0-9a-f]{64}",direct["base_capture_sha256"]),
                "invalid direct capture profile")
    require(type(profile["version"]) is int and profile["version"] == 1, "profile version")
    require(profile["purpose"] in ("operational-recovery", "full-archive", "clean-rebuild"),
            "unknown purpose")
    stage = profile["stage"]
    if stage is not None:
        contract.fields(stage, "policy_sha256 approved_sha256")
        require(all(type(v) is str and re.fullmatch("[0-9a-f]{64}", v) for v in stage.values()),
                "invalid private approval pins")
    modes = contract.ids(profile["modes"])
    require(mode == "manual" and mode in modes <= {"manual", "scheduled"}, "disabled mode")
    node = profile["box_id"]
    with discovery.directory(system, ["etc"]) as etc:
        hostname = read(etc, "hostname").decode("ascii").strip().split(".")[0]
        machine = read(etc, "machine-id").strip()
        require(hostname == node and re.fullmatch(b"[0-9a-f]{32}", machine)
                and machine != b"0"*32 and contract.digest(machine) == profile["machine_sha256"],
                "foreign machine")
    mounts = profile["protected_mounts"]
    require(type(mounts) is list and "/" in mounts and len(mounts) == len(set(mounts))
            and all(m == "/" or m.startswith("/") and discovery.parts(m[1:]) for m in mounts),
            "invalid protected mounts")
    source = profile["root_partuuid"]
    require(type(source) is str and media.ID.fullmatch(source), "source identity")
    if observation is None:
        # Validating a local profile does not require a card. The actual
        # writer repeats the same matcher on its live, held observation.
        media.normalize_enrollment(profile["enrollment"], box_id=node)
        evidence = None
    else:
        evidence = media.match_profile(profile["enrollment"], observation, node, mounts, source=source)
    plan = discovery.discover(root, profile["inventory_sha256"], system)
    inventory = read(root, "inventory.json")
    require(contract.digest(inventory) == plan["inventory_sha256"], "inventory changed")
    selection = decode(inventory)["profile"]
    exclusions = profile["exclusions"]
    require(type(exclusions) is dict and len(exclusions) <= 1000, "invalid exclusions")
    scoped = set(selection["resources"])
    for names in selection["resources"].values():
        scoped.update(names)
    for key, reason in exclusions.items():
        require(contract.identifier(key) not in scoped and reason in ("excluded", "regenerable"),
                "conflicting disposition")
    if candidate is None:
        require(read(root, "profile.json") == raw, "profile changed")
    return dict(plan, stage=stage, box_id=node, purpose=profile["purpose"], profile_sha256=pin,
                media=media.redacted(evidence) if evidence else None, required=selection["required"],
                optional=selection["optional"], exclusions=exclusions, restore_verified=False)


def separate_release(root, system):
    # Check the actual directory descriptors, including aliases of the fixture.
    stop = os.fstat(system)
    current = os.dup(root)
    try:
        for _ in range(1024):
            here = os.fstat(current)
            require(not os.path.samestat(here, stop), "release inside observed tree")
            parent = os.open("..", discovery.DIRECTORY, dir_fd=current)
            os.close(current)
            current = parent
            if os.path.samestat(here, os.fstat(current)):
                return
        raise ValueError("release path too deep")
    finally:
        os.close(current)


def publish(root, raw):
    """Publish once in a prepared private release. Never replace another profile."""
    name = ".profile-" + secrets.token_hex(16)
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=root)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        try:
            os.link(name, "profile.json", src_dir_fd=root, dst_dir_fd=root, follow_symlinks=False)
        except FileExistsError:
            require(read(root, "profile.json") == raw, "release already bound")
    finally:
        os.unlink(name, dir_fd=root)
        os.fsync(root)


def legacy_selection(inventory, graph, *, order_groups=None):
    """Extract existing decisions without importing site code or minting approval."""
    order = (order_groups or load("verify-recovery-contract").order_groups)(inventory, graph)
    members = {row["id"]: row["members"] for row in inventory["groups"]}
    require(contract.BASE in order, "missing baseline")
    methods = {r["id"]: r["method"] for r in inventory["resources"]}
    claims = {key: dict(owner=group, method=methods[key])
              for group, keys in members.items() for key in keys}
    return dict(box_id=inventory["box_id"], claims=claims,
                profile=dict(required=order, optional=[], resources=members),
                requires={r["id"]: sorted(r["requires"]) for r in graph["groups"]})


def bind_selection(plan, inventory, graph, *, order_groups=None):
    expected = legacy_selection(inventory, graph, order_groups=order_groups)
    require(plan["box_id"] == expected["box_id"] and plan["claims"] == expected["claims"]
            and {k: sorted(v) for k, v in plan["requires"].items()} == expected["requires"],
            "private selection differs from approved node profile")


def execute_profile_stage(root, system, pin, mode, observation, *, selected, destination,
                          provider_pins, **inputs):
    """Trusted caller supplies authenticated owner adapters and original stage authority."""
    plan = profile_plan(root, system, pin, mode, observation)
    require(plan["purpose"] == "operational-recovery" and plan["pins"] == provider_pins,
            "wrong recovery purpose or owner packages")
    require(plan["stage"] == {key: inputs[key] for key in ("policy_sha256", "approved_sha256")},
            "private selector or policy drift")
    bind_selection(plan, inputs["inventory"], inputs["dependencies"])
    # Preserve every existing selector, owner review, capacity, native snapshot,
    # isolated replay, policy, window and admission check in the selected engine.
    return selected.execute_selected_stage(destination, **inputs)


def rehearse(plan, providers):
    """Disposable fixtures only. Objects come from the caller, never package bytes."""
    require(plan["admitted"] is False and not plan["media"]["write_authorized"]
            and plan["purpose"] == "operational-recovery", "invalid exercise")
    order = plan["order"]
    require(set(order) == set(providers), "wrong provider set")
    for name in order:
        owner = providers[name]
        claims = {key: row["method"] for key, row in plan["claims"].items() if row["owner"] == name}
        require(owner.pins == plan["pins"][name] and owner.methods == claims, "wrong adapter")
    snapshots = {name: providers[name].capture() for name in order}
    for name in order:
        providers[name].restore(snapshots[name])
        require(providers[name].verify() is True, "restore failed")
    return dict(exercised=order, admitted=False, restore_verified=False)


def dispatch_binding(profile_bytes, pin, exclusions):
    """Offline input for a new owner review. Never edit an installed dispatch."""
    require(contract.digest(profile_bytes)==pin, "profile pin")
    profile = decode(profile_bytes)
    require(profile["stage"] is not None and profile["purpose"]=="operational-recovery",
            "profile lacks private stage review")
    require("direct" in profile and profile["direct"]["paths"]==exclusions
            and set(exclusions)==set(profile["exclusions"]), "incomplete exclusion mapping")
    tools = {name: contract.digest(Path(__file__).with_name(name+".py").read_bytes())
             for name in ("recovery_providers","recovery_discovery","recovery-fleet")}
    return dict(profile_sha256=pin, tools=tools, exclusions=dict(exclusions),
                **{k:profile[k] for k in ("inventory_sha256","protected_mounts","root_partuuid")})


# Node decisions are independent of the media-bound execution release.
# This CLI never imports owners, enumerates block devices or launches a job.
NODE_ROOT = Path("/")
NODE_PROFILE = "node-profile.json"
CHOICES = ("include", "exclude", "regenerable", "pending")


class ProfileError(ValueError):
    pass


def ensure(condition, code):
    if not condition:
        raise ProfileError(code)


def _trusted(path, *, directory=False, private=False):
    import stat
    info = path.lstat()
    ensure(info.st_uid==os.geteuid() and not info.st_mode & (0o077 if private else 0o022)
           and (stat.S_ISDIR(info.st_mode) if directory else
                stat.S_ISREG(info.st_mode) and info.st_nlink==1), "unsafe-local-path")
    return info


def _local_bytes(path, *, private=False):
    _trusted(path, private=private)
    fd = os.open(path.parent, discovery.DIRECTORY)
    try:
        return read(fd, path.name)
    finally:
        os.close(fd)


def _present(root, marker):
    import stat
    parts = discovery.parts(marker)
    ensure(parts[0] in {"etc","opt","usr","home","var"}, "unsafe-marker")
    device = root.stat().st_dev
    current = root
    for part in parts:
        current = current/part
        try:
            info = current.lstat()
        except FileNotFoundError:
            return False
        ensure(info.st_dev==device and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)),
               "unsafe-marker")
    return True


def _discover_local(root, folder):
    """Data-only opt-in declarations. A declaration confers no code authority."""
    resources = {}
    providers = {}
    if os.path.lexists(folder):
        _trusted(folder,directory=True)
        for path in sorted(p for p in folder.iterdir() if p.name.endswith(".json")):
            ensure(len(providers)<128, "too-many-providers")
            raw = _local_bytes(path)
            row = decode(raw)
            contract.fields(row,"version id requires resources")
            name = contract.identifier(row["id"])
            ensure(type(row["version"]) is int and row["version"]==1 and name==path.stem,
                   "invalid-provider")
            deps = contract.ids(row["requires"])
            ensure(name not in deps and type(row["resources"]) is dict and row["resources"],
                   "invalid-provider")
            providers[name] = dict(requires=sorted(deps), sha256=contract.digest(raw))
            for key, claim in row["resources"].items():
                contract.fields(claim,"method marker")
                ensure(contract.identifier(key) not in resources and claim["method"] in contract.METHODS,
                       "conflicting-resource")
                resources[key] = dict(owner=name, method=claim["method"],
                                      present=_present(root,claim["marker"]))
                ensure(len(resources)<=1000,"too-many-resources")
    # The baseline is offered even when no applications have opted in yet.
    if contract.BASE not in providers:
        ensure("boot-root" not in resources, "conflicting-resource")
        providers[contract.BASE] = dict(requires=[],sha256=None)
        resources["boot-root"] = dict(owner=contract.BASE,method="stable-tree",
                                      present=_present(root,"etc"))
    return resources, providers


def _previous_choices(raw, node, machine):
    if raw is None:
        return {}
    value = decode(raw)
    contract.fields(value,"version box_id machine_sha256 resources providers")
    ensure(type(value["version"]) is int and value["version"]==1 and value["box_id"]==node
           and value["machine_sha256"]==machine,"foreign-profile")
    rows = value["resources"]
    ensure(type(rows) is dict and type(value["providers"]) is dict, "invalid-profile")
    for key, row in rows.items():
        contract.identifier(key)
        contract.fields(row,"owner method present choice")
        contract.identifier(row["owner"])
        ensure(row["method"] in contract.METHODS and row["choice"] in CHOICES
               and type(row["present"]) is bool, "invalid-profile")
    return rows


def _import_choices(directory, pin, node):
    # Import only typed decisions, never executable paths, grants or selectors.
    raw = _local_bytes(directory/"profile-import.json",private=True)
    ensure(contract.digest(raw)==pin, "import-pin-mismatch")
    doc = decode(raw)
    bundle = doc["template"] if doc.get("schema_version")==3 else doc
    inv = bundle["inventory"]
    ensure(node==inv["box_id"]==bundle["review"]["box_id"],"foreign-profile")
    claims = legacy_selection(inv,bundle["dependencies"])["claims"]
    return {key:dict(row,choice="include",present=False) for key,row in claims.items()}


def _retire_absent(root, directory, node, args):
    """Edit only the private, inert system selection. Never invent a fleet declaration."""
    ensure(args.operation == "update" and not args.from_dispatch
           and not any(getattr(args, choice) for choice in CHOICES), "retirement-only-update")
    ensure(not any(os.path.lexists(directory / name)
                   for name in (NODE_PROFILE, "recovery-dispatch.json", "recurring.draft.json")),
           "ambiguous-profile")
    receiver = load("recovery-installed")
    target = directory / receiver.OWNER_PROPOSAL.name
    prior = _local_bytes(target, private=True)
    doc = decode(prior)
    receiver.archive_sources(doc, root=root)
    selection = doc["template"]["selection"]
    plan = doc["template"]["plan"]
    ensure(selection["box_id"] == node, "foreign-profile")
    requested = set(args.retire_absent)
    ensure(len(requested) == len(args.retire_absent), "duplicate-choice")
    rows = selection["bindings"]
    retired = selection.setdefault("retired", [])
    ensure(requested <= {r["id"] for r in rows + retired}, "unknown-resource")
    removing = [r for r in rows if r["id"] in requested]
    retired.extend(removing)
    selection["bindings"] = [r for r in rows if r["id"] not in requested]
    plan["source_layout"] = [m for m in plan["source_layout"] if m["resource"] not in requested]
    plan["native_sqlite"] = sorted(s["path"] for r in selection["bindings"]
                                   for s in r["selectors"] if s["kind"] == "sqlite")
    plan["selection_sha256"] = receiver.digest(selection)
    doc["plan_sha256"] = receiver.digest(plan)
    receiver.archive_sources(doc, root=root)
    data = receiver.coordinator.supervisor.canonical_json(doc) if removing else prior
    ensure(len(data) <= discovery.MIB, "profile-too-large")
    pin = contract.digest((contract.digest(prior) + "\n").encode() + data)
    result = dict(version=1, operation="update", box_id=node, changed=data != prior,
                  status="preview" if removing else "unchanged", proposal_sha256=pin,
                  resources={r["id"]: dict(choice="exclude", present=False) for r in retired},
                  diff={r["id"]: dict(before=dict(choice="include"), after=dict(choice="exclude"))
                        for r in removing}, provider_diff={}, retained=len(selection["bindings"]),
                  plan_sha256=doc["plan_sha256"], backup_started=False, media_authorized=False)
    return result, target, prior, data


def proposal(root, args):
    etc = root/"etc"
    _trusted(etc,directory=True)
    directory = etc/"gway-box"
    if os.path.lexists(directory):
        _trusted(directory,directory=True)
    node = _local_bytes(etc/"hostname").decode("ascii").strip().split(".")[0]
    identity = _local_bytes(etc/"machine-id").strip()
    ensure(re.fullmatch(r"gway-[0-9]{3}",node) and re.fullmatch(b"[a-f0-9]{32}",identity)
           and identity!=b"0"*32,"invalid-local-identity")
    machine = contract.digest(identity)
    if getattr(args, "retire_absent", None):
        return _retire_absent(root, directory, node, args)
    target = directory/NODE_PROFILE
    prior = _local_bytes(target,private=True) if os.path.lexists(target) else None
    ensure(prior is not None or args.operation=="init","run-profile-init-first")
    previous = _previous_choices(prior,node,machine)
    rows = {k:dict(v,present=False) for k,v in previous.items()}
    if args.from_dispatch:
        ensure(args.operation=="init" and prior is None,"import-requires-new-profile")
        rows.update(_import_choices(directory,args.from_dispatch,node))
    observed, providers = _discover_local(root,directory/"providers.d")
    for key, current in observed.items():
        old = rows.get(key)
        if old is not None:
            ensure(all(old[k]==current[k] for k in ("owner","method")), "resource-ownership-drift")
        rows[key] = dict(current,choice=old["choice"] if old else "pending")
    changes = set()
    for choice in CHOICES:
        for key in getattr(args,choice):
            ensure(key in rows,"unknown-resource")
            ensure(key not in changes,"duplicate-choice")
            changes.add(key)
            rows[key]["choice"] = choice
    value = dict(version=1,box_id=node,machine_sha256=machine,resources=rows,providers=providers)
    data = (json.dumps(value,sort_keys=True,separators=(",",":"))+"\n").encode()
    ensure(len(data)<=discovery.MIB and len(rows)<=1000,"profile-too-large")
    diff = {k:dict(before=previous.get(k),after=v) for k,v in rows.items() if previous.get(k)!=v}
    old = decode(prior)["providers"] if prior else {}
    provider_diff = {k:dict(before=old.get(k),after=providers.get(k)) for k in set(old)|set(providers)
                     if old.get(k)!=providers.get(k)}
    ensure(not (args.operation=="init" and prior and (diff or provider_diff)), "use-profile-update")
    if prior and not diff and not provider_diff:
        data = prior
    pin = contract.digest((contract.digest(prior) if prior else "new").encode()+b"\n"+data)
    result = dict(version=1,operation=args.operation,box_id=node,resources=rows,providers=providers,
                  diff=diff,provider_diff=provider_diff,node_profile_sha256=contract.digest(data),proposal_sha256=pin,changed=data!=prior,
                  status="preview" if data!=prior else "unchanged",backup_started=False,
                  media_authorized=False)
    return result, target, prior, data


def apply_proposal(result, target, prior, data):
    import fcntl
    target.parent.mkdir(mode=0o700,exist_ok=True)
    _trusted(target.parent,directory=True)
    parent = os.open(target.parent,discovery.DIRECTORY)
    tmp = ".profile-"+secrets.token_hex(16)
    old = None
    try:
        if prior is not None:
            old = os.open(target.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
            fcntl.flock(old,fcntl.LOCK_EX)
            ensure(os.path.samestat(os.fstat(old),target.lstat()) and
                   _local_bytes(target,private=True)==prior,"profile-changed")
        fd = os.open(tmp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600,dir_fd=parent)
        try:
            with os.fdopen(fd,"wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            if prior is None:
                os.link(tmp,target.name,src_dir_fd=parent,dst_dir_fd=parent,follow_symlinks=False)
            else:
                os.replace(tmp,target.name,src_dir_fd=parent,dst_dir_fd=parent)
        finally:
            try:
                os.unlink(tmp,dir_fd=parent)
            except FileNotFoundError:
                pass
        os.fsync(parent)
        result["status"]="applied"
    finally:
        if old is not None:
            os.close(old)
        os.close(parent)


apply_proposal.mutates = True
proposal.mutates = False


def profile_cli(argv):
    import sys
    import time
    class Parser(argparse.ArgumentParser):
        def error(self, message):
            raise ProfileError("invalid-arguments")
    parser = Parser(prog="gway-box profile",allow_abbrev=False,
                    description="Preview local owner choices. No backup or media operations.")
    parser.add_argument("operation", choices=("init","update"),
                        help="init proposes a new node profile. update compares local declarations.")
    for choice in CHOICES:
        parser.add_argument("--"+choice,action="append",default=[],metavar="RESOURCE",
                            help="Set a proposed resource disposition. Repeat for different resources.")
    parser.add_argument("--retire-absent", action="append", default=[], metavar="RESOURCE",
                        help="Update the private system profile after retiring an absent SQLite family or data directory.")
    parser.add_argument("--from-dispatch",metavar="SHA256",help="Import pinned private profile-import.json on init")
    parser.add_argument("--apply",metavar="SHA256",help="Apply only this exact reviewed proposal")
    parser.add_argument("-M","--no-mutate",action="store_true",help="Preview even with --apply")
    parser.add_argument("-j","--json",action="store_true")
    parser.add_argument("-t","--timed",action="store_true")
    if not argv:
        parser.print_help()
        return 0
    start = time.monotonic()
    operation = "profile"
    try:
        args = parser.parse_args(argv)
        operation += " "+args.operation
        result,target,prior,data = proposal(NODE_ROOT,args)
        if args.apply is not None:
            ensure(argv.count("--apply")+sum(a.startswith("--apply=") for a in argv)==1,
                   "duplicate-approval")
            ensure(args.apply==result["proposal_sha256"],"stale-proposal")
            if not args.no_mutate and result["changed"]:
                apply_proposal(result,target,prior,data)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,RecursionError) as exc:
        code = str(exc) if isinstance(exc,ProfileError) else (
            "local-input-unavailable" if isinstance(exc,OSError) else "invalid-local-input")
        if "-j" in argv or "--json" in argv:
            print(json.dumps(dict(version=1,status="error",error=code,backup_started=False,
                                  media_authorized=False),sort_keys=True))
        else:
            print(f"Profile failed ({code}). See gway-box profile --help.",file=sys.stderr)
        return 2
    finally:
        if "-t" in argv or "--timed" in argv:
            print(f"{operation} {time.monotonic()-start:.3f}s",file=sys.stderr)
    if args.json:
        print(json.dumps(result,sort_keys=True))
    else:
        print(result["box_id"],result["status"])
        for key,row in sorted(result["resources"].items()):
            before = result["diff"].get(key,{}).get("before")
            change = (before["choice"]+" -> " if before else "+ ") if key in result["diff"] else ""
            print(key,change+row["choice"],"present" if row["present"] else "absent")
        for name in sorted(result["provider_diff"]):
            print("Provider changed",name)
        print("Proposal SHA-256",result["proposal_sha256"])
    return 0


def verify_choices(raw, plan, profile):
    ensure(contract.digest(raw)==profile.get("node_profile_sha256"),"node-profile-changed")
    rows = _previous_choices(raw,plan["box_id"],profile["machine_sha256"])
    selected = {k:dict(owner=r["owner"],method=r["method"]) for k,r in rows.items()
                if r["choice"]=="include"}
    excluded = {k:("excluded" if r["choice"]=="exclude" else "regenerable")
                for k,r in rows.items() if r["choice"] in ("exclude","regenerable")}
    ensure(selected==plan["claims"] and excluded==profile["exclusions"],"node-selection-changed")
    ensure(not any(r["choice"]=="pending" for r in rows.values()),
           "unreviewed-local-resources")
    declarations = decode(raw)["providers"]
    for name in {claim["owner"] for claim in selected.values()}:
        ensure(name in declarations,"missing-owner-declaration")
        declared = contract.ids(declarations[name]["requires"])
        if name!=contract.BASE:
            declared.add(contract.BASE)
        ensure(declared==set(plan["requires"][name]),"node-dependencies-changed")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release")
    parser.add_argument("--publish", type=Path, help="save a reviewed profile in a new private release")
    parser.add_argument("--system-root", required=True)
    parser.add_argument("--profile-sha256", required=True)
    parser.add_argument("--mode", choices=("manual",), default="manual")
    parser.add_argument("--observation", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        with args.observation.open("rb") as stream:
            raw = stream.read(discovery.MIB + 1)
        require(len(raw) <= discovery.MIB, "oversize observation")
        require(type(decode(raw)) is dict, "device observation required")
        root = os.open(args.release, discovery.DIRECTORY)
        try:
            system = os.open(args.system_root, discovery.DIRECTORY)
            try:
                if args.publish is not None:
                    separate_release(root, system)
                    with args.publish.open("rb") as stream:
                        candidate = stream.read(discovery.MIB + 1)
                    profile_plan(root, system, args.profile_sha256, args.mode, decode(raw),
                                 candidate=candidate)
                    publish(root, candidate)
                result = profile_plan(root, system, args.profile_sha256, args.mode, decode(raw))
            finally:
                os.close(system)
        finally:
            os.close(root)
    except (ValueError, OSError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        print(json.dumps(dict(status="unverified", admitted=False, restore_verified=False)))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0
