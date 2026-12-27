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
                             + (" direct" if "direct" in profile else ""))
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
    require(mode in modes <= {"manual", "scheduled"}, "disabled mode")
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
        # Planning an installed timer does not require a card. The actual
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


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("release")
    parser.add_argument("--publish", type=Path, help="save a reviewed profile in a new private release")
    parser.add_argument("--system-root", required=True)
    parser.add_argument("--profile-sha256", required=True)
    parser.add_argument("--mode", choices=("manual", "scheduled"), required=True)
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
