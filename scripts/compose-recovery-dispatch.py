"""Offline private review for legacy 001 or independently approved node profiles. Never load site code or inspect selected paths."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


installed = load("recovery-installed")
private = load("compose-recovery-selection")
package = load("check-timer-install-target")
selected = installed.selected
runtime = installed.coordinator
digest = installed.digest
fields = selected.inv.fields
sha = selected._sha
media = runtime.card.media
BOX = "gway-001"
PATHS = ("state", "workspace", "base_root", "base_firmware")
INPUTS = ("selection", "approval", "policy")
RUN = ("mode", "scheduled_date", "estimated_seconds", "capture_seconds", "selected_user",
       "target_reserve_bytes", "target_reserve_inodes", "budget", "prior_generation_sha256")


def require(ok):
    if not ok:
        raise ValueError("private dispatch review rejected")


def raw_hash(data):
    return hashlib.sha256(data).hexdigest()


def source_bytes(name):
    path = ROOT / name
    require(path.resolve(strict=True) == path and path.is_file())
    with path.open("rb") as stream:
        data = stream.read(installed.LIMIT + 1)
    require(0 < len(data) <= installed.LIMIT)
    return data


def runtime_inputs(groups):
    """Read reviewed checkout components once for both pins and validation."""
    names = ["root", "media", "group-adapters", *("group-" + key for key in groups)]
    parts = {name: source_bytes("owners/components/" + name + ".py") for name in names}
    provider = source_bytes("owners/recovery-provider.py")
    manifest = {name: raw_hash(source_bytes(name)) for name in package.RECOVERY_RUNTIME_FILES}
    pins = dict(runtime_manifest_sha256=raw_hash(media.canonical(manifest)),
                provider_sha256=raw_hash(provider),
                public_components={name: raw_hash(raw) for name, raw in parts.items()})
    return provider, pins, parts, manifest


def source_inputs():
    """Commit to the checkout's public source without executing provider code."""
    inv, graph = (installed._parse(source_bytes("docs/recovery/gway-001." + kind + ".json"))
                  for kind in ("resources", "dependencies"))
    order = runtime.supervisor.contract.order_groups(inv, graph)
    require(inv["box_id"] == BOX and len(order) == 9 and len(inv["resources"]) == 23)
    provider, pins, _, _ = runtime_inputs(order)
    pins.update(inventory_sha256=digest(inv), dependencies_sha256=digest(graph))
    return inv, graph, provider, pins


def read_inputs(directory, review_sha256):
    """Read only the four fixed metadata files through one held parent."""
    def names(review):
        fields(review["inputs"], INPUTS)
        return {key: (key+".json", review["inputs"][key]) for key in INPUTS}
    return read_reviewed(directory, "review.json", review_sha256, names)


def read_reviewed(directory, filename, review_sha256, names):
    """Only callers define filenames. Private data supplies digests, never paths."""
    sha(review_sha256)
    with private.private_parent(directory / filename) as (parent, _):
        before = os.fstat(parent)
        require(stat.S_IMODE(before.st_mode) == 0o700)
        stamps = {}

        def read(name, pin):
            require(Path(name).name == name and name not in ("", ".", ".."))
            fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                info = os.fstat(fd)
                require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                        and stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1
                        and 0 < info.st_size <= installed.LIMIT)
                raw = stream.read(info.st_size + 1)
                stamps[name] = private.stamp(info)
                require(stamps[name] == private.stamp(os.fstat(fd)) and len(raw) == info.st_size
                        and raw_hash(raw) == sha(pin))
                return raw

        review = installed._parse(read(filename, review_sha256))
        data = {key: read(name, pin) for key, (name, pin) in names(review).items()}
        for name, stamp in stamps.items():
            require(private.stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) == stamp)
        require(private.stamp(before) == private.stamp(directory.lstat()))
        return review, data, private.stamp(before)


def check_paths(bundle, bindings):
    prior = bundle["custody"]["prior_mount"]
    extra = [] if prior is None else [prior]
    paths = [Path(bundle[k]) for k in PATHS] + [Path(p) for p in extra] + [installed.OPPORTUNITIES]
    count = len(paths)
    for raw in [*(bundle[k] for k in PATHS), *bundle["owner_import_paths"], *extra]:
        path = Path(raw)
        require(path.is_absolute() and str(path) == raw and path != Path("/") and
                ".." not in path.parts and not raw.startswith("//") and "\0" not in raw)
    paths.extend(Path(row["path"]) for b in bindings.values() for row in b["selectors"])
    # Selection validation has already compared every pair of selectors.
    for index, path in enumerate(paths[:count]):
        require(not any(runtime.supervisor.overlaps(path, other) for other in paths[index+1:]))


def check_mappings(rows, inventory, bindings):
    """Validate layout lexically before staging. Actual payload coverage is rechecked later."""
    members = {key: g["id"] for g in inventory["groups"] for key in g["members"]}
    require(type(rows) is list and 0 < len(rows) <= 4096)
    selected.git_destinations(bindings, rows)
    overlays = runtime.assembly.kindle_overlays(rows)
    delegated = {}
    for item in bindings.get("worktrees", {}).get("selectors", []):
        names = selected.selection_module.kindle_delegation(bindings, item["path"])
        for name in names:
            delegated[Path(item["path"]).relative_to("/") / name] = item["id"]
    require(overlays == delegated)
    seen, targets = {}, {"root": set(), "firmware": set()}
    for row in rows:
        fields(row, ("group", "resource", "source", "volume", "destination"))
        key, part, vol = row["resource"], row["source"], row["volume"]
        require(key in members and row["group"] == members[key] and vol in targets)
        require(type(part) is str and runtime.assembly.PART.fullmatch(part) and part != "..")
        parts = seen.setdefault(key, set())
        require(part not in parts and "." not in parts and (part != "." or not parts))
        parts.add(part)
        path = runtime.assembly._relative(row["destination"])
        require(path.parts)
        if vol == "firmware":
            require(key == "boot-root")
            path = type(path)(str(path).casefold())
            require(not set(path.parts) & {"cmdline.txt", "config.txt", "kernel8.img"})
        else:
            require(str(path) not in ("etc/fstab", "usr/lib/systemd/systemd"))
        require(not any(runtime.supervisor.overlaps(path, old)
                        and not (vol == "root" and path in overlays and old == path.parent)
                        for old in targets[vol]))
        targets[vol].add(path)
    require(seen.keys() == members.keys())
    for key, parts in seen.items():
        binding = bindings[key]
        if selected._native(binding) or binding["method"] == "sqlite-discovery":
            require(parts == {"."} or parts == {row["id"] for row in binding["selectors"]})


def check_capacity(bundle, bindings, base, units):
    live = "base_capture" in bundle["plan"]
    if live:
        require(base is None)
        runtime.assembly.base_capture.validate(bundle["plan"]["base_capture"])
    else:
        fields(base, ("firmware", "root"))
    fields(units, ("firmware", "root", "staging"))
    for size in units.values():
        require(type(size) is int and 0 < size <= 2**31 and size & (size-1) == 0)
    review = bundle["review"]
    for volume, partition in zip(("firmware", "root"), bundle["enrollment"]["partitions"]):
        part = None if live else base[volume]
        if part is not None:
            fields(part, ("sha256", "bytes", "entries"))
            sha(part["sha256"])
            media.size(part["entries"])
            require(type(part["bytes"]) is int and part["bytes"] >= 0)
        projection = bundle["custody"]["target_projection"][volume]
        overlays = sum(row["volume"] == volume for row in bundle["plan"]["mappings"])
        extra_bytes=extra_entries=0
        if volume=="root" and bundle["plan"]["schema_version"]==2:
            row=bundle["plan"]["generation_evidence"]
            extra_bytes=len(media.canonical(row["baseline"]))+len(media.canonical(row["runtime_manifest"]))+16384
            extra_entries=5
        require(projection["entries"] >= (part["entries"] if part else 0) + overlays + extra_entries)
        require(projection["bytes"] >= (part["bytes"] if part else 0) + extra_bytes)
        require(projection["bytes"] + units[volume]*projection["entries"] +
                review["target_reserve_bytes"] <= partition["size_bytes"])
    budget = runtime.system.ResourceBudget(**review["budget"])
    # Explicit review inputs only. No statvfs of the operator's real workspace.
    if live:
        # This is a projected check only: generation independently measures
        # base capacity, and the writer checks actual target sizes.
        base={volume:{"bytes":0,"entries":1} for volume in ("firmware","root")}
    return budget.verify_projection(bindings, base, None,
                                    statvfs=lambda _: SimpleNamespace(f_frsize=units["staging"]),
                                    consume_base=runtime.assembly.consumes_base(bundle["plan"]))


def check_window(run, raw, now):
    require(now.tzinfo is not None and now.utcoffset() is not None)
    mode = run["mode"]
    require(mode in ("manual", "scheduled"))
    fields(run, RUN if mode == "scheduled" else (*RUN, "request_id"))
    require(type(run["capture_seconds"]) is int and type(run["estimated_seconds"]) is int
            and 0 < run["capture_seconds"] < run["estimated_seconds"] <= 86400)
    require(re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", run["selected_user"])
            and run["selected_user"] != "root")
    for key in ("target_reserve_bytes", "target_reserve_inodes"):
        media.size(run[key])
    if run["prior_generation_sha256"] is not None:
        sha(run["prior_generation_sha256"])
    policy = selected.schedule.policy_module.parse(raw)
    zone, start, end, day = installed.timer.validate_inputs(
        policy, now, run["estimated_seconds"], run["scheduled_date"], False)
    require(zone.key == "America/Monterrey" and policy["enabled"]
            and policy["storage"]["generation_strategy"] in ("independent-media", "single-reader"))
    opening = selected.schedule.boundary(day, start, zone).astimezone(timezone.utc)
    closing = selected.schedule.boundary(day, end, zone).astimezone(timezone.utc)
    require((closing-max(now.astimezone(timezone.utc), opening)).total_seconds() >= run["estimated_seconds"])
    if mode == "manual":
        require(selected.REQUEST.fullmatch(run["request_id"]))
        return run["request_id"]
    require(now.astimezone(timezone.utc) < opening)
    gate = installed.timer.launch_guard(raw, opening, estimated_seconds=run["estimated_seconds"],
        policy_sha256=raw_hash(raw), scheduled_date=run["scheduled_date"])
    require(gate["eligible"])
    return raw_hash(gate["opportunity_id"].encode("ascii"))[:32]


def compose_node(template, *, profile_bytes, profile_pin, choices, release_fd, system_fd,
                 components, provider, policy, modes, services):
    """Build a recurring candidate from a private direct plan. No effects or grants.

    The caller supplies independently reviewed runtime inputs, opened directory
    descriptors and standalone owner packages. Never consult the 001 catalog.
    Return a new document for separate operator approval and installation.
    """
    import copy
    fleet = load("recovery-fleet")
    require(template["schema_version"] == 2 and "fleet" not in template)
    require(type(modes) is list and modes and template["review"]["mode"] in modes)
    profile = installed._parse(profile_bytes)
    binding = fleet.dispatch_binding(profile_bytes, profile_pin, profile["direct"]["paths"])
    source = selected.supervisor.canonical_json(template)
    result = copy.deepcopy(template)
    groups = {row["id"] for row in result["inventory"]["groups"]}
    require(set(components) == {"media","root"} | {"group-"+name for name in groups})
    require(all(type(raw) is bytes and 0 < len(raw) <= installed.LIMIT
                for raw in (provider,policy,profile_bytes,choices,*components.values())))
    result["provider_components"] = {k: raw_hash(v) for k,v in components.items()}
    require(all(components.values()) and provider and raw_hash(provider)==result["provider_sha256"])
    result["fleet"] = binding
    result["review"]["owner_runtime_sha256"] = installed._runtime_pin(result)
    envelope = dict(schema_version=3, template=result, modes=list(modes),
                    legacy_dispatch_sha256=raw_hash(source), services=copy.deepcopy(services))
    installed.validate_recurring(envelope)
    require(len(selected.supervisor.canonical_json(envelope)) <= installed.LIMIT)
    with installed._node_scope(envelope):
        review = result["review"]
        installed._validate(result, policy, provider, review["mode"])
        generation = result["plan"]["generation_evidence"]
        require(binding["root_partuuid"]==generation["baseline"]["source_identity"]["root_partuuid"])
        require(profile["machine_sha256"]==result["custody"]["machine_id_sha256"]
                and profile["enrollment"]==result["enrollment"]
                and profile["direct"]["base_capture_sha256"]==digest(result["plan"]["base_capture"]))
        require(all(generation["runtime_manifest"].get("scripts/"+key+".py")==value
                    for key,value in binding["tools"].items()))
        exclusions = binding["exclusions"]
        paths = {str(p) for p in selected.reviewed_exclusions(selected.schedule.policy_module.parse(policy))}
        require(set(exclusions.values())==paths and len(paths)==len(exclusions))
        for mode in modes:
            plan = fleet.profile_plan(release_fd, system_fd, profile_pin, mode, None)
            fleet.verify_choices(choices,plan,profile)
            fleet.bind_selection(plan,result["inventory"],result["dependencies"])
            require(plan["stage"]==dict(approved_sha256=review["approval_sha256"],
                                        policy_sha256=review["policy_sha256"]))
            require(all(result["provider_components"]["group-"+name]==row["package_sha256"]
                        for name,row in plan["pins"].items()))
    return envelope


def compose(review, data, now):
    version=review.get("schema_version")
    require(type(version) is int and version in (1,2) and review["box_id"] == BOX)
    if "base_transfer" in review:
        require(version==2 and runtime.assembly.consumes_base(review))
    if "base_capture" in review:
        require(version==2 and runtime.assembly.consumes_base(review) and review["base"] is None)
        runtime.assembly.base_capture.validate(review["base_capture"])
    fields(review, ("schema_version", "box_id", "source_sha256", "site_sha256", "inputs",
                    "paths", "owner_import_paths", "system_reviews", "custody", "enrollment",
                    "base", "allocation_units", "mappings", "run")+(("generation_evidence",) if version==2 else ())
                    +(("base_transfer",) if "base_transfer" in review else ())
                    +(("base_capture",) if "base_capture" in review else ()))
    fields(review["paths"], PATHS)
    fields(review["inputs"], INPUTS)
    fields(data, INPUTS)
    require(all(review["inputs"][key] == raw_hash(data[key]) for key in INPUTS))
    inventory, graph, provider, pins = source_inputs()
    require(digest(pins) == review["source_sha256"])
    require(review["custody"]["runtime_manifest_sha256"] == pins["runtime_manifest_sha256"])
    run, raw = review["run"], data["policy"]
    request = check_window(run, raw, now)
    custody = review["custody"]
    require(type(custody) is dict)
    prior_fields = {"prior_mount", "prior_format", "prior_enrollment"}
    if not prior_fields.intersection(custody):
        require(selected.schedule.policy_module.parse(raw)["storage"]["generation_strategy"] == "single-reader")
        review = {**review, "custody": dict(custody, prior_mount=None, prior_enrollment=None,
                                            prior_format="single-reader-v1")}
    else:
        require(prior_fields.issubset(custody))
    selection, approval = (installed._parse(data[key]) for key in ("selection", "approval"))
    bundle = dict(schema_version=2, inventory=inventory, dependencies=graph, selection=selection,
                  approval=approval, **review["paths"], owner_import_paths=review["owner_import_paths"],
                  provider_sha256=pins["provider_sha256"], system_reviews=review["system_reviews"],
                  custody=review["custody"], enrollment=review["enrollment"],
                  provider_components={**pins["public_components"], "site": sha(review["site_sha256"])})
    shared = dict(schema_version=1, box_id=BOX, inventory_sha256=pins["inventory_sha256"],
                  dependencies_sha256=pins["dependencies_sha256"], selection_sha256=digest(selection),
                  approval_sha256=digest(approval),
                  enrollment_sha256=media.digest(media.normalize_enrollment(bundle["enrollment"])))
    plan = bundle["plan"] = dict(**shared, base_sha256=None if "base_capture" in review else digest(review["base"]), mappings=review["mappings"])
    if version==2:
        plan.update(schema_version=2,generation_evidence=review["generation_evidence"])
        if "base_transfer" in review:
            root,firmware=(Path(review["paths"][k]) for k in ("base_root","base_firmware"))
            require(root==root.parent/"root" and firmware==root.parent/"firmware"
                    and root.parent.name.startswith("base-once-"))
            plan["base_transfer"]=review["base_transfer"]
        if "base_capture" in review:
            plan["base_capture"]=review["base_capture"]
        runtime.assembly.validate_plan(plan,enrollment=bundle["enrollment"],request_id=request)
    bundle["review"] = {**shared, **run, "request_id": request, "policy_sha256": raw_hash(raw),
                        "assembly_plan_sha256": digest(plan), "owner_runtime_sha256": installed._runtime_pin(bundle),
                        "owner_import_paths_sha256": digest(bundle["owner_import_paths"])}
    if review["custody"]["prior_format"] == "disposable-target-v1":
        require(run["prior_generation_sha256"] is None)
        bundle["review"].update(single_reader=True, disposable_target=True)
    elif review["custody"]["prior_format"] == "single-reader-v1":
        bundle["review"].update(single_reader=True, replacement_sha256=run["prior_generation_sha256"])
    bindings = installed._validate(bundle, raw, provider, run["mode"])
    check_paths(bundle, bindings)
    check_mappings(plan["mappings"], inventory, bindings)
    check_capacity(bundle, bindings, review["base"], review["allocation_units"])
    return bundle


def process(directory, pin, now, *, write=False):
    review, inputs, parent = read_inputs(directory, pin)
    bundle = compose(review, inputs, now)
    raw = private.encode_private(bundle)
    if write:
        # Recheck private metadata immediately before exclusive publication.
        require(read_inputs(directory, pin)[2] == parent)
        private.write_private(directory / "dispatch.draft.json", bundle, expected_parent=parent)
    return {"status": "private-dispatch-draft" if write else "private-dispatch-checked",
            "dispatch_sha256": raw_hash(raw), "resource_count": len(bundle["inventory"]["resources"]),
            "group_count": len(bundle["inventory"]["groups"]), "owner_authenticated": False,
            "capacity_observed": False, "admitted": False, "activation_authorized": False,
            "generation_evidence_bound": bundle["plan"]["schema_version"]==2}


def _profile_material(root, handoffs):
    """Compare local init/update with 001's reviewed source. Never authorize it."""
    fleet = load("recovery-fleet")
    directory = root / "etc/gway-box"
    operation = "update" if os.path.lexists(directory / fleet.NODE_PROFILE) else "init"
    args = argparse.Namespace(operation=operation, from_dispatch=None,
                              **{key: [] for key in fleet.CHOICES})
    local, _, _, proposed = fleet.proposal(root, args)
    require(local["box_id"] == BOX)
    inventory, graph, _, _ = source_inputs()
    catalog = fleet.legacy_selection(inventory, graph)
    baseline = installed._parse(source_bytes("docs/recovery/gway-001.selection.json"))
    if handoffs:
        selection, receipt = private.compose(inventory, graph, baseline, handoffs)
        amended = receipt["amended_resource_count"]
    else:
        private.selection.validate(inventory, graph, baseline)
        selection, amended = baseline, 0
    # Compile the reviewed checkout's own providers only. No site, marker
    # or handoff can choose executable code or a filename.
    names = catalog["profile"]["required"]
    def builder(key):
        path = "owners/components/" + key + ".py"
        return installed._compile_builder(source_bytes(path), ROOT / path)
    adapters = builder("group-adapters").__globals__
    profiles = {key: builder("group-" + key) for key in names}
    adapters["validate_profiles"](dict(inventory=inventory, dependencies=graph,
                                    selection=selection, review=dict(box_id=BOX)),
                               runtime=runtime, profiles=profiles)
    bindings = {r["id"]: r for r in selection["bindings"]}
    require(set(bindings) == set(catalog["claims"]) == installed.PILOT_RESOURCES)
    disposition = {}
    for key, expected in catalog["claims"].items():
        observed = local["resources"].get(key)
        state = "undeclared"
        if observed is not None:
            if any(observed[k] != expected[k] for k in ("owner", "method")):
                state = "ownership-drift"
            elif not observed["present"]:
                state = "absent"
            else:
                state = observed["choice"]
        disposition[key] = dict(local=state, basis=bindings[key]["basis"]["kind"])
    work = [row["path"] for row in bindings["worktrees"]["selectors"]
            if row["kind"] == "git-worktree" and Path(row["path"]).name == "kindle-postbox"]
    archive = (bindings["kindle-state"].get("kindle_disposition") == "archive-only-v1"
               and len(work) == 1 and tuple(private.selection.kindle_delegation(bindings, work[0]))
               == ("state", "devices"))
    report = dict(status="owner-review-required", operation=operation, groups=names,
                resources=disposition, proposed_amendments=amended,
                additional_local_resources=len(set(local["resources"]) - set(bindings)),
                paired_archive_selectors=archive, handoffs_authenticated=False,
                dispatch_created=False, admitted=False, activation_authorized=False)
    return report, installed._parse(proposed), selection


def profile_preview(root, handoffs=()):
    return _profile_material(root, handoffs)[0]


def owner_material(root):
    """Build an inert review from the approved local inputs, never an admission."""
    folder = root / "etc/gway-box"
    fleet = load("recovery-fleet")
    fleet._trusted(root / "etc", directory=True)
    fleet._trusted(folder, directory=True, private=True)
    sources = folder / "owner-handoffs.d"
    amendments = []
    if os.path.lexists(sources):
        fleet._trusted(sources, directory=True, private=True)
        total = 0
        for path in sources.iterdir():
            require(len(amendments) < 100 and path.suffix == ".json")
            change = private.read_private(path)
            total += len(json.dumps(change, ensure_ascii=True))
            require(total <= installed.LIMIT)
            amendments.append(change)
    report, profile, selection = _profile_material(root, amendments)
    def read(path, secret):
        return installed._read(path, uid=os.geteuid(), private=secret)
    policy_raw = read(folder / "recovery-policy.json", True)
    policy = selected.schedule.policy_module.parse(policy_raw)
    selected.schedule.policy_module.validate(policy)
    require(policy["box_id"] == BOX)
    owners = root / "opt/gway-box/owners"
    provider = read(owners / "recovery-provider.py", False)
    require(provider == source_bytes("owners/recovery-provider.py"))
    site = read(owners / "components/site.py", False)
    # Retain historical provenance only in the comparison. A public path is
    # never promoted to a selected private resource.
    for row in selection["bindings"]:
        if row["basis"]["kind"] != "owner-source":
            row.update(basis={"kind": "unresolved"}, selectors=[])
    inventory, graph, _, pins = source_inputs()
    private.selection.validate(inventory, graph, selection)
    return dict(version=1, node_profile_candidate=profile, selection_candidate=selection,
                comparison=report, source_sha256=digest(pins), site_sha256=raw_hash(site),
                policy_sha256=raw_hash(policy_raw), provider_sha256=raw_hash(provider),
                requested_scope="full-system-complete-kindle-archive-only",
                admitted=False, dispatch_created=False, media_authorized=False)


def proposal_coverage(draft):
    """Project only known public keys and enums from the final sanitized selection."""
    report = draft["comparison"]
    rows = {r["id"]: r for r in draft["selection_candidate"]["bindings"]}
    require(set(rows) == set(installed.PILOT_RESOURCES))
    states = {}
    for key in sorted(installed.PILOT_RESOURCES):
        state = report["resources"][key]["local"]
        require(state in ("include", "exclude", "regenerable", "pending",
                          "absent", "ownership-drift", "undeclared"))
        states.setdefault(state, []).append(key)
    candidates = sorted(k for k, row in rows.items()
                        if row["basis"]["kind"] == "owner-source" and row["selectors"])
    return dict(local=states, candidate_selectors=candidates,
                unresolved=sorted(set(rows) - set(candidates)),
                additional_count=report["additional_local_resources"],
                kindle_pair_candidate=bool(report["paired_archive_selectors"]
                                           and {"kindle-state", "worktrees"} <= set(candidates)),
                authenticated=False, admitted=False)


def stage_owner_review(root):
    folder = root / "etc/gway-box"
    def existing():
        return any(os.path.lexists(path) for path in (
            root / "opt/gway-box-owner/disabled",
            root / "var/lib/gway-box-owner-review/owner-proposal.json",
            folder / "owner-once-review.json",
        )) or any(os.path.lexists(folder / name) for name in
                   ("recovery-dispatch.json", "recovery-run-authority.json",
                    "owner-delegation.json", "owner-delegation-candidate.json"))
    def status(value):
        return dict(status=value, admitted=False, activation_authorized=False,
                    dispatch_created=False)
    if existing():
        return status("existing-configuration-preserved")
    draft = owner_material(root)
    target = folder / "owner-proposal.json"
    if os.path.lexists(target):
        before = installed._read(target, uid=os.geteuid(), private=True)
        if before != private.encode_private(draft):
            return status("owner-review-drift")
        require(not existing())
        return dict(status("unchanged"), coverage=proposal_coverage(draft))
    with private.private_parent(target) as (fd, _):
        parent = private.stamp(os.fstat(fd))
    require(owner_material(root) == draft and not existing())
    private.write_private(target, draft, expected_parent=parent)
    require(not existing() and installed._read(target, uid=os.geteuid(), private=True)
            == private.encode_private(draft))
    return dict(status("private-proposal-created"), coverage=proposal_coverage(draft))


def main(argv=None):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--stage-owner-review", action="store_true",
                        help="Owner installation phase on 001, stage only an inactive private proposal")
    parser.add_argument("--profile-preview", action="store_true",
                        help="Compare local owner choices with 001 source contracts, without publishing")
    parser.add_argument("--handoff", action="append", type=Path, default=[],
                        help="Private owner amendment for --profile-preview only")
    parser.add_argument("--source-pins", action="store_true")
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--review-sha256")
    parser.add_argument("--write-draft", action="store_true")
    args = parser.parse_args(argv)
    try:
        require(not args.handoff or args.profile_preview)
        if args.stage_owner_review:
            import socket
            require(not args.profile_preview and not args.source_pins and args.directory is None
                    and args.review_sha256 is None and not args.write_draft and not args.handoff
                    and sys.flags.isolated and sys.dont_write_bytecode
                    and os.getresuid() == (0, 0, 0) and socket.gethostname().split(".")[0] == BOX)
            result = stage_owner_review(Path("/"))
        elif args.profile_preview:
            require(not args.source_pins and args.directory is None and args.review_sha256 is None
                    and not args.write_draft and len(args.handoff) <= 100)
            changes = []
            total = 0
            for path in args.handoff:
                change = private.read_private(path)
                total += len(json.dumps(change, ensure_ascii=True).encode("ascii"))
                require(total <= installed.LIMIT)
                changes.append(change)
            result = profile_preview(Path("/"), changes)
        elif args.source_pins:
            require(args.directory is None and args.review_sha256 is None and not args.write_draft)
            pins = source_inputs()[-1]
            result = {"source_sha256": digest(pins), **pins}
        else:
            require(args.directory is not None and args.review_sha256 is not None)
            result = process(args.directory, args.review_sha256, datetime.now(timezone.utc),
                             write=args.write_draft)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError, AttributeError):
        print(json.dumps({"status": "rejected", "admitted": False, "activation_authorized": False}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
