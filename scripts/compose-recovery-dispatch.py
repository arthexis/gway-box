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


def writer_layout(inventory, selection, supplied):
    """Expand label-addressed restore outputs in the existing writer format.

    Private owner outputs and firmware have no implicit on-disk layout.
    Require those rows from the owner and preserve their exact labels.
    """
    groups = {key: group["id"] for group in inventory["groups"] for key in group["members"]}
    bindings = {b["id"]: b for b in selection["bindings"]}
    require(len(bindings) == len(selection["bindings"]) and bindings.keys() == groups.keys())
    require(type(supplied) is list and len(supplied) <= 4096)
    pending = {}
    for row in supplied:
        key = row["resource"]
        require(key in bindings)
        pending.setdefault(key, []).append(row)
    result = []
    for key in sorted(bindings, key=lambda k: (k == "kindle-state", k)):
        binding = bindings[key]
        sources = binding["selectors"]
        require(binding["basis"]["kind"] == "owner-source" and sources
                and not any(s["kind"] in ("repository-parent", "discovery-root") for s in sources))
        rows = pending.get(key, [])
        archive = key == "kindle-state" and binding.get("kindle_disposition") == "archive-only-v1"
        system = (key == "boot-root" and all(s["kind"] == "file" for s in sources)
                  or key == "node-identity" and all(s["kind"] in ("directory", "file") for s in sources))
        if system or (key != "boot-root" and (selected._native(binding) or archive)):
            expected = []
            for source in sources:
                path = selected.selection_module.absolute_selector(source["path"])
                if archive:
                    require(source["id"] == path.name and path.name in ("state", "devices"))
                fw = key == "boot-root" and path.parent == Path("/boot/firmware")
                expected.append(dict(group=groups[key], resource=key, source=source["id"],
                                     volume="firmware" if fw else "root",
                                     destination=path.name if fw else path.relative_to("/").as_posix()))
            require(not rows or rows == expected)
            rows = expected
        require(rows)
        result.extend(rows)
    check_mappings(result, inventory, bindings)
    return result


def reviewed_inventory(inventory, selection, approval, proposal):
    """Project only the two reviewed absences onto the pinned writer inventory."""
    import copy
    absent = installed.PILOT_ABSENCES
    expected = installed.PILOT_RESOURCES - absent.keys()
    rows = selection["bindings"]
    require(len(rows) == len(expected) and {row["id"] for row in rows} == expected)
    require(approval["inventory_review_sha256"] == digest(proposal)
            and proposal["template"]["selection"]["omitted"] == absent)
    result = copy.deepcopy(inventory)
    require({r["id"] for r in result["resources"]} == installed.PILOT_RESOURCES)
    result["resources"] = [r for r in result["resources"] if r["id"] not in absent]
    for group in result["groups"]:
        group["members"] = [r for r in group["members"] if r not in absent]
    require(selection["inventory_sha256"] == digest(result))
    return result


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
    if not any(row["id"] == "reports-cursors" for row in selection["bindings"]):
        require(version == 2 and run["mode"] == "manual" and "base_capture" in review
                and review["custody"]["prior_format"] == "disposable-target-v1")
        proposal = installed._parse(installed._read(installed.OWNER_PROPOSAL, uid=0, private=True))
        inventory = reviewed_inventory(inventory, selection, approval, proposal)
        pins = dict(pins, inventory_sha256=digest(inventory))
        selected._review(inventory, graph, selection, approval, digest(approval))
        review = dict(review, mappings=writer_layout(inventory, selection, review["mappings"]))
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


def unit_observation(unit, fields):
    """Fixed local systemd metadata. No unit invocation or shell evaluation."""
    import subprocess
    try:
        out = subprocess.check_output(
            ["/usr/bin/systemctl", "show", unit if unit.endswith(".timer") else unit + ".service", "--no-pager",
             "--property=" + ",".join(fields)], timeout=5, stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    except subprocess.SubprocessError:
        raise ValueError("service observation unavailable") from None
    require(len(out) <= 65536)
    values = dict(line.split("=", 1) for line in out.decode().splitlines() if "=" in line)
    require(set(values) == set(fields))
    return values


def active_database(unit, dev):
    """Only an unambiguous regular database observed by the local service."""
    fields = ("MainPID", "ActiveState")
    state = unit_observation(unit, fields)
    pid = int(state["MainPID"])
    require(state["ActiveState"] == "active" and pid > 1)
    process = Path("/proc") / str(pid)
    stamp = process.stat()
    found = set()
    with os.scandir(process / "fd") as entries:
        for count, entry in enumerate(entries):
            require(count < 1024)
            try:
                path = os.readlink(entry.path)
                if not path.endswith((".sqlite3", ".db", ".sqlite")):
                    continue
                info = os.stat(entry.path)
            except FileNotFoundError:
                continue
            require(path.startswith(("/home/", "/var/lib/", "/opt/")) and
                    info.st_dev == dev and stat.S_ISREG(info.st_mode))
            found.add((path, info.st_ino))
    require(len(found) == 1 and os.path.samestat(stamp, process.stat())
            and state == unit_observation(unit, fields))
    return found.pop()


def reports_state():
    command = unit_observation("ocpp-reports-forwarder", ("ExecStart",))["ExecStart"]
    paths = re.findall(r"--state(?:=| +)(/var/lib/ocpp-reports/[A-Za-z0-9_.-]+\.(?:sqlite3?|db))(?= |;|$)", command)
    require(len(paths) == command.count("--state") == 1)
    return paths[0]


def optional_sqlite_absent(directory, path, *, idle):
    """An empty slot on an observed filesystem, never evidence of a first run."""
    if not idle():
        return False
    def observe():
        names = directory(str(Path(path).parent).lstrip("/"))
        stem = Path(path).stem
        # Include WAL/SHM/journal, alternate suffixes and renamed copies.
        return not any(name.startswith(stem) for name in names)
    return observe() and idle() and observe()


def forwarder_idle(path):
    service = unit_observation("ocpp-reports-forwarder",
                               ("LoadState", "ActiveState", "UnitFileState", "MainPID"))
    timer = unit_observation("ocpp-reports-forwarder.timer", ("LoadState", "ActiveState"))
    return (service == dict(LoadState="loaded", ActiveState="inactive",
                            UnitFileState="disabled", MainPID="0")
            and timer == dict(LoadState="not-found", ActiveState="inactive")
            and reports_state() == path)


def cursor_disposition(path, directory, probe, omitted, pending, exceptions):
    key = "reports-cursors"
    try:
        cursor = probe(path, "sqlite")
    except FileNotFoundError:
        if optional_sqlite_absent(directory, path, idle=lambda: forwarder_idle(path)):
            omitted[key] = "disabled-forwarder-no-local-state"
            exceptions[key] = "continuity-unknown-review-before-forwarding"
        else:
            pending[key] = "forwarder-cursor-absent-history-unknown"
        return None
    return "paired-cursor-review", [cursor]


def boot_devices(mountinfo, fstab, resolve):
    """Match the two base-writer mountpoints to fstab by block device."""
    wanted = {"/": "ext4", "/boot/firmware": "vfat"}
    mounted, declared = {}, {}
    for line in mountinfo.splitlines():
        fields = line.split()
        require(len(fields) >= 10 and "-" in fields)
        name = fields[4]
        if name not in wanted:
            continue
        require(name not in mounted and fields[3] == "/" and
                fields[fields.index("-")+1:][:1] == [wanted[name]])
        require(re.fullmatch(r"[0-9]+:[0-9]+", fields[2]))
        mounted[name] = os.makedev(*map(int, fields[2].split(":")))
    for line in fstab.splitlines():
        fields = line.partition("#")[0].split()
        if len(fields) < 2 or fields[1] not in wanted:
            continue
        key = fields[1]
        require(len(fields) == 6 and key not in declared and fields[2] == wanted[key]
                and re.fullmatch(r"(PARTUUID|UUID)=[a-fA-F0-9-]+", fields[0]))
        kind, value = fields[0].split("=")
        declared[key] = resolve("/dev/disk/by-" + kind.lower() + "/" + value)
    require(set(mounted) == set(wanted) and len(set(mounted.values())) == 2 and mounted == declared)
    return mounted


def live_mounts(root, raw):
    require(root == Path("/"))
    def resolve(name):
        meta = os.stat(name)
        require(stat.S_ISBLK(meta.st_mode))
        return meta.st_rdev
    return boot_devices(Path("/proc/self/mountinfo").read_text(), raw.decode(), resolve)


def system_sources(root, key):
    """Only metadata leaves the descriptor walk. Boot rewrites remain base-owned."""
    admin = os.geteuid()
    rootdev = root.stat().st_dev
    found = []
    def trusted(path, device, directory=False):
        require(path.resolve(strict=True) == path)
        info = path.lstat()
        require(info.st_dev == device and info.st_uid == admin and not info.st_mode & 0o022)
        if directory:
            require(stat.S_ISDIR(info.st_mode))
        else:
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= 64*1024*1024)
        return info

    def add(path, device):
        info = trusted(path, device)
        name = "/" + path.relative_to(root).as_posix()
        selected.selection_module.absolute_selector(name)
        require(len(found) < 512)
        found.append(dict(path=name, kind="file", device=device, inode=info.st_ino))

    def scan(directory, device, suffix=None, depth=0):
        require(depth <= 8)
        before = trusted(directory, device, True)
        with os.scandir(directory) as entries:
            names = []
            for entry in entries:
                require(len(names) < 512)
                names.append(entry.name)
        for name in sorted(names):
            path = directory/name
            if suffix is not None and not name.endswith(suffix):
                continue
            if suffix is None and stat.S_ISDIR(path.lstat().st_mode):
                scan(path, device, depth=depth+1)
            else:
                add(path, device)
        after = trusted(directory, device, True)
        require(os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns)

    trusted(root/"etc", rootdev, True)
    if key == "node-identity":
        for name in ("machine-id", "hostname", "hosts"):
            add(root/"etc"/name, rootdev)
        # Other paths (including distribution CA symlink forests) stay in
        # the normal system base, without following their links here.
        for name in ("ssh", "NetworkManager/system-connections", "systemd/network",
                     "wireguard", "netplan", "wpa_supplicant", "ssl/private",
                     "openvpn", "ipsec.d/private"):
            path = root/"etc"/name
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            # A fixed directory is a single owner output. The existing
            # SystemSnapshot tree copier preserves literal member names,
            # symlinks, ownership and xattrs without following child links.
            meta = trusted(path, rootdev, True)
            found.append(dict(path="/etc/" + name, kind="directory",
                              device=meta.st_dev, inode=meta.st_ino))
        return "system-snapshot", found

    require(key == "boot-root")
    table = root/"etc/fstab"
    info = trusted(table, rootdev)
    require(info.st_size <= 65536)
    with os.fdopen(os.open(table, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        require(os.path.samestat(os.fstat(stream.fileno()), info))
        raw = stream.read(65537)
        require(len(raw) == info.st_size and os.fstat(stream.fileno()).st_ctime_ns == info.st_ctime_ns)
    mounts = live_mounts(root, raw)
    firmware = root/"boot/firmware"
    device = mounts["/boot/firmware"]
    require(mounts["/"] == rootdev and firmware.stat().st_dev == device)
    trusted(firmware, device, True)
    for name in ("cmdline.txt", "config.txt"):
        require(trusted(firmware/name, device).st_size > 0)
    # Only concrete device trees are restored as firmware overlays.
    # fstab, cmdline, kernel, config and remaining files use the base writer.
    scan(firmware, device, ".dtb")
    require(found)
    add(root/"etc/debian_version", rootdev)
    return "system-snapshot", found


def reconcile_local(root, draft):
    """Derive an in-memory typed plan. Never promote a historical binding or authorize a write."""
    fleet = load("recovery-fleet")
    discovery = fleet.discovery
    inventory, _, _, _ = source_inputs()
    require(draft["requested_scope"] == "full-system-complete-kindle-archive-only")
    observed = draft["comparison"]["resources"]
    rows = draft["node_profile_candidate"]["resources"]
    candidates, omitted, pending, exceptions = {}, {}, {}, {}
    inventory_rows = {r["id"]: r for r in inventory["resources"]}
    require(set(inventory_rows) == set(observed) == installed.PILOT_RESOURCES)
    base = os.open(root, discovery.DIRECTORY)
    dev = os.fstat(base).st_dev

    def probe(path, kind):
        parts = discovery.parts(path.lstrip("/"))
        with discovery.directory(base, parts[:-1]) as parent:
            require(os.fstat(parent).st_dev == dev)
            meta = os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)
            require(meta.st_dev == dev)
            if kind == "directory":
                require(stat.S_ISDIR(meta.st_mode))
            else:
                require(stat.S_ISREG(meta.st_mode) and meta.st_size > 0)
                if kind == "sqlite":
                    fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=parent)
                    with os.fdopen(fd, "rb", buffering=0) as handle:
                        require(os.path.samestat(os.fstat(fd), meta))
                        require(handle.read(16) == b"SQLite format 3\0")
                    for suffix in ("-wal", "-shm", "-journal"):
                        try:
                            side = os.stat(parts[-1]+suffix, dir_fd=parent, follow_symlinks=False)
                        except FileNotFoundError:
                            continue
                        require(side.st_dev == dev and stat.S_ISREG(side.st_mode))
            require(os.path.samestat(meta, os.stat(parts[-1], dir_fd=parent, follow_symlinks=False)))
            return dict(path=path, kind=kind, device=meta.st_dev, inode=meta.st_ino)

    def directory_names(path):
        with discovery.directory(base, discovery.parts(path)) as fd:
            require(os.fstat(fd).st_dev == dev)
            with os.scandir(fd) as entries:
                result = []
                for entry in entries:
                    require(len(result) < 128)
                    result.append(entry.name)
                return result

    def absent(path):
        try:
            with discovery.directory(base, discovery.parts(path)[:-1]) as parent:
                os.stat(path.split("/")[-1], dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return True
        return False

    def private_fault_store(scope):
        # A single systemd DynamicUser alias. Never traverse the link.
        alias = "gway-fault-retention"
        require(scope == "/var/lib/" + alias + "/faults.sqlite3")
        admin = os.fstat(base).st_uid
        require(root != Path("/") or admin == 0)
        fields = ("ActiveState", "DynamicUser", "StateDirectory", "MainPID")
        state = unit_observation(alias, fields)
        require(state["ActiveState"] == "active" and state["DynamicUser"] == "yes"
                and state["StateDirectory"] == alias and int(state["MainPID"]) > 1)
        with discovery.directory(base, ["var", "lib"]) as parent:
            link = os.stat(alias, dir_fd=parent, follow_symlinks=False)
            target = os.readlink(alias, dir_fd=parent)
            require(link.st_uid == admin and link.st_dev == dev and stat.S_ISLNK(link.st_mode)
                    and target in ("private/" + alias, "/var/lib/private/" + alias))
            guard = os.stat("private", dir_fd=parent, follow_symlinks=False)
            require(stat.S_ISDIR(guard.st_mode) and guard.st_uid == admin
                    and not guard.st_mode & 0o022 and guard.st_dev == dev)
            with discovery.directory(parent, ["private", alias]) as folder:
                owner = os.fstat(folder)
                db = os.stat("faults.sqlite3", dir_fd=folder, follow_symlinks=False)
                uid = (root / "proc" / state["MainPID"]).stat().st_uid
                require(owner.st_uid == db.st_uid and owner.st_uid in (uid, 65534)
                        and not (owner.st_mode | db.st_mode) & 0o022)
                source = probe("/var/lib/private/" + alias + "/faults.sqlite3", "sqlite")
                require(source["inode"] == db.st_ino and source["device"] == db.st_dev)
            require(os.path.samestat(link, os.stat(alias, dir_fd=parent, follow_symlinks=False))
                    and unit_observation(alias, fields) == state)
        return "native-sqlite", [source, dict(kind="preserve-link", path="/var/lib/" + alias,
                                              device=link.st_dev, inode=link.st_ino)]

    def residual_config():
        if absent("etc/postgresql"):
            return True
        for version in directory_names("etc/postgresql"):
            if not version.isdigit():
                return False
            parent = "etc/postgresql/" + version
            for name in directory_names(parent):
                cluster = parent + "/" + name
                if directory_names(cluster) != ["conf.d"]:
                    return False
                for filename in directory_names(cluster + "/conf.d"):
                    if not filename.endswith(".conf"):
                        return False
                    probe("/" + cluster + "/conf.d/" + filename, "file")
        return True

    def client_only():
        # Limited to the Debian system cluster layout. Preserve residual config in root.
        if root == Path("/"):
            import subprocess
            try:
                names = subprocess.check_output(["/usr/bin/ps", "-eo", "comm="], timeout=5,
                                                stderr=subprocess.DEVNULL).splitlines()
            except subprocess.SubprocessError:
                return False
            if any(n.strip() in (b"postgres", b"postmaster") for n in names):
                return False
        if not absent("var/lib/postgresql") or not absent("usr/bin/pg_lsclusters"):
            return False
        versions = directory_names("usr/lib/postgresql")
        if not versions or not all(v.isdigit() for v in versions):
            return False
        for version in versions:
            probe("/usr/lib/postgresql/"+version+"/bin/psql", "file")
            if not absent("usr/lib/postgresql/"+version+"/bin/postgres"):
                return False
        if any(not absent(path) for path in ("usr/local/pgsql", "opt/postgresql",
               "srv/postgresql", "var/lib/pgsql", "run/postgresql", "var/lib/docker/volumes")):
            return False
        if root == Path("/"):
            with open("/proc/self/mountinfo", "rb") as mounts:
                if any(b"postgres" in line or b"pgsql" in line for line in mounts):
                    return False
            try:
                units = subprocess.check_output(["/usr/bin/systemctl", "list-unit-files",
                    "--no-legend", "--no-pager"], stderr=subprocess.DEVNULL, timeout=5)
            except subprocess.SubprocessError:
                return False
            if any(line.startswith((b"postgres", b"patroni")) for line in units.splitlines()):
                return False
        return residual_config()

    def choice(key):
        return rows.get(key, {}).get("choice")

    def inspect(key):
        row = inventory_rows[key]
        # Only exact public scope declarations can be checked here. Neither
        # historical selectors nor an amendment can supply a probe path.
        scope = row["scope"].split(";", 1)[0]
        if key in ("boot-root", "node-identity"):
            return system_sources(root, key)
        if key == "postgres" and choice(key) != "include" and client_only():
            omitted[key] = "debian-local-cluster-not-applicable"
            return
        # Fixed, observed 001 roots. Preserve their complete trees and the
        # existing base filters. Directory presence never certifies a restore.
        directories = {
            "agent-state": ("/home/arthe/.local/share/gway-agent-ops", "/home/arthe/.config/gway-agent-ops",
                            "/etc/gway-agent-ops"),
            "remote-receipts": ("/var/lib/gway-mcp-deploy", "/etc/gway-mcp-providers"),
            "desktop-blobs": ("/var/lib/gway-desktop-artifacts/objects",),
            "peripheral-config": tuple("/home/arthe/" + folder + "/" + app
                for app in ("gway-lcd-sound", "gway-rfid")
                for folder in (".config", ".local/share")) + ("/etc/gway-ap-kiosk",),
        }
        if key in directories:
            return "retain-in-system-base", [probe(path, "directory") for path in directories[key]]
        if key == "remote-fault-history":
            if root != Path("/") and absent("var/lib/gway-fault-retention"):
                return
            return private_fault_store(scope)
        if key == "csms" and root == Path("/"):
            path, inode = active_database("ocpp-csms", dev)
            source = probe(path, "sqlite")
            require(source["inode"] == inode)
            return "native-sqlite", [source]
        if key == "reports-cursors" and root == Path("/"):
            return cursor_disposition(reports_state(), directory_names, probe, omitted, pending, exceptions)
        if key == "arthexis-state":
            if choice("arthexis-app") in ("exclude", "regenerable"):
                return
            db = inventory_rows["arthexis-app"]["scope"].split(";", 1)[0]
            probe(db, "sqlite")
            return "historical-media", [probe(str(Path(db).parent / "media"), "directory")]
        if key == "kindle-state":
            if choice("worktrees") in ("exclude", "regenerable") or "worktrees" not in candidates:
                return
            tree = inventory_rows["worktrees"]["scope"].split(";", 1)[0] + "/kindle-postbox"
            probe(tree + "/.git/HEAD", "file")
            return "archive-only", [probe(tree + "/" + name, "directory") for name in ("state", "devices")]
        if not scope.startswith(("/var/lib/", "/home/", "/opt/")):
            return
        if row["method"] == "sqlite":
            return "native-sqlite", [probe(scope, "sqlite")]
        if row["method"] == "git-worktree":
            return "repository-parent", [probe(scope, "directory")]
        if row["method"] == "sqlite-discovery":
            return "discovery-root", [probe(scope, "directory")]

    try:
        for key in sorted(observed, key=lambda k: (k == "kindle-state", k)):
            if choice(key) in ("exclude", "regenerable"):
                omitted[key] = "retained-" + choice(key)
                continue
            if observed[key]["local"] in ("absent", "ownership-drift"):
                pending[key] = observed[key]["local"]
                continue
            try:
                result = inspect(key)
                if result:
                    method, paths = result
                    candidates[key] = dict(method=method, sources=paths)
                elif key not in omitted and key not in pending:
                    pending[key] = "no-verified-scope"
            except FileNotFoundError:
                pending[key] = "missing"
            except (OSError, ValueError):
                pending[key] = "unverified"
        identities = {}
        for key, candidate in candidates.items():
            for source in candidate["sources"]:
                identities.setdefault((source["device"], source["inode"]), []).append(key)
        for keys in identities.values():
            if len(keys) > 1:
                for key in keys:
                    candidates.pop(key, None)
                    pending[key] = "ambiguous"
        if "worktrees" not in candidates and "kindle-state" in candidates:
            candidates.pop("kindle-state")
            pending["kindle-state"] = "ambiguous"
        # Static base SQLite inputs only. Selected-provider bindings and exclusions
        # remain the responsibility of the final capture_filters call at admission.
        sqlite_rows = {k: dict(id=k, selectors=v["sources"]) for k, v in candidates.items()
                       if v["method"] == "native-sqlite"}
        native = runtime.assembly.base_capture.selected_databases(sqlite_rows)
        require(len(native) == len(set(native)) == len(sqlite_rows))
        return dict(candidates=candidates, omitted=omitted, pending=pending,
                    native_sqlite=native, exceptions=exceptions, dispatch_created=False, admitted=False)
    finally:
        os.close(base)


# Only these three runtime blobs changed from #183 to #184. Reconstruct
# the prior input digest without importing or executing a previous release.
PRIOR_RUNTIME = {
    "scripts/recovery-card-writer.py": "ab670a414567d21afe9a3a15ebb4f559007e9c1d7398333cf0ffe690bd43e7c9",
    "scripts/recovery-coordinator.py": "d739fdd698b0c33ca4c8da75cb72a7331d9198f17182b16c638c2dc82e277529",
    "scripts/recovery-installed.py": "1ffe01a4cf99917968d4a53331e0670983abfb81976d3079dbc7b86cf2615684"
}


RUNTIME_189 = {
    "scripts/recovery-base.py": "b769724b0efd12d75a4ebd49a6e5628b1d3c09797de37a60d0bbb84976f532e9",
    "scripts/recovery-installed.py": "59f54ed4e294d2dfb7f6d645bcba60e29ee9ffab076aac7831790e7202752ed1",
}


def prior_review(draft, *, proposal_release=False, system_release=False):
    inventory, _, _, pins = source_inputs()
    order = [row["id"] for row in inventory["groups"]]
    _, _, _, manifest = runtime_inputs(order)
    require(PRIOR_RUNTIME.keys() <= manifest.keys())
    require(not (proposal_release and system_release))
    manifest.update(RUNTIME_189)
    if system_release:
        previous = dict(pins, runtime_manifest_sha256=raw_hash(media.canonical(manifest)))
        return dict(draft, source_sha256=digest(previous))
    if proposal_release:
        manifest["scripts/recovery-installed.py"] = "7e266a6d6b2ed1ec2e7725138a805818435b2d8f6b1270761d09b40b37693210"
    else:
        manifest.update(PRIOR_RUNTIME)
    components = dict(pins["public_components"])
    components["group-adapters"] = "b848a99da32445a3f6ea44d3e1bbf0d20c39b64e0d67ba807bcc42bb1a453b65"
    previous = dict(pins, public_components=components,
                    runtime_manifest_sha256=raw_hash(media.canonical(manifest)))
    return dict(draft, source_sha256=digest(previous))


def dispatch_proposal(draft, local):
    """Prepare private v3 inputs, distinct from an executable dispatch or approval."""
    include, omitted = local["candidates"], local["omitted"]
    require(not local["pending"] and not local["admitted"] and not local["dispatch_created"])
    require(not draft["admitted"] and not draft["media_authorized"] and not draft["dispatch_created"])
    require(draft["requested_scope"] == "full-system-complete-kindle-archive-only")
    require(not draft["comparison"]["additional_local_resources"])
    require(set(include).isdisjoint(omitted) and set(include) | set(omitted) == installed.PILOT_RESOURCES)
    require(set(omitted) <= {"postgres", "reports-cursors"})
    if "postgres" in omitted:
        require(omitted["postgres"] == "debian-local-cluster-not-applicable")
    limits = runtime.card.recovery_limits({"bindings":[{"id": k} for k in include]})
    if "reports-cursors" in omitted:
        require(omitted["reports-cursors"] == "disabled-forwarder-no-local-state"
                and local["exceptions"] == limits["restore_exceptions"])
    require(include["reports-warehouse"]["method"] == "native-sqlite")
    require(all(include[k]["method"] == "system-snapshot" for k in ("boot-root", "node-identity")))
    require(include["kindle-state"]["method"] == "archive-only")
    work, = include["worktrees"]["sources"]
    require(work["kind"] == "directory")
    postbox = Path(work["path"]) / "kindle-postbox"
    archive = include["kindle-state"]["sources"]
    require(len(archive) == 2 and all(x["kind"] == "directory" for x in archive)
            and {Path(x["path"]) for x in archive} == {postbox/"state", postbox/"devices"})
    inventory, graph, _, pins = source_inputs()
    require(draft["source_sha256"] == digest(pins))
    group = {key: row["id"] for row in inventory["groups"] for key in row["members"]}
    bindings, mappings, native = [], [], []
    seen = set()
    for key, item in sorted(include.items()):
        require(item["sources"])
        selectors = []
        for source in item["sources"]:
            name = source["path"]
            ident = (source["device"], source["inode"])
            require(ident not in seen)
            seen.add(ident)
            path = runtime.assembly.base_capture.path(name)
            if key in ("boot-root", "node-identity"):
                require(source["kind"] == "file" or
                        (key == "node-identity" and source["kind"] == "directory"))
                selected.selection_module.absolute_selector(name)
            part = path.name if key == "kindle-state" else "part-" + str(len(selectors))
            selectors.append(dict(source, id=part))
            if source["kind"] == "sqlite":
                native.append(name)
            fw = key == "boot-root" and path.parent == Path("/boot/firmware")
            mappings.append(dict(group=group[key], resource=key, source=part,
                                 volume="firmware" if fw else "root",
                                 destination=path.name if fw else path.relative_to("/").as_posix()))
        bindings.append(dict(id=key, method=item["method"], selectors=selectors))
    require(sorted(native) == sorted(local["native_sqlite"]))
    require({row["resource"] for row in mappings} == set(include))
    require(len({(row["volume"], row["destination"]) for row in mappings}) == len(mappings))
    selection = dict(box_id=BOX, inventory_sha256=digest(inventory),
                     dependencies_sha256=digest(graph), scope=draft["requested_scope"],
                     bindings=bindings, omitted=omitted, kindle_disposition="archive-only-v1")
    plan = dict(strategy="local-system-v1", native_sqlite=sorted(native),
                # In-place layout for review. Never pass these as assembly overlays.
                source_layout=mappings, selection_sha256=digest(selection),
                forwarding_enabled=False, initialize_cursor=False, **limits)
    return dict(schema_version=3, kind="owner-dispatch-proposal", modes=["manual"],
                template=dict(selection=selection, plan=plan),
                inputs_sha256=digest(draft), plan_sha256=digest(plan),
                approved=False, admitted=False, media_authorized=False, dispatch_created=False)


def link_previous(proposal, draft, raw):
    """Compare the immutable #185 decision surface, never transfer approval."""
    old = installed._parse(raw)
    require(raw == private.encode_private(old) and old["schema_version"] == 3
            and old["kind"] == proposal["kind"] and old["modes"] == ["manual"]
            and old["inputs_sha256"] == digest(prior_review(draft, proposal_release=True))
            and all(old[k] is False for k in ("approved", "admitted", "media_authorized", "dispatch_created")))
    before, after = old["template"], proposal["template"]
    previous, current = before["selection"], after["selection"]
    require(old["plan_sha256"] == digest(before["plan"])
            and before["plan"]["selection_sha256"] == digest(previous)
            and before["plan"]["initialize_cursor"] is False
            and before["plan"]["forwarding_enabled"] is False
            and before["plan"]["restore_exceptions"] == after["plan"]["restore_exceptions"])
    require({k:v for k,v in previous.items() if k != "bindings"} ==
            {k:v for k,v in current.items() if k != "bindings"})
    def index(selection):
        result = {b["id"]: b for b in selection["bindings"]}
        require(len(result) == len(selection["bindings"]))
        return result
    left, right = index(previous), index(current)
    require(left.keys() == right.keys() and left["boot-root"]["method"] == "system-base"
            and left["node-identity"]["method"] == "identity-partial")
    for key in left:
        if key in ("boot-root", "node-identity"):
            require(right[key]["method"] == "system-snapshot")
            continue
        # Allow fresh inode observations only at the same reviewed paths.
        def scope(row):
            return row["method"], sorted((s["kind"], s["path"]) for s in row["selectors"])
        require(scope(left[key]) == scope(right[key]))
    return dict(proposal, previous_proposal_sha256=raw_hash(raw))


def stage_dispatch_proposal(root, draft, local, existing, *, upgrading=False):
    folder = root / "etc/gway-box"
    target = folder / installed.OWNER_PROPOSAL.name
    proposal = dispatch_proposal(draft, local)
    if upgrading:
        prior = folder / "owner-dispatch-proposal-v3.json"
        previous = installed._read(prior, uid=os.geteuid(), private=True)
        proposal = link_previous(proposal, draft, previous)
        guard = existing
        def existing():
            return guard() or installed._read(prior, uid=os.geteuid(), private=True) != previous
    encoded = private.encode_private(proposal)
    with private.private_parent(target) as (fd, _):
        stamp = private.stamp(os.fstat(fd))
    require(owner_material(root) == draft and reconcile_local(root, draft) == local and not existing())
    created = not os.path.lexists(target)
    if created:
        private.write_private_bytes(target, encoded, expected_parent=stamp)
    stored = installed._read(target, uid=os.geteuid(), private=True)
    if upgrading and not created and stored != encoded:
        # Compare the complete canonical proposal including selectors, private
        # decisions, plan and previous link. Only the known runtime pin may differ.
        old = dict(proposal, inputs_sha256=digest(prior_review(draft, system_release=True)))
        require(stored == private.encode_private(old))
        archive_sources(old)
    else:
        require(stored == encoded)
    require(not existing())
    plan = proposal["template"]["plan"]
    return dict(status="created" if created else "unchanged", selected=len(local["candidates"]),
                omitted=len(local["omitted"]), native_sqlite=len(plan["native_sqlite"]),
                restore_exceptions=plan["restore_exceptions"], approved=False, dispatch_created=False)


def archive_sources(proposal):
    """Derive the existing base writer's inputs, never application replay proof."""
    require(proposal["schema_version"] == 3 and proposal["kind"] == "owner-dispatch-proposal"
            and proposal["modes"] == ["manual"] and all(proposal[k] is False for k in
                ("approved", "admitted", "media_authorized", "dispatch_created")))
    selection = proposal["template"]["selection"]
    plan = proposal["template"]["plan"]
    require(proposal["plan_sha256"] == digest(plan) and plan["selection_sha256"] == digest(selection)
            and plan["strategy"] == "local-system-v1" and selection["box_id"] == BOX
            and selection["scope"] == "full-system-complete-kindle-archive-only"
            and selection["kindle_disposition"] == "archive-only-v1"
            and selection["omitted"] == installed.PILOT_ABSENCES
            and plan["restore_exceptions"] == runtime.card.REPORTS_WARNING
            and plan["initialize_cursor"] is False and plan["forwarding_enabled"] is False)
    by_id = {b["id"]: b for b in selection["bindings"]}
    require(len(by_id) == len(selection["bindings"])
            and by_id.keys() == installed.PILOT_RESOURCES - installed.PILOT_ABSENCES.keys())
    layout = {(r["resource"], r["source"]):r for r in plan["source_layout"]}
    require(len(layout) == len(plan["source_layout"]))
    native, paths, identities = set(), set(), set()
    for key, binding in by_id.items():
        require(binding["selectors"])
        for src in binding["selectors"]:
            path = runtime.assembly.base_capture.path(src["path"])
            identity = src["device"], src["inode"]
            require(path not in paths and identity not in identities)
            paths.add(path)
            identities.add(identity)
            row = layout.pop((key, src["id"]), None)
            firmware = key == "boot-root" and path.parent == Path("/boot/firmware")
            require(row and row["volume"] == ("firmware" if firmware else "root")
                    and row["destination"] == (path.name if firmware else str(path.relative_to("/"))))
            if src["kind"] == "sqlite":
                native.add(str(path))
    require(not layout and sorted(native) == plan["native_sqlite"])
    trees, = by_id["worktrees"]["selectors"]
    archive = Path(trees["path"]) / "kindle-postbox"
    require(by_id["kindle-state"]["method"] == "archive-only"
            and {Path(x["path"]) for x in by_id["kindle-state"]["selectors"]} ==
                {archive/"state", archive/"devices"})
    return paths, sorted(native)


def archive_base_spec(proposal, *, exclusions, mutable_files, runtime_ipc, swap,
                      max_bytes, max_inodes, retries):
    """Use in-place base coverage. No selected overlays, raw DB archives or guesses."""
    paths, databases = archive_sources(proposal)
    base = runtime.assembly.base_capture
    for name in (*exclusions, *runtime_ipc, *swap):
        excluded = base.path(str(name))
        require(not any(excluded == p or excluded in p.parents or p in excluded.parents for p in paths))
    for p in paths:
        require(not any(Path("/")/d == p or Path("/")/d in p.parents for d in base.RUNTIME_DIRS
                        if d != "boot/firmware"))
    return base.validate(dict(schema_version=1, strategy="local-system-v1",
                              native_sqlite=databases, raw_sqlite_archives=[],
                              mutable_files=list(mutable_files), runtime_ipc=list(runtime_ipc),
                              swap=list(swap), max_bytes=max_bytes, max_inodes=max_inodes,
                              retries=retries))


def write_admitted_archive(proposal, *, approved_digest, mounted, guard, deadline, enrollment,
                           source_identity, source_root, source_firmware, exclusions, settings,
                           progress=None):
    """Payload only, after sole-use intent and native disposable preparation.

    Does not acquire or erase a target, activate a service, or certify closure.
    """
    require(approved_digest == digest(proposal) and guard() is True)
    owner = mounted.custodian
    require(owner.live and owner.streaming and owner.disposable and mounted.live and mounted.started)
    media = runtime.card.media
    enrolled = media.normalize_enrollment(enrollment)
    require(owner.enrollment == enrolled and owner.binding["enrollment_sha256"] == media.digest(enrolled))
    source = Path(source_root)
    dest = Path(mounted.target_root)
    firmware = Path(mounted.target_firmware)
    require(source.resolve(strict=True) == source and source != dest and (source == Path("/") or source not in dest.parents)
            and dest not in source.parents and owner.paths == {"root":dest, "firmware":firmware})
    if source == Path("/"):
        require(dest.stat().st_dev != source.stat().st_dev and firmware.stat().st_dev != source.stat().st_dev)
    spec = archive_base_spec(proposal, exclusions=exclusions, **settings)
    require(spec == owner.bundle["plan"]["base_capture"])
    proof = mounted.recheck()
    require(all(proof[k] is True for k in ("owner_media_scope_held", "isolated_mount_namespace_held",
                "all_namespace_mounts_holders_swap_clear", "disposable_target_authorized",
                "target_health_verified", "board_power_health_clear")))
    mounted.require_capacity()
    def active():
        return guard() is True and mounted.copy_boundary() is True
    require(active())
    outcome = runtime.assembly.base_capture.build(spec, root=dest, firmware=firmware,
        source_root=source, source_firmware=source_firmware, exclusions=exclusions,
        mappings=[], selected_sqlite=(), enrollment=enrolled, source_identity=source_identity,
        guard=active, deadline=deadline, capture_pin=approved_digest, on_target=True,
        archive_only=True, progress=progress)
    require(active())
    result = dict(outcome, restore_verified=False, application_replay=False,
                  forwarding_enabled=False, initialize_cursor=False,
                  restore_exceptions=proposal["template"]["plan"]["restore_exceptions"])
    if outcome["status"] != "base-generated":
        return result
    boot = runtime.card.boot_references(dest, firmware, enrolled)
    unit = runtime.assembly.base_capture.ARCHIVE_TARGET
    require(runtime.card._boot_file(dest, "etc/systemd/system/" + unit) ==
            runtime.assembly.base_capture.ARCHIVE_UNIT)
    require(runtime.card._boot_file(firmware, "cmdline.txt").decode("ascii").split()[-1] ==
            "systemd.unit=" + unit)
    for item in (dest, firmware):
        require(active())
        runtime.card._syncfs(item)
    require(active() and mounted.recheck() == proof)
    return dict(result, **boot)


def initial_distribution(root, proposal, changed, now):
    """First install uses the native private inputs, never a historical dispatch."""
    folder = root / "etc/gway-box"
    pair = folder / "recurring.draft.json"
    def read(path, private_input=True):
        return installed._read(path, uid=os.geteuid(), private=private_input)
    def receipt(status, **detail):
        return dict(status=status, admitted=False, dispatch_created=False, **detail)
    if os.path.lexists(pair):
        old = installed._parse(read(pair))
        require(set(old) == {"site.py", "recovery-dispatch.json"})
        old_bundle = installed.validate_recurring(installed._parse(old["recovery-dispatch.json"].encode()))
        installed._match_distribution(proposal, old_bundle)
        return receipt("existing-pair-preserved")
    inventory, graph, _, _ = source_inputs()
    groups = {row["id"] for row in inventory["groups"]}
    files = {"review":"review.json", "selection":"selection.json", "approval":"approval.json",
             "policy":"recovery-policy.json", **{g:g+".json" for g in groups}}
    missing = sorted(k for k, v in files.items() if not os.path.lexists(folder/v))
    if missing:
        if proposal and proposal["template"]["selection"]["omitted"] == installed.PILOT_ABSENCES:
            paths, databases = archive_sources(proposal)
            return receipt("archive-sources-resolved", source_count=len(paths),
                           native_sqlite=len(databases), restore_verified=False,
                           restore_exceptions=proposal["template"]["plan"]["restore_exceptions"],
                           application_replay=False, legacy_missing=missing)
        return receipt("private-inputs-incomplete", missing=missing)
    def snapshot():
        require(not changed() and installed._parse(read(folder / installed.OWNER_PROPOSAL.name)) == proposal)
        return {k:read(folder/v) for k,v in files.items()}, read(root/"opt/gway-box/owners/components/site.py", False)
    inputs, site = snapshot()
    review = installed._parse(inputs["review"])
    require(review["site_sha256"] == raw_hash(site) and review["run"]["mode"] == "manual"
            and review["custody"]["prior_format"] == "disposable-target-v1")
    bundle = compose(review, {k:inputs[k] for k in INPUTS}, now)
    installed._match_distribution(proposal, bundle)
    services = initial_services(bundle, inputs, now.timestamp())
    document = dict(schema_version=3, template=bundle, modes=["manual"], services=services,
                    legacy_dispatch_sha256=raw_hash(runtime.supervisor.canonical_json(bundle)))
    installed.validate_recurring(document)
    output = {"site.py":site.decode(), "recovery-dispatch.json":runtime.supervisor.canonical_json(document).decode()}
    require(len(private.encode_private(output)) <= installed.LIMIT)
    with private.private_parent(pair) as (fd, _):
        parent = private.stamp(os.fstat(fd))
    require(snapshot() == (inputs, site))
    private.write_private(pair, output, expected_parent=parent)
    require(installed._parse(read(pair)) == output and not changed())
    return receipt("manual-pair-created", groups=len(groups))


def initial_services(bundle, inputs, now):
    approvals = {r["id"]: r for r in bundle["approval"]["resources"]}
    groups = {r["id"]: r["owner_restore_evidence_sha256"] for r in bundle["approval"]["groups"]}
    services = {}
    for group in bundle["inventory"]["groups"]:
        name = group["id"]
        raw = inputs[name]
        row = installed._parse(raw)
        require(raw_hash(raw) == groups[name] and raw == runtime.supervisor.canonical_json(row)
                and row["group"] == name and row["selection"] == digest(bundle["selection"])
                and row.get("revoked", False) is False and row.get("status", "reviewed") == "reviewed"
                and type(row["valid_from"]) in (int, float) and type(row["valid_until"]) in (int, float)
                and 0 <= row["valid_from"] <= now < row["valid_until"])
        resources = row.get("resources")
        if resources is None:
            require(name == "kindle-replay" and group["members"] == ["kindle-state"])
            resources = {"kindle-state":row["resource"]}
        require(set(resources) == set(group["members"]))
        for key, resource in resources.items():
            require(digest(resource) == approvals[key]["owner_evidence_sha256"]
                    and resource["binding"] == approvals[key]["binding_sha256"])
        for unit, expected in row.get("services", {}).items():
            if "sha256" in expected:
                services[digest([name, unit, expected])] = sha(expected["sha256"])
    return services


def public_plan(root, draft, plan=None):
    if plan is None:
        plan = reconcile_local(root, draft)
    result = dict(candidates={k: v["method"] for k, v in plan["candidates"].items()},
                  pending=plan["pending"], omitted=plan["omitted"])
    result["counts"] = {k: len(v) for k, v in result.items()}
    result["restore_exceptions"] = plan["exceptions"]
    result["system_files"] = {k: sum(s["kind"] == "file" for s in plan["candidates"][k]["sources"])
                              for k in ("boot-root", "node-identity") if k in plan["candidates"]}
    result["identity_directories"] = sum(s["kind"] == "directory" for s in
                                         plan["candidates"].get("node-identity", {}).get("sources", []))
    return result


def proposal_coverage(root, draft, plan=None):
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
    return dict(local=states, candidate_selectors=candidates, local_plan=public_plan(root, draft, plan),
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
    def receipt(value, draft, previous):
        local = reconcile_local(root, draft)
        coverage = proposal_coverage(root, draft, local)
        def changed():
            return existing() or installed._read(target, uid=os.geteuid(), private=True) != previous
        if previous != private.encode_private(draft):
            # A new runtime cannot silently adopt or replace an old private
            # layout. Return only the new metadata counts from the live walk.
            require(not changed() and owner_material(root) == draft)
            coverage["system_preview_only"] = True
            if (not local["pending"] and local["omitted"] == installed.PILOT_ABSENCES
                    and not draft["comparison"]["additional_local_resources"]
                    and os.path.lexists(folder / "owner-dispatch-proposal-v3.json")):
                coverage["dispatch_proposal"] = stage_dispatch_proposal(
                    root, draft, local, changed, upgrading=True)
                coverage["system_preview_only"] = False
        elif (not local["pending"] and set(local["omitted"]) <= {"postgres", "reports-cursors"}
                and not draft["comparison"]["additional_local_resources"]):
            coverage["dispatch_proposal"] = stage_dispatch_proposal(root, draft, local, changed)
        if "dispatch_proposal" in coverage:
            proposal = installed._parse(installed._read(folder / installed.OWNER_PROPOSAL.name,
                                                        uid=os.geteuid(), private=True))
            coverage["distribution"] = initial_distribution(root, proposal, changed, datetime.now(timezone.utc))
        return dict(status(value), coverage=coverage)
    if existing():
        return status("existing-configuration-preserved")
    draft = owner_material(root)
    target = folder / "owner-proposal.json"
    if os.path.lexists(target):
        before = installed._read(target, uid=os.geteuid(), private=True)
        if before != private.encode_private(draft) and before != private.encode_private(prior_review(draft)):
            return status("owner-review-drift")
        require(not existing())
        return receipt("unchanged", draft, before)
    with private.private_parent(target) as (fd, _):
        parent = private.stamp(os.fstat(fd))
    require(owner_material(root) == draft and not existing())
    private.write_private(target, draft, expected_parent=parent)
    require(not existing() and installed._read(target, uid=os.geteuid(), private=True)
            == private.encode_private(draft))
    return receipt("private-proposal-created", draft, private.encode_private(draft))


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
