"""Explicit installed-owner dispatch of a reviewed GWay Box transaction.

No defaults, private-policy creation, device preparation, or unit activation.
Only existing root-owned, independently pinned local owner code can supply
live authority; configuration data never chooses a callable or executable.
"""
from contextlib import contextmanager, ExitStack
from functools import partial
from datetime import datetime, timezone
import copy
import hashlib
import secrets
import re
import fnmatch
import importlib.util
import json
import os
from pathlib import Path
import socket
import sqlite3
import stat
import subprocess
import sys
import time
from types import ModuleType, MappingProxyType

POLICY=Path("/etc/gway-box/recovery-policy.json")
DISPATCH=Path("/etc/gway-box/recovery-dispatch.json")
PROVIDER=Path("/opt/gway-box/owners/recovery-provider.py")
COMPONENTS=Path("/opt/gway-box/owners/components")
OPPORTUNITIES=Path("/var/lib/gway-box-opportunities")
LIMIT=1024*1024


def load(name):
    spec=importlib.util.spec_from_file_location(name,Path(__file__).with_name(name+".py"))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


coordinator=load("recovery-coordinator")
selected=coordinator.selected
systemd=load("recovery-systemd")
digest=coordinator.digest

# A source-owned group may only suspend its own documented candidates.
SYSTEM_GROUPS={
    "reports-replay":{"ocpp-reports-ingest.service","ocpp-reports-csms-reader.service",
                      "ocpp-reports-diagnostics-import.timer","ocpp-reports-diagnostics-import.service"},
    "kindle-replay":{"kindle-ftp-import.timer","kindle-ftp-import.path",
                     "kindle-postbox.service","kindle-ftp-import.service"},
}
BUNDLE_FIELDS={"schema_version","review","inventory","dependencies","selection","approval",
               "plan","enrollment","state","workspace","base_root","base_firmware",
               "owner_import_paths","provider_sha256","system_reviews"}
AUTH_FIELDS={"root_scope","media_scope","assembled_verifier","group_scope_factory",
             "verifiers","captures","reconciliation_scope_factory"}


class Deferred(ValueError):
    pass


def _read(path,*,uid,private):
    """Read exact regular file through a held descriptor; no symlink parents."""
    path=Path(path)
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise Deferred("installed review path is not canonical")
    for directory in path.parents:
        info=directory.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0,uid)
                or info.st_mode&0o022):
            raise Deferred("installed review parent is not trusted")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        mode=stat.S_IMODE(info.st_mode)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid!=uid or info.st_nlink!=1
                or (mode!=0o600 if private else bool(mode&0o022))
                or not 0<info.st_size<=LIMIT):
            raise Deferred("installed review file is not trusted")
        with os.fdopen(os.dup(fd),"rb") as stream:
            raw=stream.read(LIMIT+1)
        stamp=coordinator.card._stamp
        if (len(raw)!=info.st_size or len(raw)>LIMIT
                or stamp(os.fstat(fd))!=stamp(info) or stamp(path.lstat())!=stamp(info)):
            raise Deferred("installed review changed")
        return raw
    finally:
        os.close(fd)


def _parse(raw):
    return json.loads(raw,object_pairs_hook=selected.inv.unique_pairs,
                      parse_constant=lambda _:(_ for _ in ()).throw(ValueError("invalid constant")))


def _runtime_pin(bundle):
    value={"provider_sha256":bundle["provider_sha256"],
           "system_reviews":bundle["system_reviews"],
           "owner_import_paths":bundle["owner_import_paths"]}
    if bundle.get("schema_version")==2:
        value["provider_components"]=bundle["provider_components"]
        value["custody"]=bundle["custody"]
        if "fleet" in bundle:
            value["fleet"]=bundle["fleet"]
    return digest(value)


def _component_pins(bundle):
    groups={selected.inv.identifier(row["id"]) for row in bundle["inventory"]["groups"]}
    required={"root","media"}|{"group-"+name for name in groups}
    pins=bundle["provider_components"]
    if type(pins) is dict and "group-adapters" in pins:
        required.update(("group-adapters","site"))
    if type(pins) is not dict or set(pins)!=required or len(pins)>32:
        raise Deferred("exact complete owner component closure required")
    for value in pins.values():
        selected._sha(value)
    return pins


def _custody_review(bundle):
    review=bundle["custody"]
    selected.inv.fields(review, ("machine_id_sha256","runtime_manifest_sha256",
                                "max_temperature_millicelsius","prior_mount","prior_enrollment","prior_format",
                                "target_projection"))
    for key in ("machine_id_sha256","runtime_manifest_sha256"):
        selected._sha(review[key])
    limit=review["max_temperature_millicelsius"]
    if type(limit) is not int or not 0<limit<=85000:
        raise Deferred("reviewed board temperature limit required")
    media=coordinator.card.media
    if review["prior_format"] == "disposable-target-v1":
        run = bundle["review"]
        if (review["prior_mount"] is not None or review["prior_enrollment"] is not None
                or run.get("single_reader") is not True or run.get("disposable_target") is not True
                or run.get("prior_generation_sha256") is not None or "replacement_sha256" in run):
            raise Deferred("explicit disposable target without prior generation required")
        media.normalize_enrollment(bundle["enrollment"])
    elif review["prior_format"] == "single-reader-v1":
        run = bundle["review"]
        selected._sha(run["prior_generation_sha256"])
        if (review["prior_mount"] is not None or review["prior_enrollment"] is not None
                or run.get("single_reader") is not True
                or run.get("replacement_sha256") != run["prior_generation_sha256"]):
            raise Deferred("explicit single-reader target digest required")
        media.normalize_enrollment(bundle["enrollment"])
    else:
        if review["prior_format"] not in ("box-completion-v1","reviewed-legacy-v1"):
            raise Deferred("explicit prior generation format required")
        prior=Path(review["prior_mount"])
        if (not prior.is_absolute() or prior==Path("/") or ".." in prior.parts
                or str(prior)!=review["prior_mount"] or str(prior).startswith("//")):
            raise Deferred("canonical independent prior archive mount required")
        media=coordinator.card.media
        old,new=map(media.normalize_enrollment,(review["prior_enrollment"],bundle["enrollment"]))
        for key in ("uuid","partuuid"):
            if {p[key] for p in old["partitions"]}&{p[key] for p in new["partitions"]}:
                raise Deferred("prior and candidate boot identities overlap")
    projection=review["target_projection"]
    selected.inv.fields(projection,("firmware","root"))
    for row in projection.values():
        selected.inv.fields(row,("bytes","entries"))
        for value in row.values():
            media.size(value)


# Side-by-side with the private owner tree. A rollback still resolves
# the previous adapter at its original location without any file repair.
ADAPTER_SHA256 = "4843ddbfc0af0a69bbed0fa8c71eb32542aa3b4d8e7c391f3711a41890e42d29"
ADAPTER_FILE = Path("/opt/gway-box/scripts/group-adapters-" + ADAPTER_SHA256 + ".py")


def _component_bytes(bundle):
    # Fixed logical IDs map only to fixed root-owned canonical files. No
    # selection path, Python import path, or executable is read from JSON.
    result={}
    for name,pin in sorted(_component_pins(bundle).items()):
        path=COMPONENTS/(name+".py")
        if name == "group-adapters" and pin == ADAPTER_SHA256:
            path = ADAPTER_FILE
        raw=_read(path,uid=0,private=False)
        if hashlib.sha256(raw).hexdigest()!=pin:
            raise Deferred("reviewed owner component content differs")
        result[name]=raw
    return result


def _sqlite_generation_coverage(plan, bindings, baseline):
    """Bind reviewed standalone SQLite resources to their audit and restore paths.

    Owner-contract stores may carry separate proof. A Codex/fault-store
    SQLite observation cannot be fulfilled by a raw base copy or another
    resource. Never infer private selections from extension or basename.
    """
    audited={row["selector"]["path"] for row in baseline["resources"] if row["kind"]=="sqlite"}
    offline={(row["selector"]["path"],row["owner"]) for row in baseline["resources"]
             if row["kind"]=="sqlite" and row["stage"]=="offline"}
    covered=set()
    selected_paths=set()
    for key,binding in bindings.items():
        owner_db = binding["method"]=="owner-contract" and any(
            item["kind"]=="sqlite" for item in binding["selectors"])
        if not owner_db and binding["method"] not in ("sqlite","sqlite-discovery"):
            continue
        rows={row["id"]:Path(row["path"]).relative_to("/").as_posix() for row in binding["selectors"]}
        if not rows or any(row["kind"]!="sqlite" for row in binding["selectors"]):
            raise Deferred("exact SQLite generation selection required")
        selected_paths.update(rows.values())
        if any((path,binding["owner"]) not in offline for path in rows.values()):
            raise Deferred("SQLite generation baseline missing reviewed database")
        maps=[row for row in plan["mappings"] if row["resource"]==key]
        if len(maps)==1 and maps[0]["source"]==".":
            destination=Path(maps[0]["destination"])
            actual={label:(destination/label).as_posix() for label in rows}
        else:
            actual={row["source"]:row["destination"] for row in maps}
        if len(maps)!=len({row["source"] for row in maps}) or any(row["volume"]!="root" for row in maps) or actual!=rows:
            raise Deferred("SQLite generation restore paths differ")
        if owner_db:
            # Coverage of an overlay never authorizes opening the live owner DB.
            # Its only SQLite checks here are deferred to isolated offline replay.
            if any(item["stage"]!="offline" or item["owner"]!=binding["owner"]
                   or "expected" not in item or item["expected"] is not None
                   for item in baseline["resources"] if item["kind"]=="sqlite"
                   and item["selector"]["path"] in rows.values()):
                raise Deferred("owner SQLite requires pending offline verification")
        else:
            covered.update((binding["owner"], path) for path in rows.values())
    if not selected_paths<=audited:
        raise Deferred("SQLite generation baseline missing reviewed database")
    for path in audited:
        if (path.startswith(("home/arthe/.codex/","home/arthe/.local/share/gway-agent-ops/codex-home/")) or
                path=="var/lib/gway-fault-retention/faults.sqlite3") and path not in selected_paths:
            raise Deferred("SQLite generation baseline database was not selected for snapshot")
    return covered


def _validate(bundle,policy_raw,provider_raw,mode):
    if (type(bundle) is not dict or type(bundle.get("schema_version")) is not int
            or bundle["schema_version"] not in (1,2)
            or set(bundle)!=(BUNDLE_FIELDS|({"fleet"} if "fleet" in bundle else set())|({"provider_components","custody"} if bundle["schema_version"]==2 else set()))
            or mode != "manual"):
        raise Deferred("exact private dispatch required")
    review=bundle["review"]
    disposable = bundle["schema_version"] == 2 and bundle["custody"].get("prior_format") == "disposable-target-v1"
    if "fleet" in bundle and (not disposable or "base_capture" not in bundle["plan"]
                              or "generation_evidence" not in bundle["plan"]):
        raise Deferred("profile requires direct disposable generation")
    single = disposable or (bundle["schema_version"] == 2 and bundle["custody"].get("prior_format") == "single-reader-v1")
    extra = ("single_reader","disposable_target") if disposable else (("single_reader","replacement_sha256") if single else ())
    selected.inv.fields(review,("schema_version","box_id","request_id","policy_sha256","inventory_sha256",
        "dependencies_sha256","selection_sha256","approval_sha256","assembly_plan_sha256",
        "enrollment_sha256","prior_generation_sha256","owner_runtime_sha256","scheduled_date","mode",
        "estimated_seconds","capture_seconds","selected_user","owner_import_paths_sha256",
        "budget","target_reserve_bytes","target_reserve_inodes")+extra)
    if (type(review) is not dict or review.get("mode")!=mode or review.get("box_id")!=coordinator.card.media.local_node()
            or review.get("policy_sha256")!=hashlib.sha256(policy_raw).hexdigest()
            or review.get("owner_runtime_sha256")!=_runtime_pin(bundle)
            or bundle["provider_sha256"]!=hashlib.sha256(provider_raw).hexdigest()):
        raise Deferred("installed dispatch provenance differs")
    if not disposable:
        selected._sha(review["prior_generation_sha256"])
    paths=bundle["owner_import_paths"]
    if (type(paths) is not list or not paths or len(paths)>16
            or any(type(p) is not str or not Path(p).is_absolute() for p in paths)
            or len(paths)!=len(set(paths)) or digest(paths)!=review.get("owner_import_paths_sha256")):
        raise Deferred("exact owner import paths unavailable")
    for key in ("state","workspace","base_root","base_firmware"):
        value=bundle[key]
        if type(value) is not str or not Path(value).is_absolute():
            raise Deferred("exact private recovery paths required")
    inventory,dependencies,selection,approval=(bundle[k] for k in ("inventory","dependencies","selection","approval"))
    bindings=selected._review(inventory,dependencies,selection,approval,review["approval_sha256"])
    if ("fleet" not in bundle and "reports-warehouse" in bindings
            and "reports-cursors" not in bindings):
        require(mode == "manual" and disposable, "owner-contract-invalid")
        _match_distribution(_parse(_read(OWNER_PROPOSAL, uid=0, private=True)), bundle)
    selected.git_owner(bindings,review["selected_user"])
    if bundle["schema_version"]==2:
        _component_pins(bundle)
        _custody_review(bundle)
    # Pure review validation before any provider import, slot claim or unit
    # effect. Actual base hashes/space are verified again by the coordinator.
    budget=coordinator.system.ResourceBudget(**review["budget"])
    budget.validate_projection(bindings)
    if (review.get("inventory_sha256")!=digest(inventory) or review.get("dependencies_sha256")!=digest(dependencies)
            or review.get("selection_sha256")!=digest(selection) or review.get("assembly_plan_sha256")!=digest(bundle["plan"])
            or review.get("enrollment_sha256")!=coordinator.card.media.digest(coordinator.card.media.normalize_enrollment(bundle["enrollment"]))):
        raise Deferred("private review content differs")
    evidence=coordinator.assembly.validate_plan(bundle["plan"],enrollment=bundle["enrollment"],request_id=review["request_id"])
    if evidence is not None:
        if bundle["schema_version"]!=2:
            raise Deferred("generation evidence requires installed owner custody")
        generation,raw,baseline,parent=evidence
        _sqlite_generation_coverage(bundle["plan"],bindings,baseline)
        if (generation["runtime_manifest_sha256"]!=bundle["custody"]["runtime_manifest_sha256"] or
                generation["source_identity"]["machine_sha256"]!=bundle["custody"]["machine_id_sha256"]):
            raise Deferred("generation evidence and owner custody differ")
        projection=review["budget"]["capacity_projection"]
        minimum=len(raw)+len(coordinator.assembly.generation.audit.canonical(generation["runtime_manifest"]))+16384
        if projection["metadata_bytes"]<minimum or projection["metadata_inodes"]<6:
            raise Deferred("generation evidence staging budget unavailable")
    policy=selected.schedule.policy_module.parse(policy_raw)
    selected.schedule.policy_module.validate(policy)
    if single != (policy["storage"]["generation_strategy"] == "single-reader"):
        raise Deferred("policy and custody disagree")
    if policy["profile"]!="operational-recovery" or policy["box_id"]!=review["box_id"]:
        raise Deferred("incompatible recovery policy")
    selected._policy_paths(policy,bindings)
    if "git_layout" in bindings.get("worktrees", {}):
        selected.git_destinations(bindings, bundle["plan"]["mappings"])
    groups={g["id"] for g in inventory["groups"]}
    reviews=bundle["system_reviews"]
    if type(reviews) is not dict or set(reviews)-set(SYSTEM_GROUPS) or set(reviews)-groups:
        raise Deferred("unreviewed system group")
    # Omission must be explicit: even if no pause is needed, the reviewed
    # authority provider supplies a held group scope and replay verifier.
    for name,row in reviews.items():
        if (type(row) is not dict or set(row)!={"review","sha256","drain_timeout"}
                or type(row["drain_timeout"]) is not int or not 1<=row["drain_timeout"]<=60
                or not set(row["review"]["plan"])<=SYSTEM_GROUPS[name]
                or set(row["review"]["plan"])-set(policy["quiescence"]["candidate_units"])-set(row["review"]["drain_only"])):
            raise Deferred("system group exceeds source-owned scope")
        # Pure structural validation; no manager observation/effect.
        systemd.SystemAdapter(row["review"],row["sha256"],None)
    return bindings


def _gate(bundle,policy_raw,mode,now):
    review=bundle["review"]
    estimate=review["estimated_seconds"]
    if mode != "manual" or type(estimate) is not int or not 0 < estimate <= 86400:
        raise Deferred("invalid on-demand request")
    if not selected.REQUEST.fullmatch(review["request_id"]):
        raise Deferred("manual request identity invalid")
    return None


def _compile_builder(raw,path):
    module=ModuleType("gway_box_reviewed_owner_"+path.stem.replace("-","_"))
    module.__file__=str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),module.__dict__)
    builder=getattr(module,"build_authorities",None)
    if not callable(builder):
        raise Deferred("installed owner provider unavailable")
    if path.stem.startswith("group-") and path.stem != "group-adapters":
        # Only the authenticated component's own namespace supplies hooks.
        builder.owner_module = module
    return builder


def _capture_sqlite_set(binding,captured,restored,remaining,proof):
    """Source-owned capture of an exact owner-selected SQLite set.

    Every database gets a real online snapshot and standalone restore check.
    A group owner must opt into this helper and still verify the full coupled
    replay invariant (including any separately selected session files).
    """
    sv=selected.supervisor
    if (binding["method"]!="sqlite-discovery" or binding["basis"]["kind"]!="owner-source"
            or not binding["selectors"] or len(binding["selectors"])>100
            or any(row["kind"]!="sqlite" for row in binding["selectors"])):
        raise Deferred("exact reviewed SQLite set required")
    if type(remaining) not in (int,float) or not 0<remaining<=86400:
        raise Deferred("bounded SQLite set required")
    deadline=time.monotonic()+remaining
    captured,restored=map(Path,(captured,restored))
    if captured.parent!=restored.parent or captured==restored:
        raise Deferred("separate staging outputs required")
    parent=sv.private_directory(captured.parent)
    if os.path.lexists(captured) or os.path.lexists(restored):
        raise Deferred("new SQLite staging outputs required")
    rows=binding["selectors"]
    labels=[selected.inv.identifier(row["id"]) for row in rows]
    if len(labels)!=len(set(labels)) or len({row["path"] for row in rows})!=len(rows):
        raise Deferred("duplicate SQLite set member")
    def identities():
        sv.remaining(deadline)
        sv.recheck(proof)
        return {row["id"]:selected._path_identity(row,parent) for row in rows}
    expected=identities()
    captured.mkdir(mode=0o700)
    restored.mkdir(mode=0o700)
    for row in rows:
        if identities()!=expected:
            raise Deferred("selected SQLite set identity changed")
        name=row["id"]
        sv.native_roundtrip("sqlite",Path(row["path"]),captured/name,restored/name,deadline)
        if identities()!=expected:
            raise Deferred("selected SQLite set identity changed")
    sv.tree.sync_dir(captured)
    sv.tree.sync_dir(restored)
    sv.tree.sync_dir(parent)
    if identities()!=expected:
        raise Deferred("selected SQLite set identity changed")


def _provider(raw, *, attempt=None):
    # Authenticate the complete fixed component closure before executing any
    # provider/fragment byte (never a .pyc or a JSON-selected import).
    def build(bundle):
        if bundle["schema_version"]==1:
            return _compile_builder(raw,PROVIDER)(bundle)
        sources=_component_bytes(bundle)
        builder=_compile_builder(raw,PROVIDER)
        parts={name:_compile_builder(data,COMPONENTS/(name+".py"))
               for name,data in sources.items()}
        # Bind only the built-in installed coordinator API. Owner code cannot
        # select a helper executable, Python file or runtime through JSON.
        for key in ("root","media","group-adapters"):
            if key in parts:
                parts[key]=partial(parts[key],runtime=coordinator)
        if attempt is not None and "site" in parts:
            # Inject capabilities only into the exact authenticated private module.
            parts["site"].__globals__["_box_attempt"] = attempt
        authority = builder(bundle,MappingProxyType(parts),_capture_sqlite_set)
        if attempt is not None:
            verify = authority["assembled_verifier"]

            def verified(directory, result):
                if verify(directory, result) is not True:
                    return False
                root = Path(directory)
                if result["status"] != "direct-candidate":
                    root = root/"root"
                return attempt.verify_resources(root)

            authority = {**authority, "assembled_verifier": verified}
        return authority
    return build

class Combined:
    def __init__(self,*proofs):
        self.proofs=proofs

    def recheck(self):
        for proof in self.proofs:
            selected.supervisor.recheck(proof)
        return True


RESTORE_FLAGS=("installed_identity_verified","group_restoration_scope_held")
FRESH_FLAGS=(*RESTORE_FLAGS,"stop_intent_attributed","original_attempt_terminated","remote_agentops_scope_held","operator_deploy_lock_held")


def _restore_pins(bundle, dispatch_sha256, name, attempt):
    review=bundle["review"]
    return {**coordinator.restoration_binding(review,dispatch_sha256),
            "group":name,"attempt_sha256":attempt,
            "system_review_sha256":bundle["system_reviews"][name]["sha256"]}


class RestoreProof:
    """A compensation-only witness: never invokes backup admission."""
    def __init__(self,pins,check_owner,check_group,deadline,flags=RESTORE_FLAGS):
        self.pins=MappingProxyType(dict(pins))
        self.check_owner,self.check_group,self.deadline,self.flags=check_owner,check_group,deadline,flags

    def recheck(self):
        selected.supervisor.remaining(self.deadline)
        if self.check_owner() is not True:
            raise Deferred("restoration owner exclusion unavailable")
        value=self.check_group()
        if (type(value) is not dict or any(value.get(k)!=v for k,v in self.pins.items())
                or any(value.get(k) is not True for k in self.flags)):
            raise Deferred("exact group restoration authority unavailable")
        selected.supervisor.remaining(self.deadline)
        return True


def _restore_adapter(row,proof,deadline):
    return systemd.SystemAdapter(row["review"],row["sha256"],proof,
                                 restoration_only=True,deadline=deadline)


def _make_authority(bundle,bindings,builder):
    # Provider must construct callbacks only, including the separately
    # reviewed fresh restoration boundary. No fallback to workload admission.
    authority=builder(selected._freeze(bundle))
    if type(authority) is not dict or set(authority)!=AUTH_FIELDS:
        raise Deferred("complete installed owner provider missing")
    groups={g["id"] for g in bundle["inventory"]["groups"]}
    captures,verifiers=authority["captures"],authority["verifiers"]
    required={name for name,binding in bindings.items() if not selected._native(binding)}
    if (type(captures) is not dict or set(captures)!=required
            or type(verifiers) is not dict or set(verifiers)!=groups
            or not all(callable(f) for f in (*captures.values(),*verifiers.values(),
                     *(authority[k] for k in AUTH_FIELDS-{"captures","verifiers"})))):
        raise Deferred("complete installed resource contracts missing")
    return authority


def _authorities(bundle,bindings,builder,legacy_check,dispatch_sha256):
    authority=_make_authority(bundle,bindings,builder)
    captures,verifiers=authority["captures"],authority["verifiers"]
    adapters={name:selected.SelectedOwnerAdapter(bindings[name]["owner"],bindings[name]["method"],
                      digest(bindings[name]),fn) for name,fn in captures.items()}

    @contextmanager
    def rootscope(pins):
        with authority["root_scope"](pins) as root:
            class Held:
                def copy_health(self):
                    return root.copy_health()

                def prepare_archive_base(self, path, deadline, guard):
                    if legacy_check() is not True:
                        raise Deferred("legacy backup exclusion unavailable")
                    prepare = getattr(root, "prepare_archive_base", None)
                    if not callable(prepare) or prepare(path, deadline, guard) is not True:
                        raise Deferred("installed archive base preparation unavailable")
                    self.recheck()
                    return True

                def recheck(self):
                    if legacy_check() is not True:
                        raise Deferred("legacy backup exclusion unavailable")
                    return root.recheck()
            yield Held()

    @contextmanager
    def groupscope(name,directory,attempt,held):
        # The existing group-specific live owner scope remains mandatory.
        selected.supervisor.recheck(held)
        with authority["group_scope_factory"](name,directory,attempt,held) as scope:
            combined=Combined(held,scope)
            combined.recheck()
            row=bundle["system_reviews"].get(name)
            if row is None:
                yield combined
                combined.recheck()
            else:
                review=row["review"]
                adapter=systemd.SystemAdapter(review,row["sha256"],combined)
                pins=_restore_pins(bundle,dispatch_sha256,name,attempt)
                owner=getattr(held,"restoration_recheck",None)
                group=getattr(scope,"restoration_recheck",None)
                if not callable(owner) or not callable(group):
                    raise Deferred("independent held restoration boundary required")
                def proof_until(deadline):
                    return RestoreProof(pins,owner,lambda:group(MappingProxyType(pins)),deadline)
                # Establish the independent witness BEFORE the first stop.
                proof_until(time.monotonic()+coordinator.RESTORATION_SECONDS).recheck()

                @contextmanager
                def restoration():
                    deadline=time.monotonic()+coordinator.RESTORATION_SECONDS
                    proof=proof_until(deadline)
                    proof.recheck()
                    yield _restore_adapter(row,proof,deadline),proof

                with systemd.quiescence.pause(directory,attempt=attempt,plan=review["plan"],
                         allowed=review["unit_sha256"],adapter=adapter,proof=combined,
                         drain_only=review["drain_only"],effect_groups=review["effect_groups"],
                         drain_timeout=row["drain_timeout"],restoration=restoration) as quiet:
                    yield Combined(combined,quiet)
    return {"root_scope":rootscope, **{k:authority[k] for k in ("media_scope","assembled_verifier")},
            "group_scope_factory":groupscope,"verifiers":verifiers,"owner_adapters":adapters}


def capture_requirements(bundle, policy_raw, provider_raw, mode):
    """Review only, after _installed_inputs / Attempt.derive. Never grants a lease.

    Work from the reviewed per-run dispatch, not filenames, receipts or process
    counts. A strategy describes required evidence, never a successful check.
    """
    bindings = _validate(bundle, policy_raw, provider_raw, mode)
    plan = bundle["plan"]
    dependencies = {row["id"]: tuple(row["requires"]) for row in bundle["dependencies"]["groups"]}
    methods = {"sqlite": "native-backup-restore", "git-worktree": "git-roundtrip",
               "stable-tree": "stable-tree-restore"}
    groups = {}
    seen = set()
    for row in bundle["inventory"]["groups"]:
        group = row["id"]
        members = {}
        for name in row["members"]:
            binding = bindings[name]
            native = selected._native(binding)
            method = binding["method"]
            direct = name == "worktrees" and selected.is_direct(bindings)
            if name in seen:
                raise Deferred("ambiguous capture group")
            seen.add(name)
            members[name] = {
                "owner": binding["owner"], "binding_sha256": digest(binding),
                "method": method, "proof": methods[method] if native else "owner-capture-restore",
                "source_until": "verified-direct-transfer" if direct else "group-seal",
            }
        groups[group] = {"requires": dependencies[group], "members": members,
                         "restore": row["required_evidence"],
                         "system_review": group in bundle["system_reviews"]}
    if seen != set(bindings):
        raise Deferred("unassigned capture resource")
    base = {"strategy": "pinned-base", "sha256": plan["base_sha256"]}
    if "base_capture" in plan:
        capture = coordinator.assembly.base_capture
        spec = plan["base_capture"]
        exclusions = selected._policy_paths(selected.schedule.policy_module.parse(policy_raw), bindings)
        filters = capture.capture_filters(spec, Path("/"), Path(bundle["base_root"]).parent,
                                          exclusions, plan["mappings"], capture.selected_databases(bindings))
        base = {"strategy": spec["strategy"], "spec_sha256": digest(spec),
                "filters_sha256": digest([sorted(map(str, rows)) for rows in filters]),
                "required": ("package-and-publication-exclusion", "static-checksum",
                             "database-discovery", "stable-mutable-set", "boot-and-package-closure"),
                "source_until": "base-seal"}
    return {"review_sha256": digest(bundle["review"]), "base": base, "groups": groups,
            "backup_admitted": False}


def _dispatch(bundle,policy_raw,provider_raw,dispatch_sha256,mode,*,now,slot_directory,
              loader,execute,legacy_check):
    bindings=_validate(bundle,policy_raw,provider_raw,mode)
    _gate(bundle,policy_raw,mode,now)
    if legacy_check() is not True:
        raise Deferred("legacy backup exclusion unavailable")
    review=bundle["review"]
    authority=_authorities(bundle,bindings,loader(provider_raw),legacy_check,dispatch_sha256)
    if "fleet" in bundle:
        original = authority["assembled_verifier"]
        def verify_profile(directory, result):
            if original(directory,result) is not True:
                return False
            root = Path(directory)
            if result["status"]!="direct-candidate":
                root = root/"root"
            _verify_profile_copy(root,bundle["fleet"])
            return True
        authority["assembled_verifier"] = verify_profile
    options={k:bundle[k] for k in ("inventory","dependencies","selection","approval","plan",
                    "enrollment","state","workspace","base_root","base_firmware","owner_import_paths")}
    if bundle["schema_version"]==2:
        options["guarded_mounts"]=True
    return execute(**options,**authority,review=review,review_sha256=digest(review),policy_raw=policy_raw,
                   dispatch_sha256=dispatch_sha256)


AUTHORIZATION = Path("/etc/gway-box/recovery-run-authority.json")
REASONS = frozenset(("owner-policy-revoked", "owner-contract-invalid", "owner-contract-changed",
    "run-authority-invalid", "run-authority-expired", "run-authority-changed",
    "run-evidence-expired", "run-evidence-replayed", "target-not-authorized",
    "resource-identity-unsafe", "resource-changed", "resource-candidate-mismatch",
    "resource-missing", "resource-type", "resource-link-scope",
    "resource-unavailable", "service-record-invalid", "baseline-unavailable",
    "interpreter-unverified", "client-review-invalid", "client-role-unverified", "disposition-review-invalid",
    "disposition-closure-unverified", "outside-window"))


class Refused(ValueError):
    pass


def require(ok, code):
    if not ok:
        raise Refused(code)


def validate_recurring(envelope):
    selected.inv.fields(envelope, ("schema_version", "template", "modes",
                                      "legacy_dispatch_sha256", "services"))
    template = envelope["template"]
    modes = envelope["modes"]
    selected._sha(envelope["legacy_dispatch_sha256"])
    require(type(envelope["schema_version"]) is int and envelope["schema_version"] == 3
            and template["schema_version"] == 2 and ("site" in template["provider_components"] or "fleet" in template)
            and type(modes) is list and template["review"]["mode"] in modes
            and len(set(modes)) == len(modes) and set(modes) <= {"manual", "scheduled"},
            "owner-contract-invalid")
    services = envelope["services"]
    require(type(services) is dict, "service-record-invalid")
    for key, value in services.items():
        selected._sha(key)
        selected._sha(value)
    return template


class Attempt:
    """A process-local capability. Never deserialize a lease or renew its deadline."""

    def __init__(self, envelope, pin, mode, *, pilot=False):
        require(mode == "manual", "owner-contract-invalid")
        self.pilot = pilot
        self.pin = pin
        template = validate_recurring(envelope)
        self.bundle = copy.deepcopy(template)
        self.review = self.bundle["review"]
        self.modes = envelope["modes"]
        self.mode = mode
        self.observed = {}
        self.export_packs = {}
        self.closed = self.started = False
        self.groups = {g["id"]: g["owner_restore_evidence_sha256"]
                       for g in template["approval"]["groups"]}
        require(mode in envelope["modes"], "run-authority-invalid")
        self.start = time.monotonic()
        seconds = self.review["estimated_seconds"]
        require(type(seconds) is int and 0 < seconds <= 86400, "run-authority-invalid")
        self.deadline = self.start + seconds
        self.record = self.authority()

    def authority(self):
        try:
            raw = _read(AUTHORIZATION, uid=0, private=True)
            record = _parse(raw)
            legacy = record.get("schema_version") == 1
            selected.inv.fields(record, ("schema_version", "dispatch_sha256",
                "erase_enrollment_sha256", "modes", "valid_from", "valid_until")
                + (("enabled",) if legacy else ())
                + (("single_use", "selection_sha256") if self.pilot else ())
                + (("revisions",) if "revisions" in record else ()))
            # A revoked legacy credential is distinct from an idle policy.
            if legacy:
                require(record["enabled"] is True, "owner-policy-revoked")
            require(type(record["schema_version"]) is int and record["schema_version"] in (1, 2)
                    and record["dispatch_sha256"] == self.pin and type(record["modes"]) is list
                    and self.mode in record["modes"] and set(record["modes"]) <= set(self.modes)
                    and len(record["modes"]) == len(set(record["modes"])), "run-authority-invalid")
            require(record["erase_enrollment_sha256"] == self.review["enrollment_sha256"],
                    "target-not-authorized")
            begin, end = record["valid_from"], record["valid_until"]
            require(type(begin) is int and type(end) is int and 0 <= begin <= time.time() < end,
                    "run-authority-expired")
            if self.pilot:
                require(record["single_use"] == PILOT and record["modes"] == ["manual"]
                        and self.mode == "manual" and end - begin <= 86400
                        and record["selection_sha256"] == self.review["selection_sha256"],
                        "run-authority-invalid")
            revisions = record.get("revisions", {})
            require(type(revisions) is dict,
                    "service-record-invalid")
            for key, value in revisions.items():
                selected._sha(key)
                selected._sha(value)
            return record
        except Refused:
            raise
        except Exception:
            raise Refused("run-authority-invalid") from None

    def check(self):
        require(not self.closed, "run-evidence-replayed")
        require(self.start <= time.monotonic() < self.deadline, "run-evidence-expired")
        require(self.authority() == self.record, "run-authority-changed")
        raw = _read(DISPATCH, uid=0, private=True)
        require(hashlib.sha256(raw).hexdigest() == self.pin, "owner-contract-changed")
        require(self.start <= time.monotonic() < self.deadline, "run-evidence-expired")
        return True

    def contract(self, group, cfg):
        self.check()
        require(self.started and digest(cfg) == self.groups.get(group)
                and cfg["group"] == group and cfg["selection"] == self.review["selection_sha256"],
                "owner-contract-changed")
        return True

    def export_snapshot(self, module, observed):
        self.check()
        require(self.started and module/"ocpp_csms/export_contract.py" in self.observed,
                "owner-contract-invalid")
        selected._sha(observed)
        require(self.export_packs.setdefault(module, observed) == observed, "resource-changed")
        return True

    def interpreter_digest(self, candidate):
        """The privileged reference is Box's active root-owned Python inode."""
        self.check()
        reason = "interpreter-unverified"
        try:
            running = Path(sys.executable).resolve(strict=True)
            require(self.started and sys.flags.isolated and os.getresuid() == (0, 0, 0)
                    and running.parent == Path("/usr/bin")
                    and running.name == f"python{sys.version_info.major}.{sys.version_info.minor}"
                    and Path(candidate).parts[-3:] == running.parts[-3:], reason)
            process = Path("/proc/self/exe").stat()
            for parent in running.parents:
                info = parent.lstat()
                require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022, reason)
            before = running.lstat()
            require(os.path.samestat(before, process) and stat.S_ISREG(before.st_mode)
                    and before.st_uid == 0 and before.st_mode & 0o100 and not before.st_mode & 0o7022, reason)
            value = self.resource(running, "executable")
            require(coordinator.card._stamp(before) == coordinator.card._stamp(running.lstat()), reason)
            return value
        except OSError:
            raise Refused(reason) from None

    def review_scope(self, kind, record):
        """A signed policy record never renews evidence or grants a lease."""
        self.check()
        require(self.started, "run-evidence-replayed")
        require(kind in ("disposition", "client"), "owner-contract-invalid")
        reason = kind+"-review-invalid"
        require(type(record) is dict and record.get("revoked", False) is False, reason)
        until = record.get("valid_until")
        require(type(until) in (float, int) and 0 < until < float("inf"), reason)
        if kind == "client":
            require(self.content.get("postgres_client_only") is True
                    and record.get("complete") is True and type(record.get("rows")) is list
                    and record["rows"], reason)
            ids = set()
            for row in record["rows"]:
                require(type(row) is dict and row.get("reviewed_no_local_server") is True
                        and type(row.get("id")) is str and row["id"] and row["id"] not in ids
                        and type(row.get("path")) is str and row["path"], reason)
                ids.add(row["id"])
            try:
                audit = selected.audit
                live = audit.Tree(Path("/"), Path("/boot/firmware"))
                require(audit.postgres_client(live)["client_only"] is True, "client-role-unverified")
            except (ValueError, OSError, KeyError):
                raise Refused("client-role-unverified") from None
        else:
            require(record.get("source_closure_reviewed") is True
                    and ("dependency_scan_verified" not in record or record["dependency_scan_verified"] is True), reason)
            policy = {"content": self.content}
            exclusions = selected.reviewed_exclusions(policy)
            require(exclusions and self.bundle["plan"].get("base_capture", {}).get("strategy")
                    == "local-system-v1", reason)
            # Scan under held package custody once per attempt. Assembly
            # independently compares source and candidate after copying.
            if not hasattr(self, "_source_closure"):
                try:
                    verified = coordinator.assembly.base_capture.verify_source_closure(
                        Path("/"), exclusions, self.check, self.deadline)
                except Refused:
                    raise
                except (OSError, ValueError):
                    raise Refused("disposition-closure-unverified") from None
                require(verified is True, "disposition-closure-unverified")
                self._source_closure = digest(self.content["dispositions"])
            require(self._source_closure == digest(self.content["dispositions"]), reason)
        return self.check()

    def resource(self, path, kind, guard=None):
        """Bind the first stable observation to this attempt only."""
        require(self.started and not self.closed, "run-evidence-replayed")
        require(kind in ("configuration", "service", "executable"), "resource-identity-unsafe")
        previous = self.observed.get(path)
        try:
            current = self.measure(Path("/"), path, kind, previous, guard)
        except Refused as exc:
            self.locate(exc, path, kind, "source")
            raise
        self.observed[path] = current
        return current[1]

    def link_scope(self):
        """Derive same-location payloads from authenticated source and assembly scopes."""
        plan = self.bundle["plan"]
        bindings = {b["id"]: b for b in self.bundle["selection"]["bindings"]}
        selected_paths = []
        for row in plan["mappings"]:
            if row["volume"] != "root":
                continue
            destination = Path("/")/row["destination"]
            for item in bindings[row["resource"]]["selectors"]:
                source = Path(item["path"])
                if source == destination and row["source"] in (".", item["id"]):
                    tree = item["kind"] in ("directory", "git-worktree", "git-bare",
                                            "git-bundles", "git-container")
                    selected_paths.append((source, tree))
        base = plan.get("base_capture", {})
        omitted = set()
        local = base.get("strategy") == "local-system-v1"
        if local:
            capture = coordinator.assembly.base_capture
            filters, _, _ = capture.capture_filters(
                base, Path("/"), Path(self.bundle["base_root"]).parent,
                selected.reviewed_exclusions({"content": self.content}), plan["mappings"],
                capture.selected_databases(bindings))
            # These are omitted from rsync but copied independently by build().
            filters.difference_update(str(Path(p).relative_to("/")) for p in base["mutable_files"])
            omitted = {Path("/")/entry.removesuffix("/*") for entry in filters}
        return local, omitted, selected_paths

    def included_link(self, entry, directory, same_device):
        if not hasattr(self, "_link_scope"):
            self._link_scope = self.link_scope()
        local, omitted, selections = self._link_scope
        if any(fnmatch.fnmatchcase(str(p), pattern) for pattern in self.content["exclude"]
               for p in (entry, *entry.parents)):
            return False
        if any(entry == scope or (tree and scope in entry.parents)
               or (directory and entry in scope.parents) for scope, tree in selections):
            return True
        return local and same_device and not any(p in omitted for p in (entry, *entry.parents))

    def measure(self, root, path, kind, previous=None, guard=None):
        def budget():
            if guard is not None:
                guard()
            require(self.start <= time.monotonic() < self.deadline, "run-evidence-expired")

        budget()
        unsafe = "resource-identity-unsafe"
        require(path.anchor == "/" and ".." not in path.parts and len(path.parts) > 1
                and root.anchor == "/" and ".." not in root.parts, unsafe)
        stamp = coordinator.card._stamp
        changed = "resource-changed"
        try:
            with ExitStack() as stack:
                edges, links, versions = [], [], []

                def directory(parent, name):
                    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY, dir_fd=parent)
                    stack.callback(os.close, fd)
                    edges.append((parent, name, os.fstat(fd)))
                    return fd

                anchor = directory(None, "/")
                for part in root.parts[1:]:
                    anchor = directory(anchor, part)
                # Resolve one component at a time. In a/b/../c, b may itself
                # be a link. Never normalize away an unexamined component.
                folders = [anchor]
                logical = Path("/")
                pending = list(reversed(path.parts[1:]))
                device = os.fstat(anchor).st_dev
                known = self.observed.get(path)
                expected_links = known[3][1] if known is not None else None
                scope = "resource-link-scope"
                while pending:
                    name = pending.pop()
                    if name in ("", "."):
                        continue
                    if name == "..":
                        require(len(folders) > 1, scope)
                        folders.pop()
                        logical = logical.parent
                        continue
                    parent = folders[-1]
                    entry = logical/name
                    if links:
                        require(self.included_link(entry, bool(pending), True), scope)
                    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                    if links and info.st_dev != device:
                        require(self.included_link(entry, bool(pending), False), scope)
                    if stat.S_ISLNK(info.st_mode):
                        require(len(links) < 40, scope)
                        text = os.readlink(name, dir_fd=parent)
                        record = (entry, text, info.st_mode, info.st_uid, info.st_gid)
                        if expected_links is not None:
                            require(len(links) < len(expected_links) and record == expected_links[len(links)],
                                    changed if previous else "resource-candidate-mismatch")
                        links.append(record)
                        versions.append((parent, name, stamp(info)))
                        if text.startswith("/"):
                            folders = [anchor]
                            logical = Path("/")
                        pending.extend(reversed(text.split("/")))
                        continue
                    logical = entry
                    if not pending:
                        break
                    require(stat.S_ISDIR(info.st_mode), "resource-type")
                    child = directory(parent, name)
                    require(os.path.samestat(info, os.fstat(child)), changed)
                    folders.append(child)
                else:
                    raise Refused("resource-type")
                if expected_links is not None:
                    require(len(links) == len(expected_links),
                            changed if previous else "resource-candidate-mismatch")
                require(stat.S_ISREG(info.st_mode), "resource-type")
                versions.append((parent, name, stamp(info)))
                identity = (tuple((s.st_dev, s.st_ino) for _, _, s in edges),
                            tuple(s for _, _, s in versions))
                metadata = (logical, tuple(links), info.st_mode, info.st_uid, info.st_gid)
                if previous is None:
                    h = hashlib.sha256()
                    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME,
                                 dir_fd=parent)
                    with os.fdopen(fd, "rb") as stream:
                        require(stamp(os.fstat(fd)) == stamp(info), changed)
                        left = info.st_size
                        while left:
                            budget()
                            chunk = stream.read(min(left, 1024*1024))
                            require(chunk, changed)
                            left -= len(chunk)
                            h.update(chunk)
                        require(stamp(os.fstat(fd)) == stamp(info), changed)
                    observed = h.hexdigest()
                else:
                    require(identity == previous[0] and metadata == previous[3], changed)
                    observed = previous[1]
                budget()
                for parent, name, before in reversed(versions):
                    require(stamp(os.stat(name, dir_fd=parent, follow_symlinks=False)) == before, changed)
                for parent, name, before in reversed(edges):
                    require(os.path.samestat(before, os.stat(name, dir_fd=parent,
                                                            follow_symlinks=False)), changed)
                return identity, observed, kind, metadata
        except FileNotFoundError:
            raise Refused("resource-missing") from None
        except (OSError, RuntimeError, KeyError):
            raise Refused("resource-unavailable") from None

    @staticmethod
    def candidate(actual, expected):
        require(actual == expected, "resource-candidate-mismatch")
        return True

    def locate(self, exc, path, kind, stage):
        # Index in distinct first-observation order, independent of private names.
        index = next((i for i, key in enumerate(self.observed) if key == path), len(self.observed))
        exc.locator = (stage, kind, index)

    def verify_resource(self, root, path, guard=None):
        previous = self.observed[path]
        kind = previous[2]
        try:
            copy = self.measure(root, path, kind, None, guard)
            self.candidate(copy[1:], previous[1:])
        except Refused as exc:
            self.locate(exc, path, kind, "candidate")
            raise
        self.resource(path, kind, guard)
        return True

    def verify_resources(self, root):
        self.check()
        for path in self.observed:
            self.verify_resource(root, path)
        return self.check()

    def derive(self, policy_raw, now):
        self.check()
        require(not self.started, "run-evidence-replayed")
        self.started = True
        review = self.review
        policy = selected.schedule.policy_module.parse(policy_raw)
        self.content = policy["content"]
        review.update(mode=self.mode, scheduled_date=now.date().isoformat())
        request = self.claimed_request if self.pilot else secrets.token_hex(16)
        review["request_id"] = request
        _gate(self.bundle, policy_raw, self.mode, now)
        plan = self.bundle["plan"]
        scope_base(self.bundle, request)
        if "generation_evidence" in plan:
            bindings = {b["id"]: b for b in self.bundle["selection"]["bindings"]}
            native = _sqlite_generation_coverage(
                plan, bindings, plan["generation_evidence"]["baseline"])
            refresh_baseline(plan["generation_evidence"], request, self.deadline, native)
            review["assembly_plan_sha256"] = digest(plan)
        self.check()
        return self.bundle


def scope_base(bundle, request):
    # Autonomous assembly moves the pair but retains its checkpoint. Never
    # reuse, remove or adopt another request's staging or private receipt.
    if "base_capture" in bundle["plan"]:
        root, firmware = (Path(bundle[k]) for k in ("base_root", "base_firmware"))
        parent = root.parent
        require(root == parent/"root" and firmware == parent/"firmware"
                and parent.name.startswith("base-once-") and ".." not in parent.parts
                and parent.is_absolute(), "owner-contract-invalid")
        scoped = parent.with_name(parent.name+"-"+request)
        bundle.update(base_root=str(scoped/"root"), base_firmware=str(scoped/"firmware"))


def verify_history(envelope, saved, pin, request):
    """Only request-derived fields may differ from the pinned template."""
    if "bundle" not in saved:
        # Only interrupted service restoration consumes this record. Recover
        # immutable fields from the pinned dispatch, never from a second copy.
        selected.inv.fields(saved, ("dispatch_sha256", "request_id", "mode", "scheduled_date",
                                    "changes", "review_sha256"))
        require(saved["dispatch_sha256"] == pin and saved["request_id"] == request
                and saved["mode"] in envelope["modes"], "run-evidence-replayed")
        bundle = copy.deepcopy(envelope["template"])
        scope_base(bundle, request)
        review = bundle["review"]
        review.update({key: saved[key] for key in ("mode", "scheduled_date", "request_id")})
        generation = bundle["plan"].get("generation_evidence")
        changes = saved["changes"]
        require(type(changes) is dict, "owner-contract-changed")
        if generation is not None:
            baseline = generation["baseline"]
            baseline["generation"] = request
            rows = baseline["resources"]
            for index, value in changes.items():
                require(index.isdecimal() and str(int(index)) == index and int(index) < len(rows),
                        "owner-contract-changed")
                rows[int(index)]["expected"] = value
            spec = {key: baseline[key] for key in ("schema_version","source_node","scope","generation")}
            spec["resources"] = [{k:v for k,v in row.items() if k != "expected"} for row in rows]
            audit = coordinator.assembly.generation.audit
            baseline["spec_sha256"] = audit.digest(spec)
            generation["baseline_sha256"] = audit.digest(baseline)
            review["assembly_plan_sha256"] = digest(bundle["plan"])
        else:
            require(not changes, "owner-contract-changed")
        require(digest(review) == saved["review_sha256"], "owner-contract-changed")
        return bundle
    # Historical full reviews must remain usable for interrupted runs.
    selected.inv.fields(saved, ("dispatch_sha256", "authority_sha256", "bundle"))
    selected._sha(saved["authority_sha256"])
    bundle = saved["bundle"]
    expected = copy.deepcopy(envelope["template"])
    review = bundle["review"]
    require(saved["dispatch_sha256"] == pin and review["request_id"] == request
            and review["mode"] in envelope["modes"], "run-evidence-replayed")
    scope_base(expected, request)
    expected["review"].update({key: review[key] for key in ("mode", "scheduled_date", "request_id")})
    if "generation_evidence" in expected["plan"]:
        old = expected["plan"]["generation_evidence"]
        current = bundle["plan"]["generation_evidence"]
        old["baseline"]["generation"] = request
        old["baseline"]["spec_sha256"] = current["baseline"]["spec_sha256"]
        for resource, actual in zip(old["baseline"]["resources"], current["baseline"]["resources"]):
            resource["expected"] = actual["expected"]
        old["baseline_sha256"] = current["baseline_sha256"]
        expected["review"]["assembly_plan_sha256"] = digest(expected["plan"])
    require(digest(bundle) == digest(expected), "owner-contract-changed")
    return bundle


class SQLiteBaselineRefused(Refused):
    def __init__(self, index, reason):
        super().__init__("baseline-unavailable")
        self.index = index
        self.reason = reason


def _live_sqlite(audit, tree, path, limit):
    """Observe committed pages only. This receipt never replaces restore evidence."""
    source = tree.root / path
    with tree.parent(path) as (parent, name, dev):
        def identity():
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if (not stat.S_ISREG(info.st_mode) or info.st_dev != dev
                    or not 0 < info.st_size <= audit.MAX_READ):
                raise audit.SQLiteUnknown("sqlite-source-unavailable")
            size = info.st_size
            for suffix in ("-wal", "-shm", "-journal"):
                try:
                    side = os.stat(name + suffix, dir_fd=parent, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(side.st_mode) or side.st_dev != dev:
                    raise audit.SQLiteUnknown("sqlite-source-unavailable")
                size += side.st_size
            return info, size

        before, size = identity()
        if source.resolve(strict=True) != source or not os.path.samestat(before, source.lstat()):
            raise audit.SQLiteUnknown("sqlite-source-changed")
        if size > audit.MAX_READ:
            raise audit.SQLiteUnknown("sqlite-source-unavailable")
        with audit._sqlite_directory(size) as directory:
            audit._sqlite_time(limit)
            try:
                receipt = selected.supervisor.sqlite_capture.snapshot(
                    source, directory / "snapshot.db",
                    timeout=min(30, limit - time.monotonic()))
            except (sqlite3.Error, ValueError, OSError):
                audit._sqlite_time(limit)
                raise audit.SQLiteUnknown("sqlite-check-unavailable") from None
            audit._sqlite_time(limit)
            after, _ = identity()
            with tree.parent(path) as (current, leaf, _):
                named = os.stat(leaf, dir_fd=current, follow_symlinks=False)
            # WAL checkpoints may change size and timestamps, never identity or access.
            if any(audit.stamp(info)[:5] != audit.stamp(before)[:5] for info in (after, named)):
                raise audit.SQLiteUnknown("sqlite-source-changed")
            if (receipt["status"] != "sqlite-snapshot-verified"
                    or not 0 < receipt["bytes"] <= audit.MAX_READ):
                raise audit.SQLiteUnknown("sqlite-check-unavailable")
            return {"integrity": "ok", "content_sha256": receipt["sha256"]}


def refresh_baseline(evidence, request, deadline, native=frozenset()):
    audit = coordinator.assembly.generation.audit
    old = audit.validate_baseline(evidence["baseline"])
    spec = {k: old[k] for k in ("schema_version", "source_node", "scope")}
    spec.update(generation=request, resources=[
        {k: v for k, v in row.items() if k != "expected"} for row in old["resources"]])
    # The authenticated v21 baseline distinguishes preflight observations
    # from outstanding capture, restore and live-manager evidence. Do not
    # probe live WALs, Git worktrees or future manager state for the latter.
    tree = audit.Tree(Path("/"), Path("/boot/firmware"))
    limit = min(deadline, time.monotonic()+60)
    pending = {"sqlite", "git-head", "owner-evidence", "unit", "timer"}
    rows = []
    for index, row in enumerate(old["resources"]):
        if row["kind"] == "sqlite" and time.monotonic() >= limit:
            raise SQLiteBaselineRefused(index, "sqlite-deadline")
        require(time.monotonic() < limit, "baseline-unavailable")
        if row["expected"] is None and row["kind"] in pending:
            rows.append(dict(row))
            continue
        try:
            if row["kind"] == "owner-evidence":
                value = {"proof": row["selector"]["proof"]}
            else:
                path = row["selector"].get("path")
                if (row["kind"] == "sqlite" and row["stage"] == "offline"
                        and (row["owner"], path) in native
                        and any(tree.exists(path+s) for s in ("-wal", "-shm", "-journal"))):
                    value = _live_sqlite(audit, tree, path, limit)
                else:
                    value = audit.observe(tree, row, limit, live=True)
        except audit.SQLiteUnknown as exc:
            raise SQLiteBaselineRefused(index, str(exc)) from None
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            if row["kind"] == "sqlite":
                raise SQLiteBaselineRefused(index, "sqlite-source-unavailable") from None
            raise Refused("baseline-unavailable") from None
        if row["kind"] == "sqlite":
            if time.monotonic() >= limit:
                raise SQLiteBaselineRefused(index, "sqlite-deadline")
            result = value.get("integrity") if type(value) is dict else None
            if result == "failed":
                raise SQLiteBaselineRefused(index, "sqlite-integrity-failed")
            if result != "ok":
                raise SQLiteBaselineRefused(index, "sqlite-check-unavailable")
        require(type(value) is dict and value.get("integrity") != "failed"
                and time.monotonic() < limit, "baseline-unavailable")
        if row["kind"] in ("unit", "timer"):
            require(value["LoadState"] == "loaded" and value["ActiveState"] != "failed",
                    "baseline-unavailable")
        rows.append({**row, "expected": value})
    fresh = audit.validate_baseline({**spec, "resources": rows, "spec_sha256": audit.digest(spec),
                                     "source_identity": old["source_identity"]})
    evidence.update(baseline=fresh, baseline_sha256=audit.digest(fresh))


FLEET_ROOT = Path("/etc/gway-box/fleet")
SYSTEM_ROOT = Path("/")
FLEET_TOOLS = ("recovery_providers", "recovery_discovery", "recovery-fleet")


def _fleet_tools(pins):
    """Load only independently pinned fixed-name sources, never profile code."""
    selected.inv.fields(pins, FLEET_TOOLS)
    paths = {key: Path(__file__).with_name(key+".py") for key in FLEET_TOOLS}
    sources = {key: _read(path, uid=0, private=False) for key,path in paths.items()}
    require(all(hashlib.sha256(data).hexdigest() == pins[key] for key,data in sources.items()),
            "owner-contract-changed")

    def module(key, **deps):
        result = ModuleType(key)
        result.__file__ = str(paths[key])
        result.__dict__.update(deps)
        exec(compile(sources[key], result.__file__, "exec", dont_inherit=True), result.__dict__)
        return result

    discovery = module("recovery_discovery", contract=module("recovery_providers"))
    return module("recovery-fleet", discovery=discovery, media=coordinator.card.media)


@contextmanager
def _node_scope(document):
    template = document["template"] if document.get("schema_version")==3 else document
    if "fleet" not in template:
        yield
        return
    binding = template["fleet"]
    selected.inv.fields(binding, ("profile_sha256","inventory_sha256","root_partuuid",
                                  "protected_mounts","tools","exclusions"))
    with coordinator.card.media.profile_scope(template["review"]["box_id"],
            binding["root_partuuid"], binding["protected_mounts"]):
        yield


def _check_profile(bundle, policy_raw, mode):
    binding = bundle["fleet"]
    manifest = bundle["plan"]["generation_evidence"]["runtime_manifest"]
    require(all(manifest.get("scripts/"+key+".py")==binding["tools"].get(key)
                for key in FLEET_TOOLS), "owner-contract-changed")
    fleet = _fleet_tools(binding["tools"])
    require(binding["root_partuuid"]==bundle["plan"]["generation_evidence"]["baseline"]
            ["source_identity"]["root_partuuid"], "owner-contract-changed")
    raw = _read(FLEET_ROOT/"profile.json", uid=0, private=True)
    require(hashlib.sha256(raw).hexdigest()==binding["profile_sha256"], "owner-contract-changed")
    profile = _parse(raw)
    require(profile.get("direct")==dict(scope="root-and-firmware",paths=binding["exclusions"],
                base_capture_sha256=digest(bundle["plan"]["base_capture"])), "owner-contract-changed")
    require(all(binding[k]==profile[k] for k in ("root_partuuid","protected_mounts","inventory_sha256"))
            and profile["enrollment"]==bundle["enrollment"]
            and profile["machine_sha256"]==bundle["custody"]["machine_id_sha256"],
            "owner-contract-changed")
    with ExitStack() as stack:
        def directory(path):
            fd = os.open(path, fleet.discovery.DIRECTORY)
            stack.callback(os.close, fd)
            return fd
        plan = fleet.profile_plan(directory(FLEET_ROOT),directory(SYSTEM_ROOT),
                                  binding["profile_sha256"],mode,None)
    choices = FLEET_ROOT.parent/fleet.NODE_PROFILE
    if "node_profile_sha256" in profile or os.path.lexists(choices):
        fleet.verify_choices(_read(choices,uid=0,private=True),plan,profile)
    fleet.bind_selection(plan,bundle["inventory"],bundle["dependencies"],
                         order_groups=selected.selection_module.contract.order_groups)
    review = bundle["review"]
    require(plan["purpose"]=="operational-recovery" and plan["box_id"]==review["box_id"]
            and plan["stage"]=={"approved_sha256":review["approval_sha256"],
                                "policy_sha256":review["policy_sha256"]}
            and all(bundle["provider_components"]["group-"+name]==row["package_sha256"]
                    for name,row in plan["pins"].items()), "owner-contract-changed")
    excluded = binding["exclusions"]
    policy = selected.schedule.policy_module.parse(policy_raw)
    paths = {str(p) for p in selected.reviewed_exclusions(policy)}
    require(type(excluded) is dict and set(excluded)==set(plan["exclusions"])
            and len(paths)==len(excluded) and set(excluded.values())==paths,
            "owner-contract-changed")


def _verify_profile_copy(root, binding):
    for key in ("profile", "inventory"):
        raw = coordinator.card._boot_file(root, "etc/gway-box/fleet/"+key+".json", LIMIT)
        require(hashlib.sha256(raw).hexdigest()==binding[key+"_sha256"], "owner-contract-changed")
        if key=="profile" and "node_profile_sha256" in (doc := _parse(raw)):
            choices = coordinator.card._boot_file(root, "etc/gway-box/node-profile.json", LIMIT)
            require(hashlib.sha256(choices).hexdigest()==doc["node_profile_sha256"], "node-profile-changed")


def _installed_inputs(pin,mode):
    if os.getresuid()!=(0,0,0) or not sys.flags.isolated:
        raise Deferred("existing isolated root authority required")
    requested = mode
    selected._sha(pin)
    raw=_read(DISPATCH,uid=0,private=True)
    if hashlib.sha256(raw).hexdigest()!=pin:
        raise Deferred("explicit owner-approved dispatch pin differs")
    document=_parse(raw)
    bundle=document
    if document.get("schema_version")==3:
        bundle=validate_recurring(document)
        if mode is not None and mode not in document["modes"]:
            raise Refused("run-authority-invalid")
        mode=None  # Validate the immutable original first, then each derived run.
    policy_raw=_read(POLICY,uid=0,private=True)
    provider_raw=_read(PROVIDER,uid=0,private=False)
    with _node_scope(document):
        if socket.gethostname().split(".",1)[0]!=coordinator.card.media.local_node():
            raise Deferred("installed recovery node differs")
        _validate(bundle,policy_raw,provider_raw,bundle["review"]["mode"] if mode is None else mode)
        if requested is not None:
            if "fleet" in bundle:
                _check_profile(bundle,policy_raw,requested)
            elif (os.path.lexists(FLEET_ROOT/"profile.json")
                  or os.path.lexists(FLEET_ROOT.parent/"node-profile.json")):
                raise Deferred("profile-bound dispatch required")
    if bundle["schema_version"]==2:
        # Timer planning and initial admission verify component availability
        # without importing anything. Reverify at the actual provider load.
        _component_bytes(bundle)
    return document,policy_raw,provider_raw


def _history(request):
    if not selected.REQUEST.fullmatch(request):
        raise Deferred("invalid request")
    return OPPORTUNITIES/("review-"+request+".json")


def _restoration_record(pin, bundle, template):
    review = bundle["review"]
    changes = {}
    if "generation_evidence" in bundle["plan"]:
        old = template["plan"]["generation_evidence"]["baseline"]["resources"]
        rows = bundle["plan"]["generation_evidence"]["baseline"]["resources"]
        changes = {str(i): row["expected"] for i,row in enumerate(rows)
                   if row["expected"] != old[i]["expected"]}
    return dict(dispatch_sha256=pin, request_id=review["request_id"], mode=review["mode"],
                scheduled_date=review["scheduled_date"], changes=changes, review_sha256=digest(review))


def _remember(pin, bundle, template):
    path=_history(bundle["review"]["request_id"])
    raw=selected.supervisor.canonical_json(_restoration_record(pin, bundle, template))
    if len(raw)>LIMIT or path.parent.resolve(strict=True)!=path.parent:
        raise Deferred("attempt evidence unavailable")
    info=path.parent.lstat()
    if info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o700:
        raise Deferred("private opportunity directory required")
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    except FileExistsError:
        raise Refused("run-evidence-replayed") from None
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    selected.supervisor.tree.sync_dir(path.parent)
    if _read(path,uid=0,private=True)!=raw:
        raise Deferred("attempt evidence changed")


def run(pin,mode,resume_from=None):
    if resume_from is not None and not selected.REQUEST.fullmatch(resume_from):
        raise Deferred("exact interrupted request required")
    bundle,policy_raw,provider_raw=_installed_inputs(pin,mode)
    with _node_scope(bundle):
        return _run_bound(bundle,policy_raw,provider_raw,pin,mode,resume_from)


def _run_bound(bundle,policy_raw,provider_raw,pin,mode,resume_from=None,*,pilot=None):
    if bundle["schema_version"]==3:
        attempt=pilot if pilot is not None else Attempt(bundle,pin,mode)
        try:
            if pilot is not None:
                _pilot_claim(attempt, secrets.token_hex(16))
            current=attempt.derive(policy_raw,datetime.now(timezone.utc))

            def execute(**options):
                attempt.check()
                _remember(pin,current,bundle["template"])
                attempt.check()
                if pilot is not None:
                    options["owner_target_check"] = _pilot_target
                return coordinator.execute_recovery(**options, **({"resume_from":resume_from} if resume_from is not None else {}))

            result = _dispatch(current,policy_raw,provider_raw,pin,mode,now=datetime.now(timezone.utc),
                             slot_directory=OPPORTUNITIES,loader=partial(_provider,attempt=attempt),
                             execute=execute,legacy_check=lambda: attempt.check() and systemd.verify_legacy_inactive())
            if pilot is not None:
                require(result.get("request_id") == attempt.claimed_request, "run-authority-changed")
            return result
        except Exception as exc:
            if pilot is not None and hasattr(attempt, "claimed_request"):
                selected.supervisor.write_receipt(PILOT_STATE, "terminal.json",
                    dict(status="not-confirmed", request_id=attempt.claimed_request,
                         reason=public_reason(exc), restore_verified=False))
            raise
        finally:
            attempt.closed=True
    return _dispatch(bundle,policy_raw,provider_raw,pin,mode,now=datetime.now(timezone.utc),
                     slot_directory=OPPORTUNITIES,loader=_provider,execute=partial(coordinator.execute_recovery,resume_from=resume_from) if resume_from else coordinator.execute_recovery,
                     legacy_check=systemd.verify_legacy_inactive)


def _reconcile(bundle,policy_raw,provider_raw,dispatch_sha256,name,*,loader,package_scope):
    """Recover just one already-attributed system group; no backup continuation."""
    review=bundle["review"]
    bindings=_validate(bundle,policy_raw,provider_raw,review["mode"])
    selected._sha(dispatch_sha256)
    request=review["request_id"]
    if not selected.REQUEST.fullmatch(request) or name not in bundle["system_reviews"]:
        raise Deferred("exact interrupted recovery group required")
    sv=selected.supervisor
    state=sv.private_directory(bundle["state"])
    workspace=sv.private_directory(bundle["workspace"])
    if sv.overlaps(state,workspace):
        raise Deferred("restoration paths overlap")
    attempt_dir=sv.private_directory(workspace/("attempt-"+request))
    stage=sv.private_directory(attempt_dir/"stage")
    directory=sv.private_directory(stage/name)
    row=bundle["system_reviews"][name]
    expected=coordinator.restoration_binding(review,dispatch_sha256)
    stage_expected=selected.stage_attempt(bundle["inventory"],bundle["dependencies"],
                  {k:review[k] for k in ("request_id","policy_sha256","selection_sha256","approval_sha256")})
    attempt=sv.digest(sv.canonical_json(stage_expected))
    ledger=coordinator.journal.Journal(state)
    paths=(state,workspace,attempt_dir,stage,directory)
    identities={p:(p.lstat().st_dev,p.lstat().st_ino) for p in paths}

    def binding_check():
        for path,identity in identities.items():
            info=sv.private_directory(path).lstat()
            if (info.st_dev,info.st_ino)!=identity:
                raise Deferred("interrupted restoration directory binding changed")
        ledger.require_active_maintenance(request)
        for parent,filename,value in ((attempt_dir,"restoration-binding.json",expected),
                                      (stage,"attempt.json",stage_expected)):
            if sv.private_directory(parent)!=parent or _read(parent/filename,uid=os.geteuid(),private=True)!=sv.canonical_json(value):
                raise Deferred("interrupted restoration binding differs")
        if sv.private_directory(directory)!=directory:
            raise Deferred("interrupted group path changed")
        return True

    binding_check()
    # Verify exact journal before provider construction and again inside
    # reconciliation under the fresh held owner boundary.
    r=row["review"]
    q=systemd.quiescence
    order,plan_digest,batches=q.reviewed_batches(r["plan"],r["unit_sha256"],r["drain_only"],
                                                 r["effect_groups"],row["sha256"])
    q.read_record(q.journal_path(directory,attempt),attempt,order,plan_digest,r["drain_only"],batches)
    authority=_make_authority(bundle,bindings,loader(provider_raw))
    deadline=time.monotonic()+coordinator.RESTORATION_SECONDS
    pins=_restore_pins(bundle,dispatch_sha256,name,attempt)
    with package_scope() as packages:
        with authority["reconciliation_scope_factory"](MappingProxyType(pins),directory,deadline) as scope:
            def owner():
                coordinator._proof(packages,{},("root_package_lock_held",))
                return binding_check()
            proof=RestoreProof(pins,owner,scope.recheck,deadline,FRESH_FLAGS)
            proof.recheck()
            adapter=_restore_adapter(row,proof,deadline)
            record=q.reconcile(directory,attempt=attempt,plan=r["plan"],allowed=r["unit_sha256"],
                      adapter=adapter,proof=proof,drain_only=r["drain_only"],effect_groups=r["effect_groups"])
            proof.recheck()
    return {"status":"services-reconciled","request_id":request,"group":name,
            "journal_sha256":digest(record),"backup_resumed":False,"admitted":False,
            "reservation_released":False,"production_last_good":False}


def resume_closed(pin, request):
    """Finish publication only. No provider, media, lease or opportunity replay."""
    bundle, _, _ = _installed_inputs(pin, None)
    with _node_scope(bundle):
        return _resume_bound(bundle,pin,request)


def _resume_bound(bundle,pin,request):
    if bundle["schema_version"] == 3:
        saved = _parse(_read(_history(request),uid=0,private=True))
        bundle = verify_history(bundle,saved,pin,request)
    review = bundle["review"]
    require(selected.REQUEST.fullmatch(request) and request == review["request_id"]
            and review.get("disposable_target") is True and "base_capture" in bundle["plan"],
            "owner-contract-invalid")
    sv = coordinator.supervisor
    attempt = sv.private_directory(sv.private_directory(bundle["workspace"])/("attempt-"+request))
    ledger = coordinator.journal.Journal(sv.private_directory(bundle["state"]))
    with coordinator.transfer_lock(ledger.directory):
        return _resume_publication(bundle, pin, request, review, attempt, ledger)


def _resume_publication(bundle, pin, request, review, attempt, ledger):
    generation, *_ = coordinator.assembly.validate_plan(bundle["plan"],
        enrollment=bundle["enrollment"], request_id=request)
    final = attempt/"copy-status.json"
    candidates = list(attempt.glob("closed-*.json"))
    if os.path.lexists(final):
        candidates.append(final)
    require(len(candidates)==1, "owner-contract-invalid")
    path = candidates[0]
    outcome = _parse(coordinator.card._boot_file(attempt,path.name))
    selected._sha(outcome["marker_sha256"])
    expected = dict(schema_version=2,request_id=request,review_sha256=digest(review),
        status="copy-completed-pending-boot",copy_complete=True,flushed=True,unmounted=True,
        boot_reference_verified=True,boot_tested=False,restore_verified=False,
        exhaustive_verified=False,offline_fs_check_verified=False,production_last_good=False,
        enrollment_sha256=review["enrollment_sha256"],candidate_identity=generation["candidate_identity"],
        marker_sha256=outcome["marker_sha256"])
    expected.update(coordinator.card.recovery_limits(bundle.get("selection", {})))
    if "closure_sha256" in outcome:
        selected._sha(outcome["closure_sha256"])
        expected["closure_sha256"] = outcome["closure_sha256"]
    require(digest(outcome)==digest(expected) and
            path.name in ("copy-status.json","closed-"+digest(expected)+".json"),"owner-contract-invalid")
    require(coordinator.card._boot_file(attempt,path.name) ==
            coordinator.supervisor.canonical_json(expected), "owner-contract-invalid")
    with ledger.transaction(read_only=True) as db:
        row = db.execute("SELECT kind,state FROM requests WHERE request_id=?", (request,)).fetchone()
    if row == ("maintenance","active"):
        # A durably prepared, unpublished inode is the only eligible case.
        # Revalidate the original private cursor, PID, boot and exact lease.
        require(path != final and "closure_sha256" in expected, "owner-contract-invalid")
        contract = coordinator.transfer_contract(pin,review,bundle["plan"],generation)
        cursor = coordinator.Transfer(ledger.directory,request,None,contract)
        require(cursor.previous["phase"] == "flush" and
                digest(cursor.previous) == expected["closure_sha256"], "owner-contract-invalid")
        coordinator.supervisor.tree.sync_dir(attempt)
        with ledger.transaction() as db:
            cursor._check_rows(db)
            changed = db.execute("UPDATE requests SET state='completed',finished_ns=?,token_digest=NULL "
                                 "WHERE request_id=? AND kind='maintenance' AND state='active'",
                                 (time.time_ns(),request))
            require(changed.rowcount == 1, "owner-contract-invalid")
        cursor.remove()
    else:
        require(row == ("maintenance","completed"), "owner-contract-invalid")
    return coordinator.publish_closed(attempt,expected)


def reconcile(pin,name,request=None):
    bundle,policy_raw,provider_raw=_installed_inputs(pin,None)
    if bundle["schema_version"]==3:
        if not request:
            raise Deferred("exact interrupted request required")
        saved=_parse(_read(_history(request),uid=0,private=True))
        bundle=verify_history(bundle,saved,pin,request)
    elif request is not None:
        raise Deferred("unexpected request")
    with _node_scope(bundle):
        return _reconcile(bundle,policy_raw,provider_raw,pin,name,
                          loader=_provider,package_scope=coordinator.system.hold_debian_packages)


# Explicit public vocabulary. Runtime exception messages and paths are private.
_BASE_FAILURES = frozenset({
    "archive temporary directory is not a directory",
    "unknown prior archive artifact",
    "archive source plan outside archive",
    "invalid Codex runtime roots",
    "invalid durable selection inside Codex home",
    "Codex runtime overlaps a typed capture resource",
    "Codex runtime root is not a canonical directory",
    "archive special object inventory exceeded",
    "archive special parent changed",
    "archive fifo changed",
    "archive special object changed",
    "CPU activity counter reset",
    "base SQLite inventory changed during copy",
    "base SQLite inventory did not stabilize",
    "base allocation below reviewed bound",
    "base capture custody unavailable",
    "base capture deadline exceeded",
    "base checkpoint binding unavailable",
    "base checkpoint changed",
    "base checkpoint does not belong to approved plan",
    "base checkpoint exists without its pair",
    "base checkpoint is not private",
    "base copy failed",
    "base pair identity changed",
    "base source did not stabilize within reviewed retry bound",
    "base source identity changed",
    "required base source disappeared",
    "base discovery churn limit exceeded",
    "base verification failed",
    "partial base custody unavailable",
    "unverified base result",
    "base verification output bound exceeded",
    "block activity counter reset",
    "candidate package file-list differs",
    "candidate package file-list inventory differs",
    "candidate package status differs",
    "canonical source filesystem required",
    "exact base capture policy required",
    "generated base exceeds reviewed capacity",
    "generation evidence unavailable",
    "invalid autonomous base capacity or retry bound",
    "invalid base capture path",
    "invalid base capture resource list",
    "invalid base mountpoint",
    "invalid package ownership record",
    "kernel activity clock did not advance",
    "kernel activity counter outside bound",
    "kernel activity sample interval unavailable",
    "kernel activity sample too short",
    "kernel activity snapshot too slow",
    "memory activity counter reset",
    "mutable base set changed",
    "native SQLite restored integrity failed",
    "native SQLite restored sidecar remains",
    "native SQLite shadow exceeds RAM bound",
    "native SQLite source changed during capture",
    "native SQLite source integrity failed",
    "native SQLite source set changed",
    "native base SQLite count exceeds reviewed bound",
    "overlapping typed base capture resources",
    "package ownership closure deadline exceeded",
    "package ownership closure unavailable",
    "package ownership manifest changed",
    "package ownership manifest unavailable",
    "partial base exceeds capacity",
    "private base accounting entry bound exceeded",
    "private base accounting unavailable",
    "private base checkpoint parent required",
    "private base contains unsupported object",
    "nonempty direct mount",
    "resume capacity exceeded", "source directory changed", "transfer directory changed",
    "separate transfer volume required", "mount changed during transfer",
    "private base pair required",
    "private partial base exceeds reviewed capacity",
    "private staging binding changed",
    "private staging filesystem unavailable",
    "private typed destination changed",
    "retained symlink depends on an excluded disposition",
    "reviewed base content differs",
    "reviewed disposition intersects package ownership",
    "reviewed run window ended",
    "reviewed swap file differs",
    "runtime IPC became durable file",
    "runtime IPC parent changed",
    "selected SQLite database is not omitted by reviewed base mapping",
    "selected staging budget not held",
    "source firmware root reference differs",
    "source fstab identity differs",
    "source fstab mount references missing",
    "staging budget not held",
    "staging generation projection unavailable",
    "typed base copy verification failed",
    "typed base destination unavailable",
    "typed base file is not independent and regular",
    "typed base resource overlaps reviewed exclusion/overlay",
    "ambiguous archive boot command",
    "archive boot command unavailable",
    "archive command changed",
    "archive publication changed",
    "archive requires a fresh direct target",
    "archive target already defined",
    "archive unit changed",
    "unsafe archive publication",
    "typed base source changed",
    "typed base source changed during capture",
    "unclassified special object in base capture",
    "unsafe base overlay",
    "unsafe boot reference file",
    "unsafe existing base pair",
    "unsafe private typed destination",
    "unsupported base capture strategy",
})


def _failure_kind(exc):
    if isinstance(exc, subprocess.CalledProcessError):
        code = exc.returncode
        return "process-exit-"+str(code) if type(code) is int and -127 <= code <= 255 else "process-error"
    if isinstance(exc, (subprocess.TimeoutExpired, TimeoutError)):
        return "timeout"
    if isinstance(exc, OSError):
        code = exc.errno
        return "os-errno-"+str(code) if type(code) is int and 0 < code <= 4095 else "os-error"
    if isinstance(exc, sqlite3.Error):
        code = getattr(exc, "sqlite_errorcode", None)
        return "sqlite-code-"+str(code) if type(code) is int and 0 <= code <= 65535 else "sqlite-error"
    if isinstance(exc, MemoryError):
        return "memory-exhausted"
    return {ValueError:"invalid-value", TypeError:"type-error", KeyError:"missing-key",
            AssertionError:"assertion", RuntimeError:"runtime-error", NameError:"name-error",
            AttributeError:"attribute-error", IndexError:"index-error",
            NotImplementedError:"not-implemented"}.get(type(exc), "unexpected-exception")


def _failure_operation(exc):
    base = coordinator.assembly.base_capture
    operation = "dispatch"
    line = None
    trace = exc.__traceback__
    while trace:
        frame = trace.tb_frame
        name = frame.f_code.co_name
        if frame.f_globals is vars(base) and name in {
                "path", "validate", "exact_pattern", "verify_ipc", "_check", "_rsync",
                "pause", "_stamp", "_copy_file", "_sqlite", "_independent_databases", "family", "_rewrite_boot",
                "verify_source_closure", "verify_package_closure", "_package_closure",
                "read", "_checkpoint", "partial_allocation", "_make_pair", "_remove_partial_file",
                "selected_databases", "capture_filters", "build", "sqlite_header", "verify_link",
                "scan_specials", "confirm_missing", "open_chain", "copy", "prepare_archive_source"}:
            operation = name.lstrip("_").replace("_", "-")
            line = trace.tb_lineno
        elif frame.f_globals is vars(coordinator) and name in {
                "_transaction", "_proof", "_offline", "_paced_sample", "measure", "authority",
                "check", "stable_evidence", "verify_source_and_media", "base_guard", "copy_guard"}:
            operation = name.lstrip("_").replace("_", "-")
            line = trace.tb_lineno
        trace = trace.tb_next
    return operation if line is None else operation + "-line-" + str(line)


def target_may_have_changed(exc):
    trace=exc.__traceback__
    while trace:
        frame=trace.tb_frame
        if frame.f_code is coordinator._transaction.__code__:
            return frame.f_locals.get("target_may_have_changed") is True
        trace=trace.tb_next
    return False


def public_reason(exc):
    """Only disclose fixed phase and reason tokens, never exception text."""
    reason = ("installed-recovery-sqlite-schema-engine-incompatible"
              if getattr(exc, "sqlite_schema_incompatible", False) else _reason(exc))
    stage = getattr(exc, "sqlite_stage", None)
    if stage in ("shadow-open", "shadow-recovery", "shadow-integrity", "destination-open", "backup",
                 "destination-integrity", "close"):
        reason += "-sqlite-stage-" + stage
    trace = exc.__traceback__
    while trace:
        frame = trace.tb_frame
        if frame.f_code in (coordinator._locked_execute.__code__, _archive_execute.__code__):
            phase = frame.f_locals.get("failure_phase")
            if type(phase) is str and phase in ("admission", "base", "prepare", "assemble", "offline", "copy", "check", "recheck", "capture", "database",
                                                "classify", "firmware", "metadata", "git", "boot", "flush", "unmount"):
                waits = getattr(frame.f_locals.get("episode"), "pacing_waits", 0)
                suffix = "-waits-"+str(waits) if type(waits) is int and 0 <= waits <= 999999 else ""
                return reason + "-phase-" + phase + suffix
        trace = trace.tb_next
    return reason


def _reason(exc):
    # Only fixed codes and bounded numeric locators cross the private
    # provider boundary. Never emit the selector or ID.
    base = coordinator.assembly.base_capture
    if type(exc) is base.UnsupportedArchiveSpecials:
        counts = exc.counts
        return ("installed-recovery-base-unsupported-device-" + str(counts["device"]) +
                "-linked-fifo-" + str(counts["linked-fifo"]) + "-socket-" + str(counts["socket"]) +
                "-fifo-" + str(counts["fifo"]) + "-runtime-fifo-" + str(counts["runtime-fifo"]))
    bridge = coordinator.bridge
    if (type(exc) is bridge.OwnerFailure and len(exc.args) == 2
            and all(type(value) is str for value in exc.args)
            and exc.args[0] in bridge.owner.PHASES and exc.args[1] in bridge.owner.REASONS):
        return "installed-recovery-"+bridge.owner.GROUP+"-"+"-".join(exc.args)
    if type(exc) is SQLiteBaselineRefused:
        audit = coordinator.assembly.generation.audit
        if (type(exc.index) is int and 0 <= exc.index < audit.MAX_RESOURCES
                and type(exc.reason) is str
                and (exc.reason in audit.SQLITE_REASONS or exc.reason == "sqlite-integrity-failed")):
            return f"installed-recovery-{exc.reason}-resource-{exc.index}"
    if isinstance(exc, Refused) and len(exc.args)==1 and type(exc.args[0]) is str:
        if exc.args[0] in REASONS:
            code = "installed-recovery-"+exc.args[0]
            locator = getattr(exc, "locator", None)
            if (type(locator) is tuple and len(locator) == 3 and exc.args[0].startswith("resource-")
                    and type(locator[0]) is str and locator[0] in ("source", "candidate")
                    and type(locator[1]) is str and locator[1] in ("service", "configuration", "executable")
                    and type(locator[2]) is int and 0 <= locator[2] < 100000):
                return code+"-%s-%s-%d" % locator
            return code
    if isinstance(exc,coordinator.journal.Busy):
        return "installed-recovery-reservation-busy"
    if type(exc) is coordinator.system.PagingDeferred:
        names = ("pgmajfault", "pgscan-direct", "pswpin", "pswpout")
        flags = exc.counters
        if (type(flags) is tuple and len(flags) == len(names)
                and all(type(v) is bool for v in flags) and any(flags)):
            return "installed-recovery-paging-" + "-".join(
                name for name, exceeded in zip(names, flags) if exceeded)
    if isinstance(exc, coordinator.system.AggregateCPUDeferred):
        return "installed-recovery-aggregate-cpu-pressure"
    if isinstance(exc, (Deferred, ValueError, coordinator.system.Deferred, selected.Deferred)) and len(exc.args)==1 and type(exc.args[0]) is str:
        codes={"swap reads exceed reviewed bound":"swap-read-pressure",
               "memory paging activity exceeds reviewed bound":"paging-pressure",
               "block activity exceeds reviewed bound":"block-pressure",
               "instantaneous activity exceeds reviewed bound":"instantaneous-pressure",
               "CPU I/O wait exceeds reviewed bound":"cpu-io-pressure",
               "kernel activity topology changed":"activity-topology-changed",
               "kernel activity snapshot too slow":"activity-sample-timeout",
               "offline filesystem check not clean":"filesystem-check-failed",
               "offline device binding changed":"device-binding-changed",
               "live recovery authority unavailable":"authority-unavailable",
               "unclassified base socket":"base-unclassified-socket",
               "unclassified base fifo":"base-unclassified-fifo",
               "unclassified base device":"base-unclassified-device",
               "runtime IPC became durable file":"ipc-type-changed",
               "runtime IPC parent changed":"ipc-parent-changed",
               "autonomous base and selected staging capacity unavailable":"base-capacity",
               "no unique enrolled card":"wrong-target",
               "package manager busy":"package-lock-busy",
               "package locks no longer held":"package-lock-lost",
               "resource pressure exceeds reviewed bound":"resource-pressure",
               "available memory below reviewed bound":"resource-pressure",
               "measured staging capacity below reviewed bound":"staging-capacity",
               "private resource review incomplete":"owner-contract-invalid",
               "private resource review mismatch":"owner-contract-invalid",
               "private group review incomplete":"owner-contract-invalid",
               "private group review mismatch":"owner-contract-invalid",
               "incompatible recovery policy":"owner-policy-revoked",
               "enrolled card or protected binding changed":"wrong-target",
               "enrolled card mounted, in use or read-only":"target-busy",
               "explicit owner-approved dispatch pin differs":"policy-mismatch",
               "installed dispatch provenance differs":"policy-mismatch",
               "reviewed owner component content differs":"adapter-mismatch",
               "outside exact authorized dispatch window":"outside-window",
               "legacy backup exclusion unavailable":"legacy-backup-active",
               "complete installed resource contracts missing":"owner-contract-invalid"}
        if exc.args[0] in codes:
            return "installed-recovery-"+codes[exc.args[0]]
    # Classify failures from the pinned legacy and migrated site without
    # exposing exception text, paths, source lines or local variables.
    base = coordinator.assembly.base_capture
    if type(exc) is base.TransferFailure:
        code = exc.status
        action = "verify" if exc.verifying is True else "copy"
        status = str(code) if type(code) is int and -127 <= code <= 255 else "unknown"
        return "installed-recovery-rsync-"+action+"-exit-"+status
    if (isinstance(exc, ValueError) and len(exc.args) == 1 and type(exc.args[0]) is str
            and exc.args[0] in _BASE_FAILURES):
        reason = "installed-recovery-"+exc.args[0].lower().replace("/", "-").replace(" ", "-")
        timing = getattr(exc, "source_plan_timing", None)
        if (type(exc) is base.Deferred and exc.args[0] == "base capture deadline exceeded"
                and type(timing) is tuple and len(timing) == 5 and type(timing[0]) is str
                and timing[0] in ("walk", "families")
                and all(type(ms) is int and 0 <= ms <= 86_400_000 for ms in timing[1:])):
            reason += "-%s-walk-ms-%d-headers-ms-%d-guard-ms-%d-families-ms-%d" % timing
        return reason
    reason = _failure_operation(exc)+"-"+_failure_kind(exc)
    component = False
    location = None
    trace=exc.__traceback__
    while trace:
        code=trace.tb_frame.f_code
        if trace.tb_frame.f_globals is globals() and code.co_name in {
                "_archive_inputs", "_archive_execute", "_archive_layout", "_archive_budget",
                "_archive_selection", "_archive_absences", "_archive_projection", "_archive_swap",
                "_archive_pins", "_pilot_target",
                "_archive_transfer", "archive_sources", "archive_base_spec", "write_admitted_archive"}:
            label = code.co_name.strip("_").replace("_", "-")
            stage = trace.tb_frame.f_locals.get("failure_stage")
            if code.co_name == "_archive_execute" and stage in ("budget", "layout", "packages", "transfer"):
                label = "archive-" + stage
            location = (label, trace.tb_lineno)
        if code.co_filename == str(_archive_path("media")) and code.co_name in {
                "_private", "_partition", "_preflight", "hold", "_check_capacity", "_namespace_scan",
                "_namespaces", "_mountinfo", "_inspect", "_check_mounts", "_normalized_observation",
                "_probe", "_block", "_mount", "_unmount", "_holders_swap", "writable",
                "_require_clean", "require_capacity", "_volume", "_pair", "_staging_evidence"}:
            label = {"_private": "mount-propagation", "_partition": "partition",
                     "_check_capacity": "capacity"}.get(code.co_name, code.co_name.strip("_").replace("_", "-"))
            location = ("media-" + label, trace.tb_lineno)
        if code.co_filename == str(_archive_path("root")) and code.co_name == "_power":
            location = ("board-health", trace.tb_lineno)
        if code.co_filename==str(COMPONENTS/"root.py"):
            component = True
            reason = {"_power":"board-health", "_identity":"runtime-identity",
                      "_client_only":"postgres-client"}.get(code.co_name, "root-evidence-unavailable")
        if code.co_filename==str(COMPONENTS/"media.py"):
            component = True
            reason = {"_namespaces":"media-namespace", "_namespace_scan":"media-namespace", "_probe":"partition-probe",
                      "_check_capacity":"target-capacity"}.get(code.co_name, "media-custody-unavailable")
        if code.co_filename==str(COMPONENTS/"site.py"):
            if code.co_name=="verify_services":
                return "installed-recovery-service-observation-failed"
            if code.co_name in ("cfg","authority","recheck","archive_boundary_recheck"):
                reason="owner-contract-or-evidence-invalid"
        trace=trace.tb_next
    if location and not component:
        reason = f"{location[0]}-line-{location[1]}-" + _failure_kind(exc)
    if component:
        reason += "-"+_failure_kind(exc)
    return "installed-recovery-"+reason


# This unit is deliberately single-use for the reviewed 001 pilot. Its
# selector is not a caller-supplied path, request, mode or executable.
PILOT = "gway-001-full-kindle-archive-sdb-v1"
PILOT_STATE = Path("/var/lib/gway-box-owner-once")
PILOT_RESOURCES = frozenset("""
boot-root node-identity worktrees codex-primary codex-agent agent-state remote-jobs
executor-jobs remote-fault-history remote-receipts csms postgres reports-warehouse
reports-auth reports-cursors desktop-index desktop-blobs mail-index arthexis-local
arthexis-app arthexis-state kindle-state peripheral-config
""".split())


def _pilot_hash(value):
    require(isinstance(value, str), "target-not-authorized")
    return hashlib.sha256(value.encode("ascii")).hexdigest()[:16]


def _pilot_target(device, observation):
    rows = {row["path"]: (row, disk) for row, disk, _ in coordinator.card.media.flatten(observation)}
    def bound(path, parent, size):
        row, disk = rows[path]
        require(disk == parent and row["size"] == size, "target-not-authorized")
        return row

    disk = bound("/dev/sdb", "/dev/sdb", 125069950976)
    require(device["device"] == "/dev/sdb" and disk["tran"] == "usb"
            and _pilot_hash(disk["serial"]) == "ae848fc5b34e3f9b", "target-not-authorized")
    for path, size, part, fs in (
            ("/dev/sdb1", 536870912, "01f540d8fb73809d", "abc7763ad1cc66b6"),
            ("/dev/sdb2", 124524691456, "e5dafa9824e96f06", "d0aa4c948e2b029d")):
        row = bound(path, "/dev/sdb", size)
        require(_pilot_hash(row["partuuid"]) == part and _pilot_hash(row["uuid"]) == fs,
                "target-not-authorized")
    bound("/dev/mmcblk0", "/dev/mmcblk0", 128177930240)
    boot = bound("/dev/mmcblk0p1", "/dev/mmcblk0", 536870912)
    root = bound("/dev/mmcblk0p2", "/dev/mmcblk0", 127632670720)
    unlock = bound("/dev/sda", "/dev/sda", 8086618112)
    require("/boot/firmware" in boot["mountpoints"] and "/" in root["mountpoints"]
            and _pilot_hash(root["partuuid"]) == "23ffbfb1f6545740"
            and _pilot_hash(boot["partuuid"]) == "020f0ebc4343f619"
            and _pilot_hash(unlock["serial"]) == "644a9a1071878326"
            and device["protected_devices"]["/mnt/bastion-unlock"]["disk"] == "/dev/sda",
            "target-not-authorized")


OWNER_PROPOSAL = Path("/etc/gway-box/owner-dispatch-proposal-v3-system.json")
PILOT_ABSENCES = {"postgres": "debian-local-cluster-not-applicable",
                  "reports-cursors": "disabled-forwarder-no-local-state"}


def _match_distribution(proposal, bundle):
    """Compare two independently validated inputs. Never turn observed paths into approval."""
    def check(value):
        require(value, "owner-contract-invalid")
    check(proposal["schema_version"] == 3 and proposal["kind"] == "owner-dispatch-proposal"
          and proposal["modes"] == ["manual"] and all(proposal[k] is False for k in
          ("approved", "admitted", "media_authorized", "dispatch_created")))
    proposed = proposal["template"]
    selection, plan = proposed["selection"], proposed["plan"]
    check(selection["box_id"] == "gway-001"
          and selection["scope"] == "full-system-complete-kindle-archive-only"
          and selection["kindle_disposition"] == "archive-only-v1"
          and selection["omitted"] == PILOT_ABSENCES and plan["strategy"] == "local-system-v1"
          and plan["selection_sha256"] == digest(selection)
          and proposal["plan_sha256"] == digest(plan)
          and plan["forwarding_enabled"] is False and plan["initialize_cursor"] is False
          and plan["restore_exceptions"] == coordinator.card.REPORTS_WARNING)
    check(bundle["approval"]["inventory_review_sha256"] == digest(proposal)
          and bundle["approval"]["selection_sha256"] == digest(bundle["selection"])
          and bundle["plan"]["base_capture"]["strategy"] == plan["strategy"])
    def bindings(value):
        rows = value["bindings"]
        result = {row["id"]: row for row in rows}
        check(len(rows) == len(result) and set(result) == PILOT_RESOURCES - PILOT_ABSENCES.keys())
        return result
    proposed_by_id, actual = bindings(selection), bindings(bundle["selection"])
    mappings = bundle["plan"]["mappings"]
    check(set(row["resource"] for row in mappings) == set(actual))
    for row in mappings:
        key = row["resource"]
        options = actual[key]["selectors"]
        source = [s for s in options if s["id"] == row["source"]
                  or row["source"] == "." and len(options) == 1]
        check(len(source) == 1)
        path = Path(source[0]["path"])
        fw = key == "boot-root" and path.parent == Path("/boot/firmware")
        check(row["volume"] == ("firmware" if fw else "root")
              and row["destination"] == (path.name if fw else str(path.relative_to("/"))))
    layout = {(row["resource"], row["source"]): row for row in plan["source_layout"]}
    check(len(layout) == len(plan["source_layout"]))
    databases = []
    for key, item in proposed_by_id.items():
        sources = item["selectors"]
        observed = {s["path"]: s for s in sources}
        bound = {s["path"]: s for s in actual[key]["selectors"]}
        check(len(observed) == len(sources) > 0 and len(bound) == len(actual[key]["selectors"]) > 0)
        for source in sources:
            row = layout.pop((key, source["id"]))
            path = Path(source["path"])
            if key in ("boot-root", "node-identity"):
                check(item["method"] == "system-snapshot" and path != Path("/")
                      and (source["kind"] == "file" or
                           (key == "node-identity" and source["kind"] == "directory"))
                      and bound.get(source["path"], {}).get("kind") == source["kind"])
            fw = key == "boot-root" and path.parent == Path("/boot/firmware")
            check(row["volume"] == ("firmware" if fw else "root")
                  and row["destination"] == (path.name if fw else str(path.relative_to("/"))))
        if item["method"] in ("repository-parent", "discovery-root"):
            check(len(observed) == 1 and key in {"worktrees", "codex-primary", "codex-agent"})
            parent = Path(next(iter(observed)))
            check(all(parent in Path(p).parents for p in bound))
        elif key == "remote-fault-history" and any(s["kind"] == "preserve-link" for s in sources):
            # DynamicUser alias belongs to the system image. Only the real
            # database is eligible for a native SQLite payload.
            alias = "/var/lib/gway-fault-retention"
            db = "/var/lib/private/gway-fault-retention/faults.sqlite3"
            check(item["method"] == "native-sqlite" and set(observed) == {alias, db}
                  and observed[alias]["kind"] == "preserve-link"
                  and observed[db]["kind"] == "sqlite" and set(bound) == {db})
        else:
            check(set(observed) == set(bound))
        check({("/boot/firmware/" if row["volume"] == "firmware" else "/") + row["destination"]
               for row in mappings if row["resource"] == key} == set(bound))
        if item["method"] == "native-sqlite":
            databases.extend(s["path"] for s in sources if s["kind"] == "sqlite")
        if key == "kindle-state":
            check(actual[key].get("kindle_disposition") == "archive-only-v1")
            trees = [s for s in actual["worktrees"]["selectors"] if s["kind"] == "git-worktree"
                     and Path(s["path"]).name == "kindle-postbox"]
            check(len(trees) == 1)
            parent = Path(trees[0]["path"])
            check(set(observed) == {str(parent / name) for name in ("state", "devices")})
            check(tuple(selected.selection_module.kindle_delegation(actual, parent)) == ("state", "devices"))
    check(not layout and sorted(databases) == sorted(plan["native_sqlite"]))
    # The independent installed review, Git/overlay validation, package and
    # namespace custody and admission still apply.
    return True


def _archive_check(ok):
    if not ok:
        raise ValueError("private archive validation failed")


def archive_device_inputs(observation):
    """Return only local writer inputs. The hard-coded independent pilot pins
    and topology must match before a candidate can enter physical custody.
    """
    media = coordinator.card.media
    rows = {row["path"]: row for row, _, _ in media.flatten(observation)}
    disk = rows["/dev/sdb"]
    parts = []
    for n in (1, 2):
        part = rows["/dev/sdb" + str(n)]
        parts.append(dict(number=n, size_bytes=part["size"], fstype=part["fstype"],
                          uuid=part["uuid"], partuuid=part["partuuid"]))
    enrollment = media.normalize_enrollment(dict(schema_version=1, box_id="gway-001",
        model=disk["model"], reader_serial=disk["serial"], size_bytes=disk["size"], partitions=parts))
    device = media.match(enrollment, observation)
    _pilot_target(device, observation)
    boot, root = rows["/dev/mmcblk0p1"], rows["/dev/mmcblk0p2"]
    source = dict(root_uuid=root["uuid"], boot_uuid=boot["uuid"],
                  root_partuuid=root["partuuid"], boot_partuuid=boot["partuuid"])
    _archive_check(all(type(v) is str and v for v in source.values()))
    return enrollment, source


def _retired_sources(selection, root):
    """Require complete absence. A symlink, inaccessible parent or orphan WAL is not absence."""
    retired = selection.get("retired", [])
    _archive_check(type(retired) is list)
    ids, names = set(), set()
    for row in retired:
        key = row["id"]
        _archive_check(key not in ids and key not in {"reports-warehouse", "kindle-state",
                       "worktrees", "boot-root", "node-identity", "codex-primary", "codex-agent"}
                       and row["selectors"])
        kind = {"native-sqlite": "sqlite", "historical-media": "directory",
                "retain-in-system-base": "directory"}.get(row["method"])
        _archive_check(kind is not None)
        suffixes = ("", "-wal", "-shm", "-journal") if kind == "sqlite" else ("",)
        ids.add(key)
        for src in row["selectors"]:
            path = coordinator.assembly.base_capture.path(src["path"])
            _archive_check(src["kind"] == kind and path not in names)
            names.add(path)
            parent = root
            for part in path.parent.parts[1:]:
                parent = parent / part
                try:
                    info = parent.lstat()
                except FileNotFoundError:
                    break
                _archive_check(stat.S_ISDIR(info.st_mode) and info.st_dev == root.stat().st_dev)
            else:
                for suffix in suffixes:
                    try:
                        (parent / (path.name + suffix)).lstat()
                    except FileNotFoundError:
                        continue
                    raise ValueError("retired resource present")
    return ids, names


def archive_sources(proposal, *, root=Path("/")):
    """Derive the existing base writer's inputs, never application replay proof."""
    _archive_check(proposal["schema_version"] == 3 and proposal["kind"] == "owner-dispatch-proposal"
            and proposal["modes"] == ["manual"] and all(proposal[k] is False for k in
                ("approved", "admitted", "media_authorized", "dispatch_created")))
    selection = proposal["template"]["selection"]
    plan = proposal["template"]["plan"]
    _archive_check(proposal["plan_sha256"] == digest(plan) and plan["selection_sha256"] == digest(selection)
            and plan["strategy"] == "local-system-v1" and selection["box_id"] == "gway-001"
            and selection["scope"] == "full-system-complete-kindle-archive-only"
            and selection["kindle_disposition"] == "archive-only-v1"
            and selection["omitted"] == PILOT_ABSENCES
            and plan["restore_exceptions"] == coordinator.card.REPORTS_WARNING
            and plan["initialize_cursor"] is False and plan["forwarding_enabled"] is False)
    by_id = {b["id"]: b for b in selection["bindings"]}
    retired, absent_paths = _retired_sources(selection, root)
    # Account for the original inventory, without demanding destinations for retired rows.
    _archive_check(len(by_id) == len(selection["bindings"]) and retired.isdisjoint(by_id)
            and by_id.keys() | retired == PILOT_RESOURCES - PILOT_ABSENCES.keys())
    layout = {(r["resource"], r["source"]):r for r in plan["source_layout"]}
    _archive_check(len(layout) == len(plan["source_layout"]))
    native, paths, identities = set(), set(), set()
    for key, binding in by_id.items():
        _archive_check(binding["selectors"])
        for src in binding["selectors"]:
            path = coordinator.assembly.base_capture.path(src["path"])
            identity = src["device"], src["inode"]
            _archive_check(path not in paths and identity not in identities)
            paths.add(path)
            identities.add(identity)
            row = layout.pop((key, src["id"]), None)
            firmware = key == "boot-root" and path.parent == Path("/boot/firmware")
            _archive_check(row and row["volume"] == ("firmware" if firmware else "root")
                    and row["destination"] == (path.name if firmware else str(path.relative_to("/"))))
            if src["kind"] == "sqlite":
                native.add(str(path))
    _archive_check(not layout and sorted(native) == plan["native_sqlite"]
                   and absent_paths.isdisjoint(paths))
    trees, = by_id["worktrees"]["selectors"]
    archive = Path(trees["path"]) / "kindle-postbox"
    _archive_check(by_id["kindle-state"]["method"] == "archive-only"
            and {Path(x["path"]) for x in by_id["kindle-state"]["selectors"]} ==
                {archive/"state", archive/"devices"})
    return paths, sorted(native)


def archive_codex_homes(proposal, policy):
    """Bind regenerable homes to reviewed inventory and private profile data."""
    bindings = proposal["template"]["selection"]["bindings"]
    roles = {"codex-primary", "codex-agent"}
    base = coordinator.assembly.base_capture
    inventoried = {base.path(item["path"]) for binding in bindings if binding["id"] in roles
                   for item in binding["selectors"] if item["kind"] == "directory"}
    content = policy["content"]
    homes = inventoried | {base.path(value) for value in content.get("codex_homes", ())}
    # The retired snapshot producer mirrored absolute source paths under this
    # root. Apply the same operational-state policy to those exact mirrors.
    snapshot_root = Path("/var/lib/gway-backup/sqlite-snapshots")
    homes.update(snapshot_root / home.relative_to("/") for home in tuple(homes))
    durable = {base.path(item["path"]) for binding in bindings if binding["id"] not in roles
               for item in binding["selectors"]}
    # The old profiles listed the exact two discovery roots as includes.
    # Retain any explicitly durable paths beneath those operational roots.
    durable.update(base.path(value) for value in content["include"] if base.path(value) not in inventoried)
    # Preserve normal Codex worktrees as well as explicitly selected durable leaves.
    _archive_check(not homes.intersection(durable))
    preserve = {home / "worktrees" for home in homes}
    preserve.update(item for item in durable if any(home in item.parents for home in homes))
    return sorted(map(str, homes)), sorted(map(str, preserve))


def archive_base_spec(proposal, *, exclusions, mutable_files, runtime_ipc, swap, codex_homes=(), codex_preserve=(),
                      max_bytes, max_inodes, retries):
    """Use in-place base coverage. No selected overlays, raw DB archives or guesses."""
    paths, databases = archive_sources(proposal)
    base = coordinator.assembly.base_capture
    for name in (*exclusions, *swap):
        excluded = base.path(str(name))
        _archive_check(not any(excluded == p or excluded in p.parents or p in excluded.parents for p in paths))
    for name in runtime_ipc:
        excluded = base.path(str(name))
        _archive_check(not any(excluded == p or excluded in p.parents for p in paths))
    for p in paths:
        _archive_check(not any(Path("/")/d == p or Path("/")/d in p.parents for d in base.RUNTIME_DIRS
                        if d != "boot/firmware"))
    spec = dict(schema_version=1, strategy="local-system-v1",
                native_sqlite=databases, raw_sqlite_archives=[],
                mutable_files=list(mutable_files), runtime_ipc=list(runtime_ipc),
                swap=list(swap), max_bytes=max_bytes, max_inodes=max_inodes, retries=retries)
    if codex_homes:
        spec["codex_homes"] = list(codex_homes)
        spec["codex_preserve"] = list(codex_preserve)
    base.validate(spec)
    return spec


def write_admitted_archive(proposal, *, approved_digest, mounted, guard, deadline, enrollment,
                           source_identity, source_root, source_firmware, exclusions, settings,
                           progress=None, prepare=None, source_plan=None):
    """Payload only, after sole-use intent and native disposable admission.

    Does not acquire or erase a target, activate a service, or certify closure.
    """
    _archive_check(approved_digest == digest(proposal) and guard() is True)
    owner = mounted.custodian
    _archive_check(owner.live and owner.streaming and owner.disposable and mounted.live and mounted.started is (prepare is None))
    media = coordinator.card.media
    enrolled = media.normalize_enrollment(enrollment)
    _archive_check(owner.enrollment == enrolled and owner.binding["enrollment_sha256"] == media.digest(enrolled))
    source = Path(source_root)
    dest = Path(mounted.target_root)
    firmware = Path(mounted.target_firmware)
    _archive_check(source.resolve(strict=True) == source and source != dest and (source == Path("/") or source not in dest.parents)
            and dest not in source.parents and owner.paths == {"root":dest, "firmware":firmware})
    if source == Path("/"):
        _archive_check(Path(source_firmware) == Path("/boot/firmware"))
        _archive_check(owner.binding["selection_sha256"] == digest(proposal["template"]["selection"]))
        _archive_check(owner.device["device"] == "/dev/sdb")
        _archive_check(dest.stat().st_dev != source.stat().st_dev and firmware.stat().st_dev != source.stat().st_dev)
    spec = archive_base_spec(proposal, exclusions=exclusions, **settings)
    _archive_check(spec == owner.bundle["plan"]["base_capture"])
    proof = mounted.recheck()
    _archive_check(all(proof[k] is True for k in ("owner_media_scope_held", "disposable_target_authorized",
                "target_health_verified", "board_power_health_clear")))
    if prepare is None:
        mounted.require_capacity()
    def active():
        return guard() is True and mounted.copy_boundary() is True
    if hasattr(guard, "copy_guard"):
        active.copy_guard = lambda pause: mounted.copy_boundary() is True and guard.copy_guard(pause) is True
    _archive_check(active())
    def seal(root):
        _archive_check(root == dest and active())
        homes = set(spec.get("codex_homes", ()))
        if source == Path("/"):
            _archive_check(_archive_swap() == settings["swap"])
            _archive_absences()
            _retired_sources(proposal["template"]["selection"], source)
            _retired_sources(proposal["template"]["selection"], dest)
        for row in proposal["template"]["selection"]["bindings"]:
            for entry in row["selectors"]:
                if entry["path"] in homes and row["id"] in {"codex-primary", "codex-agent"}:
                    continue
                rel = Path(entry["path"]).relative_to("/")
                if rel == Path("boot/firmware/cmdline.txt"):
                    continue  # published only after the sealed root
                path = (firmware/rel.name if rel.parent == Path("boot/firmware") else dest/rel)
                _archive_check(path.parent.resolve(strict=True) == path.parent)
                mode = path.lstat().st_mode
                if entry["kind"] == "preserve-link":
                    _archive_check(stat.S_ISLNK(mode) and os.readlink(path) == os.readlink(source/rel))
                elif entry["kind"] == "directory":
                    _archive_check(stat.S_ISDIR(mode))
                else:
                    _archive_check(stat.S_ISREG(mode))
        coordinator.card._syncfs(root)
    outcome = coordinator.assembly.base_capture.build(spec, root=dest, firmware=firmware,
        source_root=source, source_firmware=source_firmware, exclusions=exclusions,
        mappings=[], selected_sqlite=(), enrollment=enrolled, source_identity=source_identity,
        guard=active, deadline=deadline, capture_pin=approved_digest, on_target=True,
        archive_only=True, progress=progress, prepare_archive=prepare, sync_root=seal,
        source_plan=source_plan)
    _archive_check(active())
    result = dict(outcome, restore_verified=False, application_replay=False,
                  forwarding_enabled=False, initialize_cursor=False,
                  restore_exceptions=proposal["template"]["plan"]["restore_exceptions"])
    if outcome["status"] != "base-generated":
        return result
    _archive_check(json.loads(coordinator.card._boot_file(dest, "etc/gway-box/archive-manifest.json"))
                   == outcome["archive_specials"])
    boot = coordinator.card.boot_references(dest, firmware, enrolled)
    unit = coordinator.assembly.base_capture.ARCHIVE_TARGET
    _archive_check(coordinator.card._boot_file(dest, "etc/systemd/system/" + unit) ==
            coordinator.assembly.base_capture.ARCHIVE_UNIT)
    _archive_check(coordinator.card._boot_file(firmware, "cmdline.txt").decode("ascii").split()[-1] ==
            "systemd.unit=" + unit)
    for item in (dest, firmware):
        _archive_check(active())
        coordinator.card._syncfs(item)
    _archive_check(active() and mounted.recheck() == proof)
    return dict(result, **boot)


def owner_order():
    """Return public-to-receiver pins only after validating a separate executable."""
    raw = _read(DISPATCH, uid=0, private=True)
    pin = hashlib.sha256(raw).hexdigest()
    envelope, policy, _ = _installed_inputs(pin, "manual")
    require(envelope["schema_version"] == 3 and envelope["modes"] == ["manual"],
            "owner-contract-invalid")
    proposal = _parse(_read(OWNER_PROPOSAL, uid=0, private=True))
    bundle = envelope["template"]
    _match_distribution(proposal, bundle)
    return dict(dispatch_sha256=pin, selection_sha256=digest(bundle["selection"]),
                erase_enrollment_sha256=bundle["review"]["enrollment_sha256"],
                operational_policy_sha256=hashlib.sha256(policy).hexdigest())


def _pilot_selection(bundle, record):
    bindings = {row["id"]: row for row in bundle["selection"]["bindings"]}
    require(bundle["review"]["box_id"] == "gway-001"
            and bundle["review"].get("disposable_target") is True
            and bundle["custody"]["prior_format"] == "disposable-target-v1"
            and "base_capture" in bundle["plan"]
            and record["selection_sha256"] == digest(bundle["selection"])
            and (PILOT_RESOURCES <= bindings.keys() or
                 (set(bindings) == PILOT_RESOURCES - PILOT_ABSENCES.keys()
                  and _match_distribution(_parse(_read(OWNER_PROPOSAL, uid=0, private=True)), bundle)))
            and bindings["kindle-state"].get("kindle_disposition") == "archive-only-v1",
            "owner-contract-invalid")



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
    _archive_check(len(out) <= 65536)
    values = dict(line.split("=", 1) for line in out.decode().splitlines() if "=" in line)
    _archive_check(set(values) == set(fields))
    return values



def reports_state():
    command = unit_observation("ocpp-reports-forwarder", ("ExecStart",))["ExecStart"]
    paths = re.findall(r"--state(?:=| +)(/var/lib/ocpp-reports/[A-Za-z0-9_.-]+\.(?:sqlite3?|db))(?= |;|$)", command)
    _archive_check(len(paths) == command.count("--state") == 1)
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



def _archive_absences():
    root = Path("/")
    def directory_names(name):
        directory = root/name
        _archive_check(directory.resolve(strict=True) == directory)
        return sorted(os.listdir(directory))
    def absent(name):
        try:
            (root/name).lstat()
        except FileNotFoundError:
            return True
        return False
    def probe(name, kind):
        p = Path(name)
        _archive_check(kind == "file" and p.resolve(strict=True) == p and p.is_file())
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


    _archive_check(client_only())
    path = reports_state()
    _archive_check(optional_sqlite_absent(directory_names, path, idle=lambda: forwarder_idle(path)))


def _archive_selection(proposal):
    archive_sources(proposal)
    for resource in proposal["template"]["selection"]["bindings"]:
        for item in resource["selectors"]:
            if resource["id"] in {"codex-primary", "codex-agent"} and item["kind"] == "directory":
                continue
            path = Path(item["path"])
            _archive_check(path.parent.resolve(strict=True) == path.parent)
            info = path.lstat()
            _archive_check((info.st_dev, info.st_ino) == (item["device"], item["inode"]))
            kind = item["kind"]
            if kind == "preserve-link":
                _archive_check(stat.S_ISLNK(info.st_mode) and path.resolve(strict=True).stat().st_dev == info.st_dev)
            elif kind == "directory":
                _archive_check(stat.S_ISDIR(info.st_mode))
            else:
                _archive_check(kind in ("file", "sqlite") and stat.S_ISREG(info.st_mode))
    _archive_absences()


def _archive_policy():
    raw = _read(POLICY, uid=0, private=True)
    policy = selected.schedule.policy_module.parse(raw)
    selected.schedule.policy_module.validate(policy)
    require(policy["profile"] == "operational-recovery"
            and policy["box_id"] == "gway-001"
            and policy["storage"]["generation_strategy"] == "single-reader"
            and policy["storage"]["preserve_last_good"] is False, "owner-policy-revoked")
    return raw, policy


def _archive_inputs():
    require(os.getresuid() == (0,0,0) and sys.flags.isolated and sys.dont_write_bytecode
            and socket.gethostname().split(".")[0] == "gway-001", "run-authority-invalid")
    require(not any(os.path.lexists(p) for p in
            (DISPATCH, DISPATCH.with_name("recurring.draft.json"), Path("/opt/gway-box-owner/disabled"))),
            "owner-policy-revoked")
    raw, policy = _archive_policy()
    proposal = _parse(_read(OWNER_PROPOSAL, uid=0, private=True))
    _archive_selection(proposal)
    original = _parse(_read(POLICY.with_name("owner-proposal.json"), uid=0, private=True))
    previous = _read(POLICY.with_name("owner-dispatch-proposal-v3.json"), uid=0, private=True)
    require(original["policy_sha256"] == hashlib.sha256(raw).hexdigest()
            and original["requested_scope"] == proposal["template"]["selection"]["scope"]
            and proposal["previous_proposal_sha256"] == hashlib.sha256(previous).hexdigest(),
            "owner-contract-invalid")
    enrollment, source = archive_device_inputs(coordinator._observe(time.monotonic()+10))
    return proposal, raw, policy, enrollment, source


def archive_order():
    proposal, raw, _, enrollment, source = _archive_inputs()
    return _archive_pins(proposal, raw, enrollment, source)


def _archive_pins(proposal, raw, enrollment, source):
    policy = hashlib.sha256(raw).hexdigest()
    return dict(dispatch_sha256=digest([PILOT, proposal, policy, enrollment, source]),
                selection_sha256=digest(proposal["template"]["selection"]),
                erase_enrollment_sha256=coordinator.card.media.digest(enrollment),
                operational_policy_sha256=policy)


ARCHIVE_MODULES = {"media": "2c9d5d890b48d0aa413047981d4cb17b91b78c5a743bfb565b1ec71b0b1c5a98",
                   "root": "c6e710e1340c6a31f1bfc84bfac98327bec0f8fc66b2098474a32d7be947853c"}


def _archive_path(name):
    return Path(__file__).parent / ("archive-" + name + "-" + ARCHIVE_MODULES[name] + ".py")


def _archive_components():
    components = {}
    for name, pin in ARCHIVE_MODULES.items():
        path = _archive_path(name)
        raw = _read(path, uid=0, private=False)
        require(hashlib.sha256(raw).hexdigest() == pin, "owner-contract-invalid")
        components[name] = _compile_builder(raw, path)
    return components["media"].__globals__["build_archive_authorities"], components["root"].__globals__["_power"]


def _archive_window(raw, policy, instant, request):
    review = dict(mode="manual", selected_user="arthe", scheduled_date=instant.date().isoformat(),
                  estimated_seconds=4*3600, request_id=request, box_id="gway-001")
    _gate({"review":review},raw,"manual",instant)
    return review, int(instant.timestamp()) + review["estimated_seconds"]


def archive_grant(request):
    """Bind the authenticated, one-shot owner operation directly to the current plan."""
    require(selected.REQUEST.fullmatch(request) and not os.path.lexists(AUTHORIZATION)
            and not os.path.lexists(PILOT_STATE), "run-evidence-replayed")
    require(systemd.verify_legacy_inactive() is True, "resource-unavailable")
    proposal, raw, policy, enrollment, source = _archive_inputs()
    _archive_components()
    now = datetime.now(timezone.utc)
    _, until = _archive_window(raw, policy, now, request)
    return dict(schema_version=2, modes=["manual"], single_use=PILOT,
                request_id=request, valid_from=int(now.timestamp()), valid_until=until,
                **_archive_pins(proposal, raw, enrollment, source))


def _archive_projection():
    projection = {}
    for name, path in (("root", "/"), ("firmware", "/boot/firmware")):
        fs = os.statvfs(path)
        used = (fs.f_blocks - fs.f_bfree)*fs.f_frsize
        count = fs.f_files - fs.f_ffree
        _archive_check(used > 0 and count >= 0)
        projection[name] = dict(bytes=used, entries=count)
    return projection


def _archive_swap():
    lines = Path("/proc/swaps").read_text(encoding="ascii").splitlines()
    _archive_check(lines and lines[0].split() == ["Filename","Type","Size","Used","Priority"])
    files = []
    for line in lines[1:]:
        name, kind, size, used, priority = line.split()
        _archive_check(name.startswith("/") and "\\" not in name and size.isdigit())
        if kind == "partition":
            _archive_check(stat.S_ISBLK(Path(name).stat().st_mode))
            continue
        path = Path(name)
        _archive_check(kind == "file" and path.resolve(strict=True) == path
                       and path.is_file() and path.stat().st_nlink == 1)
        files.append(name)
    return sorted(files)


def _archive_layout(proposal, policy, enrollment, review):
    projection = _archive_projection()
    usage = projection["root"]
    exclusions = sorted(str(p) for p in selected.reviewed_exclusions(policy))
    homes, preserve = archive_codex_homes(proposal, policy)
    settings = dict(mutable_files=[], runtime_ipc=[], swap=_archive_swap(), retries=3,
                    codex_homes=homes, codex_preserve=preserve,
                    max_bytes=usage["bytes"] + max(2**30, usage["bytes"]//8),
                    max_inodes=usage["entries"] + max(65536, usage["entries"]//8))
    spec = archive_base_spec(proposal, exclusions=exclusions, **settings)
    workspace = PILOT_STATE
    attempt = workspace/("attempt-"+review["request_id"])
    bundle = dict(state=str(workspace), workspace=str(workspace), review=review,
                  base_root=str(attempt/"assembly/root"), base_firmware=str(attempt/"assembly/firmware"),
                  enrollment=enrollment, plan={"base_capture":spec},
                  custody=dict(prior_format="disposable-target-v1", target_projection=projection))
    return bundle, exclusions, settings


def _archive_budget():
    return coordinator.system.ResourceBudget(
        min_memory_bytes=768*1024**2, required_bytes=64*1024**2, reserve_bytes=2**30,
        required_inodes=128, reserve_inodes=8192, pressure_mode="activity",
        activity_limits=dict(cpu_busy_pct=90, cpu_iowait_pct=50, disk_busy_pct=95, disk_queue=8,
            runnable_per_cpu=3, blocked_tasks=6, major_faults_per_second=100,
            swap_pages_per_second=64, direct_reclaim_pages_per_second=64))


def _archive_transfer(bundle, proposal, source, exclusions, settings, authority, check,
                      deadline, progress, budget, binding):
    review = bundle["review"]
    request = review["request_id"]
    enrollment = bundle["enrollment"]
    attempt = PILOT_STATE/("attempt-"+request)
    attempt.mkdir(mode=0o700)
    media = authority(bundle, runtime=coordinator)
    pin = review["enrollment_sha256"]
    result = None
    _archive_check(coordinator.assembly.base_capture.verify_source_closure(
        Path("/"), [*exclusions, *settings.get("codex_homes", ())], check, deadline))
    source_plan = coordinator.assembly.base_capture.prepare_archive_source(
        bundle["plan"]["base_capture"], source_root=Path("/"), source_firmware=Path("/boot/firmware"),
        parent=attempt/"assembly", exclusions=exclusions, guard=check, deadline=deadline)
    if settings.get("codex_homes"):
        usage = source_plan[0][-2]
        adjusted = dict(settings,
                        max_bytes=usage["bytes"] + max(2**30, usage["bytes"]//8),
                        max_inodes=usage["entries"] + max(65536, usage["entries"]//8))
        settings = adjusted
        bundle["plan"]["base_capture"] = archive_base_spec(proposal, exclusions=exclusions, **settings)
        bundle["custody"]["target_projection"]["root"] = usage
    with media["hold_custody"](deadline, check) as custody:
        _pilot_target(custody.device, coordinator._observe(deadline))
        pins = dict(custody.recheck(), disposable_target=True, **{k:review[k] for k in
            ("request_id","policy_sha256","selection_sha256","enrollment_sha256","prior_generation_sha256")})
        check()
        selected.supervisor.write_receipt(PILOT_STATE, "consumed.json",
            dict(operation=PILOT, request_id=request, started=int(time.time()),
                 restore_exceptions=proposal["template"]["plan"]["restore_exceptions"]))
        with media["media_scope"](pins, deadline, guard=check) as mounted:
            next_sample = 0
            def health(pause=None):
                nonlocal next_sample
                if time.monotonic() >= next_sample:
                    coordinator._paced_sample(budget, PILOT_STATE, deadline, check,
                                              pause=pause, progress=progress, binding=binding)
                    next_sample = time.monotonic()+15
                return check() and (not mounted.started or mounted.copy_health())
            health.copy_guard = health
            def prepare():
                _archive_selection(proposal)
                _archive_check(_archive_swap() == settings["swap"])
                _archive_check(check(True) and health() and mounted.recheck()["enrollment_sha256"] == pin)
                mounted.prepare_disposable(pin, check, deadline)
                mounted.require_capacity()
            result = write_admitted_archive(proposal, approved_digest=digest(proposal),
                mounted=mounted, guard=health, deadline=deadline, enrollment=enrollment,
                source_identity=source, source_root=Path("/"), source_firmware=Path("/boot/firmware"),
                exclusions=exclusions, settings=settings, progress=progress, prepare=prepare,
                source_plan=source_plan)
            for path in (mounted.target_root, mounted.target_firmware):
                coordinator.card._syncfs(path)
            _archive_check(check() and mounted.recheck()["enrollment_sha256"] == pin)
        custody.recheck()
    _archive_check(check())
    complete = result["status"] == "base-generated" and result.get("boot_reference_verified") is True
    return dict(result, request_id=request, copy_complete=complete, flushed=True, unmounted=True,
                volatile_contents_excluded=coordinator.assembly.base_capture.ARCHIVE_VOLATILE,
                status="copy-completed-pending-boot" if complete else "partial")


def _archive_execute(record):
    request = record["request_id"]
    require(type(request) is str and selected.REQUEST.fullmatch(request)
            and record["modes"] == ["manual"] and "enabled" not in record
            and record["single_use"] == PILOT and record["schema_version"] == 2
            and type(record["valid_from"]) is int and type(record["valid_until"]) is int
            and record["valid_from"] <= time.time() < record["valid_until"] <= record["valid_from"] + 86400,
            "run-authority-invalid")
    proposal, raw, policy, enrollment, source = _archive_inputs()
    pins = _archive_pins(proposal, raw, enrollment, source)
    require(all(record[key] == pin for key, pin in pins.items()), "run-authority-changed")
    review, close = _archive_window(raw, policy, datetime.fromtimestamp(record["valid_from"], timezone.utc), request)
    require(record["valid_until"] == close, "run-authority-invalid")
    deadline = time.monotonic() + close - time.time()
    review.update(policy_sha256=pins["operational_policy_sha256"], selection_sha256=pins["selection_sha256"],
                  enrollment_sha256=pins["erase_enrollment_sha256"], single_reader=True,
                  disposable_target=True, prior_generation_sha256=None, target_reserve_bytes=32*1024**2,
                  target_reserve_inodes=8192)
    authority, power = _archive_components()
    last = 0
    def check(force=False):
        nonlocal last
        coordinator.supervisor.remaining(deadline)
        require(time.time() < close and not os.path.lexists("/opt/gway-box-owner/disabled"),
                "owner-policy-revoked")
        if force or time.monotonic() >= last:
            require(_parse(_read(AUTHORIZATION, uid=0, private=True)) == record
                    and _read(POLICY, uid=0, private=True) == raw
                    and _parse(_read(OWNER_PROPOSAL, uid=0, private=True)) == proposal,
                    "run-authority-changed")
            power(80000, coordinator.supervisor.remaining(deadline))
            last = time.monotonic()+5
        return True
    require(systemd.verify_legacy_inactive() is True and check(), "resource-unavailable")
    episode = coordinator.notices.Episode()
    episode.start(review, initial_phase="admission")
    try:
        failure_stage = "budget"
        budget = _archive_budget()
        initial = coordinator._initial_budget(budget, PILOT_STATE, deadline=deadline,
                                              window_open=check, progress=episode)
        _archive_check(all(initial.get(k) is True for k in
            ("initial_budget_verified","resource_pressure_clear","private_staging_storage_verified")))
        failure_stage = "layout"
        bundle, exclusions, settings = _archive_layout(proposal, policy, enrollment, review)
        failure_stage = "packages"
        with coordinator.system.hold_debian_packages() as packages:
            def protected(force=False):
                if force:
                    coordinator._proof(packages, {}, ("root_package_lock_held",))
                return check(force)
            protected(True)
            failure_stage = "transfer"
            result = _archive_transfer(bundle, proposal, source, exclusions, settings, authority,
                                       protected, deadline, episode, budget, initial["staging_binding"])
            protected(True)
    except BaseException:
        failure_phase = getattr(episode, "phase_name", "admission")
        episode.finish("failed")
        raise
    episode.finish("pending" if result["copy_complete"] else "failed")
    return result


def _pilot_execute():
    require(os.getresuid() == (0, 0, 0) and sys.flags.isolated and sys.dont_write_bytecode
            and socket.gethostname().split(".")[0] == "gway-001", "run-authority-invalid")
    selected.supervisor.private_directory(PILOT_STATE)
    for name in ("consumed.json", "consumed.json.pending", "terminal.json", "terminal.json.pending"):
        require(not os.path.lexists(PILOT_STATE / name), "run-evidence-replayed")
    record = _parse(_read(AUTHORIZATION, uid=0, private=True))
    if "request_id" in record:
        with coordinator.transfer_lock(PILOT_STATE):
            require(not os.path.lexists(PILOT_STATE / "consumed.json"), "run-evidence-replayed")
            try:
                return _archive_execute(record)
            except Exception as exc:
                request = record["request_id"]
                if isinstance(request, str) and selected.REQUEST.fullmatch(request):
                    receipt = dict(status="incomplete", request_id=request, reason=public_reason(exc),
                                   restore_verified=False, restore_exceptions=coordinator.card.REPORTS_WARNING)
                    if hasattr(exc, "sqlite_resource"):
                        receipt["sqlite_resource"] = exc.sqlite_resource
                    selected.supervisor.write_receipt(PILOT_STATE, "terminal.json", receipt)
                raise
    pin = record["dispatch_sha256"]
    envelope, policy, provider = _installed_inputs(pin, "manual")
    require(envelope["schema_version"] == 3, "run-authority-invalid")
    _pilot_selection(envelope["template"], record)
    with _node_scope(envelope):
        attempt = Attempt(envelope, pin, "manual", pilot=True)
        require(attempt.record == record, "run-authority-changed")
        require(record["valid_until"] - time.time() >= attempt.review["estimated_seconds"],
                "run-authority-expired")
        device_view = coordinator._observe(attempt.deadline)
        _pilot_target(coordinator.card.media.match(attempt.bundle["enrollment"], device_view),
                      device_view)
        return _run_bound(envelope, policy, provider, pin, "manual", pilot=attempt)


def _pilot_claim(attempt, request):
    # Exclusive, fsynced before invoking any owner callback. A crash leaves
    # the authorization spent, including an interrupted receipt publication.
    selected.supervisor.write_receipt(PILOT_STATE, "consumed.json",
        dict(operation=PILOT, request_id=request, started=int(time.time())))
    attempt.claimed_request = request
    attempt.check()


def pilot_main():
    try:
        result = _pilot_execute()
        complete = (result.get("status") == "copy-completed-pending-boot"
                    and all(result.get(k) is True for k in
                            ("copy_complete", "flushed", "unmounted", "boot_reference_verified"))
                    and result.get("boot_tested") is False and result.get("restore_verified") is False)
        summary = dict(status="pending-boot" if complete else "incomplete",
                       request_id=result["request_id"], restore_verified=False)
        summary.update(coordinator.card.read_limits(result))
        if "archive_specials" in result:
            summary["archive_specials"] = result["archive_specials"]
        if "volatile_contents_excluded" in result:
            summary["volatile_contents_excluded"] = result["volatile_contents_excluded"]
        omitted = [row for row in result.get("databases", ()) if row.get("status") == "omitted"]
        if omitted:
            complete = False
            summary.update(status="incomplete", omitted_databases=len(omitted))
            if any(row.get("reason") == "sqlite-shadow-integrity" for row in omitted):
                summary["reason"] = "sqlite-shadow-integrity"
            elif any(row.get("reason") == "sqlite-schema-engine-incompatible" for row in omitted):
                summary["reason"] = "sqlite-schema-engine-incompatible"
        private = dict(summary)
        if "phase_ms" in result:
            private["phase_ms"] = result["phase_ms"]
        if omitted:
            private["database_exceptions"] = omitted
        selected.supervisor.write_receipt(PILOT_STATE, "terminal.json", private)
        print(json.dumps(summary))
        return 0 if complete else 3
    except Exception as exc:
        print(json.dumps(dict(status="not-confirmed", reason=public_reason(exc))))
        return 3


SQLITE_LAUNCHER = Path("/opt/gway-box-sqlite/3.55.0/bin/python")
SQLITE_LIBRARY = Path("/opt/gway-box-sqlite/3.55.0/lib/libsqlite3.so.0")
SQLITE_SOURCE_ID = ("2026-12-07 14:18:39 "
                    "c63252be05c68d554991a6c822b67595ea358916c16f2c27d1c611000e56a985")
SQLITE_PROCESS_MARKER = "GWAY_BOX_PRIVATE_SQLITE"


def _private_sqlite_entry():
    """Select the installed runtime before reading any live backup inputs."""
    require(os.getresuid() == (0, 0, 0) and sys.flags.isolated and sys.dont_write_bytecode
            and socket.gethostname().split(".")[0] == "gway-001", "run-authority-invalid")
    for path in (SQLITE_LAUNCHER, SQLITE_LIBRARY):
        for parent in reversed(path.parents):
            s = parent.lstat()
            require(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and not s.st_mode & 0o022,
                    "private-sqlite-runtime-invalid")
        s = path.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid == 0 and s.st_nlink == 1 and not s.st_mode & 0o022,
                "private-sqlite-runtime-invalid")
    if os.environ.get(SQLITE_PROCESS_MARKER) != SQLITE_SOURCE_ID:
        os.execve(SQLITE_LAUNCHER, [str(SQLITE_LAUNCHER), str(Path(__file__)), "--owner-once"],
                  dict(os.environ, **{SQLITE_PROCESS_MARKER: SQLITE_SOURCE_ID}))
    maps = Path("/proc/self/maps").read_text()
    require(any(line.split(maxsplit=5)[-1] == str(SQLITE_LIBRARY) for line in maps.splitlines()),
            "private-sqlite-runtime-invalid")
    connection = sqlite3.connect(":memory:")
    try:
        require(connection.execute("SELECT sqlite_source_id()").fetchone() == (SQLITE_SOURCE_ID,)
                and connection.execute("PRAGMA trusted_schema").fetchone() == (0,),
                "private-sqlite-runtime-invalid")
    finally:
        connection.close()


if __name__ == "__main__":
    if sys.argv[1:] != ["--owner-once"]:
        raise SystemExit(2)
    try:
        _private_sqlite_entry()
    except (OSError, ValueError, sqlite3.Error):
        print(json.dumps(dict(status="not-confirmed", reason="private-sqlite-runtime-invalid")))
        raise SystemExit(3)
    raise SystemExit(pilot_main())
