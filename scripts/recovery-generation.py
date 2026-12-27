"""Generation provenance and immutable runtime/baseline preparation.

This is a private staging operation only, before the assembled-tree manifest.
No live installation, timer activation, block devices, mounts or media writes.
"""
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

spec=importlib.util.spec_from_file_location("recovery_audit",Path(__file__).with_name("recovery-audit.py"))
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)

MARKER="var/lib/gway-box/recovery/provenance.json"
BASELINE="var/lib/gway-box/recovery/baseline.json"
RUNTIME_MANIFEST="var/lib/gway-box/recovery/runtime-manifest.json"
LEGACY_RECEIPT="var/lib/gway-backup/receipt.json"
MIN_RUNTIME={"scripts/gway-box.py","scripts/snapshot-sqlite.py","scripts/restore-sqlite.py",
             "scripts/snapshot-postgresql.py","scripts/recovery-audit.py","scripts/recovery-generation.py",
             "scripts/recovery-installed.py","scripts/recovery-coordinator.py","scripts/recovery-timer.py",
             "scripts/recovery-schedule.py","scripts/recovery-policy.py",
             "docs/recovery/policy-v1.schema.json"}
MAX_MARKER=16384
FIELDS={"schema_version","kind","source_node","generation","parent_generation","created_at",
        "source_identity","candidate_identity","baseline_sha256","runtime_manifest_sha256","review_sha256"}
REVIEW_FIELDS={"schema_version","source_node","generation","parent_generation","source_identity",
               "candidate_identity","baseline_sha256","runtime_manifest","runtime_manifest_sha256","parent_marker_sha256",
               "staging_root","staging_firmware"}

def require(ok):
    if not ok:raise ValueError("reviewed generation preparation refused")

def timestamp(value):
    require(type(value) is str and bool(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ",value)))
    datetime.strptime(value,"%Y-%m-%dT%H:%M:%SZ")
    return value

def same_media(a,b):
    return a["machine_sha256"]==b["machine_sha256"] and all(a[k].lower()==b[k].lower() for k in
            ("root_uuid","root_partuuid","boot_uuid","boot_partuuid"))

def disjoint(source,candidate):
    require(source["machine_sha256"]==candidate["machine_sha256"])
    for suffix in ("uuid","partuuid"):
        require(not {source["root_"+suffix].lower(),source["boot_"+suffix].lower()} &
                    {candidate["root_"+suffix].lower(),candidate["boot_"+suffix].lower()})

def validate_marker(row):
    audit.exact(row,FIELDS)
    require(type(row["schema_version"]) is int and row["schema_version"]==1 and row["kind"] in ("provisioned","restore-derived"))
    audit.match(audit.ID,row["source_node"]);audit.match(audit.GEN,row["generation"])
    timestamp(row["created_at"]);audit.validate_identity(row["candidate_identity"])
    audit.match(audit.SHA,row["review_sha256"])
    if row["kind"]=="provisioned":
        require(row["source_identity"] is None and row["parent_generation"] is None and
                row["baseline_sha256"] is None and row["runtime_manifest_sha256"] is None)
    else:
        audit.validate_identity(row["source_identity"])
        disjoint(row["source_identity"],row["candidate_identity"])
        for key in ("baseline_sha256","runtime_manifest_sha256"):audit.match(audit.SHA,row[key])
        if row["parent_generation"] is not None:
            audit.match(audit.GEN,row["parent_generation"])
            require(row["parent_generation"]!=row["generation"])
    return row

def validate_review(review):
    audit.exact(review,REVIEW_FIELDS)
    require(type(review["schema_version"]) is int and review["schema_version"]==1)
    audit.match(audit.ID,review["source_node"]);audit.match(audit.GEN,review["generation"])
    if review["parent_generation"] is not None:
        audit.match(audit.GEN,review["parent_generation"])
        audit.match(audit.SHA,review["parent_marker_sha256"])
        require(review["generation"]!=review["parent_generation"])
    else:require(review["parent_marker_sha256"] is None)
    for key in ("staging_root","staging_firmware"):
        path=Path(review[key])
        require(path.is_absolute() and path!=Path("/") and str(path)==review[key] and ".." not in path.parts)
    audit.validate_identity(review["source_identity"]);audit.validate_identity(review["candidate_identity"])
    disjoint(review["source_identity"],review["candidate_identity"])
    audit.match(audit.SHA,review["baseline_sha256"])
    manifest=review["runtime_manifest"]
    require(type(manifest) is dict and MIN_RUNTIME<=set(manifest) and len(manifest)<=256)
    for name,digest in manifest.items():
        audit.relative(name)
        require(name.startswith(("scripts/","docs/recovery/")))
        audit.match(audit.SHA,digest)
    require(audit.digest(manifest)==audit.match(audit.SHA,review["runtime_manifest_sha256"]))
    return review

def checked_runtime(tree,manifest):
    """Do not copy a missing helper or bless unknown bytes."""
    for name,expected in sorted(manifest.items()):
        path="opt/gway-box/"+name
        meta=tree.meta(path)
        require(meta["type"]=="file" and meta["uid"]==os.geteuid() and not meta["mode"]&0o022)
        require(hashlib.sha256(tree.read(path,audit.MAX_INPUT)).hexdigest()==expected)
    return True

def build_marker(review,review_pin,now):
    validate_review(review);audit.match(audit.SHA,review_pin)
    require(now.tzinfo is not None and now.utcoffset() is not None)
    row={k:review[k] for k in ("source_node","generation","parent_generation","source_identity",
         "candidate_identity","baseline_sha256","runtime_manifest_sha256")}
    row.update(schema_version=1,kind="restore-derived",review_sha256=review_pin,
               created_at=now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    return validate_marker(row)

def private_stage(path):
    path=Path(path)
    require(path.is_absolute() and path!=Path("/") and path.resolve(strict=True)==path)
    info=path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and
            stat.S_IMODE(info.st_mode)==0o700 and info.st_dev==path.parent.stat().st_dev and
            not os.path.ismount(path))
    return path

def read_baseline(path,expected):
    path=Path(path)
    require(path.is_absolute() and path.resolve(strict=True)==path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC|os.O_NOATIME)
    try:
        before=os.fstat(fd)
        require(before.st_uid==os.geteuid() and stat.S_IMODE(before.st_mode)==0o600 and before.st_nlink==1)
        raw=audit.read_fd(fd,audit.MAX_INPUT)
        require(audit.stamp(path.lstat())==audit.stamp(before))
    finally:os.close(fd)
    require(hashlib.sha256(raw).hexdigest()==expected)
    return raw,audit.validate_baseline(json.loads(raw,object_pairs_hook=audit.pairs))

def _private_dir(parent,name):
    """Create/reuse a real owner-controlled directory, never follow symlinks."""
    require(Path(name).name==name)
    path=parent/name
    try:path.mkdir(mode=0o700)
    except FileExistsError:pass
    info=path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and not info.st_mode&0o022
            and path.resolve(strict=True)==path and info.st_dev==parent.stat().st_dev)
    return path

def _new_file(directory,name,raw):
    fd=os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(fd,"wb") as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())

def _sync_dir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:os.fsync(fd)
    finally:os.close(fd)

def prepare(root,firmware,review,review_pin,baseline_path,*,parent_marker=None,now=None):
    """Bind a newly prepared private staging root before its manifest is sealed.

    All validation happens before creation. An interrupted preparation cannot
    publish a marker before its exact baseline is durable. Never overwrite a
    previous generation; only create the reserved private evidence directory.
    """
    validate_review(review)
    raw,b=read_baseline(baseline_path,review["baseline_sha256"])
    parent=None
    if review["parent_generation"] is not None:
        require(parent_marker is not None)
        parent=validate_marker(audit.read_pinned(parent_marker,review["parent_marker_sha256"]))
    else:require(parent_marker is None)
    return prepare_verified(root,firmware,review,review_pin,raw,b,parent,now=now)


def prepare_verified(root,firmware,review,review_pin,raw,b,parent,*,now=None,mounted=None):
    """Use already authenticated baseline/parent evidence from the reviewed run."""
    validate_review(review)
    if mounted is None:
        root,firmware=private_stage(root),private_stage(firmware)
    else:
        # Installed owner capability only. No CLI input can select this route.
        root,firmware=Path(root),Path(firmware)
        require(mounted.started and mounted.copy_boundary() is True)
        require(root==mounted.target_root==root.resolve(strict=True)
                and firmware==mounted.target_firmware==firmware.resolve(strict=True)
                and root.name=="root" and firmware==root.parent/"firmware"
                and root.parent.name=="assembly" and root.parent.is_absolute())
        holder=root.parent.lstat()
        require(stat.S_ISDIR(holder.st_mode) and holder.st_uid==os.geteuid()
                and stat.S_IMODE(holder.st_mode)==0o700)
    require(str(root)==review["staging_root"] and str(firmware)==review["staging_firmware"])
    require(root!=firmware and root not in firmware.parents and firmware not in root.parents)
    tree=audit.Tree(root,firmware)
    require(hashlib.sha256(raw).hexdigest()==review["baseline_sha256"] and
            audit.validate_baseline(json.loads(raw,object_pairs_hook=audit.pairs))==b)
    require(b["generation"]==review["generation"] and b["source_node"]==review["source_node"] and
            same_media(b["source_identity"],review["source_identity"]))
    if review["parent_generation"] is not None:
        require(parent is not None)
        validate_marker(parent)
        require(parent["generation"]==review["parent_generation"] and
                same_media(parent["candidate_identity"],review["source_identity"]))
    else:require(parent is None)
    require(audit.boot_references(tree,review["candidate_identity"]) is True)
    require(hashlib.sha256(tree.read("etc/machine-id",256).strip()).hexdigest()==review["candidate_identity"]["machine_sha256"])
    checked_runtime(tree,review["runtime_manifest"])
    marker=build_marker(review,review_pin,now or datetime.now(timezone.utc))
    # The stage must have a normal /var/lib; neither directory may escape.
    varlib=root/"var/lib"
    require(varlib.resolve(strict=True)==varlib and varlib.is_dir() and varlib.stat().st_dev==root.stat().st_dev)
    parent=_private_dir(varlib,"gway-box")
    directory=parent/"recovery"
    directory.mkdir(mode=0o700)
    _sync_dir(parent)
    marker_raw=audit.canonical(marker)+b"\n"
    _new_file(directory,"baseline.json",raw)
    _new_file(directory,"runtime-manifest.json",audit.canonical(review["runtime_manifest"]))
    _sync_dir(directory)
    _new_file(directory,"provenance.json",marker_raw)
    _sync_dir(directory)
    return {"status":"generation-evidence-prepared","generation":marker["generation"],
            "baseline_sha256":marker["baseline_sha256"],
            "marker_sha256":hashlib.sha256(marker_raw).hexdigest(),
            "runtime_manifest_sha256":marker["runtime_manifest_sha256"],
            "source_scope":b["scope"],"backup_admitted":False,"media_written":mounted is not None,
            "offline_verified":False,"boot_tested":False}

def status(tree,identity,marker_pin=None):
    audit.validate_identity(identity)
    if marker_pin is not None:audit.match(audit.SHA,marker_pin)
    result={"origin":"unknown","verified":False,"stage":"unverified","media_written":False}
    try:
        meta=tree.meta(MARKER)
        require(meta["type"]=="file" and meta["uid"]==0 and meta["mode"]==0o600)
        raw=tree.read(MARKER,MAX_MARKER)
        marker=validate_marker(json.loads(raw,object_pairs_hook=audit.pairs))
        if not same_media(marker["candidate_identity"],identity):
            return {**result,"reason":"marker-media-identity-mismatch"}
        if marker_pin is not None and hashlib.sha256(raw).hexdigest()!=marker_pin:
            return {**result,"reason":"marker-independent-pin-mismatch"}
        runtime_matches=None
        if marker["kind"]=="restore-derived":
            try:baseline=tree.read(BASELINE,audit.MAX_INPUT)
            except (OSError,ValueError):return {**result,"reason":"retained-baseline-unavailable"}
            if hashlib.sha256(baseline).hexdigest()!=marker["baseline_sha256"]:
                return {**result,"reason":"retained-baseline-digest-mismatch"}
            b=audit.validate_baseline(json.loads(baseline,object_pairs_hook=audit.pairs))
            if b["generation"]!=marker["generation"] or b["source_node"]!=marker["source_node"] or not same_media(b["source_identity"],marker["source_identity"]):
                return {**result,"reason":"retained-baseline-generation-mismatch"}
            try:
                manifest=json.loads(tree.read(RUNTIME_MANIFEST,audit.MAX_INPUT),object_pairs_hook=audit.pairs)
                require(type(manifest) is dict and MIN_RUNTIME<=set(manifest) and len(manifest)<=256 and
                        audit.digest(manifest)==marker["runtime_manifest_sha256"])
                for name,pin in manifest.items():
                    audit.relative(name);require(name.startswith(("scripts/","docs/recovery/")));audit.match(audit.SHA,pin)
            except (OSError,ValueError,TypeError,KeyError):return {**result,"reason":"retained-runtime-manifest-unavailable"}
            try:runtime_matches=checked_runtime(tree,manifest)
            except (OSError,ValueError):runtime_matches=False
        return {**result,"origin":marker["kind"],"verified":marker_pin is not None,
                "stage":"identity-and-independent-marker-pin-match" if marker_pin else "identity-match-local-marker",
                "generation":marker["generation"],"parent_generation":marker["parent_generation"],
                "created_at":marker["created_at"],"source_node":marker["source_node"],
                "runtime_matches_prepared_generation":runtime_matches,
                "reason":None if marker_pin else "independent-marker-pin-not-supplied"}
    except FileNotFoundError:
        try:legacy=tree.meta(LEGACY_RECEIPT)["type"]=="file"
        except (OSError,ValueError):legacy=False
        return {**result,"reason":"marker-absent","legacy_receipt_present":legacy}
    except (OSError,ValueError,KeyError,TypeError,RecursionError):
        return {**result,"reason":"marker-or-baseline-unavailable"}

def main(argv=None):
    parser=argparse.ArgumentParser(prog="gway-box backup provenance",
        description="Observe current SD provenance without modifying anything.")
    parser.add_argument("--marker-sha256")
    parser.add_argument("-j","--json",action="store_true")
    a=parser.parse_args(argv)
    try:
        tree=audit.Tree(Path("/"),Path("/boot/firmware"))
        identity=audit.filesystem_identity(tree,"live")
        result=status(tree,identity,a.marker_sha256)
        if a.json:print(json.dumps(result,sort_keys=True))
        else:
            print("SD provenance: "+result["origin"])
            if "generation" in result:
                print("Generation: "+result["generation"]+"; created: "+result["created_at"])
                print("Parent generation: "+(result["parent_generation"] or "unknown"))
            print("Independent provenance verification: "+("verified" if result["verified"] else "unverified"))
            if result.get("runtime_matches_prepared_generation") is not None:
                print("Prepared runtime: "+("matches" if result["runtime_matches_prepared_generation"] else "changed or unavailable"))
            if result.get("reason"):print("Reason: "+result["reason"])
        return 0 if result["verified"] else 4
    except (OSError,ValueError,KeyError,TypeError,RecursionError):
        print(json.dumps({"origin":"unknown","verified":False,"reason":"reviewed-identity-unavailable","media_written":False},sort_keys=True)
              if a.json else "SD provenance: unknown; reviewed identity unavailable")
        return 4

def prepare_main(argv=None):
    parser=argparse.ArgumentParser(prog="gway-box backup prepare-generation",
        description="Create pinned generation evidence in an explicitly reviewed private staging tree only.")
    parser.add_argument("--review",type=Path,required=True)
    parser.add_argument("--review-sha256",required=True)
    parser.add_argument("--baseline",type=Path,required=True)
    parser.add_argument("--parent-marker",type=Path)
    parser.add_argument("--root",type=Path,required=True)
    parser.add_argument("--firmware",type=Path,required=True)
    a=parser.parse_args(argv)
    try:
        review=audit.read_pinned(a.review,a.review_sha256)
        result=prepare(a.root,a.firmware,review,a.review_sha256,a.baseline,parent_marker=a.parent_marker)
        print(json.dumps(result,sort_keys=True));return 0
    except (OSError,ValueError,KeyError,TypeError,RecursionError):
        print(json.dumps({"status":"rejected","reason":"reviewed-generation-input-or-staging-unavailable","media_written":False},sort_keys=True))
        return 4

if __name__=="__main__":sys.exit(main())
