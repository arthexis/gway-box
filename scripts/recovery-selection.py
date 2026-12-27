"""Validate source-reviewed candidate resource selectors without inspecting a node.

This companion to the selected inventory and group graph records concrete
paths when known and explicit unresolved obligations for every required
resource. It is not an executable capture plan or proof of installed identity.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path, PurePosixPath
import re
import sys

spec = importlib.util.spec_from_file_location(
    "restore_contract", Path(__file__).with_name("verify-recovery-contract.py"))
contract = importlib.util.module_from_spec(spec)
spec.loader.exec_module(contract)
inventory = contract.inventory
SHA = re.compile(r"[a-f0-9]{64}\Z")
REVISION = re.compile(r"[a-f0-9]{40}\Z")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
PATH = re.compile(r"/[A-Za-z0-9._+@/-]{1,1023}\Z")
COMPANIONS = {"git-note", "git-bundles", "git-bare", "git-container"}
SELECTOR = COMPANIONS | {"sqlite", "file", "directory", "repository-parent", "discovery-root", "git-worktree"}
VOLATILE = tuple(PurePosixPath(p) for p in
                 ("/dev", "/proc", "/sys", "/run", "/tmp", "/var/tmp", "/media", "/mnt"))


def canonical_digest(data):
    raw = (json.dumps(data, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")
    return hashlib.sha256(raw).hexdigest()


def absolute_selector(path):
    if not isinstance(path, str) or not PATH.fullmatch(path):
        raise ValueError("invalid candidate selector")
    value = PurePosixPath(path)
    if (value.as_posix() != path or ".." in value.parts or "." in value.parts
            or "//" in path or value == PurePosixPath("/")
            or any(value == root or root in value.parents for root in VOLATILE)):
        raise ValueError("unsafe or noncanonical candidate selector")
    return value


def kindle_delegation(bindings, source):
    """Only the paired top-level data directories can change capture owner."""
    source = PurePosixPath(source)
    if source.name != "kindle-postbox":
        return ()
    kindle = bindings.get("kindle-state", {})
    work = bindings.get("worktrees", {})
    if (kindle.get("owner") != "kindle-postbox" or kindle.get("method") != "owner-contract"
            or work.get("method") != "git-worktree"
            or any(b.get("basis", {}).get("kind") != "owner-source" for b in (kindle, work))):
        return ()
    directories = {PurePosixPath(x["path"]) for x in kindle["selectors"] if x["kind"] == "directory"}
    names = ("state", "devices")
    return names if all(source / name in directories for name in names) else ()


def validate(data, graph, selection):
    order = contract.order_groups(data, graph)
    inventory.fields(selection, ("schema_version", "box_id", "inventory_sha256",
                                 "dependencies_sha256", "bindings", "unresolved"))
    if (type(selection["schema_version"]) is not int or selection["schema_version"] != 1
            or selection["box_id"] != data["box_id"]
            or not isinstance(selection["inventory_sha256"], str)
            or not SHA.fullmatch(selection["inventory_sha256"])
            or selection["inventory_sha256"] != canonical_digest(data)
            or not isinstance(selection["dependencies_sha256"], str)
            or not SHA.fullmatch(selection["dependencies_sha256"])
            or selection["dependencies_sha256"] != canonical_digest(graph)):
        raise ValueError("selected inventory or graph binding mismatch")
    for reason in inventory.sequence(selection["unresolved"]):
        inventory.description(reason)
    resources = {row["id"]: row for row in data["resources"]}
    covered = set()
    paths = {}
    candidate_count = 0
    for row in inventory.sequence(selection["bindings"]):
        fields = ("id", "owner", "method", "basis", "selectors", "unresolved")
        grouped = isinstance(row, dict) and "git_layout" in row
        archive = isinstance(row, dict) and "kindle_disposition" in row
        inventory.fields(row, fields + (("git_layout",) if grouped else ())
                         + (("kindle_disposition",) if archive else ()))
        if archive and (row["id"] != "kindle-state" or row["owner"] != "kindle-postbox"
                        or row["method"] != "owner-contract"
                        or row["kindle_disposition"] != "archive-only-v1"):
            raise ValueError("invalid Kindle archival disposition")
        if grouped:
            layout = row["git_layout"]
            fields = ("inactive", "owner") if "owner" in layout else ("inactive",)
            if "transfer" in layout:
                if layout["transfer"] != "direct-v1":
                    raise ValueError("unknown Git transfer")
                fields += ("transfer",)
            inventory.fields(layout, fields + (("exceptions",) if "exceptions" in layout else ())
                             + (("shared_pre_push",) if "shared_pre_push" in layout else ()))
            if "owner" in layout:
                owner = layout["owner"]
                if (type(owner) is not list or len(owner) != 2 or
                        any(type(i) is not int or not 0 < i < 2**32-1 for i in owner)):
                    raise ValueError("invalid Git owner")
            pins = layout["inactive"]
            if (row["id"] != "worktrees" or row["method"] != "git-worktree"
                    or type(pins) is not list or len(pins) > 1000
                    or any(type(x) is not str or not SHA.fullmatch(x) for x in pins)
                    or len(set(pins)) != len(pins)):
                raise ValueError("invalid Git registration review")
        key = inventory.identifier(row["id"])
        if key in covered or key not in resources:
            raise ValueError("unknown or duplicate resource selection")
        expected = resources[key]
        if (row["owner"], row["method"]) != (expected["owner"], expected["method"]):
            raise ValueError("resource owner or capture method mismatch")
        covered.add(key)
        # These are evidence *origins*, not actual installed admission.
        basis = row["basis"]
        if not isinstance(basis, dict) or "kind" not in basis:
            raise ValueError("candidate provenance missing")
        if basis["kind"] == "owner-source":
            inventory.fields(basis, ("kind", "repository", "revision"))
            if (not isinstance(basis["repository"], str) or not REPO.fullmatch(basis["repository"])
                    or not isinstance(basis["revision"], str) or not REVISION.fullmatch(basis["revision"])):
                raise ValueError("owner source must be exact-pinned")
        elif basis["kind"] in ("historical-inventory", "unresolved"):
            inventory.fields(basis, ("kind",))
        else:
            raise ValueError("unknown candidate provenance")
        for reason in inventory.sequence(row["unresolved"]):
            inventory.description(reason)
        selectors = row["selectors"]
        if type(selectors) is not list or len(selectors) > (512 if grouped else 100):
            raise ValueError("invalid candidate selectors")
        if (not selectors) != (basis["kind"] == "unresolved"):
            raise ValueError("selector availability/provenance mismatch")
        kinds = []
        labels = set()
        for item in selectors:
            inventory.fields(item, ("id", "kind", "path"))
            label = inventory.identifier(item["id"])
            if label in labels or item["kind"] not in SELECTOR:
                raise ValueError("duplicate selector or unknown selector kind")
            labels.add(label)
            candidate = absolute_selector(item["path"])
            if candidate in paths:
                raise ValueError("duplicate or overlapping candidate selectors")
            paths[candidate] = (key, item["kind"])
            if len(paths) > 1000:
                raise ValueError("candidate selector bound exceeded")
            kinds.append(item["kind"])
        if grouped and "exceptions" in layout:
            reviews = layout["exceptions"]
            trees = {x["id"] for x in selectors if x["kind"] == "git-worktree"}
            if ("owner" not in layout or type(reviews) is not dict or not reviews
                    or not set(reviews) <= trees):
                raise ValueError("invalid Git exception scope")
            for review in reviews.values():
                inventory.fields(review, ("source", "restored"))
                if any(type(v) is not str or not SHA.fullmatch(v) for v in review.values()):
                    raise ValueError("invalid Git exception evidence")
        if grouped and "shared_pre_push" in layout:
            hook = layout["shared_pre_push"]
            inventory.fields(hook, ("path", "members") + (("sha256",) if "sha256" in hook else ()))
            trees = {x["id"] for x in selectors if x["kind"] == "git-worktree"}
            target = absolute_selector(hook["path"])
            members = hook["members"]
            if (layout.get("transfer") != "direct-v1" or "owner" not in layout
                    or target.parts[-4:] != (".config", "git", "arthexis", "pre-push")
                    or ("sha256" in hook and (type(hook["sha256"]) is not str or not SHA.fullmatch(hook["sha256"])))
                    or type(members) is not list or not members
                    or any(type(x) is not str for x in members)
                    or members != sorted(set(members)) or not set(members) <= trees
                    or any(target == absolute_selector(x["path"]) or absolute_selector(x["path"]) in target.parents
                           for x in selectors)):
                raise ValueError("invalid reviewed shared pre-push hook")
        if archive and (basis["kind"] != "owner-source" or not selectors
                        or set(kinds) - {"directory", "file"}):
            raise ValueError("archive-only requires exact owner-selected files")
        if set(kinds) & COMPANIONS and not grouped:
            raise ValueError("companions require an explicit Git set")
        if grouped and (basis["kind"] != "owner-source" or "git-worktree" not in kinds
                        or set(kinds) - COMPANIONS - {"git-worktree"}):
            raise ValueError("Git layout requires exact owner worktrees")
        if selectors:
            method = row["method"]
            if method == "sqlite" and kinds != ["sqlite"]:
                raise ValueError("SQLite binding requires one exact database path")
            if method == "sqlite-discovery" and not (
                    kinds == ["discovery-root"] or
                    (basis["kind"] == "owner-source" and set(kinds) == {"sqlite"})):
                raise ValueError("SQLite discovery requires one root or exact owner-selected databases")
            if method == "git-worktree" and not (
                    kinds == ["repository-parent"] or
                    (basis["kind"] == "owner-source" and (grouped or set(kinds) == {"git-worktree"}))):
                raise ValueError("worktrees require enumeration or exact owner-selected worktrees")
            if method=="owner-contract" and basis["kind"]=="owner-source" and set(kinds)=={"sqlite"}:
                pass  # Exact owner snapshot, subject to installed SQLite coverage.
            elif method in {"stable-tree", "owner-contract", "postgres-logical"} and not set(kinds) <= {
                    "directory", "file"}:
                raise ValueError("owner selection must use explicit file/directory scopes")
            candidate_count += 1
    if covered != set(resources):
        raise ValueError("missing required resource selection")
    bindings = {b["id"]: b for b in selection["bindings"]}
    for child, owner in paths.items():
        for parent in child.parents:
            if parent not in paths:
                continue
            if (paths[parent] != ("worktrees", "git-worktree")
                    or owner != ("kindle-state", "directory") or parent != child.parent
                    or child.name not in kindle_delegation(bindings, parent)):
                raise ValueError("duplicate or overlapping candidate selectors")
    return {"status": "candidate-selection-validated", "box_id": data["box_id"],
            "resource_count": len(resources), "group_count": len(order),
            "resources_with_candidate_paths": candidate_count, "candidate_path_count": len(paths),
            "resources_without_paths": len(resources) - candidate_count,
            "inventory_complete": False, "installed_paths_verified": False,
            "owner_contracts_verified": False, "backup_admitted": False,
            "restore_verified": False, "activation_authorized": False}


def read(path):
    with Path(path).open("rb") as src:
        raw = src.read(inventory.LIMIT + 1)
    if len(raw) > inventory.LIMIT:
        raise ValueError("selection metadata too large")
    return json.loads(raw, object_pairs_hook=inventory.unique_pairs)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory", type=Path)
    p.add_argument("dependencies", type=Path)
    p.add_argument("selection", type=Path)
    args = p.parse_args(argv)
    try:
        result = validate(read(args.inventory), read(args.dependencies), read(args.selection))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"status": "rejected", "reason": "invalid candidate resource selection"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
