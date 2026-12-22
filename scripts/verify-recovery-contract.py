"""Verify a proposed restore dependency graph inside an authenticated recovery bundle.

The graph is review evidence only. It never executes a restore, acquires a
reservation, or promotes a generation. All paths use the existing verifier.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


inventory = load("recovery-inventory")
bundle = load("verify-offline-bundle")
INVENTORY = "recovery/inventory.json"
DEPENDENCIES = "recovery/dependencies.json"
SELECTION = "recovery/selection.json"


def order_groups(data, plan):
    inventory.validate(data)
    inventory.fields(plan, ("schema_version", "box_id", "groups"))
    if (type(plan["schema_version"]) is not int or plan["schema_version"] != 1
            or plan["box_id"] != data["box_id"]):
        raise ValueError("restore graph identity mismatch")
    expected = {g["id"] for g in data["groups"]}
    by_id = {}
    for row in inventory.sequence(plan["groups"]):
        inventory.fields(row, ("id", "requires"))
        key = inventory.identifier(row["id"])
        requires = row["requires"]
        if (key not in expected or key in by_id or type(requires) is not list
                or len(requires) > len(expected)):
            raise ValueError("unknown or duplicate group")
        dependencies = [inventory.identifier(dep) for dep in requires]
        if (len(set(dependencies)) != len(dependencies) or key in dependencies
                or not set(dependencies) <= expected):
            raise ValueError("invalid dependency")
        by_id[key] = set(dependencies)
    if set(by_id) != expected:
        raise ValueError("missing restore groups")
    # Deterministic iterative topological order, bounded by inventory limits.
    remaining = set(by_id)
    done = set()
    order = []
    ancestors = {}
    while remaining:
        ready = sorted(key for key in remaining if by_id[key] <= done)
        if not ready:
            raise ValueError("restore dependency cycle")
        for key in ready:
            ancestors[key] = set(by_id[key])
            for dep in by_id[key]:
                ancestors[key].update(ancestors[dep])
            order.append(key)
        done.update(ready)
        remaining.difference_update(ready)
    # These are known minimum ordering constraints, not a proof that the
    # owner-specific dependency inventory is complete.
    if "system-rebuild" in expected:
        if any("system-rebuild" not in ancestors[key]
               for key in expected - {"system-rebuild"}):
            raise ValueError("system prerequisites missing")
    if {"reports-replay", "charging-recovery"} <= expected:
        if "charging-recovery" not in ancestors["reports-replay"]:
            raise ValueError("reports requires recovered charging state")
    if {"kindle-replay", "developer-continuation"} <= expected:
        if "developer-continuation" not in ancestors["kindle-replay"]:
            raise ValueError("Kindle requires restored worktrees")
    return order


def verify(root, expected_digest, architecture, node):
    root = Path(root)
    result = bundle.verify(root, expected_digest, "recover", architecture, node)
    raw = bundle.read_regular(root, "manifest.json", bundle.MAX_MANIFEST)
    bundle.require(hashlib.sha256(raw).hexdigest() == expected_digest, "manifest changed")
    manifest = json.loads(raw, object_pairs_hook=bundle.unique_object)
    entries = {row["path"]: row for row in manifest["artifacts"]}

    def read_metadata(path):
        row = entries.get(path)
        bundle.require(row is not None and row["role"] == "metadata",
                       "required recovery metadata missing")
        raw = bundle.read_regular(root, path, inventory.LIMIT)
        bundle.require(len(raw) == row["size"] and
                       hashlib.sha256(raw).hexdigest() == row["sha256"],
                       "recovery metadata changed")
        return json.loads(raw, object_pairs_hook=inventory.unique_pairs)

    data = read_metadata(INVENTORY)
    plan = read_metadata(DEPENDENCIES)
    order = order_groups(data, plan)
    bundle.require(data["box_id"] == node, "inventory source node mismatch")
    selection = {"candidate_selection_verified": False}
    if SELECTION in entries:
        selected = load("recovery-selection").validate(data, plan, read_metadata(SELECTION))
        selection = {"candidate_selection_verified": True,
                     "candidate_path_count": selected["candidate_path_count"],
                     "resources_with_candidate_paths": selected["resources_with_candidate_paths"],
                     "resources_without_paths": selected["resources_without_paths"]}
    return {**result, **selection, "status": "restore-contract-verified",
            "declared_restore_order": order, "declared_graph_verified": True,
            "installed_paths_verified": False,
            "inventory_complete": False, "owner_contracts_verified": False,
            "restore_verified": False, "backup_admitted": False,
            "production_last_good": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--architecture", choices=("arm64", "amd64"), required=True)
    parser.add_argument("--source-node", required=True)
    args = parser.parse_args(argv)
    try:
        result = verify(args.directory, args.manifest_sha256, args.architecture, args.source_node)
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"status": "rejected", "reason": "invalid recovery contract"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
