"""Read-only preflight of a declared offline dependency graph.

Checks a trusted bundle and its declared plan, not actual package-manager
metadata or installation effects. No commands from plans are executed.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

spec = importlib.util.spec_from_file_location(
    "bundle", Path(__file__).with_name("verify-offline-bundle.py"))
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)
ID = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
REV = re.compile(r"[0-9a-f]{40}\Z")
PAYLOAD_ROLES = {"component", "os-package", "python-wheel", "configuration"}


def preflight(root, expected_digest, mode, architecture, node=None, *, component_pins=None):
    root = Path(root)
    result = bundle.verify(root, expected_digest, mode, architecture, node)
    raw = bundle.read_regular(root, "manifest.json", bundle.MAX_MANIFEST)
    bundle.require(hashlib.sha256(raw).hexdigest() == expected_digest, "manifest changed")
    manifest = json.loads(raw, object_pairs_hook=bundle.unique_object)
    artifacts = {item["path"]: item for item in manifest["artifacts"]}
    plan_role = "install-plan" if mode == "provision" else "restore-plan"
    plans = [item for item in artifacts.values() if item["role"] == plan_role]
    bundle.require(len(plans) == 1, "exactly one plan required")
    plan_item = plans[0]
    raw = bundle.read_regular(root, plan_item["path"], bundle.MAX_MANIFEST)
    bundle.require(hashlib.sha256(raw).hexdigest() == plan_item["sha256"], "plan changed")
    plan = json.loads(raw, object_pairs_hook=bundle.unique_object)
    bundle.require(type(plan) is dict and set(plan) == {
        "schema_version", "mode", "architecture", "source_node", "packages", "roots"
    }, "invalid plan fields")
    bundle.require(type(plan["schema_version"]) is int and plan["schema_version"] == 1
                   and plan["mode"] == mode and plan["architecture"] == architecture
                   and plan["source_node"] == node, "plan identity mismatch")
    packages, roots = plan["packages"], plan["roots"]
    bundle.require(type(packages) is list and 0 < len(packages) <= 10000
                   and type(roots) is list and bool(roots), "invalid package graph")
    by_id, paths = {}, set()
    matched_pins = set()
    if component_pins is not None:
        bundle.require(type(component_pins) is dict and bool(component_pins)
                       and all(type(p) is str and type(v) is str and REV.fullmatch(v)
                               for p,v in component_pins.items()), "invalid independent component pins")
    for item in packages:
        bundle.require(type(item) is dict and set(item) ==
                       {"id", "path", "pin", "requires"}, "invalid package entry")
        key, path, pin, requires = (item[k] for k in ("id", "path", "pin", "requires"))
        bundle.require(type(key) is str and ID.fullmatch(key) and key not in by_id,
                       "invalid or duplicate package ID")
        bundle.require(type(path) is str and path in artifacts and path not in paths
                       and artifacts[path]["role"] in PAYLOAD_ROLES, "missing or duplicate payload")
        role = artifacts[path]["role"]
        bundle.require(type(pin) is str and (
            REV.fullmatch(pin) if role == "component" else pin == artifacts[path]["sha256"]),
            "invalid exact pin")
        if component_pins is not None and path in component_pins:
            bundle.require(role == "component" and pin == component_pins[path],
                           "independent component revision mismatch")
            matched_pins.add(path)
        bundle.require(type(requires) is list and all(type(x) is str and ID.fullmatch(x) for x in requires)
                       and len(set(requires)) == len(requires), "invalid dependency list")
        by_id[key] = requires
        paths.add(path)
    if component_pins is not None:
        bundle.require(matched_pins == set(component_pins), "independent component missing from plan")
    bundle.require(paths == {p for p,a in artifacts.items() if a["role"] in PAYLOAD_ROLES},
                   "unplanned payload")
    bundle.require(all(type(x) is str and x in by_id for x in roots)
                   and len(set(roots)) == len(roots), "missing or duplicate root")
    # DFS with explicit visiting state and iterative stack (no recursion limit).
    done, visiting, order = set(), set(), []
    for key in roots:
        stack = [(key, False)]
        while stack:
            current, expanded = stack.pop()
            if expanded:
                visiting.remove(current)
                done.add(current)
                order.append(current)
                continue
            if current in done:
                continue
            bundle.require(current in by_id and current not in visiting,
                           "missing dependency or cycle")
            visiting.add(current)
            stack.append((current, True))
            stack.extend((dep, False) for dep in reversed(by_id[current]))
    bundle.require(done == set(by_id), "unreachable package")
    return {**result, "status": "declared-plan-verified",
            "declared_graph_verified": True, "declared_package_count": len(done),
            "dependency_closure_verified": False, "install_authorized": False,
            "execution_performed": False, "boot_tested": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--mode", choices=sorted(bundle.ROLES), required=True)
    parser.add_argument("--architecture", choices=["arm64", "amd64"], required=True)
    parser.add_argument("--source-node")
    args = parser.parse_args(argv)
    try:
        result = preflight(args.directory, args.manifest_sha256, args.mode,
                           args.architecture, args.source_node)
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"status": "rejected", "reason": "invalid bundle or declared plan"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
