"""Validate a candidate observation and route unresolved evidence to owners.

Read-only review, not attestation, installed inventory completion, capture
admission, or permission to inspect additional paths.
"""
import argparse
from collections import Counter
import datetime
import importlib.util
import json
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location(
    "recovery_selection", Path(__file__).with_name("recovery-selection.py"))
selection = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selection)
inventory = selection.inventory

FALSE_FLAGS = (
    "node_identity_verified", "installed_paths_verified", "inventory_complete",
    "owner_contracts_verified", "backup_admitted", "restore_verified",
    "activation_authorized",
)
PRESENT = "present-metadata-only"
STATUSES = {
    PRESENT, "missing", "inaccessible", "wrong-type", "symlink-not-followed",
    "cross-device-not-inspected", "metadata-changed", "metadata-error",
    "deadline-exceeded", "enumeration-bound",
}
UNCERTAINTIES = (STATUSES - {PRESENT}) | {
    "depth-bound", "unsupported-git-marker", "special-entry-not-opened",
}
ENUM_COUNTS = {
    "repository-parent": {
        "git_directory_candidates", "git_file_candidates", "other_directories",
        "other_regular_entries",
    },
    "discovery-root": {"database_name_candidates", "sidecar_name_candidates"},
}
REVIEW_STATES = (
    "selector-required", "candidate-reconciliation-required", "owner-review-required",
)


def counts(value, allowed, maximum):
    if type(value) is not dict or set(value) - allowed:
        raise ValueError("invalid observation count fields")
    if any(type(count) is not int or not 1 <= count <= maximum
           for count in value.values()):
        raise ValueError("invalid observation counts")
    return sum(value.values())


def utc(value):
    if type(value) is not str or len(value) > 40:
        raise ValueError("invalid observation timestamp")
    parsed = datetime.datetime.fromisoformat(value)
    if (parsed.tzinfo is None or parsed.utcoffset() != datetime.timedelta(0)
            or parsed.isoformat() != value):
        raise ValueError("observation timestamp must be canonical UTC")
    return parsed


def inspect_selector(candidate, observed):
    if type(observed) is not dict:
        raise ValueError("invalid selector observation")
    status = observed.get("status")
    if type(status) is not str or status not in STATUSES:
        raise ValueError("unknown selector observation status")
    kind = candidate["kind"]
    enumerated = status == PRESENT and kind in ENUM_COUNTS
    expected = ("id", "kind", "status", "enumeration") if enumerated else (
        "id", "kind", "status")
    inventory.fields(observed, expected)
    if observed["id"] != candidate["id"] or observed["kind"] != kind:
        raise ValueError("candidate selector mismatch")
    incomplete = status != PRESENT
    total = 0
    if enumerated:
        enumeration = observed["enumeration"]
        inventory.fields(enumeration, (
            "counts", "limits_or_uncertainties", "bounded_enumeration_complete",
            "owner_discovery_verified"))
        total = counts(enumeration["counts"], ENUM_COUNTS[kind], 10000)
        counts(enumeration["limits_or_uncertainties"], UNCERTAINTIES, 100000)
        if (type(enumeration["bounded_enumeration_complete"]) is not bool
                or enumeration["bounded_enumeration_complete"]
                != (not enumeration["limits_or_uncertainties"])
                or enumeration["owner_discovery_verified"] is not False):
            raise ValueError("invalid enumeration claims")
        incomplete = not enumeration["bounded_enumeration_complete"]
    return incomplete, total


def review(data, graph, plan, observation):
    selection.validate(data, graph, plan)
    inventory.fields(observation, (
        "schema_version", "status", "box_id", "scope", "started_at", "observed_at",
        "elapsed_ms", "inventory_sha256", "dependencies_sha256", "selection_sha256",
        "candidate_status_counts", "resources", *FALSE_FLAGS))
    if (type(observation["schema_version"]) is not int
            or observation["schema_version"] != 1
            or observation["status"] != "candidate-metadata-observed"
            or observation["scope"] not in ("fixture-root", "installed-root")
            or observation["box_id"] != data["box_id"]
            or any(observation[flag] is not False for flag in FALSE_FLAGS)
            or type(observation["elapsed_ms"]) is not int
            or not 0 <= observation["elapsed_ms"] <= 10**12):
        raise ValueError("invalid or overclaimed observation")
    for key, value in (
            ("inventory_sha256", data), ("dependencies_sha256", graph),
            ("selection_sha256", plan)):
        if observation[key] != selection.canonical_digest(value):
            raise ValueError("observation binding mismatch")
    if utc(observation["observed_at"]) < utc(observation["started_at"]):
        raise ValueError("observation timestamps reversed")
    rows = observation["resources"]
    if type(rows) is not list or len(rows) != len(plan["bindings"]):
        raise ValueError("incomplete resource observations")

    actual = Counter()
    total_enumerated = 0
    by_resource = {}
    for binding, row in zip(plan["bindings"], rows):
        inventory.fields(row, ("resource", "selectors", "status", "resource_resolved"))
        candidates = binding["selectors"]
        expected_status = "candidate-observation-attempted" if candidates else "no-candidate-path"
        observed = row["selectors"]
        if (row["resource"] != binding["id"] or row["status"] != expected_status
                or row["resource_resolved"] is not False or type(observed) is not list
                or len(observed) != len(candidates)):
            raise ValueError("resource observation mismatch")
        statuses = Counter()
        uncertain = False
        for candidate, result in zip(candidates, observed):
            incomplete, count = inspect_selector(candidate, result)
            total_enumerated += count
            uncertain |= incomplete
            statuses[result["status"]] += 1
        actual.update(statuses)
        state = ("selector-required" if not candidates else
                 "candidate-reconciliation-required" if uncertain else
                 "owner-review-required")
        by_resource[binding["id"]] = {
            "resource": binding["id"], "owner": binding["owner"],
            "method": binding["method"], "review_state": state,
            "selector_status_counts": dict(sorted(statuses.items())),
            "resource_resolved": False,
        }
    counts(observation["candidate_status_counts"], STATUSES, 1000)
    if (observation["candidate_status_counts"] != dict(actual)
            or total_enumerated > 10000):
        raise ValueError("inconsistent observation totals")

    # Keep the existing restore graph order. No owner/group can be deemed
    # ready: metadata observation alone is not a selected capture contract.
    groups = {group["id"]: group for group in data["groups"]}
    order = selection.contract.order_groups(data, graph)
    report = []
    totals = Counter()
    for group_id in order:
        members = [by_resource[member] for member in groups[group_id]["members"]]
        states = Counter(member["review_state"] for member in members)
        totals.update(states)
        report.append({
            "group": group_id, "review_state_counts": dict(sorted(states.items())),
            "resources": members, "group_resolved": False,
        })
    return {
        "schema_version": 1, "status": "candidate-observation-review-required",
        "box_id": data["box_id"], "observation_scope": observation["scope"],
        "observation_sha256": selection.canonical_digest(observation),
        "inventory_sha256": observation["inventory_sha256"],
        "dependencies_sha256": observation["dependencies_sha256"],
        "selection_sha256": observation["selection_sha256"],
        "resource_review_counts": {state: totals[state] for state in REVIEW_STATES},
        "groups": report, "observation_structure_verified": True,
        "observation_attested": False,
        **{flag: False for flag in FALSE_FLAGS},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("dependencies", type=Path)
    parser.add_argument("selection", type=Path)
    parser.add_argument("observation", type=Path)
    args = parser.parse_args(argv)
    try:
        result = review(*(selection.read(path) for path in (
            args.inventory, args.dependencies, args.selection, args.observation)))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"status": "rejected", "reason": "invalid observation review input"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
