"""Validate a proposed required-resource inventory; never inspect or admit a node."""
import argparse
import json
from pathlib import Path
import re
import sys

METHODS = {"stable-tree", "git-worktree", "sqlite", "sqlite-discovery",
           "postgres-logical", "owner-contract"}
ID = re.compile(r"[a-z][a-z0-9-]{0,79}\Z")
LIMIT = 1024 * 1024


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def fields(value, expected):
    if type(value) is not dict or set(value) != set(expected):
        raise ValueError("invalid fields")


def identifier(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("invalid identifier")
    return value


def description(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 1000:
        raise ValueError("invalid description")


def sequence(value):
    if type(value) is not list or not 1 <= len(value) <= 1000:
        raise ValueError("invalid list")
    return value


def validate(data):
    fields(data, ("schema_version", "box_id", "resources", "groups", "unresolved"))
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError("unsupported version")
    identifier(data["box_id"])
    resources = {}
    for item in sequence(data["resources"]):
        fields(item, ("id", "owner", "method", "scope"))
        name = identifier(item["id"])
        identifier(item["owner"])
        description(item["scope"])
        if name in resources or item["method"] not in METHODS:
            raise ValueError("duplicate resource or unsupported method")
        resources[name] = item
    covered = set()
    groups = set()
    for group in sequence(data["groups"]):
        fields(group, ("id", "members", "required_evidence"))
        name = identifier(group["id"])
        if name in groups:
            raise ValueError("duplicate group")
        groups.add(name)
        description(group["required_evidence"])
        for member in sequence(group["members"]):
            member = identifier(member)
            if member not in resources or member in covered:
                raise ValueError("unknown or repeated resource membership")
            covered.add(member)
    if covered != set(resources):
        raise ValueError("uncovered required resources")
    for reason in sequence(data["unresolved"]):
        description(reason)
    return {"status": "inventory-validated", "resource_count": len(resources),
            "group_count": len(groups), "inventory_complete": False,
            "restore_verified": False, "backup_admitted": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    options = parser.parse_args(argv)
    try:
        with options.inventory.open("rb") as stream:
            raw = stream.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise ValueError("inventory too large")
        result = validate(json.loads(raw, object_pairs_hook=unique_pairs))
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"status": "rejected", "reason": "invalid inventory"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
