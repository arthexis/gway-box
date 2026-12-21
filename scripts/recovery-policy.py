"""Strict local validation for the committed recovery-policy v1 schema.

A deliberately limited validator for the schema keywords used by GWay Box.
Unsupported schema features fail closed. No remote schema resolution.
"""
import json
from pathlib import Path
import re
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

SCHEMA_PATH = Path(__file__).resolve().parents[1] / "docs/recovery/policy-v1.schema.json"
KEYWORDS = {"$schema", "title", "type", "const", "enum", "additionalProperties",
            "required", "properties", "pattern", "minimum", "maximum",
            "minLength", "items", "uniqueItems"}
TYPES = {"object": dict, "array": list, "integer": int, "boolean": bool, "string": str}


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate policy key")
        result[key] = value
    return result


def parse(raw):
    value = json.loads(raw, object_pairs_hook=reject_duplicates,
                      parse_constant=lambda _: reject_constant())

    return defaults(value)


def defaults(value):
    if type(value) is dict and type(value.get("storage")) is dict:
        storage = value["storage"]
        if "generation_strategy" not in storage:
            return {**value, "storage": {**storage, "generation_strategy": "single-reader"}}
    return value


def reject_constant():
    raise ValueError("non-JSON constant")


def equal(a, b):
    return type(a) is type(b) and a == b


def check(value, schema, path="$"):
    def require(condition, reason):
        if not condition:
            raise ValueError(f"{path}: {reason}")

    require(type(schema) is dict and not set(schema) - KEYWORDS, "unsupported schema keyword")
    if "type" in schema:
        expected = TYPES.get(schema["type"])
        require(expected is not None and type(value) is expected, "wrong type")
    if "const" in schema:
        require(equal(value, schema["const"]), "required constant")
    if "enum" in schema:
        require(any(equal(value, entry) for entry in schema["enum"]), "unknown option")
    if type(value) is dict:
        fields = schema.get("properties", {})
        require(set(schema.get("required", ())) <= value.keys(), "missing field")
        if schema.get("additionalProperties") is False:
            require(value.keys() <= fields.keys(), "unknown field")
        for key in value.keys() & fields.keys():
            check(value[key], fields[key], f"{path}.{key}")
    if type(value) is list:
        if "items" in schema:
            for index, item in enumerate(value):
                check(item, schema["items"], f"{path}[{index}]")
        if schema.get("uniqueItems") is True:
            canonical = [json.dumps(item, sort_keys=True) for item in value]
            require(len(set(canonical)) == len(canonical), "duplicate array item")
    if type(value) is str:
        if "pattern" in schema:
            require(re.search(schema["pattern"], value) is not None, "invalid format")
        if "minLength" in schema:
            require(len(value) >= schema["minLength"], "empty string")
    if type(value) is int:
        if "minimum" in schema:
            require(value >= schema["minimum"], "below minimum")
        if "maximum" in schema:
            require(value <= schema["maximum"], "above maximum")


def validate(policy):
    schema = parse(SCHEMA_PATH.read_bytes())
    policy = defaults(policy)
    check(policy, schema)
    storage = policy["storage"]
    single = storage["generation_strategy"] == "single-reader"
    if storage["preserve_last_good"] is not (not single):
        raise ValueError("storage strategy must explicitly match last-good retention")
    schedule = policy["schedule"]
    try:
        zone = ZoneInfo(schedule["timezone"])
        start = datetime.strptime(schedule["time"], "%H:%M").time()
        end = datetime.strptime(schedule["window_end"], "%H:%M").time()
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ValueError("invalid schedule time or timezone") from exc
    if start >= end:
        raise ValueError("only nonempty same-day schedule windows are supported")
    return zone, start, end
