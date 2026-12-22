"""Offline recovery provider v1. No imports from packages or live admission."""
import hashlib
import json
import re
from collections import defaultdict
from graphlib import TopologicalSorter, CycleError

API = 1
BASE = "system-rebuild"
METHODS = {"stable-tree", "git-worktree", "sqlite", "sqlite-discovery",
           "postgres-logical", "owner-contract"}
LIMIT = 2**63 - 1


def require(ok, message):
    if not ok:
        raise ValueError(message)


def fields(row, names):
    require(type(row) is dict and set(row) == set(names.split()), "invalid fields")


def identifier(value):
    require(type(value) is str and re.fullmatch("[a-z][a-z0-9-]{0,79}", value),
            "invalid identifier")
    return value


def ids(values):
    require(type(values) is list and len(values) <= 1000, "invalid list")
    result = {identifier(item) for item in values}
    require(len(result) == len(values), "duplicate identifier")
    return result


def digest(data):
    require(type(data) is bytes and data, "missing package bytes")
    return hashlib.sha256(data).hexdigest()


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "duplicate JSON key")
    return result


def manifest(name, raw, package, trusted):
    """trusted comes from the independently authenticated local release catalog."""
    fields(trusted, "manifest_sha256 package_sha256")
    require(digest(raw) == trusted["manifest_sha256"] and len(raw) <= 1048576,
            "manifest pin or size")
    require(digest(package) == trusted["package_sha256"], "package pin")
    row = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    fields(row, "api id package_sha256 requires resources capacity")
    require(type(row["api"]) is int and row["api"] == API, "incompatible API")
    require(identifier(row["id"]) == name and row["package_sha256"] ==
            trusted["package_sha256"], "provider identity")
    require(name not in ids(row["requires"]), "self dependency")
    claims = row["resources"]
    require(type(claims) is dict and 0 < len(claims) <= 1000, "missing claims")
    for key, method in claims.items():
        identifier(key)
        require(type(method) is str and method in METHODS, "unsupported method")
    cap = row["capacity"]
    fields(cap, "capture_bytes capture_inodes restore_bytes restore_inodes "
                "temporary_bytes temporary_inodes")
    for key, value in cap.items():
        minimum = 0 if key.startswith("temporary_") else 1
        require(type(value) is int and minimum <= value <= LIMIT, "invalid bound")
    return row


def preview(profile, observations, catalog, packages):
    """Use complete independently collected inputs. Return an inert plan only."""
    fields(profile, "required optional resources")
    required, optional = ids(profile["required"]), ids(profile["optional"])
    require(BASE in required and not required & optional, "invalid role")
    scope = required | optional
    expected = profile["resources"]
    require(type(expected) is dict and set(expected) == scope, "missing resource profile")
    for names in expected.values():
        require(ids(names), "empty resource profile")
    require(all(type(m) is dict for m in (observations, catalog, packages))
            and set(observations) == scope and set(packages) <= scope
            and set(catalog) <= scope, "inventory mismatch")
    graph, claims, omitted, pins = {}, {}, {}, {}
    totals = defaultdict(int)
    for name in sorted(scope):
        obs = observations[name]
        fields(obs, "installed persistent previous")
        require(all(type(v) is bool for v in obs.values()), "unknown evidence")
        if not obs["installed"]:
            require(name in optional and not obs["persistent"] and not obs["previous"]
                    and name not in packages, "required, conflicting or orphan state")
            omitted[name] = "absent with no persistent or prior state"
            continue
        require(name in catalog and name in packages, "missing provider")
        item = packages[name]
        fields(item, "manifest package")
        row = manifest(name, item["manifest"], item["package"], catalog[name])
        require(set(row["resources"]) == set(expected[name]), "resource coverage")
        pins[name] = dict(catalog[name])
        graph[name] = sorted(row["requires"])
        for key, method in row["resources"].items():
            require(key not in claims, "duplicate resource claim")
            claims[key] = {"owner": name, "method": method}
        for unit in ("bytes", "inodes"):
            cap = row["capacity"]
            totals[unit] += (cap["capture_" + unit] + 2 * cap["restore_" + unit]
                             + cap["temporary_" + unit])
            require(totals[unit] <= LIMIT, "capacity overflow")
    require(not graph[BASE], "baseline cannot depend on apps")
    for name, deps in graph.items():
        require(set(deps) <= graph.keys(), "missing dependency")
        if name != BASE and BASE not in deps:
            deps.append(BASE)
    try:
        order = list(TopologicalSorter(graph).static_order())
    except CycleError as exc:
        raise ValueError("dependency cycle") from exc
    return {"api": API, "admitted": False, "order": order, "requires": graph,
            "claims": claims, "omitted": omitted, "pins": pins,
            "provider_subtotal": dict(totals)}


def exercise(provider, resources, expected, *, interrupt=False):
    """Owner CI only. Use disposable fixtures and an independent expected digest map."""
    keys = ids(resources)
    require(keys and type(expected) is dict and set(expected) == keys and
            all(type(v) is str and re.fullmatch("[0-9a-f]{64}", v)
                for v in expected.values()), "invalid fixture oracle")
    require(ids(provider.discover()) == keys, "incomplete discovery")
    require(provider.admit() is True, "admission deferred")
    lease = provider.reserve()
    require(lease is not None and lease is not False, "reservation deferred")
    try:
        snapshot = provider.capture(lease)
        if interrupt:
            require(provider.reconcile(lease) is True, "unreconciled capture")
            return
        restored = provider.restore(lease, snapshot)
        require(provider.verify(lease, restored) == expected, "restore mismatch")
    finally:
        require(provider.release(lease) is True, "release failed")
