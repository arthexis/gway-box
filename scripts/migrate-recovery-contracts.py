"""Review v21 or recurring owner contracts offline. Never import the site or install output."""
import argparse
import ast
import copy
import importlib.util
import json
import math
import pwd
import sys
import re
from pathlib import Path
import warnings

spec = importlib.util.spec_from_file_location("composer", Path(__file__).with_name("compose-recovery-dispatch.py"))
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
require = c.require

# Match complete expressions in named functions. In particular never rewrite
# receipt/producer/consistency expiries, or accept an unknown lease dialect.
RULES = (
    ("recheck", "need(time.time() < cfg['valid_until'] and time.time() >= cfg['valid_from'])",
     "need(read(path) == cfg and _box_attempt.contract(group, cfg))"),
    ("verify_services", "sha(f, lambda: None) == expected['sha256']",
     "_box_attempt.service(group, unit, expected, sha(f, lambda: None))"),
    ("cfg", "need(value['valid_from'] <= time.time() < value['valid_until'])",
     "need(_box_attempt.contract(group, value))"),
    ("archive_boundary_recheck", "need(self.active and config['valid_from'] <= time.time() < config['valid_until'])",
     "need(self.active and _box_attempt.contract(group, config))"),
)


RESOURCE_RULES = (
    ("validate_identity", "p.resolve(strict=True) == p and p.is_file() and sha(p, lambda: None) == x",
     "_box_attempt.resource(p, 'executable')"),
    ("verify_services", "sha(f, lambda: None) == expected['sha256']",
     "_box_attempt.resource(f, 'service')"),
    ("client_only_proof", "need(sha(source, guard) == item['sha256'])",
     "_box_consumer = _box_attempt.resource(source, 'configuration', guard)"),
    ("client_only_proof", "sha(restored, guard) == item['sha256']",
     "_box_attempt.candidate(sha(restored, guard), _box_consumer)"),
    ("client_only_proof", "rows.append([item['id'], item['sha256']])",
     "rows.append([item['id'], _box_consumer])"),
    ("client_only_proof", "set(item) == {'id','path','sha256','reviewed_no_local_server'}",
     "set(item) in ({'id','path','reviewed_no_local_server'}, "
     "{'id','path','sha256','reviewed_no_local_server'})"),
)


def interpreter_gates(nodes, edits, offsets):
    # A literal is eligible only when the checked file can be traced to
    # an explicit versioned interpreter pathname in this same function.
    assigned = {}
    for node in nodes:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assigned.setdefault(target.id, []).append(node.value)
    for node in nodes:
        if not (isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], ast.Eq)):
            continue
        call, pin = node.left, node.comparators[0]
        if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name) and call.func.id == "sha"
                and call.args and isinstance(pin, ast.Constant) and type(pin.value) is str
                and re.fullmatch("[0-9a-f]{64}", pin.value)):
            continue
        source = call.args[0]
        if isinstance(source, ast.Name) and len(assigned.get(source.id, [])) == 1:
            source = assigned[source.id][0]
        if not any(isinstance(n, ast.Constant) and type(n.value) is str
                   and re.fullmatch(r"(?:/?usr/bin/)?python3[.][0-9]+", n.value) for n in ast.walk(source)):
            continue
        replacement = f"_box_attempt.interpreter_digest({ast.unparse(call.args[0])})"
        edits.append((offsets[pin.lineno-1]+pin.col_offset,
                      offsets[pin.end_lineno-1]+pin.end_col_offset, replacement.encode()))


def durable_scopes(raw):
    """Rewrite only review clocks in authenticated owner proofs, never lease clocks."""
    offsets = [0]
    for line in raw.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    edits = []
    scopes = {"disposition_proof": "disposition", "client_only_proof": "client"}
    for fn in ast.walk(ast.parse(raw)):
        if not isinstance(fn, ast.FunctionDef):
            continue
        # Do not inherit the surrounding scope in a nested callback.
        nodes = []
        pending = list(fn.body)
        while pending:
            node = pending.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            nodes.append(node)
            pending.extend(ast.iter_child_nodes(node))
        interpreter_gates(nodes, edits, offsets)
        if fn.name == "exports" and "csms_package_sha256" in ast.unparse(fn):
            # Only the isolated unprivileged replay dialect is eligible.
            flags = [x.value for x in ast.walk(fn) if isinstance(x, ast.Constant)
                     and type(x.value) is str]
            require(all(x in flags for x in ("/usr/bin/bwrap", "--unshare-all", "--clearenv",
                    "--uid", "--gid", "65534", "--cap-drop", "ALL")))
            for old, new in (
                ("cfg['executables'][str(module/'ocpp_csms/export_contract.py')]",
                 "_box_attempt.resource(module/'ocpp_csms/export_contract.py', 'executable', guard)"),
                ("hashlib.file_digest(pack,'sha256').hexdigest()==cfg['csms_package_sha256']",
                 "_box_attempt.export_snapshot(module, hashlib.file_digest(pack,'sha256').hexdigest())"),
            ):
                pattern = ast.dump(ast.parse(old, mode="eval").body)
                found = [x for x in ast.walk(fn) if isinstance(x, (ast.Subscript, ast.Compare))
                         and ast.dump(x) == pattern]
                require(len(found) == 1)
                x = found[0]
                edits.append((offsets[x.lineno-1]+x.col_offset,
                              offsets[x.end_lineno-1]+x.end_col_offset, new.encode()))
        if fn.name not in scopes:
            continue
        kind = scopes[fn.name]
        keys = {n.value for n in nodes if isinstance(n, ast.Constant) and type(n.value) is str}
        if "valid_until" not in keys:
            continue
        require(("client_only_consumers" in keys and "complete" in keys and "rows" in keys)
                if kind == "client" else "source_closure_reviewed" in keys)
        matches = []
        for node in nodes:
            if not isinstance(node, ast.Compare) or len(node.ops) != 1:
                continue
            clock, expiry = node.left, node.comparators[0]
            if isinstance(node.ops[0], ast.Gt):
                expiry, clock = clock, expiry
            elif not isinstance(node.ops[0], ast.Lt):
                continue
            if not (isinstance(expiry, ast.Subscript) and isinstance(expiry.slice, ast.Constant)
                    and expiry.slice.value == "valid_until" and isinstance(expiry.value, ast.Name)):
                continue
            require(ast.dump(clock) == ast.dump(ast.parse("time.time()", mode="eval").body))
            matches.append((node, expiry.value.id))
        require(len(matches) == 1)
        node, name = matches[0]
        replacement = f"_box_attempt.review_scope({kind!r}, {name})"
        edits.append((offsets[node.lineno-1]+node.col_offset,
                      offsets[node.end_lineno-1]+node.end_col_offset, replacement.encode()))
    for start, end, value in sorted(edits, reverse=True):
        raw = raw[:start]+value+raw[end:]
    return raw


# Exact legacy assertion, scoped to the private Kindle installation method.
ARCHIVE_BASE = """need(root==Path(bundle["base_root"]) and root.name=="root"
                     and root.parent.name.startswith("base-once-")
                     and root.parent.parent==workspace.parent
                     and root.resolve(strict=True)==root and not root.is_mount()
                     and root.stat().st_dev==workspace.stat().st_dev)"""


def migrate_archive_mount(raw, *, refresh=False):
    """Build a new reviewed site input without importing or installing private code."""
    require(type(raw) is bytes and 0<len(raw)<=c.installed.LIMIT)
    module=ast.parse(raw)
    methods=[fn for fn in ast.walk(module) if isinstance(fn,ast.FunctionDef)
             and fn.name=="prepare_archive_installation"]
    if refresh and not methods:
        return raw
    require(len(methods)==1 and [a.arg for a in methods[0].args.args]==["self","root","limit","guard"])
    expected=ast.dump(ast.parse(ARCHIVE_BASE).body[0])
    matches=[n for n in methods[0].body if ast.dump(n)==expected]
    if refresh:
        upgraded=ast.parse('if bundle["review"].get("disposable_target") is True:\n'
                           '    need(guard.archive_mount(root) is True)\nelse:\n    '+ARCHIVE_BASE).body[0]
        current=[n for n in methods[0].body if ast.dump(n)==ast.dump(upgraded)]
        if current:
            require(len(current)==1 and not matches)
            return raw
    require(len(matches)==1)
    node=matches[0]
    lines=raw.splitlines(keepends=True)
    start=sum(map(len,lines[:node.lineno-1]))+node.col_offset
    end=sum(map(len,lines[:node.end_lineno-1]))+node.end_col_offset
    indent=b" "*node.col_offset
    require(lines[node.lineno-1].startswith(indent+b"need("))
    replacement=(b'if bundle["review"].get("disposable_target") is True:\n'+indent+
                 b'    need(guard.archive_mount(root) is True)\n'+indent+b'else:\n'+
                 indent+b'    '+raw[start:end])
    result=raw[:start]+replacement+raw[end:]
    require(len(result)<=c.installed.LIMIT)
    compile(result,"<archive destination migration>","exec",dont_inherit=True)
    return result


def migrate_site(raw, recurring=False):
    """Preserve every byte outside reviewed expressions, including comments."""
    module = ast.parse(raw)
    reserved = {n for n in ast.walk(module) if isinstance(n, ast.Name)
                and n.id in ("_box_attempt", "_box_consumer")}
    # #137 sites already measure current content. Upgrade their remaining
    # client proof path checks without reintroducing host-side resolution.
    measured = recurring and any(isinstance(n, ast.Attribute) and n.attr == "resource"
        and isinstance(n.value, ast.Name) and n.value.id == "_box_attempt" for n in ast.walk(module))
    anchored = measured and any(isinstance(n, ast.Attribute) and n.attr == "verify_resource"
        and isinstance(n.value, ast.Name) and n.value.id == "_box_attempt" for n in ast.walk(module))
    rules = [(fn, new if recurring else old, new)
             for fn, old, new in RULES if fn != "verify_services"]
    for fn, old, new in RESOURCE_RULES:
        if measured:
            old = new
        elif recurring and fn == "verify_services":
            old = RULES[1][2]
        if fn == "client_only_proof" and new.startswith("_box_attempt.candidate("):
            new = "_box_attempt.verify_resource(candidate, source, guard)"
        rules.append((fn, new if anchored else old, new))
    rules.extend((
        ("client_only_proof", "source.is_absolute() and source.resolve(strict=True) == source and source.is_file()",
         "source.is_absolute()"),
        ("client_only_proof", "restored.resolve(strict=True) == restored and restored.is_file()",
         "restored == candidate/source.relative_to('/')"),
    ))
    if anchored:
        rules[-2:] = [(fn, new, new) for fn, _, new in rules[-2:]]
    lines = raw.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1]+len(line))
    edits = []
    groups = [n for n in module.body if isinstance(n, ast.FunctionDef) and n.name.startswith("_box_group_")]
    require(len(groups) == 9 and {n.name for n in groups} == {"_box_group_"+str(i) for i in range(9)})
    ordinary = 0
    for builder in groups:
        counts = []
        for function, old, new in rules:
            expression = ast.parse(old).body[0]
            pattern = ast.dump(expression.value if isinstance(expression, ast.Expr) else expression)
            matches = [node for fn in ast.walk(builder)
                       if isinstance(fn, ast.FunctionDef) and fn.name == function
                       for node in ast.walk(fn) if isinstance(node, (ast.Call, ast.Compare, ast.BoolOp, ast.Assign))
                       and ast.dump(node) == pattern]
            counts.append(len(matches))
            for node in matches:
                reserved.difference_update(ast.walk(node))
                edits.append((offsets[node.lineno-1]+node.col_offset,
                              offsets[node.end_lineno-1]+node.end_col_offset, new.encode()))
        require(counts in ([1, 0, 0] + [1]*8, [1, 0, 0] + [1]*6 + [0, 0], [0, 1, 1] + [0]*8))
        ordinary += counts[0]
    require(ordinary == 8 and not reserved)
    for start, end, replacement in sorted(edits, reverse=True):
        raw = raw[:start]+replacement+raw[end:]
    raw = durable_scopes(raw)
    require(len(raw) <= c.installed.LIMIT)
    compile(raw, "<private migration>", "exec", dont_inherit=True)
    return raw


def review_gates(site):
    """Private review aid: report positions, never source, literals or paths."""
    tree = ast.parse(site)
    result = {k: [] for k in ("disposition", "client", "interpreter", "remaining_clock",
                              "remaining_literal", "export_comparison")}
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            if n.func.attr == "review_scope" and n.args and isinstance(n.args[0], ast.Constant):
                result[n.args[0].value].append(n.lineno)
            if n.func.attr == "interpreter_digest":
                result["interpreter"].append(n.lineno)
        if isinstance(n, ast.Compare):
            constants = [x.value for x in ast.walk(n) if isinstance(x, ast.Constant)
                         and type(x.value) is str]
            if "valid_until" in constants:
                result["remaining_clock"].append(n.lineno)
            if any(re.fullmatch("[0-9a-f]{64}", v) for v in constants):
                result["remaining_literal"].append(n.lineno)
        if isinstance(n, ast.FunctionDef) and n.name == "exports":
            for comparison in ast.walk(n):
                if isinstance(comparison, ast.Compare) and any(
                        isinstance(x, ast.Name) and x.id == "sha" for x in ast.walk(comparison)):
                    result["export_comparison"].append(comparison.lineno)
    return {k: sorted(set(v)) for k, v in result.items()}


def refresh_bridge(site, previous, current):
    """Rebind only the known bridge guards to the reviewed checkout."""
    key = "scripts/recovery-owner-bridge.py"
    before, after = c.sha(previous[key]), c.sha(current[key])
    pattern = b"need(sha(bridge,lambda:None)=='%s')"
    old = pattern % before.encode()
    require(site.count(old) == 8 and site.count(before.encode()) == 8)
    groups = [fn for fn in ast.parse(site).body if isinstance(fn, ast.FunctionDef)
              and fn.name.startswith("_box_group_")]
    guard = ast.dump(ast.parse(old).body[0])
    require(len(groups) == 9 and sorted(sum(ast.dump(n) == guard for n in ast.walk(fn)
            if isinstance(n, ast.Expr)) for fn in groups) == [0]+[1]*8)
    return site.replace(old, pattern % after.encode())


def agentops_path(user, revision):
    require(re.fullmatch("[0-9a-f]{40}", revision))
    account = pwd.getpwnam(user)
    base = Path(account.pw_dir)/".local/share/gway-agent-ops"
    release = base/"releases"/revision
    path = release/"lib"/("python%d.%d" % sys.version_info[:2])/"site-packages"
    require(account.pw_uid > 0 and (base/"current").resolve(strict=True) == release)
    for entry in (path, path/"gway_agent_ops/maintenance_boundary.py"):
        info = entry.lstat()
        require(entry.resolve(strict=True) == entry and info.st_uid == account.pw_uid
                and not info.st_mode & 0o022)
    require(path.is_dir() and (path/"gway_agent_ops/maintenance_boundary.py").is_file())
    return str(path)


def migrate(directory, pin, modes, write=False, *, refresh_runtime=False, agentops_release=None):
    # The reviewed checkout fixes the component names. Only public checkout
    # modules are compiled. No site or selector can choose a file to execute.
    adapter_path = c.ROOT/"owners/components/group-adapters.py"
    raw = c.source_bytes("owners/components/group-adapters.py")
    adapters = c.installed._compile_builder(raw, adapter_path).__globals__
    supported = adapters["GROUPS"]
    provider, public, components, manifest = c.runtime_inputs(sorted(supported))
    require(components["group-adapters"] == raw)
    profiles = {name: c.installed._compile_builder(components["group-"+name],
                adapter_path.with_name("group-"+name+".py")) for name in supported}

    def names(bundle):
        # read_reviewed authenticates the raw predecessor before this callback.
        if bundle["schema_version"] == 3:
            require(set(modes) <= set(bundle["modes"]))
            bundle = c.installed.validate_recurring(bundle)
        require(bundle["schema_version"] == 2)
        require(set(c.runtime.supervisor.contract.order_groups(
            bundle["inventory"], bundle["dependencies"])) == supported)
        require(set(c.installed._component_pins(bundle)) == set(components) | {"site"})
        adapters["validate_profiles"](bundle, runtime=c.runtime, profiles=profiles)
        files = {"site": ("site.py", bundle["provider_components"]["site"]),
                 "policy": ("policy.json", bundle["review"]["policy_sha256"])}
        for row in bundle["approval"]["groups"]:
            require(row["id"] in supported and row["id"] not in files)
            files[row["id"]] = (row["id"]+".json", row["owner_restore_evidence_sha256"])
        require(supported <= files.keys())
        return files

    original, files, parent = c.read_reviewed(directory, "dispatch.json", pin, names)
    recurring = original["schema_version"] == 3
    predecessor = original["template"] if recurring else original
    bundle = copy.deepcopy(predecessor)
    groups = {row["id"]: set(row["members"]) for row in bundle["inventory"]["groups"]}
    policy = c.selected.schedule.policy_module.parse(files["policy"])
    require((groups["charging-recovery"] == {"csms"}) ==
            (policy["content"].get("postgres_client_only") is True))
    review = bundle["review"]
    for name in ("inventory", "dependencies", "selection", "approval"):
        require(c.digest(bundle[name]) == review[name+"_sha256"] == bundle["plan"][name+"_sha256"])
    require(bundle["plan"]["enrollment_sha256"] == review["enrollment_sha256"])
    require(c.installed._runtime_pin(bundle) == review["owner_runtime_sha256"]
            and c.digest(bundle["plan"]) == review["assembly_plan_sha256"])
    approvals = {row["id"]: row for row in bundle["approval"]["resources"]}
    services = {}
    for name, members in groups.items():
        row = c.installed._parse(files[name])
        require(c.runtime.supervisor.canonical_json(row) == files[name]
                and row["group"] == name and row["selection"] == review["selection_sha256"])
        begin, end = row["valid_from"], row["valid_until"]
        require(all(type(t) in (int, float) and math.isfinite(t) for t in (begin, end))
                and 0 <= begin < end and row.get("revoked", False) is False
                and row.get("status", "reviewed") == "reviewed")
        resources = row.get("resources")
        if resources is None:
            require(name == "kindle-replay" and members == {"kindle-state"})
            resources = {"kindle-state": row["resource"]}
        require(set(resources) == members)
        for key, resource in resources.items():
            require(c.digest(resource) == approvals[key]["owner_evidence_sha256"]
                    and resource["binding"] == approvals[key]["binding_sha256"])
        for unit, expected in row.get("services", {}).items():
            if "sha256" in expected:
                services[c.digest([name, unit, expected])] = c.sha(expected["sha256"])

    if refresh_runtime:
        require(recurring and sorted(modes) == sorted(original["modes"]))
        previous = bundle["plan"]["generation_evidence"]["runtime_manifest"]
        site = refresh_bridge(files["site"], previous, manifest)
        if agentops_release is not None:
            paths = bundle["owner_import_paths"]
            require(c.digest(paths) == review["owner_import_paths_sha256"])
            path = agentops_path(review["selected_user"], agentops_release)
            require(paths == ["/opt/gway-remote"] or paths == ["/opt/gway-remote", path])
            bundle["owner_import_paths"] = [paths[0], path]
            review["owner_import_paths_sha256"] = c.digest(bundle["owner_import_paths"])
    else:
        require(agentops_release is None)
        site = migrate_site(files["site"], recurring)
    site = migrate_archive_mount(site, refresh=True)
    bundle.update(provider_components={**public["public_components"], "site": c.raw_hash(site)},
                  provider_sha256=public["provider_sha256"])
    bundle["custody"]["runtime_manifest_sha256"] = public["runtime_manifest_sha256"]
    evidence = bundle["plan"].get("generation_evidence")
    if evidence is not None:
        require(c.media.digest(evidence["runtime_manifest"]) == evidence["runtime_manifest_sha256"]
                == predecessor["custody"]["runtime_manifest_sha256"])
        evidence.update(runtime_manifest=manifest,
                        runtime_manifest_sha256=public["runtime_manifest_sha256"])
    review.update(owner_runtime_sha256=c.installed._runtime_pin(bundle),
                  assembly_plan_sha256=c.digest(bundle["plan"]))
    bindings = c.installed._validate(bundle, files["policy"], provider, review["mode"])
    c.check_mappings(bundle["plan"]["mappings"], bundle["inventory"], bindings)
    document = dict(schema_version=3, template=bundle, legacy_dispatch_sha256=pin,
                    services=original["services"] if recurring else services, modes=sorted(modes))
    c.installed.validate_recurring(document)
    raw = c.runtime.supervisor.canonical_json(document)
    require(len(raw) <= c.installed.LIMIT)
    result = dict(status="draft" if write else "checked", groups=len(groups), resources=len(bindings),
                  dispatch_sha256=c.raw_hash(raw), site_sha256=c.raw_hash(site),
                  review_lines=review_gates(site), activation_authorized=False, admitted=False)
    if write:
        # One exclusive publication. The two strings retain exact bytes.
        c.private.write_private(directory/"recurring.draft.json",
            {"site.py": site.decode(), "recovery-dispatch.json": raw.decode()}, expected_parent=parent)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--dispatch-sha256", required=True)
    parser.add_argument("--mode", choices=("manual", "scheduled"), action="append", required=True)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--refresh-runtime", action="store_true")
    parser.add_argument("--agentops-release")
    args = parser.parse_args()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            print(json.dumps(migrate(args.directory, args.dispatch_sha256, args.mode, args.write,
                refresh_runtime=args.refresh_runtime, agentops_release=args.agentops_release)))
    except Exception:
        print(json.dumps(dict(status="refused", reason="owner-migration-mismatch", admitted=False)))
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
