"""Prepare a private site source draft from nine independently reviewed builders.

Check-only by default. No imports of private modules, owner calls, node access,
service changes, installation, or activation. Static shape is not authentication.
"""
import argparse
import ast
import importlib.util
import json
from pathlib import Path
import warnings

spec = importlib.util.spec_from_file_location(
    "dispatch_composer", Path(__file__).with_name("compose-recovery-dispatch.py"))
dispatch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dispatch)
require = dispatch.require
HEADER = "def build_authorities(bundle, *, group):"
PINS = ("selection_sha256", "approval_sha256", "policy_sha256")
MAX_FRAGMENT = dispatch.installed.LIMIT // 4


def fragment(raw, index, system):
    """Keep function bodies byte-for-byte. Rename only the fixed definition."""
    require(0 < len(raw) <= MAX_FRAGMENT)
    source = raw.decode("utf-8")
    require(source.startswith(HEADER+"\n") and source.endswith("\n") and "\r" not in source)
    module = ast.parse(source, filename="<private builder>")
    require(len(module.body) == 1 and isinstance(module.body[0], ast.FunctionDef))
    fn = module.body[0]
    require(fn.name == "build_authorities" and not fn.decorator_list)
    # Require a single explicit callback map. No calls, lookups or decorators
    # at factory build time. This check is structural, never a sandbox.
    setup, result = fn.body[:-1], fn.body[-1]
    require(all(isinstance(node, ast.FunctionDef) and not node.decorator_list
                and not node.args.defaults and not node.args.kwonlyargs
                and node.args.vararg is None and node.args.kwarg is None
                and not node.args.posonlyargs and node.returns is None
                and not getattr(node, "type_params", ())
                and all(arg.annotation is None for arg in node.args.args) for node in setup))
    methods = {node.name: len(node.args.args) for node in setup}
    require(len(methods) == len(setup) and not {"bundle", "group"} & methods.keys())
    require(isinstance(result, ast.Return) and isinstance(result.value, ast.Dict))
    expected = {"hold_admission": 2, "capture_scope": 4}
    if system:
        expected["reconcile"] = 3
    pairs = result.value
    require(len(pairs.keys) == len(expected))
    for key, value in zip(pairs.keys, pairs.values):
        require(isinstance(key, ast.Constant) and key.value in expected)
        arity = expected.pop(key.value)
        require(isinstance(value, ast.Name) and methods.get(value.id) == arity)
    require(not expected)
    # Reject direct references to generated routing names.
    require(not any(isinstance(n, ast.Name) and
                    (n.id == "build_authorities" or n.id.startswith("_box_group_"))
                    for n in ast.walk(fn)))
    return source.replace(HEADER, f"def _box_group_{index}(bundle, *, group):", 1)


def compose(directory, pin):
    inv, _, _, public = dispatch.source_inputs()
    groups = sorted(row["id"] for row in inv["groups"])

    def names(review):
        dispatch.fields(review, ("schema_version", "box_id", "source_sha256", "groups",
                                 "system_reviews_sha256", "system_groups", *PINS))
        require(type(review["schema_version"]) is int and review["schema_version"] == 1
                and review["box_id"] == dispatch.BOX
                and review["source_sha256"] == dispatch.digest(public))
        dispatch.fields(review["groups"], groups)
        system = review["system_groups"]
        require(type(system) is list and len(system) == len(set(system))
                and set(system) <= dispatch.installed.SYSTEM_GROUPS.keys())
        for key in (*PINS, "system_reviews_sha256"):
            dispatch.sha(review[key])
        # Only fixed group names from the source inventory are used here.
        return {g: ("owner-"+g+".py", review["groups"][g]) for g in groups}

    review, files, parent = dispatch.read_reviewed(directory, "site-review.json", pin, names)
    require(sum(map(len, files.values())) < dispatch.installed.LIMIT)
    expected = {key: review[key] for key in PINS}
    # Static checks must not emit compiler warnings containing private lines.
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        fragments = [fragment(files[g], i, g in review["system_groups"]) for i, g in enumerate(groups)]
        routes = ",\n".join(f"        {g!r}: _box_group_{i}" for i, g in enumerate(groups))
        text = ('"""Private GWay Box site draft. Requires independent operational review."""\n\n'
                + "\n".join(fragments) + f'''

def build_authorities(bundle, *, group):
    import hashlib
    import json

    def digest(value):
        raw = json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\\n"
        return hashlib.sha256(raw.encode("ascii")).hexdigest()

    builders = {{
{routes}
    }}
    expected = {expected!r}
    if (bundle["schema_version"] != 2 or bundle["review"]["box_id"] != "gway-001"
            or group not in builders or set(builders) != {{g["id"] for g in bundle["inventory"]["groups"]}}
            or any(bundle["review"][key] != value for key, value in expected.items())
            or digest(bundle["inventory"]) != {public["inventory_sha256"]!r}
            or digest(bundle["dependencies"]) != {public["dependencies_sha256"]!r}
            or digest(bundle["selection"]) != expected["selection_sha256"]
            or digest(bundle["approval"]) != expected["approval_sha256"]
            or sorted(bundle["system_reviews"]) != {sorted(review["system_groups"])!r}
            or digest(bundle["system_reviews"]) != {review["system_reviews_sha256"]!r}
            or bundle["provider_sha256"] != {public["provider_sha256"]!r}
            or bundle["custody"]["runtime_manifest_sha256"] != {public["runtime_manifest_sha256"]!r}
            or {{k:v for k,v in bundle["provider_components"].items() if k != "site"}} != {public["public_components"]!r}):
        raise ValueError("site review differs")
    return builders[group](bundle, group=group)
''')
        raw = text.encode("utf-8")
        require(len(raw) <= dispatch.installed.LIMIT)
        compile(raw, "<private site>", "exec", dont_inherit=True)
    return raw, parent


def process(directory, pin, *, write=False):
    raw, parent = compose(directory, pin)
    if write:
        require(compose(directory, pin) == (raw, parent))
        dispatch.private.write_private_bytes(directory/"site.draft.py", raw, expected_parent=parent)
    return {"status": "private-site-draft" if write else "private-site-checked",
            "site_sha256": dispatch.raw_hash(raw), "group_count": 9,
            "owner_authenticated": False, "admitted": False, "activation_authorized": False}


def main(argv=None):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--review-sha256", required=True)
    parser.add_argument("--write-draft", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = process(args.directory, args.review_sha256, write=args.write_draft)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError,
            AttributeError, SyntaxError, Warning):
        print(json.dumps({"status": "rejected", "admitted": False, "activation_authorized": False}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
