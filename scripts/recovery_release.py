"""Build inert v1 provider pairs from independently reviewed owner source."""
import argparse
import ast
import json
from pathlib import Path
import sys

import recovery_providers as contract

require = contract.require


def declaration(raw):
    """Parse the fixed owner declaration without importing the module."""
    tree = ast.parse(raw.decode("utf-8"))
    builders = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                and node.name == "build_authorities"]
    require(len(builders) == 1 and len(builders[0].body) == 2, "invalid declaration")
    assign, result = builders[0].body
    require(isinstance(assign, ast.Assign) and len(assign.targets) == 1
            and isinstance(assign.targets[0], ast.Name) and assign.targets[0].id == "members"
            and isinstance(assign.value, ast.Dict), "invalid members")
    members = ast.literal_eval(assign.value)
    require(len(members) == len(assign.value.keys), "duplicate claim")
    require(isinstance(result, ast.Return) and isinstance(result.value, ast.Tuple)
            and len(result.value.elts) == 4, "invalid profile")
    group, claims, dependencies, validator = result.value.elts
    require(isinstance(claims, ast.Name) and claims.id == "members"
            and isinstance(validator, ast.Name) and validator.id == "validate",
            "invalid profile reference")
    deps = ast.literal_eval(dependencies)
    require(type(deps) is tuple, "invalid dependency declaration")
    for claim in members.values():
        require(type(claim) is tuple and len(claim) == 2, "invalid owner claim")
        contract.identifier(claim[0])
    return contract.identifier(ast.literal_eval(group)), members, list(deps)


def build(source, reviewed_digest, capacity, legacy):
    require(0 < len(source) <= 1048576 and contract.digest(source) == reviewed_digest,
            "owner source pin")
    name, members, deps = declaration(source)
    require((name, members, deps) == declaration(legacy), "legacy coverage differs")
    methods = {key: claim[1] for key, claim in members.items()}
    data = dict(api=contract.API, id=name, requires=deps, resources=methods,
                capacity=capacity, package_sha256=reviewed_digest)
    raw = (json.dumps(data, sort_keys=True, separators=(",", ":")) + "\n").encode()
    pins = dict(manifest_sha256=contract.digest(raw), package_sha256=reviewed_digest)
    contract.manifest(name, raw, source, pins)
    return name, raw, pins


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--source-sha256", required=True)
    parser.add_argument("--capacity", required=True, type=Path)
    parser.add_argument("--providers", required=True, type=Path)
    args = parser.parse_args()
    try:
        source = args.source.read_bytes()
        require(len(source) <= 1048576 and contract.digest(source) == args.source_sha256,
                "unreviewed source")
        name = declaration(source)[0]
        reference = (Path(__file__).resolve().parents[1] / "owners" / "components"
                     / ("group-" + name + ".py"))
        capacity = json.loads(args.capacity.read_bytes(), object_pairs_hook=contract.unique)
        name, raw, pins = build(source, args.source_sha256, capacity, reference.read_bytes())
        dest = args.providers / name
        dest.mkdir(mode=0o700)
        for key, value in (("package", source), ("manifest.json", raw)):
            with (dest / key).open("xb") as stream:
                stream.write(value)
        print(json.dumps({name: pins}, sort_keys=True))
    except (ValueError, TypeError, SyntaxError, OSError, RecursionError):
        print("Provider build deferred", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
