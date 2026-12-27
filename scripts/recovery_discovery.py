"""Read-only Linux inventory preview for a pinned, offline recovery profile."""
import argparse
from contextlib import contextmanager
import json
import os
import stat
import sys

import importlib.util
from pathlib import Path

if "contract" not in globals():
    _spec = importlib.util.spec_from_file_location("contract", Path(__file__).with_name("recovery_providers.py"))
    contract = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(contract)

require = contract.require
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
MIB = 1024 * 1024


@contextmanager
def directory(parent, path):
    fd = os.dup(parent)
    try:
        for name in path:
            child = os.open(name, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def parts(path):
    require(type(path) is str and 0 < len(path) <= 4096 and "\0" not in path,
            "invalid marker")
    names = path.split("/")
    require(all(n not in ("", ".", "..") for n in names), "unsafe marker")
    return names


def marker(root, path):
    names = parts(path)
    with directory(root, names[:-1]) as parent:
        try:
            meta = os.stat(names[-1], dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            return False
        require(stat.S_ISREG(meta.st_mode) or stat.S_ISDIR(meta.st_mode),
                "unsupported marker")
        return True


def read_file(parent, name, limit):
    meta = os.stat(name, dir_fd=parent, follow_symlinks=False)
    require(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size <= limit,
            "invalid file")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        require(os.path.samestat(meta, os.fstat(fd)), "file replaced")
        data = stream.read(meta.st_size + 1)
        require(len(data) == meta.st_size and os.fstat(fd).st_ctime_ns == meta.st_ctime_ns,
                "file changed")
        return data


def observe(system, config):
    profile = config["profile"]
    contract.fields(profile, "required optional resources")
    scope = contract.ids(profile["required"]) | contract.ids(profile["optional"])
    previous = contract.ids(config["previous"])
    probes = config["probes"]
    require(type(probes) is dict and set(probes) == scope and previous <= scope,
            "unaccounted inventory")
    result = {}
    for name in sorted(scope):
        row = probes[name]
        contract.fields(row, "installation state")
        flags = {}
        for key, paths in row.items():
            require(type(paths) is list and 1 <= len(paths) <= 100, "invalid markers")
            # Check every entry even when an earlier marker exists.
            flags[key] = [marker(system, path) for path in paths]
        present = flags["installation"]
        require(all(present) or not any(present), "partial installation")
        result[name] = dict(installed=all(present), persistent=any(flags["state"]),
                            previous=name in previous)
    return result


def discover(root, pin, system):
    """root is an already opened, trusted inventory root. No provider is imported."""
    raw = read_file(root, "inventory.json", MIB)
    require(contract.digest(raw) == pin, "inventory pin mismatch")
    config = json.loads(raw.decode("utf-8"), object_pairs_hook=contract.unique)
    contract.fields(config, "profile previous probes catalog")
    before = observe(system, config)
    packages = {}
    budget = 64 * MIB
    with directory(root, ["providers"]) as repo:
        start = os.fstat(repo).st_ctime_ns
        names = set(os.listdir(repo))
        require(names == {k for k, v in before.items() if v["installed"]},
                "provider inventory mismatch")
        for name in sorted(names):
            with directory(repo, [name]) as folder:
                require(set(os.listdir(folder)) == {"manifest.json", "package"},
                        "unexpected provider files")
                manifest = read_file(folder, "manifest.json", min(MIB, budget))
                budget -= len(manifest)
                package = read_file(folder, "package", budget)
                budget -= len(package)
                packages[name] = dict(manifest=manifest, package=package)
        plan = contract.preview(config["profile"], before, config["catalog"], packages)
        require(before == observe(system, config) and start == os.fstat(repo).st_ctime_ns,
                "inventory changed")
    plan.update(observations=before, inventory_sha256=pin)
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root")
    parser.add_argument("--system-root", required=True)
    parser.add_argument("--inventory-sha256", required=True)
    args = parser.parse_args()
    try:
        fd = os.open(args.root, DIRECTORY)
        try:
            system = os.open(args.system_root, DIRECTORY)
            try:
                plan = discover(fd, args.inventory_sha256, system)
            finally:
                os.close(system)
        finally:
            os.close(fd)
    except (OSError, ValueError, RecursionError, TypeError, OverflowError):
        print("Recovery preview deferred: invalid or unavailable inventory", file=sys.stderr)
        return 1
    print(json.dumps(plan, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
