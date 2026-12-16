"""Build an offline bundle exclusively from reviewed, staged local payloads.

This is not a live-node backup, image burner, or installer. The caller must
use a trusted quiescent source directory and an authorized private destination.
An existing destination is never replaced. A failed build is uncommitted.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys

spec = importlib.util.spec_from_file_location(
    "offline_bundle", Path(__file__).with_name("verify-offline-bundle.py"))
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def copy_payload(root, relative, target):
    parts = relative.split("/")
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(file_fd, "rb") as source:
            before = os.fstat(source.fileno())
            bundle.require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
                           "payload must be a regular single-link file")
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            out_fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            digest = hashlib.sha256()
            size = 0
            with os.fdopen(out_fd, "wb") as out:
                for chunk in iter(lambda: source.read(1024 * 1024), b""):
                    out.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
                out.flush()
                os.fsync(out.fileno())
            after = os.fstat(source.fileno())
            bundle.require(size > 0 and size == before.st_size and
                           (before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                           (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                           "empty or changed payload")
            return size, digest.hexdigest()
    finally:
        os.close(fd)


def build(source, destination, plan, *, previous=None, previous_digest=None, reuse=()):
    source, destination = Path(source), Path(destination)
    bundle.require(source.is_dir() and not source.is_symlink(), "invalid source")
    bundle.require(destination.parent.is_dir(), "destination parent must exist")
    source = source.resolve()
    destination = destination.parent.resolve() / destination.name
    bundle.require(destination != source and source not in destination.parents,
                   "destination must be outside source")
    bundle.require(isinstance(plan, dict) and set(plan) ==
                   {"schema_version", "mode", "architecture", "source_node", "artifacts"},
                   "invalid plan fields")
    mode, arch, node = plan["mode"], plan["architecture"], plan["source_node"]
    bundle.require(type(plan["schema_version"]) is int and plan["schema_version"] == 1,
                   "unsupported plan version")
    bundle.require(isinstance(mode, str) and mode in bundle.ROLES, "invalid mode")
    bundle.require(isinstance(arch, str) and arch in {"arm64", "amd64"}, "invalid architecture")
    bundle.require((isinstance(node, str) and bundle.BOX.fullmatch(node)) if mode == "recover"
                   else node is None, "invalid source identity")
    entries = plan["artifacts"]
    bundle.require(isinstance(entries, list) and 0 < len(entries) <= 10000, "invalid artifact list")
    paths, roles = set(), set()
    for entry in entries:
        bundle.require(isinstance(entry, dict) and set(entry) == {"path", "role"},
                       "invalid artifact entry")
        path, role = entry["path"], entry["role"]
        bundle.require(isinstance(path, str) and bundle.PATH.fullmatch(path) and
                       all(p not in {".", ".."} for p in path.split("/")) and
                       path not in {"manifest.json", ".manifest.pending"} and path not in paths,
                       "invalid or duplicate path")
        bundle.require(isinstance(role, str) and role in bundle.ROLES[mode] | bundle.OPTIONAL,
                       "invalid artifact role")
        paths.add(path)
        roles.add(role)
    bundle.require(all(not any("/".join(path.split("/")[:i]) in paths
                               for i in range(1, len(path.split("/")))) for path in paths),
                   "file and directory path conflict")
    bundle.require(bundle.ROLES[mode] <= roles, "missing required role")
    # A delta explicitly identifies unchanged paths from an authenticated
    # previous full bundle. Missing changed files never implicitly fall back.
    bundle.require(isinstance(reuse, (list, tuple)) and
                   all(type(path) is str and path in paths for path in reuse) and
                   len(set(reuse)) == len(reuse), "invalid reuse list")
    reused = {}
    if previous is not None or previous_digest is not None or reuse:
        bundle.require(previous is not None and previous_digest is not None and bool(reuse),
                       "previous bundle, digest and explicit reuse list required")
        previous = Path(previous)
        bundle.require(previous.is_dir() and not previous.is_symlink(), "invalid previous bundle")
        previous = previous.resolve()
        bundle.require(destination != previous and previous not in destination.parents,
                       "destination must be outside previous generation")
        bundle.verify(previous, previous_digest, mode, arch, node)
        prior_raw = bundle.read_regular(previous, "manifest.json", bundle.MAX_MANIFEST)
        bundle.require(hashlib.sha256(prior_raw).hexdigest() == previous_digest, "previous manifest changed")
        prior = json.loads(prior_raw, object_pairs_hook=bundle.unique_object)
        prior_entries = {entry["path"]: entry for entry in prior["artifacts"]}
        for entry in entries:
            path = entry["path"]
            if path in reuse:
                bundle.require(path in prior_entries and prior_entries[path]["role"] == entry["role"],
                               "previous path missing or role changed")
                reused[path] = prior_entries[path]
    # Exclusive directory creation: even empty preexisting generations are protected.
    destination.mkdir(mode=0o700)
    sync_dir(destination.parent)
    records = []
    for entry in entries:
        path = entry["path"]
        origin = previous if path in reused else source
        size, digest = copy_payload(origin, path, destination / path)
        if path in reused:
            bundle.require((size, digest) == (reused[path]["size"], reused[path]["sha256"]),
                           "reused payload changed")
        records.append({**entry, "size": size, "sha256": digest})
    manifest = {**plan, "artifacts": records}
    raw = (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode()
    bundle.require(len(raw) <= bundle.MAX_MANIFEST, "manifest too large")
    for root, _, _ in os.walk(destination, topdown=False):
        sync_dir(root)
    pending = destination / ".manifest.pending"
    fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())
    # The manifest is a seal, not a production last-good pointer.
    os.replace(pending, destination / "manifest.json")
    sync_dir(destination)
    digest = hashlib.sha256(raw).hexdigest()
    try:
        result = bundle.verify(destination, digest, mode, arch, node)
    except BaseException:
        (destination / "manifest.json").unlink()
        sync_dir(destination)
        raise
    return {**result, "status": "bundle-built", "last_good_committed": False,
            "reused_artifacts": len(reused), "changed_artifacts": len(records) - len(reused),
            "previous_manifest_sha256": previous_digest, "independent_payloads": True}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--plan", required=True, type=Path)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--previous-manifest-sha256")
    parser.add_argument("--reuse", action="append", default=[])
    args = parser.parse_args(argv)
    try:
        with args.plan.open("rb") as stream:
            raw = stream.read(bundle.MAX_MANIFEST + 1)
        bundle.require(len(raw) <= bundle.MAX_MANIFEST, "plan too large")
        plan = json.loads(raw, object_pairs_hook=bundle.unique_object)
        result = build(args.source, args.destination, plan, previous=args.previous,
                       previous_digest=args.previous_manifest_sha256, reuse=args.reuse)
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"status": "rejected", "reason": "invalid plan, payload or destination"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
