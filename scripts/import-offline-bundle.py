"""Import an authenticated offline bundle into private staging, not a system.

Preserve the manifest bytes and all artifacts. Never replace an existing
generation; a matching existing generation is independently reverified.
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
    "builder", Path(__file__).with_name("build-offline-bundle.py"))
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
bundle = builder.bundle


def import_bundle(source, destination, digest, mode, architecture, node=None, *, check_only=False):
    source, destination = Path(source), Path(destination)
    if source.is_symlink() or not source.is_dir():
        raise ValueError("invalid source")
    st = destination.parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ValueError("private destination parent required")
    source = source.resolve()
    destination = destination.parent.resolve() / destination.name
    if (source == destination or source in destination.parents
            or destination in source.parents):
        raise ValueError("source and destination must be separate")
    proof = bundle.verify(source, digest, mode, architecture, node)
    if os.path.lexists(destination):
        if destination.is_symlink():
            raise ValueError("unsafe existing generation")
        result = bundle.verify(destination, digest, mode, architecture, node)
        return {**result, "status": "bundle-already-imported", "production_activated": False}
    if check_only:
        return {**proof, "status": "bundle-import-preflight-verified", "production_activated": False}
    raw = bundle.read_regular(source, "manifest.json", bundle.MAX_MANIFEST)
    bundle.require(hashlib.sha256(raw).hexdigest() == digest, "manifest changed")
    manifest = json.loads(raw, object_pairs_hook=bundle.unique_object)
    destination.mkdir(mode=0o700)
    builder.sync_dir(destination.parent)
    for item in manifest["artifacts"]:
        path = item["path"]
        actual = builder.copy_payload(source, path, destination / path)
        bundle.require(actual == (item["size"], item["sha256"]), "source changed")
    for base, _, _ in os.walk(destination, topdown=False):
        builder.sync_dir(base)
    # Seal only after staging all payloads. Incomplete generations are retained
    # for review, not automatically deleted or repaired.
    actual = builder.copy_payload(source, "manifest.json", destination / "manifest.json")
    try:
        bundle.require(actual == (len(raw), digest), "source manifest changed")
        builder.sync_dir(destination)
        result = bundle.verify(destination, digest, mode, architecture, node)
    except BaseException:
        (destination / "manifest.json").unlink()
        builder.sync_dir(destination)
        raise
    return {**result, "status": "bundle-imported", "production_activated": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--mode", choices=["provision","recover"], required=True)
    parser.add_argument("--architecture", choices=["amd64","arm64"], required=True)
    parser.add_argument("--source-node")
    parser.add_argument("--check-only", action="store_true", help="Verify source and destination without staging writes")
    a = parser.parse_args(argv)
    try:
        result = import_bundle(a.source,a.destination,a.manifest_sha256,a.mode,a.architecture,a.source_node,
                               check_only=a.check_only)
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"status":"rejected","reason":"offline import failed"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
