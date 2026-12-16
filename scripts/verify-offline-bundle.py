"""Read-only preflight for an offline GWay bundle. No installation or media I/O."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys

HEX = re.compile(r"[0-9a-f]{64}")
BOX = re.compile(r"gway-[a-z0-9-]+")
PATH = re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
ROLES = {
    "provision": {"base-image", "install-plan"},
    "recover": {"recovery-image", "restore-plan"},
}
OPTIONAL = {"component", "os-package", "python-wheel", "configuration", "metadata"}
MAX_MANIFEST = 4 * 1024 * 1024


class InvalidBundle(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise InvalidBundle(reason)


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def read_regular(root, relative, limit=None):
    # Caller must use a trusted, quiescent, read-only staging directory.
    # O_NOFOLLOW on every component protects against symlink traversal.
    parts = PurePosixPath(relative).parts
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        file_fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(file_fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            require(stat.S_ISREG(before.st_mode), "not a regular file")
            require(before.st_nlink == 1, "hard links not allowed")
            if limit is not None:
                require(before.st_size <= limit, "manifest too large")
                result = stream.read(limit + 1)
                require(len(result) <= limit, "manifest too large")
            else:
                digest = hashlib.sha256()
                size = 0
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
                    size += len(chunk)
                result = (size, digest.hexdigest())
            after = os.fstat(stream.fileno())
            require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                    (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                    "file changed during verification")
            return result
    finally:
        os.close(fd)


def verify(root, expected_digest, mode, architecture, node=None):
    require(isinstance(expected_digest, str) and HEX.fullmatch(expected_digest), "invalid trusted digest")
    require(mode in ROLES, "invalid mode")
    require(architecture in {"arm64", "amd64"}, "unsupported architecture")
    require(node is not None and BOX.fullmatch(node) if mode == "recover" else node is None,
            "recovery requires the original node; provision must not bind an existing identity")
    root = Path(root)
    raw = read_regular(root, "manifest.json", MAX_MANIFEST)
    require(hashlib.sha256(raw).hexdigest() == expected_digest, "manifest digest mismatch")
    manifest = json.loads(raw, object_pairs_hook=unique_object)
    require(isinstance(manifest, dict) and set(manifest) == {
        "schema_version", "mode", "architecture", "source_node", "artifacts"
    }, "invalid manifest fields")
    require(type(manifest["schema_version"]) is int and manifest["schema_version"] == 1,
            "unsupported schema version")
    require(manifest["mode"] == mode and manifest["architecture"] == architecture,
            "mode or architecture mismatch")
    require(manifest["source_node"] == node, "source node mismatch")
    artifacts = manifest["artifacts"]
    require(isinstance(artifacts, list) and 0 < len(artifacts) <= 10000, "invalid artifact list")
    paths = {"manifest.json"}
    roles = set()
    total = 0
    for item in artifacts:
        require(isinstance(item, dict) and set(item) == {"path", "role", "size", "sha256"},
                "invalid artifact fields")
        path, role, size, digest = (item[k] for k in ("path", "role", "size", "sha256"))
        require(isinstance(path, str) and PATH.fullmatch(path) and
                all(p not in {".", ".."} for p in path.split("/")) and path not in paths,
                "invalid or duplicate artifact path")
        require(isinstance(role, str) and role in ROLES[mode] | OPTIONAL, "invalid artifact role")
        require(type(size) is int and size > 0 and isinstance(digest, str) and HEX.fullmatch(digest),
                "invalid artifact size or digest")
        require(read_regular(root, path) == (size, digest), "artifact integrity mismatch")
        paths.add(path)
        roles.add(role)
        total += size
    require(ROLES[mode] <= roles, "required artifact missing")
    # Reject undeclared payloads and symlinks. Do not follow symlink directories.
    observed = set()
    def walk_error(error):
        raise error
    for base, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        for name in dirs:
            require(not (Path(base) / name).is_symlink(), "symlink directory")
        for name in files:
            observed.add((Path(base) / name).relative_to(root).as_posix())
    require(observed == paths, "undeclared or missing payload")
    return {"status": "integrity-verified", "mode": mode, "architecture": architecture,
            "artifacts": len(artifacts), "bytes": total,
            "manifest_sha256": expected_digest, "install_authorized": False,
            "dependency_closure_verified": False, "boot_tested": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--mode", choices=sorted(ROLES), required=True)
    parser.add_argument("--architecture", choices=["arm64", "amd64"], required=True)
    parser.add_argument("--source-node")
    args = parser.parse_args(argv)
    try:
        result = verify(args.directory, args.manifest_sha256, args.mode,
                        args.architecture, args.source_node)
    except InvalidBundle as exc:
        print(json.dumps({"status": "rejected", "reason": str(exc)}))
        return 2
    except (OSError, ValueError, UnicodeError, RecursionError):
        print(json.dumps({"status": "rejected", "reason": "unreadable or invalid bundle"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
