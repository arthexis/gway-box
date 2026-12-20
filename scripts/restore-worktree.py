"""Restore bounded same-owner stable resource captures in private staging.

No checkout, hooks, network, Git command, live restore or activation.
Unsupported ownership, privileged attributes and special modes defer.
"""
import base64
import binascii
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import stat
import tempfile
import time


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


capture = load("capture-stable-resource")
bundle = load("verify-offline-bundle")
COMMON = {"path", "kind", "mode", "uid", "gid", "mtime_ns", "ctime_ns",
          "source_device", "source_inode", "links", "source_size", "xattrs"}
ACL_ACCESS = "system.posix_acl_access"
ACL_DEFAULT = "system.posix_acl_default"


def allowed_attribute(name, kind):
    return (kind != "symlink" and isinstance(name, str) and "\0" not in name
            and (name.startswith("user.") and len(name) > 5
                 or name == ACL_ACCESS or name == ACL_DEFAULT and kind == "directory"))


def validate_attributes(attrs, kind):
    if type(attrs) is not dict or len(attrs) > 128:
        raise ValueError("unsupported resource attributes")
    total = 0
    for name, encoded in attrs.items():
        if not allowed_attribute(name, kind) or type(encoded) is not str:
            raise ValueError("unsupported resource attribute")
        try:
            value = base64.b64decode(encoded, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("invalid resource attribute encoding") from exc
        if base64.b64encode(value).decode("ascii") != encoded:
            raise ValueError("noncanonical resource attribute encoding")
        total += len(os.fsencode(name)) + len(value)
        if total > 65536:
            raise ValueError("resource attribute bound exceeded")


def validate_entries(rows, kind):
    if type(rows) is not list or not 0 < len(rows) <= capture.MAX_ENTRIES:
        raise ValueError("entry bound exceeded")
    seen, blobs, groups = {}, set(), {}
    total = 0
    for row in rows:
        if type(row) is not dict or type(row.get("kind")) is not str:
            raise ValueError("invalid resource entry")
        entry_kind = row["kind"]
        extra = {"file": {"blob", "bytes", "sha256"}, "directory": set(),
                 "symlink": {"target"}}.get(entry_kind)
        if extra is None or set(row) not in (COMMON | extra,
                COMMON | extra | ({"link_to"} if entry_kind == "file" else set())):
            raise ValueError("invalid resource entry fields")
        path = row["path"]
        if (type(path) is not str or not path or "\0" in path
                or str(PurePosixPath(path)) != path or path.startswith("/")
                or ".." in PurePosixPath(path).parts or path in seen
                or len(PurePosixPath(path).parts) > capture.MAX_DEPTH + 1
                or type(row["uid"]) is not int or row["uid"] != os.geteuid()
                or type(row["gid"]) is not int or row["gid"] != os.getegid()
                or type(row["mode"]) is not int or not 0 <= row["mode"] <= 0o777
                or any(type(row[k]) is not int or row[k] < 0 for k in
                       ("mtime_ns", "ctime_ns", "source_device", "source_inode", "source_size"))
                or type(row["links"]) is not int or row["links"] < 1):
            raise ValueError("unsupported resource entry")
        if path == ".":
            if seen or entry_kind != "directory":
                raise ValueError("root directory required")
        elif seen.get(str(PurePosixPath(path).parent), {}).get("kind") != "directory":
            # A symlink can be restored as inert text but never traversed.
            raise ValueError("missing directory parent")
        if row["source_device"] != rows[0]["source_device"]:
            raise ValueError("cross-device resource rejected")
        validate_attributes(row["xattrs"], entry_kind)
        seen[path] = row
        groups.setdefault((row["source_device"], row["source_inode"]), []).append(row)
        if entry_kind == "file":
            blob = row["blob"]
            if (type(blob) is not str or len(blob) != 13 or not blob.endswith(".blob")
                    or not blob[:8].isascii() or not blob[:8].isdigit() or blob in blobs
                    or type(row["bytes"]) is not int or row["bytes"] < 0
                    or row["source_size"] != row["bytes"]
                    or type(row["sha256"]) is not str or not bundle.HEX.fullmatch(row["sha256"])):
                raise ValueError("invalid file capture")
            blobs.add(blob)
            total += row["bytes"]
            if total > capture.MAX_BYTES:
                raise ValueError("resource byte bound exceeded")
        elif entry_kind == "symlink":
            target = row["target"]
            if (row["links"] != 1 or row["mode"] != 0o777 or type(target) is not str
                    or not target or "\0" in target):
                raise ValueError("unsupported symlink capture")
    # Validate exact internal hardlink groups before making any filesystem
    # changes. Each alias has its own authenticated capture blob, but all
    # members must name the first regular-file inode and identical metadata.
    stable = COMMON - {"path"} | {"bytes", "sha256"}
    for members in groups.values():
        first = members[0]
        if first["kind"] != "file":
            if len(members) != 1:
                raise ValueError("duplicate non-file inode")
            continue
        for index, row in enumerate(members):
            if (row["kind"] != "file" or row["links"] != len(members)
                    or any(row.get(key) != first.get(key) for key in stable)
                    or (("link_to" in row) if index == 0 else
                        row.get("link_to") != first["path"])):
                raise ValueError("invalid internal hardlink group")
    if kind == "worktree":
        capture.validate_worktree(rows)
    return blobs


def check_deadline(deadline):
    if time.monotonic() >= deadline:
        raise TimeoutError("restore deadline exceeded")


def copy_payload(data, path, row, deadline):
    digest = hashlib.sha256()
    count = 0
    with os.fdopen(os.open(data, capture.FILE), "rb") as inp, os.fdopen(
            os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as out:
        before = os.fstat(inp.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_mode & 0o077:
            raise ValueError("unsafe staged payload")
        while True:
            check_deadline(deadline)
            block = inp.read(capture.CHUNK)
            if not block:
                break
            count += len(block)
            if count > row["bytes"]:
                raise ValueError("payload grew")
            digest.update(block)
            out.write(block)
        capture.unchanged(before, os.fstat(inp.fileno()))
        out.flush()
        os.fsync(out.fileno())
    if (count, digest.hexdigest()) != (row["bytes"], row["sha256"]):
        raise ValueError("payload changed")


def apply_metadata(path, row):
    if row["kind"] == "symlink":
        # Linux symlink mode and empty attrs were validated above. Never
        # chmod, open, or apply metadata to the target of the captured link.
        if path.lstat().st_gid != row["gid"]:
            os.chown(path, -1, row["gid"], follow_symlinks=False)
        os.utime(path, ns=(row["mtime_ns"], row["mtime_ns"]), follow_symlinks=False)
        return
    if "link_to" in row:
        return  # one inode, one metadata operation
    fd = os.open(path, capture.DIR if row["kind"] == "directory" else capture.FILE)
    try:
        if os.fstat(fd).st_gid != row["gid"]:
            os.fchown(fd, -1, row["gid"])
        # Remove only supported undesired inherited attributes in this new
        # staged inode. Never silently strip an unknown security attribute.
        for name in os.listxattr(fd):
            if not allowed_attribute(name, row["kind"]):
                raise ValueError("unsupported inherited resource attribute")
            if name not in row["xattrs"]:
                os.removexattr(fd, name)
        os.fchmod(fd, row["mode"])
        # ACL access can update mode; verify the exact final ACL and mode.
        for name, encoded in sorted(row["xattrs"].items()):
            os.setxattr(fd, name, base64.b64decode(encoded, validate=True))
        os.utime(fd, ns=(row["mtime_ns"], row["mtime_ns"]))
        os.fsync(fd)
    finally:
        os.close(fd)


def project(entries):
    # Source inode, ctime, and directory allocation/link counts are not
    # portable. Internal file-link topology, link text, logical content and
    # the selected owner/mode/mtime/xattrs must match exactly.
    keys = ("path", "kind", "mode", "uid", "gid", "mtime_ns", "xattrs",
            "bytes", "sha256", "link_to", "target")
    return [{**{key: row[key] for key in keys if key in row},
             **({"links": row["links"]} if row["kind"] != "directory" else {})}
            for row in entries]


def publish_noreplace(stage, destination):
    # Linux atomic directory publication: os.rename could replace an empty
    # directory created between the existence check and the syscall.
    libc = ctypes.CDLL(None, use_errno=True)
    rename = getattr(libc, "renameat2", None)
    if rename is None:
        raise OSError("atomic no-replace directory publication unavailable")
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(-100, os.fsencode(stage), -100, os.fsencode(destination), 1) != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(destination))


def restore_resource(source, destination, expected_digest, *, kind, expected_source=None):
    if kind not in ("tree", "worktree"):
        raise ValueError("unsupported resource kind")
    source, destination = Path(source), Path(destination)
    if (not source.is_absolute() or source.resolve(strict=True) != source
            or not destination.is_absolute() or destination.parent.resolve(strict=True) != destination.parent
            or source == destination or source in destination.parents or destination in source.parents):
        raise ValueError("separate canonical staging paths required")
    payloads = source / "payloads"
    for directory in (source, payloads, destination.parent):
        st = directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError("private staging directories required")
    if os.path.lexists(destination):
        raise FileExistsError("destination exists")
    raw = bundle.read_regular(source, "receipt.json", capture.MAX_METADATA + 1024 * 1024)
    if not isinstance(expected_digest, str) or hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ValueError("capture receipt digest mismatch")
    record = json.loads(raw, object_pairs_hook=bundle.unique_object)
    if (type(record) is not dict or type(record.get("schema_version")) is not int
            or record.get("schema_version") != 1 or record.get("kind") != kind
            or record.get("scope") != "private-resource-staging"
            or record.get("method") != "two-pass-content-and-metadata"
            or record.get("resource_stability_verified") is not True):
        raise ValueError("verified resource capture required")
    if expected_source is not None and record.get("source_path") != expected_source:
        raise ValueError("captured resource identity mismatch")
    rows = record.get("entries")
    blobs = validate_entries(rows, kind)
    if set(os.listdir(payloads)) != blobs:
        raise ValueError("unexpected or missing capture payload")
    # Trusted, quiescent private input and parent only. Source identities
    # are evidence, not paths to reopen. No production state is touched.
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".resource-") as temp:
        stage = Path(temp) / "tree"
        stage.mkdir(mode=0o700)
        deadline = time.monotonic() + 120
        capture.verify_payloads(rows, payloads, deadline)
        for row in rows:
            check_deadline(deadline)
            path = stage / row["path"]
            if row["kind"] == "directory":
                if row["path"] != ".":
                    path.mkdir(mode=0o700)
            elif row["kind"] == "symlink":
                path.symlink_to(row["target"])
            elif "link_to" in row:
                os.link(stage / row["link_to"], path, follow_symlinks=False)
            else:
                copy_payload(payloads / row["blob"], path, row, deadline)
        # Apply default ACLs after creating all children so they cannot
        # alter the separately captured child metadata through inheritance.
        for row in reversed(rows):
            check_deadline(deadline)
            apply_metadata(stage / row["path"], row)
        observed = capture.scan(stage, payloads=None, deadline=deadline,
                                max_entries=capture.MAX_ENTRIES, max_bytes=capture.MAX_BYTES)
        if project(observed) != project(rows):
            raise ValueError("restored resource projection mismatch")
        publish_noreplace(stage, destination)
        # A post-publication fsync error leaves the new tree intact for
        # reconciliation; it must not be reported as a verified restore.
        capture.sync_dir(destination.parent)
    return {"status": "private-worktree-restored" if kind == "worktree" else "private-tree-restored",
            "capture_sha256": expected_digest, "entries": len(rows), "resource_bytes_verified": True,
            "resource_metadata_verified": True, "resume_authorized": False,
            "production_last_good": False, "backup_admitted": False}


def restore(source, destination, expected_digest, *, expected_workspace=None):
    """Existing Git worktree API; never execute or resume the checkout."""
    return restore_resource(source, destination, expected_digest, kind="worktree",
                            expected_source=expected_workspace)


def restore_tree(source, destination, expected_digest, *, expected_source=None):
    """Restore an ordinary stable tree, not a native live database capture."""
    return restore_resource(source, destination, expected_digest, kind="tree",
                            expected_source=expected_source)
