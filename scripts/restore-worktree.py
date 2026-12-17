"""Restore a bounded, same-owner regular-file Git worktree capture.

Only trusted private staging. No checkout, hooks, network, Git command or
activation. Unsupported link/xattr/special metadata is deferred, not dropped.
"""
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

def restore(source, destination, expected_digest, *, expected_workspace=None):
    source, destination = Path(source), Path(destination)
    if (not source.is_absolute() or source.resolve(strict=True) != source
            or not destination.is_absolute() or destination.parent.resolve(strict=True) != destination.parent
            or source == destination or source in destination.parents or destination in source.parents):
        raise ValueError("separate canonical staging paths required")
    for directory in (source, destination.parent):
        st = directory.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError("private staging directories required")
    if os.path.lexists(destination):
        raise FileExistsError("destination exists")
    raw = bundle.read_regular(source, "receipt.json", capture.MAX_METADATA + 1024 * 1024)
    if hashlib.sha256(raw).hexdigest() != expected_digest:
        raise ValueError("capture receipt digest mismatch")
    record = json.loads(raw, object_pairs_hook=bundle.unique_object)
    if (record.get("schema_version") != 1 or record.get("kind") != "worktree"
            or record.get("scope") != "private-resource-staging"
            or record.get("resource_stability_verified") is not True):
        raise ValueError("verified worktree capture required")
    if expected_workspace is not None and record.get("source_path") != expected_workspace:
        raise ValueError("captured workspace identity mismatch")
    rows = record["entries"]
    if type(rows) is not list or not 0 < len(rows) <= capture.MAX_ENTRIES:
        raise ValueError("entry bound exceeded")
    seen, blobs = {}, set()
    total = 0
    for row in rows:
        path, kind = row["path"], row["kind"]
        if (type(path) is not str or str(PurePosixPath(path)) != path or path.startswith("/")
                or ".." in PurePosixPath(path).parts or path in seen
                or kind not in ("directory", "file") or row["uid"] != os.geteuid()
                or row["gid"] != os.getegid() or row["xattrs"] != {}
                or type(row["mode"]) is not int or not 0 <= row["mode"] <= 0o777
                or type(row["mtime_ns"]) is not int or row["mtime_ns"] < 0):
            raise ValueError("unsupported worktree entry")
        if path == ".":
            if seen or kind != "directory":
                raise ValueError("root directory required")
        elif seen.get(str(PurePosixPath(path).parent)) != "directory":
            raise ValueError("missing directory parent")
        seen[path] = kind
        if kind == "file":
            blob = row["blob"]
            if (row["links"] != 1 or "link_to" in row or type(blob) is not str
                    or not blob.endswith(".blob") or len(blob) != 13 or not blob[:8].isdigit()
                    or blob in blobs or type(row["bytes"]) is not int or row["bytes"] < 0
                    or not bundle.HEX.fullmatch(row["sha256"])):
                raise ValueError("unsupported file capture")
            blobs.add(blob)
            total += row["bytes"]
            if total > capture.MAX_BYTES:
                raise ValueError("worktree byte bound exceeded")
    capture.validate_worktree(rows)
    # Exclusive destination: failures leave no published worktree. Caller
    # supplies a trusted quiescent private parent, not a live checkout.
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix=".worktree-") as temp:
        stage = Path(temp) / "tree"
        stage.mkdir(mode=0o700)
        deadline = time.monotonic() + 120
        capture.verify_payloads(rows, source / "payloads", deadline)
        for row in rows:
            if time.monotonic() >= deadline:
                raise TimeoutError("restore deadline exceeded")
            path = stage / row["path"]
            if row["kind"] == "directory":
                if row["path"] != ".":
                    path.mkdir(mode=0o700)
                continue
            data = source / "payloads" / row["blob"]
            digest = hashlib.sha256()
            count = 0
            with os.fdopen(os.open(data, capture.FILE), "rb") as inp, os.fdopen(
                    os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as out:
                while True:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("restore deadline exceeded")
                    block = inp.read(capture.CHUNK)
                    if not block:
                        break
                    count += len(block)
                    if count > row["bytes"]:
                        raise ValueError("payload grew")
                    digest.update(block)
                    out.write(block)
                out.flush()
                os.fsync(out.fileno())
            if (count, digest.hexdigest()) != (row["bytes"], row["sha256"]):
                raise ValueError("payload changed")
        for row in reversed(rows):
            path = stage / row["path"]
            os.chmod(path, row["mode"])
            os.utime(path, ns=(row["mtime_ns"], row["mtime_ns"]))
            if row["kind"] == "directory":
                capture.sync_dir(path)
        # Capture projection ignores source inode/ctime but checks logical
        # bytes, mode, ownership, mtime and xattrs on restored regular files.
        observed = capture.scan(stage, payloads=None, deadline=deadline,
                                max_entries=capture.MAX_ENTRIES, max_bytes=capture.MAX_BYTES)
        keys = ("path", "kind", "mode", "uid", "gid", "mtime_ns", "xattrs", "bytes", "sha256")
        def project(entries):
            return [{k: row[k] for k in keys if k in row} for row in entries]
        if project(observed) != project(rows):
            raise ValueError("restored worktree projection mismatch")
        if os.path.lexists(destination):
            raise FileExistsError("destination exists")
        os.rename(stage, destination)
        capture.sync_dir(destination.parent)
    return {"status": "private-worktree-restored", "capture_sha256": expected_digest,
            "entries": len(rows), "resource_bytes_verified": True,
            "resume_authorized": False, "production_last_good": False, "backup_admitted": False}
