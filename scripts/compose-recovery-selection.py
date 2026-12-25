"""Compose owner-supplied candidate amendments into a private selection.

This is structural reconciliation, not authentication, installed resource
attestation or capture admission. Owner handoffs must be independently
authenticated/approved before use at any later operational boundary.
"""
import argparse
from contextlib import contextmanager
import copy
import importlib.util
import json
import os
from pathlib import Path
import secrets
import stat
import sys

spec = importlib.util.spec_from_file_location(
    "selection", Path(__file__).with_name("recovery-selection.py"))
selection = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selection)
inventory = selection.inventory


def compose(data, graph, baseline, amendments):
    selection.validate(data, graph, baseline)
    expected = selection.canonical_digest(baseline)
    plan = copy.deepcopy(baseline)
    by_id = {row["id"]: row for row in plan["bindings"]}
    seen = set()
    for handoff in inventory.sequence(amendments):
        inventory.fields(handoff, ("schema_version", "box_id", "base_selection_sha256",
                                   "owner", "repository", "revision", "changes"))
        if (type(handoff["schema_version"]) is not int or handoff["schema_version"] != 1
                or handoff["box_id"] != data["box_id"]
                or handoff["base_selection_sha256"] != expected):
            raise ValueError("handoff baseline mismatch")
        owner = inventory.identifier(handoff["owner"])
        if (not isinstance(handoff["repository"], str)
                or not selection.REPO.fullmatch(handoff["repository"])
                or not isinstance(handoff["revision"], str)
                or not selection.REVISION.fullmatch(handoff["revision"])):
            raise ValueError("handoff requires exact source provenance")
        basis = {"kind": "owner-source", "repository": handoff["repository"],
                 "revision": handoff["revision"]}
        for change in inventory.sequence(handoff["changes"]):
            fields = ("resource", "selectors", "reason")
            grouped = isinstance(change, dict) and "git_layout" in change
            archive = isinstance(change, dict) and "kindle_disposition" in change
            inventory.fields(change, fields + (("git_layout",) if grouped else ())
                             + (("kindle_disposition",) if archive else ()))
            key = inventory.identifier(change["resource"])
            if key in seen or key not in by_id or by_id[key]["owner"] != owner:
                raise ValueError("duplicate, unknown or foreign owner amendment")
            inventory.description(change["reason"])
            if not isinstance(change["selectors"], list) or not change["selectors"]:
                raise ValueError("required resource cannot be removed")
            row = by_id[key]
            if grouped:
                row["git_layout"] = copy.deepcopy(change["git_layout"])
            elif "git_layout" in row:
                raise ValueError("explicit Git layout review required")
            if archive:
                row["kindle_disposition"] = change["kindle_disposition"]
            elif "kindle_disposition" in row:
                raise ValueError("explicit Kindle disposition review required")
            row["basis"] = dict(basis)
            row["selectors"] = copy.deepcopy(change["selectors"])
            # Keep all original obligations, even for replaced selectors.
            # The reason is private, never echoed in the CLI receipt.
            row["unresolved"].append(change["reason"])
            seen.add(key)
    result = selection.validate(data, graph, plan)
    return plan, {
        **result, "status": "private-candidate-selection-composed",
        "base_selection_sha256": expected,
        "selection_sha256": selection.canonical_digest(plan),
        "amended_resource_count": len(seen),
        "handoffs_structurally_verified": True,
        "owner_handoffs_authenticated": False,
    }


@contextmanager
def private_parent(path):
    path = Path(path)
    if not path.is_absolute() or path.parent.resolve(strict=True) != path.parent:
        raise ValueError("canonical private parent required")
    if path.name in ("", ".", ".."):
        raise ValueError("explicit metadata file required")
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise ValueError("private owner-controlled parent required")
        yield fd, path.name
    finally:
        os.close(fd)


def stamp(st):
    return (st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid,
            st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_private(path):
    with private_parent(path) as (directory, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                    or before.st_mode & 0o077 or before.st_nlink != 1):
                raise ValueError("protected handoff file required")
            raw = stream.read(inventory.LIMIT + 1)
            if (len(raw) > inventory.LIMIT or stamp(os.fstat(stream.fileno())) != stamp(before)
                    or stamp(os.stat(name, dir_fd=directory, follow_symlinks=False)) != stamp(before)):
                raise ValueError("invalid or changed private handoff")
    return json.loads(raw, object_pairs_hook=inventory.unique_pairs)


def encode_private(plan):
    raw = (json.dumps(plan, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      indent=2) + "\n").encode("ascii")
    if len(raw) > inventory.LIMIT:
        raise ValueError("composed selection exceeds metadata bound")
    return raw


def write_private(path, plan, *, expected_parent=None):
    write_private_bytes(path, encode_private(plan), expected_parent=expected_parent)


def write_private_bytes(path, raw, *, expected_parent):
    if type(raw) is not bytes or not 0 < len(raw) <= inventory.LIMIT:
        raise ValueError("invalid private output")
    with private_parent(path) as (directory, name):
        if expected_parent is not None and stamp(os.fstat(directory)) != expected_parent:
            raise ValueError("private review directory changed")
        temp = ".selection-" + secrets.token_hex(16)
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            # Publication is exclusive: never overwrite an existing plan, even
            # if another process creates the target after preflight.
            os.link(temp, name, src_dir_fd=directory, dst_dir_fd=directory,
                    follow_symlinks=False)
        finally:
            os.unlink(temp, dir_fd=directory)
            os.fsync(directory)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("dependencies", type=Path)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("--handoff", action="append", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if len(args.handoff) > 100:
            raise ValueError("handoff count exceeds bound")
        amendments = []
        total = 0
        for path in args.handoff:
            amendment = read_private(path)
            total += len(json.dumps(amendment, ensure_ascii=True).encode("ascii"))
            if total > inventory.LIMIT:
                raise ValueError("combined handoffs exceed metadata bound")
            amendments.append(amendment)
        plan, receipt = compose(
            selection.read(args.inventory), selection.read(args.dependencies),
            selection.read(args.baseline), amendments)
        write_private(args.output, plan)
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"status": "rejected", "reason": "invalid private candidate handoff"}))
        return 2
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
