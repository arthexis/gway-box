"""Offline evidence adapter for the installed AgentOps issue provider."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

FORMAT = "agentops-issue-inventory-v1"


def require(valid):
    if not valid:
        raise ValueError("unverified dispatch evidence")


def private(path):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.getuid() and not info.st_mode & 0o077)


def digest(path):
    private(path.parent)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
            and info.st_nlink == 1 and not info.st_mode & 0o077
            and 0 < info.st_size <= 16 * 1024 * 1024)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unique(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs))
    return row


def invoke(*args):
    result = subprocess.run([sys.executable, "-IB", "-m", "gway_agent_ops", "recover-dispatch", *args],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=300, check=True)
    require(len(result.stdout) <= 4096)
    return json.loads(result.stdout, object_pairs_hook=unique)


def initialize(root):
    """Only a fresh, offline stage. Never pass an archive or old identity."""
    from datetime import datetime

    private(root)
    require(not any(root.iterdir()))
    row = invoke("initialize", str(root))
    require(type(row) is dict and set(row) == {"format", "status", "automatic_resume", "cutoff"}
            and row["format"] == "agentops-dispatch-cut-v1" and row["status"] == "initialized"
            and row["automatic_resume"] is False and type(row["cutoff"]) is str)
    datetime.strptime(row["cutoff"], "%Y-%m-%dT%H:%M:%S.%fZ")
    return row


def provider(operation, root, archive, expected=None):
    private(root)
    private(archive.parent)
    require(not archive.is_relative_to(root))
    argv = [operation, str(root), str(archive)]
    fields = {"format", "status", "sha256", "identities"}
    status = "inventory_captured"
    if operation == "restore":
        fingerprint, count = expected
        require(digest(archive) == fingerprint)
        argv.extend(["--expected-sha256", fingerprint])
        fields.update(("unknown_reports", "automatic_resume"))
        status = "replay_suppressed"
    else:
        require(not archive.exists() and not archive.is_symlink())
    row = invoke(*argv)
    require(type(row) is dict and set(row) == fields and row["format"] == FORMAT
            and row["status"] == status and row["sha256"] == digest(archive)
            and type(row["identities"]) is int and 0 < row["identities"] <= 100000)
    if operation == "restore":
        require(row["sha256"] == fingerprint and row["identities"] == count
                and row["automatic_resume"] is False and type(row["unknown_reports"]) is int
                and 0 <= row["unknown_reports"] <= count)
    return row


def restore(args):
    # Let the producer prove inclusion without decoding either artifact in Box.
    # A replay on the actual target may already include post-backup requests.
    # v1 offers no attestation of a never-used installation.
    require(0 < args.identities <= args.cutover_identities <= 100000)
    require(not args.archive.samefile(args.cutover))
    private(args.root)
    require(not any(p.is_relative_to(args.root) for p in (args.archive, args.cutover)))
    backup = (args.sha256, args.identities)
    later = (args.cutover_sha256, args.cutover_identities)
    with tempfile.TemporaryDirectory() as folder:
        stage = Path(folder).resolve()
        provider("restore", stage, args.archive, backup)
        provider("restore", stage, args.cutover, later)
    row = provider("restore", args.root, args.cutover, later)
    return dict(row, backup_sha256=args.sha256, independent_review_required=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="operation", required=True)
    commands.add_parser("initialize", help="Stage fresh dispatch at cutover").add_argument(
        "root", type=Path)
    for name in ("capture", "restore"):
        cmd = commands.add_parser(name)
        cmd.add_argument("root", type=Path)
        cmd.add_argument("archive", type=Path, nargs="?" if name == "restore" else None)
        if name == "restore":
            cmd.add_argument("--sha256")
            cmd.add_argument("--identities", type=int)
            cmd.add_argument("--cutover", type=Path)
            cmd.add_argument("--cutover-sha256")
            cmd.add_argument("--cutover-identities", type=int)
    args = parser.parse_args()
    try:
        require(os.geteuid() == os.getuid() != 0)
        if args.operation == "restore":
            evidence = (args.sha256, args.identities, args.cutover, args.cutover_sha256,
                        args.cutover_identities)
            require(all((item is None) == (args.archive is None) for item in evidence))
        if args.operation == "initialize" or (args.operation == "restore" and args.archive is None):
            row = initialize(args.root)
        elif args.operation == "capture":
            row = provider("capture", args.root, args.archive)
        else:
            row = restore(args)
    except (ValueError, TypeError, OSError, subprocess.SubprocessError, RecursionError):
        row = {"status": "unverified"}
    print(json.dumps(dict(row, resource="agentops-dispatch", activation_authorized=False)))
    return int(row["status"] == "unverified")


if __name__ == "__main__":
    raise SystemExit(main())
