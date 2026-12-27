"""Preflight the fixed, inactive timer package destination (no writes)."""
import argparse
import hashlib
import re
import json
import os
from pathlib import Path
import socket
import stat
import sys


DIRECTORIES = ("opt", "opt/gway-box", "opt/gway-box/scripts", "opt/gway-box/docs",
               "opt/gway-box/docs/recovery", "etc", "etc/gway-box", "etc/systemd",
               "etc/systemd/system")
FILES = ("opt/gway-box/scripts/gway-box.py", "opt/gway-box/scripts/recovery-timer.py",
         "opt/gway-box/scripts/recovery-opportunity.py",
         "opt/gway-box/scripts/recovery-schedule.py", "opt/gway-box/scripts/recovery-policy.py",
         "opt/gway-box/docs/recovery/policy-v1.schema.json", "etc/gway-box/recovery-policy.json",
         "etc/systemd/system/gway-box-backup.service", "etc/systemd/system/gway-box-backup.timer")


# Independently requested inactive recovery runtime; the existing timer-only
# installer and its six-file receipt remain unchanged.
RECOVERY_RUNTIME_FILES = (
    "scripts/gway-box.py", "scripts/recovery-timer.py", "scripts/recovery-opportunity.py",
    "scripts/recovery-schedule.py", "scripts/recovery-policy.py",
    "scripts/recovery-owner-reservation.py", "scripts/shared-maintenance-lock.py",
    "scripts/recovery-system-admission.py", "scripts/recovery-systemd.py",
    "scripts/recovery-quiescence.py", "scripts/recovery-selected-stage.py",
    "scripts/recovery-supervisor.py", "scripts/recovery-selection.py",
    "scripts/recovery-inventory.py", "scripts/verify-recovery-contract.py",
    "scripts/verify-offline-bundle.py", "scripts/build-offline-bundle.py",
    "scripts/capture-stable-resource.py", "scripts/restore-worktree.py",
    "scripts/snapshot-sqlite.py", "scripts/restore-sqlite.py",
    "scripts/snapshot-postgresql.py", "scripts/recovery-media.py",
    "scripts/recovery-card-writer.py", "scripts/recovery-journal.py",
    "scripts/recovery-owner-bridge.py", "scripts/recovery-assembly.py",
    "scripts/recovery-coordinator.py", "scripts/recovery-installed.py",
    "scripts/recovery-notices.py", "scripts/recovery-audit.py", "scripts/recovery-generation.py", "scripts/recovery-base.py",
    "docs/recovery/policy-v1.schema.json",
)


FLEET_FILES = ("scripts/recovery-fleet.py", "scripts/recovery_discovery.py",
               "scripts/recovery_providers.py")


def fleet_node(root, pin):
    """Check a separately provisioned local profile before inactive installation."""
    for name in ("etc", "etc/gway-box", "etc/gway-box/fleet"):
        inspect(root/name, directory=True, private=name.endswith("/fleet"))
    path = root/"etc/gway-box/fleet/profile.json"
    inspect(path, private=True)
    with path.open("rb") as stream:
        raw = stream.read(1048577)
    if len(raw)>1048576 or hashlib.sha256(raw).hexdigest()!=pin:
        raise ValueError("profile pin mismatch")
    profile = json.loads(raw)
    machine = root/"etc/machine-id"
    inspect(machine)
    if (not isinstance(profile,dict) or type(profile.get("version")) is not int
            or profile["version"]!=1 or not isinstance(profile.get("box_id"),str)
            or not re.fullmatch(r"gway-[0-9]{3}",profile["box_id"])
            or profile.get("machine_sha256")!=hashlib.sha256(machine.read_bytes().strip()).hexdigest()):
        raise ValueError("profile machine mismatch")
    return profile["box_id"]


def preflight_recovery_runtime(*, stage_root=None, install=False, fleet_pin=None, profile_tools=False):
    preflight(stage_root=stage_root, install=install, runtime_only=True, fleet_pin=fleet_pin, recovery_runtime=True)
    root = Path("/") if install else canonical(stage_root)
    # Install inactive commands on satellites before the first local selection.
    satellite = install and socket.gethostname().split(".",1)[0] != "gway-001"
    files = RECOVERY_RUNTIME_FILES + (FLEET_FILES if satellite or profile_tools or fleet_pin is not None else ())
    for relative in files:
        inspect(root / "opt/gway-box" / relative, optional=True)
    return files


def canonical(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("absolute canonical path required")
    return path


def inspect(path, *, directory=False, private=False, optional=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        if optional:
            return
        raise
    if (directory and not stat.S_ISDIR(info.st_mode)) or (
            not directory and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1)):
        raise ValueError("unsafe destination or policy type")
    if info.st_uid != os.geteuid() or info.st_mode & (0o077 if private else 0o022):
        raise ValueError("unsafe destination or policy ownership/mode")


def preflight(policy=None, *, stage_root=None, install=False, runtime_only=False, fleet_pin=None, recovery_runtime=False):
    if install == (stage_root is not None):
        raise ValueError("choose explicit install or private stage")
    if runtime_only != (policy is None):
        raise ValueError("runtime-only staging must not receive a private policy")
    if policy is not None:
        policy = canonical(policy)
        inspect(policy, private=True)
    if install:
        if os.geteuid() != 0:
            raise ValueError("system installation requires an authorized root operator")
        node = socket.gethostname().split(".", 1)[0]
        if fleet_pin is not None:
            expected = fleet_node(Path("/"), fleet_pin)
        elif recovery_runtime and runtime_only and re.fullmatch(r"gway-[0-9]{3}", node):
            expected = node
        else:
            expected = "gway-001"
        if node != expected:
            raise ValueError("system installation requires the reviewed local node")
        root = Path("/")
        for anchor in ("opt", "etc", "etc/systemd", "etc/systemd/system", "var", "var/lib"):
            inspect(root / anchor, directory=True)
        opportunity_state = root / "var/lib/gway-box-opportunities"
        inspect(opportunity_state, directory=True, private=True, optional=True)
        if opportunity_state.exists() and stat.S_IMODE(opportunity_state.lstat().st_mode) != 0o700:
            raise ValueError("existing opportunity directory must already be mode 0700")
    else:
        root = canonical(stage_root)
        if root == Path("/"):
            raise ValueError("staging cannot target the system root")
        inspect(root, directory=True, private=True)
        if fleet_pin is not None:
            fleet_node(root, fleet_pin)
    # Check ancestors before descendants, rejecting symlinks, untrusted owners,
    # hard-linked files and writable directories. Missing children are allowed.
    for relative in DIRECTORIES:
        inspect(root / relative, directory=True, optional=True)
    for relative in FILES:
        destination = root / relative
        if destination == policy:
            raise ValueError("policy input must be independent of destination")
        inspect(destination, private=relative == "etc/gway-box/recovery-policy.json", optional=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--policy", type=Path)
    source.add_argument("--runtime-only", action="store_true")
    source.add_argument("--recovery-runtime-only", action="store_true")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--stage-root", type=Path)
    target.add_argument("--install", action="store_true")
    parser.add_argument("--profile-tools",action="store_true")
    parser.add_argument("--fleet-profile-sha256")
    args = parser.parse_args(argv)
    if (args.profile_tools or args.fleet_profile_sha256 is not None) and not args.recovery_runtime_only:
        parser.error("profile requires inactive recovery runtime")
    try:
        if args.recovery_runtime_only:
            files = preflight_recovery_runtime(stage_root=args.stage_root, install=args.install, fleet_pin=args.fleet_profile_sha256, profile_tools=args.profile_tools)
            print(json.dumps(list(files)))
            return 0
        preflight(args.policy, stage_root=args.stage_root, install=args.install,
                  runtime_only=args.runtime_only)
    except (ValueError, OSError, RuntimeError):
        print("timer installation target rejected", file=sys.stderr)
        return 2
    print("timer installation target preflight passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
