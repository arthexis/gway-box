"""Owner-only, read-only summary of the installed Box profile proposal."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import stat
import sys

SCRIPTS = Path("/opt/gway-box/scripts")
CHOICES = ("include", "exclude", "regenerable", "pending")


def installed():
    # Use only the already verified, owner-managed runtime. Never import a
    # marker, dispatch component or executable from the profile being read.
    for path in (*SCRIPTS.parents, SCRIPTS):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise PermissionError
    for name in ("recovery-fleet", "recovery_discovery", "recovery_providers",
                 "recovery-media", "verify-recovery-contract", "recovery-inventory",
                 "verify-offline-bundle"):
        info = (SCRIPTS / (name + ".py")).lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_nlink != 1
                or info.st_mode & 0o022):
            raise PermissionError
    spec = importlib.util.spec_from_file_location("fleet", SCRIPTS / "recovery-fleet.py")
    fleet = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fleet)
    return fleet


def disposition(row):
    if row is None:
        return None
    if row["choice"] not in CHOICES or type(row["present"]) is not bool:
        raise ValueError
    return {"choice": row["choice"], "present": row["present"]}


def preview(fleet, root, pin):
    if pin is not None and not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError
    directory = root / "etc/gway-box"
    fleet._trusted(root / "etc", directory=True)
    try:
        directory.lstat()
    except FileNotFoundError:
        exists = False
    else:
        fleet._trusted(directory, directory=True)
        try:
            (directory / fleet.NODE_PROFILE).lstat()
        except FileNotFoundError:
            exists = False
        else:
            exists = True
    operation = "update" if exists else "init"
    args = argparse.Namespace(operation=operation, from_dispatch=pin,
                              **{key: [] for key in CHOICES})
    result, _, prior, _ = fleet.proposal(root, args)
    if (result["box_id"] != "gway-001" or exists != (prior is not None)
            or not re.fullmatch("[0-9a-f]{64}", result["proposal_sha256"])):
        raise ValueError
    rows = result["resources"]
    resources = {}
    for key, row in sorted(rows.items()):
        fleet.contract.identifier(key)
        if re.search("[0-9a-f]{32}", key):
            raise ValueError
        resources[key] = disposition(row)
        if key in result["diff"]:
            resources[key]["before"] = disposition(result["diff"][key]["before"])
    return dict(version=1, status="changed" if result["changed"] else "unchanged",
                operation=operation, source="local" if exists else
                ("reviewed-inclusions" if pin else "discovery-only"),
                counts={choice: sum(row["choice"] == choice for row in rows.values())
                        for choice in CHOICES},
                provider_changes=len(result["provider_diff"]), resources=resources,
                proposal_sha256=result["proposal_sha256"])


def main(argv):
    try:
        if (not sys.flags.isolated or not sys.dont_write_bytecode or os.geteuid() != 0
                or socket.gethostname().split(".")[0] != "gway-001"):
            raise PermissionError
        if argv and (len(argv) != 2 or argv[0] != "--from-dispatch"):
            raise ValueError
        result = preview(installed(), Path("/"), argv[1] if argv else None)
    except Exception:
        # Never echo private arguments, paths, declarations or tracebacks.
        print('{"status":"preview-unavailable","version":1}')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
