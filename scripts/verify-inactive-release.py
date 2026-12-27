"""Compare an inactive Box runtime with a separately approved release checkout.

Run from trusted tooling with python3 -IB. Never run checkout code, access
private dispatch/profile files, start a service or authorize a deployment.
"""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess


def blob(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def regular(path):
    if path.resolve(strict=True) != path or not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("expected regular file")
    return path.read_bytes()


def check(source, revision, runtime=None):
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("full commit required")
    listing = subprocess.check_output(
        ["git", "--no-replace-objects", "-C", str(source), "ls-tree", "-rz", revision])
    files = {}
    for entry in listing.split(b"\0"):
        if entry:
            meta, name = entry.split(b"\t", 1)
            mode, kind, oid = meta.split()
            if kind == b"blob" and mode in (b"100644", b"100755"):
                files[os.fsdecode(name)] = oid.decode()

    def reviewed(name):
        if name not in files:
            raise ValueError("untracked input")
        data = regular(source / name)
        if blob(data) != files[name]:
            raise ValueError("checkout drift")
        return data

    for name in ("install-recovery-runtime.yml", "tasks/require-inactive-timer.yml"):
        reviewed("packaging/ansible/" + name)
    tree = ast.parse(reviewed("scripts/check-timer-install-target.py"))
    groups = {n.targets[0].id: ast.literal_eval(n.value) for n in tree.body
              if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
              and n.targets[0].id in ("RECOVERY_RUNTIME_FILES", "FLEET_FILES")}
    names = groups["RECOVERY_RUNTIME_FILES"] + groups["FLEET_FILES"]
    if not {"scripts/gway-box.py", "scripts/recovery-fleet.py"} <= set(names):
        raise ValueError("missing profile tools")
    for name in names:
        data = reviewed(name)
        if runtime is not None:
            path = runtime / name
            if regular(path) != data:
                raise ValueError("runtime mismatch")
            info = path.stat()
            if info.st_uid != os.geteuid() or info.st_gid != os.getegid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o644:
                raise ValueError("unexpected runtime metadata")
    return len(names)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("revision")
    parser.add_argument("--installed-on")
    args = parser.parse_args()
    try:
        runtime = None
        if args.installed_on is not None:
            if (not re.fullmatch("gway-[0-9]{3}", args.installed_on)
                    or socket.gethostname().split(".")[0] != args.installed_on
                    or os.geteuid() or os.getegid()):
                raise ValueError("wrong operator or node")
            runtime = Path("/opt/gway-box")
        count = check(args.checkout.resolve(strict=True), args.revision, runtime)
    except (KeyError, OSError, SyntaxError, ValueError, TypeError, subprocess.CalledProcessError):
        print(json.dumps({"status": "unverified"}))
        return 1
    print(json.dumps({"status": "installed-match" if runtime else "source-match",
                      "revision": args.revision, "files": count}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
