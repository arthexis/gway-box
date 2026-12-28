#!/usr/bin/python3 -IB
"""Dormant 001 Box deployment adapter. No provider installation or grants."""
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import subprocess
import sys
import tempfile

REVISION = "1242f787b00f6fbc4886d788c60d927ca5112244"
ROOT = Path("/opt/gway-box-deploy") / REVISION
RUNNER = ROOT / "box-deploy"
SOURCE = ROOT / "source"
PLAY = "packaging/ansible/install-recovery-runtime.yml"
PINS = {
    "scripts/gway-box.py": "ceb893d57af7fdc3ccaf7f88c8114268f1e900b3",
    "scripts/recovery-owner-reservation.py": "a47642efae6375c49a6dee8194948b03dce95773",
    "scripts/recovery-opportunity.py": "7df2c4a89b2b1153807669d80b8796fde7ce5f73",
    "scripts/recovery-timer.py": "7df2c4a89b2b1153807669d80b8796fde7ce5f73",
    "scripts/recovery-schedule.py": "94f309326d5fda31dc3a54b59828811a56cddc4a",
    "scripts/recovery-policy.py": "241ade0095febfc5ac0e4545e295231974b02e6a",
    "scripts/shared-maintenance-lock.py": "1c35f3a5ca6391a6c85a4465497af0682857cfce",
    "scripts/recovery-supervisor.py": "98772b777d2030433b0169a3e8b90e200a93b85d",
    "scripts/recovery-quiescence.py": "7580ddcec5993b48a74d308a6e1dfee1c1d74121",
    "scripts/recovery-systemd.py": "b1d7d102a2663a66c85fcf693409d4cda143a9ea",
    "scripts/recovery-selected-stage.py": "785e2a5bc61317f34fea77b2503b3ad15735ee2c",
    "scripts/recovery-system-admission.py": "f50eb55ea5732a54bf2c720c0f2a6b4b1c4c9dca",
    "scripts/verify-recovery-contract.py": "535903d1fea2201963650828f4d4ad49d82c8d6d",
    "scripts/recovery-inventory.py": "2d2e002306ecd1d29c7b0cfbe61f76376a0020c7",
    "scripts/capture-stable-resource.py": "377aef8db60fb55c700d1d9e49f721f7eb74367e",
    "scripts/verify-offline-bundle.py": "2830cb1205e6f8974b10b84e1556f6c9c7931d66",
    "scripts/build-offline-bundle.py": "0c693706b7dd75d0c55c7b7aa3266b5f928b5e47",
    "scripts/recovery-selection.py": "7d08bfc1cc618234c3839b882cecdd68cf3afb10",
    "scripts/snapshot-sqlite.py": "77e2f0f6562c3afcc65943afb683c79a64e56225",
    "scripts/restore-worktree.py": "7a6c4de0a09eb4cbb5d2e76edc713f0d9ddca838",
    "scripts/recovery-media.py": "3a891fa0c5e7db866c117b538a51b72873cbb048",
    "scripts/snapshot-postgresql.py": "d19a62b626870587d93b2f3533fae333842c9406",
    "scripts/restore-sqlite.py": "aa53149594b159af248861cc0ab779c5ad7c4b0e",
    "scripts/recovery-card-writer.py": "bbc07775c33c74b471117844289ed38ba2bd81c7",
    "scripts/recovery-assembly.py": "15a5fa28d7b164902f4f84c3cae8225bdb2def6e",
    "scripts/recovery-coordinator.py": "a76571570ea7637d498ebe79dd6c86cd456de7f5",
    "scripts/recovery-journal.py": "81c0a88432a6ea25bc56655c84c9059573b8ebd2",
    "scripts/recovery-notices.py": "dbe7889c28ace387563e1e67c3585528097a7512",
    "scripts/recovery-installed.py": "9d4141eae89aa56ddc609cde953b4ae2b7a602bd",
    "scripts/recovery-owner-bridge.py": "bd00ba3d4c6d92bbde09c47d797d062b23385859",
    "scripts/recovery-base.py": "c5e11d1bce28d16db89a884462196a9b1fb92e30",
    "docs/recovery/policy-v1.schema.json": "a2302a381f77f1b51778a109ea9421483fc44f5e",
    "scripts/recovery_discovery.py": "d191980e56cb9b9586420b37456f834165e6e82b",
    "scripts/recovery-generation.py": "f128ca9d9cb291bbbe17955805d7764fa34da064",
    "scripts/recovery-audit.py": "0f8e38df426757f1270f7016cacab8a4d6d362a5",
    "scripts/recovery-fleet.py": "b0c65c82a78cad2666598bf9bb5f901e594ff36a",
    "scripts/check-timer-install-target.py": "9ca73f776c44de8f3ba40cc4836b17a707515ae3",
    "packaging/ansible/install-recovery-runtime.yml": "5dd989a851152f0d713288703226eb8ba9da249c",
    "packaging/ansible/tasks/require-inactive-timer.yml": "9526d45d2b2d0b9e83d03ec60c9d441fdfccf44d",
    "scripts/recovery_providers.py": "a1a177b6535ddeeacec2f263235a5d5fe6fc8969"
}


def declaration():
    return {"source_id": "box", "revision": REVISION, "executable": str(RUNNER),
            "argv": [str(RUNNER), "--catalog"],
            "deployment": {"schema": 1, "revision": REVISION,
                           "checkout": str(ROOT), "runner": str(RUNNER)}}


def catalog():
    # A deployment declaration must never expose backup tools.
    for raw in sys.stdin.buffer:
        request = json.loads(raw)
        if "id" not in request:
            continue
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        if request.get("method") == "initialize":
            reply["result"] = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                               "serverInfo": {"name": "box", "version": REVISION}}
        elif request.get("method") == "tools/list":
            reply["result"] = {"tools": []}
        else:
            reply["error"] = {"code": -32601, "message": "Method not found"}
        print(json.dumps(reply), flush=True)
    return 0


def trusted(path):
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        if info.st_uid or info.st_mode & 0o022:
            raise PermissionError
        if item == path:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise PermissionError
        elif not stat.S_ISDIR(info.st_mode):
            raise PermissionError


def content(path, expected):
    trusted(path)
    data = path.read_bytes()
    if hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != expected:
        raise ValueError("artifact drift")
    return data


def install():
    # Only pinned inputs enter the private Ansible tree, never repository
    # configuration, plugins, inventory or the node's private dispatch.
    with tempfile.TemporaryDirectory(dir="/run", prefix="box-install-") as tmp:
        work = Path(tmp)
        for name, oid in PINS.items():
            dest = work / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(content(SOURCE / name, oid))
        config = work / "ansible.cfg"
        config.write_text("[defaults]\nretry_files_enabled=False\n")
        subprocess.run(["/usr/bin/ansible-playbook", "-i", "localhost,", PLAY,
                        "-e", '{"box_timer_install":true,"box_profile_tools":true}'],
                       cwd=work, env={"HOME": tmp, "PATH": "/usr/bin:/bin",
                                     "ANSIBLE_CONFIG": str(config), "LANG": "C.UTF-8"},
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=True)
        for name, oid in PINS.items():
            if not name.startswith("packaging/") and name != "scripts/check-timer-install-target.py":
                content(Path("/opt/gway-box") / name, oid)


def main(args):
    if args == ["--declaration"]:
        print(json.dumps(declaration(), sort_keys=True))
        return 0
    if args == ["--catalog"]:
        return catalog()
    if args or socket.gethostname().split(".")[0] != "gway-001":
        return 2
    if Path.cwd() != ROOT:
        return 2
    trusted(RUNNER)
    # Digest-bound sudo may execute the already verified descriptor.
    if Path(__file__) != RUNNER:
        if not (os.geteuid() == 0 and re.fullmatch(r"/(?:dev/fd|proc/self/fd)/[0-9]+", __file__)
                and RUNNER.samefile(__file__)):
            return 2
    if os.geteuid() != 0:
        if pwd.getpwuid(os.geteuid()).pw_name != "gway-box-deploy":
            return 3
        # Only the separately approved, argument-free operator command.
        # No password prompt, environment forwarding or fallback transport.
        return subprocess.run(["/usr/bin/sudo", "-n", "--", str(RUNNER)],
                              cwd=ROOT, stdin=subprocess.DEVNULL,
                              env={"PATH": "/usr/bin:/bin"}, check=False).returncode
    if os.getegid() != 0:
        return 3
    install()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (OSError, ValueError, subprocess.CalledProcessError):
        sys.exit(1)
