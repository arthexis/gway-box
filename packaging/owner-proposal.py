"""Owner-manager post-install operation. Fixed release and no caller inputs."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import sys

REVISION = "17ee6ac11ca04ef5b1df1289f936b7814d130471"
ROOT = Path("/opt/gway-box-owner-review") / REVISION
APPROVAL = Path("/etc/gway-box/owner-proposal-approval.json")
OUTPUT = Path("/var/lib/gway-box-owner-review/owner-proposal.json")
OPERATION = "stage-001-owner-proposal-v1"
PINS = {}  # populated only by the offline release builder


def require(value):
    if not value:
        raise ValueError("proposal refused")


def trusted(path, *, private=False, uid=0):
    for directory in path.parents:
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, uid) and not info.st_mode & 0o022)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == uid and info.st_nlink == 1
            and not info.st_mode & 0o022 and 0 < info.st_size <= 4*1024*1024)
    if private:
        require(stat.S_IMODE(info.st_mode) == 0o600)
    with path.open("rb") as stream:
        held = os.fstat(stream.fileno())
        require(os.path.samestat(held, info))
        data = stream.read(info.st_size + 1)
        require(len(data) == info.st_size and path.lstat().st_ctime_ns == held.st_ctime_ns
                == info.st_ctime_ns)
    return data


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def authorized():
    marker = trusted(APPROVAL, private=True)
    expected = dict(operation=OPERATION, node="gway-001", revision=REVISION,
                    adapter_sha256=digest(trusted(ROOT / "proposal.py")))
    require(marker == (json.dumps(expected, sort_keys=True) + "\n").encode())
    require(not os.path.lexists(Path("/opt/gway-box-owner/disabled")))
    return APPROVAL.lstat().st_ctime_ns


def verify_tree(root, pins, *, uid=0):
    require(pins and root.resolve(strict=True) == root)
    for name, value in pins.items():
        require(not Path(name).is_absolute() and ".." not in Path(name).parts)
        require(digest(trusted(root / name, uid=uid)) == value)
    for name in ("scripts", "owners/components", "docs/recovery"):
        base = root / name
        require({p.name for p in base.iterdir()} ==
                {Path(k).name for k in pins if str(Path(k).parent) == name})


def stage(composer, root, output, check):
    def idle():
        folder = root / "etc/gway-box"
        return not any(os.path.lexists(folder / name) for name in (
            "recovery-dispatch.json", "recovery-run-authority.json", "owner-once-review.json",
            "owner-delegation.json", "owner-delegation-candidate.json", "owner-proposal.json"))
    token = check()
    if not idle():
        return "existing-configuration-preserved"
    with composer.private.private_parent(output) as (fd, _):
        stamp = composer.private.stamp(os.fstat(fd))
    proposal = composer.owner_material(root)
    require(proposal["admitted"] is False and proposal["dispatch_created"] is False
            and proposal["media_authorized"] is False)
    data = composer.private.encode_private(proposal)
    if os.path.lexists(output):
        return "unchanged" if trusted(output, private=True, uid=os.geteuid()) == data else "input-drift"
    require(composer.owner_material(root) == proposal and idle() and check() == token)
    composer.private.write_private_bytes(output, data, expected_parent=stamp)
    require(trusted(output, private=True, uid=os.geteuid()) == data)
    return "created"


def run(args):
    require(not args and sys.flags.isolated and sys.dont_write_bytecode
            and os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0)
            and socket.gethostname() == "gway-001" and Path(__file__) == ROOT / "proposal.py")
    token = authorized()
    source = ROOT / "source"
    verify_tree(source, PINS)
    spec = importlib.util.spec_from_file_location("composer", source / "scripts/compose-recovery-dispatch.py")
    composer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(composer)
    require(authorized() == token)
    return stage(composer, Path("/"), OUTPUT, authorized)


def main(args):
    try:
        status = run(args)
    except Exception:
        status = "refused"
    print(json.dumps(dict(operation=OPERATION, revision=REVISION, status=status,
                          activation=False, dispatch_created=False, media_authorized=False)))
    return 0 if status in {"unchanged", "created", "existing-configuration-preserved"} else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
