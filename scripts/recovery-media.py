"""Read-only matching of an enrolled recovery card against lsblk metadata.

Box owns this policy check, not partitioning/formatting primitives. Neither
an enrollment record nor successful matching is a write authorization.
The caller must separately establish authority, complete mount/holder
observation, generation preservation, capacity, and immediate revalidation.
No command, mount or device open is performed by this module.
"""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
import re

MAX_NODES = 4096
ID = re.compile(r"(?:[a-f0-9]{8}-[a-f0-9]{2}|[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})\Z")
FAT = re.compile(r"[a-f0-9]{4}-[a-f0-9]{4}\Z")
EXT = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\Z")
DEVICE = re.compile(r"/dev/[a-zA-Z0-9_.+-]+\Z")
USB = re.compile(r"/dev/sd[a-z]+\Z")
DEVNO = re.compile(r"(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)\Z")
FIELDS = {"path", "type", "tran", "size", "ro", "model", "serial", "fstype",
          "uuid", "partuuid", "maj:min", "mountpoints"}
PROTECTED = frozenset({"/", "/mnt/bastion-unlock"})


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def text_id(value):
    if (type(value) is not str or not 1 <= len(value) <= 256
            or value != value.strip() or not all(32 <= ord(ch) < 127 for ch in value)):
        raise ValueError("invalid private media identity")
    return value


def uuid(value, pattern):
    if type(value) is not str or not pattern.fullmatch(value.lower()):
        raise ValueError("invalid media partition identity")
    return value.lower()


def size(value):
    if type(value) is not int or not 0 < value <= 2**63 - 1:
        raise ValueError("invalid device capacity")
    return value


_profile = ContextVar("box_media_profile", default=None)


@contextmanager
def profile_scope(node, source, protected):
    """Bind match and recheck to one approved attempt, including nested writer calls."""
    if not ID.fullmatch(source) or "/" not in protected:
        raise ValueError("invalid protected source")
    token = _profile.set((node, source, frozenset(protected)))
    try:
        yield
    finally:
        _profile.reset(token)


def local_node():
    return _profile.get()[0] if _profile.get() else "gway-001"


def normalize_enrollment(enrolled, *, box_id=None):
    if box_id is None:
        box_id = local_node()
    if (type(enrolled) is not dict or set(enrolled) != {
            "schema_version", "box_id", "size_bytes", "model", "reader_serial", "partitions"}
            or type(enrolled["schema_version"]) is not int or enrolled["schema_version"] != 1
            or type(box_id) is not str or not re.fullmatch(r"gway-[0-9]{3}", box_id)
            or enrolled["box_id"] != box_id):
        raise ValueError("invalid media enrollment")
    parts = enrolled["partitions"]
    if type(parts) is not list or len(parts) != 2:
        raise ValueError("exact two-partition recovery layout required")
    out = []
    for number, fs in enumerate(("vfat", "ext4"), 1):
        row = parts[number - 1]
        if (type(row) is not dict or set(row) != {"number", "size_bytes", "fstype", "uuid", "partuuid"}
                or type(row["number"]) is not int or row["number"] != number or row["fstype"] != fs):
            raise ValueError("invalid expected partition layout")
        out.append({"number": number, "size_bytes": size(row["size_bytes"]), "fstype": fs,
                    "uuid": uuid(row["uuid"], FAT if fs == "vfat" else EXT),
                    "partuuid": uuid(row["partuuid"], ID)})
    total = size(enrolled["size_bytes"])
    if sum(row["size_bytes"] for row in out) >= total:
        raise ValueError("invalid expected disk layout")
    if len({row["partuuid"] for row in out}) != 2:
        raise ValueError("duplicate enrolled partition identity")
    return {"schema_version": 1, "box_id": box_id, "size_bytes": total,
            "model": text_id(enrolled["model"]), "reader_serial": text_id(enrolled["reader_serial"]),
            "partitions": out}


def flatten(observation):
    """Require a complete structured topology and unambiguous mount metadata."""
    if type(observation) is not dict or set(observation) != {"blockdevices"}:
        raise ValueError("complete lsblk observation required")
    roots = observation["blockdevices"]
    if type(roots) is not list or not roots:
        raise ValueError("empty device observation")
    result, paths, devnos = [], set(), set()

    def visit(row, top=None, depth=0):
        if len(result) >= MAX_NODES or depth > 16:
            raise ValueError("device observation bound exceeded")
        if (type(row) is not dict or not FIELDS <= row.keys()
                or row.keys() - FIELDS - {"children"}):
            raise ValueError("missing or unexpected device metadata")
        path, devno = row["path"], row["maj:min"]
        if (type(path) is not str or not DEVICE.fullmatch(path)
                or type(devno) is not str or not DEVNO.fullmatch(devno)
                or path in paths or devno in devnos
                or type(row["type"]) is not str or type(row["ro"]) is not bool):
            raise ValueError("ambiguous device metadata")
        size(row["size"])
        for key in ("tran", "model", "serial", "fstype", "uuid", "partuuid"):
            if row[key] is not None and type(row[key]) is not str:
                raise ValueError("unknown device metadata")
        mounts = row["mountpoints"]
        if (type(mounts) is not list or not mounts
                or any(value is not None and (type(value) is not str or not value)
                       for value in mounts)):
            raise ValueError("mount metadata unknown")
        children = row.get("children", [])
        if type(children) is not list:
            raise ValueError("device topology unknown")
        root = path if top is None else top
        result.append((row, root, depth))
        paths.add(path)
        devnos.add(devno)
        for child in children:
            visit(child, root, depth + 1)

    for row in roots:
        visit(row)
    return result


def match(enrolled, observation):
    binding = _profile.get()
    if binding is None:
        return match_profile(enrolled, observation, "gway-001", PROTECTED)
    node, source, mounts = binding
    return match_profile(enrolled, observation, node, mounts, source=source)


def match_profile(enrolled, observation, box_id, mounts, *, source=None):
    """Return private candidate evidence, never permission to write.

    Expected observation is lsblk --json --bytes --tree --output
    PATH,TYPE,TRAN,SIZE,RO,MODEL,SERIAL,FSTYPE,UUID,PARTUUID,MAJ:MIN,MOUNTPOINTS.
    Protect the selected source and every declared protected mount.
    Reject ambiguous topology and duplicate enrolled IDs anywhere in it.
    """
    enrolled = normalize_enrollment(enrolled, box_id=box_id)
    rows = flatten(observation)
    if source is not None:
        roots = [r for r, _, _ in rows if (r["partuuid"] or "").lower() == source]
        if len(roots) != 1 or "/" not in roots[0]["mountpoints"] or roots[0]["type"] != "part":
            raise ValueError("foreign or ambiguous root")
    protected = {}
    mounts = set(mounts) | {"/"}
    if box_id == "gway-001":
        mounts.update(PROTECTED)
    for row, _, _ in rows:
        mounts.update(PROTECTED.intersection(row["mountpoints"]))
    for mount in mounts:
        hits = [(row, root) for row, root, _ in rows if mount in row["mountpoints"]]
        if len(hits) != 1:
            raise ValueError("protected source or unlock device unresolved")
        row, root = hits[0]
        disk = next(item for item, _, _ in rows if item["path"] == root)
        if disk["type"] != "disk":
            raise ValueError("protected whole disk unresolved")
        protected[mount] = {"disk": root, "disk_number": disk["maj:min"],
                            "mounted_device": row["path"], "mounted_number": row["maj:min"]}
    if ("/mnt/bastion-unlock" in protected and
            protected["/"]["disk"] == protected["/mnt/bastion-unlock"]["disk"]):
        raise ValueError("protected devices not independent")
    candidates = []
    for disk, root, depth in rows:
        if depth != 0 or disk["type"] != "disk":
            continue
        if (disk["tran"] != "usb" or disk["model"] is None or disk["serial"] is None
                or disk["size"] != enrolled["size_bytes"]
                or disk["model"].strip() != enrolled["model"]
                or disk["serial"].strip() != enrolled["reader_serial"]):
            continue
        # A shared reader serial is a candidate filter only, never card identity.
        descendants = [(row, level) for row, parent, level in rows if parent == root and level > 0]
        if len(descendants) != 2 or not USB.fullmatch(root):
            continue
        expected_rows = []
        for part in enrolled["partitions"]:
            hits = [row for row, level in descendants
                    if level == 1 and row["type"] == "part" and row["path"] == root + str(part["number"])]
            if len(hits) != 1:
                break
            actual = hits[0]
            if (actual["size"] != part["size_bytes"] or actual["fstype"] != part["fstype"]
                    or (actual["uuid"] or "").lower() != part["uuid"]
                    or (actual["partuuid"] or "").lower() != part["partuuid"]):
                break
            expected_rows.append(actual)
        if len(expected_rows) == 2:
            candidates.append((disk, expected_rows))
    if len(candidates) != 1:
        raise ValueError("no unique enrolled card")
    disk, parts = candidates[0]
    if disk["path"] in {row["disk"] for row in protected.values()}:
        raise ValueError("protected device cannot be selected")
    # A copied or ambiguous partition identity is rejected even when the
    # competing device differs by size/model or currently is mounted.
    for part in enrolled["partitions"]:
        for key in ("uuid", "partuuid"):
            if sum((row[key] or "").lower() == part[key] for row, _, _ in rows) != 1:
                raise ValueError("enrolled partition identity duplicated")
    if any(row["ro"] or row["mountpoints"] != [None] for row in [disk, *parts]):
        raise ValueError("enrolled card mounted, in use or read-only")
    return {"schema_version": 1, "status": "candidate-matched",
            "enrollment_sha256": digest(enrolled),
            # Path/devno are private transient identifiers, not card identity.
            "device": disk["path"], "device_number": disk["maj:min"],
            "partition_device_numbers": [row["maj:min"] for row in parts],
            "protected_devices": protected,
            "backup_admitted": False, "write_authorized": False,
            "last_good_preserved": False, "capacity_verified": False}


def recheck(prior, enrolled, observation):
    """A changed kernel binding invalidates an in-flight candidate match."""
    current = match(enrolled, observation)
    if canonical(prior) != canonical(current):
        raise ValueError("enrolled card or protected binding changed")
    return current


def redacted(evidence):
    """The caller may show metadata-match status without path/serial/UUID."""
    return {key: evidence[key] for key in (
        "schema_version", "status", "enrollment_sha256", "backup_admitted",
        "write_authorized", "last_good_preserved", "capacity_verified")}
