"""Required artifact-recovery bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("index", "required", "retained", "omission_review"))
    r.sha(row["index"])
    r.hashes(row["required"])
    r.hashes(row["retained"])
    r.require(row["required"] == row["retained"])
    # The private disposition of excluded payloads must be reviewed,
    # even if no payloads are retained.
    r.require(row["omission_review"] == r.evidence["desktop-blobs"])


def build_authorities():
    members = {
        "desktop-index": ("gway-remote", "sqlite"),
        "desktop-blobs": ("gway-remote", "owner-contract"),
    }
    return "artifact-recovery", members, ('system-rebuild', 'remote-continuation'), validate


def measure_payloads(required, payloads):
    """Stream already opened offline restore payloads against owner index pins."""
    import hashlib
    import re
    if type(required) is not dict or len(required) > 100000:
        raise ValueError("invalid artifact index")
    retained = {}
    for key, stream in payloads:
        if (type(key) is not str or not re.fullmatch("[0-9a-f]{64}", key)
                or key in retained or key not in required):
            raise ValueError("unexpected artifact")
        digest = hashlib.sha256()
        while True:
            block = stream.read(1024 * 1024)
            if not isinstance(block, bytes):
                raise ValueError("unreadable artifact")
            if not block:
                break
            digest.update(block)
        if required[key] != digest.hexdigest():
            raise ValueError("artifact content mismatch")
        retained[key] = digest.hexdigest()
    if required != retained:
        raise ValueError("missing artifact")
    return retained
