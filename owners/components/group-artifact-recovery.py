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
