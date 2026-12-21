"""Required remote-continuation bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("remote-jobs", "executor-jobs", "deployment_receipts", "registration"))
    for key in ("remote-jobs", "executor-jobs"):
        r.restart(row[key])
    r.hashes(row["deployment_receipts"])
    r.sha(row["registration"])


def build_authorities():
    members = {
        "remote-jobs": ("gway-remote", "sqlite"),
        "executor-jobs": ("gway-remote", "sqlite"),
        "remote-receipts": ("gway-remote", "owner-contract"),
    }
    return "remote-continuation", members, ('system-rebuild',), validate
