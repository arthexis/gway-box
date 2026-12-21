"""Required charging-recovery bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("csms_schema", "source_heads", "databases", "globals", "roles", "extensions"))
    for key in ("csms_schema", "globals", "roles", "extensions"):
        r.sha(row[key])
    r.hashes(row["databases"])
    r.require(row["databases"])
    heads = row["source_heads"]
    r.require(type(heads) is dict and 0 < len(heads) <= 100000)
    for source, number in heads.items():
        r.sha(source)
        r.require(type(number) is int and number >= 0)


def build_authorities():
    members = {
        "csms": ("ocpp-csms", "owner-contract"),
        "postgres": ("postgresql", "postgres-logical"),
    }
    return "charging-recovery", members, ('system-rebuild',), validate
