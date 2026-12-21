"""Required reports-replay bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("warehouse", "auth", "cursors", "replayed", "events"))
    for key in ("warehouse", "auth", "events"):
        r.sha(row[key])
    # Same source ID can survive a rollback. Reject a consumer ahead of
    # the actual recovered producer, or replay missing any required tail.
    heads = deps["charging-recovery"]["source_heads"]
    r.fields(row["cursors"], heads)
    r.fields(row["replayed"], heads)
    for source, head in heads.items():
        cursor, final = row["cursors"][source], row["replayed"][source]
        r.require(type(cursor) is int and type(final) is int and 0 <= cursor <= head == final)


def build_authorities():
    members = {
        "reports-warehouse": ("ocpp-reports", "sqlite"),
        "reports-auth": ("ocpp-reports", "sqlite"),
        "reports-cursors": ("ocpp-reports", "owner-contract"),
    }
    return "reports-replay", members, ('system-rebuild', 'charging-recovery'), validate
