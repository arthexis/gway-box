"""Required kindle-replay bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("inbox", "producer_inbox", "producer_receipt", "unfinished",
                   "triggers", "registry", "tome", "deliveries"))
    for key in ("inbox", "producer_inbox", "producer_receipt", "triggers", "registry", "tome"):
        r.sha(row[key])
    # Producer authentication is required independently from the site.
    r.require(row["inbox"] == row["producer_inbox"] and row["unfinished"] == [])
    r.delivery(row["deliveries"])


def build_authorities():
    members = {
        "kindle-state": ("kindle-postbox", "owner-contract"),
    }
    return "kindle-replay", members, ('system-rebuild', 'developer-continuation'), validate
