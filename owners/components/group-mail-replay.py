"""Required mail-replay bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("index", "deliveries"))
    r.sha(row["index"])
    r.delivery(row["deliveries"])


def build_authorities():
    members = {
        "mail-index": ("gway-mail", "sqlite"),
        "mail-queue": ("gway-mail", "owner-contract"),
    }
    return "mail-replay", members, ('system-rebuild',), validate
