"""Required system-rebuild bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("boot_root", "identity", "peripherals", "ownership"))
    r.hashes(row["boot_root"], labels=r.labels["boot-root"])
    r.hashes(row["identity"], labels=r.labels["node-identity"])
    r.hashes(row["peripherals"], labels=r.labels["peripheral-config"])
    r.sha(row["ownership"])


def build_authorities():
    members = {
        "boot-root": ("gway-box", "stable-tree"),
        "node-identity": ("gway-box", "stable-tree"),
        "peripheral-config": ("component-owners", "owner-contract"),
    }
    return "system-rebuild", members, (), validate
