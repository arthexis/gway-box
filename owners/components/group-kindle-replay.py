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


def inbox_digest(entries):
    """Hash a normalized offline inbox without depending on enumeration order."""
    import hashlib
    import json
    import re

    inventory = {}
    for key, stream in entries:
        if (type(key) is not str or not re.fullmatch("[0-9a-f]{64}", key)
                or key in inventory or len(inventory) >= 100000):
            raise ValueError("invalid inbox entry")
        digest = hashlib.sha256()
        while True:
            block = stream.read(1024 * 1024)
            if type(block) is not bytes:
                raise ValueError("invalid inbox stream")
            if not block:
                break
            digest.update(block)
        inventory[key] = digest.hexdigest()
    return hashlib.sha256(json.dumps(sorted(inventory.items()), separators=(",", ":")).encode()).hexdigest()


def verify_roundtrip(rules, captured, restored, *, producer_receipt, producer_inbox):
    """Require separate authenticated producer pins before accepting replay."""
    rules.sha(producer_receipt)
    rules.sha(producer_inbox)
    for row in (captured, restored):
        validate(rules, row, {})
        rules.require(row["producer_receipt"] == producer_receipt)
        rules.require(row["producer_inbox"] == producer_inbox)
    rules.require(captured == restored)
