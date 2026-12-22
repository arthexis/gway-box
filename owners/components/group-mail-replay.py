"""Required mail-replay bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("index", "deliveries"))
    r.sha(row["index"])
    r.delivery(row["deliveries"])


def build_authorities():
    members = {
        "mail-index": ("gway-mail", "sqlite"),
    }
    return "mail-replay", members, ('system-rebuild',), validate


def receipt_evidence(snapshot, *, reviewed_holds):
    """Read a standalone restored receipt store. A hold never permits resend."""
    from contextlib import closing
    import hashlib
    import json
    from pathlib import Path
    import re
    import sqlite3

    def pin(values):
        return hashlib.sha256(json.dumps(values, separators=(",", ":")).encode()).hexdigest()

    delivered, held = {}, {}
    uri = Path(snapshot).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("invalid receipt store")
        columns = db.execute("PRAGMA table_info(mail_receipt)").fetchall()
        if [(c[1], c[5]) for c in columns] != [
            ("principal", 1), ("request_id", 2), ("state", 0), ("created", 0)
        ]:
            raise ValueError("receipt schema mismatch")
        for principal, rid, state, created in db.execute(
            "SELECT principal, request_id, state, created FROM mail_receipt"
        ):
            if (type(principal) is not str or not principal or type(rid) is not str
                    or not re.fullmatch("[0-9a-f]{32}", rid)
                    or type(created) is not int or created < 0
                    or state not in ("accepted", "attempting", "uncertain")):
                raise ValueError("invalid receipt")
            key = pin([principal, rid])
            if key in delivered or key in held or len(delivered) + len(held) >= 100000:
                raise ValueError("invalid receipt coverage")
            target = delivered if state == "accepted" else held
            target[key] = pin([key, state, created])
    if type(reviewed_holds) is not dict or held != reviewed_holds:
        raise ValueError("independent reconciliation required")
    expected = delivered | held
    return {"index": pin(sorted(expected.items())),
            "deliveries": {"expected": expected, "pending": held, "delivered": delivered}}


def verify_roundtrip(rules, captured, restored):
    for row in (captured, restored):
        validate(rules, row, {})
    rules.require(captured == restored)
