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


def verify_warehouse(database, witnesses, cursors):
    """Verify every source after durable replay in an isolated SQLite warehouse."""
    import hashlib
    import json
    from pathlib import Path
    import sqlite3
    from contextlib import closing

    expected = {}
    for item in witnesses:
        key = item["source"]
        if key in expected or type(item["head"]) is not int or type(item["count"]) is not int:
            raise ValueError("invalid witness")
        expected[key] = item
    if not expected or set(expected) != set(cursors):
        raise ValueError("incomplete cursor coverage")
    replayed = {}
    digests = {}
    uri = Path(database).resolve(strict=True).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        if db.execute("SELECT 1 FROM events e WHERE NOT EXISTS "
                      "(SELECT 1 FROM sources s WHERE s.source_id=e.source_id) LIMIT 1").fetchone():
            raise ValueError("orphan event")
        for source, final in db.execute("SELECT source_id, cursor FROM sources"):
            key = hashlib.sha256(source.encode()).hexdigest()
            if key not in expected or key in replayed:
                raise ValueError("unexpected source")
            witness = expected[key]
            start = cursors[key]
            if (type(start) is not int or type(final) is not int
                    or not 0 <= start <= final == witness["head"]):
                raise ValueError("cursor mismatch")
            digest = hashlib.sha256(b"ocpp-events-v1\n" + key.encode() + b"\n")
            last = count = 0
            seen_start = start == 0
            for identity, payload in db.execute(
                    "SELECT event_id, payload FROM events WHERE source_id=? ORDER BY event_id",
                    (source,)):
                event = json.loads(payload)
                if (type(identity) is not int or identity <= last or type(event) is not dict
                        or type(event.get("id")) is not int or event["id"] != identity):
                    raise ValueError("event identity mismatch")
                canonical = json.dumps(event, sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=False, allow_nan=False)
                if canonical != payload:
                    raise ValueError("noncanonical event")
                digest.update(canonical.encode() + b"\n")
                seen_start |= identity == start
                last = identity
                count += 1
            if (not seen_start or last != final or count != witness["count"]
                    or digest.hexdigest() != witness["events"]):
                raise ValueError("incomplete or divergent replay")
            replayed[key] = final
            digests[key] = digest.hexdigest()
    if set(replayed) != set(expected):
        raise ValueError("missing recovered source")
    combined = json.dumps(digests, sort_keys=True, separators=(",", ":")).encode()
    return {"cursors": dict(cursors), "replayed": replayed,
            "events": hashlib.sha256(combined).hexdigest()}
