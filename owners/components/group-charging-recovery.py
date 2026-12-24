"""Required charging-recovery bindings and private replay invariants."""


def validate(r, row, deps):
    r.fields(row, ("csms_schema", "source_heads", "databases", "globals", "roles", "extensions"))
    for key in ("csms_schema", "globals", "roles", "extensions"):
        r.sha(row[key])
    r.hashes(row["databases"])
    r.require(row["databases"])
    validate_heads(r, row["source_heads"])


def validate_heads(r, heads):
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


def validate_client_only(r, row, deps):
    """Explicit reviewed profile for a host with no local PostgreSQL server."""
    r.fields(row, ("csms_schema", "source_heads", "postgresql", "consumer_inventory"))
    r.sha(row["csms_schema"])
    r.sha(row["consumer_inventory"])
    r.fields(row["postgresql"], ("role", "local_server_absent", "local_data_absent",
                                "local_consumers_absent"))
    r.require(row["postgresql"] == dict(role="client-only", local_server_absent=True,
                                      local_data_absent=True, local_consumers_absent=True))
    for key in ("local_server_absent", "local_data_absent", "local_consumers_absent"):
        r.require(row["postgresql"][key] is True)
    validate_heads(r, row["source_heads"])


def build_client_only_authorities():
    # Explicit selection; never silently drop a PostgreSQL logical resource.
    return "charging-recovery", {"csms": ("ocpp-csms", "owner-contract")}, (
        "system-rebuild",), validate_client_only


def export_witness(pages, *, source_id, recovered_head):
    """Measure validated export/v1 pages from one isolated, stable restore."""
    import hashlib
    import json

    if type(source_id) is not str or not source_id.strip():
        raise ValueError("missing source")
    if type(recovered_head) is not int or recovered_head < 0:
        raise ValueError("invalid independent head")
    source = hashlib.sha256(source_id.encode()).hexdigest()
    digest = hashlib.sha256(b"ocpp-events-v1\n" + source.encode() + b"\n")
    position = count = 0
    more = True
    for page in pages:
        if not more or type(page) is not dict or page.get("schema") != "ocpp-csms/export/v1":
            raise ValueError("unexpected export page")
        data = page.get("data")
        if type(data) is not dict or data.get("source_id") != source_id:
            raise ValueError("export source changed")
        cursor, events = data.get("cursor"), data.get("events")
        if (type(cursor) is not dict or type(events) is not list
                or type(cursor.get("after")) is not int or cursor["after"] != position
                or type(cursor.get("next")) is not int or type(cursor.get("more")) is not bool):
            raise ValueError("invalid export boundary")
        more = cursor["more"]
        if not events and (more or count):
            raise ValueError("unexpected empty page")
        for event in events:
            key = event.get("id") if type(event) is dict else None
            if type(key) is not int or not position < key <= recovered_head:
                raise ValueError("invalid event order")
            payload = json.dumps(event, sort_keys=True, separators=(",", ":"),
                                 ensure_ascii=False, allow_nan=False)
            digest.update(payload.encode() + b"\n")
            position = key
            count += 1
        if cursor["next"] != position:
            raise ValueError("wrong page end")
    if more or position != recovered_head:
        raise ValueError("incomplete export")
    return dict(source=source, head=position, count=count, events=digest.hexdigest())


def verify_roundtrip(rules, captured, restored, witnesses):
    """Compare independently normalized logical restore and CSMS evidence."""
    for row in (captured, restored):
        validate(rules, row, {})
    verify_export_roundtrip(rules, captured, restored, witnesses)


def verify_client_only_roundtrip(rules, captured, restored, witnesses):
    for row in (captured, restored):
        validate_client_only(rules, row, {})
    verify_export_roundtrip(rules, captured, restored, witnesses)


def verify_export_roundtrip(rules, captured, restored, witnesses):
    rules.require(captured == restored)
    heads = {}
    for item in witnesses:
        rules.fields(item, ("source", "head", "count", "events"))
        rules.sha(item["source"])
        rules.sha(item["events"])
        head, count = item["head"], item["count"]
        rules.require(item["source"] not in heads and type(head) is int
                      and type(count) is int and 0 <= count <= head
                      and bool(head) == bool(count))
        heads[item["source"]] = head
    rules.require(heads == restored["source_heads"])
