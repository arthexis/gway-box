"""Disposable real CSMS/Reports restore replay in the installed offline wheelset.

Use owner APIs and Box's existing SQLite snapshot/restore. No listeners,
network traffic, production locks, service activation, or customer state.
"""
from contextlib import closing
import importlib.util
import os
from pathlib import Path
import socket
import sqlite3
import tempfile
from unittest.mock import patch

from ocpp_csms.evidence.store import EventStore
from ocpp_csms.export_contract import export_contract
from ocpp_csms.schema import DATABASE_FILENAME, source_id
from ocpp_csms.node_identity import configured_node_id
from ocpp_reports.follow import follow, source_cursor
from ocpp_reports.ingest import ingest_page
from ocpp_reports.transaction_projection import current_transactions

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


snapshot = load("snapshot-sqlite")
restore = load("restore-sqlite")


def validate_replay_prefix(producer, warehouse, expected_source):
    """Fixture-only single-source compatibility check before any replay.

    Public export is the producer authority. Read immutable warehouse event
    IDs only to compare the committed prefix; owner ingestion checks payloads.
    Reject a restored warehouse ahead of its producer, an identity mismatch,
    or an incomplete immutable prefix. Bound the fixture to 64 pages.
    """
    if source_id(producer) != expected_source:
        raise ValueError("restored producer identity mismatch")
    with closing(sqlite3.connect(warehouse.as_uri() + "?mode=ro", uri=True)) as db:
        sources = db.execute("SELECT source_id FROM sources").fetchall()
        if sources != [(expected_source,)]:
            raise ValueError("fixture warehouse identity mismatch")
        committed = source_cursor(warehouse, expected_source)
        if not 0 <= committed <= 64:
            raise ValueError("fixture cursor outside acceptance bound")
        ids = [row[0] for row in db.execute(
            "SELECT event_id FROM events WHERE source_id=? ORDER BY event_id",
            (expected_source,))]
    cursor = 0
    prefix = []
    pages = []
    for _ in range(64):
        if cursor == committed:
            break
        page = export_contract(producer, after=cursor, limit=1)
        data = page["data"]
        following = data["cursor"]["next"]
        if (data["source_id"] != expected_source or not cursor < following <= committed
                or data["cursor"]["after"] != cursor):
            raise ValueError("warehouse cursor exceeds or diverges from restored producer")
        prefix.extend(event["id"] for event in data["events"])
        pages.append(page)
        cursor = following
    if cursor != committed or prefix != ids:
        raise ValueError("committed immutable prefix missing or inconsistent")
    return pages


def events(database):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute("SELECT source_id,event_id,payload FROM events ORDER BY source_id,event_id").fetchall()


def samples(database):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute("SELECT source_id,event_id,sample_index,payload FROM energy_samples "
                          "ORDER BY source_id,event_id,sample_index").fetchall()


def main():
    if os.geteuid() == 0 or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("non-root isolated network namespace required")
    with tempfile.TemporaryDirectory(prefix="box-replay-") as tmp:
        root = Path(tmp)
        original = root / "producer"
        warehouse = root / "warehouse.sqlite"
        store = EventStore(original)
        identity = source_id(original)
        tx = store.commit_start("fixture-cp", {
            "connector_id": 1, "id_tag": "SYNTHETIC", "meter_start": 100,
            "timestamp": "2026-01-01T00:00:00Z"})
        follow(warehouse, original, once=True, limit=1)
        first_cursor = source_cursor(warehouse, identity)
        assert first_cursor > 0
        # Capture a valid older producer and an independently consistent
        # warehouse before the later evidence arrives.
        early_producer = root / "early-producer.sqlite"
        early_warehouse = root / "early-warehouse.sqlite"
        ep = snapshot.snapshot(store.path, early_producer)
        ew = snapshot.snapshot(warehouse, early_warehouse)

        store.commit_transaction_evidence("fixture-cp", "MeterValues", {
            "connector_id": 1, "transaction_id": tx,
            "meter_value": [{"timestamp": "2026-01-01T00:05:00Z", "sampled_value": [
                {"measurand": "Energy.Active.Import.Register", "unit": "Wh", "value": "350"}]}]})
        store.commit_transaction_evidence("fixture-cp", "StopTransaction", {
            "transaction_id": tx, "meter_stop": 600, "timestamp": "2026-01-01T00:10:00Z"})
        late_producer = root / "late-producer.sqlite"
        lp = snapshot.snapshot(store.path, late_producer)
        follow(warehouse, original, once=True, limit=1)
        last_cursor = source_cursor(warehouse, identity)
        assert last_cursor > first_cursor
        expected_events, expected_samples = events(warehouse), samples(warehouse)
        assert len(expected_events) >= 3 and expected_samples
        late_warehouse = root / "late-warehouse.sqlite"
        lw = snapshot.snapshot(warehouse, late_warehouse)
        expected_tx = current_transactions(warehouse)
        assert len(expected_tx) == 1
        assert expected_tx[0]["transaction"]["energy_wh"] == 500

        # Forward skew is allowed: replay the missing committed events
        # from a newer producer into an older warehouse.
        recovered = root / "recovered"
        recovered.mkdir(mode=0o700)
        restore.restore(late_producer, recovered / DATABASE_FILENAME, lp["sha256"])
        recovered_warehouse = root / "recovered-warehouse.sqlite"
        restore.restore(early_warehouse, recovered_warehouse, ew["sha256"])
        prefix = validate_replay_prefix(recovered, recovered_warehouse, identity)
        for page in prefix:
            assert ingest_page(recovered_warehouse, page) == first_cursor
        follow(recovered_warehouse, recovered, once=True, limit=1)
        assert source_cursor(recovered_warehouse, identity) == last_cursor
        assert events(recovered_warehouse) == expected_events
        assert samples(recovered_warehouse) == expected_samples
        result = current_transactions(recovered_warehouse)
        assert len(result) == 1 and result[0]["transaction"]["energy_wh"] == 500
        assert result[0]["transaction"]["stopped_at"] is not None
        # Replay the exact committed producer prefix through the real
        # owner API. Immutable evidence and cursor cannot duplicate or rewind.
        for page in validate_replay_prefix(recovered, recovered_warehouse, identity):
            assert ingest_page(recovered_warehouse, page) == last_cursor
        follow(recovered_warehouse, recovered, once=True, limit=1)
        assert events(recovered_warehouse) == expected_events
        assert samples(recovered_warehouse) == expected_samples
        assert source_cursor(recovered_warehouse, identity) == last_cursor
        [latest] = current_transactions(recovered_warehouse)
        assert latest["transaction"]["energy_wh"] == 500
        print("Real CSMS/Reports restored identity, forward replay and immutable no-duplicate evidence passed")

        # Reverse skew must defer: the newer warehouse claims committed
        # events that an older restored producer cannot replay.
        old = root / "old"
        old.mkdir(mode=0o700)
        restore.restore(early_producer, old / DATABASE_FILENAME, ep["sha256"])
        ahead = root / "ahead.sqlite"
        restore.restore(late_warehouse, ahead, lw["sha256"])
        before = ahead.read_bytes()
        try:
            validate_replay_prefix(old, ahead, identity)
        except ValueError:
            pass
        else:
            raise AssertionError("warehouse ahead of restored producer accepted")
        assert ahead.read_bytes() == before
        # Identity mismatch and missing evidence must also fail before replay.
        other = root / "other"
        config = root / "other-node.toml"
        config.write_text('[node]\nid = "fixture-other"\n')
        with patch("ocpp_csms.schema.configured_node_id", lambda: configured_node_id(config)):
            EventStore(other)
        assert source_id(other) != identity
        try:
            validate_replay_prefix(other, ahead, identity)
        except ValueError:
            pass
        else:
            raise AssertionError("different producer identity accepted")
        assert ahead.read_bytes() == before
        with closing(sqlite3.connect(ahead)) as db, db:
            db.execute("DELETE FROM events WHERE source_id=? AND event_id=?",
                       (identity, first_cursor))
        before = ahead.read_bytes()
        try:
            validate_replay_prefix(recovered, ahead, identity)
        except ValueError:
            pass
        else:
            raise AssertionError("missing committed event accepted")
        assert ahead.read_bytes() == before
        print("Reverse skew, mismatched identity and missing committed evidence rejected before replay")


if __name__ == "__main__":
    main()
