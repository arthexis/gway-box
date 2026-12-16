"""Restore the real Reports changefeed, forward state and collector in isolation."""
from contextlib import closing
import importlib.util
import json
import os
from pathlib import Path
import socket
import sqlite3
import tempfile
from unittest.mock import patch

import httpx
from ocpp_csms.evidence.store import EventStore
from ocpp_csms.schema import source_id
from ocpp_csms.node_identity import configured_node_id
from ocpp_reports.follow import follow, source_cursor
from ocpp_reports.changefeed import changes_page
from ocpp_reports.replication.forwarder import confirmed_cursor, forward_once, local_evidence_source
from ocpp_reports.replication.collector import Batch, accept_batch
from ocpp_reports.replication.history_queue import queue_history

ROOT = Path(__file__).resolve().parents[2]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


snapshot = load("snapshot-sqlite")
restore = load("restore-sqlite")
ENDPOINT = "https://collector.invalid/api/replication"


def rows(database, sql, parameters=()):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(sql, parameters).fetchall()


def collector_cursor(database, node):
    result = rows(database, "SELECT sequence FROM collector_cursors WHERE source_id=?", (node,))
    return result[0][0] if result else 0


def local_prefix(database, identity, node):
    page = changes_page(database, identity, limit=500)
    assert not page["more"]  # bounded disposable fixture, never a production scanner
    return [(node, item["sequence"], item["kind"], item["record_key"],
             json.dumps(item["payload"], sort_keys=True, separators=(",", ":"),
                        ensure_ascii=False, allow_nan=False)) for item in page["changes"]]


def collector_prefix(database, node):
    return rows(database, "SELECT source_id,sequence,kind,record_key,payload "
                "FROM collector_changes WHERE source_id=? ORDER BY sequence", (node,))


def validate_pair(warehouse, state, collector, node):
    """Fixture preflight only: use owner identities, ACK and changefeed contracts."""
    identity = local_evidence_source(warehouse)
    if rows(state, "SELECT evidence_source FROM source_bindings WHERE node_id=?", (node,)) != [(identity,)]:
        raise ValueError("restored forwarder binding mismatch")
    local = local_prefix(warehouse, identity, node)
    remote = collector_prefix(collector, node)
    ack = confirmed_cursor(state, node)
    remote_ack = collector_cursor(collector, node)
    sequences = {0, *(item[1] for item in local)}
    if (ack not in sequences or remote_ack not in sequences or ack > remote_ack
            or remote != [item for item in local if item[1] <= remote_ack]
            or (remote[-1][1] if remote else 0) != remote_ack):
        raise ValueError("incompatible restored forwarding prefix")
    return remote_ack


def mock_collector(database, *, lose_ack=False, expected_node=None):
    """Transport only is mocked; actual collector persistence and ACK are used."""
    def receive(request):
        body = json.loads(request.content)
        node = body["source_id"]
        assert expected_node is None or node == expected_node
        assert request.headers["authorization"] == "Bearer fixture-token"
        if request.url.path.endswith("/ready"):
            return httpx.Response(200, json={"source_id": node, "ready": True,
                                  "supported_kinds": ["meter_sample", "meter_enrichment",
                                                      "config_snapshot", "config_enrichment"]})
        assert request.url.path == "/api/replication"
        try:
            ack = accept_batch(database, Batch.model_validate(body))
        except ValueError:
            return httpx.Response(409)
        if lose_ack:
            raise httpx.ReadError("fixture lost ACK", request=request)
        return httpx.Response(200, json={"source_id": node, "ack": ack})
    return httpx.Client(transport=httpx.MockTransport(receive))


def send(warehouse, state, node, collector, *, lose_ack=False, limit=500):
    with mock_collector(collector, lose_ack=lose_ack, expected_node=node) as client:
        return forward_once(warehouse, state, node, ENDPOINT, "fixture-token",
                            limit=limit, client=client)


def create_source(root, name):
    data = root / (name + "-producer")
    # Fresh identities are normally configured per host. The two disposable
    # stores share a runner hostname, so inject distinct fixture-local TOML
    # through the owner's actual identity parser, never mutate /etc or DB IDs.
    config = root / (name + "-node.toml")
    config.write_text('[node]\nid = "fixture-' + name + '"\n')
    with patch("ocpp_csms.schema.configured_node_id", lambda: configured_node_id(config)):
        store = EventStore(data)
    tx = store.commit_start("same-fixture-cp", {"connector_id": 1, "id_tag": "SYNTHETIC",
                "meter_start": 100, "timestamp": "2026-01-01T00:00:00Z"})
    warehouse = root / (name + "-warehouse.sqlite")
    state = root / (name + "-state.sqlite")
    follow(warehouse, data, once=True)
    return store, tx, data, warehouse, state


def take(source, target):
    return snapshot.snapshot(source, target)["sha256"]


def rejected(callback):
    try:
        callback()
    except ValueError:
        return
    raise AssertionError("incompatible recovery accepted")


def main():
    if os.geteuid() == 0 or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise RuntimeError("non-root isolated network namespace required")
    with tempfile.TemporaryDirectory(prefix="box-replication-") as tmp:
        root = Path(tmp)
        collector = root / "collector.sqlite"
        store, tx, data, warehouse, state = create_source(root, "a")
        _, _, data_b, warehouse_b, state_b = create_source(root, "b")
        identity = source_id(data)
        assert identity != source_id(data_b)
        first = send(warehouse, state, "node-a", collector)
        other_ack = send(warehouse_b, state_b, "node-b", collector)
        assert first > 0 and other_ack > 0
        other = collector_prefix(collector, "node-b")
        # Preserve the acknowledged prefix before queuing additional history.
        old_state = root / "old-state.sqlite"
        old_collector = root / "old-collector.sqlite"
        sd = take(state, old_state)
        cd = take(collector, old_collector)
        old_warehouse = root / "old-warehouse.sqlite"
        wd = take(warehouse, old_warehouse)
        store.commit_transaction_evidence("same-fixture-cp", "MeterValues", {
            "connector_id": 1, "transaction_id": tx,
            "meter_value": [{"timestamp": "2026-01-01T00:05:00Z", "sampled_value": [
                {"measurand": "Energy.Active.Import.Register", "unit": "Wh", "value": "350"}]}]})
        follow(warehouse, data, once=True)
        ingest_cursor = source_cursor(warehouse, identity)
        queued = queue_history(warehouse, identity, apply=True)
        assert queued["queued"] == 1
        assert queue_history(warehouse, identity, apply=True)["queued"] == 0
        assert source_cursor(warehouse, identity) == ingest_cursor
        late_warehouse = root / "late-warehouse.sqlite"
        ld = take(warehouse, late_warehouse)
        pending = local_prefix(warehouse, identity, "node-a")
        last = pending[-1][1]
        assert last > first
        # Collector commits, but transport loses the response before state ACK.
        try:
            send(warehouse, state, "node-a", collector, lose_ack=True)
        except httpx.ReadError:
            pass
        else:
            raise AssertionError("lost ACK not propagated")
        assert confirmed_cursor(state, "node-a") == first
        assert collector_cursor(collector, "node-a") == last
        final_collector = root / "final-collector.sqlite"
        fd = take(collector, final_collector)
        receipt_before = rows(collector, "SELECT * FROM collector_receipts ORDER BY source_id")

        # Restore sender queue, earlier ACK and newer collector independently.
        rw, rs, rc = (root / name for name in ("restored-warehouse.sqlite",
                     "restored-state.sqlite", "restored-collector.sqlite"))
        restore.restore(late_warehouse, rw, ld)
        restore.restore(old_state, rs, sd)
        restore.restore(final_collector, rc, fd)
        assert validate_pair(rw, rs, rc, "node-a") == last
        # Retry the exact outstanding batch: owner ACK advances, collector
        # immutable rows and receipt freshness are unchanged.
        assert send(rw, rs, "node-a", rc) == last
        assert confirmed_cursor(rs, "node-a") == last
        assert collector_prefix(rc, "node-a") == pending
        assert collector_prefix(rc, "node-b") == other
        assert rows(rc, "SELECT * FROM collector_receipts ORDER BY source_id") == receipt_before
        assert send(rw, rs, "node-a", rc) == last
        assert queue_history(rw, identity, apply=True)["queued"] == 0
        assert rows(rc, "SELECT source_id,COUNT(*) FROM collector_meter_samples GROUP BY source_id") == [("node-a", 1)]

        # Restore collector too far back after an ACK; refuse before forwarding.
        behind = root / "behind.sqlite"
        restore.restore(old_collector, behind, cd)
        before = behind.read_bytes()
        rejected(lambda: validate_pair(rw, rs, behind, "node-a"))
        assert behind.read_bytes() == before
        # A warehouse restored before its committed queue is also incompatible.
        stale = root / "stale.sqlite"
        restore.restore(old_warehouse, stale, wd)
        rejected(lambda: validate_pair(stale, rs, rc, "node-a"))
        # A differently bound producer must not reuse the old cursor.
        rejected(lambda: validate_pair(warehouse_b, rs, rc, "node-a"))
        # Owner forwarder deliberately supports one local source, not a
        # multi-source local DB. Independent sources share the collector.
        follow(rw, data_b, once=True)
        rejected(lambda: local_evidence_source(rw))
        assert collector_prefix(rc, "node-b") == other
        print("Real Reports restored queue/ACK/collector: lost ACK replay, immutable history, receipt freshness, two-source isolation and incompatible skew rejection passed")


if __name__ == "__main__":
    main()
