"""Disposable real CSMS/Reports restore replay in the installed offline wheelset.

Use owner APIs and Box's existing SQLite snapshot/restore. No listeners,
network traffic, production locks, service activation, or customer state.
"""
from contextlib import closing, nullcontext
import importlib.util
import json
import shutil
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
supervisor = load("recovery-supervisor")
quiescence = load("recovery-quiescence")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def validate_replay_prefix(producer, warehouse, expected_source):
    """Fixture-only single-source compatibility check before any replay.

    Public export is the producer authority. Compare immutable event and
    energy sample contents throughout the complete committed fixture prefix.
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
        committed_events = {event_id: canonical(json.loads(payload)) for event_id, payload in db.execute(
            "SELECT event_id,payload FROM events WHERE source_id=? ORDER BY event_id",
            (expected_source,))}
        committed_samples = {(event_id, index): canonical(json.loads(payload))
                             for event_id, index, payload in db.execute(
            "SELECT event_id,sample_index,payload FROM energy_samples WHERE source_id=?",
            (expected_source,))}
    cursor = 0
    prefix = {}
    energy = {}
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
        for event in data["events"]:
            if event["id"] in prefix:
                raise ValueError("duplicate producer event in prefix")
            prefix[event["id"]] = canonical(event)
        for sample in data["energy"]:
            key = sample["source_event_id"], sample["sample_index"]
            if key in energy:
                raise ValueError("duplicate producer sample in prefix")
            energy[key] = canonical(sample)
        pages.append(page)
        cursor = following
    if cursor != committed or prefix != committed_events or energy != committed_samples:
        raise ValueError("committed immutable prefix missing or inconsistent")
    return pages


def events(database):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute("SELECT source_id,event_id,payload FROM events ORDER BY source_id,event_id").fetchall()


def samples(database):
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute("SELECT source_id,event_id,sample_index,payload FROM energy_samples "
                          "ORDER BY source_id,event_id,sample_index").fetchall()


def exercise_group_supervisor(root, producer_snapshot, warehouse_snapshot, identity,
                              expected_events, expected_samples, *, should_defer=False):
    """Real owner replay, under a synthetic dependency/effect manager.

    The fixture input is private and disposable. No installed service is
    touched; CSMS is deliberately outside the Reports stop allowlist.
    Replay on an independent copy, not the supervisor's sealed restore.
    """
    label = "incompatible" if should_defer else "compatible"
    source = root / (label + "-sources")
    source.mkdir(mode=0o700)
    producer_path, warehouse_path = source / "producer.sqlite", source / "warehouse.sqlite"
    shutil.copyfile(producer_snapshot, producer_path)
    shutil.copyfile(warehouse_snapshot, warehouse_path)
    stage = root / (label + "-generation")
    anchor, reader = "fixture-ingest.service", "fixture-reader.service"
    diagnostics, timer = "fixture-diagnostics.service", "fixture-diagnostics.timer"
    critical = "fixture-csms.service"
    plan = {anchor: [reader], reader: [], diagnostics: [], timer: [diagnostics]}
    inventory = {"schema_version": 1, "box_id": "gway-fixture-reports",
                 "resources": [
                     {"id": "producer", "owner": "csms", "method": "sqlite", "scope": "fixture evidence"},
                     {"id": "warehouse", "owner": "reports", "method": "sqlite", "scope": "fixture cursor"}],
                 "groups": [
                     {"id": "csms", "members": ["producer"], "required_evidence": "producer identity"},
                     {"id": "reports", "members": ["warehouse"], "required_evidence": "committed prefix replay"}],
                 "unresolved": ["disposable fixture; no production ownership or boundary claim"]}
    dependencies = {"schema_version": 1, "box_id": inventory["box_id"],
                    "groups": [{"id": "csms", "requires": []},
                               {"id": "reports", "requires": ["csms"]}]}

    class Proof:
        def recheck(self):
            return True  # source is disposable and has no concurrent writer

    class Manager:
        def __init__(self):
            self.states = {anchor: "active", reader: "active", diagnostics: "inactive",
                           timer: "inactive", critical: "active"}
            self.effects = []

        def observe(self, unit):
            return self.states[unit]

        def stop(self, unit):
            assert unit == anchor
            self.effects.append(("stop", unit))
            self.states.update({anchor: "inactive", reader: "inactive"})

        def start(self, unit):
            assert unit == anchor
            self.effects.append(("start", unit))
            self.states.update({anchor: "active", reader: "active"})

    manager = Manager()

    def verify_producer(restored, deps):
        assert not deps and manager.states[critical] == "active"
        with tempfile.TemporaryDirectory(dir=root) as work:
            data = Path(work)
            shutil.copyfile(restored["producer"], data / DATABASE_FILENAME)
            return source_id(data) == identity

    def verify_reports(restored, deps):
        assert manager.states[anchor] == manager.states[reader] == "inactive"
        assert manager.states[critical] == "active"
        with tempfile.TemporaryDirectory(dir=root) as work:
            work = Path(work)
            data = work / "producer"
            data.mkdir(mode=0o700)
            shutil.copyfile(deps["csms"]["producer"], data / DATABASE_FILENAME)
            warehouse = work / "reports.sqlite"
            shutil.copyfile(restored["warehouse"], warehouse)
            before = warehouse.read_bytes()
            try:
                pages = validate_replay_prefix(data, warehouse, identity)
            except ValueError:
                assert warehouse.read_bytes() == before
                if should_defer:
                    return False
                raise
            if should_defer:
                raise AssertionError("incompatible prefix passed review")
            for page in pages:
                ingest_page(warehouse, page)
            follow(warehouse, data, once=True, limit=1)
            follow(warehouse, data, once=True, limit=1)
            [latest] = current_transactions(warehouse)
            return (events(warehouse) == expected_events and samples(warehouse) == expected_samples
                    and latest["transaction"]["energy_wh"] == 500
                    and latest["transaction"]["stopped_at"] is not None)

    kwargs = dict(source_root=source, inventory=inventory, dependencies=dependencies,
                  sources={"producer": producer_path, "warehouse": warehouse_path},
                  owner_adapters={}, scopes={
                      "csms": lambda directory, attempt: nullcontext(Proof()),
                      "reports": lambda directory, attempt: quiescence.pause(
                          directory, attempt=attempt, plan=plan, allowed=plan, adapter=manager,
                          proof=Proof(), drain_only=[diagnostics],
                          effect_groups={anchor: [anchor, reader]})},
                  verifiers={"csms": verify_producer, "reports": verify_reports})
    if should_defer:
        try:
            supervisor.stage_fixture_generation(stage, **kwargs)
        except supervisor.Deferred as exc:
            assert "owner coupled restore invariant" in str(exc)
        else:
            raise AssertionError("incompatible grouped recovery sealed")
        assert not (stage / "receipt.json").exists()
        assert not (stage / "reports/receipt.json").exists()
    else:
        result = supervisor.stage_fixture_generation(stage, **kwargs)
        assert result["fixture_selected_graph_verified"]
        assert not result["restore_verified"] and not result["production_last_good"]
        receipt = json.loads((stage / "reports/receipt.json").read_text())
        assert receipt["quiescence_journal_sha256"] == supervisor.digest(
            (stage / "reports/quiescence.json").read_bytes())
    journal = json.loads((stage / "reports/quiescence.json").read_text())
    assert journal["status"] == "reconciled"
    assert journal["stop_intent"] == [anchor, reader]
    assert manager.effects == [("stop", anchor), ("start", anchor)]
    assert manager.states == {anchor: "active", reader: "active", diagnostics: "inactive",
                              timer: "inactive", critical: "active"}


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
        # A payload change with a reused immutable event ID is not a
        # matching prefix, even if the cursor and all IDs still match.
        reused = root / "reused.sqlite"
        restore.restore(late_warehouse, reused, lw["sha256"])
        with closing(sqlite3.connect(reused)) as db, db:
            db.execute("UPDATE events SET payload=? WHERE source_id=? AND event_id=?",
                       (json.dumps({"id": first_cursor, "fixture-conflict": True}), identity, first_cursor))
        before = reused.read_bytes()
        try:
            validate_replay_prefix(recovered, reused, identity)
        except ValueError:
            pass
        else:
            raise AssertionError("same-ID conflicting payload accepted")
        assert reused.read_bytes() == before
        print("Reverse skew, mismatched identity, missing and conflicting committed evidence rejected before replay")

        exercise_group_supervisor(root, late_producer, early_warehouse, identity,
                                  expected_events, expected_samples)
        exercise_group_supervisor(root, early_producer, late_warehouse, identity,
                                  expected_events, expected_samples, should_defer=True)
        print("Real owner replay with synthetic coordinated Reports service effects and no incompatible seal passed")


if __name__ == "__main__":
    main()
