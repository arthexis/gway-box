from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
import importlib.util
import json
from pathlib import Path
import tempfile
import threading
import unittest
from zoneinfo import ZoneInfo

root = Path(__file__).resolve().parents[1]
def load(name):
    spec = importlib.util.spec_from_file_location(name, root / "scripts" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

journal = load("recovery-journal")
schedule = load("recovery-schedule")


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.store = journal.Journal(self.dir)
        self.store.initialize()

    def test_conflict_both_directions(self):
        for i, kind in enumerate(("work", "maintenance")):
            key = str(i)
            token = self.store.reserve(key, kind)
            with self.assertRaises(journal.Busy):
                self.store.reserve("other", "maintenance" if kind == "work" else "work")
            self.store.finish(key, token, "completed")
        self.assertEqual(len(self.store.history()), 2)

    def test_concurrent_admission(self):
        barrier = threading.Barrier(2)
        def contender(i):
            barrier.wait()
            try:
                return self.store.reserve(str(i), "maintenance")
            except journal.Busy:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(contender, range(2)))
        self.assertEqual(sum(x is not None for x in results), 1)

    def test_restart_keeps_unresolved_claim(self):
        token = self.store.reserve("first", "maintenance")
        reopened = journal.Journal(self.dir)
        self.assertEqual(reopened.status()["state"], "busy-or-unreconciled")
        with self.assertRaises(journal.Busy):
            reopened.reserve("second", "work")
        self.assertNotIn(token, json.dumps(reopened.history()))
        with self.assertRaises(ValueError):
            reopened.finish("first", "wrong", "completed")
        reopened.finish("first", token, "failed")
        self.assertFalse(reopened.status()["coverage_verified"])

    def test_duplicate_request_and_deferral_history(self):
        self.assertTrue(self.store.record_deferral("a", "deferred"))
        self.assertFalse(self.store.record_deferral("a", "deferred"))
        with self.assertRaises(ValueError):
            self.store.reserve("a", "maintenance")
        self.assertEqual(len(self.store.history()), 1)

    def test_deferral_reason_durable_immutable_and_redacted(self):
        token = self.store.reserve("owner-work", "work")
        self.assertTrue(self.store.record_deferral("attempt", "deferred",
                                                   reason="local-reservation-unavailable"))
        reopened = journal.Journal(self.dir)
        self.assertFalse(reopened.record_deferral("attempt", "deferred",
                                                  reason="local-reservation-unavailable"))
        for reason in (None, "owner-state-unknown", "secret arbitrary exception", ["unsafe"]):
            with self.assertRaises(ValueError):
                reopened.record_deferral("attempt", "deferred", reason=reason)
        history = reopened.history()
        self.assertEqual(history[0]["reason"], "local-reservation-unavailable")
        self.assertIsNone(history[1]["reason"])
        self.assertNotIn(token, json.dumps(history))
        self.assertEqual(reopened.status()["active_count"], 1)
        reopened.finish("owner-work", token, "failed")

    def test_legacy_receipts_readable_without_migration(self):
        # Construct the exact legacy schema in this disposable journal.
        with self.store.transaction() as db:
            db.execute("ALTER TABLE requests DROP COLUMN reason")
            db.execute("UPDATE schema_version SET version=1")
        self.assertTrue(self.store.record_deferral("legacy", "skipped"))
        before = self.store.path.read_bytes()
        reopened = journal.Journal(self.dir)
        self.assertIsNone(reopened.history()[0]["reason"])
        with self.assertRaisesRegex(ValueError, "no implicit migration"):
            reopened.record_deferral("new", "deferred", reason="policy-disabled")
        self.assertEqual(reopened.history()[0]["request_id"], "legacy")
        self.assertEqual(self.store.path.read_bytes(), before)

    def test_corrupt_reason_not_exposed(self):
        self.store.record_deferral("attempt", "deferred", reason="owner-state-unknown")
        with self.store.transaction() as db:
            db.execute("UPDATE requests SET reason='unsafe exception text'")
        with self.assertRaises(ValueError):
            self.store.history()

    def test_no_overwrite(self):
        self.store.record_deferral("a", "skipped")
        with self.assertRaises(FileExistsError):
            self.store.initialize()
        self.assertEqual(self.store.history()[0]["state"], "skipped")


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((root / "docs/recovery/gway-001.example.json").read_text())
        self.policy["enabled"] = True
        self.zone = ZoneInfo("America/Monterrey")

    def at(self, hour, minute=0):
        return datetime(2026, 12, 16, hour, minute, tzinfo=self.zone)

    def test_window_and_retry(self):
        result = schedule.decision(self.policy, self.at(2), estimated_seconds=3600)
        self.assertEqual(result["next_opportunity"], self.at(2, 15).isoformat())
        self.assertFalse(result["admitted"])
        self.assertTrue(result["stale_last_good"])

    def test_insufficient_time(self):
        result = schedule.decision(self.policy, self.at(5, 50), estimated_seconds=3600)
        self.assertEqual(result["reason"], "insufficient-window")
        self.assertEqual(result["next_opportunity"], (self.at(2)+timedelta(days=1)).isoformat())

    def test_no_catchup(self):
        result = schedule.decision(self.policy, self.at(6), estimated_seconds=60)
        self.assertEqual(result["reason"], "outside-window")

    def test_fresh_and_disabled(self):
        self.policy["enabled"] = False
        result = schedule.decision(self.policy, self.at(3), estimated_seconds=60, last_good=self.at(2))
        self.assertEqual(result["reason"], "policy-disabled")
        self.assertFalse(result["stale_last_good"])
        self.assertIsNone(result["next_opportunity"])

    def test_dst_gap_and_fold_boundary_rejected(self):
        self.policy["schedule"]["timezone"] = "America/New_York"
        zone = ZoneInfo("America/New_York")
        for month, day, start in ((3, 8, "02:00"), (11, 1, "01:00")):
            self.policy["schedule"]["time"] = start
            with self.subTest(month=month, day=day):
                with self.assertRaisesRegex(ValueError, "ambiguous or nonexistent"):
                    schedule.decision(self.policy, datetime(2026, month, day, 4, tzinfo=zone),
                                      estimated_seconds=60)
                # Do not advertise an invalid next-day opening either.
                with self.assertRaisesRegex(ValueError, "ambiguous or nonexistent"):
                    schedule.decision(self.policy, datetime(2026, month, day-1, 7, tzinfo=zone)
                                      if day > 1 else datetime(2026, 10, 31, 7, tzinfo=zone),
                                      estimated_seconds=60)

    def test_dst_transition_inside_window_uses_elapsed_seconds(self):
        self.policy["schedule"].update(timezone="America/New_York", time="00:00", window_end="04:00")
        zone = ZoneInfo("America/New_York")
        now = datetime(2026, 3, 8, 0, tzinfo=zone)
        self.assertEqual(schedule.decision(self.policy, now, estimated_seconds=4*3600)["reason"],
                         "insufficient-window")
        self.assertEqual(schedule.decision(self.policy, now, estimated_seconds=3*3600)["reason"],
                         "local-reservation-unavailable")
        now = datetime(2026, 11, 1, 0, tzinfo=zone)
        self.assertEqual(schedule.decision(self.policy, now, estimated_seconds=5*3600)["reason"],
                         "local-reservation-unavailable")

    def test_invalid_duration_and_future_backup(self):
        with self.assertRaises(ValueError):
            schedule.decision(self.policy, self.at(2), estimated_seconds=True)
        with self.assertRaises(ValueError):
            schedule.decision(self.policy, self.at(2), estimated_seconds=60, last_good=self.at(3))


if __name__ == "__main__":
    unittest.main()
