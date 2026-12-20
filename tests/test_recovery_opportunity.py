from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import tempfile
from threading import Barrier
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("opportunity", ROOT / "scripts/recovery-opportunity.py")
opportunity = importlib.util.module_from_spec(spec)
spec.loader.exec_module(opportunity)


class OpportunityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name).resolve()
        self.slot = "scheduled-20261220T200000Z"
        self.kwargs = dict(slot=self.slot, policy_sha256="a" * 64, estimated_seconds=10800,
                           reason="local-reservation-unavailable")
        self.receipt = self.directory / (self.slot + ".json")

    def record(self, **changes):
        return opportunity.record_deferral(self.directory, **{**self.kwargs, **changes})

    def test_terminal_deferral_is_immutable_and_redacted(self):
        first = self.record()
        self.assertEqual(first["outcome"], "recorded")
        raw = self.receipt.read_bytes()
        check = json.loads(raw)
        self.assertFalse(check["backup_admitted"])
        self.assertFalse(check["live_runner_available"])
        self.assertEqual(check["reason"], "local-reservation-unavailable")
        self.assertEqual(self.receipt.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.record(), {**first, "outcome": "already-recorded"})
        for change in (dict(policy_sha256="b" * 64), dict(estimated_seconds=1800),
                       dict(reason="insufficient-window")):
            with self.assertRaises(ValueError):
                self.record(**change)
        self.assertEqual(self.receipt.read_bytes(), raw)

    def test_parallel_offers_never_create_multiple_receipts(self):
        barrier = Barrier(8)
        def attempt(_):
            barrier.wait()
            try:
                return self.record()["outcome"]
            except ValueError:
                return "blocked-incomplete"
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(attempt, range(8)))
        self.assertEqual(outcomes.count("recorded"), 1)
        self.assertEqual(list(self.directory.iterdir()), [self.receipt])
        self.assertEqual(self.record()["outcome"], "already-recorded")

    def test_interrupted_record_is_not_retried(self):
        with patch.object(opportunity.time, "time_ns", side_effect=OSError("fixture crash")):
            with self.assertRaises(OSError):
                self.record()
        self.assertTrue(self.receipt.exists())
        before = self.receipt.read_bytes()
        with self.assertRaises(ValueError):
            self.record()
        self.assertEqual(self.receipt.read_bytes(), before)

    def test_conflicting_or_unsafe_state_is_untouched(self):
        for payload in (b"", b"{}", b'{"secret":"private"}'):
            self.receipt.write_bytes(payload)
            self.receipt.chmod(0o600)
            with self.assertRaises(ValueError):
                self.record()
            self.assertEqual(self.receipt.read_bytes(), payload)
        self.receipt.unlink()
        target = self.directory / "unrelated"
        target.write_bytes(b"untouched")
        self.receipt.symlink_to(target)
        with self.assertRaises(OSError):
            self.record()
        self.assertEqual(target.read_bytes(), b"untouched")

    def test_unsafe_directory_and_data_reject(self):
        for change in (dict(slot="../x"), dict(policy_sha256="private"),
                       dict(reason="private error"), dict(estimated_seconds=True)):
            with self.assertRaises(ValueError):
                self.record(**change)
        self.directory.chmod(0o755)
        with self.assertRaises(ValueError):
            self.record()
        self.assertEqual(list(self.directory.iterdir()), [])
