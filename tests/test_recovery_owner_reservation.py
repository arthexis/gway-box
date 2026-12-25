from contextlib import contextmanager
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("reservation", ROOT / "scripts/recovery-owner-reservation.py")
reservation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reservation)


class Jobs:
    def __init__(self):
        self.token = None
        self.busy = False
        self.fail_freeze = self.fail_thaw = False
        self.thaws = 0

    def try_freeze_idle_for_maintenance(self, token):
        if self.fail_freeze:
            self.token = token
            raise RuntimeError("uncertain transaction")
        if self.busy or self.token:
            return False
        self.token = token
        return True

    def maintenance_gate_idle(self, token):
        return self.token == token

    def thaw_admission(self, token):
        if self.fail_thaw or self.token != token:
            raise RuntimeError("uncertain thaw")
        self.token = None
        self.thaws += 1


class Proof:
    live = True

    def recheck(self):
        if not self.live:
            raise ValueError("owner scope lost")
        return {"scope": "held"}


class ReservationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.state = self.root / "state"
        self.operator = self.root / "operator"
        for path in (self.state, self.operator):
            path.mkdir(mode=0o700)
        (self.operator / "deploy.lock").touch(mode=0o600)
        self.state_fd = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY)
        self.operator_fd = os.open(self.operator, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, self.state_fd)
        self.addCleanup(os.close, self.operator_fd)
        self.jobs = Jobs()
        self.proof = Proof()
        self.entered = self.exited = 0
        self.fail_enter = self.fail_exit = False
        self.request = "1" * 32
        self.digest = "a" * 64

    @contextmanager
    def owner_scope(self, token):
        self.assertEqual(self.jobs.token, token)
        if self.fail_enter:
            raise BlockingIOError("other owner is busy")
        self.entered += 1
        yield self.proof
        self.exited += 1
        if self.fail_exit:
            raise RuntimeError("scope exit unverified")

    @contextmanager
    def hold(self, request=None):
        with reservation._hold_operator_lock(self.operator_fd, os.geteuid()) as check:
            with reservation._hold(state_fd=self.state_fd, state_check=lambda: True,
                                   operator_check=check, jobs=self.jobs, owner_scope=self.owner_scope,
                                   request_id=request or self.request, policy_sha256=self.digest,
                                   selection_sha256="b" * 64, uid=os.geteuid()) as proof:
                yield proof

    def active(self):
        return json.loads((self.state / "active.json").read_text())

    def test_success_retains_real_operator_lock_until_verified_release(self):
        with self.hold() as proof:
            result = proof.recheck()
            self.assertTrue(result["remote_agentops_scope_held"])
            self.assertFalse(result["backup_admitted"])
            self.assertFalse(result["root_package_lock_held"])
            self.assertEqual(result["selection_sha256"], "b" * 64)
            self.assertEqual(self.jobs.token, self.active()["private_gate_token"])
            with (self.operator / "deploy.lock").open("r+") as competitor:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(competitor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.assertIsNone(self.jobs.token)
        self.assertEqual(self.jobs.thaws, 1)
        self.assertFalse((self.state / "active.json").exists())
        receipt = json.loads((self.state / ("receipt-" + self.request + ".json")).read_text())
        self.assertEqual(receipt["outcome"], "released-after-verified-stage")
        self.assertNotIn("private_gate_token", receipt)
        self.assertFalse(receipt["backup_admitted"])
        with self.assertRaises(reservation.Deferred):
            proof.recheck()
        with self.assertRaises(reservation.Deferred), self.hold():
            self.fail("duplicate request entered")

    def test_operator_busy_no_marker_no_freeze(self):
        with (self.operator / "deploy.lock").open("r+") as competitor:
            fcntl.flock(competitor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(reservation.Deferred), self.hold():
                self.fail("operator busy")
        self.assertIsNone(self.jobs.token)
        self.assertEqual(list(self.state.iterdir()), [])

    def test_foreign_gate_not_taken_or_thawed(self):
        self.jobs.token = "f" * 32
        with self.assertRaises(reservation.Deferred), self.hold():
            self.fail("foreign gate")
        self.assertEqual(self.jobs.token, "f" * 32)
        self.assertEqual(self.jobs.thaws, 0)
        self.assertFalse((self.state / "active.json").exists())
        receipt = json.loads((self.state / ("receipt-" + self.request + ".json")).read_text())
        self.assertEqual(receipt["outcome"], "deferred-owner-busy")

    def test_failed_scope_before_capture_releases_own_gate_only(self):
        self.fail_enter = True
        with self.assertRaises(BlockingIOError), self.hold():
            self.fail("owner busy")
        self.assertIsNone(self.jobs.token)
        self.assertEqual(self.jobs.thaws, 1)
        self.assertFalse((self.state / "active.json").exists())

        receipt = json.loads((self.state / ("receipt-" + self.request + ".json")).read_text())
        self.assertEqual((receipt["group"], receipt["phase"], receipt["reason"]),
                         ("remote-agentops", "acquire", "owner-busy"))

    def test_remote_refusals_stay_closed(self):
        checks = dict(ledger=True, executor_units=True, typed_broker=False, legacy_dispatchers=True)
        self.assertEqual(reservation.remote_reason(dict(checks=checks)), "typed-broker")
        self.assertEqual(reservation.remote_reason(dict(checks={})), "ledger")
        checks["typed_broker"] = True
        self.assertEqual(reservation.remote_reason(dict(checks=checks)), "remote-unready")

    def test_exception_after_stage_entry_retains_marker_and_gate(self):
        with self.assertRaises(RuntimeError):
            with self.hold():
                raise RuntimeError("stage cleanup unknown")
        self.assertEqual(self.jobs.token, self.active()["private_gate_token"])
        self.assertEqual(self.jobs.thaws, 0)
        with self.assertRaises(reservation.Deferred), self.hold("2" * 32):
            self.fail("unreconciled request")

    def test_lost_scope_fails_closed(self):
        with self.assertRaises(ValueError):
            with self.hold():
                self.proof.live = False
        self.assertIsNotNone(self.jobs.token)
        self.assertEqual(self.jobs.thaws, 0)

    def test_uncertain_freeze_or_thaw_preserves_intent(self):
        self.jobs.fail_freeze = True
        with self.assertRaises(RuntimeError), self.hold():
            self.fail("unknown freeze")
        self.assertEqual(self.jobs.token, self.active()["private_gate_token"])
        self.assertEqual(self.jobs.thaws, 0)

    def test_thaw_failure_retains_release_intent(self):
        self.jobs.fail_thaw = True
        with self.assertRaises(RuntimeError), self.hold():
            pass
        self.assertEqual(self.jobs.token, self.active()["private_gate_token"])
        self.assertTrue((self.state / ("release-" + self.request + ".json")).is_file())
        self.assertFalse((self.state / ("receipt-" + self.request + ".json")).exists())

    def test_scope_exit_failure_retains_uncertainty_after_thaw(self):
        self.fail_exit = True
        with self.assertRaises(RuntimeError), self.hold():
            pass
        self.assertIsNone(self.jobs.token)
        self.assertTrue((self.state / "active.json").is_file())
        self.assertFalse((self.state / ("receipt-" + self.request + ".json")).exists())

    def test_replaced_operator_lock_invalidates_stage_without_thaw(self):
        with self.assertRaises(reservation.Deferred):
            with self.hold():
                lock = self.operator / "deploy.lock"
                lock.rename(self.operator / "prior")
                lock.touch(mode=0o600)
        self.assertEqual(self.jobs.token, self.active()["private_gate_token"])
        self.assertEqual(self.jobs.thaws, 0)

    def test_modified_active_marker_rejects_even_same_inode(self):
        with self.assertRaises(reservation.Deferred):
            with self.hold():
                (self.state / "active.json").write_text("{}")
        self.assertEqual(self.jobs.thaws, 0)
        self.assertIsNotNone(self.jobs.token)

    def test_partial_prior_marker_blocks_without_gate_access(self):
        (self.state / "active.json").touch(mode=0o600)
        with self.assertRaises(reservation.Deferred), self.hold():
            self.fail("partial marker")
        self.assertIsNone(self.jobs.token)
