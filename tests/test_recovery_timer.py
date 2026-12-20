from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from zoneinfo import ZoneInfo


root = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, root / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


timer = load("recovery-timer")
cli = load("gway-box")


class TimerTests(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((root / "docs/recovery/gway-001.example.json").read_text())
        self.policy["enabled"] = True
        self.policy["schedule"].update(time="12:00", window_end="16:00")
        self.zone = ZoneInfo("America/Monterrey")
        self.start = datetime(2026, 12, 20, 12, tzinfo=self.zone)
        self.before = self.start - timedelta(hours=1)
        self.day = "2026-12-20"

    def raw(self):
        return json.dumps(self.policy).encode()

    def plan(self, **kwargs):
        return timer.plan(self.raw(), self.before, estimated_seconds=3600, **kwargs)

    def gate(self, now, **kwargs):
        return timer.launch_guard(self.raw(), now, estimated_seconds=3600,
                                  policy_sha256=timer.digest(self.raw()), **kwargs)

    def test_one_shot_exact_utc_and_pinned_command(self):
        plan = self.plan(scheduled_date=self.day)
        self.assertEqual(plan["on_calendar"], "2026-12-20 18:00:00 UTC")
        self.assertFalse(plan["activation_authorized"])
        self.assertFalse(plan["live_runner_available"])
        self.assertFalse(plan["admitted"])
        service = plan["units"]["gway-box-backup.service"]
        self.assertIn("backup run --policy /etc/gway-box/recovery-policy.json", service)
        self.assertIn("--scheduled-date 2026-12-20", service)
        self.assertIn("--policy-sha256 " + timer.digest(self.raw()), service)
        self.assertIn("--opportunity-state-directory /var/lib/gway-box-opportunities", service)
        self.assertIn("StateDirectoryMode=0700", service)
        self.assertIn("PrivateDevices=yes", service)
        unit = plan["units"]["gway-box-backup.timer"]
        for line in ("Persistent=false", "AccuracySec=1s", "RandomizedDelaySec=0", "WakeSystem=false"):
            self.assertIn(line, unit)

    def test_daily_uses_policy_timezone_not_host(self):
        plan = self.plan(daily=True)
        self.assertEqual(plan["on_calendar"], "*-*-* 12:00:00 America/Monterrey")
        self.assertIn("--scheduled-daily", plan["units"]["gway-box-backup.service"])
        self.assertEqual(self.gate(self.start, daily=True)["slot_id"],
                         self.gate(self.start, scheduled_date=self.day)["slot_id"])

    def test_disabled_returns_no_units(self):
        self.policy["enabled"] = False
        plan = self.plan(scheduled_date=self.day)
        self.assertEqual(plan["reason"], "policy-disabled")
        self.assertNotIn("units", plan)

    def test_invalid_or_past_plan(self):
        for kwargs in ({}, {"daily": True, "scheduled_date": self.day},
                       {"scheduled_date": "2026-12-19"}, {"scheduled_date": "20261220"},
                       {"scheduled_date": "2026-12-20\nExecStart=/bin/false"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.plan(**kwargs)
        for estimate in (0, -1, True, 14401):
            with self.assertRaises(ValueError):
                timer.plan(self.raw(), self.before, estimated_seconds=estimate, scheduled_date=self.day)

    def test_late_early_or_wrong_date_never_launches(self):
        for now in (self.start - timedelta(seconds=1), self.start + timedelta(seconds=60),
                    self.start + timedelta(hours=1), self.start + timedelta(days=1)):
            self.assertFalse(self.gate(now, scheduled_date=self.day)["eligible"])
        for delay in (0, 59):
            self.assertTrue(self.gate(self.start + timedelta(seconds=delay), scheduled_date=self.day)["eligible"])
        self.assertFalse(self.gate(self.start + timedelta(hours=2), daily=True)["eligible"])

    def test_policy_drift_and_duration_guard(self):
        prior = timer.digest(self.raw())
        self.policy["schedule"]["window_end"] = "17:00"
        result = timer.launch_guard(self.raw(), self.start, estimated_seconds=3600,
                                    policy_sha256=prior, scheduled_date=self.day)
        self.assertEqual(result["reason"], "scheduled-policy-changed")
        result = timer.launch_guard(self.raw(), self.start + timedelta(seconds=1), estimated_seconds=18000,
                                    policy_sha256=timer.digest(self.raw()), scheduled_date=self.day)
        self.assertEqual(result["reason"], "insufficient-window")

    def test_ambiguous_and_nonexistent_local_start_rejected(self):
        self.policy["schedule"].update(timezone="America/New_York", time="01:30", window_end="06:00")
        with self.assertRaisesRegex(ValueError, "ambiguous or nonexistent"):
            timer.plan(self.raw(), datetime(2026, 10, 1, tzinfo=timezone.utc),
                       estimated_seconds=3600, scheduled_date="2026-11-01")
        self.policy["schedule"]["time"] = "02:30"
        with self.assertRaisesRegex(ValueError, "ambiguous or nonexistent"):
            timer.plan(self.raw(), datetime(2026, 1, 1, tzinfo=timezone.utc),
                       estimated_seconds=3600, scheduled_date="2026-03-08")
        with self.assertRaisesRegex(ValueError, "ambiguous or nonexistent"):
            self.gate(datetime(2026, 3, 8, 7, 30, tzinfo=timezone.utc), daily=True)

    def invoke(self, args, now):
        output = io.StringIO()
        with patch.object(cli, "datetime", wraps=datetime) as clock, redirect_stdout(output):
            clock.now.return_value = now
            code = cli.main(args)
        return code, json.loads(output.getvalue())

    def test_cli_plan_and_run_never_admit_or_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            raw = self.raw()
            path.write_bytes(raw)
            common = ["--policy", str(path), "--estimated-seconds", "3600"]
            selector = ["--scheduled-date", self.day]
            code, plan = self.invoke(["backup", "timer-plan", *common, *selector], self.before)
            self.assertEqual(code, 0)
            self.assertFalse(plan["admitted"])
            manual_code, manual = self.invoke(["backup", "run", *common], self.start)
            args = ["backup", "run", *common, *selector, "--policy-sha256", plan["policy_sha256"]]
            scheduled_code, scheduled = self.invoke(args, self.start)
            self.assertEqual((manual_code, scheduled_code), (3, 3))
            self.assertTrue(scheduled.pop("scheduled_slot_id").startswith("scheduled-"))
            self.assertEqual(manual, scheduled)
            self.assertEqual(self.invoke(args, self.start + timedelta(hours=1))[1]["reason"],
                             "outside-scheduled-start")
            self.assertEqual(self.invoke(["backup", "run", *common, *selector], self.start)[0], 2)
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_scheduled_run_persists_only_eligible_deferral_and_deduplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            state = root / "opportunities"
            state.mkdir(mode=0o700)
            policy = root / "policy.json"
            policy.write_bytes(self.raw())
            args = ["backup", "run", "--policy", str(policy), "--estimated-seconds", "3600",
                    "--scheduled-date", self.day, "--policy-sha256", timer.digest(self.raw()),
                    "--opportunity-state-directory", str(state)]
            self.assertEqual(self.invoke(args, self.before)[0], 3)
            self.assertEqual(list(state.iterdir()), [])
            first_code, first = self.invoke(args, self.start)
            self.assertEqual(first_code, 3)
            self.assertFalse(first["admitted"])
            self.assertTrue(first["opportunity_recorded"])
            self.assertEqual(first["opportunity_outcome"], "recorded")
            files = list(state.iterdir())
            self.assertEqual(len(files), 1)
            raw = files[0].read_bytes()
            self.assertEqual(self.invoke(args, self.start)[1]["opportunity_outcome"], "already-recorded")
            # Re-rendering the same opening after a policy change does not
            # create a different opportunity or erase the original receipt.
            self.policy["schedule"]["window_end"] = "17:00"
            policy.write_bytes(self.raw())
            args[args.index("--policy-sha256") + 1] = timer.digest(self.raw())
            code, conflict = self.invoke(args, self.start)
            self.assertEqual(code, 3)
            self.assertEqual(conflict["reason"], "opportunity-state-unavailable")
            self.assertFalse(conflict["opportunity_recorded"])
            self.assertEqual(list(state.iterdir()), files)
            self.assertEqual(files[0].read_bytes(), raw)

    @unittest.skipUnless(shutil.which("systemd-analyze"), "systemd calendar parser unavailable")
    def test_native_calendar_parser(self):
        for kwargs in ({"scheduled_date": self.day}, {"daily": True}):
            plan = self.plan(**kwargs)
            result = subprocess.run(["systemd-analyze", "calendar", "--iterations=1",
                                     "--base-time=2026-12-20 17:00:00 UTC", plan["on_calendar"]],
                                    env={**os.environ, "TZ": "UTC", "LC_ALL": "C"},
                                    capture_output=True, text=True, check=True, timeout=10)
            self.assertIn("2026-12-20 18:00:00 UTC", result.stdout)
            with tempfile.TemporaryDirectory() as tmp:
                paths = []
                for name, unit in plan["units"].items():
                    path = Path(tmp) / name
                    path.write_text(unit)
                    paths.append(str(path))
                subprocess.run(["systemd-analyze", "verify", *paths], check=True,
                               capture_output=True, text=True, timeout=20)
