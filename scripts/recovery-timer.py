"""Render an uninstalled systemd timer and guard its local launch.

No systemctl, media access, reservation or live runner. The timer names an
opportunity; both manual and timer launches still use backup run admission.
"""
from datetime import date, datetime, timezone
import hashlib
import importlib.util
from pathlib import Path
import re


spec = importlib.util.spec_from_file_location(
    "schedule", Path(__file__).with_name("recovery-schedule.py"))
schedule = importlib.util.module_from_spec(spec)
spec.loader.exec_module(schedule)

UNIT = "gway-box-backup"
CLI = "/opt/gway-box/scripts/gway-box.py"
POLICY = "/etc/gway-box/recovery-policy.json"
OPPORTUNITY_STATE = "/var/lib/gway-box-opportunities"
LAUNCH_GRACE_SECONDS = 60
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
ZONE = re.compile(r"[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*\Z")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def parse_date(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError("date must be YYYY-MM-DD")
    return date.fromisoformat(value)


def validate_inputs(policy, now, estimated_seconds, scheduled_date, daily):
    zone, start, end = schedule.policy_module.validate(policy)
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("timezone-aware time required")
    if type(estimated_seconds) is not int or estimated_seconds <= 0:
        raise ValueError("positive duration estimate required")
    if type(daily) is not bool or daily == (scheduled_date is not None):
        raise ValueError("choose one date or daily")
    day = parse_date(scheduled_date) if scheduled_date is not None else None
    if not ZONE.fullmatch(zone.key):
        raise ValueError("unsupported calendar timezone")
    nominal_seconds = (datetime.combine(date.min, end) - datetime.combine(date.min, start)).total_seconds()
    if estimated_seconds > nominal_seconds:
        raise ValueError("estimate exceeds schedule window")
    return zone, start, end, day


def plan(raw, now, *, estimated_seconds, scheduled_date=None, daily=False):
    policy = schedule.policy_module.parse(raw)
    zone, start, end, day = validate_inputs(policy, now, estimated_seconds, scheduled_date, daily)
    if not policy["enabled"]:
        return {"status": "deferred", "reason": "policy-disabled",
                "admitted": False, "activation_authorized": False, "live_runner_available": False}
    if day is not None:
        opening = schedule.boundary(day, start, zone).astimezone(timezone.utc)
        closing = schedule.boundary(day, end, zone).astimezone(timezone.utc)
        if opening <= now.astimezone(timezone.utc):
            raise ValueError("scheduled start must be in the future")
        if (closing - opening).total_seconds() < estimated_seconds:
            raise ValueError("estimate exceeds actual schedule window")
        calendar = opening.strftime("%Y-%m-%d %H:%M:%S UTC")
        selector = "--scheduled-date " + day.isoformat()
    else:
        calendar = f"*-*-* {start:%H:%M}:00 {zone.key}"
        selector = "--scheduled-daily"
    policy_digest = digest(raw)
    # All variable text is validated date/time/zone, bounded by the same-day
    # window, or a digest. No policy path, shell text or custom executable
    # supplied by the policy can enter a privileged unit.
    service = f"""[Unit]
Description=GWay Box scheduled backup admission (development)

[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -B {CLI} backup run --policy {POLICY} --estimated-seconds {estimated_seconds} {selector} --policy-sha256 {policy_digest} --opportunity-state-directory {OPPORTUNITY_STATE}
StateDirectory=gway-box-opportunities
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
"""
    timer = f"""[Unit]
Description=GWay Box local backup opportunity

[Timer]
OnCalendar={calendar}
Unit={UNIT}.service
AccuracySec=1s
RandomizedDelaySec=0
Persistent=false
WakeSystem=false

[Install]
WantedBy=timers.target
"""
    return {"status": "timer-plan", "mode": "daily" if daily else "one-shot",
            "on_calendar": calendar, "policy_sha256": policy_digest,
            "policy_path": POLICY, "launch_grace_seconds": LAUNCH_GRACE_SECONDS,
            "units": {f"{UNIT}.service": service, f"{UNIT}.timer": timer},
            "admitted": False, "activation_authorized": False, "live_runner_available": False}


def launch_guard(raw, now, *, estimated_seconds, policy_sha256, scheduled_date=None, daily=False):
    """Return a redacted gate and slot key; never perform or admit a backup."""
    if not isinstance(policy_sha256, str) or not DIGEST.fullmatch(policy_sha256):
        raise ValueError("valid policy digest required")
    if digest(raw) != policy_sha256:
        return {"reason": "scheduled-policy-changed", "eligible": False}
    policy = schedule.policy_module.parse(raw)
    _, _, _, day = validate_inputs(policy, now, estimated_seconds, scheduled_date, daily)
    if not policy["enabled"]:
        return {"reason": "policy-disabled", "eligible": False}
    local, opening, closing, _, _ = schedule.window(policy, now)
    if day is not None and local.date() != day:
        return {"reason": "outside-scheduled-date", "eligible": False}
    instant = now.astimezone(timezone.utc)
    start = opening.astimezone(timezone.utc)
    age = (instant - start).total_seconds()
    if not 0 <= age < LAUNCH_GRACE_SECONDS:
        return {"reason": "outside-scheduled-start", "eligible": False}
    if (closing.astimezone(timezone.utc) - instant).total_seconds() < estimated_seconds:
        return {"reason": "insufficient-window", "eligible": False}
    # Manual and scheduled entrypoints still require authoritative admission.
    # The slot key is deterministic for a future durable idempotency adapter;
    # it is not a reservation or proof of execution.
    return {"reason": "scheduled-start", "eligible": True,
            "slot_id": f"scheduled-{start:%Y%m%dT%H%M%SZ}-{policy_sha256[:16]}",
            "opportunity_id": f"scheduled-{start:%Y%m%dT%H%M%SZ}"}
