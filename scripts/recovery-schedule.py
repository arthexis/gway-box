"""Offline scheduling decisions; no timers, reservation authority or side effects."""
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "policy", Path(__file__).with_name("recovery-policy.py"))
policy_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy_module)


def decision(policy, now, *, estimated_seconds, last_good=None):
    zone, start, end = policy_module.validate(policy)
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("timezone-aware time required")
    if type(estimated_seconds) is not int or estimated_seconds <= 0:
        raise ValueError("positive duration estimate required")
    now = now.astimezone(zone)
    instant = now.astimezone(timezone.utc)
    opening = datetime.combine(now.date(), start, zone)
    closing = datetime.combine(now.date(), end, zone)
    if last_good is not None:
        if not isinstance(last_good, datetime) or last_good.tzinfo is None or last_good.utcoffset() is None:
            raise ValueError("invalid last-good timestamp")
        age = (instant - last_good.astimezone(timezone.utc)).total_seconds()
        if age < 0:
            raise ValueError("future last-good timestamp")
    else:
        age = None
    stale = age is None or age > policy["schedule"]["stale_after_hours"] * 3600
    remaining = (closing.astimezone(timezone.utc) - instant).total_seconds()
    in_window = opening.astimezone(timezone.utc) <= instant < closing.astimezone(timezone.utc)
    reason = ("policy-disabled" if not policy["enabled"] else
              "outside-window" if not in_window else
              "insufficient-window" if estimated_seconds > remaining else
              "local-reservation-unavailable")
    next_opportunity = None
    if policy["enabled"]:
        if instant < opening.astimezone(timezone.utc):
            next_opportunity = opening
        elif in_window and reason == "local-reservation-unavailable":
            retry = instant + timedelta(minutes=policy["schedule"]["retry_minutes"])
            if retry + timedelta(seconds=estimated_seconds) <= closing.astimezone(timezone.utc):
                next_opportunity = retry.astimezone(zone)
        if next_opportunity is None:
            next_opportunity = datetime.combine(now.date() + timedelta(days=1), start, zone)
    return {"status": "deferred", "reason": reason, "in_window": in_window,
            "admitted": False, "stale_last_good": stale,
            "next_opportunity": next_opportunity.isoformat() if next_opportunity else None,
            "live_runner_available": False}
