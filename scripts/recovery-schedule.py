"""Offline scheduling decisions; no timers, reservation authority or side effects."""
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    "policy", Path(__file__).with_name("recovery-policy.py"))
policy_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy_module)


def boundary(day, wall_time, zone):
    """Resolve an exact local boundary or reject a gap/fold rather than guess."""
    wall = datetime.combine(day, wall_time)
    candidates = set()
    for fold in (0, 1):
        local = wall.replace(tzinfo=zone, fold=fold)
        instant = local.astimezone(timezone.utc)
        if instant.astimezone(zone).replace(tzinfo=None) == wall:
            candidates.add(instant)
    if len(candidates) != 1:
        raise ValueError("ambiguous or nonexistent schedule boundary")
    return candidates.pop().astimezone(zone)


def window(policy, now=None):
    zone, start, end = policy_module.validate(policy)
    if now is None:
        now = datetime.now(zone)
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("timezone-aware time required")
    instant = now.astimezone(timezone.utc)
    local = instant.astimezone(zone)
    opening = boundary(local.date(), start, zone)
    closing = boundary(local.date(), end, zone)
    if opening.astimezone(timezone.utc) >= closing.astimezone(timezone.utc):
        raise ValueError("invalid actual schedule window")
    return local, opening, closing, zone, start


def decision(policy, now, *, estimated_seconds, last_good=None):
    if type(estimated_seconds) is not int or estimated_seconds <= 0:
        raise ValueError("positive duration estimate required")
    if now is None:
        raise ValueError("timezone-aware time required")
    now, opening, closing, zone, start = window(policy, now)
    instant = now.astimezone(timezone.utc)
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
            next_opportunity = boundary(now.date() + timedelta(days=1), start, zone)
    return {"status": "deferred", "reason": reason, "in_window": in_window,
            "admitted": False, "stale_last_good": stale,
            "next_opportunity": next_opportunity.isoformat() if next_opportunity else None,
            "live_runner_available": False}
