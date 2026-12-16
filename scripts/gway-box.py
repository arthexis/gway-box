"""Local GWay Box CLI (development: no live backup or provisioning runner)."""
import argparse
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import sys
from zoneinfo import ZoneInfo


def preview(policy, now=None):
    # This limited preview intentionally never admits a backup. The full
    # versioned policy validator and authoritative shared local reservation
    # contract must exist before a live runner can be implemented.
    if not isinstance(policy, dict) or type(policy.get("schema_version")) is not int or policy["schema_version"] != 1:
        raise ValueError("unsupported policy")
    if type(policy.get("enabled")) is not bool:
        raise ValueError("invalid enabled flag")
    schedule = policy["schedule"]
    zone = ZoneInfo(schedule["timezone"])
    now = datetime.now(zone) if now is None else now.astimezone(zone)
    start = datetime.strptime(schedule["time"], "%H:%M").time()
    end = datetime.strptime(schedule["window_end"], "%H:%M").time()
    if start >= end or schedule["catch_up"] is not False:
        raise ValueError("unsupported schedule window")
    in_window = start <= now.time() < end
    reason = ("policy-disabled" if not policy["enabled"] else
              "outside-window" if not in_window else "local-reservation-unavailable")
    return {"status": "deferred", "reason": reason, "in_window": in_window,
            "admitted": False, "policy_fully_validated": False,
            "live_runner_available": False}


def load_script(name):
    spec = importlib.util.spec_from_file_location(
        "box_subcommand", Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:2] == ["bundle", "build"]:
        return load_script("build-offline-bundle.py").main(args[2:])
    if args[:2] == ["bundle", "verify"]:
        return load_script("verify-offline-bundle.py").main(args[2:])
    if args[:2] == ["backup", "preview"]:
        parser = argparse.ArgumentParser(prog="gway-box backup preview")
        parser.add_argument("--policy", required=True, type=Path)
        options = parser.parse_args(args[2:])
        try:
            with options.policy.open("rb") as stream:
                raw = stream.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ValueError("policy too large")
            result = preview(json.loads(raw))
        except (ValueError, KeyError, TypeError, OSError):
            print(json.dumps({"status": "rejected", "reason": "invalid policy"}))
            return 2
        print(json.dumps(result, sort_keys=True))
        return 3
    if args in ([], ["--help"], ["-h"]):
        print("gway-box bundle build | bundle verify | backup preview")
        return 0
    print(json.dumps({"status": "rejected", "reason": "unsupported command; live runner unavailable"}))
    return 2


if __name__ == "__main__":
    sys.exit(main())
