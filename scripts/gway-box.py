"""Local GWay Box CLI; installed recovery needs an exact owner-approved dispatch."""
import argparse
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import sys
import sqlite3


def preview(policy, now=None):
    # Policy validation never grants admission; local reservation is required.
    now, opening, closing, _, _ = load_script("recovery-schedule.py").window(policy, now)
    instant = now.astimezone(timezone.utc)
    in_window = opening.astimezone(timezone.utc) <= instant < closing.astimezone(timezone.utc)
    reason = ("policy-disabled" if not policy["enabled"] else
              "outside-window" if not in_window else "local-reservation-unavailable")
    return {"status": "deferred", "reason": reason, "in_window": in_window,
            "admitted": False, "policy_fully_validated": True,
            "live_runner_available": False}


def load_script(name):
    spec = importlib.util.spec_from_file_location(
        "box_subcommand", Path(__file__).with_name(name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:2] == ["backup", "verify-copy"]:
        parser = argparse.ArgumentParser(prog="gway-box backup verify-copy")
        import signal
        import subprocess
        parser.add_argument("--device", type=Path, required=True)
        parser.add_argument("--status-file", type=Path, required=True)
        parser.add_argument("--reference-root", type=Path)
        parser.add_argument("--reference-firmware", type=Path)
        options = parser.parse_args(args[2:])
        writer = load_script("recovery-card-writer.py")
        # Defer cancellation until cleanup callbacks are registered. Never
        # interrupt mount setup or teardown between a syscall and its guard.
        cancelled = False
        def cancel(*_):
            nonlocal cancelled
            cancelled = True
        previous = {sig:signal.signal(sig,cancel) for sig in (signal.SIGINT,signal.SIGTERM)}
        try:
            result = writer.compare_copy(options.device, options.reference_root,
                                         options.reference_firmware, options.status_file,
                                         lambda:cancelled)
        except KeyboardInterrupt:
            print(json.dumps({"status":"comparison-cancelled","exhaustive_verified":False}))
            return 130
        except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
            result = {"status":"comparison-failed", "exhaustive_verified":False}
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
        print(json.dumps(result, sort_keys=True))
        return 0 if result["exhaustive_verified"] else 3
    if args[:2] == ["backup", "profile"]:
        if not Path(__file__).with_name("recovery-fleet.py").is_file():
            print(json.dumps({"status": "profile-tools-unavailable", "admitted": False}))
            return 2
        return load_script("recovery-fleet.py").main(args[2:])
    if args[:1] == ["profile"]:
        if not Path(__file__).with_name("recovery-fleet.py").is_file():
            if "-j" in args or "--json" in args:
                print(json.dumps({"version":1,"status":"error","error":"profile-tools-unavailable"}))
            else:
                print("Install the inactive profile tools first.", file=sys.stderr)
            return 2
        return load_script("recovery-fleet.py").profile_cli(args[1:])
    if args[:2] == ["bundle", "build"]:
        return load_script("build-offline-bundle.py").main(args[2:])
    if args[:2] == ["bundle", "verify"]:
        return load_script("verify-offline-bundle.py").main(args[2:])
    if args[:2] == ["bundle", "preflight"]:
        return load_script("preflight-offline-plan.py").main(args[2:])
    if args[:2] == ["bundle", "resolve"]:
        return load_script("resolve-offline-packages.py").main(args[2:])
    if args[:2] == ["bundle", "import"]:
        return load_script("import-offline-bundle.py").main(args[2:])
    if args[:2] == ["bundle", "verify-owner-artifacts"]:
        return load_script("verify-owner-artifacts.py").main(args[2:])
    if args[:2] == ["bundle", "build-owner-archive"]:
        return load_script("build-owner-archive.py").main(args[2:])
    if args[:2] == ["bundle", "verify-owner-archive"]:
        return load_script("verify-owner-archive.py").main(args[2:])
    if args[:2] == ["bundle", "prepare-owner-statement"]:
        return load_script("verify-owner-provenance.py").prepare_main(args[2:])
    if args[:2] == ["bundle", "verify-owner-provenance"]:
        return load_script("verify-owner-provenance.py").main(args[2:])
    if args[:2] == ["bundle", "verify-raw-image"]:
        return load_script("verify-raw-image-layout.py").main(args[2:])
    if args[:2] == ["bundle", "expand-image"]:
        return load_script("expand-authenticated-image.py").main(args[2:])
    if args[:2] in (["backup", "resume-closed"], ["backup", "run-installed"], ["backup", "installed-timer-plan"], ["backup", "reconcile-installed"]):
        parser = argparse.ArgumentParser(prog="gway-box backup " + args[1])
        parser.add_argument("--dispatch-sha256", required=True)
        if args[1] == "resume-closed":
            parser.add_argument("--request-id", required=True)
        elif args[1] == "run-installed":
            parser.add_argument("--resume-from")
            parser.add_argument("--mode", choices=("manual","scheduled"), required=True)
        elif args[1] == "reconcile-installed":
            parser.add_argument("--request-id")
            parser.add_argument("--group", choices=("reports-replay","kindle-replay"), required=True)
        options = parser.parse_args(args[2:])
        installed = None
        try:
            installed = load_script("recovery-installed.py")
            if args[1] == "resume-closed":
                result = installed.resume_closed(options.dispatch_sha256, options.request_id)
            elif args[1] == "installed-timer-plan":
                result = installed.plan(options.dispatch_sha256)
            elif args[1] == "reconcile-installed":
                result = installed.reconcile(options.dispatch_sha256, options.group, options.request_id)
            else:
                result = installed.run(options.dispatch_sha256, options.mode, **({"resume_from":options.resume_from} if options.resume_from is not None else {}))
        except Exception as exc:
            # Do not send private selection, provider exceptions, paths,
            # device identities or partial authority into the system journal.
            reason = "installed-recovery-runtime-load-failed"
            if installed is not None:
                reason = installed.public_reason(exc)
            result={"status":"deferred","reason":reason,"admitted":False}
            if installed is not None and installed.target_may_have_changed(exc):
                result.update(status="interrupted",target_may_have_changed=True,restore_verified=False)
            print(json.dumps(result,sort_keys=True))
            return 3
        print(json.dumps(result,sort_keys=True))
        return 4 if result.get("status")=="partial" else 0
    if args[:2] in (["backup", "preview"], ["backup", "schedule"], ["backup", "run"],
                    ["backup", "timer-plan"]):
        parser = argparse.ArgumentParser(prog="gway-box backup " + args[1])
        parser.add_argument("--policy", required=True, type=Path)
        parser.add_argument("--estimated-seconds", type=int,
                            required=args[1] in ("schedule", "timer-plan"))
        if args[1] in ("run", "timer-plan"):
            selector = parser.add_mutually_exclusive_group(required=args[1] == "timer-plan")
            selector.add_argument("--scheduled-date")
            selector.add_argument("--scheduled-daily", action="store_true")
        if args[1] == "run":
            parser.add_argument("--policy-sha256")
            parser.add_argument("--opportunity-state-directory", type=Path)
        options = parser.parse_args(args[2:])
        try:
            with options.policy.open("rb") as stream:
                raw = stream.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise ValueError("policy too large")
            now = datetime.now(timezone.utc)
            if args[1] == "timer-plan":
                result = load_script("recovery-timer.py").plan(
                    raw, now, estimated_seconds=options.estimated_seconds,
                    scheduled_date=options.scheduled_date, daily=options.scheduled_daily)
                print(json.dumps(result, sort_keys=True))
                return 0 if result["status"] == "timer-plan" else 3
            gate = None
            if args[1] == "run":
                scheduled = options.scheduled_date is not None or options.scheduled_daily
                if options.opportunity_state_directory is not None and not scheduled:
                    raise ValueError("opportunity state requires a scheduled invocation")
                if scheduled != (options.policy_sha256 is not None):
                    raise ValueError("schedule and policy digest must be supplied together")
                if scheduled:
                    gate = load_script("recovery-timer.py").launch_guard(
                        raw, now, estimated_seconds=options.estimated_seconds,
                        policy_sha256=options.policy_sha256,
                        scheduled_date=options.scheduled_date, daily=options.scheduled_daily)
                    if not gate["eligible"]:
                        print(json.dumps({"status": "deferred", "reason": gate["reason"],
                                          "admitted": False, "live_runner_available": False}, sort_keys=True))
                        return 3
            policy = load_script("recovery-policy.py").parse(raw)
            result = preview(policy, now)
            if options.estimated_seconds is not None:
                result.update(load_script("recovery-schedule.py").decision(
                    policy, now, estimated_seconds=options.estimated_seconds))
            if gate is not None:
                result["scheduled_slot_id"] = gate["slot_id"]
                if options.opportunity_state_directory is not None:
                    try:
                        receipt = load_script("recovery-opportunity.py").record_deferral(
                            options.opportunity_state_directory, slot=gate["opportunity_id"],
                            policy_sha256=options.policy_sha256,
                            estimated_seconds=options.estimated_seconds, reason=result["reason"])
                    except (OSError, ValueError, TypeError, RecursionError):
                        # This is not ordinary invalid policy; an unavailable
                        # or conflicting record must block the scheduled slot.
                        result.update(reason="opportunity-state-unavailable",
                                      opportunity_recorded=False)
                    else:
                        result.update(opportunity_recorded=True,
                                      opportunity_outcome=receipt["outcome"],
                                      opportunity_id=receipt["opportunity_id"])
        except (ValueError, KeyError, TypeError, OSError, RecursionError):
            print(json.dumps({"status": "rejected", "reason": "invalid policy"}))
            return 2
        print(json.dumps(result, sort_keys=True))
        return 3
    if args[:2] == ["backup", "prepare-generation"]:
        return load_script("recovery-generation.py").prepare_main(args[2:])
    if args[:2] == ["backup", "provenance"]:
        return load_script("recovery-generation.py").main(args[2:])
    if args[:2] == ["backup", "audit"]:
        return load_script("recovery-audit.py").main(args[2:])
    if args[:2] == ["backup", "verify-contract"]:
        return load_script("verify-recovery-contract.py").main(args[2:])
    if args[:2] == ["backup", "staged-history"]:
        parser = argparse.ArgumentParser(prog="gway-box backup staged-history")
        parser.add_argument("--state-directory", type=Path, required=True)
        parser.add_argument("--staging-directory", type=Path, required=True)
        parser.add_argument("--architecture", choices=("arm64", "amd64"), required=True)
        parser.add_argument("--source-node", required=True)
        parser.add_argument("--limit", type=int, default=50)
        options = parser.parse_args(args[2:])
        try:
            index = load_script("staged-generation-index.py").Index(
                options.state_directory, options.staging_directory)
            receipts = index.history(options.limit, mode="recover",
                                     architecture=options.architecture, node=options.source_node)
        except (OSError, ValueError, TypeError, sqlite3.Error):
            print(json.dumps({"status": "rejected", "reason": "staged receipt history unavailable"}))
            return 2
        print(json.dumps({"status": "historical-staging-receipts",
                          "source_node": options.source_node, "architecture": options.architecture,
                          "receipts": receipts, "current_integrity_verified": False,
                          "restore_verified": False, "production_last_good": False,
                          "backup_admitted": False, "boot_tested": False,
                          "install_authorized": False}, sort_keys=True))
        return 0
    if args[:2] == ["backup", "verify-generation"]:
        parser = argparse.ArgumentParser(prog="gway-box backup verify-generation")
        parser.add_argument("--state-directory", type=Path, required=True)
        parser.add_argument("--staging-directory", type=Path, required=True)
        parser.add_argument("--generation", required=True)
        parser.add_argument("--manifest-sha256", required=True)
        parser.add_argument("--architecture", choices=("arm64", "amd64"), required=True)
        parser.add_argument("--source-node", required=True)
        options = parser.parse_args(args[2:])
        try:
            index = load_script("staged-generation-index.py").Index(
                options.state_directory, options.staging_directory)
            result = index.verify_generation(options.generation, options.manifest_sha256,
                                             "recover", options.architecture, options.source_node)
        except (OSError, ValueError, TypeError, RecursionError, sqlite3.Error):
            print(json.dumps({"status": "rejected", "reason": "retained generation unavailable or invalid"}))
            return 2
        print(json.dumps(result, sort_keys=True))
        return 0
    if args[:2] == ["backup", "verify"]:
        parser = argparse.ArgumentParser(prog="gway-box backup verify")
        parser.add_argument("directory", type=Path)
        parser.add_argument("--manifest-sha256", required=True)
        parser.add_argument("--architecture", choices=("arm64", "amd64"), required=True)
        parser.add_argument("--source-node", required=True)
        options = parser.parse_args(args[2:])
        try:
            result = load_script("verify-offline-bundle.py").verify(
                options.directory, options.manifest_sha256, "recover",
                options.architecture, options.source_node)
        except (OSError, ValueError, TypeError, RecursionError):
            print(json.dumps({"status": "rejected", "reason": "recovery bundle invalid"}))
            return 2
        result.update({"backup_admitted": False, "production_last_good": False,
                       "restore_verified": False})
        print(json.dumps(result, sort_keys=True))
        return 0
    if args[:2] in (["backup", "status"], ["backup", "history"]):
        parser = argparse.ArgumentParser(prog="gway-box backup " + args[1])
        parser.add_argument("--state-directory", type=Path, required=True)
        if args[1] == "history":
            parser.add_argument("--limit", type=int, default=50)
        options = parser.parse_args(args[2:])
        try:
            store = load_script("recovery-journal.py").Journal(options.state_directory)
            result = store.status() if args[1] == "status" else store.history(options.limit)
        except (OSError, ValueError, sqlite3.Error):
            print(json.dumps({"status": "rejected", "reason": "journal unavailable"}))
            return 2
        print(json.dumps(result, sort_keys=True))
        return 0
    if args in ([], ["--help"], ["-h"]):
        print("gway-box profile init | profile update | bundle build | bundle verify | bundle preflight | bundle resolve | bundle import | bundle verify-owner-artifacts | bundle build-owner-archive | bundle verify-owner-archive | bundle prepare-owner-statement | bundle verify-owner-provenance | bundle verify-raw-image | bundle expand-image | backup profile | backup preview | backup schedule | backup run (development deferral) | backup run-installed | backup resume-closed | backup verify-copy | backup reconcile-installed | backup installed-timer-plan | backup verify | backup verify-generation | backup staged-history | backup audit | backup provenance | backup prepare-generation | backup verify-contract | backup status | backup history")
        return 0
    print(json.dumps({"status": "rejected", "reason": "unsupported command; live runner unavailable"}))
    return 2


if __name__ == "__main__":
    sys.exit(main())
