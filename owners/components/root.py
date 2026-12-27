"""Root-side admission and assembled restore checks for the installed provider."""
from contextlib import ExitStack, contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time
from types import MappingProxyType

RECOVERY_RUNTIME_FILES = (
    "scripts/gway-box.py", "scripts/recovery-timer.py", "scripts/recovery-opportunity.py",
    "scripts/recovery-schedule.py", "scripts/recovery-policy.py",
    "scripts/recovery-owner-reservation.py", "scripts/shared-maintenance-lock.py",
    "scripts/recovery-system-admission.py", "scripts/recovery-systemd.py",
    "scripts/recovery-quiescence.py", "scripts/recovery-selected-stage.py",
    "scripts/recovery-supervisor.py", "scripts/recovery-selection.py",
    "scripts/recovery-inventory.py", "scripts/verify-recovery-contract.py",
    "scripts/verify-offline-bundle.py", "scripts/build-offline-bundle.py",
    "scripts/capture-stable-resource.py", "scripts/restore-worktree.py",
    "scripts/snapshot-sqlite.py", "scripts/restore-sqlite.py",
    "scripts/snapshot-postgresql.py", "scripts/recovery-media.py",
    "scripts/recovery-card-writer.py", "scripts/recovery-journal.py",
    "scripts/recovery-owner-bridge.py", "scripts/recovery-assembly.py",
    "scripts/recovery-coordinator.py", "scripts/recovery-installed.py",
    "scripts/recovery-notices.py", "scripts/recovery-audit.py", "scripts/recovery-generation.py", "scripts/recovery-base.py",
    "docs/recovery/policy-v1.schema.json",
)


def require(ok):
    if not ok:
        raise ValueError("installed root recovery evidence unavailable")


def _trusted_bytes(path, card):
    require(path.resolve(strict=True) == path)
    for directory in path.parents:
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
            before.st_uid == before.st_gid == 0 and not before.st_mode & 0o022 and
            0 < before.st_size <= 4 * 1024 * 1024)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        require(card._stamp(os.fstat(fd)) == card._stamp(before))
        data = stream.read(before.st_size + 1)
        require(len(data) == before.st_size and card._stamp(os.fstat(fd)) ==
                card._stamp(before) == card._stamp(path.lstat()))
    return data


def _machine_digest(machine, generation):
    require(re.fullmatch(rb"[0-9a-f]{32}\n?", machine) and int(machine, 16) > 0)
    return hashlib.sha256(machine.strip() if generation else machine).hexdigest()


def _identity(bundle, runtime):
    require(os.getresuid() == (0, 0, 0) and sys.flags.isolated and sys.dont_write_bytecode)
    require(socket.gethostname().split(".", 1)[0] == bundle["review"]["box_id"] == runtime.card.media.local_node())
    spec = bundle["custody"]
    machine = _trusted_bytes(Path("/etc/machine-id"), runtime.card)
    # Generation evidence identifies the logical machine independent of the
    # conventional trailing newline. Legacy pre-generation reviews retain
    # their original raw-file pin.
    require(_machine_digest(machine, "generation_evidence" in bundle["plan"]) == spec["machine_id_sha256"])
    directory = Path("/opt/gway-box")
    manifest = {}
    for name in RECOVERY_RUNTIME_FILES:
        data = _trusted_bytes(directory / name, runtime.card)
        manifest[name] = hashlib.sha256(data).hexdigest()
    if "fleet" in bundle:
        for key in ("recovery-fleet","recovery_discovery","recovery_providers"):
            name = "scripts/"+key+".py"
            data = _trusted_bytes(directory / name, runtime.card)
            manifest[name] = hashlib.sha256(data).hexdigest()
            require(manifest[name] == bundle["fleet"]["tools"][key])
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")
    require(hashlib.sha256(raw).hexdigest() == spec["runtime_manifest_sha256"])
    for name, digest in bundle["provider_components"].items():
        data = _trusted_bytes(directory / "owners/components" / (name + ".py"), runtime.card)
        require(hashlib.sha256(data).hexdigest() == digest)
    data = _trusted_bytes(directory / "owners/recovery-provider.py", runtime.card)
    require(hashlib.sha256(data).hexdigest() == bundle["provider_sha256"])


def _power(limit, timeout):
    result = subprocess.run(["/usr/bin/vcgencmd", "get_throttled"], check=True,
                            timeout=min(3, timeout), stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
    # Any active or latched undervoltage / throttle flag requires review.
    require(re.fullmatch(rb"throttled=0x0{1,8}\n?", result.stdout))
    zone = Path("/sys/class/thermal/thermal_zone0")
    require((zone / "type").read_text().strip() in {"cpu-thermal", "cpu_thermal"})
    temp = (zone / "temp").read_text().strip()
    require(re.fullmatch(r"[0-9]{1,6}", temp) and 0 < int(temp) < limit)


def _reviewed_policy(bundle, runtime):
    raw = _trusted_bytes(Path("/etc/gway-box/recovery-policy.json"), runtime.card)
    require(hashlib.sha256(raw).hexdigest() == bundle["review"]["policy_sha256"])
    policy = runtime.selected.schedule.policy_module.parse(raw)
    runtime.selected.schedule.policy_module.validate(policy)
    runtime.selected.reviewed_exclusions(policy)
    return policy["content"]


def _client_only(runtime):
    # Fixed live roots, never a caller-provided path. The source package and
    # filesystem check does not stand in for the CSMS owner's consumer proof.
    tree = runtime.selected.audit.Tree(Path("/"), Path("/boot/firmware"))
    require(runtime.selected.audit.postgres_client(tree)["client_only"] is True)
    return True


def _owner_pins(bundle, group, runtime):
    review = bundle["review"]
    members = next(row["members"] for row in bundle["inventory"]["groups"] if row["id"] == group)
    resources = {row["id"]: row for row in bundle["approval"]["resources"]}
    restore = next(row for row in bundle["approval"]["groups"] if row["id"] == group)
    return {"group": group, "request_id": review["request_id"],
            "review_sha256": runtime.digest(review),
            "selection_sha256": review["selection_sha256"],
            "members_sha256": runtime.digest([resources[name] for name in members]),
            "owner_restore_evidence_sha256": restore["owner_restore_evidence_sha256"]}


def build_authorities(bundle, *, runtime, hold_custody, guards):
    review = bundle["review"]
    groups = runtime.supervisor.contract.order_groups(bundle["inventory"], bundle["dependencies"])
    require(set(guards) == set(groups))
    expected = {key: review[key] for key in ("owner_runtime_sha256", "enrollment_sha256",
                                             "prior_generation_sha256")}
    expected["review_sha256"] = runtime.digest(review)
    streaming = review.get("disposable_target") is True and "base_capture" in bundle["plan"]
    active = []
    assembled_receipt = None
    direct_verified = False

    @contextmanager
    def root_scope(pins):
        require(dict(pins) == expected and not active)
        deadline = time.monotonic() + review["estimated_seconds"]
        owners = []
        admitted = False
        policy_content = _reviewed_policy(bundle, runtime)
        client_only = policy_content.get("postgres_client_only") is True
        dispositions = policy_content.get("dispositions", [])
        if client_only:
            charging = next((g for g in bundle["inventory"]["groups"]
                             if g["id"] == "charging-recovery"), None)
            require(charging is not None and charging["members"] == ["csms"])
        elif any(g["id"] == "charging-recovery" and g["members"] == ["csms"]
                 for g in bundle["inventory"]["groups"]):
            require(False)

        def check():
            runtime.supervisor.remaining(deadline)
            _identity(bundle, runtime)
            _power(bundle["custody"]["max_temperature_millicelsius"],
                   runtime.supervisor.remaining(deadline))
            require(_reviewed_policy(bundle, runtime) == policy_content)
            if client_only and not (streaming and admitted):
                require(_client_only(runtime) is True)
            # Owner admission is not a renewable lease. Once admitted,
            # group scopes enforce their own proof at capture/restore.
            if streaming and admitted:
                return True
            for proof, binding in owners:
                runtime._proof(proof, binding, ("installed_identity_verified",
                    "owner_coverage_verified", "customer_impact_clear"))
            if dispositions and len(owners) == len(groups):
                system = next((proof for proof, binding in owners
                               if binding["group"] == "system-rebuild"), None)
                verify = getattr(system, "verify_dispositions", None)
                require(callable(verify) and verify(copy.deepcopy(dispositions), deadline) is True)
            runtime.supervisor.remaining(deadline)
            return True

        completed = False
        with ExitStack() as stack:
            check()
            for name in groups:
                binding = MappingProxyType(_owner_pins(bundle, name, runtime))
                scope = stack.enter_context(guards[name][0](binding, deadline))
                owners.append((scope, binding))
            check()
            admitted = True
            media = stack.enter_context(hold_custody(deadline, check))

            class Held:
                def copy_health(self):
                    require(streaming and active and active[0][0] is self)
                    _power(bundle["custody"]["max_temperature_millicelsius"],
                           runtime.supervisor.remaining(deadline))
                    return True

                def prepare_archive_base(self, path, limit, guard):
                    require(active and active[0][0] is self and "base_capture" in bundle["plan"]
                            and Path(path) == (media.paths["root"] if streaming else Path(bundle["base_root"]))
                            and limit <= deadline)
                    self.recheck()
                    require(guard() is True)
                    group = next((proof for proof, binding in owners
                                  if binding["group"] == "kindle-replay"), None)
                    prepare = getattr(group, "prepare_archive_base", None)
                    def guarded():
                        return guard()
                    if streaming:
                        def archive_mount(candidate):
                            require(active and active[0][0] is self and media.used and media.streaming
                                    and candidate == path == media.paths["root"]
                                    and candidate.resolve(strict=True) == candidate)
                            self.recheck()
                            number = media.parts[1]
                            require(media.allowed[number][:3] == (candidate,"ext4","rw")
                                    and candidate.is_mount() and
                                    candidate.stat().st_dev != Path(bundle["workspace"]).stat().st_dev)
                            return guarded() is True
                        guarded.archive_mount = archive_mount
                    require(callable(prepare) and prepare(path, limit, guarded) is True)
                    require(guard() is True)
                    self.recheck()
                    return True

                def recheck(self):
                    require(active and active[0][0] is self)
                    check()
                    device = media.recheck()
                    require(type(device) is dict and set(device) == {
                        "prior_device_number", "target_device_number",
                        "partition_device_numbers", "protected_device_numbers"})
                    return {**expected, **device, "installed_identity_verified": True,
                            "owner_coverage_verified": True, "customer_impact_clear": True,
                            "board_power_health_clear": True,
                            "prior_generation_independent": device["prior_device_number"] is not None,
                            "single_reader_authorized": device["prior_device_number"] is None,
                            "target_health_verified": True, "all_namespace_mounts_holders_swap_clear": True,
                            "target_capacity_verified": True,
                            "target_empty_preflight_verified": device["prior_device_number"] is not None,
                            "target_digest_verified": device["prior_device_number"] is None and bundle["custody"].get("prior_format") == "single-reader-v1",
                            "disposable_target_authorized": bundle["custody"].get("prior_format") == "disposable-target-v1",
                            **({"postgres_client_only_verified": True} if client_only else {}),
                            **({"disposition_evidence_verified": True} if dispositions else {})}

            held = Held()
            active.append((held, media, deadline))
            try:
                held.recheck()
                yield held
                held.recheck()
                completed = True
            finally:
                active.clear()
        # An owner suppressing an exception must never authorize completion.
        require(completed)
        runtime.supervisor.remaining(deadline)

    def assembled_verifier(directory, result):
        nonlocal assembled_receipt, direct_verified
        require(len(active) == 1)
        held, media, deadline = active[0]
        held.recheck()
        expected_path = Path(bundle["workspace"]) / ("attempt-" + review["request_id"]) / "assembly"
        direct = result["status"] == "direct-candidate"
        require(result["status"] in ("assembled-selected-candidate", "direct-candidate") and
                result["plan_sha256"] == review["assembly_plan_sha256"] and
                result["boot_reference_verified"] is True and result["production_last_good"] is False)
        for key in ("request_id", "policy_sha256", "selection_sha256", "approval_sha256"):
            require(result[key] == review[key])
        runtime.selected._sha(result["execution_sha256"])
        if direct:
            require(assembled_receipt is not None and not direct_verified and
                    any(b["id"] == "worktrees" and b.get("git_layout", {}).get("transfer") == "direct-v1"
                        for b in bundle["selection"]["bindings"]))
            require(set(result) == set(assembled_receipt) | {"firmware"} and
                    all(result[key] == value for key, value in assembled_receipt.items()
                        if key != "status"))
            require(media.verify_candidate_paths(directory, result["firmware"], result) is True)
            # Supply the exact custodian-verified root to the private owner
            # measurement contract. Never accept it from the writer caller.
            owner_result = MappingProxyType({**result, "direct_root": Path(directory)})
            for name in groups:
                held.recheck()
                require(guards[name][1](Path(directory), owner_result, deadline) is True)
            require(media.verify_candidate_paths(directory, result["firmware"], result) is True)
            direct_verified = True
            return True
        require(assembled_receipt is None and Path(directory) == expected_path ==
                expected_path.resolve(strict=True))
        if streaming:
            require(media.used and media.paths == {v:expected_path/v for v in ("root","firmware")})
        for name in groups:
            held.recheck()
            require(guards[name][1](expected_path, result, deadline) is True)
        # Verify the resulting assembled configuration again after owner checks.
        if streaming:
            observed = runtime.card.check_projection(result["mounted_projection"],
                expected_path / "root", expected_path / "firmware", bundle["enrollment"],
                result["assembly_sha256"])
        else:
            observed = runtime.card.assembly(expected_path / "root", expected_path / "firmware",
                                             bundle["enrollment"], deadline)
        require(runtime.digest(observed) == result["assembly_sha256"])
        held.recheck()
        media.bind_assembly(result, observed)
        assembled_receipt = copy.deepcopy(dict(result))
        return True

    return {"root_scope": root_scope, "assembled_verifier": assembled_verifier}
