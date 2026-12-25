"""Offline recurring owner policy. Nothing here acquires or releases media."""
import copy
import hashlib
from pathlib import Path
import secrets
import time

AUTHORIZATION = Path("/etc/gway-box/recovery-run-authority.json")
REASONS = frozenset(("owner-policy-revoked", "owner-contract-invalid", "owner-contract-changed",
    "run-authority-invalid", "run-authority-expired", "run-authority-changed",
    "run-evidence-expired", "run-evidence-replayed", "target-not-authorized",
    "service-revision-unapproved", "service-record-invalid", "baseline-unavailable",
    "outside-window"))


class Refused(ValueError):
    pass


def require(ok, code):
    if not ok:
        raise Refused(code)


def validate(api, envelope):
    api.selected.inv.fields(envelope, ("schema_version", "template", "modes",
                                      "legacy_dispatch_sha256", "services"))
    template = envelope["template"]
    modes = envelope["modes"]
    api.selected._sha(envelope["legacy_dispatch_sha256"])
    require(type(envelope["schema_version"]) is int and envelope["schema_version"] == 3
            and template["schema_version"] == 2 and "site" in template["provider_components"]
            and type(modes) is list and template["review"]["mode"] in modes
            and len(set(modes)) == len(modes) and set(modes) <= {"manual", "scheduled"},
            "owner-contract-invalid")
    services = envelope["services"]
    require(type(services) is dict, "service-record-invalid")
    for key, value in services.items():
        api.selected._sha(key)
        api.selected._sha(value)
    return template


class Attempt:
    """A process-local capability. Never deserialize a lease or renew its deadline."""

    def __init__(self, api, envelope, pin, mode):
        self.api, self.pin = api, pin
        template = validate(api, envelope)
        self.bundle = copy.deepcopy(template)
        self.review = self.bundle["review"]
        self.modes = envelope["modes"]
        self.mode = mode
        self.services = envelope["services"]
        self.closed = self.started = False
        self.groups = {g["id"]: g["owner_restore_evidence_sha256"]
                       for g in template["approval"]["groups"]}
        require(mode in envelope["modes"], "run-authority-invalid")
        self.start = time.monotonic()
        seconds = self.review["estimated_seconds"]
        require(type(seconds) is int and 0 < seconds <= 86400, "run-authority-invalid")
        self.deadline = self.start + seconds
        self.record = self.authority()

    def authority(self):
        try:
            raw = self.api._read(AUTHORIZATION, uid=0, private=True)
            record = self.api._parse(raw)
            self.api.selected.inv.fields(record, ("schema_version", "dispatch_sha256", "enabled",
                "erase_enrollment_sha256", "modes", "valid_from", "valid_until", "revisions"))
            require(record["enabled"] is True, "owner-policy-revoked")
            require(type(record["schema_version"]) is int and record["schema_version"] == 1
                    and record["dispatch_sha256"] == self.pin and type(record["modes"]) is list
                    and self.mode in record["modes"] and set(record["modes"]) <= set(self.modes)
                    and len(record["modes"]) == len(set(record["modes"])), "run-authority-invalid")
            require(record["erase_enrollment_sha256"] == self.review["enrollment_sha256"],
                    "target-not-authorized")
            begin, end = record["valid_from"], record["valid_until"]
            require(type(begin) is int and type(end) is int and 0 <= begin <= time.time() < end,
                    "run-authority-expired")
            revisions = record["revisions"]
            require(type(revisions) is dict and revisions.keys() <= self.services.keys(),
                    "service-record-invalid")
            for value in revisions.values():
                self.api.selected._sha(value)
            return record
        except Refused:
            raise
        except Exception:
            raise Refused("run-authority-invalid") from None

    def check(self):
        require(not self.closed, "run-evidence-replayed")
        require(self.start <= time.monotonic() < self.deadline, "run-evidence-expired")
        require(self.authority() == self.record, "run-authority-changed")
        raw = self.api._read(self.api.DISPATCH, uid=0, private=True)
        require(hashlib.sha256(raw).hexdigest() == self.pin, "owner-contract-changed")
        require(self.start <= time.monotonic() < self.deadline, "run-evidence-expired")
        return True

    def contract(self, group, cfg):
        self.check()
        require(self.started and self.api.digest(cfg) == self.groups.get(group)
                and cfg["group"] == group and cfg["selection"] == self.review["selection_sha256"],
                "owner-contract-changed")
        return True

    def service(self, group, unit, expected, observed):
        self.check()
        require(self.started, "run-evidence-replayed")
        key = self.api.digest([group, unit, expected])
        require(self.services.get(key) == expected["sha256"], "service-record-invalid")
        require(observed == self.record["revisions"].get(key, expected["sha256"]),
                "service-revision-unapproved")
        return True

    def derive(self, policy_raw, now):
        self.check()
        require(not self.started, "run-evidence-replayed")
        self.started = True
        api, review = self.api, self.review
        policy = api.selected.schedule.policy_module.parse(policy_raw)
        local = api.selected.schedule.window(policy, now)[0]
        review.update(mode=self.mode, scheduled_date=local.date().isoformat())
        if self.mode == "scheduled":
            gate = api.timer.launch_guard(policy_raw, now, estimated_seconds=review["estimated_seconds"],
                policy_sha256=review["policy_sha256"], scheduled_date=review["scheduled_date"])
            require(gate["eligible"], "outside-window")
            request = hashlib.sha256(gate["opportunity_id"].encode()).hexdigest()[:32]
        else:
            request = secrets.token_hex(16)
        review["request_id"] = request
        api._gate(self.bundle, policy_raw, self.mode, now)
        plan = self.bundle["plan"]
        if "generation_evidence" in plan:
            refresh_baseline(api, plan["generation_evidence"], request, self.deadline)
            review["assembly_plan_sha256"] = api.digest(plan)
        self.check()
        return self.bundle


def refresh_baseline(api, evidence, request, deadline):
    audit = api.coordinator.assembly.generation.audit
    old = audit.validate_baseline(evidence["baseline"])
    spec = {k: old[k] for k in ("schema_version", "source_node", "scope")}
    spec.update(generation=request, resources=[
        {k: v for k, v in row.items() if k != "expected"} for row in old["resources"]])
    fresh = audit.capture(spec, audit.Tree(Path("/"), Path("/boot/firmware")),
                          identity=old["source_identity"], deadline=min(deadline, time.monotonic()+60),
                          live=True)
    for row in fresh["resources"]:
        if row["disposition"] == "required":
            require(row["expected"] is not None and row["expected"].get("integrity") != "failed",
                    "baseline-unavailable")
    evidence.update(baseline=fresh, baseline_sha256=audit.digest(fresh))
