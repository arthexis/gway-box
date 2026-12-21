"""Installed 001 group adapters. Only authenticated site code observes applications.

No implicit owner, locks, selector discovery, service command or replay.
The existing coordinator owns all staging, assembly and compensation.
"""
from contextlib import contextmanager
import copy
from pathlib import Path
import re
import time
from types import MappingProxyType

GROUPS = frozenset(("system-rebuild", "developer-continuation", "remote-continuation",
                    "charging-recovery", "reports-replay", "artifact-recovery",
                    "mail-replay", "arthexis-recovery", "kindle-replay"))
ADMISSION = ("installed_identity_verified", "owner_coverage_verified", "customer_impact_clear")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def require(ok):
    if not ok:
        raise ValueError("recovery group evidence unavailable")


class Rules:
    """Validation of private, normalized owner projections. Never log values."""

    def __init__(self, bindings, approvals):
        self.labels = {key: {x["id"] for x in binding["selectors"]}
                       for key, binding in bindings.items()}
        self.evidence = {key: approvals[key]["owner_evidence_sha256"] for key in bindings}

    require = staticmethod(require)

    @staticmethod
    def fields(row, names):
        require(type(row) is dict and set(row) == set(names))

    @staticmethod
    def sha(value):
        require(type(value) is str and DIGEST.fullmatch(value))

    def hashes(self, row, *, labels=None):
        require(type(row) is dict and len(row) <= 100000)
        if labels is not None:
            self.fields(row, labels)
        for key, value in row.items():
            if labels is None:
                self.sha(key)
            self.sha(value)

    def delivery(self, row):
        self.fields(row, ("expected", "pending", "delivered"))
        for part in row.values():
            self.hashes(part)
        # One disposition per item. A duplicate ID cannot be hidden in
        # an overlapping pending queue and a completed delivery receipt.
        require(row["pending"].keys().isdisjoint(row["delivered"]))
        require(row["pending"] | row["delivered"] == row["expected"])

    def restart(self, row):
        self.fields(row, ("states", "resume"))
        states, resume = row["states"], row["resume"]
        require(type(states) is dict and len(states) <= 100000)
        for key, state in states.items():
            self.sha(key)
            require(state in ("pending", "active", "uncertain", "terminal"))
        require(type(resume) is list and len(resume) == len(set(resume)))
        require(all(states.get(key) == "pending" for key in resume))


class Group:
    def __init__(self, runtime, bundle, name, profile, site, sealed):
        self.runtime, self.bundle, self.name = runtime, bundle, name
        self.review = bundle["review"]
        self.members, self.requires, self.validate = profile
        self.sealed = sealed
        self.admission = self.active = self.pending = None
        self.started = self.scoped = self.assembled = False
        self.system = name in bundle["system_reviews"]
        fields = {"hold_admission", "capture_scope"} | ({"reconcile"} if self.system else set())
        require(type(site) is dict and set(site) == fields and all(callable(x) for x in site.values()))
        self.site = site
        self.bindings = {r["id"]: r for r in bundle["selection"]["bindings"] if r["id"] in self.members}
        self.explicit = {key for key, row in self.bindings.items()
                         if row["method"] != "sqlite-discovery" and not runtime.selected._native(row)}
        approvals = {r["id"]: r for r in bundle["approval"]["resources"]}
        self.rules = Rules(self.bindings, approvals)
        self.pins = {"group": name, "request_id": self.review["request_id"],
                     "selection_sha256": self.review["selection_sha256"],
                     "review_sha256": runtime.digest(self.review),
                     "members_sha256": runtime.digest([approvals[key] for key in self.members]),
                     "owner_restore_evidence_sha256": next(
                         r["owner_restore_evidence_sha256"] for r in bundle["approval"]["groups"]
                         if r["id"] == name)}
        pins = {k: self.review[k] for k in ("request_id", "policy_sha256",
                                           "selection_sha256", "approval_sha256")}
        self.attempt = runtime.digest(runtime.selected.stage_attempt(
            bundle["inventory"], bundle["dependencies"], pins))
        self.base = Path(bundle["workspace"]) / ("attempt-" + self.review["request_id"])
        self.directory = self.base / "stage" / name

    def check(self):
        require(self.admission is not None)
        self.runtime.supervisor.remaining(self.deadline)
        return self.runtime._proof(self.admission, self.pins, ADMISSION)

    @contextmanager
    def hold(self, pins, deadline):
        require(dict(pins) == self.pins and not self.started)
        self.started = True
        self.deadline = deadline
        completed = False
        with self.site["hold_admission"](pins, deadline) as owner:
            require(callable(getattr(owner, "assembled_measurement", None)))
            self.admission = owner
            try:
                self.check()
                yield self
                self.check()
                completed = True
            finally:
                self.admission = None
        require(completed)

    def recheck(self):
        return self.check()

    @contextmanager
    def scope(self, directory, attempt, held):
        require(not self.scoped and self.active is None and self.name not in self.sealed)
        require(set(self.requires) <= self.sealed.keys() and attempt == self.attempt)
        require(self.runtime.supervisor.private_directory(directory) == self.directory)
        self.check()
        pins = MappingProxyType({**self.pins, "attempt_sha256": attempt})
        completed = False
        self.scoped = True
        with self.site["capture_scope"](pins, directory, held, self.deadline) as owner:
            # Missing callbacks must defer before the dispatcher pauses a unit.
            methods = {"source_measurement", "restore_measurement"}
            if self.explicit:
                methods.add("capture_restore")
            if self.system:
                methods.add("restoration_recheck")
            require(all(callable(getattr(owner, method, None)) for method in methods))
            group = self

            class Witness:
                def recheck(self):
                    require(group.active is owner)
                    group.check()
                    group.runtime.supervisor.recheck(held)
                    return group.runtime._proof(owner, pins, ("capture_scope_held",))

                def restoration_recheck(self, binding):
                    # Independent compensation. No admission, clock or media
                    # check here. Installed RestoreProof checks all returned pins.
                    require(group.active is owner and group.system)
                    group.restore_binding(binding)
                    return owner.restoration_recheck(binding)

            self.active = owner
            self.witness = Witness()
            try:
                self.witness.recheck()
                yield self.witness
                self.witness.recheck()
                require(self.pending is not None)
                completed = True
            finally:
                self.active = None
        require(completed)
        self.check()
        self.sealed[self.name] = self.pending
        self.pending = None

    def capture(self, key):
        def execute(binding, captured, restored, remaining, proof):
            require(self.active is not None and binding == self.bindings[key])
            require(Path(captured) == self.directory / key / "captured" and
                    Path(restored) == self.directory / key / "restored")
            require(0 < remaining <= 86400)
            deadline = min(self.deadline, time.monotonic() + remaining)
            self.witness.recheck()
            self.runtime.supervisor.recheck(proof)
            # Native SQLite, worktrees, stable directories and Codex sets
            # never come through this owner-specific capture boundary.
            receipt = self.active.capture_restore(binding, captured, restored, deadline, proof)
            expected = {"group": self.name, "resource": key, "attempt_sha256": self.attempt,
                        "binding_sha256": self.runtime.digest(self.bindings[key]),
                        "owner_evidence_sha256": self.rules.evidence[key]}
            require(type(receipt) is dict and set(receipt) == set(expected) | {"checks"})
            require(all(receipt[k] == value for k, value in expected.items()))
            flags = {"capture_verified", "isolated_restore_verified"}
            if key == "postgres":
                flags.update(("logical_dump_verified", "globals_restored", "roles_restored",
                              "extensions_restored", "consumers_verified"))
            if key == "csms":
                flags.update(("active_store_verified", "schema_handoff_excluded",
                              "compatible_capture_verified", "charging_available"))
            if key == "kindle-state":
                flags.update(("producer_authenticated", "upload_complete", "triggers_reviewed"))
            require(type(receipt["checks"]) is dict and set(receipt["checks"]) == flags and
                    all(value is True for value in receipt["checks"].values()))
            self.runtime.supervisor.remaining(deadline)
            self.runtime.supervisor.recheck(proof)
            self.witness.recheck()
        return execute

    def projection(self, row):
        # Snapshot private measurements before invoking another owner method.
        value = self.runtime.selected._freeze(row)
        deps = {key: copy.deepcopy(self.sealed[key]["facts"]) for key in self.requires}
        self.validate(self.rules, value, deps)
        return value

    def verify(self, restored, prior):
        require(self.active is not None and self.pending is None)
        self.witness.recheck()
        require(dict(restored) == {k: self.directory / k / "restored" for k in self.members})
        require(set(prior) == set(self.requires))
        for group in self.requires:
            require(dict(prior[group]) == self.sealed[group]["paths"])
        source = self.projection(self.active.source_measurement(self.deadline))
        self.witness.recheck()
        recovered = self.projection(self.active.restore_measurement(restored, prior, self.deadline))
        require(self.runtime.digest(source) == self.runtime.digest(recovered))
        self.witness.recheck()
        self.pending = {"facts": recovered, "paths": dict(restored)}
        return True

    def verify_assembled(self, directory, result, deadline):
        require(not self.assembled and self.active is None and set(self.sealed) == GROUPS)
        require(Path(directory) == self.base / "assembly" and result["request_id"] == self.review["request_id"])
        require(result["plan_sha256"] == self.review["assembly_plan_sha256"])
        deadline = min(deadline, self.deadline)
        self.check()
        # Resolve actual assembly destinations by resource and restored part.
        # The assembler has independently validated coverage and rehashed
        # the complete stage, overlays, destination metadata and base.
        outputs = {}
        rows = [row for row in self.bundle["plan"]["mappings"] if row["group"] == self.name]
        paths = {(self.name, key): path for key, path in self.sealed[self.name]["paths"].items()}
        self.runtime.assembly._mapping({"mappings": rows}, paths)
        for row in rows:
            member, part = row["resource"], row["source"]
            require(member in self.members and row["volume"] in ("root", "firmware"))
            require(row["volume"] == "root" or member == "boot-root")
            path = Path(directory) / row["volume"] / self.runtime.assembly._relative(row["destination"])
            require(path.resolve(strict=True) == path and (path.is_file() or path.is_dir()))
            parts = outputs.setdefault(member, {})
            require(part not in parts)
            parts[part] = path
        require(set(outputs) == set(self.members))
        self.runtime.supervisor.remaining(deadline)
        observed = self.projection(self.admission.assembled_measurement(outputs, result, deadline))
        require(self.runtime.digest(observed) == self.runtime.digest(self.sealed[self.name]["facts"]))
        self.check()
        self.runtime.supervisor.remaining(deadline)
        self.assembled = True
        return True

    def restore_binding(self, pins):
        require(self.system and pins["group"] == self.name and pins["attempt_sha256"] == self.attempt)
        require(pins["request_id"] == self.pins["request_id"] and
                pins["review_sha256"] == self.pins["review_sha256"] and
                pins["system_review_sha256"] == self.bundle["system_reviews"][self.name]["sha256"])

    @contextmanager
    def reconcile(self, pins, directory, deadline):
        self.restore_binding(pins)
        require(not self.started and self.runtime.supervisor.private_directory(directory) == self.directory)
        completed = False
        with self.site["reconcile"](pins, directory, deadline) as proof:
            yield proof
            completed = True
        require(completed)

    def callbacks(self):
        sets = [key for key, row in self.bindings.items() if row["method"] == "sqlite-discovery"]
        explicit = {key: self.capture(key) for key in self.explicit}
        return {"hold_admission": self.hold, "scope": self.scope, "verify": self.verify,
                "verify_assembled": self.verify_assembled, "captures": explicit,
                "sqlite_sets": sets, **({"reconcile": self.reconcile} if self.system else {})}


def build_authorities(bundle, *, runtime, profiles, site):
    """Construct callbacks without consulting a service, file, or database."""
    require(set(profiles) == GROUPS and bundle["review"]["box_id"] == "gway-001")
    inventory = bundle["inventory"]
    runtime.supervisor.contract.order_groups(inventory, bundle["dependencies"])
    groups = {row["id"]: tuple(row["members"]) for row in inventory["groups"]}
    graph = {row["id"]: tuple(row["requires"]) for row in bundle["dependencies"]["groups"]}
    resources = {row["id"]: (row["owner"], row["method"]) for row in inventory["resources"]}
    require(groups.keys() == graph.keys() == GROUPS)
    checked = {}
    for name, build in profiles.items():
        key, members, requires, validate = build()
        require(key == name and tuple(members) == groups[name] and requires == graph[name])
        require(all(resources[k] == spec for k, spec in members.items()))
        checked[name] = members, requires, validate
    sealed = {}
    return {name: Group(runtime, bundle, name, profile,
                        site(copy.deepcopy(bundle), group=name), sealed).callbacks()
            for name, profile in checked.items()}
