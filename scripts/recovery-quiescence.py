"""Durable owner-scoped quiescence protocol for fixture or reviewed system units.

No unit discovery, new reservation or automatic startup hook. The system
adapter is separately reviewed and requires an authenticated owner binding. The trusted caller must hold/recheck the existing owner boundary. The
journal records stop intent before an effect; explicit reconciliation under a
fresh owner boundary restores only originally active, possibly stopped units.
"""
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import time

spec = importlib.util.spec_from_file_location(
    "supervisor", Path(__file__).with_name("recovery-supervisor.py"))
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)
UNIT = re.compile(r"fixture-[a-z0-9][a-z0-9-]{0,60}\.(service|timer|path)\Z")
ATTEMPT = re.compile(r"[a-f0-9]{64}\Z")
LIMIT = 65536
# Narrow source-owned scope; not a policy authorization. Never include
# remote connectivity, charging control, PostgreSQL or host infrastructure.
SYSTEM_UNITS = frozenset({
    "ocpp-reports-ingest.service", "ocpp-reports-csms-reader.service",
    "ocpp-reports-diagnostics-import.timer", "ocpp-reports-diagnostics-import.service",
    "kindle-ftp-import.timer",
    "kindle-ftp-import.path", "kindle-postbox.service", "kindle-ftp-import.service",
})
SYSTEM_DRAIN_TRIGGERS = {
    "ocpp-reports-diagnostics-import.service": frozenset({"ocpp-reports-diagnostics-import.timer"}),
    "kindle-ftp-import.service": frozenset({"kindle-ftp-import.timer", "kindle-ftp-import.path"}),
}


def reviewed_plan(plan, allowed, drain_only=(), effect_groups=None):
    order, digest, _ = reviewed_batches(plan, allowed, drain_only, effect_groups)
    return order, digest


def reviewed_batches(plan, allowed, drain_only=(), effect_groups=None, review_binding=None):
    """Require the entire reviewed dependency graph, no extras."""
    system_scope = review_binding is not None
    if system_scope and (not isinstance(review_binding, str)
                         or not ATTEMPT.fullmatch(review_binding)
                         or not set(allowed) <= SYSTEM_UNITS):
        raise ValueError("unknown or unreviewed system unit scope")
    if not isinstance(plan, dict) or not 1 <= len(plan) <= 100 or set(plan) != set(allowed):
        raise ValueError("explicit unit allowlist and dependency graph required")
    if (not isinstance(drain_only, (tuple, list, set, frozenset))
            or any(not isinstance(unit, str) or unit not in plan
                   or not unit.endswith(".service") for unit in drain_only)
            or len(drain_only) != len(set(drain_only))):
        raise ValueError("exact drain-only service subset required")
    if system_scope and set(plan) & (set(SYSTEM_DRAIN_TRIGGERS) - set(drain_only)):
        raise ValueError("source-reviewed importer is drain-only")
    graph = {}
    for unit, dependencies in plan.items():
        if (not isinstance(unit, str) or not (unit in SYSTEM_UNITS if system_scope else UNIT.fullmatch(unit))
                or not isinstance(dependencies, (list, tuple))
                or any(not isinstance(dep, str) for dep in dependencies)
                or len(set(dependencies)) != len(dependencies)
                or not set(dependencies) <= set(plan) or unit in dependencies):
            raise ValueError("invalid synthetic unit dependency")
        graph[unit] = sorted(dependencies)
    if system_scope:
        for target, triggers in SYSTEM_DRAIN_TRIGGERS.items():
            if target in graph or triggers.intersection(graph):
                if (target not in graph or target not in drain_only
                        or not triggers <= set(graph)
                        or any(target not in graph[trigger] for trigger in triggers)):
                    raise ValueError("reviewed trigger must stop before its drain-only importer")
    order = []
    while len(order) < len(graph):
        ready = sorted(unit for unit in graph if unit not in order
                       and set(graph[unit]) <= set(order))
        if not ready:
            raise ValueError("quiescence dependency cycle")
        order += ready
    # Contract reviewed coupled persistent services into indivisible effects.
    # Each mapping key is the only permitted stop/start anchor. All group
    # members must be explicit, including the anchor itself.
    groups = {} if effect_groups is None else effect_groups
    if not isinstance(groups, dict):
        raise ValueError("explicit effect-group mapping required")
    anchors = {unit: unit for unit in graph}
    assigned = set()
    normalized = {}
    for anchor, members in groups.items():
        if (not isinstance(anchor, str) or anchor not in graph
                or not isinstance(members, (list, tuple)) or len(members) < 2
                or any(not isinstance(unit, str) or unit not in graph
                       or not unit.endswith(".service") or unit in drain_only for unit in members)
                or len(members) != len(set(members)) or anchor not in members
                or assigned.intersection(members)):
            raise ValueError("invalid or overlapping persistent effect group")
        assigned.update(members)
        normalized[anchor] = sorted(members)
        anchors.update({unit: anchor for unit in members})
    # Contracting an acyclic unit graph can expose a cycle between groups.
    # Never move a group past an external dependency to make it fit.
    dependencies = {anchor: set() for anchor in anchors.values()}
    for unit, required in graph.items():
        dependencies[anchors[unit]].update(
            anchors[dep] for dep in required if anchors[dep] != anchors[unit])
    batches = []
    ordered_anchors = []
    while len(ordered_anchors) < len(dependencies):
        ready = sorted(anchor for anchor in dependencies if anchor not in ordered_anchors
                       and dependencies[anchor] <= set(ordered_anchors))
        if not ready:
            raise ValueError("quiescence effect-group dependency cycle")
        for anchor in ready:
            batches.append((anchor, tuple(unit for unit in order if anchors[unit] == anchor)))
        ordered_anchors += ready
    order = [unit for _, members in batches for unit in members]
    # Preserve exact legacy plan digests and ordering. Group membership and
    # stop/start anchor cannot be changed on reconciliation.
    bound = {"graph": graph, "drain_only": sorted(drain_only)} if drain_only or normalized else graph
    if normalized:
        bound["effect_groups"] = normalized
    if system_scope:
        bound = {"system_review_sha256": review_binding, "plan": bound}
    return order, supervisor.digest(supervisor.canonical_json(bound)), batches


def uniform_original(original, batches):
    for _, members in batches:
        if len({original[unit] for unit in members}) != 1:
            raise supervisor.Deferred("mixed original effect-group state")


def stop_batches(batches, original, drain_only):
    return [(anchor, tuple(reversed(members))) for anchor, members in reversed(batches)
            if anchor not in drain_only and original[anchor] == "active"]


def observe_persistent(adapter, order, drain_only):
    return {unit: state(adapter, unit) for unit in order if unit not in drain_only}


def require_states(adapter, expected):
    if observe_persistent(adapter, expected, ()) != expected:
        raise supervisor.Deferred("unattributed fixture unit change")


def state(adapter, unit):
    value = adapter.observe(unit)
    if value not in ("active", "inactive"):
        raise supervisor.Deferred("fixture unit state uncertain")
    return value


def persist(path, record, *, create=False):
    """Atomic durable replacement in the trusted private attempt directory."""
    raw = supervisor.canonical_json(record)
    if len(raw) > LIMIT:
        raise ValueError("quiescence journal bound exceeded")
    if create:
        supervisor.write_receipt(path.parent, path.name, record)
        return
    fd, name = tempfile.mkstemp(prefix=".quiescence-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        supervisor.tree.sync_dir(path.parent)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def journal_path(directory, attempt):
    if not isinstance(attempt, str) or not ATTEMPT.fullmatch(attempt):
        raise ValueError("exact attempt identity required")
    return supervisor.private_directory(directory) / "quiescence.json"


def read_record(path, attempt, order, plan_digest, drain_only=(), batches=None):
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
            or st.st_uid != os.geteuid() or st.st_mode & 0o077):
        raise ValueError("invalid private quiescence journal")
    fd = os.open(path, supervisor.tree.FILE)
    with os.fdopen(fd, "rb") as stream:
        supervisor.tree.unchanged(st, os.fstat(stream.fileno()))
        raw = stream.read(LIMIT + 1)
        supervisor.tree.unchanged(st, os.fstat(stream.fileno()))
    supervisor.tree.unchanged(st, path.lstat())
    if len(raw) > LIMIT:
        raise ValueError("invalid quiescence journal length")
    record = json.loads(raw, object_pairs_hook=supervisor.contract.inventory.unique_pairs)
    if (set(record) != {"schema_version", "attempt_sha256", "plan_sha256", "order",
                        "original", "stop_intent", "status"}
            or type(record["schema_version"]) is not int or record["schema_version"] != 1
            or record["attempt_sha256"] != attempt or record["plan_sha256"] != plan_digest
            or record["order"] != order or record["status"] not in ("pending", "reconciled")
            or not isinstance(record["original"], dict)
            or set(record["original"]) != set(order)
            or any(v not in ("active", "inactive") for v in record["original"].values())
            or not isinstance(record["stop_intent"], list)
            or any(not isinstance(u, str) for u in record["stop_intent"])):
        raise ValueError("quiescence journal/attempt mismatch")
    if batches is None:
        batches = [(unit, (unit,)) for unit in order]
    uniform_original(record["original"], batches)
    # Only complete batches are legal journal prefixes. A crash after writing
    # intent but before the effect must attribute all possible propagated stops.
    prefix = []
    valid = record["stop_intent"] == prefix
    for _, members in stop_batches(batches, record["original"], drain_only):
        prefix.extend(members)
        valid = valid or record["stop_intent"] == prefix
    if not valid:
        raise ValueError("invalid quiescence stop intent")
    return record


def reconcile(directory, *, attempt, plan, allowed, adapter, proof, drain_only=(),
              effect_groups=None):
    """Resume exact journal explicitly; never stop or start an unrelated unit."""
    path = journal_path(directory, attempt)
    # Only trusted adapter code may attest a reviewed installed system plan.
    # Fixture callers retain the exact original digest and behavior.
    review = getattr(adapter, "review_plan", None)
    binding = review(plan, allowed, drain_only, effect_groups) if callable(review) else None
    order, plan_digest, batches = reviewed_batches(plan, allowed, drain_only, effect_groups, binding)
    drain_only = frozenset(drain_only)
    supervisor.recheck(proof)
    record = read_record(path, attempt, order, plan_digest, drain_only, batches)
    original, possible = record["original"], set(record["stop_intent"])
    # Read every unit before making any repair; unknown or unowned transitions
    # must not provoke start/stop operations. A reconciled attempt never acts.
    observed = {unit: state(adapter, unit) for unit in order}
    for unit in order:
        if unit in drain_only:
            # A trigger-activated oneshot can complete naturally or be
            # activated again by restoration of its original trigger.
            # Never re-run it to manufacture its earlier transient state.
            continue
        if observed[unit] != original[unit] and (
                record["status"] == "reconciled" or unit not in possible):
            raise supervisor.Deferred("unattributed fixture unit change")
    if record["status"] == "reconciled":
        return record
    # A still-active anchor cannot be safely restarted merely to repair a
    # missing peer. Detect this before performing any restoration effects.
    for anchor, members in batches:
        if anchor not in drain_only and observed[anchor] == "active" and any(
                observed[unit] != original[unit] for unit in members):
            raise supervisor.Deferred("partially restored effect group with active anchor")
    expected = {unit: observed[unit] for unit in order if unit not in drain_only}
    for anchor, members in batches:
        supervisor.recheck(proof)
        require_states(adapter, expected)
        if anchor in drain_only or all(expected[unit] == original[unit] for unit in members):
            continue
        if (not set(members) <= possible or original[anchor] != "active"
                or expected[anchor] != "inactive"):
            raise supervisor.Deferred("unattributed fixture unit change")
        adapter.start(anchor)
        expected.update({unit: original[unit] for unit in members})
        require_states(adapter, expected)
    supervisor.recheck(proof)
    require_states(adapter, {unit: original[unit] for unit in order if unit not in drain_only})
    record["status"] = "reconciled"
    persist(path, record)
    return record


def drain(adapter, unit, proof, deadline):
    """Observe a transient fixture producer until it completes naturally."""
    while True:
        supervisor.recheck(proof)
        observed = state(adapter, unit)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise supervisor.Deferred("fixture drain deadline exceeded")
        if observed == "inactive":
            return
        time.sleep(min(remaining, 0.1))


class QuietWitness:
    """Recheck both the held owner boundary and the stopped/drained units."""
    def __init__(self, proof, adapter, order):
        self.proof, self.adapter, self.order = proof, adapter, tuple(order)

    def recheck(self):
        supervisor.recheck(self.proof)
        if any(state(self.adapter, unit) != "inactive" for unit in self.order):
            raise supervisor.Deferred("fixture quiescence lost")
        return True


@contextmanager
def pause(directory, *, attempt, plan, allowed, adapter, proof,
          drain_only=(), drain_timeout=5, effect_groups=None, restoration=None):
    """Stop only originally active reviewed units, then restore their states."""
    path = journal_path(directory, attempt)
    # Only trusted adapter code may attest a reviewed installed system plan.
    # Fixture callers retain the exact original digest and behavior.
    review = getattr(adapter, "review_plan", None)
    binding = review(plan, allowed, drain_only, effect_groups) if callable(review) else None
    order, plan_digest, batches = reviewed_batches(plan, allowed, drain_only, effect_groups, binding)
    drain_only = frozenset(drain_only)
    if type(drain_timeout) not in (int, float) or not 0 < drain_timeout <= 60:
        raise ValueError("bounded drain timeout required")
    supervisor.recheck(proof)
    original = {unit: state(adapter, unit) for unit in order}
    uniform_original(original, batches)
    supervisor.recheck(proof)
    record = {"schema_version": 1, "attempt_sha256": attempt, "plan_sha256": plan_digest,
              "order": order, "original": original, "stop_intent": [], "status": "pending"}
    # Never overwrite/reuse an existing attempt. A prior interrupted journal
    # must be reconciled explicitly by the owner before any new attempt.
    persist(path, record, create=True)
    try:
        deadline = time.monotonic() + drain_timeout
        expected = {unit: original[unit] for unit in order if unit not in drain_only}
        for anchor, members in reversed(batches):
            supervisor.recheck(proof)
            require_states(adapter, expected)
            if anchor in drain_only:
                # Its dependent triggers have been handled first by graph
                # order. Observe natural completion; no stop or restart.
                drain(adapter, anchor, proof, deadline)
                continue
            if original[anchor] == "active":
                # Persist the complete effect set atomically before invoking
                # the single reviewed anchor, including propagated stops.
                record["stop_intent"].extend(reversed(members))
                persist(path, record)
                supervisor.recheck(proof)
                require_states(adapter, expected)
                adapter.stop(anchor)
                expected.update({unit: "inactive" for unit in members})
                require_states(adapter, expected)
        quiet = QuietWitness(proof, adapter, order)
        quiet.recheck()
        yield quiet
        # A caller that doesn't explicitly recheck inside the context still
        # cannot exit normally after an observed producer reactivation.
        quiet.recheck()
    finally:
        # Installed callers supply an independently held restoration-only
        # adapter. Work admission (pressure, deadline, target) is deliberately
        # not needed to restore attributed original service state. Fixtures
        # without that boundary retain the old explicit proof behavior.
        if restoration is None:
            reconcile(directory, attempt=attempt, plan=plan, allowed=allowed,
                      adapter=adapter, proof=proof, drain_only=drain_only, effect_groups=effect_groups)
        else:
            with restoration() as (restore_adapter, restore_proof):
                reconcile(directory, attempt=attempt, plan=plan, allowed=allowed,
                          adapter=restore_adapter, proof=restore_proof,
                          drain_only=drain_only, effect_groups=effect_groups)
