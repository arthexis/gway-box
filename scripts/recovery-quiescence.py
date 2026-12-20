"""Durable owner-scoped quiescence protocol for synthetic fixture units only.

No systemd adapter, live unit discovery, new reservation or automatic startup
hook. The trusted caller must hold/recheck the existing owner boundary. The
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


def reviewed_plan(plan, allowed, drain_only=()):
    """Require the entire reviewed synthetic dependency graph, no extras."""
    if not isinstance(plan, dict) or not 1 <= len(plan) <= 100 or set(plan) != set(allowed):
        raise ValueError("explicit unit allowlist and dependency graph required")
    if (not isinstance(drain_only, (tuple, list, set, frozenset))
            or any(not isinstance(unit, str) or unit not in plan
                   or not unit.endswith(".service") for unit in drain_only)
            or len(drain_only) != len(set(drain_only))):
        raise ValueError("exact drain-only service subset required")
    graph = {}
    for unit, dependencies in plan.items():
        if (not isinstance(unit, str) or not UNIT.fullmatch(unit)
                or not isinstance(dependencies, (list, tuple))
                or any(not isinstance(dep, str) for dep in dependencies)
                or len(set(dependencies)) != len(dependencies)
                or not set(dependencies) <= set(plan) or unit in dependencies):
            raise ValueError("invalid synthetic unit dependency")
        graph[unit] = sorted(dependencies)
    order = []
    while len(order) < len(graph):
        ready = sorted(unit for unit in graph if unit not in order
                       and set(graph[unit]) <= set(order))
        if not ready:
            raise ValueError("quiescence dependency cycle")
        order += ready
    # Keep old synthetic journals compatible when no drain role is selected;
    # a drain policy must not be substituted on reconciliation.
    bound = {"graph": graph, "drain_only": sorted(drain_only)} if drain_only else graph
    return order, supervisor.digest(supervisor.canonical_json(bound))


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


def read_record(path, attempt, order, plan_digest, drain_only=()):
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
    planned_stops = [unit for unit in reversed(order)
                     if unit not in drain_only and record["original"][unit] == "active"]
    if record["stop_intent"] != planned_stops[:len(record["stop_intent"])]:
        raise ValueError("invalid quiescence stop intent")
    return record


def reconcile(directory, *, attempt, plan, allowed, adapter, proof, drain_only=()):
    """Resume exact journal explicitly; never stop or start an unrelated unit."""
    path = journal_path(directory, attempt)
    order, plan_digest = reviewed_plan(plan, allowed, drain_only)
    drain_only = frozenset(drain_only)
    supervisor.recheck(proof)
    record = read_record(path, attempt, order, plan_digest, drain_only)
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
    for unit in order:
        supervisor.recheck(proof)
        current = state(adapter, unit)
        if unit in drain_only:
            continue
        if current == original[unit]:
            continue
        if unit not in possible or original[unit] != "active" or current != "inactive":
            raise supervisor.Deferred("unattributed fixture unit change")
        adapter.start(unit)
        if state(adapter, unit) != "active":
            raise supervisor.Deferred("fixture unit restart unconfirmed")
    supervisor.recheck(proof)
    if any(state(adapter, unit) != original[unit] for unit in order if unit not in drain_only):
        raise supervisor.Deferred("original unit state not restored")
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
          drain_only=(), drain_timeout=5):
    """Stop only originally active synthetic units, then restore their states."""
    path = journal_path(directory, attempt)
    order, plan_digest = reviewed_plan(plan, allowed, drain_only)
    drain_only = frozenset(drain_only)
    if type(drain_timeout) not in (int, float) or not 0 < drain_timeout <= 60:
        raise ValueError("bounded drain timeout required")
    supervisor.recheck(proof)
    original = {unit: state(adapter, unit) for unit in order}
    supervisor.recheck(proof)
    record = {"schema_version": 1, "attempt_sha256": attempt, "plan_sha256": plan_digest,
              "order": order, "original": original, "stop_intent": [], "status": "pending"}
    # Never overwrite/reuse an existing attempt. A prior interrupted journal
    # must be reconciled explicitly by the owner before any new attempt.
    persist(path, record, create=True)
    try:
        deadline = time.monotonic() + drain_timeout
        for unit in reversed(order):
            supervisor.recheck(proof)
            if unit in drain_only:
                # Its dependent triggers have been handled first by graph
                # order. Observe natural completion; no stop or restart.
                drain(adapter, unit, proof, deadline)
                continue
            if state(adapter, unit) != original[unit]:
                raise supervisor.Deferred("fixture unit changed before stop")
            if original[unit] == "active":
                record["stop_intent"].append(unit)
                persist(path, record)
                supervisor.recheck(proof)
                adapter.stop(unit)
                if state(adapter, unit) != "inactive":
                    raise supervisor.Deferred("fixture unit stop unconfirmed")
        quiet = QuietWitness(proof, adapter, order)
        quiet.recheck()
        yield quiet
        # A caller that doesn't explicitly recheck inside the context still
        # cannot exit normally after an observed producer reactivation.
        quiet.recheck()
    finally:
        reconcile(directory, attempt=attempt, plan=plan, allowed=allowed,
                  adapter=adapter, proof=proof, drain_only=drain_only)
