"""Exact reviewed system-manager adapter for the durable quiescence protocol.

No CLI, unit discovery, privilege escalation, policy activation or standalone
service control. The caller must already hold a reviewed owner/impact scope,
authenticate the installed-unit review and provision a durable private journal.
Only the source-owned Reports/Kindle candidates may be stopped or started.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

spec = importlib.util.spec_from_file_location("quiescence", Path(__file__).with_name("recovery-quiescence.py"))
quiescence = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quiescence)
SHA = re.compile(r"[0-9a-f]{64}\Z")
UNIT = re.compile(r"[A-Za-z0-9:_.@\\-]{1,255}\Z")
PATH = re.compile(r"/[A-Za-z0-9._/@+-]{1,1023}\Z")
PROPERTIES = (
    "Id", "LoadState", "ActiveState", "SubState", "FragmentPath", "DropInPaths",
    "NeedDaemonReload", "CanStop", "RefuseManualStop", "RefuseManualStart",
    "StopWhenUnneeded", "Requires", "Wants", "Requisite", "BindsTo", "PartOf",
    "RequiredBy", "BoundBy", "RequisiteOf", "ConsistsOf", "PropagatesStopTo",
    "StopPropagatedFrom", "Conflicts", "ConflictedBy", "Triggers", "TriggeredBy",
    "OnFailure", "OnSuccess",
)
VARIABLE = frozenset({"ActiveState", "SubState"})
OUT_STOP = ("RequiredBy", "BoundBy", "RequisiteOf", "ConsistsOf", "PropagatesStopTo")
START_DEPS = ("Requires", "Wants", "Requisite", "BindsTo")
STRONG_DEPS = ("Requires", "Requisite", "BindsTo")
# The only missing optional unit observed/reviewed on the target. Never
# generalize this exception to arbitrary dependencies or strong edges.
REVIEWABLE_ABSENT_WANTS = frozenset({"tmp.mount"})
LIMIT = 128 * 1024


def digest(value):
    return hashlib.sha256(quiescence.supervisor.canonical_json(value)).hexdigest()


def _invoke(args, timeout):
    if os.getuid() != 0 or os.geteuid() != 0:
        raise ValueError("existing root system-manager authority required")
    result = subprocess.run(["/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", *args],
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "SYSTEMD_PAGER": "cat"},
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=timeout, check=True)
    if len(result.stdout) > LIMIT:
        raise ValueError("system manager observation too large")
    return result.stdout.decode("ascii")


def _parse(raw, expected):
    result = {}
    for line in raw.splitlines():
        if "=" not in line:
            raise ValueError("invalid manager observation")
        key, value = line.split("=", 1)
        if key not in expected or key in result:
            raise ValueError("unexpected manager observation")
        result[key] = value
    if set(result) != set(expected):
        raise ValueError("incomplete manager observation")
    return result


LEGACY_TIMER = "gway-001-recovery-backup.timer"
LEGACY_SERVICE = "gway-001-recovery-backup.service"
LEGACY_PROPERTIES = ("Id","LoadState","ActiveState","SubState","UnitFileState",
                     "NeedDaemonReload","TriggeredBy")


def verify_legacy_inactive():
    """Read-only exclusion check; never disable, stop or mask the old runner."""
    for name in (LEGACY_TIMER, LEGACY_SERVICE):
        values = _parse(_invoke(["show","--property="+",".join(LEGACY_PROPERTIES),
                                 "--",name],15),LEGACY_PROPERTIES)
        if (values["Id"]!=name or values["ActiveState"]!="inactive"
                or values["SubState"]!="dead" or values["NeedDaemonReload"]!="no"):
            raise ValueError("legacy backup state is not inactive and settled")
        state=values["UnitFileState"]
        allowed={"disabled","masked"}
        if name==LEGACY_SERVICE:
            allowed.add("static")
        triggers=_units(values["TriggeredBy"])
        if triggers-({LEGACY_TIMER} if name==LEGACY_SERVICE else set()):
            raise ValueError("legacy backup has an unreviewed trigger")
        if values["LoadState"]=="not-found" and state in ("","not-found"):
            continue
        if (values["LoadState"] not in ("loaded","masked") or state not in allowed
                or (values["LoadState"]=="masked" and state!="masked")):
            raise ValueError("legacy backup is not independently retired")
    return True


def _units(raw):
    names = raw.split()
    if len(names) != len(set(names)) or any(not UNIT.fullmatch(name) for name in names):
        raise ValueError("ambiguous system manager relation")
    return frozenset(names)


def _file_digest(value):
    if not PATH.fullmatch(value):
        raise ValueError("unreviewable unit source")
    original = Path(value)
    path = original.resolve(strict=True)
    # Installed unit content is read only. Refuse non-root controlled paths.
    if not any(root in path.parents for root in (Path("/etc/systemd/system"),
                                                 Path("/usr/lib/systemd/system"),
                                                 Path("/run/systemd/system"))):
        raise ValueError("unit source outside reviewed system paths")
    for parent in path.parents:
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("unsafe system unit directory")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                or before.st_mode & 0o022 or before.st_nlink != 1):
            raise ValueError("unsafe system unit source")
        with os.fdopen(os.dup(fd), "rb") as stream:
            raw = stream.read(LIMIT + 1)
        after = os.fstat(fd)
        stamp = quiescence.supervisor.tree.stamp
        if len(raw) > LIMIT or stamp(before) != stamp(after) or stamp(after) != stamp(path.lstat()):
            raise ValueError("system unit source changed")
        if original.resolve(strict=True) != path:
            raise ValueError("system unit source binding changed")
        return hashlib.sha256(raw).hexdigest()
    finally:
        os.close(fd)


class SystemAdapter:
    """A trusted coordinator constructs this, not arbitrary plan commands.

    Review binds exact normalized manager properties and installed unit
    fragment/drop-in content hashes together with the effect graph. The
    independent owner-authenticated digest is required. No effect until the
    durable journal protocol invokes this adapter under its held owner proof.
    """
    def __init__(self, review, approved_sha256, proof, *, timeout=15, restoration_only=False, deadline=None):
        if (not isinstance(approved_sha256, str) or not SHA.fullmatch(approved_sha256)
                or digest(review) != approved_sha256 or type(timeout) is not int
                or not 1 <= timeout <= 60):
            raise ValueError("exact authenticated system review required")
        review = json.loads(quiescence.supervisor.canonical_json(review))
        fields = {"schema_version", "manager", "plan", "drain_only", "effect_groups", "unit_sha256"}
        version = review.get("schema_version") if type(review) is dict else None
        if version == 2:
            fields.add("absent_optional_wants")
        if (type(review) is not dict or set(review) != fields
                or type(version) is not int or version not in (1, 2)
                or review["manager"] != "system" or type(review["unit_sha256"]) is not dict
                or set(review["unit_sha256"]) != set(review["plan"])
                or any(not isinstance(x, str) or not SHA.fullmatch(x)
                       for x in review["unit_sha256"].values())):
            raise ValueError("invalid system review")
        absent = review.get("absent_optional_wants", [])
        if (type(absent) is not list or any(type(x) is not str for x in absent)
                or len(absent) != len(set(absent))
                or not set(absent) <= REVIEWABLE_ABSENT_WANTS or set(absent) & set(review["plan"])):
            raise ValueError("invalid reviewed absent optional Wants")
        self.absent_wants = frozenset(absent)
        self.review, self.pin = review, approved_sha256
        if type(restoration_only) is not bool or (restoration_only and deadline is None):
            raise ValueError("bounded restoration adapter required")
        self.proof, self.timeout = proof, timeout
        self.restoration_only, self.deadline = restoration_only, deadline
        self.order, _, self.batches = quiescence.reviewed_batches(
            review["plan"], review["unit_sha256"], review["drain_only"], review["effect_groups"], self.pin)
        self.anchors = {anchor: set(members) for anchor, members in self.batches}
        self._verified = False

    def _timeout(self):
        if self.deadline is None:
            return self.timeout
        left = self.deadline-time.monotonic()
        if not 0 < left:
            raise ValueError("system restoration deadline exceeded")
        return min(self.timeout,left)

    def _show(self, unit, properties):
        if not isinstance(unit, str) or not UNIT.fullmatch(unit):
            raise ValueError("invalid exact unit name")
        return _parse(_invoke(["show", "--property=" + ",".join(properties), "--", unit], self._timeout()), properties)

    def _unit(self, name):
        values = self._show(name, PROPERTIES)
        drain = name in self.review["drain_only"]
        if drain:
            kind = self._show(name, ("Id", "Type"))
            if kind != {"Id":name, "Type":"oneshot"}:
                raise ValueError("drain-only service type changed")
            # systemd reports a running oneshot as activating/start rather
            # than active. It must only be observed, never stopped/restarted.
            if values["ActiveState"] == "activating" and values["SubState"] == "start":
                values["ActiveState"] = "active"
        if (values["Id"] != name or values["LoadState"] != "loaded" or values["NeedDaemonReload"] != "no"
                or values["CanStop"] != "yes" or values["RefuseManualStop"] != "no"
                or values["RefuseManualStart"] != "no" or values["StopWhenUnneeded"] != "no"
                or values["ActiveState"] not in {"active", "inactive"}):
            raise ValueError("unit state or manager identity uncertain")
        if name in self.review["drain_only"] and not name.endswith(".service"):
            raise ValueError("invalid drain-only unit")
        fragments = [values["FragmentPath"], *values["DropInPaths"].split()]
        if not fragments[0] or len(fragments) != len(set(fragments)):
            raise ValueError("unit provenance unavailable")
        hashed = {path: _file_digest(path) for path in fragments}
        stable = {key: value for key, value in values.items() if key not in VARIABLE}
        if digest({"properties": stable, "files": hashed}) != self.review["unit_sha256"][name]:
            raise ValueError("installed reviewed unit changed")
        return values

    def _relations(self, values):
        names = set(values)
        # A stop may propagate through reverse dependencies. Require every
        # possible stop effect to be explicitly owned by the plan. Service
        # completion/failure hooks are deliberately not supported here.
        for name, state in values.items():
            if any(_units(state[k]) - names for k in OUT_STOP):
                raise ValueError("unreviewed propagated systemd stop")
            if _units(state["OnFailure"]) or _units(state["OnSuccess"]):
                raise ValueError("unreviewed systemd completion hook")
            if _units(state["Triggers"]) - names:
                raise ValueError("unreviewed trigger target")
            if _units(state["TriggeredBy"]) - names:
                raise ValueError("unreviewed trigger source")
            # Every outgoing stop propagating relation must be included in
            # the same approved durable effect batch, or already ordered
            # inactive by the reviewed graph before an anchor stop.
            for key in OUT_STOP:
                for other in _units(state[key]):
                    if other not in self.review["plan"]:
                        raise ValueError("unreviewed stop relation")
        # Exact known trigger relation, not just membership/order in the json.
        # Owner review must match every installed trigger source.
        for target, triggers in quiescence.SYSTEM_DRAIN_TRIGGERS.items():
            if target in names:
                if (_units(values[target]["TriggeredBy"]) != triggers
                        or any(_units(values[trigger]["Triggers"]) != {target} for trigger in triggers)):
                    raise ValueError("installed drain-only trigger topology changed")
        # Check directly referenced external dependencies without requesting
        # or changing their state. Avoid stopping a dependency through
        # StopWhenUnneeded or starting a new outside unit on restoration.
        strong, wants, conflicts = set(), set(), set()
        for state in values.values():
            for key in STRONG_DEPS:
                strong |= _units(state[key]) - names
            wants |= _units(state["Wants"]) - names
            for key in ("Conflicts", "ConflictedBy"):
                conflicts |= _units(state[key]) - names
        dependencies = strong | wants
        if dependencies & conflicts or not self.absent_wants <= wants - strong - conflicts:
            raise ValueError("contradictory system dependency or absent Wants review")
        for name in sorted(dependencies | conflicts):
            if name in self.absent_wants:
                # A version-2 exact owner pin may attest this one missing
                # optional Wants. Require *continued absence*, not merely an
                # inactive loaded unit that start could activate.
                expected = {"Id": name, "LoadState":"not-found", "ActiveState":"inactive",
                            "StopWhenUnneeded":"no", "FragmentPath":"", "DropInPaths":"",
                            "NeedDaemonReload":"no"}
                if self._show(name, tuple(expected)) != expected:
                    raise ValueError("reviewed absent optional Wants changed")
                continue
            ext = self._show(name, ("Id", "LoadState", "ActiveState", "StopWhenUnneeded"))
            if (ext["Id"] != name or ext["LoadState"] != "loaded" or ext["StopWhenUnneeded"] != "no"
                    or ext["ActiveState"] != ("active" if name in dependencies else "inactive")):
                raise ValueError("outside dependency might change state")

    def _check(self):
        quiescence.supervisor.recheck(self.proof)
        values = {name: self._unit(name) for name in self.order}
        self._relations(values)
        quiescence.supervisor.recheck(self.proof)
        return values

    def review_plan(self, plan, allowed, drain_only, effect_groups):
        if (quiescence.supervisor.canonical_json(plan) != quiescence.supervisor.canonical_json(self.review["plan"])
                or set(allowed) != set(self.review["unit_sha256"])
                or sorted(drain_only) != sorted(self.review["drain_only"])
                or quiescence.supervisor.canonical_json(effect_groups or {}) !=
                   quiescence.supervisor.canonical_json(self.review["effect_groups"])):
            raise ValueError("system quiescence plan differs from authenticated review")
        self._check()
        self._verified = True
        return self.pin

    def observe(self, name):
        if not self._verified or name not in self.review["unit_sha256"]:
            raise ValueError("unreviewed system unit")
        quiescence.supervisor.recheck(self.proof)
        return self._unit(name)["ActiveState"]

    def _effect(self, verb, anchor):
        if (self.restoration_only and verb!="start"):
            raise ValueError("restoration adapter cannot stop units")
        if not self._verified or anchor not in self.anchors or anchor in self.review["drain_only"]:
            raise ValueError("unreviewed or drain-only system effect")
        values = self._check()
        batch = self.anchors[anchor]
        expected = "active" if verb == "stop" else "inactive"
        if any(values[name]["ActiveState"] != expected for name in batch):
            raise ValueError("unexpected system effect precondition")
        # A normal stop/start may propagate across relations; require all
        # outside-batch potential transitions already in their harmless state.
        for name in batch:
            relations = set()
            keys = OUT_STOP if verb == "stop" else START_DEPS
            for key in keys:
                relations |= _units(values[name][key])
            for other in relations & (set(values) - batch):
                if values[other]["ActiveState"] != ("inactive" if verb == "stop" else "active"):
                    raise ValueError("effect would cross reviewed batch")
            if verb == "start":
                conflicts = _units(values[name]["Conflicts"]) | _units(values[name]["ConflictedBy"])
                if any(values[other]["ActiveState"] != "inactive" for other in conflicts & set(values)):
                    raise ValueError("start would stop another reviewed unit")
        quiescence.supervisor.recheck(self.proof)
        _invoke([verb, "--job-mode=fail", "--", anchor], self._timeout())
        # Never attest a completed effect after an external topology change.
        # An uncertain effect retains the durable original-state journal.
        self._check()

    def stop(self, anchor):
        self._effect("stop", anchor)

    def start(self, anchor):
        self._effect("start", anchor)
