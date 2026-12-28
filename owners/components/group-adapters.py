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
SYSTEM_SQLITE = {
    "sound-event-history": ("gway-lcd-sound", "sqlite"),
    "lcd-event-history": ("gway-lcd-sound", "sqlite"),
}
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


def sqlite_payloads(runtime, bindings, deadline, *, restored=None, outputs=None):
    """Compare all standalone offline snapshots, including owner-selected Codex sets."""
    import os
    import stat
    require((restored is None) != (outputs is None))
    result = {}
    for key, binding in bindings.items():
        if not (binding["method"]=="sqlite" and runtime.selected._native(binding) or
                binding["method"]=="sqlite-discovery" and all(row["kind"]=="sqlite" for row in binding["selectors"])):
            continue
        labels = {row["id"] for row in binding["selectors"]}
        require(labels and len(labels) == len(binding["selectors"]))
        parts = {".": restored[key]} if restored is not None else outputs[key]
        require(set(parts) == labels or set(parts) == {"."})
        if set(parts)=={"."}:
            directory=Path(parts["."])
            require(directory.is_dir() and not directory.is_symlink() and
                    {entry.name for entry in directory.iterdir()}==labels)
        for label in sorted(labels):
            runtime.supervisor.remaining(deadline)
            require(Path(label).name == label and label not in ("", ".", ".."))
            path = Path(parts["."])/label if "." in parts else Path(parts[label])
            require(path.is_absolute() and path.resolve(strict=True) == path)
            before = path.lstat()
            require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and before.st_size > 0)
            def standalone():
                require(all(not os.path.lexists(str(path)+suffix)
                            for suffix in ("-wal", "-shm", "-journal")))
            standalone()
            result[(key, label)] = runtime.card._file_hash(path, before, deadline)
            standalone()
            require(runtime.card._stamp(path.lstat()) == runtime.card._stamp(before))
    return result


class SystemSnapshot:
    """Exact, independently remeasured system resources under a held site guard."""

    MAX_FILE_BYTES = 64 * 1024 * 1024
    fields = {"boot-root": "boot_root", "node-identity": "identity",
              "peripheral-config": "peripherals"}

    def __init__(self, runtime, bindings):
        require(set(bindings) == set(self.fields))
        self.runtime = runtime
        self.rows = {}
        for key, binding in bindings.items():
            rows = {r["id"]: r for r in binding["selectors"]}
            require(rows and len(rows) == len(binding["selectors"]))
            for label, row in rows.items():
                require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", label)
                        and row["kind"] in ("file", "directory"))
            self.rows[key] = rows

    def measure(self, path, kind, deadline, *, firmware=False):
        import os
        import stat
        path = Path(path)
        require(path.is_absolute() and path.resolve(strict=True) == path)
        card = self.runtime.card
        self.runtime.supervisor.remaining(deadline)
        before = path.lstat()
        attrs = None if firmware else (before.st_uid, before.st_gid, stat.S_IMODE(before.st_mode),
                 before.st_mtime_ns, card._xattrs(path))
        if kind == "directory":
            require(stat.S_ISDIR(before.st_mode))
            data = card.manifest(path, firmware=firmware, deadline=deadline)
        else:
            require(kind == "file" and stat.S_ISREG(before.st_mode)
                    and before.st_nlink == 1 and before.st_size <= self.MAX_FILE_BYTES)
            data = card._file_hash(path, before, deadline)
        require(card._stamp(before) == card._stamp(path.lstat()))
        return self.runtime.digest([kind, attrs, data]), self.runtime.digest(attrs)

    def firmware_labels(self, mappings):
        labels = set()
        for row in mappings:
            if row["group"] != "system-rebuild" or row["volume"] != "firmware":
                continue
            require(row["resource"] == "boot-root")
            source = row["source"]
            selected = set(self.rows["boot-root"]) if source == "." else {source}
            require(selected <= self.rows["boot-root"].keys() and labels.isdisjoint(selected))
            labels.update(selected)
        return frozenset(labels)

    def projection(self, deadline, *, restored=None, outputs=None, firmware=frozenset()):
        require(restored is None or outputs is None)
        supplied = restored if restored is not None else outputs
        if supplied is not None:
            require(set(supplied) == set(self.rows))
        facts, ownership = {}, {}
        for key, rows in self.rows.items():
            hashes = facts[self.fields[key]] = {}
            ownership[key] = {}
            if outputs is not None:
                parts = outputs[key]
                require(set(parts) == set(rows) or set(parts) == {"."})
            for label, row in rows.items():
                path = Path(row["path"])
                if restored is not None:
                    path = Path(restored[key]) / label
                elif outputs is not None:
                    path = Path(parts["."]) / label if "." in parts else Path(parts[label])
                is_fat = key == "boot-root" and label in firmware
                hashes[label], ownership[key][label] = self.measure(
                    path, row["kind"], deadline, firmware=is_fat)
        facts["ownership"] = self.runtime.digest(ownership)
        return facts

    def copy_file(self, source, target, deadline, guard):
        import os
        import tempfile
        # Publish only a complete file. Never replace an existing attempt.
        with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
            staged = Path(tmp) / "payload"
            self._stream_file(source, staged, deadline, guard)
            guard()
            self.runtime.supervisor.remaining(deadline)
            os.link(staged, target, follow_symlinks=False)
        self.runtime.supervisor.tree.sync_dir(target.parent)

    def _stream_file(self, source, target, deadline, guard):
        import os
        import stat
        card = self.runtime.card
        before = source.lstat()
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_size <= self.MAX_FILE_BYTES)
        with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as src:
            require(card._stamp(os.fstat(src.fileno())) == card._stamp(before))
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as dst:
                left = before.st_size
                while left:
                    guard()
                    self.runtime.supervisor.remaining(deadline)
                    block = src.read(min(left, 1024 * 1024))
                    require(block)
                    dst.write(block)
                    left -= len(block)
                dst.flush()
                os.fchown(fd, before.st_uid, before.st_gid)
                os.fchmod(fd, stat.S_IMODE(before.st_mode))
                for name, _ in card._xattrs(source):
                    os.setxattr(fd, name, os.getxattr(src.fileno(), name))
                os.utime(fd, ns=(before.st_atime_ns, before.st_mtime_ns))
                os.fsync(fd)
            require(card._stamp(os.fstat(src.fileno())) == card._stamp(before))

    def copy_directory(self, source, target, deadline, guard):
        """Copy an already reviewed system tree with numeric owner preservation.

        The ordinary user-owned restore intentionally rejects foreign owners.
        Root system recovery instead uses the existing guarded card copy,
        whose descriptor bindings and independent manifest checks preserve
        mixed numeric ownership without executing any copied files.
        """
        import os
        import stat
        guard()
        require(os.getresuid() == (0, 0, 0))
        require(source.resolve(strict=True) == source and stat.S_ISDIR(source.lstat().st_mode))
        require(target.parent.resolve(strict=True) == target.parent)
        target.mkdir(mode=0o700)
        before, after = source.lstat(), target.lstat()
        self.runtime.card._copy(source, target, False,
            self.runtime.supervisor.remaining(deadline),
            (before.st_dev, before.st_ino), (after.st_dev, after.st_ino))
        guard()
        self.runtime.supervisor.remaining(deadline)

    def roundtrip(self, key, captured, restored, deadline, guard):
        import os
        guard()
        for base in (captured, restored):
            base.mkdir(mode=0o700)
            self.runtime.supervisor.private_directory(base)
        for label, row in self.rows[key].items():
            guard()
            src, saved, recovered = Path(row["path"]), captured / label, restored / label
            original = self.measure(src, row["kind"], deadline)
            if row["kind"] == "directory":
                if os.getresuid() == (0, 0, 0):
                    self.copy_directory(src, saved, deadline, guard)
                    require(self.measure(saved, "directory", deadline) == original)
                    self.copy_directory(saved, recovered, deadline, guard)
                else:
                    self.runtime.supervisor.native_roundtrip("stable-tree", src, saved, recovered, deadline)
            else:
                self.copy_file(src, saved, deadline, guard)
                guard()
                require(self.measure(saved, "file", deadline) == original)
                self.copy_file(saved, recovered, deadline, guard)
            guard()
            require(original == self.measure(recovered, row["kind"], deadline)
                    == self.measure(src, row["kind"], deadline))
        for base in (captured, restored):
            self.runtime.supervisor.tree.sync_dir(base)
        guard()


class KindleArchiveSnapshot(SystemSnapshot):
    """Independent byte/metadata recovery; explicitly not an upload or replay proof."""

    fields = {"kindle-state": "archive"}
    # The inherited individual file bound is intentionally conservative. Large
    # media in selected directories is handled by the streaming tree copier.
    IMPORT_UNITS = ("kindle-postbox.service", "kindle-ftp-import.service",
                    "kindle-ftp-import.timer", "kindle-ftp-import.path")

    def projection(self, deadline, **kwargs):
        return {**super().projection(deadline, **kwargs),
                "mode": "archive-only-v1", "replay_certified": False,
                "producer_completion_attested": False}

    @staticmethod
    def validate(rules, row, deps):
        rules.fields(row, ("archive", "ownership", "mode", "replay_certified",
                           "producer_completion_attested"))
        rules.hashes(row["archive"], labels=rules.labels["kindle-state"])
        rules.sha(row["ownership"])
        require(row["mode"] == "archive-only-v1" and row["replay_certified"] is False
                and row["producer_completion_attested"] is False)

    @classmethod
    def verify_import_disabled(cls, root):
        # Fail closed on a missing mask, intermediate symlink or redirected
        # mask. Source unit files must be preserved separately by the site;
        # these masks belong ONLY to the staged/candidate filesystem.
        import os
        import stat
        root = Path(root)
        require(root.is_absolute() and root.resolve(strict=True) == root)
        parent = root / "etc/systemd/system"
        require(parent.resolve(strict=True) == parent)
        for unit in cls.IMPORT_UNITS:
            mask = parent / unit
            require(stat.S_ISLNK(mask.lstat().st_mode) and os.readlink(mask) == "/dev/null")
        # Nothing in the verified offline image may override the persistent
        # masks via an existing runtime unit or generator location.
        for name in ("run/systemd/system", "run/systemd/system.control",
                     "run/systemd/generator.early", "run/systemd/transient",
                     "etc/systemd/system.control"):
            directory = root / name
            if os.path.lexists(directory):
                require(directory.resolve(strict=True) == directory)
                require(all(not os.path.lexists(directory / u) for u in cls.IMPORT_UNITS))


HOOKS = {
    "system-rebuild": (),
    "remote-continuation": ("restart_plan", "verify_roundtrip"),
    "developer-continuation": ("session_digest", "verify_roundtrip"),
    "charging-recovery": ("export_witness", "verify_roundtrip"),
    "reports-replay": ("verify_warehouse",),
    "mail-replay": ("receipt_evidence", "verify_roundtrip"),
    "artifact-recovery": ("measure_payloads",),
    "arthexis-recovery": ("measure_references", "verify_roundtrip"),
    "kindle-replay": ("inbox_digest", "verify_roundtrip"),
}


class Group:
    def __init__(self, runtime, bundle, name, profile, site, sealed):
        self.runtime, self.bundle, self.name = runtime, bundle, name
        self.review = bundle["review"]
        self.members, self.requires, self.validate, self.owner = profile
        self.sealed = sealed
        self.admission = self.active = self.pending = None
        self.started = self.scoped = self.assembled = self.direct_verified = False
        self.system = name in bundle["system_reviews"]
        fields = {"hold_admission", "capture_scope"} | ({"reconcile"} if self.system else set())
        require(type(site) is dict and set(site) == fields and all(callable(x) for x in site.values()))
        self.site = site
        self.snapshot = None
        self.bindings = {r["id"]: r for r in bundle["selection"]["bindings"] if r["id"] in self.members}
        self.archive = (name == "kindle-replay" and
                        self.bindings.get("kindle-state", {}).get("kindle_disposition") == "archive-only-v1")
        if self.archive:
            require(not self.system and set(self.bindings) == {"kindle-state"})
            self.validate = KindleArchiveSnapshot.validate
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
        proof = self.runtime._proof(self.admission, self.pins, ADMISSION)
        if self.archive:
            require(self.admission.archive_boundary_recheck() is True)
        return proof

    @contextmanager
    def hold(self, pins, deadline):
        require(dict(pins) == self.pins and not self.started)
        self.started = True
        self.deadline = deadline
        completed = False
        with self.site["hold_admission"](pins, deadline) as owner:
            if self.name == "system-rebuild" and getattr(owner, "system_snapshot_v1", None) is True:
                self.snapshot = SystemSnapshot(self.runtime, {
                    key: binding for key, binding in self.bindings.items()
                    if key not in SYSTEM_SQLITE})
            elif self.archive:
                require(getattr(owner, "kindle_archive_v1", None) is True and
                        callable(getattr(owner, "archive_boundary_recheck", None)) and
                        callable(getattr(owner, "verify_archive_installation", None)))
                self.snapshot = KindleArchiveSnapshot(self.runtime, self.bindings)
            else:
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

    def prepare_archive_base(self, root, deadline, guard):
        require(self.archive and self.admission is not None and "base_capture" in self.bundle["plan"])
        if self.review.get("disposable_target") is True:
            verify = getattr(guard, "archive_mount", None)
            require(Path(root) == self.base/"assembly"/"root" and callable(verify)
                    and verify(Path(root)) is True)
        else:
            require(Path(root) == Path(self.bundle["base_root"]))
        deadline = min(deadline, self.deadline)
        self.check()
        prepare = getattr(self.admission, "prepare_archive_installation", None)
        require(callable(prepare) and guard() is True
                and prepare(root, deadline, guard) is True)
        require(guard() is True)
        self.check()
        self.snapshot.verify_import_disabled(root)
        return True

    def verify_dispositions(self, rows, deadline):
        # This proof is independently measured by the pinned system site
        # authority. A digest in the policy alone is not evidence of a
        # safe disposition and the adapter must not manufacture the flags.
        require(self.name == "system-rebuild" and self.admission is not None and rows)
        deadline = min(deadline, self.deadline)
        self.check()
        verify = getattr(self.admission, "verify_dispositions", None)
        require(callable(verify))
        expected = {"request_id": self.review["request_id"],
                    "policy_sha256": self.review["policy_sha256"],
                    "dispositions_sha256": self.runtime.digest(rows),
                    "evidence": [{**row, "owner_verified": True} for row in rows]}
        observed = verify(copy.deepcopy(rows), deadline)
        require(type(observed) is dict and observed == expected and
                all(row["owner_verified"] is True for row in observed["evidence"]))
        self.check()
        return True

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
            if self.archive:
                require(getattr(owner, "kindle_archive_v1", None) is True)
                methods = {"verify_archive_snapshot", "archive_boundary_recheck"}
            elif self.snapshot is not None:
                require(getattr(owner, "system_snapshot_v1", None) is True)
                methods = {"verify_snapshot"} if self.explicit else set()
            elif self.explicit:
                methods.add("capture_restore")
            if self.name != "system-rebuild" and not self.archive:
                methods.add("restore_inputs")
            if self.system:
                methods.add("restoration_recheck")
            require(all(callable(getattr(owner, method, None)) for method in methods))
            group = self

            class Witness:
                def recheck(self):
                    require(group.active is owner)
                    group.check()
                    group.runtime.supervisor.recheck(held)
                    proof = group.runtime._proof(owner, pins, ("capture_scope_held",))
                    if group.archive:
                        require(owner.archive_boundary_recheck() is True)
                    return proof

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
            if self.snapshot is not None:
                def guard():
                    self.witness.recheck()
                    self.runtime.supervisor.recheck(proof)
                self.snapshot.roundtrip(key, Path(captured), Path(restored), deadline, guard)
                # The site independently attests the finished round trip. Never
                # issue our own owner receipt or repeat the capture.
                guard()
                verify = self.active.verify_archive_snapshot if self.archive else self.active.verify_snapshot
                receipt = verify(binding, captured, restored, deadline, proof)
            else:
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
                if self.archive:
                    flags.update(("archive_stable_verified", "importer_inactive_verified",
                                  "archive_only_verified"))
                else:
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

    def verify_owner(self, restored, source, recovered):
        """Consume isolated evidence inside the held site lease. Never enqueue."""
        name, api = self.name, self.owner
        if name == "system-rebuild" or self.archive:
            # Archive evidence is independently measured above; there is no
            # producer receipt or replay witness to construct or consume.
            return None

        def database(key):
            labels = self.rules.labels[key]
            require(len(labels) == 1 and self.runtime.selected._native(self.bindings[key]))
            return restored[key] / next(iter(labels))

        witnesses = None
        completed = False
        with self.active.restore_inputs(dict(restored), self.deadline) as data:
            if name == "charging-recovery":
                self.rules.fields(data, ("exports",))
                witnesses = []
                for identity, head, pages in data["exports"]:
                    require(len(witnesses) < len(source["source_heads"]))
                    witnesses.append(api.export_witness(pages, source_id=identity, recovered_head=head))
                if "postgres" in self.members:
                    api.verify_roundtrip(self.rules, source, recovered, witnesses)
                else:
                    api.verify_client_only_roundtrip(self.rules, source, recovered, witnesses)
            elif name == "reports-replay":
                self.rules.fields(data, ())
                measured = api.verify_warehouse(database("reports-warehouse"),
                    self.sealed["charging-recovery"]["witnesses"], source["cursors"])
                require(all(recovered[key] == value for key, value in measured.items()))
            elif name == "artifact-recovery":
                self.rules.fields(data, ("payloads",))
                require(api.measure_payloads(source["required"], data["payloads"]) == recovered["retained"])
            elif name == "kindle-replay":
                self.rules.fields(data, ("entries", "producer_receipt", "producer_inbox"))
                require(api.inbox_digest(data["entries"]) == recovered["inbox"])
                api.verify_roundtrip(self.rules, source, recovered,
                    producer_receipt=data["producer_receipt"], producer_inbox=data["producer_inbox"])
            else:
                if name == "mail-replay":
                    self.rules.fields(data, ("reviewed_holds",))
                    require(api.receipt_evidence(database("mail-index"),
                        reviewed_holds=data["reviewed_holds"]) == recovered)
                elif name == "developer-continuation":
                    self.rules.fields(data, ("selected", "streams"))
                    require(api.session_digest(data["selected"], data["streams"]) == recovered["sessions"])
                elif name == "remote-continuation":
                    self.rules.fields(data, ("remote-jobs", "executor-jobs"))
                    for key in data:
                        require(api.restart_plan(data[key], source[key]["resume"]) == recovered[key])
                elif name == "arthexis-recovery":
                    self.rules.fields(data, ("payloads",))
                    require(api.measure_references(source["local_refs"], source["app_refs"],
                                                   data["payloads"]) == recovered["payloads"])
                else:
                    raise ValueError("unsupported owner")
                api.verify_roundtrip(self.rules, source, recovered)
            completed = True
        require(completed)
        return witnesses

    def verify(self, restored, prior):
        require(self.active is not None and self.pending is None)
        self.witness.recheck()
        require(dict(restored) == {k: self.directory / k / "restored" for k in self.members})
        require(set(prior) == set(self.requires))
        for group in self.requires:
            require(dict(prior[group]) == self.sealed[group]["paths"])
        source = self.projection(self.snapshot.projection(self.deadline) if self.snapshot is not None else
                                 self.active.source_measurement(self.deadline))
        self.witness.recheck()
        recovered = self.projection(self.snapshot.projection(self.deadline, restored={
                                        key: restored[key] for key in self.snapshot.rows})
                                    if self.snapshot is not None else
                                    self.active.restore_measurement(restored, prior, self.deadline))
        require(self.runtime.digest(source) == self.runtime.digest(recovered))
        self.witness.recheck()
        self.sqlite = sqlite_payloads(self.runtime, self.bindings, self.deadline, restored=restored)
        self.witness.recheck()
        witnesses = self.verify_owner(restored, source, recovered)
        self.witness.recheck()
        # Keep strict POSIX evidence for source and isolated restore. Only the
        # separately sealed assembly comparison uses FAT semantics.
        self.firmware = (self.snapshot.firmware_labels(self.bundle["plan"]["mappings"])
                         if self.snapshot is not None and not self.archive else frozenset())
        assembly_facts = recovered
        if self.firmware:
            expected_fat = self.projection(self.snapshot.projection(
                self.deadline, firmware=self.firmware))
            self.witness.recheck()
            assembly_facts = self.projection(self.snapshot.projection(
                self.deadline, restored={key: restored[key] for key in self.snapshot.rows},
                firmware=self.firmware))
            require(self.runtime.digest(assembly_facts) == self.runtime.digest(expected_fat))
            self.witness.recheck()
        self.pending = {"facts": recovered, "witnesses": witnesses, "paths": dict(restored),
                        "assembly_sha256": self.runtime.digest(assembly_facts)}
        return True

    def verify_assembled(self, directory, result, deadline):
        require(self.active is None and set(self.sealed) == GROUPS)
        require(result["request_id"] == self.review["request_id"])
        require(result["plan_sha256"] == self.review["assembly_plan_sha256"])
        direct = result.get("status") == "direct-candidate"
        if direct:
            # Root has already authenticated these exact mounted volumes and
            # the original assembly receipt under the same held custody.
            require(self.assembled and not self.direct_verified and
                    Path(result["direct_root"]) == Path(directory))
            require(self.bundle["selection"]["bindings"] and any(
                b["id"] == "worktrees" and b.get("git_layout", {}).get("transfer") == "direct-v1"
                for b in self.bundle["selection"]["bindings"]))
            volumes = {"root": Path(directory), "firmware": Path(result["firmware"])}
            require(volumes["root"] != volumes["firmware"] and all(
                path.is_absolute() and path.resolve(strict=True) == path for path in volumes.values()))
        else:
            require(not self.assembled and Path(directory) == self.base / "assembly")
            volumes = {name: Path(directory) / name for name in ("root", "firmware")}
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
            path = volumes[row["volume"]] / self.runtime.assembly._relative(row["destination"])
            require(path.resolve(strict=True) == path and (path.is_file() or path.is_dir()))
            parts = outputs.setdefault(member, {})
            require(part not in parts)
            parts[part] = path
        require(set(outputs) == set(self.members))
        self.runtime.supervisor.remaining(deadline)
        observed = self.projection(self.snapshot.projection(deadline, outputs={
                                       key: outputs[key] for key in self.snapshot.rows}, firmware=self.firmware)
                                   if self.snapshot is not None else
                                   self.admission.assembled_measurement(outputs, result, deadline))
        require(self.runtime.digest(observed) == self.sealed[self.name]["assembly_sha256"])
        if self.archive:
            self.snapshot.verify_import_disabled(volumes["root"])
            require(self.admission.verify_archive_installation(volumes["root"], deadline) == {
                "original_unit_configuration_preserved": True,
                "no_automatic_import_route": True})
        self.check()
        self.runtime.supervisor.remaining(deadline)
        require(self.sqlite == sqlite_payloads(self.runtime, self.bindings, deadline, outputs=outputs))
        self.check()
        if direct:
            self.direct_verified = True
        else:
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


def validate_profiles(bundle, *, runtime, profiles):
    """Validate supported variants before invoking any private site builder."""
    require(set(profiles) == GROUPS and bundle["review"]["box_id"] == "gway-001")
    inventory = bundle["inventory"]
    runtime.supervisor.contract.order_groups(inventory, bundle["dependencies"])
    groups = {row["id"]: tuple(row["members"]) for row in inventory["groups"]}
    graph = {row["id"]: tuple(row["requires"]) for row in bundle["dependencies"]["groups"]}
    resources = {row["id"]: (row["owner"], row["method"]) for row in inventory["resources"]}
    require(groups.keys() == graph.keys() == GROUPS)
    checked = {}
    for name, build in profiles.items():
        owner = build.owner_module
        if name == "charging-recovery" and groups[name] == ("csms",):
            # Explicit owner-supplied alternative, not removal of a logical
            # database from the legacy profile. Actual absence and consumer
            # scope are established in source, restore and target projections.
            require(callable(getattr(owner, "build_client_only_authorities", None)) and
                    callable(getattr(owner, "verify_client_only_roundtrip", None)))
            key, members, requires, validate = owner.build_client_only_authorities()
        else:
            key, members, requires, validate = build()
        # Box's independently reviewed native SQLite supplement belongs to
        # the same held Remote group. Preserve the upstream owner module's
        # exact pin and projection API; only the explicit native binding is
        # added, with its own approval and native snapshot verification.
        if name=="remote-continuation" and "remote-fault-history" in groups[name]:
            require("remote-fault-history" not in members)
            members={**members,"remote-fault-history":("gway-remote","sqlite")}
        # The forwarder database is separate from the ingestion cursors
        # checked by validate and verify_warehouse. Keep both checks intact.
        if name == "reports-replay" and groups[name] == ("reports-warehouse", "reports-auth"):
            require("reports-cursors" not in resources and
                    members.get("reports-cursors") == ("ocpp-reports", "owner-contract") and
                    groups["charging-recovery"] == ("csms",))
            members = {k: v for k, v in members.items() if k != "reports-cursors"}
        # Native sound/LCD snapshots have independent owner approval and
        # payload verification. Never let them enter the stable-file projection.
        if name == "system-rebuild":
            for resource, spec in SYSTEM_SQLITE.items():
                if resource in groups[name]:
                    require(resource not in members)
                    members = {**members, resource: spec}
            for binding in bundle["selection"]["bindings"]:
                if binding["id"] in members and binding["id"] in SYSTEM_SQLITE:
                    require(runtime.selected._native(binding) and
                            binding["method"] == "sqlite")
        require(key == name and tuple(members) == groups[name] and requires == graph[name])
        require(all(resources[k] == spec for k, spec in members.items()))
        for hook in HOOKS[name]:
            require(callable(getattr(owner, hook, None)))
        checked[name] = members, requires, validate, owner
    return checked


def build_authorities(bundle, *, runtime, profiles, site):
    """Construct callbacks without consulting a service, file, or database."""
    checked = validate_profiles(bundle, runtime=runtime, profiles=profiles)
    sealed = {}
    return {name: Group(runtime, bundle, name, profile,
                        site(copy.deepcopy(bundle), group=name), sealed).callbacks()
            for name, profile in checked.items()}
