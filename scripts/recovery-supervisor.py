"""Source-only recovery supervisor for a complete selected disposable inventory.

Compose existing captures/restores under owner-provided held contexts. This
does not grant a reservation, discover live state, activate services, or
publish a production generation. No command or callback is loaded from JSON.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import time
from types import MappingProxyType


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


contract = load("verify-recovery-contract")
tree = load("capture-stable-resource")
restore_tree = load("restore-worktree")
sqlite_capture = load("snapshot-sqlite")
sqlite_restore = load("restore-sqlite")
BUILTIN = {"stable-tree", "git-worktree", "sqlite"}
OWNER = {"postgres-logical", "sqlite-discovery", "owner-contract"}


class Deferred(ValueError):
    """Critical selected-scope evidence was unavailable; do not seal."""


class OwnerAdapter:
    """Explicit reviewed Python fixture adapter, not executable plan data.

    capture(new_path, remaining) creates private staged evidence.
    restore(captured_path, new_path, remaining) must independently exercise
    owner restore and create its private restored output. Both outputs are
    rehashed by the supervisor. The owner group invariant is still required.
    """
    def __init__(self, owner, method, capture, restore):
        if method not in OWNER or not callable(capture) or not callable(restore):
            raise ValueError("unsupported owner resource adapter")
        contract.inventory.identifier(owner)
        self.owner, self.method = owner, method
        self.capture, self.restore = capture, restore


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def private_directory(path):
    path = Path(path)
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("canonical private directory required")
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ValueError("private owner-controlled directory required")
    return path


def overlaps(a, b):
    return a == b or a in b.parents or b in a.parents


def child_directory(parent, name):
    path = parent / name
    path.mkdir(mode=0o700)
    tree.sync_dir(parent)
    return path


def write_receipt(parent, name, evidence):
    raw = canonical_json(evidence)
    fd = os.open(parent / (name + ".pending"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.link(parent / (name + ".pending"), parent / name, follow_symlinks=False)
    (parent / (name + ".pending")).unlink()
    tree.sync_dir(parent)
    return digest(raw)


def stage_seal(parent, name, data, seals):
    # Standalone stages still support offline consumption. Installed backups
    # pass the compact content seals directly to assembly within one process.
    if seals is None:
        return write_receipt(parent, name, data)
    raw = canonical_json(data)
    seals[parent / name] = raw
    return digest(raw)


def remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("fixture recovery deadline exceeded")
    return value


def recheck(proof):
    # A fixture owner context must expose its own fresh observation; a
    # one-time boolean or status response cannot act as a held witness.
    check = getattr(proof, "recheck", None)
    if not callable(check):
        raise Deferred("held owner witness unavailable")
    result = check()
    if result is False or result is None:
        raise Deferred("held owner witness rejected")


class GitStream:
    """Stream a reserved tree into a fresh private destination or measure only."""
    def __init__(self, target=None, *, inspect_git=False, owner=None, companion=None, review=None,
                 shared_hook_target=None):
        self.owner = owner or (os.geteuid(), os.getegid())
        self.companion = companion
        self.review = review
        if shared_hook_target is not None:
            hook = Path(shared_hook_target)
            if (not inspect_git or companion or not hook.is_absolute() or str(hook) != shared_hook_target
                    or ".." in hook.parts or hook.parts[-4:] != (".config", "git", "arthexis", "pre-push")):
                raise Deferred("invalid reviewed shared hook")
        self.shared_hook_target = shared_hook_target
        self.shared_hook_seen = False
        self.exceptions = []
        self.exception_scope = []
        self.markers = set()
        self.target = target
        self.inspect_git = inspect_git
        self.full = hashlib.sha256()
        self.portable = hashlib.sha256()
        self.links = {}
        self.metadata = []
        self.bytes = 0
        self.count = 0
        self.metadata_bytes = 0

    def detached(self, name, links):
        return (self.review is not None and links > 1
                and name.startswith((".git/objects/", ".venv/")))

    def verify_review(self):
        if self.shared_hook_target is not None and not self.shared_hook_seen:
            raise Deferred("reviewed shared pre-push hook is missing")
        # Legacy exception grants are opaque, exact authorizations to
        # preserve root ownership or detach a hardlink. Never infer broader
        # authority from a mismatch. Structural grants bind those same
        # exceptions independently of the ordinary portable content seal.
        if self.review is not None and self.review not in (
                digest(canonical_json(["git-exception-scope-v1", sorted(self.exception_scope)])),
                digest(canonical_json(sorted(self.exceptions)))):
            raise Deferred("Git exception evidence changed")

    def writer(self, name, info):
        if self.target is None:
            return None
        if (info.st_nlink > 1 and not self.detached(name, info.st_nlink)
                and (info.st_dev, info.st_ino) in self.links):
            return None
        return os.fdopen(os.open(self.target / name, os.O_WRONLY | os.O_CREAT |
                                 os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")

    def add(self, row):
        self.bytes += row.get("bytes", 0)
        self.count += 1
        name, kind = row["path"], row["kind"]
        if self.target is not None or self.inspect_git:
            pair = row["uid"], row["gid"]
            special = pair != self.owner
            detach = kind == "file" and self.detached(name, row["links"])
            if special or detach:
                if (self.review is None or self.companion or not self.inspect_git
                        or len(self.exceptions) >= 50000 or row["xattrs"]
                        or (special and (pair != (0, 0) or kind not in ("directory", "file")
                                        or row["mode"] & 0o022 or name == "."))):
                    raise Deferred("unsupported Git ownership or mode")
                evidence = [name, kind, *pair, row["mode"], row.get("sha256"),
                            row["links"] if kind == "file" else None]
                self.exceptions.append(digest(canonical_json(evidence)))
                scope = [name, kind, *pair, row["mode"], evidence[-1]]
                self.exception_scope.append(digest(canonical_json(scope)))
                if detach:
                    # Retain the original in the source receipt. Project a new inode.
                    row = dict(row, original_links=row["links"], links=1)
            if row["mode"] > 0o777:
                raise Deferred("unsupported Git ownership or mode")
            restore_tree.validate_attributes(row["xattrs"], kind)
        if kind == "symlink" and (row["links"] != 1 or row["mode"] != 0o777):
            raise Deferred("unsupported Git symlink")
        if kind == "file" and row["links"] > 1:
            key = row["source_device"], row["source_inode"]
            if len(self.links) >= 10000 and key not in self.links:
                raise Deferred("Git hardlink group limit")
            group = self.links.setdefault(key, [name, row["links"], 0, row["sha256"]])
            if group[1] != row["links"] or group[3] != row["sha256"]:
                raise Deferred("Git hardlink changed")
            if group[2]:
                row["link_to"] = group[0]
            group[2] += 1
        self.full.update(canonical_json(row))
        if self.target is not None or self.inspect_git:
            self.portable.update(canonical_json(restore_tree.project([row])[0]))
        if self.companion:
            self.inspect_companion(name, kind)
        elif self.inspect_git:
            if name == ".git/hooks/pre-push" and self.shared_hook_target is not None:
                if (kind != "symlink" or row.get("target") != self.shared_hook_target
                        or (row["uid"], row["gid"]) != self.owner or self.shared_hook_seen):
                    raise Deferred("reviewed shared pre-push hook differs")
                self.shared_hook_seen = True
            elif name.endswith("/.git") or (name.startswith(".git/") and
                    (kind == "symlink" or name.endswith((".promisor", ".lock")))):
                raise Deferred("unsupported Git metadata")
            if (name in {".git", ".git/HEAD", ".git/commondir", ".git/modules",
                         ".git/objects", ".git/objects/info/alternates",
                         ".git/objects/info/http-alternates", ".git/shallow", ".git/worktrees"}
                    or name.startswith(".git/worktrees/") and name.count("/") <= 3):
                self.metadata_bytes += len(canonical_json(row))
                if self.metadata_bytes > tree.MAX_METADATA:
                    raise Deferred("Git administration metadata limit")
                self.metadata.append(row)
        if self.target is not None:
            path = self.target / name
            if kind == "directory":
                if name != ".":
                    path.mkdir(mode=0o700)
                return
            if kind == "symlink":
                path.symlink_to(row["target"])
            elif "link_to" in row:
                os.link(self.target / row["link_to"], path, follow_symlinks=False)
            self.metadata_for(path, row)

    def finish_directory(self, row):
        if self.target is not None:
            self.metadata_for(self.target / row["path"], row)

    def metadata_for(self, path, row):
        # Only newly created inodes under a private stage. Never follow links.
        pair = row["uid"], row["gid"]
        if pair != (os.geteuid(), os.getegid()) and "link_to" not in row:
            os.chown(path, *pair, follow_symlinks=False)
        restore_tree.apply_metadata(path, row)

    def inspect_companion(self, name, kind):
        if name == ".":
            return
        parts = name.split("/")
        if self.companion == "git-bundles":
            if kind != "file" or not name.endswith(".bundle"):
                raise Deferred("unexpected bundle entry")
            self.markers.add("bundle")
            return
        if self.companion == "git-container":
            if len(parts) == 1:
                if self.markers or kind != "directory" or name == ".git":
                    raise Deferred("expected a single contained checkout")
                self.markers.add("checkout")
                return
            if parts[1] != ".git":
                if ".git" in parts:
                    raise Deferred("nested Git metadata")
                return
            if len(parts) == 2 and kind != "directory":
                raise Deferred("linked companion checkout")
            parts = parts[2:]
        elif self.companion != "git-bare":
            raise Deferred("unknown Git companion")
        key = "/".join(parts)
        if (kind == "symlink" or ".git" in parts or key.endswith((".lock", ".promisor"))
                or key in {"commondir", "worktrees", "modules", "objects/info/alternates",
                           "objects/info/http-alternates"}):
            raise Deferred("external or unsafe companion metadata")
        if (key, kind) in {("HEAD", "file"), ("objects", "directory")}:
            self.markers.add(key)


def git_parent(parent):
    # Only the writer may use its descriptor-anchored private scratch path.
    if (parent.name == ".gway-direct-incomplete" and parent.parent.name.isdecimal()
            and parent.parent.parent == Path("/proc/self/fd")):
        actual = private_directory(parent.resolve(strict=True))
        if not actual.samefile(parent):
            raise Deferred("direct destination binding changed")
        return actual
    return private_directory(parent)


def git_stream(source, deadline, *, target=None, delegated=(), inspect_git=False, owner=None, companion=None,
               review=None, exclusions=(), shared_hook_target=None):
    remaining(deadline)
    if source.resolve(strict=True) != source:
        raise Deferred("noncanonical Git source")
    if target is not None:
        git_parent(target.parent)
        if overlaps(source, target):
            raise Deferred("Git staging overlaps source")
        target.mkdir(mode=0o700)
    stream = GitStream(target, inspect_git=inspect_git, owner=owner, companion=companion, review=review,
                       shared_hook_target=shared_hook_target)
    tree.scan(source, payloads=None, deadline=deadline, max_entries=1_000_000,
              max_bytes=tree.MAX_BYTES, delegated=delegated, sink=stream, exclusions=exclusions)
    stream.verify_review()
    if companion:
        required = {"bundle"} if companion == "git-bundles" else {"HEAD", "objects"}
        if not required <= stream.markers:
            raise Deferred("incomplete Git companion")
    if any(count != expected for _, expected, count, _ in stream.links.values()):
        raise Deferred("external Git hardlink")
    if target is not None:
        tree.sync_dir(target.parent)
    return stream


def artifact(path, deadline, *, grouped=False):
    """Hash actual private staging contents (not a caller's success flag)."""
    if grouped:
        stream = git_stream(private_directory(path), deadline)
        return {"kind": "git-set", "sha256": stream.full.hexdigest()}
    remaining(deadline)
    st = path.lstat()
    if stat.S_ISDIR(st.st_mode):
        rows = tree.scan(path, payloads=None, deadline=deadline,
                         max_entries=tree.MAX_ENTRIES, max_bytes=tree.MAX_BYTES)
        return {"kind": "tree", "sha256": digest(canonical_json(rows))}
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        raise ValueError("invalid staged resource artifact")
    fd = os.open(path, tree.FILE)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        tree.unchanged(st, before)
        h = hashlib.sha256()
        count = 0
        while True:
            remaining(deadline)
            block = stream.read(tree.CHUNK)
            if not block:
                break
            count += len(block)
            if count > tree.MAX_BYTES or count > before.st_size:
                raise ValueError("staged artifact bound exceeded")
            h.update(block)
        tree.unchanged(before, os.fstat(stream.fileno()))
    tree.unchanged(before, path.lstat())
    if count != before.st_size or count == 0:
        raise ValueError("missing or changed staged artifact")
    return {"kind": "file", "sha256": h.hexdigest(), "bytes": count,
            "identity_sha256": digest(canonical_json(tree.stamp(before)))}


def native_roundtrip(method, source, captured, restored, deadline, *, delegated=(), exclusions=()):
    if method == "sqlite":
        receipt = sqlite_capture.snapshot(source, captured, timeout=min(remaining(deadline), 30))
        checked = sqlite_restore.restore(captured, restored, receipt["sha256"],
                                         timeout=min(remaining(deadline), 30))
        if (receipt["status"] != "sqlite-snapshot-verified"
                or checked.get("restore_tested") is not True
                or checked["sha256"] != receipt["sha256"]):
            raise Deferred("SQLite restore evidence unavailable")
    else:
        kind = "worktree" if method == "git-worktree" else "tree"
        receipt = tree.capture(source, captured, kind=kind, delegated=delegated, exclusions=exclusions, timeout=min(remaining(deadline), 120))
        if receipt.get("resource_stability_verified") is not True:
            raise Deferred("stable capture unavailable")
        captured_root = captured / "capture"
        if kind == "worktree":
            checked = restore_tree.restore(captured_root, restored, receipt["receipt_sha256"],
                                            expected_workspace=str(source))
        else:
            checked = restore_tree.restore_tree(captured_root, restored, receipt["receipt_sha256"],
                                                 expected_source=str(source))
        if checked.get("resource_metadata_verified") is not True:
            raise Deferred("stable resource restore evidence unavailable")
    remaining(deadline)


def stage_fixture_generation(destination, *, source_root, inventory, dependencies,
                             sources, owner_adapters, scopes, verifiers, timeout=300):
    """Capture and restore every selected group in declared dependency order.

    Inventory/graph are existing v1 contracts. Built-in paths must be within
    one trusted private staged source root, with no overlapping selection.
    Missing owner adapter, boundary, or coupled invariant fails before
    destination creation. Owner-specific adapters are explicitly passed in
    Python by the fixture owner, never discovered or executed from JSON.
    Each scope factory receives the private group directory and exact attempt
    digest; optional quiescence must reconcile before scope exit.
    """
    if type(timeout) not in (int, float) or not 0 < timeout <= 600:
        raise ValueError("invalid fixture timeout")
    # Freeze validated data and bindings before any callback.
    inventory = json.loads(canonical_json(inventory))
    dependencies = json.loads(canonical_json(dependencies))
    order = contract.order_groups(inventory, dependencies)
    resources = {row["id"]: row for row in inventory["resources"]}
    groups = {row["id"]: tuple(row["members"]) for row in inventory["groups"]}
    requires = {row["id"]: tuple(row["requires"]) for row in dependencies["groups"]}
    if not (inventory["box_id"] == "gway-fixture" or inventory["box_id"].startswith("gway-fixture-")):
        raise ValueError("only disposable fixture identities supported")
    sources, owner_adapters, scopes, verifiers = (dict(x) for x in
                                                  (sources, owner_adapters, scopes, verifiers))
    native_ids = {name for name, row in resources.items() if row["method"] in BUILTIN}
    if set(sources) != native_ids or set(owner_adapters) != set(resources) - native_ids:
        raise Deferred("selected resource adapter coverage incomplete")
    if set(scopes) != set(groups) or set(verifiers) != set(groups) or not all(
            callable(fn) for fn in (*scopes.values(), *verifiers.values())):
        raise Deferred("selected group owner evidence incomplete")
    source_root = private_directory(source_root)
    destination = Path(destination)
    parent = private_directory(destination.parent)
    if not destination.is_absolute() or overlaps(source_root, destination):
        raise ValueError("separate source and staging required")
    resolved = {}
    for name, value in sources.items():
        path = Path(value)
        if (not path.is_absolute() or path.resolve(strict=True) != path
                or source_root not in path.parents or any(overlaps(path, other) for other in resolved.values())):
            raise ValueError("noncanonical or overlapping native resource")
        st = path.lstat()
        method = resources[name]["method"]
        if ((method == "sqlite" and not stat.S_ISREG(st.st_mode))
                or (method != "sqlite" and not stat.S_ISDIR(st.st_mode))):
            raise ValueError("native resource method/path mismatch")
        resolved[name] = path
    for name, adapter in owner_adapters.items():
        row = resources[name]
        if not isinstance(adapter, OwnerAdapter) or (adapter.owner, adapter.method) != (row["owner"], row["method"]):
            raise Deferred("exact owner adapter missing")
    deadline = time.monotonic() + timeout
    attempt = {"schema_version": 1, "scope": "disposable-recovery-supervisor",
               "box_id": inventory["box_id"], "inventory_sha256": digest(canonical_json(inventory)),
               "dependencies_sha256": digest(canonical_json(dependencies)), "order": order,
               "production_last_good": False, "backup_admitted": False}

    def capture(name, captured, restored, bound, proof):
        if name in resolved:
            native_roundtrip(resources[name]["method"], resolved[name], captured, restored, bound)
        else:
            adapter = owner_adapters[name]
            adapter.capture(captured, remaining(bound))
            recheck(proof)
            adapter.restore(captured, restored, remaining(bound))

    return _stage_graph(destination, parent=parent, order=order, resources=resources,
                        groups=groups, requires=requires, scopes=scopes, verifiers=verifiers,
                        capture=capture, deadline=deadline, attempt=attempt,
                        group_scope="disposable-recovery-group",
                        invariant_flag="fixture_restore_invariant_verified",
                        final_flags={"fixture_selected_graph_verified": True,
                                     "production_inventory_complete": False,
                                     "restore_verified": False, "install_authorized": False,
                                     "boot_tested": False}, external_check=lambda: None)


def _stage_graph(destination, *, parent, order, resources, groups, requires, scopes,
                 verifiers, capture, deadline, attempt, group_scope, invariant_flag,
                 final_flags, external_check, git_set=False, seals=None):
    """Shared verified staging engine; callers must validate exact bindings first.

    It never establishes or publishes a bootable last-good generation.
    """
    remaining(deadline)
    external_check()
    destination.mkdir(mode=0o700)
    tree.sync_dir(parent)
    attempt_digest = write_receipt(destination, "attempt.json", attempt)
    records, outputs, all_artifacts, group_files = {}, {}, {}, {}
    for group in order:
        remaining(deadline)
        external_check()
        group_dir = child_directory(destination, group)
        started = time.time_ns()
        current, current_artifacts, group_restored = {}, {}, {}
        with scopes[group](group_dir, attempt_digest) as proof:
            recheck(proof)
            for name in groups[group]:
                remaining(deadline)
                recheck(proof)
                external_check()
                row = resources[name]
                resource_dir = child_directory(group_dir, name)
                captured, restored = resource_dir / "captured", resource_dir / "restored"
                capture(name, captured, restored, deadline, proof)
                recheck(proof)
                external_check()
                grouped = git_set and name == "worktrees"
                cap = artifact(captured, deadline, grouped=grouped)
                out = artifact(restored, deadline, grouped=grouped)
                current[name] = {"owner": row["owner"], "method": row["method"],
                                 "capture": cap, "restored": out}
                current_artifacts.update({captured: cap, restored: out})
                group_restored[name] = restored
            # A group's owner invariant sees the complete restored group
            # and just its declared restored prerequisites. It is required
            # even for singleton groups; digest equivalence is not replay.
            prior = MappingProxyType({key: MappingProxyType(outputs[key]) for key in requires[group]})
            if verifiers[group](MappingProxyType(group_restored), prior) is not True:
                raise Deferred("owner coupled restore invariant unavailable")
            recheck(proof)
            for path, expected in current_artifacts.items():
                if artifact(path, deadline, grouped=expected["kind"] == "git-set") != expected:
                    raise Deferred("resource changed after owner verification")
            recheck(proof)
        external_check()
        # Exiting the scope must succeed (including any fixture quiescence
        # reconciliation) before recording a completed group. Rehash after
        # exit, then seal only staged evidence, never an authority token.
        for path, expected in current_artifacts.items():
            if artifact(path, deadline, grouped=expected["kind"] == "git-set") != expected:
                raise Deferred("resource changed after owner scope exit")
        # A quiescence context may leave its durable journal in this exact
        # group directory. Bind successful reconciliation (not a live token)
        # to the group receipt; pending/foreign state must prevent sealing.
        journal = group_dir / "quiescence.json"
        journal_digest = None
        if os.path.lexists(journal):
            raw = contract.bundle.read_regular(group_dir, journal.name, 65536)
            state = json.loads(raw, object_pairs_hook=contract.inventory.unique_pairs)
            if state.get("attempt_sha256") != attempt_digest or state.get("status") != "reconciled":
                raise Deferred("quiescence reconciliation evidence unavailable")
            journal_digest = digest(raw)
            group_files[journal] = journal_digest
        evidence = {"schema_version": 1, "scope": group_scope,
                    "attempt_sha256": attempt_digest, "group": group, "started_ns": started,
                    "verified_ns": time.time_ns(), "members": current,
                    "requires": {key: records[key] for key in requires[group]},
                    invariant_flag: True, "quiescence_journal_sha256": journal_digest,
                    "production_last_good": False,
                    "backup_admitted": False}
        receipt_path = group_dir / "receipt.json"
        records[group] = stage_seal(group_dir, "receipt.json", evidence, seals)
        if seals is None:
            group_files[receipt_path] = records[group]
        outputs[group] = group_restored
        all_artifacts.update(current_artifacts)
    # Later groups must not mutate already accepted dependencies or staged
    # inputs; the overall seal binds the exact graph, receipts and outputs.
    external_check()
    for path, expected in all_artifacts.items():
        if artifact(path, deadline, grouped=expected["kind"] == "git-set") != expected:
            raise Deferred("accepted group resource changed")
    for path, expected in group_files.items():
        if digest(contract.bundle.read_regular(path.parent, path.name, contract.inventory.LIMIT)) != expected:
            raise Deferred("accepted group receipt changed")
    if digest(contract.bundle.read_regular(destination, "attempt.json", contract.inventory.LIMIT)) != attempt_digest:
        raise Deferred("attempt receipt changed")
    remaining(deadline)
    external_check()
    final = {**attempt, "attempt_sha256": attempt_digest, "groups": records, **final_flags}
    return {**final, "receipt_sha256": stage_seal(destination, "receipt.json", final, seals)}
