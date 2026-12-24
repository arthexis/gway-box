"""Execute an exact owner-reviewed selected capture into private staging.

This is the logical data-stage executor, not a block-device writer or CLI.
Requires independently authenticated private review pins and trusted, held
owner admission/restore adapters supplied by code, never by plan JSON.
Nothing here establishes whole-box or media admission, mounts/formats media,
stops services, publishes last-good, or enables a timer.
"""
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import time
from types import MappingProxyType


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


supervisor = load("recovery-supervisor")
selection_module = load("recovery-selection")
schedule = load("recovery-schedule")
inv = supervisor.contract.inventory
SHA = re.compile(r"[0-9a-f]{64}\Z")
REQUEST = re.compile(r"[0-9a-f]{32}\Z")
REQUIRED_HELD_CHECKS = frozenset({
    "remote_agentops_scope_held", "operator_deploy_lock_held", "root_package_lock_held",
    "installed_identity_verified", "owner_coverage_verified", "customer_impact_clear",
    "resource_pressure_clear", "private_staging_storage_verified",
})


class Deferred(supervisor.Deferred):
    pass


class SelectedOwnerAdapter:
    """Trusted source-owned capture/restore implementation, not plan executable data.

    Exact owner/method and binding digest are mandatory. The implementation
    receives the private binding, held group proof and remaining bound. It
    must independently capture and restore all required selected resources
    (including owner-specific coupled/credential constraints) in the new
    output paths. It is not sufficient to merely copy a live database.
    """
    def __init__(self, owner, method, binding_sha256, execute):
        inv.identifier(owner)
        if method not in inv.METHODS or not isinstance(binding_sha256, str) or not SHA.fullmatch(binding_sha256):
            raise ValueError("invalid owner adapter binding")
        if not callable(execute):
            raise ValueError("trusted owner capture adapter required")
        self.owner, self.method = owner, method
        self.binding_sha256, self.execute = binding_sha256, execute


def _freeze(value):
    return json.loads(supervisor.canonical_json(value))


def _digest(value):
    return supervisor.digest(supervisor.canonical_json(value))


def _sha(value):
    if type(value) is not str or not SHA.fullmatch(value):
        raise ValueError("exact SHA-256 pin required")
    return value


def _review(inventory, dependencies, selection, approval, approved_sha256):
    """Check structure and exact pins; authenticity comes from the caller."""
    selection_module.validate(inventory, dependencies, selection)
    inv.fields(approval, ("schema_version", "box_id", "selection_sha256",
                          "inventory_review_sha256", "resources", "groups"))
    if (type(approval["schema_version"]) is not int or approval["schema_version"] != 1
            or approval["box_id"] != inventory["box_id"]
            or approval["selection_sha256"] != _digest(selection)
            or _digest(approval) != _sha(approved_sha256)):
        raise Deferred("private review binding unavailable")
    _sha(approval["inventory_review_sha256"])
    bindings = {row["id"]: row for row in selection["bindings"]}
    resources = {}
    for row in inv.sequence(approval["resources"]):
        inv.fields(row, ("id", "binding_sha256", "owner_evidence_sha256"))
        name = inv.identifier(row["id"])
        if (name not in bindings or name in resources
                or row["binding_sha256"] != _digest(bindings[name])):
            raise Deferred("private resource review mismatch")
        _sha(row["owner_evidence_sha256"])
        resources[name] = row
    if resources.keys() != bindings.keys():
        raise Deferred("private resource review incomplete")
    groups = {}
    expected_groups = {row["id"] for row in inventory["groups"]}
    for row in inv.sequence(approval["groups"]):
        inv.fields(row, ("id", "owner_restore_evidence_sha256"))
        name = inv.identifier(row["id"])
        if name not in expected_groups or name in groups:
            raise Deferred("private group review mismatch")
        _sha(row["owner_restore_evidence_sha256"])
        groups[name] = row
    if groups.keys() != expected_groups:
        raise Deferred("private group review incomplete")
    # Public historical paths/roots and unresolved selectors are never
    # promoted by a hash alone. Require exact owner-pinned candidates plus
    # independently authenticated private review of all listed obligations.
    for row in bindings.values():
        if (row["basis"]["kind"] != "owner-source" or not row["selectors"]
                or any(x["kind"] in {"repository-parent", "discovery-root"} for x in row["selectors"])):
            raise Deferred("exact owner-selected resource paths unavailable")
    if "kindle-state" in bindings and "worktrees" in bindings:
        for item in bindings["worktrees"]["selectors"]:
            if (Path(item["path"]).name == "kindle-postbox"
                    and not selection_module.kindle_delegation(bindings, item["path"])):
                raise Deferred("paired Kindle data ownership required")
    return bindings


def _native(binding):
    method = binding["method"]
    kinds = {row["kind"] for row in binding["selectors"]}
    return ((method == "sqlite" and kinds == {"sqlite"})
            or (method == "git-worktree" and "git-worktree" in kinds and
                (kinds == {"git-worktree"} or ("git_layout" in binding and
                 kinds <= selection_module.COMPANIONS | {"git-worktree"})))
            or (method == "stable-tree" and kinds == {"directory"}))


def _path_identity(selector, destination):
    # A selected path must be exact and separate from the new stage. Capture
    # source inodes are rechecked independently of mtime: compatible native
    # SQLite writers may keep committing during a snapshot.
    path = Path(selector["path"])
    if (path.resolve(strict=True) != path or supervisor.overlaps(path, destination)):
        raise Deferred("selected source or staging path is unsafe")
    info = path.lstat()
    regular = selector["kind"] in {"sqlite", "file", "git-note"}
    if (not stat.S_ISREG(info.st_mode) if regular else not stat.S_ISDIR(info.st_mode)):
        raise Deferred("selected source type changed")
    if regular and info.st_nlink != 1:
        raise Deferred("selected regular source has unexpected hardlinks")
    return (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_uid, info.st_gid)


def git_owner(bindings, selected_user):
    """Tie the reviewed numeric pair to the independently selected local account."""
    import pwd
    pair = bindings.get("worktrees", {}).get("git_layout", {}).get("owner")
    if pair is None:
        return None
    account = pwd.getpwnam(selected_user)
    if pair != [account.pw_uid, account.pw_gid] or os.geteuid() not in (0, account.pw_uid):
        raise Deferred("selected Git account differs")
    return tuple(pair)


def git_destinations(bindings, mappings):
    """Absolute gitfiles remain valid only at their reviewed destinations."""
    work = bindings.get("worktrees", {})
    if "git_layout" not in work:
        return
    expected = {s["id"]: str(Path(s["path"]).relative_to("/")) for s in work["selectors"]}
    for row in mappings:
        if row["resource"] == "worktrees":
            if (row["volume"] != "root" or row["source"] not in expected
                    or row["destination"] != expected.pop(row["source"])):
                raise Deferred("Git mapping must preserve each original location")
    if expected:
        raise Deferred("Git mapping incomplete")


def _missing_gitfile(path):
    """Check absence of an explicitly pinned marker without following symlinks."""
    fd = os.open("/", supervisor.tree.DIR)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, supervisor.tree.DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        os.stat(".git", dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return True
    finally:
        os.close(fd)
    return False


def _git_metadata(root, rows, deadline):
    """Parse bounded bytes in the private restore. Never dereference Git pointers."""
    index = {r["path"]: r for r in rows}
    def require(ok):
        if not ok:
            raise Deferred("Git metadata incomplete or unsafe")

    def lines(name, limit=4096):
        supervisor.remaining(deadline)
        row = index.get(name)
        require(row and row["kind"] == "file" and 0 < row["bytes"] <= limit)
        raw = supervisor.restore_tree.bundle.read_regular(root, name, limit)
        require(hashlib.sha256(raw).hexdigest() == row["sha256"] and b"\0" not in raw)
        return raw.decode("utf-8").splitlines()

    def one(name):
        values = lines(name)
        require(len(values) == 1 and values[0])
        return values[0]

    def absolute(value):
        path = Path(value)
        require(path.is_absolute() and str(path) == value and ".." not in path.parts
                and not value.startswith("//"))
        return path

    for path, row in index.items():
        require(not path.endswith("/.git"))
        if path.startswith(".git/"):
            require(row["kind"] != "symlink" and not path.endswith((".lock", ".promisor")))
    marker = index.get(".git", {}).get("kind")
    if marker == "file":
        line = one(".git")
        require(line.startswith("gitdir: "))
        return absolute(line[8:]), {}, set()
    require(marker == "directory")
    require(not {".git/commondir", ".git/objects/info/http-alternates",
                 ".git/modules"} & index.keys())
    require(index.get(".git/HEAD", {}).get("kind") == "file")
    require(index.get(".git/objects", {}).get("kind") == "directory")
    if ".git/shallow" in index:
        for oid in lines(".git/shallow", 1024 * 1024):
            require(re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", oid))
    alternates = ".git/objects/info/alternates"
    objects = {absolute(s) for s in lines(alternates)} if alternates in index else set()
    registrations = {}
    if ".git/worktrees" in index:
        require(index[".git/worktrees"]["kind"] == "directory")
    for name in index:
        if not name.startswith(".git/worktrees/") or name.count("/") != 2:
            continue
        require(index[name]["kind"] == "directory" and one(name + "/commondir") == "../..")
        require(index.get(name + "/HEAD", {}).get("kind") == "file")
        target = absolute(one(name + "/gitdir"))
        require(target.name == ".git")
        registrations[name] = target
    return None, registrations, objects


def _git_closure(nodes, inactive, deadline):
    """Match reciprocal links and reject unselected or cyclic object stores."""
    pointers, registrations, stores = {}, {}, {}
    pending = set(inactive)
    for path, (pointer, links, alternates) in nodes.items():
        supervisor.remaining(deadline)
        if pointer is not None:
            pointers[path / ".git"] = pointer
            continue
        stores[path / ".git/objects"] = alternates
        for name, target in links.items():
            admin = path / name
            pin = _digest([str(admin), str(target)])
            if pin in pending:
                if target.parent in nodes or not _missing_gitfile(target):
                    raise Deferred("inactive Git marker is present")
                pending.remove(pin)
            elif target in registrations:
                raise Deferred("duplicate Git registration")
            else:
                registrations[target] = admin
    if pending or registrations != pointers:
        raise Deferred("Git worktree selection is not closed")
    resolved = set()
    while stores:
        supervisor.remaining(deadline)
        ready = {path for path, deps in stores.items() if deps <= resolved}
        if not ready:
            raise Deferred("external or cyclic Git object dependency")
        resolved.update(ready)
        for path in ready:
            del stores[path]


def git_member(item, path, deadline, owner, *, target=None, delegated=(), review=None):
    kind = item["kind"]
    if kind != "git-note":
        return supervisor.git_stream(path, deadline, target=target, delegated=delegated,
            inspect_git=True, owner=owner, review=review, companion=None if kind == "git-worktree" else kind)
    supervisor.remaining(deadline)
    if path.resolve(strict=True) != path:
        raise Deferred("noncanonical companion file")
    stream = supervisor.GitStream(None, inspect_git=True, owner=owner)
    tree = supervisor.tree
    with os.fdopen(os.open(path, tree.FILE), "rb") as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > tree.CHUNK:
            raise Deferred("unsupported companion file")
        data = src.read(tree.CHUNK + 1)
        attrs = tree.attributes(src.fileno())
        tree.unchanged(st, os.fstat(src.fileno()))
        tree.unchanged(st, path.lstat())
    if len(data) != st.st_size:
        raise Deferred("changed companion file")
    row = dict(path=".", kind="file", mode=stat.S_IMODE(st.st_mode), uid=st.st_uid,
               gid=st.st_gid, links=1, bytes=len(data), sha256=hashlib.sha256(data).hexdigest(),
               mtime_ns=st.st_mtime_ns, ctime_ns=st.st_ctime_ns, xattrs=attrs,
               source_inode=st.st_ino, source_device=st.st_dev)
    stream.add(row)
    if target is not None:
        supervisor.private_directory(target.parent)
        with target.open("xb") as dst:
            dst.write(data)
        stream.metadata_for(target, row)
        tree.sync_dir(target.parent)
    return stream


def git_roundtrip(bindings, captured, restored, deadline, check, *, owner=None):
    """One held owner scope across all selected worktrees and their shared stores."""
    work = bindings["worktrees"]
    nodes = {}
    receipts = {}
    reviews = work["git_layout"].get("exceptions", {})
    for item in work["selectors"]:
        check()
        path, label = Path(item["path"]), item["id"]
        delegated = selection_module.kindle_delegation(bindings, path)
        review = reviews.get(label, {})
        first = git_member(item, path, deadline, owner, target=captured / label,
                           delegated=delegated, review=review.get("source"))
        check()
        second = git_member(item, captured / label, deadline, owner, target=restored / label,
                            review=review.get("restored"))
        check()
        final = git_member(item, restored / label, deadline, owner, review=review.get("restored"))
        if not (first.portable.digest() == second.portable.digest() == final.portable.digest()):
            raise Deferred("Git restore projection mismatch")
        if item["kind"] == "git-worktree":
            nodes[path] = _git_metadata(restored / label, final.metadata, deadline)
        receipts[label] = first.full.digest()
    # Re-scan the set after the last copy to detect changes to earlier members.
    for item in work["selectors"]:
        check()
        path, label = Path(item["path"]), item["id"]
        current = git_member(item, path, deadline, owner, review=reviews.get(label, {}).get("source"),
            delegated=selection_module.kindle_delegation(bindings, path))
        if current.full.digest() != receipts[label]:
            raise Deferred("Git set changed during capture")
    _git_closure(nodes, work["git_layout"]["inactive"], deadline)
    check()


def _policy_paths(policy, bindings):
    # The native stage is a complete-resource capture, not a filtered copy.
    # Refuse any possibly intersecting excluded subtree (including wildcard
    # patterns) rather than silently importing an excluded descendant.
    includes = [selection_module.absolute_selector(x) for x in policy["content"]["include"]]
    exclusions = []
    for pattern in policy["content"]["exclude"]:
        prefix = re.split(r"[?*\[]", pattern, maxsplit=1)[0]
        if prefix != pattern and not prefix.endswith("/"):
            prefix = prefix.rsplit("/", 1)[0]
        if not prefix.startswith("/") or ".." in Path(prefix).parts:
            raise Deferred("unsupported exclusion scope")
        exclusions.append(Path(prefix or "/"))
    for binding in bindings.values():
        for row in binding["selectors"]:
            path = Path(row["path"])
            if not any(path == root or root in path.parents for root in includes):
                raise Deferred("selected path not included by approved policy")
            if any(supervisor.overlaps(path, root) for root in exclusions):
                raise Deferred("selected path intersects excluded policy scope")


def _verify_stage_after_exit(destination, staged, identity, deadline):
    info = supervisor.private_directory(destination).lstat()
    if (info.st_dev, info.st_ino) != identity:
        raise Deferred("selected staging directory changed")
    read = supervisor.contract.bundle.read_regular
    if supervisor.digest(read(destination, "receipt.json", inv.LIMIT)) != staged["receipt_sha256"]:
        raise Deferred("selected stage receipt changed")
    if supervisor.digest(read(destination, "attempt.json", inv.LIMIT)) != staged["attempt_sha256"]:
        raise Deferred("selected attempt receipt changed")
    for group, expected in staged["groups"].items():
        group_dir = supervisor.private_directory(destination / group)
        raw = read(group_dir, "receipt.json", inv.LIMIT)
        if supervisor.digest(raw) != expected:
            raise Deferred("selected group receipt changed")
        receipt = json.loads(raw, object_pairs_hook=inv.unique_pairs)
        journal = receipt["quiescence_journal_sha256"]
        if journal is not None:
            if supervisor.digest(read(group_dir, "quiescence.json", inv.LIMIT)) != journal:
                raise Deferred("selected reconciliation journal changed")
        elif os.path.lexists(group_dir / "quiescence.json"):
            raise Deferred("unexpected selected reconciliation journal")
        for resource, evidence in receipt["members"].items():
            folder = supervisor.private_directory(group_dir / resource)
            grouped = resource == "worktrees" and evidence["capture"]["kind"] == "git-set"
            if (supervisor.artifact(folder / "captured", deadline, grouped=grouped) != evidence["capture"]
                    or supervisor.artifact(folder / "restored", deadline, grouped=grouped) != evidence["restored"]):
                raise Deferred("selected resource changed after outer scope exit")


def _space(parent, minimum):
    available = os.statvfs(parent)
    if available.f_bavail * available.f_frsize < minimum:
        raise Deferred("private staging capacity insufficient")


def stage_attempt(inventory,dependencies,pins):
    """Canonical selected attempt identity shared by capture and recovery."""
    return {"schema_version":1,"scope":"selected-resource-stage",
            "box_id":inventory["box_id"],**pins,
            "inventory_sha256":_digest(inventory),"dependencies_sha256":_digest(dependencies),
            "order":supervisor.contract.order_groups(inventory,dependencies),
            "production_last_good":False,"backup_admitted":False}


def execute_selected_stage(destination, *, policy_raw, policy_sha256, inventory, dependencies,
                           selection, approval, approved_sha256, request_id, estimated_seconds,
                           minimum_free_bytes, admission, scopes, verifiers, owner_adapters, selected_user=None,
                           progress=None):
    """Run all selected resources/groups with real captures and restore checks.

    This trusted Python API never constructs authority from a file or CLI
    flag. A production caller must authenticate approval and provide the
    complete held authority; the partial Remote/AgentOps adapter alone is
    intentionally insufficient. Native methods use existing real snapshot and
    stable capture/restore primitives. Every other required method needs
    an explicitly bound trusted owner implementation; absence defers before
    creating the destination. No media or last-good promotion is performed.
    """
    if (type(request_id) is not str or not REQUEST.fullmatch(request_id)
            or type(estimated_seconds) is not int or not 0 < estimated_seconds <= 86400
            or type(minimum_free_bytes) is not int or minimum_free_bytes <= 0
            or type(policy_raw) is not bytes or len(policy_raw) > inv.LIMIT
            or hashlib.sha256(policy_raw).hexdigest() != _sha(policy_sha256)
            or not callable(admission)):
        raise ValueError("invalid selected stage binding")
    inventory, dependencies, selection, approval = (
        _freeze(x) for x in (inventory, dependencies, selection, approval))
    binding = _review(inventory, dependencies, selection, approval, approved_sha256)
    owner = git_owner(binding, selected_user)
    policy = schedule.policy_module.parse(policy_raw)
    schedule.policy_module.validate(policy)
    if (policy["box_id"] != inventory["box_id"] or policy["profile"] != "operational-recovery"
            or not policy["enabled"]):
        raise Deferred("selected recovery policy disabled or incompatible")
    _policy_paths(policy, binding)
    now = datetime.now(timezone.utc)
    _, opening, closing, _, _ = schedule.window(policy, now)
    if not opening.astimezone(timezone.utc) <= now < closing.astimezone(timezone.utc):
        raise Deferred("outside approved capture window")
    if (closing.astimezone(timezone.utc) - now).total_seconds() < estimated_seconds:
        raise Deferred("insufficient approved capture window")
    deadline = time.monotonic() + estimated_seconds
    order = supervisor.contract.order_groups(inventory, dependencies)
    resources = {row["id"]: row for row in inventory["resources"]}
    groups = {row["id"]: tuple(row["members"]) for row in inventory["groups"]}
    requires = {row["id"]: tuple(row["requires"]) for row in dependencies["groups"]}
    scopes, verifiers, owner_adapters = map(dict, (scopes, verifiers, owner_adapters))
    if (set(scopes) != set(groups) or set(verifiers) != set(groups)
            or not all(callable(fn) for fn in (*scopes.values(), *verifiers.values()))):
        raise Deferred("required owner scope or restore invariant missing")
    expected_adapters = {name for name, row in binding.items() if not _native(row)}
    if set(owner_adapters) != expected_adapters:
        raise Deferred("required selected owner capture adapter missing")
    for name, adapter in owner_adapters.items():
        row = binding[name]
        if (not isinstance(adapter, SelectedOwnerAdapter)
                or (adapter.owner, adapter.method, adapter.binding_sha256)
                != (row["owner"], row["method"], _digest(row))):
            raise Deferred("owner adapter not bound to exact selected resource")

    destination = Path(destination)
    if not destination.is_absolute() or os.path.lexists(destination):
        raise Deferred("new canonical private staging destination required")
    parent = supervisor.private_directory(destination.parent)
    parent_info = parent.lstat()
    staging_binding = (parent_info.st_dev, parent_info.st_ino)
    selection_sha256 = _digest(selection)
    pins = {"request_id": request_id, "policy_sha256": policy_sha256,
            "selection_sha256": selection_sha256, "approval_sha256": approved_sha256}
    attempt = stage_attempt(inventory,dependencies,pins)

    _space(parent, minimum_free_bytes)
    with admission(MappingProxyType(pins), staging_binding) as held:
        def check():
            supervisor.remaining(deadline)
            now = datetime.now(timezone.utc)
            if not opening.astimezone(timezone.utc) <= now < closing.astimezone(timezone.utc):
                raise Deferred("approved capture window changed or ended")
            info = supervisor.private_directory(parent).lstat()
            if (info.st_dev, info.st_ino) != staging_binding:
                raise Deferred("private staging binding changed")
            observe = getattr(held, "recheck", None)
            if not callable(observe):
                raise Deferred("complete held owner admission unavailable")
            witness = observe()
            if (type(witness) is not dict or any(witness.get(k) != v for k, v in pins.items())
                    or witness.get("staging_binding") != staging_binding
                    or any(witness.get(k) is not True for k in REQUIRED_HELD_CHECKS)):
                raise Deferred("complete held owner admission unavailable")

        check()
        # Metadata-only preflight for each exact selector, under the held
        # outer scope. No native source file contents are read outside its
        # group-specific reservation.
        identities = {name: {row["id"]: _path_identity(row, destination)
                             for row in selected["selectors"]}
                      for name, selected in binding.items()}

        if progress:
            progress.phase("capture")

        def capture(name, captured, restored, bound, proof):
            database = binding[name]["method"] in ("sqlite", "sqlite-discovery", "postgres-logical")
            if progress and database:
                progress.phase("database")
            try:
                capture_member(name, captured, restored, bound, proof)
            finally:
                if progress and database:
                    progress.phase("capture")

        def capture_member(name, captured, restored, bound, proof):
            selected = binding[name]
            def recheck_sources():
                check()
                supervisor.recheck(proof)
                if {row["id"]: _path_identity(row, destination) for row in selected["selectors"]} != identities[name]:
                    raise Deferred("selected source binding changed")
            recheck_sources()
            if _native(selected):
                captured.mkdir(mode=0o700)
                restored.mkdir(mode=0o700)
                if name == "worktrees" and "git_layout" in selected:
                    git_roundtrip(binding, captured, restored, bound, recheck_sources, owner=owner)
                    supervisor.tree.sync_dir(captured)
                    supervisor.tree.sync_dir(restored)
                    return
                for row in selected["selectors"]:
                    recheck_sources()
                    options = {}
                    if name == "worktrees":
                        names = selection_module.kindle_delegation(binding, row["path"])
                        if names:
                            options["delegated"] = names
                    supervisor.native_roundtrip(selected["method"], Path(row["path"]),
                                                captured / row["id"], restored / row["id"], bound, **options)
                    recheck_sources()
                supervisor.tree.sync_dir(captured)
                supervisor.tree.sync_dir(restored)
            else:
                # Copy immutable binding data into trusted owner code, never
                # resolve a module, shell command, or adapter from JSON.
                owner_adapters[name].execute(_freeze(selected), captured, restored,
                                             supervisor.remaining(bound), proof)
                recheck_sources()

        staged = supervisor._stage_graph(destination, parent=parent, order=order,
                    git_set="git_layout" in binding.get("worktrees", {}),
                    resources=resources, groups=groups, requires=requires, scopes=scopes,
                    verifiers=verifiers, capture=capture, deadline=deadline, attempt=attempt,
                    group_scope="selected-resource-group", invariant_flag="owner_restore_invariant_verified",
                    final_flags={"selected_resource_stage_verified": True,
                                 "production_inventory_complete": False, "restore_verified": False,
                                 "install_authorized": False, "boot_tested": False},
                    external_check=check)
        check()
        stage_info = supervisor.private_directory(destination).lstat()
        stage_identity = (stage_info.st_dev, stage_info.st_ino)
    # A stage seal is not an execution outcome while any owner scope is
    # held/uncertain. Only write this separate immutable receipt after the
    # outer context returns normally; no automatic retry or media commit.
    supervisor.remaining(deadline)
    parent_info = supervisor.private_directory(parent).lstat()
    if (parent_info.st_dev, parent_info.st_ino) != staging_binding:
        raise Deferred("private staging binding changed after scope exit")
    _verify_stage_after_exit(destination, staged, stage_identity, deadline)
    supervisor.remaining(deadline)
    if datetime.now(timezone.utc) >= closing.astimezone(timezone.utc):
        raise Deferred("approved capture window ended before execution receipt")
    outcome = {**pins, "schema_version": 1, "status": "selected-stage-verified",
               "stage_receipt_sha256": staged["receipt_sha256"],
               "outer_scope_exit_verified": True, "backup_admitted": False,
               "production_last_good": False, "boot_tested": False}
    return {**outcome, "execution_receipt_sha256":
            supervisor.write_receipt(destination, "execution.json", outcome)}
