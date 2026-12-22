"""Observe candidate recovery path metadata without opening resource contents.

The validated candidate plan is not an installed or executable capture plan.
Only explicit selectors and bounded directory metadata are inspected. No
resource contents, service state, secrets, media or recovery writes are used.
"""
import argparse
from collections import Counter
from contextlib import ExitStack
import datetime
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import time

spec = importlib.util.spec_from_file_location(
    "recovery_selection", Path(__file__).with_name("recovery-selection.py"))
selection = importlib.util.module_from_spec(spec)
spec.loader.exec_module(selection)

DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
ENUMERATION_KINDS = {"repository-parent", "discovery-root"}
DB_ENDINGS = (".sqlite", ".sqlite3", ".db")
SIDECAR_ENDINGS = ("-wal", "-shm", "-journal")


class ObservationError(ValueError):
    pass


def identity(st):
    return (st.st_dev, st.st_ino, stat.S_IFMT(st.st_mode))


def stamp(st):
    return (*identity(st), st.st_mode, st.st_uid, st.st_gid, st.st_nlink,
            st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def status(exc):
    if isinstance(exc, FileNotFoundError):
        return "missing"
    if isinstance(exc, PermissionError):
        return "inaccessible"
    if isinstance(exc, NotADirectoryError):
        return "wrong-type"
    if isinstance(exc, ObservationError):
        return str(exc)
    return "metadata-error"


class Budget:
    def __init__(self, timeout, max_entries):
        if (type(timeout) not in (int, float) or not 0 < timeout <= 120
                or type(max_entries) is not int or not 1 <= max_entries <= 10000):
            raise ValueError("invalid observation bounds")
        self.deadline = time.monotonic() + timeout
        self.max_entries = max_entries
        self.entries = 0

    def check(self, *, entry=False):
        if time.monotonic() >= self.deadline:
            raise ObservationError("deadline-exceeded")
        if entry:
            if self.entries >= self.max_entries:
                raise ObservationError("enumeration-bound")
            self.entries += 1

    def share(self, remaining):
        """Reserve a fair share of the *remaining* global entry/time budget.

        Unused capacity passes to later selectors; an exhausted root cannot
        consume the capacity reserved for later roots. The global budget
        remains authoritative, including when a syscall overruns its slice.
        """
        if remaining < 1:
            raise ValueError("invalid remaining enumeration count")
        now = time.monotonic()
        available = self.max_entries - self.entries
        return EnumerationBudget(
            self, (available + remaining - 1) // remaining,
            now + max(0, self.deadline - now) / remaining)


class EnumerationBudget:
    def __init__(self, global_budget, max_entries, deadline):
        self.global_budget = global_budget
        self.max_entries = max_entries
        self.deadline = deadline
        self.entries = 0

    def check(self, *, entry=False):
        self.global_budget.check()
        if time.monotonic() >= self.deadline:
            raise ObservationError("deadline-exceeded")
        if entry:
            if self.entries >= self.max_entries:
                raise ObservationError("enumeration-bound")
            self.global_budget.check(entry=True)
            self.entries += 1


def inspected_stat(fd, name, device):
    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
    if stat.S_ISLNK(st.st_mode):
        raise ObservationError("symlink-not-followed")
    if st.st_dev != device:
        raise ObservationError("cross-device-not-inspected")
    return st


def open_directory(stack, fd, name, expected):
    child = os.open(name, DIR, dir_fd=fd)
    stack.callback(os.close, child)
    if identity(os.fstat(child)) != identity(expected):
        raise ObservationError("metadata-changed")
    return child


def access_hint(fd, name, directory):
    # This is only an access(2) observation for the effective caller, not an
    # opened file, read test, successful DB connection or authority grant.
    return os.access(name, os.R_OK | (os.X_OK if directory else 0),
                     dir_fd=fd, effective_ids=True, follow_symlinks=False)


def enumerate_metadata(root, kind, device, budget):
    counts = Counter()
    problems = Counter()
    def walk(fd, depth):
        if depth > 32:
            problems["depth-bound"] += 1
            return
        before = os.fstat(fd)
        try:
            # scandir yields entries incrementally. Never materialize arbitrary
            # directory listings or emit names; never inspect payload contents.
            with os.scandir(fd) as entries:
                for entry in entries:
                    budget.check(entry=True)
                    try:
                        st = inspected_stat(fd, entry.name, device)
                        if stat.S_ISDIR(st.st_mode):
                            with ExitStack() as stack:
                                child = open_directory(stack, fd, entry.name, st)
                                if kind == "repository-parent":
                                    # A direct child can be an ordinary worktree
                                    # or linked worktree; inspect only .git type.
                                    try:
                                        marker = inspected_stat(child, ".git", device)
                                    except FileNotFoundError:
                                        counts["other_directories"] += 1
                                    else:
                                        if stat.S_ISDIR(marker.st_mode):
                                            counts["git_directory_candidates"] += 1
                                        elif stat.S_ISREG(marker.st_mode):
                                            counts["git_file_candidates"] += 1
                                        else:
                                            problems["unsupported-git-marker"] += 1
                                    if stamp(os.fstat(child)) != stamp(st):
                                        problems["metadata-changed"] += 1
                                else:
                                    walk(child, depth + 1)
                        elif stat.S_ISREG(st.st_mode):
                            if kind == "discovery-root":
                                name = entry.name.casefold()
                                if name.endswith(DB_ENDINGS):
                                    counts["database_name_candidates"] += 1
                                elif name.endswith(SIDECAR_ENDINGS):
                                    counts["sidecar_name_candidates"] += 1
                            else:
                                counts["other_regular_entries"] += 1
                        else:
                            problems["special-entry-not-opened"] += 1
                    except (OSError, ObservationError) as exc:
                        if isinstance(exc, ObservationError) and str(exc) in (
                                "deadline-exceeded", "enumeration-bound"):
                            raise
                        problems[status(exc)] += 1
        except (OSError, ObservationError) as exc:
            if isinstance(exc, ObservationError) and str(exc) in (
                    "deadline-exceeded", "enumeration-bound"):
                raise
            problems[status(exc)] += 1
        finally:
            if stamp(os.fstat(fd)) != stamp(before):
                problems["metadata-changed"] += 1
    try:
        walk(root, 0)
    except ObservationError as exc:
        problems[str(exc)] += 1
    return {"counts": dict(sorted(counts.items())), "limits_or_uncertainties": dict(sorted(problems.items())),
            "bounded_enumeration_complete": not problems,
            "owner_discovery_verified": False}


def inspect(root_fd, item, device, budget):
    result = {"id": item["id"], "kind": item["kind"]}
    try:
        budget.check()
        parts = selection.absolute_selector(item["path"]).parts[1:]
        with ExitStack() as stack:
            current = root_fd
            ancestors = []
            for name in parts[:-1]:
                budget.check()
                st = inspected_stat(current, name, device)
                if not stat.S_ISDIR(st.st_mode):
                    raise ObservationError("wrong-type")
                child = open_directory(stack, current, name, st)
                ancestors.append((current, name, identity(st)))
                current = child
            name = parts[-1]
            st = inspected_stat(current, name, device)
            directory = item["kind"] in {"directory", "git-worktree", "git-container", "git-bare", "git-bundles"} | ENUMERATION_KINDS
            if not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)):
                raise ObservationError("wrong-type")
            if not access_hint(current, name, directory):
                raise ObservationError("inaccessible")
            enumeration = None
            if item["kind"] in ENUMERATION_KINDS:
                child = open_directory(stack, current, name, st)
                enumeration = enumerate_metadata(child, item["kind"], device, budget)
            elif item["kind"] == "git-worktree":
                child = open_directory(stack, current, name, st)
                # An explicitly selected worktree must have a metadata-only
                # Git marker. Do not follow symlinks or read a linked marker.
                budget.check()
                try:
                    marker = inspected_stat(child, ".git", device)
                except FileNotFoundError:
                    raise ObservationError("wrong-type") from None
                if not (stat.S_ISDIR(marker.st_mode) or stat.S_ISREG(marker.st_mode)):
                    raise ObservationError("wrong-type")
                if not access_hint(child, ".git", stat.S_ISDIR(marker.st_mode)):
                    raise ObservationError("inaccessible")
                if stamp(inspected_stat(child, ".git", device)) != stamp(marker):
                    raise ObservationError("metadata-changed")
            if stamp(inspected_stat(current, name, device)) != stamp(st):
                raise ObservationError("metadata-changed")
            for parent, child, expected in ancestors:
                if identity(inspected_stat(parent, child, device)) != expected:
                    raise ObservationError("metadata-changed")
        result["status"] = "present-metadata-only"
        if enumeration is not None:
            result["enumeration"] = enumeration
    except (OSError, ObservationError) as exc:
        result["status"] = status(exc)
    return result


def observe(root, data, graph, plan, *, installed=False, timeout=20, max_entries=2000):
    selection.validate(data, graph, plan)
    root = Path(root)
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError("explicit canonical observation root required")
    if (root == Path("/")) != installed:
        raise ValueError("installed observation must explicitly select filesystem root")
    st = root.lstat()
    if (not stat.S_ISDIR(st.st_mode)
            or (not installed and (st.st_uid != os.geteuid() or st.st_mode & 0o077))):
        raise ValueError("private owner-controlled fixture root required")
    if installed and os.geteuid() == 0:
        raise ValueError("installed observation requires unprivileged owner account")
    budget = Budget(timeout, max_entries)
    started = datetime.datetime.now(datetime.timezone.utc)
    monotonic_start = time.monotonic()
    fd = os.open(root, DIR)
    try:
        if identity(os.fstat(fd)) != identity(st):
            raise ValueError("observation root changed")
        # Probe exact paths first so a large discovery tree cannot hide
        # cheap database, file or explicitly selected worktree metadata.
        # Output order is still the exact plan order expected by the reviewer.
        indexed = [(i, j, item) for i, row in enumerate(plan["bindings"])
                   for j, item in enumerate(row["selectors"])]
        by_selector = {}
        enumerations = []
        for i, j, item in indexed:
            if item["kind"] in ENUMERATION_KINDS:
                enumerations.append((i, j, item))
            else:
                by_selector[i, j] = inspect(fd, item, st.st_dev, budget)
        for index, (i, j, item) in enumerate(enumerations):
            slice_budget = budget.share(len(enumerations) - index)
            by_selector[i, j] = inspect(fd, item, st.st_dev, slice_budget)
        rows = []
        totals = Counter()
        for i, row in enumerate(plan["bindings"]):
            results = [by_selector[i, j] for j in range(len(row["selectors"]))]
            totals.update(result["status"] for result in results)
            rows.append({"resource": row["id"], "selectors": results,
                         "status": "candidate-observation-attempted" if results else "no-candidate-path",
                         "resource_resolved": False})
        if identity(root.lstat()) != identity(st):
            raise ValueError("observation root changed")
    finally:
        os.close(fd)
    return {"schema_version": 1, "status": "candidate-metadata-observed",
            "box_id": data["box_id"], "scope": "installed-root" if installed else "fixture-root",
            "started_at": started.isoformat(),
            "observed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "elapsed_ms": int((time.monotonic() - monotonic_start) * 1000),
            "inventory_sha256": selection.canonical_digest(data),
            "dependencies_sha256": selection.canonical_digest(graph),
            "selection_sha256": selection.canonical_digest(plan),
            "candidate_status_counts": dict(sorted(totals.items())),
            "resources": rows, "node_identity_verified": False,
            "installed_paths_verified": False, "inventory_complete": False,
            "owner_contracts_verified": False, "backup_admitted": False,
            "restore_verified": False, "activation_authorized": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("dependencies", type=Path)
    parser.add_argument("selection", type=Path)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--installed-metadata-only", action="store_true")
    parser.add_argument("--timeout", type=float, default=20)
    parser.add_argument("--max-entries", type=int, default=2000)
    args = parser.parse_args(argv)
    try:
        result = observe(args.root, selection.read(args.inventory), selection.read(args.dependencies),
                         selection.read(args.selection), installed=args.installed_metadata_only,
                         timeout=args.timeout, max_entries=args.max_entries)
    except (OSError, ValueError, TypeError, RecursionError):
        print(json.dumps({"status": "rejected", "reason": "invalid-observation-input"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
