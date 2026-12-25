"""Held Remote/AgentOps reservation for a locally supervised capture.

Use existing owner gate and deployment-lock inode; never introduce a
parallel workload authority. This is one scoped adapter, NOT whole-box
admission: root package locks, customer impact, other owner boundaries and
installed source provenance remain prerequisites for a live runner.
No CLI, service control, privilege change, or media operation.
"""
from contextlib import contextmanager
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import sqlite3
import sys
import stat
import time

SHA = re.compile(r"[0-9a-f]{64}\Z")
REQUEST = re.compile(r"[0-9a-f]{32}\Z")


class Deferred(ValueError):
    """An existing owner scope, state or proof could not be held."""


# A closed vocabulary shared by the private receipt and the socket.
GROUP = "remote-agentops"
PHASES = frozenset({"prepare", "acquire", "verify", "held", "release"})
REASONS = frozenset({"identity", "operator-busy", "gate-busy", "ledger", "executor-units",
    "typed-broker", "legacy-dispatchers", "remote-unready", "module-unavailable",
    "owner-busy", "owner-evidence", "scope-lost", "deadline", "uncertain", "unavailable"})


def diagnosis(exc, phase):
    reason = getattr(exc, "owner_reason", None)
    if type(reason) is not str or reason not in REASONS:
        if isinstance(exc, ImportError):
            reason = "module-unavailable"
        elif isinstance(exc, BlockingIOError):
            reason = "owner-busy"
        elif isinstance(exc, TimeoutError):
            reason = "deadline"
        elif type(exc) is Deferred and exc.args == ("operator deployment lock busy",):
            reason = "operator-busy"
        elif type(exc) is Deferred and exc.args == ("Remote admission gate busy",):
            reason = "gate-busy"
        elif isinstance(exc, ValueError):
            reason = "owner-evidence"
        else:
            reason = "unavailable"
    return dict(group=GROUP, phase=phase, reason=reason)


def remote_reason(status):
    # A second observation can explain refusal but never authorizes entry.
    checks = status.get("checks", {})
    if checks.get("ledger") is not True:
        return "ledger"
    for key in ("executor_units", "typed_broker", "legacy_dispatchers"):
        if checks.get(key) is False:
            return key.replace("_", "-")
    return "remote-unready"


def _load_local(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _private_dir(fd, uid):
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise Deferred("unsafe reservation state directory")
    return info.st_dev, info.st_ino


def _same_named_file(directory, name, fd, uid):
    actual = os.fstat(fd)
    named = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if (not stat.S_ISREG(actual.st_mode) or actual.st_uid != uid
            or stat.S_IMODE(actual.st_mode) != 0o600 or actual.st_nlink != 1
            or (actual.st_dev, actual.st_ino) != (named.st_dev, named.st_ino)):
        raise Deferred("owner file binding changed")


def _absent(fd, name):
    try:
        os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise Deferred("prior reservation state requires reconciliation")


def _encoded(record):
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _write_new(fd, name, record):
    # No replacement, no expiry, no repair of a partial file. A crash after
    # creating a marker fails closed even if its payload did not reach disk.
    raw = _encoded(record)
    out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                  0o600, dir_fd=fd)
    with os.fdopen(out, "wb") as stream:
        os.fsync(fd)
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.fsync(fd)


@contextmanager
def _hold_operator_lock(directory, uid):
    # Exactly the inode used by operator-deploy-lock.sh. Do not create a
    # missing lock, repair permissions, reopen in a nested stage or unlink it.
    binding = _private_dir(directory, uid)
    fd = os.open("deploy.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                 dir_fd=directory)
    try:
        _same_named_file(directory, "deploy.lock", fd, uid)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Deferred("operator deployment lock busy") from None
        def recheck():
            if _private_dir(directory, uid) != binding:
                raise Deferred("operator deployment directory changed")
            _same_named_file(directory, "deploy.lock", fd, uid)
            return True
        recheck()
        yield recheck
    finally:
        os.close(fd)


class _HeldScope:
    def __init__(self, *, request_id, policy_sha256, selection_sha256, check):
        self.request_id = request_id
        self.policy_sha256 = policy_sha256
        self.selection_sha256 = selection_sha256
        self._check = check
        self._live = True

    def recheck(self):
        if not self._live:
            raise Deferred("owner reservation is no longer held")
        self._check()
        return {"request_id": self.request_id, "policy_sha256": self.policy_sha256,
                "selection_sha256": self.selection_sha256,
                "remote_agentops_scope_held": True,
                "operator_deploy_lock_held": True,
                "root_package_lock_held": False, "backup_admitted": False}

    def _close(self):
        self._live = False


@contextmanager
def _hold(*, state_fd, state_check, operator_check, jobs, owner_scope,
          request_id, policy_sha256, selection_sha256, uid):
    """Internal lifecycle shared with the exact-owner integration tests.

    State is a durable intent/uncertainty barrier only; Jobs is the existing
    Remote authority. No caller-provided JSON can instantiate owner_scope.
    """
    if (type(request_id) is not str or not REQUEST.fullmatch(request_id)
            or type(policy_sha256) is not str or not SHA.fullmatch(policy_sha256)
            or type(selection_sha256) is not str or not SHA.fullmatch(selection_sha256)):
        raise ValueError("invalid reservation binding")
    terminal = "receipt-" + request_id + ".json"
    release_intent = "release-" + request_id + ".json"
    token = secrets.token_hex(16)

    def check_state():
        _private_dir(state_fd, uid)
        if state_check() is not True or operator_check() is not True:
            raise Deferred("reservation directory or operator lock changed")

    check_state()
    for name in ("active.json", terminal, release_intent):
        _absent(state_fd, name)
    intent = {"schema_version": 1, "request_id": request_id, "policy_sha256": policy_sha256,
              "selection_sha256": selection_sha256, "created_ns": time.time_ns()}
    # The exact thaw token is retained only in a private active marker. No
    # terminal/public receipt returns it, and no automatic reconciliation
    # clears this marker after an unknown process or gate outcome.
    active_record = {**intent, "private_gate_token": token}
    _write_new(state_fd, "active.json", active_record)
    active_fd = os.open("active.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                        dir_fd=state_fd)
    try:
        def check_active():
            check_state()
            _same_named_file(state_fd, "active.json", active_fd, uid)
            raw = _encoded(active_record)
            if os.pread(active_fd, len(raw) + 1, 0) != raw:
                raise Deferred("active reservation intent changed")

        check_active()

        def finish(outcome, detail=None):
            check_active()
            _write_new(state_fd, terminal, {**intent, **(detail or {}), "finished_ns": time.time_ns(),
                                            "outcome": outcome, "backup_admitted": False})
            check_active()
            os.unlink("active.json", dir_fd=state_fd)
            os.fsync(state_fd)

        def release():
            # Record exact release intent before an exact-owner thaw. The
            # surviving marker is conservative if power fails at any step.
            check_active()
            if jobs.maintenance_gate_idle(token) is not True:
                raise Deferred("exact Remote gate no longer verified")
            _write_new(state_fd, release_intent, {**intent, "release_requested_ns": time.time_ns()})
            check_active()
            jobs.thaw_admission(token)

        # An exception here has an unknown transaction outcome; retain the
        # marker. A definite false means no gate was acquired by this caller.
        acquired = jobs.try_freeze_idle_for_maintenance(token)
        if acquired is False:
            finish("deferred-owner-busy", dict(group=GROUP, phase="acquire", reason="gate-busy"))
            raise Deferred("Remote admission gate busy")
        if acquired is not True:
            raise Deferred("Remote gate acquisition unknown")
        entered = False
        released = False
        scope = None
        phase = "acquire"
        try:
            with owner_scope(token) as proof:
                phase = "verify"
                def check():
                    check_active()
                    if jobs.maintenance_gate_idle(token) is not True:
                        raise Deferred("exact Remote gate no longer verified")
                    result = proof.recheck()
                    if result is None or result is False:
                        raise Deferred("Remote/AgentOps held scope lost")
                    check_active()
                check()
                scope = _HeldScope(request_id=request_id, policy_sha256=policy_sha256,
                                   selection_sha256=selection_sha256, check=check)
                entered = True
                try:
                    yield scope
                    scope.recheck()
                    # Only a normally returned, verified synchronous stage
                    # may release. Exceptions after yield retain the gate.
                    release()
                    released = True
                finally:
                    scope._close()
        except BaseException as exc:
            if not entered:
                # No stage was called. It is safe to thaw our exact idle
                # gate if all local bindings still pass; no owner effects
                # were started by the caller. Any uncertainty remains held.
                release()
                detail = diagnosis(exc, phase)
                finish("deferred-owner-scope", detail)
                exc.owner_phase = phase
            raise
        if not released:
            raise Deferred("owner release not established")
        # Scope exit must also succeed before writing a terminal receipt.
        finish("released-after-verified-stage")
    finally:
        os.close(active_fd)


@contextmanager
def hold_selected_owner(*, request_id, policy_sha256, selection_sha256):
    """Use installed canonical owner APIs from their independently pinned runtime.

    Must be invoked by the selected non-root executor outside an executor job
    (e.g. a separately approved supervisor). No user-supplied paths, token,
    UID, commands or owner adapter imports are allowed. Provision the already
    private state directory independently; never change permissions here.
    The parent must establish all other owner and system admission gates.
    """
    from gway_remote import node_exec_identity as identity, node_exec_update_gate as gate
    from gway_remote.node_exec_worker import Jobs

    user = identity.selected_user()
    account = identity.validated_account(user)
    identity.require_account(user)
    uid = account.pw_uid
    home = Path(account.pw_dir)
    if (uid <= 0 or os.getuid() != uid or os.geteuid() != uid or Path.home() != home
            or home.resolve(strict=True) != home or gate.GATE_CAPABILITY_VERSION < 4):
        raise Deferred("reviewed selected executor unavailable")
    state_path = home / ".local/state/gway-box-owner-reservation"
    operator_path = home / ".local/state/gway-remote"
    owner_root = home / ".local/share/gway-agent-ops"
    def selected_release():
        paths = [Path(p) for p in sys.path if Path(p).is_relative_to(owner_root/"releases")]
        if paths:
            current = (owner_root/"current").resolve(strict=True)
            expected = current/"lib"/("python%d.%d" % sys.version_info[:2])/"site-packages"
            if paths != [expected] or current.parent != owner_root/"releases":
                raise ImportError("selected owner release changed")
        return True
    ledger = identity.state_dir(user) / "jobs.sqlite3"
    # The live adapter must never initialize a missing owner ledger.
    info = ledger.lstat()
    if (ledger.resolve(strict=True) != ledger or not stat.S_ISREG(info.st_mode)
            or info.st_uid != uid or info.st_mode & 0o077 or info.st_nlink != 1):
        raise Deferred("existing canonical Remote ledger unavailable")
    ledger_binding = (info.st_dev, info.st_ino)
    def ledger_check():
        current = ledger.lstat()
        if (ledger.resolve(strict=True) != ledger
                or not stat.S_ISREG(current.st_mode) or current.st_uid != uid
                or current.st_mode & 0o077 or current.st_nlink != 1
                or (current.st_dev, current.st_ino) != ledger_binding):
            raise Deferred("canonical Remote ledger changed")
        # Refuse a schema migration as a side effect of backup admission.
        # This is the exact owner fast-path marker used by Jobs.connection.
        db = sqlite3.connect(ledger.as_uri() + "?mode=ro", uri=True, timeout=2)
        try:
            current_schema = db.execute(
                "SELECT 1 FROM gway_exec_schema_stamp,pragma_schema_version "
                "WHERE namespace=? AND revision=? AND cookie=schema_version",
                ("node_jobs", 3)).fetchone()
        finally:
            db.close()
        if current_schema != (1,):
            raise Deferred("existing Remote ledger schema not ready")
        after = ledger.lstat()
        return (after.st_dev, after.st_ino) == ledger_binding
    if not ledger_check():
        raise Deferred("canonical Remote ledger changed")
    jobs = Jobs(ledger)
    local = _load_local("shared-maintenance-lock")
    with local._directory(operator_path, uid) as operator_fd:
        with _hold_operator_lock(operator_fd, uid) as check_operator:
            with local._directory(state_path, uid) as state_fd:
                original = _private_dir(state_fd, uid)
                operator_original = _private_dir(operator_fd, uid)
                def state_check():
                    st = state_path.lstat()
                    return (state_path.resolve(strict=True) == state_path
                            and stat.S_ISDIR(st.st_mode)
                            and (st.st_dev, st.st_ino) == original and ledger_check())
                def operator_check():
                    st = operator_path.lstat()
                    return (operator_path.resolve(strict=True) == operator_path
                            and stat.S_ISDIR(st.st_mode)
                            and (st.st_dev, st.st_ino) == operator_original and check_operator() and selected_release())
                @contextmanager
                def scope(token):
                    try:
                        with gate.owner_scope_fixture(token, jobs=jobs,
                                dispatch_root=owner_root / "dispatch",
                                background_root=owner_root / "background") as proof:
                            yield proof
                    except ValueError as exc:
                        if exc.args in (("managed Remote scope not ready",), ("managed Remote scope changed",)):
                            exc.owner_reason = remote_reason(gate.maintenance_scope_status(token, jobs=jobs))
                        raise
                with _hold(state_fd=state_fd, state_check=state_check,
                           operator_check=operator_check, jobs=jobs, owner_scope=scope,
                           request_id=request_id, policy_sha256=policy_sha256,
                           selection_sha256=selection_sha256, uid=uid) as proof:
                    yield proof
