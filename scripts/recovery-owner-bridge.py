"""Local privilege-separated lease holder for the existing owner reservation.

The root coordinator never imports Remote/AgentOps through a user-controlled
Python path. A single forked child permanently assumes the already selected
account, imports the reviewed owner API there, and holds the original gate.
A private inherited socket carries only bounded check/release messages;
no path, command, secret, job execution, or arbitrary privileged request.
Parent loss, uncertain exit or an exception after entry leaves the existing
durable owner marker/gate for explicit reconciliation.
"""
from contextlib import contextmanager
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import pwd
import socket
import sys
import threading
import time

LIMIT = 4096


class Deferred(ValueError):
    pass


def _load_owner():
    spec = importlib.util.spec_from_file_location("box_owner_lease", Path(__file__).with_name("recovery-owner-reservation.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


owner = _load_owner()


class OwnerFailure(Deferred):
    """Only closed fields from the dropped worker may reach the root caller."""


def _dict(value):
    if type(value) is not dict:
        raise Deferred("invalid owner bridge message")
    return value


def _send(sock, message, deadline):
    raw = json.dumps(message, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(raw) > LIMIT:
        raise Deferred("owner bridge message too large")
    sock.settimeout(_remaining(deadline))
    if sock.send(raw) != len(raw):
        raise Deferred("owner bridge packet incomplete")


def _recv(sock, deadline):
    sock.settimeout(_remaining(deadline))
    raw, _, flags, _ = sock.recvmsg(LIMIT)
    if not raw or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise Deferred("owner bridge disconnected or truncated")
    return _dict(json.loads(raw, object_pairs_hook=_unique))


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise Deferred("duplicate bridge field")
        value[key] = item
    return value


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise Deferred("owner bridge deadline exceeded")
    return left


def _deadline(total, seconds=8):
    return min(total, time.monotonic()+seconds)


def _child(account, import_paths):
    # Root's existing authority is used only to drop into the already
    # authorized account, not to grant privileges or repair permissions.
    os.initgroups(account.pw_name, account.pw_gid)
    os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
    os.setresuid(account.pw_uid, account.pw_uid, account.pw_uid)
    if os.getresuid() != (account.pw_uid,)*3 or os.getresgid() != (account.pw_gid,)*3 or account.pw_uid <= 0:
        raise Deferred("failed permanent owner identity drop")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise Deferred("cannot prevent later privilege acquisition")
    os.environ.clear()
    os.environ.update(HOME=account.pw_dir, USER=account.pw_name, LOGNAME=account.pw_name,
                      PATH="/usr/bin:/bin", LANG="C.UTF-8",
                      XDG_RUNTIME_DIR="/run/user/"+str(account.pw_uid))
    # These paths come from the independently reviewed installed runtime,
    # not a request/selection JSON. Only the dropped child uses them.
    for path in reversed(import_paths):
        if not path.is_absolute() or path.resolve(strict=True) != path or not path.is_dir():
            raise Deferred("reviewed owner import path unavailable")
        sys.path.insert(0, str(path))


def _worker(sock, pins, factory, prepare, total):
    entered = False
    phase = "prepare"
    try:
        prepare()
        phase = "acquire"
        with factory(**pins) as scope:
            entered = True
            phase = "held"
            def reply(seq):
                result = _dict(scope.recheck())
                if (any(result.get(k) != v for k,v in pins.items())
                        or result.get("remote_agentops_scope_held") is not True
                        or result.get("operator_deploy_lock_held") is not True):
                    raise Deferred("owner reservation proof incomplete")
                _send(sock, {"kind":"held", "seq":seq, **pins}, _deadline(total))
            reply(0)
            sequence = 0
            while True:
                message = _recv(sock, total)
                sequence += 1
                if message == {"kind":"check", "seq":sequence}:
                    reply(sequence)
                elif message == {"kind":"release", "seq":sequence}:
                    phase = "release"
                    scope.recheck()
                    break
                else:
                    raise Deferred("unknown owner bridge message")
        # Only after the actual owner context completed exact thaw and
        # terminal reconciliation can the parent accept release.
        _send(sock, {"kind":"released", "seq":sequence, **pins}, _deadline(total))
        return 0
    except BaseException as exc:
        try:
            if getattr(exc, "owner_phase", None) == "verify":
                phase = "verify"
            detail = owner.diagnosis(exc, phase)
            _send(sock, {"kind":"uncertain" if entered else "unavailable", **detail}, _deadline(total))
        except BaseException:
            pass
        return 2
    finally:
        sock.close()


class _Witness:
    def __init__(self, sock, pins, total):
        self.sock, self.pins, self.total = sock, dict(pins), total
        self.sequence = 0
        self.live = True

    def _accept(self, kind, seq):
        # AgentOps bounds its initial record inspection at 30 seconds.
        # Include Remote's manager checks within the original outer deadline.
        result = _recv(self.sock, _deadline(self.total, 45 if seq == 0 else 8))
        if (set(result) == {"kind", "group", "phase", "reason"}
                and result["kind"] in ("uncertain", "unavailable")
                and result["group"] == owner.GROUP
                and type(result["phase"]) is str and result["phase"] in owner.PHASES
                and type(result["reason"]) is str and result["reason"] in owner.REASONS):
            raise OwnerFailure(result["phase"], result["reason"])
        if result != {"kind":kind, "seq":seq, **self.pins}:
            raise Deferred("owner bridge exact proof unavailable")

    def recheck(self):
        if not self.live:
            raise Deferred("owner bridge is not live")
        self.sequence += 1
        _send(self.sock, {"kind":"check", "seq":self.sequence}, _deadline(self.total))
        self._accept("held", self.sequence)
        return {**self.pins, "remote_agentops_scope_held":True, "operator_deploy_lock_held":True}

    def release(self):
        self.recheck()
        self.sequence += 1
        _send(self.sock, {"kind":"release", "seq":self.sequence}, _deadline(self.total))
        self._accept("released", self.sequence)
        self.live = False


def _reap(pid, deadline):
    # No kill/forced thaw. Closing the private channel is enough to make
    # the child fail closed. A stuck owner is a reconciliation blocker.
    while True:
        found, status = os.waitpid(pid, os.WNOHANG)
        if found:
            return os.waitstatus_to_exitcode(status)
        if time.monotonic() >= deadline:
            raise Deferred("owner bridge termination uncertain")
        time.sleep(0.02)


@contextmanager
def _hold(pins, *, factory, prepare, deadline):
    if threading.active_count() != 1 or threading.current_thread() is not threading.main_thread():
        raise Deferred("owner bridge requires single-thread supervisor")
    if set(pins) != {"request_id","policy_sha256","selection_sha256"}:
        raise ValueError("exact owner pins required")
    _remaining(deadline)
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        pid = os.fork()
    except BaseException:
        parent.close()
        child.close()
        raise
    if pid == 0:
        parent.close()
        # A fork inherits open root file descriptors, even though POSIX
        # locks are not inherited. Never pass privileged descriptors or
        # parent stdio to the dropped owner process.
        keep = child.fileno()
        try:
            for name in os.listdir("/proc/self/fd"):
                fd = int(name)
                if fd > 2 and fd != keep:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
            null = os.open("/dev/null", os.O_RDWR | os.O_CLOEXEC)
            for fd in (0,1,2):
                os.dup2(null,fd)
            if null > 2:
                os.close(null)
        except BaseException:
            os._exit(2)
        status = _worker(child, dict(pins), factory, prepare, deadline)
        os._exit(status)
    child.close()
    witness = _Witness(parent, pins, deadline)
    released = False
    failure = None
    try:
        witness._accept("held", 0)
        yield witness
        witness.release()
        released = True
    except OwnerFailure as exc:
        failure = exc
        raise
    finally:
        witness.live = False
        parent.close()
        # Give a normally disconnecting worker a small bounded cleanup
        # interval even if the attempt's work budget was exhausted.
        status = _reap(pid, time.monotonic()+8)
        if not released or status != 0:
            if failure is None or status != 2:
                raise OwnerFailure("release", "uncertain")


@contextmanager
def hold_selected_owner(pins, *, selected_user, owner_import_paths, deadline):
    """Root-side public API. The caller authenticates installed identity."""
    if os.getresuid() != (0,0,0) or type(selected_user) is not str:
        raise Deferred("existing root supervisor required")
    account = pwd.getpwnam(selected_user)
    if account.pw_uid <= 0 or account.pw_gid <= 0:
        raise Deferred("selected non-root owner required")
    paths = tuple(Path(path) for path in owner_import_paths)
    if not paths or any(not p.is_absolute() for p in paths):
        raise Deferred("reviewed owner runtime import paths required")
    def factory(**binding):
        return owner.hold_selected_owner(**binding)
    with _hold(pins, factory=factory, prepare=lambda:_child(account, paths), deadline=deadline) as proof:
        yield proof
