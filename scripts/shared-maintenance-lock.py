"""Cooperative adapter for GWay Remote's maintenance-lock V1 contract.

No new lock namespace. This adapter is not wired into a live backup runner.
Coverage of all incompatible producers must be established independently.
"""
from contextlib import contextmanager
import fcntl
import os
from pathlib import Path
import pwd
import stat
import time


class Busy(ValueError):
    pass


def _check_directory(st, uid, *, private=False):
    if (not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, uid)
            or st.st_mode & 0o022):
        raise ValueError("unsafe maintenance directory")
    if private and (st.st_uid != uid or st.st_mode & 0o077):
        raise ValueError("private operator state directory required")


@contextmanager
def _directory(path, uid):
    # Walk each component without following symlinks. Fail closed rather
    # than create or repair a missing state directory.
    path = Path(path)
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("invalid maintenance path")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        _check_directory(os.fstat(fd), uid)
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=fd)
            os.close(fd)
            fd = child
            _check_directory(os.fstat(fd), uid)
        _check_directory(os.fstat(fd), uid, private=True)
        yield fd
    finally:
        os.close(fd)


def _validate_lock(fd, directory_fd, uid):
    actual = os.fstat(fd)
    named = os.stat("maintenance.lock", dir_fd=directory_fd, follow_symlinks=False)
    if (not stat.S_ISREG(actual.st_mode) or actual.st_uid != uid
            or stat.S_IMODE(actual.st_mode) != 0o600 or actual.st_nlink != 1
            or (actual.st_dev, actual.st_ino) != (named.st_dev, named.st_ino)):
        raise ValueError("unsafe or replaced maintenance lock")


def _uncertain(directory_fd):
    try:
        os.stat("maintenance.uncertain", dir_fd=directory_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    raise ValueError("maintenance uncertainty requires reconciliation")


@contextmanager
def _hold(directory_fd, uid, wait_seconds):
    # Internal helper accepts an already trusted directory descriptor.
    if type(wait_seconds) not in (int, float) or not 0 <= wait_seconds <= 20:
        raise ValueError("invalid maintenance wait")
    _check_directory(os.fstat(directory_fd), uid, private=True)
    fd = os.open("maintenance.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW |
                 os.O_CLOEXEC | os.O_NONBLOCK, 0o600, dir_fd=directory_fd)
    try:
        _validate_lock(fd, directory_fd, uid)
        deadline = time.monotonic() + wait_seconds
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Busy("maintenance lock busy") from None
                time.sleep(min(0.05, remaining))
        _validate_lock(fd, directory_fd, uid)
        _uncertain(directory_fd)
        yield fd
    finally:
        # Never unlink or recreate the canonical lock to release it.
        os.close(fd)


@contextmanager
def installation_exclusion(wait_seconds=0):
    """Use the authenticated effective UID's canonical installation lock.

    This is only cooperative installation exclusion, not backup authorization.
    No live caller is supplied. A supervising caller must retain the descriptor
    until independently verified quiescence, and reconcile uncertainty.
    """
    uid = os.geteuid()
    if uid == 0:
        raise ValueError("non-root installation operator required")
    home = Path(pwd.getpwuid(uid).pw_dir)
    with _directory(home / ".local/state", uid) as directory_fd:
        with _hold(directory_fd, uid, wait_seconds) as fd:
            yield fd
