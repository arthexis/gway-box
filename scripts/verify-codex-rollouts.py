"""Bounded legacy plain-JSONL Codex restore binding; never resume a session.

Inputs are explicitly selected, private staged copies and independently pinned
digests. No live path access, auth lookup, subprocess, or lease mutation.
"""
from contextlib import closing
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import sqlite3
import stat

def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

index = load("verify-codex-index")
bundle = index.bundle
MAX_ROLLOUT = 32 * 1024 * 1024
MAX_LINE = 4 * 1024 * 1024
MAX_ROWS = 100000
ISSUE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#[1-9][0-9]*")


def absolute(value):
    if (type(value) is not str or not value.startswith("/") or
            str(PurePosixPath(value)) != value or ".." in PurePosixPath(value).parts):
        raise ValueError("canonical recorded absolute path required")
    return PurePosixPath(value)


def read(root, relative, digest, limit):
    if not isinstance(digest, str) or not bundle.HEX.fullmatch(digest):
        raise ValueError("trusted digest required")
    path = root / relative
    # Original recorded paths are never opened; check the restored tree only.
    if path.resolve(strict=True) != path:
        raise ValueError("staged link rejected")
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_nlink != 1):
        raise ValueError("private staged file required")
    raw = bundle.read_regular(root, relative, limit)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("staged digest mismatch")
    return raw


def document(raw):
    try:
        return json.loads(raw, object_pairs_hook=bundle.unique_object)
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("invalid staged JSON") from None


def verify(root, *, index_digest, recorded_home, recorded_workspace,
           issue, at, account_digest, policy_digest, journal_digest, rollout_digests):
    root = Path(root)
    if not root.is_absolute() or root.resolve(strict=True) != root:
        raise ValueError("canonical private stage required")
    st = root.lstat()
    if st.st_uid != os.geteuid() or st.st_mode & 0o077 or not stat.S_ISDIR(st.st_mode):
        raise ValueError("private stage required")
    home, workspace = absolute(recorded_home), absolute(recorded_workspace)
    if (not isinstance(issue, str) or not ISSUE.fullmatch(issue)
            or not isinstance(at, str) or not at or len(at) > 64
            or any(not isinstance(x, str) or not bundle.HEX.fullmatch(x)
                   for x in (account_digest, policy_digest))):
        raise ValueError("exact external dispatch binding required")
    dbpath = root / "state_5.sqlite"
    topology = index.verify(dbpath, index_digest)
    journal_key = hashlib.sha256((issue + "\n" + at).encode()).hexdigest()
    journal = document(read(root, "app-server/" + journal_key + ".json", journal_digest, 1024 * 1024))
    if (type(journal) is not dict or type(journal.get("schema")) is not int or journal["schema"] != 1
            or tuple(journal.get(key) for key in ("issue", "at", "workspace", "codex_home", "account", "policy"))
            != (issue, at, recorded_workspace, recorded_home, account_digest, policy_digest)
            or journal.get("phase") != "process_reaped" or journal.get("terminal_status") != "completed"
            or journal.get("error_code") is not None):
        raise ValueError("unsupported or mismatched dispatch journal")
    thread, turn = journal.get("thread_id"), journal.get("turn_id")
    if any(type(x) is not str or not index.THREAD.fullmatch(x) for x in (thread, turn)):
        raise ValueError("invalid dispatch identities")
    if journal.get("prior_thread_id") not in (None, thread):
        raise ValueError("prior thread mismatch")
    with closing(sqlite3.connect(dbpath.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        rows = db.execute("SELECT id,cwd,rollout_path,archived FROM threads LIMIT ?",
                          (index.MAX_THREADS + 1,)).fetchall()
    if len(rows) != topology["thread_count"]:
        raise ValueError("index inventory changed")
    if type(rollout_digests) is not dict or len(rollout_digests) != len(rows):
        raise ValueError("complete explicit rollout digests required")
    seen = set()
    bound = False
    for identity, cwd, rollout, archived in rows:
        original = absolute(rollout)
        absolute(cwd)
        try:
            relative = original.relative_to(home).as_posix()
        except ValueError:
            raise ValueError("rollout outside recorded home") from None
        parts = PurePosixPath(relative).parts
        if (len(parts) < 2 or parts[0] != ("archived_sessions" if archived else "sessions")
                or not parts[-1].startswith("rollout-") or not parts[-1].endswith(".jsonl")
                or relative in seen or relative not in rollout_digests):
            raise ValueError("unsupported or ambiguous rollout path")
        seen.add(relative)
        raw = read(root, relative, rollout_digests[relative], MAX_ROLLOUT)
        if not raw.endswith(b"\n"):
            raise ValueError("incomplete rollout tail")
        lines = raw.splitlines()
        if not lines or len(lines) > MAX_ROWS:
            raise ValueError("rollout row bound")
        starts, completes = [], []
        for ordinal, line in enumerate(lines):
            if len(line) > MAX_LINE:
                raise ValueError("rollout line bound")
            row = document(line)
            if type(row) is not dict or type(row.get("type")) is not str or type(row.get("payload")) is not dict:
                raise ValueError("invalid rollout envelope")
            payload = row["payload"]
            if ordinal == 0:
                if (row["type"] != "session_meta" or payload.get("id") != identity
                        or payload.get("cwd") != cwd or payload.get("history_mode", "legacy") != "legacy"):
                    raise ValueError("rollout metadata mismatch or unsupported history mode")
            elif row["type"] == "session_meta":
                raise ValueError("duplicate session metadata")
            if identity == thread and row["type"] == "event_msg" and payload.get("turn_id") == turn:
                kind = payload.get("type")
                if kind in ("task_started", "turn_started"):
                    starts.append(ordinal)
                elif kind in ("task_complete", "turn_complete"):
                    if payload.get("error") is not None:
                        raise ValueError("terminal error conflict")
                    completes.append(ordinal)
                elif kind == "turn_aborted":
                    raise ValueError("terminal abort conflict")
        if identity == thread:
            if cwd != str(workspace) or len(starts) != 1 or len(completes) != 1 or starts[0] >= completes[0]:
                raise ValueError("exact completed turn/workspace not proven")
            bound = True
    if not bound or seen != set(rollout_digests):
        raise ValueError("unresolved rollout or dispatch binding")
    # Recheck all selected bytes; no path or identity is emitted in result.
    index.verify(dbpath, index_digest)
    read(root, "app-server/" + journal_key + ".json", journal_digest, 1024 * 1024)
    for path, digest in rollout_digests.items():
        read(root, path, digest, MAX_ROLLOUT)
    return {"status": "staged-legacy-rollout-binding-verified", "thread_count": len(rows),
            "matched_completed_turn": True, "session_rollouts_verified": True,
            "account_digest_matched": True, "resume_authorized": False,
            "lease_reconciled": False, "original_process_cleanup_verified": False,
            "production_last_good": False, "backup_admitted": False}
