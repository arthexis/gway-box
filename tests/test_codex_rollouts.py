from contextlib import closing
import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path
import sqlite3
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

snapshot, restore, verify = (load(n) for n in ("snapshot-sqlite", "restore-sqlite", "verify-codex-rollouts"))
A = "11111111-1111-1111-1111-111111111111"
B = "22222222-2222-2222-2222-222222222222"
TURN = "33333333-3333-3333-3333-333333333333"
HOME, WORK = "/fixture/original/codex", "/fixture/original/workspace"
ISSUE, AT = "fixture/repo#1", "2026-01-01T00:00:00Z"
REL_A, REL_B = "sessions/2026/01/01/rollout-a.jsonl", "archived_sessions/rollout-b.jsonl"

def write(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(raw)
    path.chmod(0o600)
    return hashlib.sha256(raw).hexdigest()

def line(kind, payload):
    return {"timestamp": AT, "type": kind, "payload": payload}

class RolloutTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.workspace = str(self.root / "workspace")
        self.stage = self.root / "stage"
        self.stage.mkdir(mode=0o700)
        self.args = {"recorded_home": HOME, "recorded_workspace": self.workspace, "issue": ISSUE, "at": AT,
                     "account_digest": "a"*64, "policy_digest": "b"*64}
        self.journal = {"schema": 1, "issue": ISSUE, "at": AT, "workspace": self.workspace, "codex_home": HOME,
                        "account": "a"*64, "policy": "b"*64, "phase": "process_reaped",
                        "thread_id": A, "turn_id": TURN, "prior_thread_id": None,
                        "terminal_status": "completed", "error_code": None}
        self.journal_path = self.stage / "app-server" / (hashlib.sha256((ISSUE+"\n"+AT).encode()).hexdigest()+".json")
        self.lines = [line("session_meta", {"id": A, "cwd": self.workspace}),
                      line("event_msg", {"type": "task_started", "turn_id": TURN}),
                      line("event_msg", {"type": "task_complete", "turn_id": TURN})]
        self.args["rollout_digests"] = {}
        self.write_rollout(REL_A, self.lines)
        self.write_rollout(REL_B, [line("session_meta", {"id": B, "cwd": self.workspace})])
        self.write_journal()
        source = self.root / "source.sqlite"
        with closing(sqlite3.connect(source)) as db, db:
            db.execute("CREATE TABLE threads(id TEXT, attached_thread_parent_id TEXT, archived INTEGER, cwd TEXT, rollout_path TEXT)")
            db.executemany("INSERT INTO threads VALUES (?,?,?,?,?)",
                           [(A, B, 0, self.workspace, HOME+"/"+REL_A), (B, None, 1, self.workspace, HOME+"/"+REL_B)])
        snap = self.root / "snapshot.sqlite"
        receipt = snapshot.snapshot(source, snap)
        self.args["index_digest"] = receipt["sha256"]
        restore.restore(snap, self.stage/"state_5.sqlite", receipt["sha256"])

    def write_rollout(self, rel, lines):
        raw = b"".join(json.dumps(x).encode()+b"\n" for x in lines)
        # Copy actual fixture bytes into stage rather than interpreting actions.
        source = self.root / ("source-" + Path(rel).name)
        digest = write(source, raw)
        self.args["rollout_digests"][rel] = write(self.stage/rel, source.read_bytes())
        self.assertEqual(digest, self.args["rollout_digests"][rel])

    def write_journal(self):
        self.args["journal_digest"] = write(self.journal_path, json.dumps(self.journal).encode())

    def check(self):
        return verify.verify(self.stage, **self.args)

    def test_restored_exact_completed_turn(self):
        before = {p: p.read_bytes() for p in self.stage.rglob("*") if p.is_file()}
        result = self.check()
        self.assertTrue(result["matched_completed_turn"])
        self.assertFalse(result["resume_authorized"])
        self.assertFalse(result["lease_reconciled"])
        self.assertNotIn(A, str(result))
        self.assertEqual(before, {p: p.read_bytes() for p in before})

    def test_mismatched_thread(self):
        self.lines[0]["payload"]["id"] = B
        self.write_rollout(REL_A, self.lines)
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_workspace(self):
        self.lines[0]["payload"]["cwd"] = "/wrong"
        self.write_rollout(REL_A, self.lines)
        with self.assertRaises(ValueError):
            self.check()

    def test_duplicate_terminal(self):
        self.write_rollout(REL_A, self.lines + [self.lines[-1]])
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_account_or_policy(self):
        for key in ("account", "policy"):
            old = self.journal[key]
            self.journal[key] = "c"*64
            self.write_journal()
            with self.assertRaises(ValueError):
                self.check()
            self.journal[key] = old
        self.write_journal()

    def test_unconfirmed_journal(self):
        self.journal["phase"] = "acknowledged"
        self.write_journal()
        with self.assertRaises(ValueError):
            self.check()

    def test_paginated_mode_deferred(self):
        self.lines[0]["payload"]["history_mode"] = "paginated"
        self.write_rollout(REL_A, self.lines)
        with self.assertRaises(ValueError):
            self.check()

    def paginated(self):
        self.lines[0]["payload"]["history_mode"] = "paginated"
        for i, row in enumerate(self.lines):
            row["ordinal"] = i
        self.write_rollout(REL_A, self.lines)
        parts = (self.stage/REL_A).read_bytes().splitlines(keepends=True)
        history = self.root/"projection.sqlite"
        with closing(sqlite3.connect(history)) as db, db:
            db.execute("CREATE TABLE thread_history_projection_state(thread_id TEXT PRIMARY KEY,next_rollout_byte_offset INTEGER,next_rollout_ordinal INTEGER)")
            db.execute("CREATE TABLE thread_turns(thread_id TEXT,turn_id TEXT,rollout_ordinal INTEGER,rollout_byte_offset INTEGER,rollout_end_ordinal INTEGER,rollout_end_byte_offset INTEGER,status TEXT,error_json TEXT)")
            db.execute("INSERT INTO thread_history_projection_state VALUES (?,?,?)", (A, sum(map(len,parts)), 3))
            db.execute("INSERT INTO thread_turns VALUES (?,?,?,?,?,?,?,?)", (A, TURN, 1, len(parts[0]), 2, sum(map(len,parts)), "completed", None))
        snap = self.root/"projection-snapshot.sqlite"
        receipt = snapshot.snapshot(history,snap)
        self.args["history_digest"] = receipt["sha256"]
        restore.restore(snap,self.stage/"thread-history.sqlite",receipt["sha256"])

    def test_paginated_exact_checkpoint_and_turn(self):
        self.paginated()
        result = self.check()
        self.assertTrue(result["projection_checkpoint_verified"])
        self.assertFalse(result["complete_history_projection_verified"])
        self.assertFalse(result["resume_authorized"])

    def test_paginated_projection_skew(self):
        self.paginated()
        path = self.stage/"thread-history.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE thread_history_projection_state SET next_rollout_ordinal=2")
        self.args["history_digest"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            self.check()

    def test_paginated_turn_offset_skew(self):
        self.paginated()
        path = self.stage/"thread-history.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE thread_turns SET rollout_byte_offset=0")
        self.args["history_digest"] = hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):
            self.check()

    def test_combined_actual_git_workspace_and_paginated_dispatch(self):
        self.paginated()
        workspace = Path(self.workspace)
        workspace.mkdir(mode=0o700)
        env = {"PATH":os.environ["PATH"],"HOME":str(self.root),"GIT_CONFIG_NOSYSTEM":"1",
               "GIT_CONFIG_GLOBAL":"/dev/null","GIT_OPTIONAL_LOCKS":"0","LC_ALL":"C"}
        def git(path,*args):
            return subprocess.check_output(["git","-C",str(path),*args],env=env,timeout=10)
        git(workspace,"init","-q")
        git(workspace,"config","user.name","Fixture")
        git(workspace,"config","user.email","fixture@example.invalid")
        (workspace/"work.txt").write_text("committed")
        git(workspace,"add","work.txt")
        git(workspace,"commit","-qm","fixture")
        (workspace/"work.txt").write_text("staged")
        git(workspace,"add","work.txt")
        (workspace/"work.txt").write_text("unfinished")
        expected = git(workspace,"status","--porcelain=v1")
        captured = self.root/"captured"
        result = load("capture-stable-resource").capture(workspace,captured,kind="worktree")
        target = self.root/"restored-workspace"
        # A valid dispatch may not bind to a capture of another workspace.
        wrong = dict(self.args)
        wrong["recorded_workspace"] = "/fixture/other"
        with self.assertRaises(ValueError):
            verify.restore_bound_workspace(self.stage,captured/"capture",target,
                                           result["receipt_sha256"],**wrong)
        self.assertFalse(target.exists())
        bound = verify.restore_bound_workspace(self.stage,captured/"capture",target,
                                               result["receipt_sha256"],**self.args)
        self.assertEqual(git(target,"status","--porcelain=v1"),expected)
        self.assertEqual((target/"work.txt").read_text(),"unfinished")
        self.assertTrue(bound["dispatch"]["projection_checkpoint_verified"])
        self.assertFalse(bound["resume_authorized"])
        self.assertFalse(bound["lease_reconciled"])
        # A capture of another repository with valid bytes must also fail.
        other = self.root/"other"
        other.mkdir(mode=0o700)
        git(other,"init","-q")
        other_capture = self.root/"other-capture"
        second = load("capture-stable-resource").capture(other,other_capture,kind="worktree")
        rejected = self.root/"rejected"
        with self.assertRaises(ValueError):
            verify.restore_bound_workspace(self.stage,other_capture/"capture",rejected,
                                           second["receipt_sha256"],**self.args)
        self.assertFalse(rejected.exists())

    def test_wrong_digest(self):
        self.args["rollout_digests"][REL_A] = "0"*64
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_rollout(self):
        del self.args["rollout_digests"][REL_B]
        with self.assertRaises(ValueError):
            self.check()

    def test_truncated_tail(self):
        path = self.stage/REL_A
        self.args["rollout_digests"][REL_A] = write(path, path.read_bytes()[:-1])
        with self.assertRaises(ValueError):
            self.check()

if __name__ == "__main__":
    unittest.main()
