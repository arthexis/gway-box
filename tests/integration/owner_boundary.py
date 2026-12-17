"""Run actual owner admission contracts with a Box capture, in disposable CI.

No AgentOps tasks, CLI, services, real node state or production authority.
"""
from contextlib import closing, contextmanager
import hashlib
import importlib.util
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
from unittest.mock import patch

from gway_remote.node_exec_worker import Jobs
from gway_remote import node_exec_update_gate as gate
from gway_agent_ops import workspace_access, background
from ocpp_csms.evidence import backup as csms_backup
from ocpp_csms.evidence.store import EventStore

ROOT=Path(__file__).resolve().parents[2]

def load(name):
    spec=importlib.util.spec_from_file_location(name,ROOT/"scripts"/(name+".py"))
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def main():
    assert os.geteuid()!=0 and {name for _,name in socket.if_nameindex()}=={"lo"}
    snapshot, restore, coordinated = (load(n) for n in ("snapshot-sqlite","restore-sqlite","coordinated-snapshot-fixture"))
    with tempfile.TemporaryDirectory(prefix="box-owner-boundary-") as tmp:
        root=Path(tmp)
        dispatch,tasks,broker=(root/name for name in ("dispatch","background","broker"))
        for folder in (dispatch,tasks,broker):
            folder.mkdir(mode=0o700)
        (dispatch/"requests").mkdir(mode=0o700)
        for path in (dispatch/"requests/submission.lock",tasks/"registry.lock",tasks/"worker.lock"):
            path.touch(mode=0o600)
        jobs=Jobs(root/"jobs.sqlite3",max_active=1)
        token="b"*32
        assert jobs.try_freeze_idle_for_maintenance(token)
        storage=root/"storage"
        store=EventStore(storage/"schemas"/str(csms_backup.CURRENT_SCHEMA_VERSION))
        lock=root/"csms-deploy.lock"
        lock.touch(mode=0o600)
        source={}
        for name in ("codex","execution"):
            source[name]=root/(name+".db")
            with closing(sqlite3.connect(source[name])) as db,db:
                db.execute("CREATE TABLE fixture(thread TEXT,turn TEXT)")
                db.execute("INSERT INTO fixture VALUES ('fixture-thread','fixture-turn')")
        def blocked():
            try:
                with workspace_access.writer("arthexis/fixture",actor="terminal",root=dispatch):
                    raise AssertionError("cooperating workspace writer crossed boundary")
            except BlockingIOError:
                pass
            try:
                with background._lock(tasks/"registry.lock",nonblocking=True):
                    raise AssertionError("background registry crossed boundary")
            except BlockingIOError:
                pass
            assert jobs.maintenance_gate_idle(token)
        @contextmanager
        def boundary():
            with gate.owner_scope_fixture(token,jobs=jobs,dispatch_root=dispatch,
                        background_root=tasks,broker_state_dir=broker) as proof:
                assert proof["owner_dispatch_scope_held"] and proof["owner_background_scope_held"]
                assert not proof["backup_admitted"]
                yield
                if not gate.maintenance_scope_status(token,jobs=jobs,broker_state_dir=broker)["remote_scope_ready"]:
                    raise ValueError("owner scope changed before publication")
        def capture(name,path):
            blocked()
            return snapshot.snapshot(source[name],path)
        def verify(paths):
            blocked()
            results=[]
            target=root/"restored"
            target.mkdir(mode=0o700,exist_ok=True)
            for name,path in paths.items():
                out=target/(name+".db")
                restore.restore(path,out,hashlib.sha256(path.read_bytes()).hexdigest())
                with closing(sqlite3.connect(out.as_uri()+"?mode=ro",uri=True)) as db:
                    results.append(db.execute("SELECT thread,turn FROM fixture").fetchall())
            return results==[[("fixture-thread","fixture-turn")]]*2
        # Only runtime observations are simulated. Existing owner locks,
        # Remote SQLite gate, snapshots and restore operations are real.
        with patch.object(gate,"units_drained",return_value=True),patch.object(gate,"legacy_dispatchers_drained",return_value=True):
            captures={name:(lambda path,name=name:capture(name,path)) for name in source}
            receipt=coordinated.capture_fixture_set(root/"group",captures,boundary=boundary(),verify_restored=verify)
            assert receipt["fixture_restore_invariant_verified"] and not receipt["production_last_good"]
            assert (root/"group/receipt.json").is_file()
            # Actual CSMS owner adapter composes schema handoff while held.
            with patch.object(csms_backup,"_owner_deploy_lock",return_value=lock),patch.object(csms_backup,"active_storage",return_value=store.data_dir):
                schema=gate.capture_owner_schema_fixture(token,jobs=jobs,storage_root=storage,destination=root/"csms.db",
                           dispatch_root=dispatch,background_root=tasks,broker_state_dir=broker)
                assert schema["canonical_schema_handoff_capture_verified"] and not schema["backup_admitted"]
            # A failed final observation must leave no published group receipt.
            original=gate.maintenance_scope_status
            calls=0
            def changed(*args,**kwargs):
                nonlocal calls
                calls+=1
                result=original(*args,**kwargs)
                if calls>=3:
                    return {**result,"remote_scope_ready":False}
                return result
            with patch.object(gate,"maintenance_scope_status",side_effect=changed):
                try:
                    coordinated.capture_fixture_set(root/"deferred",captures,boundary=boundary(),verify_restored=lambda paths:True)
                except ValueError as exc:
                    assert "owner scope changed" in str(exc)
                else:
                    raise AssertionError("changed owner scope published")
            assert not (root/"deferred/receipt.json").exists()
            # Existing owner release only; no forced unlock or clearing.
            assert jobs.maintenance_gate_idle(token)
            jobs.thaw_admission(token)
        with background._lock(tasks/"registry.lock",nonblocking=True):
            pass
        # Abrupt child exit while holding the original owner context. The
        # durable Remote gate must survive the loss of process-scoped flocks.
        crash_token="c"*32
        pid=os.fork()
        if pid==0:
            try:
                child_jobs=Jobs(root/"jobs.sqlite3",max_active=1)
                assert child_jobs.try_freeze_idle_for_maintenance(crash_token)
                with patch.object(gate,"units_drained",return_value=True),patch.object(gate,"legacy_dispatchers_drained",return_value=True):
                    with gate.owner_scope_fixture(crash_token,jobs=child_jobs,dispatch_root=dispatch,
                                    background_root=tasks,broker_state_dir=broker):
                        partial=root/"interrupted"
                        partial.mkdir(mode=0o700)
                        snapshot.snapshot(source["codex"],partial/"codex.snapshot")
                        os._exit(73)
            except BaseException:
                os._exit(74)
            os._exit(75)
        _,status=os.waitpid(pid,0)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==73
        reopened=Jobs(root/"jobs.sqlite3",max_active=1)
        assert reopened.maintenance_gate_idle(crash_token)
        assert not reopened.try_freeze_idle_for_maintenance(crash_token)
        assert not reopened.try_freeze_idle_for_maintenance("d"*32)
        try:
            reopened.thaw_admission("d"*32)
        except RuntimeError:
            pass
        else:
            raise AssertionError("foreign owner thawed interrupted gate")
        partial=root/"interrupted"
        assert (partial/"codex.snapshot").is_file() and not (partial/"receipt.json").exists()
        prior=(partial/"codex.snapshot").read_bytes()
        with background._lock(tasks/"registry.lock",nonblocking=True):
            pass
        # Fixture owner explicitly checks the exact surviving gate and
        # incomplete staging. No inference from lock release alone.
        assert reopened.maintenance_gate_idle(crash_token)
        # Reacquire existing owner scope; new incompatible work defers thaw.
        with patch.object(gate,"units_drained",return_value=True),patch.object(gate,"legacy_dispatchers_drained",return_value=True):
            with background._lock(tasks/"registry.lock",nonblocking=True):
                try:
                    with gate.owner_scope_fixture(crash_token,jobs=reopened,dispatch_root=dispatch,
                                    background_root=tasks,broker_state_dir=broker):
                        raise AssertionError("reconciliation crossed held owner lock")
                except BlockingIOError:
                    pass
            assert reopened.maintenance_gate_idle(crash_token)
            with gate.owner_scope_fixture(crash_token,jobs=reopened,dispatch_root=dispatch,
                            background_root=tasks,broker_state_dir=broker) as proof:
                assert proof["owner_background_scope_held"] and not proof["backup_admitted"]
                assert (partial/"codex.snapshot").read_bytes()==prior
                assert not (partial/"receipt.json").exists()
                reopened.thaw_admission(crash_token)
        assert (partial/"codex.snapshot").read_bytes()==prior
        assert not (partial/"receipt.json").exists()
        # Recheck manager evidence through the existing owner gate: a
        # negative observation must not permit reconciliation or capture.
        final_token="e"*32
        assert reopened.try_freeze_idle_for_maintenance(final_token)
        with patch.object(gate,"units_drained",return_value=False),patch.object(gate,"legacy_dispatchers_drained",return_value=True):
            try:
                with gate.owner_scope_fixture(final_token,jobs=reopened,dispatch_root=dispatch,
                                background_root=tasks,broker_state_dir=broker):
                    raise AssertionError("unverified supervisor cleanup accepted")
            except ValueError:
                pass
        assert reopened.maintenance_gate_idle(final_token)
        with patch.object(gate,"units_drained",return_value=True),patch.object(gate,"legacy_dispatchers_drained",return_value=True):
            with gate.owner_scope_fixture(final_token,jobs=reopened,dispatch_root=dispatch,
                            background_root=tasks,broker_state_dir=broker):
                reopened.thaw_admission(final_token)
        print("Unverified supervisor cleanup defers exact-owner reconciliation")
        print("Abrupt fixture owner exit: durable gate preserved, wrong-owner thaw rejected, incomplete snapshot retained")
        print("Box exact owner gate: real scoped capture/restore, CSMS handoff, conflict and final-recheck deferral passed")

if __name__=="__main__":
    main()
