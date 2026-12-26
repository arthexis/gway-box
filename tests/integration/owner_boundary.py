"""Run actual owner admission contracts with a Box capture, in disposable CI.

No AgentOps tasks, CLI, services, real node state or production authority.
"""
from contextlib import ExitStack, closing, contextmanager
import fcntl
import hashlib
import json
import importlib.util
import os
import pwd
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from gway_remote.node_exec_worker import Jobs
from gway_remote import node_exec_update_gate as gate, node_exec_identity, mcp_deployment_broker
from gway_agent_ops import workspace_access, background, coordination, dispatch as owner_dispatch
from gway_agent_ops import maintenance_boundary as owner_boundary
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
    # Selected resources must be outside volatile roots, including /tmp.
    # Keep the disposable owner HOME under the runner account like the
    # coordinator fixture, before redirecting the installed selectors.
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix="box-owner-boundary-") as tmp, ExitStack() as selectors:
        root=Path(tmp)
        uid=os.getuid()
        real=pwd.getpwuid(uid)
        home=root/"home"
        canonical=home/".local/share/gway-agent-ops"
        dispatch,tasks=canonical/"dispatch",canonical/"background"
        broker,ledger_root=root/"broker",root/"executor"
        for folder in (dispatch,tasks,broker,ledger_root):
            folder.mkdir(mode=0o700,parents=True)
        (dispatch/"requests").mkdir(mode=0o700)
        for path in (dispatch/"requests/submission.lock",tasks/"registry.lock",tasks/"worker.lock"):
            path.touch(mode=0o600)
        jobs=Jobs(ledger_root/"jobs.sqlite3",max_active=1)
        token="b"*32
        assert jobs.try_freeze_idle_for_maintenance(token)
        storage=root/"storage"
        store=EventStore(storage/"schemas"/str(csms_backup.CURRENT_SCHEMA_VERSION))
        lock=root/"csms-deploy.lock"
        lock.touch(mode=0o600)
        source={}
        source_root=root/"scope-sources"
        source_root.mkdir(mode=0o700)
        for name in ("codex","execution"):
            source[name]=source_root/(name+".db")
            with closing(sqlite3.connect(source[name])) as db,db:
                db.execute("CREATE TABLE fixture(thread TEXT,turn TEXT)")
                db.execute("INSERT INTO fixture VALUES ('fixture-thread','fixture-turn')")
        # Exercise the real canonical identity validation and original locks.
        # Only the installed selectors are redirected to private fixture state;
        # the actual non-root UID, filesystem identity and gate remain real.
        account=SimpleNamespace(pw_uid=uid,pw_name=real.pw_name,pw_dir=str(home))
        for target,name,value in (
                (node_exec_identity,"selected_user",real.pw_name),
                (node_exec_identity,"validated_account",account),
                (node_exec_identity,"state_dir",ledger_root),
                (owner_boundary.pwd,"getpwuid",account),
                (Path,"home",home),
                (coordination,"load_config",None)):
            selectors.enter_context(patch.object(target,name,return_value=value))
        for target,name,value in (
                (mcp_deployment_broker,"STATE_DIR",broker),
                (owner_dispatch,"DEFAULT_STATE",dispatch),
                (background,"STATE",tasks)):
            selectors.enter_context(patch.object(target,name,value))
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
                assert proof["canonical_owner_identity_verified"]
                assert not proof["operator_deploy_lock_held"] and not proof["root_package_lock_held"]
                assert proof["owner_identity"]["uid"]==uid
                yield proof
                # A fresh held proof, not only an idle ledger observation.
                proof.recheck()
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
        # The runtime observations/selectors are simulated. Existing owner
        # locks, Remote SQLite gate, snapshots and restore operations are real.
        with patch.object(gate,"units_drained",return_value=True),patch.object(gate,"legacy_dispatchers_drained",return_value=True):
            # Same installed dispatcher in both modes, with the existing
            # Remote/AgentOps owner proof held and rechecked during capture.
            sys.path.insert(0, str(ROOT / "tests"))
            try:
                from test_live_capture import LiveCapture
            finally:
                sys.path.pop(0)
            for mode in ("manual", "scheduled"):
                case = LiveCapture("test_" + mode)
                try:
                    case.setUp()
                    case.boundary = boundary
                    case.blocked = blocked
                    case.success(mode)
                finally:
                    case.doCleanups()
                assert jobs.maintenance_gate_idle(token)
            captures={name:(lambda path,name=name:capture(name,path)) for name in source}
            # Noncanonical input cannot acquire the original owner scope.
            try:
                with gate.owner_scope_fixture(token,jobs=jobs,dispatch_root=root,
                        background_root=tasks,broker_state_dir=broker):
                    raise AssertionError("noncanonical owner root admitted")
            except ValueError as exc:
                assert "canonical selected owner state roots" in str(exc)
            receipt=coordinated.capture_fixture_set(root/"group",captures,boundary=boundary(),verify_restored=verify)
            assert receipt["fixture_restore_invariant_verified"] and not receipt["production_last_good"]
            assert (root/"group/receipt.json").is_file()
            # Exercise the selected graph supervisor using the actual held
            # owner context, not an independent fixture reservation.
            supervisor=load("recovery-supervisor")
            inventory={"schema_version":1,"box_id":"gway-fixture-owner",
                "resources":[{"id":name,"owner":"agentops","method":"sqlite","scope":"disposable owner store"}
                             for name in source],
                "groups":[{"id":"developer-continuation","members":list(source),
                           "required_evidence":"same restored thread and turn"}],
                "unresolved":["production owner resources not asserted"]}
            dependencies={"schema_version":1,"box_id":inventory["box_id"],
                          "groups":[{"id":"developer-continuation","requires":[]}]}
            def scope(directory,attempt):
                return gate.owner_scope_fixture(token,jobs=jobs,dispatch_root=dispatch,
                            background_root=tasks,broker_state_dir=broker)
            def coupled(paths,requires):
                blocked()
                assert not requires
                results=[]
                for path in paths.values():
                    with closing(sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
                        results.append(db.execute("SELECT thread,turn FROM fixture").fetchall())
                return results==[[("fixture-thread","fixture-turn")]]*2
            staged=supervisor.stage_fixture_generation(root/"graph",source_root=source_root,
                inventory=inventory,dependencies=dependencies,sources=source,owner_adapters={},
                scopes={"developer-continuation":scope},verifiers={"developer-continuation":coupled})
            assert staged["fixture_selected_graph_verified"] and not staged["backup_admitted"]
            assert (root/"graph/receipt.json").is_file()
            # Actual CSMS owner adapter composes schema handoff while held.
            def active_storage(**kwargs):
                # Both the Remote/AgentOps context and the canonical CSMS
                # handoff lock must actually remain held during observation.
                for held in (dispatch/"requests/submission.lock",tasks/"registry.lock",lock):
                    with held.open("r+") as stream:
                        try:
                            fcntl.flock(stream,fcntl.LOCK_EX|fcntl.LOCK_NB)
                        except BlockingIOError:
                            pass
                        else:
                            raise AssertionError("owner lock not held during CSMS capture")
                return store.data_dir
            with patch.object(csms_backup,"_owner_deploy_lock",return_value=lock),patch.object(csms_backup,"active_storage",side_effect=active_storage):
                schema=gate.capture_owner_schema_fixture(token,jobs=jobs,storage_root=storage,destination=root/"csms.db",
                           dispatch_root=dispatch,background_root=tasks,broker_state_dir=broker)
                assert schema["canonical_schema_handoff_capture_verified"] and not schema["backup_admitted"]
                assert schema["owner_capture_receipt_preserved"] and not schema["production_last_good"]
                owner=schema["owner_schema_snapshot"]
                assert owner["canonical_schema_handoff_verified"] and owner["standalone_database_verified"]
                assert not owner["active_schema_handoff_verified"] and not owner["noncooperating_cutover_excluded"]
                assert not owner["writer_admission_frozen"]
                receipt=json.loads((root/"csms.db.capture.json").read_text())
                assert receipt=={"version":1,"sha256":owner["sha256"],"bytes":owner["bytes"]}
                assert csms_backup.reconcile_snapshot(root/"csms.db")["standalone_database_verified"]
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
                    assert "managed Remote scope changed" in str(exc)
                else:
                    raise AssertionError("changed owner scope published")
            assert not (root/"deferred/receipt.json").exists()
            assert (root/"deferred/codex.snapshot").is_file()  # recheck after capture, not early denial
            # Replacement of a cooperating owner inode must also prevent
            # sealing the Box fixture, even when the Remote ledger stays idle.
            original_lock=dispatch/"requests/submission.lock"
            parked=original_lock.with_suffix(".original")
            def replaced_after_capture(paths):
                original_lock.rename(parked)
                original_lock.touch(mode=0o600)
                return True
            try:
                try:
                    coordinated.capture_fixture_set(root/"replaced",captures,boundary=boundary(),
                                                    verify_restored=replaced_after_capture)
                except ValueError as exc:
                    assert "identity changed" in str(exc)
                else:
                    raise AssertionError("replaced owner identity published")
                assert not (root/"replaced/receipt.json").exists()
                assert jobs.maintenance_gate_idle(token)
            finally:
                if parked.exists():
                    original_lock.unlink()
                    parked.rename(original_lock)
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
                child_jobs=Jobs(ledger_root/"jobs.sqlite3",max_active=1)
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
        reopened=Jobs(ledger_root/"jobs.sqlite3",max_active=1)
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
        # Exercise the existing owner parser against disposable OS evidence.
        observation_token="f"*32
        assert reopened.try_freeze_idle_for_maintenance(observation_token)
        cgroups=root/"fixture-cgroups"
        uid=os.geteuid()
        manager=cgroups/"user.slice"/("user-%d.slice"%uid)/("user@%d.service"%uid)
        unit=manager/"app.slice"/("gway-exec-"+"1"*32+".service")
        unit.mkdir(parents=True,mode=0o700)
        events=unit/"cgroup.events"
        observations={"manager":"","legacy":"","failure":None}
        actual_run=subprocess.run
        def observe(command,*args,**kwargs):
            if command[:3]==["systemctl","--user","list-units"]:
                assert command[-1]=="gway-exec-*.service" and kwargs["timeout"]==5
                if observations["failure"]=="manager":
                    raise subprocess.TimeoutExpired(command,5)
                return subprocess.CompletedProcess(command,0,observations["manager"],"")
            if command==["ps","-u",str(uid),"-o","args="]:
                if observations["failure"]=="legacy":
                    raise subprocess.CalledProcessError(1,command)
                return subprocess.CompletedProcess(command,0,observations["legacy"],"")
            return actual_run(command,*args,**kwargs)
        with (patch.object(gate.w,"CGROUP_ROOT",cgroups),
              patch.object(gate.w,"_cgroup_identity",return_value=("fixture-boot","fixture-ns")),
              patch.object(gate.w,"user_manager_env",return_value={"PATH":"/usr/bin"}),
              patch.object(gate.subprocess,"run",side_effect=observe)):
            def status():
                result=gate.maintenance_scope_status(observation_token,jobs=reopened,broker_state_dir=broker)
                assert not result["backup_admitted"]
                assert reopened.maintenance_gate_idle(observation_token)
                return result
            # Empty manager output cannot override residual kernel work.
            for content in ("populated 1\n","frozen 0\n","populated 0\npopulated 1\n"):
                events.write_text(content)
                assert not status()["remote_scope_ready"]
                try:
                    with gate.owner_scope_fixture(observation_token,jobs=reopened,dispatch_root=dispatch,
                                    background_root=tasks,broker_state_dir=broker):
                        raise AssertionError("unproven cgroup cleanup accepted")
                except ValueError:
                    pass
            events.unlink()
            assert not status()["remote_scope_ready"]
            events.write_text("populated 0\n")
            observations["manager"]=unit.name+" loaded active running fixture"
            assert not status()["remote_scope_ready"]
            observations["manager"]=""
            observations["legacy"]="python -m gway_remote.node_exec_protocol"
            assert not status()["remote_scope_ready"]
            observations["legacy"]=""
            for failure in ("manager","legacy"):
                observations["failure"]=failure
                assert not status()["remote_scope_ready"]
            observations["failure"]=None
            assert status()["remote_scope_ready"]
        # Fixture-only exact-owner release, not production authorization.
        with patch.object(gate,"units_drained",return_value=True),patch.object(gate,"legacy_dispatchers_drained",return_value=True):
            with gate.owner_scope_fixture(observation_token,jobs=reopened,dispatch_root=dispatch,
                            background_root=tasks,broker_state_dir=broker):
                reopened.thaw_admission(observation_token)
        # Integrate the actual owner gate and original operator lock with
        # the new durable partial reservation (no real selected-node state).
        reservation=load("recovery-owner-reservation")
        reserve_dir,operator_dir=root/"reservation-state",root/"operator-state"
        for directory in (reserve_dir,operator_dir):
            directory.mkdir(mode=0o700)
        (operator_dir/"deploy.lock").touch(mode=0o600)
        request_id="8"*32
        with ExitStack() as resources:
            state_fd=os.open(reserve_dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            resources.callback(os.close,state_fd)
            operator_fd=os.open(operator_dir,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            resources.callback(os.close,operator_fd)
            resources.enter_context(patch.object(gate,"units_drained",return_value=True))
            resources.enter_context(patch.object(gate,"legacy_dispatchers_drained",return_value=True))
            with reservation._hold_operator_lock(operator_fd,uid) as operator_check:
                def scope(exact_token):
                    return gate.owner_scope_fixture(exact_token,jobs=reopened,dispatch_root=dispatch,
                                background_root=tasks,broker_state_dir=broker)
                with reservation._hold(state_fd=state_fd,state_check=lambda:True,
                            operator_check=operator_check,jobs=reopened,owner_scope=scope,
                            request_id=request_id,policy_sha256="1"*64,selection_sha256="2"*64,
                            uid=uid) as held:
                    witness=held.recheck()
                    assert witness["remote_agentops_scope_held"] and witness["operator_deploy_lock_held"]
                    assert not witness["root_package_lock_held"] and not witness["backup_admitted"]
                    active=json.loads((reserve_dir/"active.json").read_text())
                    assert reopened.maintenance_gate_idle(active["private_gate_token"])
                    assert not reopened.try_freeze_idle_for_maintenance("9"*32)
                    try:
                        with reservation._hold_operator_lock(operator_fd,uid):
                            raise AssertionError("operator lock crossed real reservation")
                    except reservation.Deferred:
                        pass
                    # Capture a disposable database using the actual Box
                    # native SQLite backup and independent restore primitive.
                    captured,restored=root/"reservation.snapshot",root/"reservation.restored"
                    receipt=snapshot.snapshot(source["codex"],captured)
                    checked=restore.restore(captured,restored,receipt["sha256"])
                    assert checked["restore_tested"]
                    with closing(sqlite3.connect(restored.as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
                        assert db.execute("SELECT * FROM fixture").fetchone()==("fixture-thread","fixture-turn")
                    held.recheck()
                assert not (reserve_dir/"active.json").exists()
                terminal=(reserve_dir/("receipt-"+request_id+".json")).read_text()
                assert active["private_gate_token"] not in terminal
                assert json.loads(terminal)["outcome"]=="released-after-verified-stage"
                assert reopened.try_freeze_idle_for_maintenance("9"*32)
                with scope("9"*32):
                    reopened.thaw_admission("9"*32)
        print("Durable partial reservation: actual owner gate, operator lock, native capture/restore and exact release")
        print("Actual owner observation parser: manager/cgroup disagreement, missing and malformed events, legacy process and unavailable observations defer")
        print("Unverified supervisor cleanup defers exact-owner reconciliation")
        print("Abrupt fixture owner exit: durable gate preserved, wrong-owner thaw rejected, incomplete snapshot retained")
        print("Box exact merged owner gate: canonical identity, scoped capture/restore, CSMS receipt, conflict and final-recheck deferral passed")

if __name__=="__main__":
    main()
