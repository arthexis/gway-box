"""Disposable application-owned fixtures, no manager, network, charger or block device."""
from pathlib import Path
import importlib.util
import tempfile
import sqlite3
from contextlib import closing
from ocpp_reports.replication import recovery as reports
from ocpp_reports.warehouse.schema import _schema
from ocpp_discover import recovery as discover_recovery
import json
from unittest.mock import Mock
import test_recovery_fleet as profiles
from unittest.mock import patch
import unittest

from ocpp_csms.evidence import backup
from ocpp_csms.evidence.store import EventStore
from ocpp_discover import handoff, redirect


def module(name):
    path = Path(__file__).resolve().parents[2]/"scripts"/(name+".py")
    spec = importlib.util.spec_from_file_location(name,path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


adapter = module("recovery-ocpp")


class Laboratory(unittest.TestCase):
    def test_owner_round_trip(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            stage, replay = root/"stage",root/"replay"
            stage.mkdir(mode=0o700)
            replay.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                adapter.Discovery(handoff,root,stage,stage)
            with self.assertRaises(ValueError):
                adapter.Evidence(backup,None,root,root,stage,30)
            storage = root/"storage"
            active = storage/"schemas"/str(backup.CURRENT_SCHEMA_VERSION)
            store = EventStore(active)
            transaction = store.commit_start("fixture",dict(connector_id=1,id_tag="fixture",
                meter_start=0,timestamp="2026-12-16T00:00:00Z"))
            lock = root/"deploy.lock"
            lock.touch(mode=0o600)
            db = adapter.Evidence(backup,module("restore-sqlite").restore,storage,stage,replay,30)
            with patch.object(backup,"_owner_deploy_lock",return_value=lock), patch.object(
                    backup,"active_storage",return_value=store.data_dir) as observation:
                pin = db.capture()
                self.assertGreaterEqual(observation.call_count,2)
            store.commit_transaction_evidence("fixture","StopTransaction",dict(
                transaction_id=transaction,meter_stop=100,timestamp="2026-12-16T00:01:00Z"))
            with self.assertRaises(ValueError):
                db.restore("0"*64)
            self.assertFalse(db.verify())
            db.restore(pin)
            self.assertTrue(db.verify())
            self.assertEqual(backup.reconcile_snapshot(db.target,expected_sha256=pin)
                             ["open_or_uncertain_transactions"],1)
            state = root/"discover"
            receipt = redirect.RedirectReceipt(interface="eth0",listen_port=9000,
                source_ip="192.168.129.182",destination_ips=["203.0.113.10"],
                requests=[redirect.WebSocketRequest("203.0.113.10","cloud.example","/ocpp/TEST")],
                captured_at="2026-10-04T04:00:00+00:00")
            handoff.persist_discovered(state,receipt)
            discovery = adapter.Discovery(handoff,state,stage,replay)
            digest = discovery.capture()
            with self.assertRaises(ValueError):
                discovery.restore("0"*64)
            self.assertFalse(discovery.verify())
            discovery.restore(digest)
            self.assertTrue(discovery.verify())
            self.assertEqual(handoff.load_discovered(state),receipt)
            with self.assertRaises(RuntimeError):
                discovery.restore(digest)
            self.rehearse_profile(root,storage,lock,store,state)

    def rehearse_profile(self,root,storage,lock,store,state):
        fixture = profiles.Fleet()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        config = fixture.fx.config
        stage,replay = root/"capture2",root/"replay2"
        stage.mkdir(mode=0o700)
        replay.mkdir(mode=0o700)
        owners = {
            "ocpp-csms":adapter.Evidence(backup,module("restore-sqlite").restore,storage,stage,replay,30),
            "ocpp-discover":adapter.Discovery(handoff,state,stage,replay),
        }
        for name,owner in owners.items():
            methods = {"transactions":"owner-contract"} if name=="ocpp-csms" else {"adaptation":"owner-contract"}
            config["profile"]["required"].append(name)
            config["profile"]["resources"][name] = list(methods)
            config["probes"][name] = dict(installation=[name],state=[name])
            (fixture.system/name).touch()
            folder = fixture.root/"providers"/name
            folder.mkdir()
            package = Path(adapter.__file__).read_bytes()
            row = json.loads((fixture.fx.provider/"manifest.json").read_bytes())
            row.update(id=name,requires=[profiles.discovery.BASE],resources=methods,
                       package_sha256=profiles.sha(package))
            raw = json.dumps(row).encode()
            owner.methods = methods
            owner.pins = dict(package_sha256=profiles.sha(package),manifest_sha256=profiles.sha(raw))
            config["catalog"][name] = owner.pins
            (folder/"manifest.json").write_bytes(raw)
            (folder/"package").write_bytes(package)
        fixture.release()
        plan = fixture.run_plan()
        with self.assertRaises(ValueError): fixture.run_plan("scheduled")
        base = profiles.discovery.BASE
        owners[base] = Mock(pins=plan["pins"][base],methods={"boot":"stable-tree"})
        owners[base].verify.return_value = True
        with patch.object(backup,"_owner_deploy_lock",return_value=lock), patch.object(
                backup,"active_storage",return_value=store.data_dir):
            result = profiles.fleet.rehearse(plan,owners)
        self.assertEqual(set(result["exercised"]),set(owners))
        self.assertFalse(result["admitted"] or result["restore_verified"])



from contextlib import contextmanager, ExitStack, redirect_stdout
from types import SimpleNamespace
import io
import os
import sys
import time
import test_recovery_installed as installed_case
import test_transfer_resume as restart_case


class InstalledOwner:
    def __init__(self,empty=False):
        self.empty = empty

    def prepare(self, case):
        source = case.f.f.source
        self.storage = source/"csms"
        active = self.storage/"schemas"/str(backup.CURRENT_SCHEMA_VERSION)
        store = EventStore(active)
        store.commit_start("fixture",dict(connector_id=1,id_tag="fixture",
            meter_start=0,timestamp="2026-12-16T00:00:00Z"))
        self.lock = source/"deploy.lock"
        self.lock.touch(mode=0o600)
        self.receipt = redirect.RedirectReceipt(interface="eth0",listen_port=9000,
            source_ip="192.168.129.182",destination_ips=["203.0.113.10"],
            requests=[redirect.WebSocketRequest("203.0.113.10","cloud.example","/ocpp/TEST")],
            captured_at="2026-10-04T04:00:00+00:00")
        self.paths = {"csms":store.path}
        if self.empty:
            rules = patch.object(discover_recovery.persistence,"DEFAULT_RULESET_PATH",source/"absent.rules")
            rules.start()
            case.addCleanup(rules.stop)
            self.verify_empty = adapter.unconfigured_discover_verifier(discover_recovery,
                persistent_dir=source/"discover",runtime_dir=source/"run",receipt_expected=False,
                live_table=lambda:False)
        else:
            self.paths["discover"] = handoff.persist_discovered(source/"discover",self.receipt)
        self.pair = {"warehouse":source/"warehouse.sqlite","forwarder":source/"cursor.sqlite"}
        with closing(sqlite3.connect(self.pair["warehouse"])) as db, db:
            _schema(db)
            db.execute("INSERT INTO sources(source_id,cursor) VALUES('test-source',1)")
            db.execute("INSERT INTO events VALUES('test-source',1,'{}')")
            sequence, = db.execute("SELECT MAX(sequence) FROM replication_changes").fetchone()
        with closing(sqlite3.connect(self.pair["forwarder"])) as state, state:
            state.execute("CREATE TABLE source_bindings(node_id TEXT PRIMARY KEY,evidence_source TEXT NOT NULL)")
            state.execute("CREATE TABLE forward_cursors(source_id TEXT PRIMARY KEY,sequence INTEGER NOT NULL)")
            state.execute("INSERT INTO source_bindings VALUES('test-node','test-source')")
            state.execute("INSERT INTO forward_cursors VALUES('test-node',?)",(sequence,))
        self.groups = ["ocpp-"+key for key in self.paths]+["ocpp-reports"]
        for ctx in (patch.object(backup,"_owner_deploy_lock",return_value=self.lock),
                    patch.object(backup,"active_storage",return_value=store.data_dir)):
            ctx.start()
            case.addCleanup(ctx.stop)
        self.checked = []

    def configure(self,case):
        f = case.f
        fx = f.f
        f.typed_database = True
        b = case.bundle
        d = installed_case.installed.digest
        # Replace the generic fixture app. No simulated meter remains selected.
        fx.inventory["resources"][1:] = []
        fx.inventory["groups"][1:] = []
        fx.graph["groups"][:] = [dict(id="system-rebuild",requires=[])]
        fx.selection["bindings"][1:] = []
        fx.approval["resources"][1:] = []
        fx.approval["groups"][:] = [row for row in fx.approval["groups"] if row["id"]=="system-rebuild"]
        f.plan["mappings"][1:] = []
        budget = f.review["budget"]["capacity_projection"]["resources"]
        budget.pop("database")
        budget.pop("history")
        for name,path in self.paths.items():
            group = "ocpp-"+name
            sqlite = name=="csms"
            fx.inventory["resources"].append(dict(id=name,owner=group,method="owner-contract",scope="native"))
            fx.inventory["groups"].append(dict(id=group,members=[name],required_evidence="native replay"))
            fx.graph["groups"].append(dict(id=group,requires=["system-rebuild"]))
            fx.selection["bindings"].append(dict(id=name,owner=group,method="owner-contract",
                basis=dict(kind="owner-source",repository="arthexis/ocpp-csms",revision="5d2cef615d09a40a8394e52330a6b6462258fb55"),
                selectors=[dict(id="active-store" if sqlite else "receipt",kind="sqlite" if sqlite else "file",
                                path=str(path))],unresolved=["lab only"]))
            fx.approval["groups"].append(dict(id=group,owner_restore_evidence_sha256="c"*64))
            fx.approval["resources"].append(dict(id=name,owner_evidence_sha256="b"*64))
            f.plan["mappings"].append(dict(group=group,resource=name,volume="root",
                source="active-store" if sqlite else path.name,destination=str(path.relative_to("/"))))
            budget[name] = dict(budget["config"],capture_bytes=2000000,restore_bytes=2000000)
            (f.w.root/path.relative_to("/")).parent.mkdir(parents=True,exist_ok=True)
        fx.inventory["resources"].append(dict(id="reports",owner="ocpp-reports",
                                              method="owner-contract",scope="local warehouse and cursor"))
        fx.inventory["groups"].append(dict(id="ocpp-reports",members=["reports"],required_evidence="pair"))
        fx.graph["groups"].append(dict(id="ocpp-reports",requires=["system-rebuild"]))
        fx.selection["bindings"].append(dict(id="reports",owner="ocpp-reports",method="owner-contract",
            basis=dict(kind="owner-source",repository="arthexis/ocpp-reports",revision="377266109d19c3ffba98769e8dd4fd6a11a6d7ad"),
            selectors=[dict(id=key,kind="sqlite",path=str(path)) for key,path in self.pair.items()],
            unresolved=["lab only"]))
        fx.approval["groups"].append(dict(id="ocpp-reports",owner_restore_evidence_sha256="c"*64))
        fx.approval["resources"].append(dict(id="reports",owner_evidence_sha256="b"*64))
        for label,path in self.pair.items():
            f.plan["mappings"].append(dict(group="ocpp-reports",resource="reports",volume="root",
                source=label,destination=str(path.relative_to("/"))))
        budget["reports"] = dict(budget["config"],capture_bytes=1000000,restore_bytes=1000000)
        fx.selection.update(inventory_sha256=d(fx.inventory),dependencies_sha256=d(fx.graph))
        fx.refresh_review()
        for row in (f.review,f.plan):
            row.update(inventory_sha256=d(fx.inventory),dependencies_sha256=d(fx.graph),
                       selection_sha256=d(fx.selection),approval_sha256=d(fx.approval))
        generation = f.plan["generation_evidence"]
        baseline = generation["baseline"]
        audit = installed_case.fixture.c.assembly.generation.audit
        real_tree = audit.Tree
        def tree(root,firmware):
            if root==Path("/"):
                case.assertEqual(firmware,Path("/boot/firmware"))
                return real_tree(f.w.root,f.w.firmware)
            return real_tree(root,firmware)
        override = patch.object(audit,"Tree",side_effect=tree)
        override.start()
        case.addCleanup(override.stop)
        item = dict(id="csms",owner="ocpp-csms",category="databases",stage="offline",kind="sqlite",
                    selector={"path":str(self.paths["csms"].relative_to("/"))},disposition="required")
        spec = {key:baseline[key] for key in ("schema_version","source_node","scope","generation")}
        items = [item]+[dict(item,id=label,owner="ocpp-reports",selector=dict(path=str(path.relative_to("/"))))
                       for label,path in self.pair.items()]
        baseline.update(resources=[dict(r,expected=None) for r in items],
                        spec_sha256=audit.digest(dict(spec,resources=items)))
        generation["baseline_sha256"] = audit.digest(baseline)
        f.review["assembly_plan_sha256"] = d(f.plan)
        mappings = f.plan["mappings"]
        native = {r["id"]:r for r in fx.selection["bindings"]}
        coverage = installed_case.installed._sqlite_generation_coverage
        self_path = str(self.paths["csms"].relative_to("/"))
        case.assertEqual(coverage(f.plan,native,baseline),set())
        with case.assertRaisesRegex(installed_case.installed.Deferred,"pending offline"):
            coverage(f.plan,native,dict(resources=[dict(item,expected={"integrity":"ok"})]))
        with case.assertRaisesRegex(installed_case.installed.Deferred,"pending offline"):
            coverage(f.plan,native,dict(resources=baseline["resources"]+[dict(item,expected={},stage="live")]))
        with case.assertRaises(installed_case.installed.Deferred):
            coverage(dict(mappings=mappings[:1]+mappings[2:]),native,baseline)
        with case.assertRaises(installed_case.installed.Deferred):
            coverage(f.plan,native,dict(resources=[]))
        filters = installed_case.fixture.c.assembly.base_capture.capture_filters(
            f.plan["base_capture"],f.w.root,f.workspace,[],mappings,[str(self.paths["csms"]),*map(str,self.pair.values())])
        for suffix in ("","-wal","-shm","-journal"):
            case.assertIn(self_path+suffix,filters[0])
            for path in self.pair.values():
                case.assertIn(str(path.relative_to("/"))+suffix,filters[0])
        self.f = f
        self.case = case
        f.assembled = self.assembled

    def choices(self,system,bundle):
        # Exercise the normal inactive runtime file list before creating choices.
        import shutil
        runtime = system/"opt/gway-box"
        checker = module("check-timer-install-target")
        files = checker.preflight_recovery_runtime(stage_root=system,profile_tools=True)
        folder = system/"etc/gway-box"
        profile = folder/"node-profile.json"
        if not profile.exists():
            for name in files:
                dest = runtime/name
                dest.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(Installed.runtime/name,dest)
            self.case.assertFalse(profile.exists())
        spec = importlib.util.spec_from_file_location("lab_cli",runtime/"scripts/gway-box.py")
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        fleet = cli.load_script("recovery-fleet.py")
        fleet.NODE_ROOT = system
        declarations = folder/"providers.d"
        declarations.mkdir(parents=True,exist_ok=True)
        for group in bundle["inventory"]["groups"]:
            key, = group["members"]
            name = group["id"]
            path = declarations/(name+".json")
            marker = system/("var/lib/"+name)
            marker.mkdir(parents=True,exist_ok=True)
            if not path.exists():
                path.write_text(json.dumps(dict(version=1,id=name,
                    requires=[] if name=="system-rebuild" else ["system-rebuild"],
                    resources={key:dict(marker="var/lib/"+name,
                        method="stable-tree" if key=="config" else "owner-contract")})))
        def command(*args):
            out = io.StringIO()
            with patch.object(cli,"load_script",return_value=fleet), redirect_stdout(out):
                self.case.assertEqual(cli.main(["profile",*args,"-j"]),0,out.getvalue())
            return json.loads(out.getvalue())
        if not profile.exists():
            opts = ("init","--include","config")
            proposal = command(*opts)
            self.case.assertFalse(profile.exists())
            command(*opts,"--apply",proposal["proposal_sha256"])
            opts = ("update",*(arg for key in [*self.paths,"reports"] for arg in ("--include",key)))
            change = command(*opts)
            self.case.assertEqual(set(change["diff"]),set(self.paths)|{"reports"})
            command(*opts,"--apply",change["proposal_sha256"])
        data = profile.read_bytes()
        self.case.assertEqual(command("update","-M")["diff"],{})
        self.case.assertEqual(data,profile.read_bytes())
        return data

    def components(self):
        return {"group-"+name:Path(adapter.__file__).read_bytes()+(
            "\nfrom fixture_owner import app\n"
            "def owner_services(bundle,group):\n"
            "    return app.services(bundle,group)\n").encode()
            for name in self.groups}

    def services(self,bundle,name):
        if name=="ocpp-reports":
            return dict(owner=reports,forwarder_id="test-node",admission=self.admission)
        return dict(owner=backup if name=="ocpp-csms" else handoff,
                       admission=self.admission,restore_sqlite=module("restore-sqlite").restore)

    @contextmanager
    def admission(self,pins,limit):
        # No systemd or charger. Substitute only the site's health witness.
        yield SimpleNamespace(recheck=lambda:dict(pins,installed_identity_verified=True,
            owner_coverage_verified=True,customer_impact_clear=True))

    def authorities(self,f,bundle,guards):
        @contextmanager
        def root(pins):
            with f.root_scope(pins) as held, ExitStack() as stack:
                for name in self.groups:
                    stack.enter_context(guards[name][0](dict(group=name,
                        request_id=bundle["review"]["request_id"]),time.monotonic()+60))
                yield held
        self.guards = guards
        return dict(root_scope=root,assembled_verifier=f.kw["assembled_verifier"])

    def assembled(self,path,result):
        if self.empty:
            self.case.assertTrue(self.verify_empty(path/"root"))
        for name in self.groups:
            self.case.assertTrue(self.guards[name][1](path,result,time.monotonic()+30))
            self.checked.append(name)
        return True


class Installed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import subprocess
        stage = tempfile.TemporaryDirectory()
        cls.addClassCleanup(stage.cleanup)
        root = Path(stage.name)
        env = dict(os.environ)
        env.pop("PYTHONPATH",None)
        subprocess.run(["ansible-playbook","-i","localhost,",
                        str(Path(adapter.__file__).parents[1]/"packaging/ansible/install-recovery-runtime.yml"),
                        "-e",json.dumps(dict(box_timer_stage_root=str(root),box_profile_tools=True))],
                       env=env,check=True,timeout=180)
        if (root/"etc").exists() or (root/"var").exists():
            raise AssertionError("inactive install wrote profile or state")
        cls.runtime = root/"opt/gway-box"

    def test_run(self):
        for empty in (False, True):
            mode = "manual"
            with self.subTest(mode=mode):
                case = installed_case.InstalledTests()
                case.fixture_node,case.recurring = "gway-004",True
                case.setUp()
                self.addCleanup(case.doCleanups)
                app = case.application = InstalledOwner(empty=empty)
                app.prepare(case)
                try:
                    case.run_live_cli(mode)
                    self.assertEqual(set(app.checked),set(app.groups))
                finally:
                    case.doCleanups()

    def test_permission_drift_during_snapshot(self):
        case = installed_case.InstalledTests()
        case.fixture_node,case.recurring = "gway-004",True
        case.setUp()
        self.addCleanup(case.doCleanups)
        app = case.application = InstalledOwner()
        app.prepare(case)
        original = backup.snapshot_active_evidence
        def changed(*args,**kwargs):
            proof = original(*args,**kwargs)
            db = app.paths["csms"]
            db.chmod((db.stat().st_mode & 0o777)^0o040)
            return proof
        with patch.object(backup,"snapshot_active_evidence",side_effect=changed) as snapshot:
            with self.assertRaisesRegex(ValueError,"OCPP owner binding"):
                case.run_live_cli("manual")
        snapshot.assert_called_once()
        self.assertFalse(app.checked)

    def test_resume(self):
        runner = restart_case.Restart()
        self.addCleanup(runner.doCleanups)
        app = InstalledOwner()
        runner.run_case("root",recurring=True,application=app)
        self.assertEqual(set(app.checked),set(app.groups))


if __name__=="__main__":
    unittest.main()
