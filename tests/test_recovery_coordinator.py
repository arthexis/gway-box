"""End-to-end disposable source data; no real devices or owner services."""
import contextlib
from datetime import datetime, timezone
import importlib.util
import hashlib
import os
from pathlib import Path
import shutil
import sqlite3
import time
import unittest
from unittest.mock import patch

import test_recovery_selected_stage as staged
import test_recovery_card_writer as writer_fixture

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("coordinator",ROOT/"scripts/recovery-coordinator.py")
c=importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)


class Proof:
    def __init__(self, values): self.values=values
    def recheck(self): return dict(self.values)


class Budget:
    required_bytes=1
    required_inodes=1
    reserve_bytes=1
    reserve_inodes=1
    def __init__(self, **kwargs): pass
    def verify_projection(self,bindings,base,workspace,*,consume_base=False):
        self.consume_base=consume_base
        return {"projection_verified":True}
    def observe(self,path,*,binding=None,initial=False):
        info=path.lstat()
        actual=(info.st_dev,info.st_ino)
        if binding is not None and binding!=actual:
            raise ValueError("fixture binding changed")
        return {"staging_binding":actual,"initial_budget_verified":initial,
                "resource_pressure_clear":True,"private_staging_storage_verified":True}


class InitialCPUWaitTests(unittest.TestCase):
    def test_replaced_workspace_during_wait_is_refused(self):
        import tempfile
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as root:
            workspace = Path(root) / "private"
            workspace.mkdir(mode=0o700)
            budget = Mock()
            def observe(directory, **options):
                return c.system.ResourceBudget.observe(budget, directory, **options)
            def replace(delay):
                workspace.rename(Path(root) / "old")
                workspace.mkdir(mode=0o700)
                budget.observe.side_effect = observe
            budget.observe.side_effect = c.system.AggregateCPUDeferred("busy")
            with self.assertRaisesRegex(c.system.Deferred, "binding changed"):
                c._initial_budget(budget, workspace, deadline=100,
                    window_open=lambda: True, clock=lambda: 1, sleep=replace)
            self.assertEqual(budget.observe.call_count, 2)

    def test_transient_aggregate_cpu_waits_for_real_budget_pass(self):
        from unittest.mock import Mock
        now = [10.0]
        def sleep(delay):
            now[0] += delay
        passing = {"initial_budget_verified": True}
        budget = Mock()
        budget.observe.side_effect = [c.system.AggregateCPUDeferred("busy"),
                                      c.system.AggregateCPUDeferred("busy"), passing]
        self.assertIs(c._initial_budget(budget, Path(__file__).parent, deadline=180,
                     window_open=lambda: True, clock=lambda: now[0], sleep=sleep), passing)
        self.assertEqual(budget.observe.call_count, 3)
        self.assertEqual(now[0], 13)

    def test_sustained_aggregate_cpu_defers_within_original_deadline(self):
        from unittest.mock import Mock
        now = [10.0]
        def sleep(delay):
            now[0] += delay
        budget = Mock()
        budget.observe.side_effect = c.system.AggregateCPUDeferred("busy")
        with self.assertRaises(c.system.AggregateCPUDeferred):
            c._initial_budget(budget, Path(__file__).parent, deadline=17,
                      window_open=lambda: True, clock=lambda: now[0], sleep=sleep)
        self.assertEqual(budget.observe.call_count, 3)
        self.assertLess(now[0], 17)

    def test_combined_paging_waits_and_emits_typed_progress(self):
        import io
        from unittest.mock import Mock
        now=[10.]
        episode=c.notices.Episode()
        episode.started=True
        episode.phase_name="admission"
        budget=Mock()
        pressure=c.system.PagingDeferred(True,False,True,False)
        pressure.sample={"sample_us":1050000,"pgmajfault":61,"pswpin":59,"private":"secret"}
        budget.observe.side_effect=[pressure,pressure,{"initial_budget_verified":True}]
        output=io.StringIO()
        with contextlib.redirect_stderr(output), patch.object(episode,"_send") as display:
            result=c._initial_budget(budget,Path(__file__).parent,deadline=40,
                window_open=lambda:True,progress=episode,clock=lambda:now[0],
                sleep=lambda n:now.__setitem__(0,now[0]+n))
        self.assertTrue(result["initial_budget_verified"])
        self.assertEqual(episode.pacing_waits,2)
        display.assert_any_call("recheck")
        self.assertEqual(episode.phase_name,"admission")
        self.assertIn("pgmajfault+pswpin",output.getvalue())
        self.assertIn("1050000",output.getvalue())
        self.assertIn("load-cleared",output.getvalue())
        self.assertNotIn("secret",output.getvalue())

    def test_non_cpu_safety_failure_is_never_retried(self):
        from unittest.mock import Mock
        budget = Mock()
        budget.observe.side_effect = c.system.Deferred("memory")
        sleep = Mock()
        with self.assertRaisesRegex(c.system.Deferred, "memory"):
            c._initial_budget(budget, Path(__file__).parent, deadline=100,
                      window_open=lambda: True, clock=lambda: 1, sleep=sleep)
        budget.observe.assert_called_once()
        sleep.assert_not_called()

    def test_closed_window_stops_rechecking(self):
        from unittest.mock import Mock
        budget = Mock()
        budget.observe.side_effect = c.system.AggregateCPUDeferred("busy")
        gate = Mock(side_effect=[True, False])
        with self.assertRaisesRegex(c.Deferred, "window ended"):
            c._initial_budget(budget, Path(__file__).parent, deadline=100,
                      window_open=gate, clock=lambda: 1, sleep=Mock())
        budget.observe.assert_called_once()


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.f=staged.SelectedStageTests("test_real_selected_native_and_owner_capture")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.w=writer_fixture.WriterTests("test_actual_payload_copy_verification_and_receipt")
        self.w.setUp()
        self.addCleanup(self.w.doCleanups)
        f,w=self.f,self.w
        for obj in (f.inventory,f.graph,f.selection,f.approval,f.policy):
            obj["box_id"]=getattr(self,"fixture_node","gway-001")
        app = "developer-continuation"
        if f.inventory["box_id"]=="gway-004":
            app = "meter-recovery"
            for doc in (f.inventory,f.graph,f.approval):
                for row in doc["groups"]:
                    if row["id"]=="developer-continuation":
                        row["id"]=app
            f.kw["verifiers"][app]=f.kw["verifiers"].pop("developer-continuation")
        f.selection["inventory_sha256"]=c.digest(f.inventory)
        f.selection["dependencies_sha256"]=c.digest(f.graph)
        f.refresh_review()
        f.policy_pins()
        self.workspace=f.root/"workspace"
        self.workspace.mkdir(mode=0o700)
        c.journal.Journal(w.state).initialize()
        (w.root/"var/lib/recovery").mkdir(parents=True)
        self.enrollment={**w.media,"box_id":f.inventory["box_id"]}
        self.base={"root":c.card.manifest(w.root,firmware=False,deadline=time.monotonic()+30),
                   "firmware":c.card.manifest(w.firmware,firmware=True,deadline=time.monotonic()+30)}
        d=c.digest
        self.plan={"schema_version":1,"box_id":f.inventory["box_id"],
                   "inventory_sha256":d(f.inventory),"dependencies_sha256":d(f.graph),
                   "selection_sha256":d(f.selection),"approval_sha256":d(f.approval),
                   "base_sha256":d(self.base),"enrollment_sha256":c.card.media.digest(c.card.media.normalize_enrollment(self.enrollment,box_id=f.inventory["box_id"])),
                   "mappings":[
                       {"group":"system-rebuild","resource":"config","source":".","volume":"root","destination":"var/lib/recovery/config"},
                       {"group":app,"resource":"database","source":"db","volume":"root","destination":"var/lib/recovery/state.db"},
                       {"group":app,"resource":"history","source":".","volume":"root","destination":"var/lib/recovery/history"}]}
        self.review={"schema_version":1,"box_id":f.inventory["box_id"],"request_id":"d"*32,
               "policy_sha256":f.kw["policy_sha256"],"inventory_sha256":d(f.inventory),
               "dependencies_sha256":d(f.graph),"selection_sha256":d(f.selection),
               "approval_sha256":d(f.approval),"assembly_plan_sha256":d(self.plan),
               "enrollment_sha256":self.plan["enrollment_sha256"],"prior_generation_sha256":"b"*64,
               "owner_runtime_sha256":"c"*64,"scheduled_date":"2026-12-20","mode":"manual",
               "estimated_seconds":120,"capture_seconds":60,"selected_user":"fixture",
               "budget":{"min_memory_bytes":1024,"cpu_some_avg10":30,"io_some_avg10":20,
                         "io_full_avg10":10,"memory_full_avg10":5,
                         "required_bytes":10000000,"reserve_bytes":100,
                         "required_inodes":1000,"reserve_inodes":10,
                         "capacity_projection":{"metadata_bytes":4096,"metadata_inodes":50,
                              "resources":{b["id"]:{"capture_bytes":100000,"capture_inodes":50,
                                    "restore_bytes":100000,"restore_inodes":50,
                                    "temporary_bytes":100000,"temporary_inodes":50}
                                    for b in f.selection["bindings"]}}},
               "target_reserve_bytes":1,"target_reserve_inodes":1,"owner_import_paths_sha256":d([])}
        self.now=datetime(2026,12,20,18,5,tzinfo=timezone.utc)
        for module in (c,c.selected):
            clock=patch.object(module,"datetime",wraps=datetime)
            clock.start().now.side_effect=lambda *a:self.now
            self.addCleanup(clock.stop)
        fixture_device=max(w.base.lstat().st_dev,f.root.lstat().st_dev)+1000000
        mount=patch.object(c.card,"_target_mount",side_effect=lambda p,n,k,r:
                      (fixture_device+(1 if k=="vfat" else 2),21 if k=="vfat" else 22))
        mount.start()
        self.addCleanup(mount.stop)
        self.events=[]
        self.root_flags=dict.fromkeys(c.ROOT_FLAGS,True)
        self.prior="9:1"
        self.offline_ok=True
        self.assembly_ok=True
        self.media_flags=dict.fromkeys(c.MEDIA_FLAGS,True)
        self.observation=self.make_observation()
        self.kw=dict(state=w.state,workspace=self.workspace,policy_raw=f.kw["policy_raw"],
              inventory=f.inventory,dependencies=f.graph,selection=f.selection,approval=f.approval,
              plan=self.plan,enrollment=self.enrollment,base_root=w.root,base_firmware=w.firmware,
              review=self.review,root_scope=self.root_scope,media_scope=self.media_scope,
              assembled_verifier=self.assembled,group_scope_factory=self.group_scope,
              verifiers=f.kw["verifiers"],owner_adapters={"history":c.selected.SelectedOwnerAdapter(
                   "agent","owner-contract",d(f.selection["bindings"][2]),f.capture_history)},
              owner_import_paths=(),package_scope=self.package_scope,
              observe=lambda _:self.observation,offline=self.offline,assemble=self.assemble,
              writer=self.write,budget_factory=Budget)

    def make_observation(self):
        def row(path,typ,dev,size,**kw):
            return {"path":path,"type":typ,"maj:min":dev,"size":size,"ro":False,
                    "tran":None,"model":None,"serial":None,"fstype":None,"uuid":None,
                    "partuuid":None,"mountpoints":[None],**kw}
        return {"blockdevices":[
            row("/dev/mmcblk0","disk","179:0",300000000,children=[
                row("/dev/mmcblk0p2","part","179:2",200000000,mountpoints=["/"])]),
            row("/dev/sda","disk","8:0",1000000,children=[
                row("/dev/sda1","part","8:9",900000,mountpoints=["/mnt/bastion-unlock"])]),
            row("/dev/sdb","disk","8:16",self.enrollment["size_bytes"],
                tran="usb",model=self.enrollment["model"],serial=self.enrollment["reader_serial"],
                children=[row("/dev/sdb"+str(p["number"]),"part",f"8:{p['number']}",p["size_bytes"],
                          fstype=p["fstype"],uuid=p["uuid"],partuuid=p["partuuid"])
                          for p in self.enrollment["partitions"]])]}

    @contextlib.contextmanager
    def package_scope(self):
        self.events.append("package-enter")
        yield Proof({"root_package_lock_held":True})
        self.events.append("package-exit")

    @contextlib.contextmanager
    def root_scope(self,pins):
        self.events.append("root-enter")
        self.root_proof = Proof({**pins,**self.root_flags,"prior_device_number":self.prior,
                     "target_device_number":"8:16","partition_device_numbers":("8:1","8:2"),
                     "protected_device_numbers":(("179:0","179:2") if self.review["box_id"]=="gway-004"
                                                 else ("179:0","179:2","8:0","8:9"))})
        yield self.root_proof
        self.events.append("root-exit")

    def group_scope(self,name,directory,attempt,held):
        self.assertTrue(held.recheck()["root_package_lock_held"])
        return self.f.scope(name)

    def assemble(self,*args,**kwargs):
        return c.assembly.assemble(*args,**kwargs,copy_tree=lambda a,b,*rest:
                                   shutil.copytree(a,b,dirs_exist_ok=True,symlinks=True))

    def assembled(self,path,result):
        self.events.append("assembled")
        self.assertEqual((path/"root/var/lib/recovery/history").read_text(),"17")
        return self.assembly_ok

    @contextlib.contextmanager
    def media_scope(self,pins,deadline,guard=None):
        self.events.append("media-enter")
        proof=Proof({**pins,**self.media_flags})
        proof.target_root=self.w.dst_root
        proof.target_firmware=self.w.dst_fw
        if guard is not None and "replacement_sha256" in pins:
            def prepare(pin, check, limit):
                check()
                self.assertEqual(pin, pins["replacement_sha256"])
                (self.w.dst_root/"previous").unlink()
            proof.prepare_replacement = prepare
        if guard is not None and pins.get("disposable_target") is True:
            def prepare(pin, check, limit):
                check()
                self.assertEqual(pin, pins["enrollment_sha256"])
                (self.w.dst_root / "previous").unlink(missing_ok=True)
            proof.prepare_disposable = prepare
        yield proof
        self.events.append("media-exit")

    def write(self,*args,**kw):
        self.events.append("write")
        return c.card._write_candidate(*args,**kw,mount_rows=lambda:[],
                                     copy=self.w.copy,sync=self.w.sync)

    def offline(self,evidence,enrollment,deadline,guard,observe):
        self.events.append("offline")
        self.assertTrue(guard())
        return self.offline_ok

    def run_fixture(self):
        return c._execute(**self.kw,review_sha256=c.digest(self.review))

    def enable_generation(self):
        a=c.assembly.generation.audit
        root=self.w.root
        machine=b"1"*32 if hasattr(self,"fixture_node") else b"fixture-machine"
        (root/"etc/machine-id").write_bytes(machine+b"\n")
        source=dict(machine_sha256=hashlib.sha256(machine).hexdigest(),root_uuid="old-root",
                    boot_uuid="old-boot",root_partuuid="fabcde12-02" if hasattr(self,"fixture_node") else "old-root-part",boot_partuuid="old-boot-part")
        manifest={}
        for name in c.assembly.generation.MIN_RUNTIME:
            path=root/"opt/gway-box"/name
            path.parent.mkdir(parents=True,exist_ok=True)
            if not (hasattr(self,"fixture_node") and hasattr(self,"resume_from")):
                path.write_bytes(name.encode())
            manifest[name]=hashlib.sha256(path.read_bytes()).hexdigest()
        spec=dict(schema_version=1,source_node=self.review["box_id"],generation=self.review["request_id"],scope="partial",
                  resources=[dict(id="helper",owner="gway-box",category="backup-tools",stage="next-backup",
                       kind="path",selector={"path":"opt/gway-box/scripts/snapshot-sqlite.py"},disposition="required")])
        baseline={**spec,"source_identity":source,"spec_sha256":a.digest(spec),
                  "resources":[{**spec["resources"][0],"expected":None}]}
        self.plan.update(schema_version=2,generation_evidence=dict(baseline=baseline,baseline_sha256=a.digest(baseline),
                         parent_marker=None,parent_marker_sha256=None,runtime_manifest=manifest,
                         runtime_manifest_sha256=a.digest(manifest)))
        self.refresh_generation_base()
        children=self.observation["blockdevices"][0]["children"]
        children[0].update(fstype="ext4",uuid=source["root_uuid"],partuuid=source["root_partuuid"])
        children.append(dict(children[0],path="/dev/mmcblk0p1",**{"maj:min":"179:1"},fstype="vfat",
                    uuid=source["boot_uuid"],partuuid=source["boot_partuuid"],mountpoints=["/boot/firmware"]))
        check=c.assembly.verify_generation_source
        tree=a.Tree(root,self.w.firmware)
        patcher=patch.object(c.assembly,"verify_generation_source",side_effect=lambda *args:check(*args,tree=tree))
        patcher.start();self.addCleanup(patcher.stop)

    def refresh_generation_base(self):
        self.plan["base_sha256"]=c.digest({"root":c.card.manifest(self.w.root,firmware=False,deadline=time.monotonic()+30),
            "firmware":c.card.manifest(self.w.firmware,firmware=True,deadline=time.monotonic()+30)})
        self.review["assembly_plan_sha256"]=c.digest(self.plan)

    def test_generation_evidence_is_sealed_and_copied(self):
        self.enable_generation()
        outcome=self.run_fixture()
        generation=c.assembly.generation
        result=outcome["generation_evidence"]
        self.assertEqual(result["status"],"generation-evidence-prepared")
        raw=(self.w.dst_root/generation.MARKER).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),result["marker_sha256"])
        self.assertEqual(hashlib.sha256((self.w.dst_root/generation.BASELINE).read_bytes()).hexdigest(),result["baseline_sha256"])
        self.assertFalse(outcome["boot_tested"])

    def enable_single_use_base(self):
        self.enable_generation()
        base=self.f.root/"base-once-fixture"
        base.mkdir(mode=0o700)
        for name,source in (("root",self.w.root),("firmware",self.w.firmware)):
            shutil.copytree(source,base/name,symlinks=True)
        self.kw.update(base_root=base/"root",base_firmware=base/"firmware")
        self.plan["base_transfer"]=c.assembly.BASE_TRANSFER
        self.review["assembly_plan_sha256"]=c.digest(self.plan)
        return base

    def enable_autonomous_base(self):
        self.enable_generation()
        parent=self.f.root/"base-once-autonomous"
        self.kw.update(base_root=parent/"root",base_firmware=parent/"firmware")
        self.plan.update(base_transfer=c.assembly.BASE_TRANSFER,base_sha256=None,
                         base_capture=dict(schema_version=1,strategy="local-system-v1",
                             native_sqlite=[],raw_sqlite_archives=[],mutable_files=[],runtime_ipc=[],swap=[],
                             retries=2,max_bytes=32*1024**2,max_inodes=1000))
        self.review["assembly_plan_sha256"]=c.digest(self.plan)
        identity=self.plan["generation_evidence"]["baseline"]["source_identity"]
        boot,root=self.enrollment["partitions"]
        for dest in (self.w.root/"etc/fstab", self.w.firmware/"cmdline.txt"):
            raw=dest.read_text().replace(root["partuuid"],identity["root_partuuid"]).replace(boot["partuuid"],identity["boot_partuuid"])
            dest.write_text(raw)
        original=c.assembly.base_capture.build
        def runner(args,guard,deadline):
            self.assertTrue(guard())
            if "--dry-run" in args:
                return 0,0
            src,dst=map(Path,args[-2:])
            shutil.copytree(src,dst,dirs_exist_ok=True,symlinks=True)
            return 0,0
        def builder(*args,**kwargs):
            self.assertIn("root-enter",self.events)
            self.assertNotIn("media-enter",self.events)
            self.assertFalse(parent.exists())
            self.events.append("base-build")
            kwargs.update(source_root=self.w.root,source_firmware=self.w.firmware,runner=runner,selected_sqlite=())
            return original(*args,**kwargs)
        return parent,builder

    def test_partial_base_private_inventory_cannot_reach_restore_or_media(self):
        import json
        parent,builder=self.enable_autonomous_base()
        def partial(*a,**kw):
            result=builder(*a,**kw)
            return dict(result,status="partial",databases=[
                {"resource":"hidden/db","status":"omitted","reason":"snapshot-exception"},
                {"resource":"hidden/other","status":"verified"}])
        with patch.object(c.assembly.base_capture,"build",side_effect=partial):
            result=self.run_fixture()
        self.assertEqual(result["status"],"partial")
        self.assertTrue(result["review_required"])
        self.assertFalse(result["restore_verified"])
        self.assertNotIn("hidden",str(result))
        self.assertNotIn("media-enter",self.events)
        self.assertNotIn("write",self.events)
        report=self.workspace/("exceptions-"+self.review["request_id"]+".json")
        self.assertFalse(report.exists())
        self.assertNotIn("manifest_sha256",result)
        data=result
        self.assertEqual(data["verified_databases"],1)
        self.assertIn("restore",data["blocked"])
        self.assertFalse(list(self.workspace.rglob("completion.json")))

    def test_pressure_after_owner_admission_reuses_verified_scope(self):
        events=self.events
        class Cold(Budget):
            def observe(self,*a,**kw):
                if "root-enter" in events and "cold" not in events:
                    events.append("cold")
                    raise c.system.PagingDeferred(True,False,True,False)
                return super().observe(*a,**kw)
        self.kw["budget_factory"]=Cold
        result=self.run_fixture()
        self.assertEqual(result["status"],"candidate-offline-verified")
        for event in ("cold","root-enter","write"):
            self.assertEqual(events.count(event),1)

    def test_no_diagnostic_callbacks_or_samples(self):
        parent,builder=self.enable_autonomous_base()
        def build(*args,**kw):
            self.assertFalse(hasattr(kw["guard"],"record_missing"))
            self.assertFalse(hasattr(kw["guard"],"record_transfer"))
            return builder(*args,**kw)
        with patch.object(c.assembly.base_capture,"build",side_effect=build):
            result=self.run_fixture()
        files=list(self.workspace.glob("missing-*.json"))
        self.assertFalse(files)
        self.assertNotIn("secret",str(result))

    def test_transient_pressure_resumes_the_same_base(self):
        parent,builder=self.enable_autonomous_base()
        events=self.events
        class Cold(Budget):
            def observe(self,*args,**kwargs):
                if "base-build" in events and "cold" not in events:
                    events.append("cold")
                    raise c.system.PagingDeferred(True,False,False,False)
                return super().observe(*args,**kwargs)
        self.kw["budget_factory"]=Cold
        with patch.object(c.assembly.base_capture,"build",side_effect=builder) as build:
            result=self.run_fixture()
        self.assertEqual(events.count("cold"),1)
        self.assertEqual(build.call_count,1)
        self.assertEqual(events.count("write"),1)
        self.assertEqual(result["status"],"candidate-offline-verified")
        self.assertFalse((self.workspace/("attempt-"+self.review["request_id"])/"generated-base.json").is_file())

    def test_second_base_sample_rechecks_generation_before_return(self):
        parent,_=self.enable_autonomous_base()
        events=self.events
        class Cold(Budget):
            def observe(self,*args,**kwargs):
                if kwargs.get("initial") and "polling" in events and "waiting" not in events:
                    events.append("waiting")
                    raise c.system.LoadPressure("block activity exceeds reviewed bound")
                return super().observe(*args,**kwargs)
        self.kw["budget_factory"]=Cold
        original=c.assembly.verify_generation_source
        def verify(*args,**kwargs):
            if "waiting" in events:
                raise ValueError("generation changed while paused")
            return original(*args,**kwargs)
        def copy(*args,**kwargs):
            events.append("polling")
            kwargs["guard"].copy_guard(lambda:events.append("paused"))
            self.fail("resumed with changed source")
        with patch.object(c.assembly,"verify_generation_source",side_effect=verify), \
                patch.object(c.assembly.base_capture,"build",side_effect=copy):
            with self.assertRaisesRegex(ValueError,"generation changed while paused"):
                self.run_fixture()
        self.assertIn("paused",events)
        self.assertNotIn("write",events)

    def test_sustained_pressure_stops_at_deadline_and_rechecks_identity(self):
        from unittest.mock import Mock
        now=[0.]
        waits=[]
        def sleep(delay):
            waits.append(delay)
            now[0]+=delay
        for cause in (c.system.LoadPressure("block activity exceeds reviewed bound"),
                      c.system.AggregateCPUDeferred("cpu"),
                      c.system.PagingDeferred(False,True,False,True)):
            waits.clear()
            now[0]=0.
            budget=Mock()
            budget.observe.side_effect=cause
            validate=Mock()
            with self.assertRaises(type(cause)):
                c._paced_sample(budget,".",30,validate,clock=lambda:now[0],sleep=sleep)
            self.assertEqual(waits,[1,2,4,8,10])
            self.assertEqual(validate.call_count,len(waits))
            validate.side_effect=ValueError("lost custody")
            with self.assertRaisesRegex(ValueError,"lost custody"):
                c._paced_sample(budget,".",50,validate,clock=lambda:now[0],sleep=sleep)

    def run_stream(self, fault=None, mode="manual", invoke=None):
        if mode=="scheduled":
            self.now=datetime(2026,12,20,18,0,30,tzinfo=timezone.utc)
            self.review["request_id"]=hashlib.sha256(b"scheduled-20261220T180000Z").hexdigest()[:32]
        parent,builder=self.enable_autonomous_base()
        self.prior=None
        self.kw["guarded_mounts"]=True
        self.root_flags.update(prior_generation_independent=False,single_reader_authorized=True,
                               disposable_target_authorized=True,target_empty_preflight_verified=False)
        self.media_flags.update(prior_generation_independent=False,single_reader_authorized=True,
                                disposable_target_authorized=True,post_prepare_capacity_verified=True)
        policy=c.selected.schedule.policy_module.parse(self.kw["policy_raw"])
        policy["storage"].update(generation_strategy="single-reader",preserve_last_good=False)
        raw=self.kw["policy_raw"]=c.supervisor.canonical_json(policy)
        self.review.update(single_reader=True,disposable_target=True,prior_generation_sha256=None,
                           mode=mode,policy_sha256=hashlib.sha256(raw).hexdigest())
        directory=self.workspace/("attempt-"+self.review["request_id"])/"assembly"
        source=(self.w.root/"etc/fstab").read_bytes()
        original=c.assembly.base_capture.build
        @contextlib.contextmanager
        def media(pins,deadline,guard):
            self.assertTrue(guard())
            self.events.append("media-enter")
            proof=Proof({**pins,**self.media_flags})
            proof.target_root=directory/"root"
            proof.target_firmware=directory/"firmware"
            directory.mkdir(mode=0o700)
            proof.target_root.mkdir()
            proof.target_firmware.mkdir()
            proof.started=False
            def prepare(pin,check,limit):
                self.assertFalse(proof.started)
                self.assertTrue((self.w.state/("candidate-"+pins["request_id"])/"intent.json").is_file())
                proof.started=True
                self.events.append("prepare-target")
            proof.prepare_disposable=prepare
            proof.transfer_identity=lambda: [["8:0",1048576,1]]
            proof.copy_boundary=lambda: fault!="mount"
            proof.copy_health=proof.copy_boundary
            self.root_proof.copy_health=lambda: True
            def resume(pin,check,limit):
                check()
                old = self.workspace/("attempt-"+self.resume_from)/"assembly"
                proof.target_root.rmdir()
                (old/"root").rename(proof.target_root)
                proof.started=True
                self.events.append("prepare-target")
            proof.prepare_resume=resume
            def capacity(retained=None):
                if fault=="capacity":
                    raise ValueError("capacity")
            proof.require_capacity=capacity
            def assembled(path,result):
                proof.values.update(execution_sha256=result["execution_sha256"],
                                    assembly_sha256=result["assembly_sha256"])
                return self.assembled(path,result)
            # The actual verifier is called after the mounted base receives overlays.
            target.append(assembled)
            try:
                yield proof
            finally:
                self.events.append("media-exit")
                if fault=="unmount":
                    raise OSError("unmount failed")
        target=[]
        self.kw.update(media_scope=media,assembled_verifier=lambda *a:target[0](*a))
        def copy(args,guard,deadline):
            self.assertIn("prepare-target",self.events)
            self.assertNotIn("--dry-run", args)
            self.assertNotIn("--checksum", args)
            self.assertNotIn("--delete", args)
            self.assertTrue(guard())
            self.assertFalse(parent.exists())
            if "--dry-run" not in args:
                src,dst=map(Path,args[-2:])
                self.assertIn(dst,[directory/"root",directory/"firmware"])
                if hasattr(self,"transfer_runner"):
                    self.transfer_runner(args,src,dst)
                else:
                    shutil.copytree(src,dst,dirs_exist_ok=True,symlinks=True)
                self.events.append("usb")
                if fault in (23, 24):
                    return fault, 0
                if fault=="boot" and dst.name=="firmware":
                    (dst/"cmdline.txt").write_text("root=/dev/wrong")
                if fault=="interrupt":
                    raise InterruptedError("interrupted copy")
            return 0,0
        def build(*args,**kwargs):
            kwargs.update(source_root=self.w.root,source_firmware=self.w.firmware,
                          runner=copy)
            if not getattr(self,"typed_database",False):
                kwargs["selected_sqlite"]=()
            with patch.object(self.root_proof,"recheck",side_effect=AssertionError("replayed owner validation")):
                return original(*args,**kwargs)
        try:
            with patch.object(c.assembly.base_capture,"build",side_effect=build), patch.object(
                    c.assembly.base_capture,"_make_pair",side_effect=AssertionError("SD base")), patch.object(
                    self.w,"copy",side_effect=AssertionError("second copy")):
                result=invoke() if invoke else self.run_fixture()
        finally:
            self.assertEqual((self.w.root/"etc/fstab").read_bytes(),source)
            self.assertFalse(parent.exists())
        self.assertEqual(result["status"],"copy-completed-pending-boot")
        self.assertTrue(result["flushed"] and result["unmounted"])
        for key in ("exhaustive_verified","restore_verified","offline_fs_check_verified","boot_tested"):
            self.assertFalse(result[key])
        self.assertTrue((directory.parent/"copy-status.json").is_file())
        self.assertFalse((directory.parent/"completion.json").exists())
        self.assertEqual(self.events.count("usb"),2)
        self.assertIn("media-exit", self.events)
        self.assertNotIn("offline", self.events)
        self.assertFalse((directory.parent/"base-handoff-intent.json").exists())
        return result

    def test_stream_into_authorized_partitions(self):
        self.run_stream()

    def assert_incomplete(self, fault):
        with self.assertRaises((ValueError,OSError)):
            self.run_stream(fault=fault)
        self.assertFalse(list(self.workspace.rglob("copy-status.json")))
        self.assertFalse(list(self.workspace.rglob("completion.json")))

    def test_stream_rejects_partial_transfer(self):
        self.assert_incomplete(23)

    def test_stream_rejects_vanished_without_convergence(self):
        self.assert_incomplete(24)

    def test_stream_bad_boot_command(self):
        self.assert_incomplete("boot")

    def test_stream_failed_flush(self):
        with patch.object(self.w,"sync",side_effect=OSError("sync failed")):
            self.assert_incomplete(None)

    def test_stream_failed_unmount(self):
        self.assert_incomplete("unmount")

    def test_stream_scheduled(self):
        self.run_stream(mode="scheduled")

    def test_stream_mount_changed_before_first_effect(self):
        with self.assertRaisesRegex(ValueError,"mount or window"):
            self.run_stream("mount")
        self.assertNotIn("prepare-target",self.events)

    def test_stream_capacity_failure(self):
        with self.assertRaisesRegex(ValueError,"capacity"):
            self.run_stream("capacity")
        self.assertNotIn("usb",self.events)

    def test_stream_interruption_unwinds_without_certification(self):
        with self.assertRaises(InterruptedError):
            self.run_stream("interrupt")
        self.assertIn("media-exit",self.events)
        self.assertNotIn("offline",self.events)
        self.assertNotIn("write",self.events)

    def test_autonomous_base_generated_within_one_transaction(self):
        parent,builder=self.enable_autonomous_base()
        def checked_build(*args, **kwargs):
            with self.assertRaisesRegex(ValueError, "already being built"):
                with c._private_base_writer(parent):
                    self.fail("duplicate writer")
            with c._private_base_writer(parent.with_name("base-once-other")):
                pass
            return builder(*args, **kwargs)
        with patch.object(c.assembly.base_capture,"build",side_effect=checked_build):
            result=self.run_fixture()
        self.assertFalse(parent.exists())
        self.assertEqual(result["status"],"candidate-offline-verified")
        self.assertEqual(len(result["generated_base_sha256"]),64)
        self.assertEqual(self.events.count("root-enter"),1)
        self.assertLess(self.events.index("base-build"),self.events.index("write"))
        attempt=self.workspace/("attempt-"+self.review["request_id"])
        self.assertFalse((attempt/"generated-base.json").is_file())
        self.assertTrue((attempt/"base-handoff-intent.json").is_file())

    def test_archive_base_callback_is_only_for_reviewed_archive(self):
        from types import SimpleNamespace
        root, path, deadline = SimpleNamespace(), self.workspace/"base", time.monotonic()+30
        c._prepare_archive_base(root, {}, path, deadline, lambda: True)
        binding={"kindle-state":{"kindle_disposition":"archive-only-v1"}}
        with self.assertRaisesRegex(ValueError, "archive base preparation"):
            c._prepare_archive_base(root,binding,path,deadline,lambda:True)
        observed=[]
        root.prepare_archive_base=lambda p,d,g: observed.append((p,d,g())) is None
        c._prepare_archive_base(root,binding,path,deadline,lambda:True)
        self.assertEqual(observed,[(path,deadline,True)])
        with self.assertRaisesRegex(ValueError, "archive base preparation"):
            c._prepare_archive_base(root,binding,path,deadline,lambda:False)
        self.assertEqual(len(observed),1)

    def test_autonomous_wrong_target_never_generates_or_writes(self):
        _,builder=self.enable_autonomous_base()
        self.observation["blockdevices"][-1]["serial"]="other"
        with patch.object(c.assembly.base_capture,"build",side_effect=builder) as build:
            with self.assertRaises(ValueError):
                self.run_fixture()
            build.assert_not_called()
        self.assertNotIn("write",self.events)

    def test_autonomous_existing_reservation_never_generates(self):
        _,builder=self.enable_autonomous_base()
        c.journal.Journal(self.w.state).reserve("e"*32,"maintenance")
        with patch.object(c.assembly.base_capture,"build",side_effect=builder) as build:
            with self.assertRaisesRegex(ValueError,"busy or unreconciled"):
                self.run_fixture()
            build.assert_not_called()
        self.assertNotIn("write",self.events)

    def test_autonomous_generation_failure_never_writes(self):
        parent,_=self.enable_autonomous_base()
        with patch.object(c.assembly.base_capture,"build",side_effect=ValueError("base fixture failure")):
            with self.assertRaisesRegex(ValueError,"base fixture failure"):
                self.run_fixture()
        self.assertNotIn("write",self.events)
        c.journal.Journal(self.w.state).require_available(self.review["request_id"])
        with c._private_base_writer(parent):
            pass

    def test_single_use_base_moves_pair_without_second_copy(self):
        base=self.enable_single_use_base()
        inode=(base/"root").stat().st_ino
        def assemble(destination,**kw):
            def copier(source,target,*rest):
                self.assertNotIn(source,(base/"root",base/"firmware"))
                shutil.copytree(source,target,dirs_exist_ok=True,symlinks=True)
            return c.assembly.assemble(destination,**kw,copy_tree=copier)
        self.kw["assemble"]=assemble
        result=self.run_fixture()
        attempt=self.workspace/("attempt-"+self.review["request_id"])
        self.assertFalse(base.exists())
        self.assertEqual((attempt/"assembly/root").stat().st_ino,inode)
        self.assertTrue((attempt/"base-handoff-intent.json").is_file())
        self.assertFalse((attempt/"assembly/base-handoff.json").exists())
        self.assertTrue((self.w.root/"state.txt").is_file())
        self.assertEqual((self.w.dst_root/"state.txt").read_text(),"private fixture")
        self.assertEqual(result["status"],"candidate-offline-verified")

    def test_single_use_base_rejects_extra_sibling_before_capture(self):
        base=self.enable_single_use_base()
        (base/"not-reviewed").write_text("prevent accidental move")
        with self.assertRaises(ValueError):self.run_fixture()
        self.assertTrue((base/"root").is_dir())
        self.assertNotIn("root-enter",self.events)
        self.assertNotIn("media-enter",self.events)

    def test_single_use_base_tamper_never_writes_candidate(self):
        base=self.enable_single_use_base()
        def assemble(destination,**kw):
            original=c.assembly._copy_file
            def corrupt(source,target,firmware,deadline):
                original(source,target,firmware,deadline)
                (destination/"root/state.txt").write_text("changed outside overlay")
            with patch.object(c.assembly,"_copy_file",side_effect=corrupt):
                return c.assembly.assemble(destination,**kw,copy_tree=lambda a,b,*rest:
                                           shutil.copytree(a,b,dirs_exist_ok=True,symlinks=True))
        self.kw["assemble"]=assemble
        with self.assertRaisesRegex(ValueError,"consumed base changed"):
            self.run_fixture()
        self.assertFalse(base.exists())
        self.assertNotIn("media-enter",self.events)

    def test_single_use_base_manifest_mismatch_never_moves(self):
        base=self.enable_single_use_base()
        (base/"root/state.txt").write_text("changed")
        with self.assertRaises(ValueError):self.run_fixture()
        self.assertTrue(base.exists())
        self.assertNotIn("media-enter",self.events)

    def test_generation_wrong_source_never_captures_or_writes(self):
        self.enable_generation()
        self.observation["blockdevices"][0]["children"][0]["uuid"]="different-source"
        with self.assertRaises(ValueError):self.run_fixture()
        self.assertNotIn("media-enter",self.events)
        self.assertNotIn("write",self.events)

    def test_generation_missing_helper_never_reaches_media(self):
        self.enable_generation()
        (self.w.root/"opt/gway-box/scripts/snapshot-sqlite.py").unlink()
        self.refresh_generation_base()
        with self.assertRaises((ValueError,OSError)):self.run_fixture()
        self.assertNotIn("media-enter",self.events)

    @unittest.skipUnless(Path("/usr/bin/rsync").is_file(), "requires rsync")
    def test_single_reader_incremental_offline_receipt(self):
        self.prior = None
        self.kw["guarded_mounts"] = True
        self.root_flags.update(prior_generation_independent=False, single_reader_authorized=True,
                               target_digest_verified=True, target_empty_preflight_verified=False)
        self.media_flags.update(prior_generation_independent=False, single_reader_authorized=True,
                                replacement_authorized=True, post_prepare_capacity_verified=True)
        old = self.w.dst_root/"previous"
        old.write_bytes(b"obsolete")
        same = self.w.dst_fw/"config.txt"
        same.write_bytes((self.w.firmware/"config.txt").read_bytes())
        inode = same.stat().st_ino
        pin = c.card.replacement_digest(self.w.dst_root, self.w.dst_fw, self.kw["enrollment"],
                                        time.monotonic()+10)
        policy = c.selected.schedule.policy_module.parse(self.kw["policy_raw"])
        policy["storage"].update(generation_strategy="single-reader", preserve_last_good=False)
        raw = self.kw["policy_raw"] = c.supervisor.canonical_json(policy)
        self.review.update(single_reader=True, replacement_sha256=pin, prior_generation_sha256=pin,
                           policy_sha256=hashlib.sha256(raw).hexdigest())
        def native(src, dst, fat, remaining, binding, synthetic, **options):
            actual = dst.stat()
            c.card._copy(src, dst, fat, remaining, binding, (actual.st_dev, actual.st_ino), **options)
        self.w.copy = native
        outcome = self.run_fixture()
        self.assertFalse(outcome["prior_generation_preserved"])
        self.assertTrue(outcome["offline_fs_check_verified"])
        self.assertFalse(old.exists())
        self.assertEqual(inode, same.stat().st_ino)

    def test_disposable_target_no_prior_offline_receipt(self):
        self.prior = None
        self.kw["guarded_mounts"] = True
        self.root_flags.update(prior_generation_independent=False, single_reader_authorized=True,
                               disposable_target_authorized=True, target_empty_preflight_verified=False)
        self.media_flags.update(prior_generation_independent=False, single_reader_authorized=True,
                                disposable_target_authorized=True, post_prepare_capacity_verified=True)
        old = self.w.dst_root/"previous"
        old.write_bytes(b"obsolete")
        policy = c.selected.schedule.policy_module.parse(self.kw["policy_raw"])
        policy["storage"].update(generation_strategy="single-reader", preserve_last_good=False)
        raw = self.kw["policy_raw"] = c.supervisor.canonical_json(policy)
        self.review.update(single_reader=True, disposable_target=True, prior_generation_sha256=None,
                           policy_sha256=hashlib.sha256(raw).hexdigest())
        with patch.object(c.card,"replacement_digest",side_effect=AssertionError("old content hash forbidden")):
            outcome = self.run_fixture()
        self.assertTrue(outcome["disposable_target"])
        self.assertFalse(outcome["prior_generation_preserved"])
        self.assertTrue(outcome["offline_fs_check_verified"])
        self.assertFalse(old.exists())

    def test_guarded_replacement(self):
        (self.w.dst_root/"previous").write_bytes(b"fixture")
        self.review["replacement_sha256"] = c.card.replacement_digest(
            self.w.dst_root, self.w.dst_fw, self.kw["enrollment"], time.monotonic()+10)
        self.kw["guarded_mounts"] = True
        self.media_flags.update(replacement_authorized=True, post_prepare_capacity_verified=True)
        self.assertEqual(self.run_fixture()["status"], "candidate-offline-verified")
        self.assertFalse((self.w.dst_root/"previous").exists())

    def test_unguarded_replacement_denied_before_capture(self):
        self.review["replacement_sha256"] = "e"*64
        with self.assertRaises(c.Deferred):
            self.run_fixture()
        self.assertFalse(self.events)

    def test_direct_git_and_consistent_database_in_one_attempt(self):
        self.direct_git_fixture(generation=False)

    def test_direct_git_and_generation_provenance_in_one_attempt(self):
        self.direct_git_fixture(generation=True)

    def test_single_use_base_direct_git_and_generation(self):
        self.direct_git_fixture(generation=True,consume=True)

    def test_direct_identity_loss_after_assembly_cannot_reach_media(self):
        self.direct_git_fixture(generation=False, lose_identity=True)

    def configure_direct_git(self):
        import test_git_layout

        f, w = self.f, self.w
        repo = f.source / "project"
        git = test_git_layout.GitLayoutTests()
        git.base = f.root
        git.git(f.source, "init", "-q", "project")
        git.git(repo, "commit", "--allow-empty", "-qm", "private")
        (repo / "dirty").write_text("local")
        relative = repo.relative_to("/")
        (w.root / relative.parent).mkdir(parents=True)
        resource = dict(id="worktrees", owner="repository-owners", method="git-worktree")
        f.inventory["resources"].append(dict(resource, scope="fixture"))
        f.inventory["groups"][1]["members"].append("worktrees")
        f.selection["bindings"].append(dict(resource, basis=f.selection["bindings"][0]["basis"],
            selectors=[dict(id="project",path=str(repo),kind="git-worktree")],
            git_layout=dict(inactive=[], transfer="direct-v1"), unresolved=["fixture"]))
        f.selection["inventory_sha256"] = c.digest(f.inventory)
        f.approval["resources"].append(dict(id="worktrees",owner_evidence_sha256="a"*64))
        f.refresh_review()
        self.plan["mappings"].append(dict(group="developer-continuation",resource="worktrees",
            source="project",volume="root",destination=str(relative)))
        self.base["root"] = c.card.manifest(w.root, firmware=False, deadline=time.monotonic()+10)
        self.plan["base_sha256"] = c.digest(self.base)
        for name in ("inventory","selection","approval"):
            key = name + "_sha256"
            self.plan[key] = self.review[key] = c.digest(getattr(f,name))
        self.review["assembly_plan_sha256"] = c.digest(self.plan)
        return relative

    def direct_git_fixture(self, *, generation, lose_identity=False, consume=False):
        import json
        import tempfile
        f, w = self.f, self.w
        relative = self.configure_direct_git()
        base_once=None
        if consume:
            self.assertTrue(generation)
            base_once=self.enable_single_use_base()
        elif generation:
            self.enable_generation()
        def replay(path,result):
            if result["status"] == "direct-candidate":
                self.assertEqual(self.events.count("root-enter"),1)
                self.assertEqual(self.events.count("root-exit"),0)
                return (path/relative/"dirty").read_text()=="local"
            result = self.assembled(path,result)
            if lose_identity:
                self.root_proof.values["installed_identity_verified"] = False
            return result
        self.kw["assembled_verifier"] = replay
        with tempfile.TemporaryDirectory(dir="/dev/shm") as dst:
            w.dst_root = Path(dst).resolve()
            info = w.dst_root.stat()
            with patch.object(c.card,"_target_mount", side_effect=lambda p,n,k,r:
                    (info.st_dev,info.st_ino) if k=="ext4" else (info.st_dev+9999,21)):
                if lose_identity:
                    with self.assertRaises(c.Deferred):
                        self.run_fixture()
                    self.assertNotIn("media-enter", self.events)
                    return
                outcome = self.run_fixture()
                self.assertEqual(outcome["status"],"candidate-offline-verified")
            self.assertEqual(self.events.count("root-exit"), 1)
            self.assertTrue((w.dst_root/"var/lib/recovery/state.db").is_file())
            if generation:
                evidence = outcome["generation_evidence"]
                self.assertEqual(evidence["status"],"generation-evidence-prepared")
                self.assertEqual(
                    hashlib.sha256((w.dst_root/c.assembly.generation.MARKER).read_bytes()).hexdigest(),
                    evidence["marker_sha256"])
                self.assertEqual(
                    hashlib.sha256((w.dst_root/c.assembly.generation.BASELINE).read_bytes()).hexdigest(),
                    evidence["baseline_sha256"])
            self.assertFalse((w.dst_root/relative/".gway-direct-v1").exists())
        attempt = self.workspace / ("attempt-" + self.review["request_id"])
        self.assertFalse((attempt/"assembly/receipt.json").exists())
        self.assertFalse((attempt/"stage/receipt.json").exists())
        self.assertFalse((attempt/"stage/execution.json").exists())
        self.assertFalse(list((attempt/"stage").glob("*/receipt.json")))
        for name in ("staging-peaks", "staging-before-write", "verification", "writer-failure"):
            self.assertFalse((attempt/(name+".json")).exists())
        self.assertFalse((attempt/"assembly/root"/relative/"dirty").exists())
        if consume:
            self.assertFalse(base_once.exists())
            self.assertFalse((attempt/"assembly/base-handoff.json").exists())

    def test_end_to_end_real_capture_assembly_payload_and_journal(self):
        outcome=self.run_fixture()
        self.assertEqual(outcome["status"],"candidate-offline-verified")
        self.assertFalse(outcome["production_last_good"])
        self.assertFalse(outcome["boot_tested"])
        self.assertEqual(self.events,["package-enter","root-enter",
                    "assembled","media-enter","write","media-exit","offline","root-exit","package-exit"])
        root=self.w.dst_root/"var/lib/recovery"
        self.assertEqual((root/"config/two/epoch").read_text(),"17")
        self.assertEqual((root/"history").read_text(),"17")
        with contextlib.closing(sqlite3.connect((root/"state.db").as_uri()+"?mode=ro",uri=True)) as db:
            self.assertEqual(db.execute("select epoch from state").fetchone()[0],17)
        self.assertEqual(c.journal.Journal(self.w.state).history()[0]["state"],"completed")
        with self.assertRaises(ValueError): self.run_fixture()

    @unittest.skipUnless(Path("/usr/bin/rsync").is_file(),"rsync not installed locally")
    def test_native_assembly_copy(self):
        self.kw["assemble"]=c.assembly.assemble
        self.assertEqual(self.run_fixture()["status"],"candidate-offline-verified")

    def test_exact_scheduled_slot_uses_same_transaction(self):
        self.now=datetime(2026,12,20,18,0,30,tzinfo=timezone.utc)
        self.review["mode"]="scheduled"
        self.review["request_id"]=hashlib.sha256(b"scheduled-20261220T180000Z").hexdigest()[:32]
        self.assertEqual(self.run_fixture()["status"],"candidate-offline-verified")
        with self.assertRaises(ValueError): self.run_fixture()

    def test_reviewed_paths_cannot_be_substituted(self):
        self.kw["owner_import_paths"]=("/unreviewed",)
        with self.assertRaises(ValueError): self.run_fixture()
        self.assertEqual(self.events,[])

    def test_missing_authority_before_capture(self):
        self.root_flags["target_capacity_verified"]=False
        with self.assertRaises(ValueError): self.run_fixture()
        self.assertNotIn("media-enter",self.events)
        self.assertFalse(list(self.workspace.iterdir()))

    def test_projection_failure_precedes_reservation_capture_and_media(self):
        class NoProjection(Budget):
            def verify_projection(self,*args):
                return {"projection_verified":False}
        self.kw["budget_factory"]=NoProjection
        with self.assertRaises(ValueError): self.run_fixture()
        self.assertNotIn("media-enter",self.events)
        self.assertEqual(self.w.effects,[])
        self.assertEqual(c.journal.Journal(self.w.state).history(),[])
        self.assertFalse(list(self.workspace.iterdir()))

    def test_prior_cannot_be_target(self):
        self.prior="8:16"
        with self.assertRaises(ValueError): self.run_fixture()
        self.assertNotIn("media-enter",self.events)

    def test_missed_scheduled_start_no_catchup(self):
        self.review["mode"]="scheduled"
        with self.assertRaises(ValueError): self.run_fixture()
        self.assertEqual(self.events,[])

    def test_unmapped_resource_never_reaches_media(self):
        self.plan["mappings"].pop()
        self.review["assembly_plan_sha256"]=c.digest(self.plan)
        with self.assertRaises(ValueError): self.run_fixture()
        self.assertNotIn("media-enter",self.events)
        self.assertEqual(c.journal.Journal(self.w.state).history()[0]["state"],"active")

    def test_owner_restore_verifier_blocks_media(self):
        self.assembly_ok=False
        with self.assertRaises(ValueError): self.run_fixture()
        self.assertNotIn("media-enter",self.events)
        self.assertEqual(self.w.effects,[])

    def test_missing_media_guard_no_write(self):
        self.media_flags["isolated_mount_namespace_held"]=False
        with self.assertRaises(ValueError): self.run_fixture()
        self.assertEqual(self.w.effects,[])
        self.assertNotIn("offline",self.events)

    def trace_progress(self):
        samples = []
        def record(episode):
            samples.append((episode.phase_name, episode.done, episode.total))
        hook = patch.object(c.notices.Episode, "_send", record)
        hook.start()
        self.addCleanup(hook.stop)
        return samples

    def test_notice_measurement_and_replay(self):
        samples = self.trace_progress()
        self.run_fixture()
        phases = [s[0] for s in samples]
        self.assertIn("database", phases)
        self.assertEqual(phases[-3:], ["recheck", "offline", "verified"])
        self.assertIn(("copy", None, None), samples)
        checked = [(done,total) for phase,done,total in samples if phase == "check"]
        self.assertEqual(checked, sorted(checked))
        self.assertGreater(checked[-1][0], 0)
        self.assertEqual(checked[-1][0], checked[-1][1])
        samples.clear()
        with self.assertRaises(ValueError):
            self.run_fixture()
        self.assertEqual(samples, [])

    def test_missing_publisher_does_not_change_outcome(self):
        with patch.dict(os.environ, GWAY_BOX_LCD="1"), patch.object(
                c.notices.pwd, "getpwnam", side_effect=KeyError):
            self.assertEqual(self.run_fixture()["status"], "candidate-offline-verified")

    def test_interrupted_offline_is_terminal(self):
        samples = self.trace_progress()
        def cancel(*args):
            raise KeyboardInterrupt
        self.kw["offline"] = cancel
        with self.assertRaises(KeyboardInterrupt):
            self.run_fixture()
        self.assertEqual(samples[-1][0], "interrupted")

    def test_failed_completion_never_announces_verification(self):
        samples = self.trace_progress()
        write = c.supervisor.write_receipt
        def fail(parent, name, evidence):
            if name == "completion.json":
                raise OSError("receipt unavailable")
            return write(parent, name, evidence)
        with patch.object(c.supervisor, "write_receipt", fail), self.assertRaises(OSError):
            self.run_fixture()
        self.assertEqual(samples[-1][0], "failed")
        self.assertNotIn("verified", [row[0] for row in samples])

    def test_offline_failure_cannot_finish(self):
        self.offline_ok=False
        with self.assertRaises(ValueError): self.run_fixture()
        self.assertIn("offline",self.events)
        self.assertEqual(c.journal.Journal(self.w.state).history()[0]["state"],"active")
        self.assertFalse((self.workspace/("attempt-"+self.review["request_id"])/"completion.json").exists())


class BridgeTests(unittest.TestCase):
    def test_real_fork_check_and_release(self):
        pins={"request_id":"a"*32,"policy_sha256":"b"*64,"selection_sha256":"c"*64}
        parent=os.getpid()
        @contextlib.contextmanager
        def factory(**actual):
            if os.getpid()==parent or actual!=pins:
                raise ValueError("not the exact child")
            yield Proof({**pins,"remote_agentops_scope_held":True,"operator_deploy_lock_held":True})
        with c.bridge._hold(pins,factory=factory,prepare=lambda:None,deadline=time.monotonic()+10) as held:
            self.assertTrue(held.recheck()["operator_deploy_lock_held"])
        with self.assertRaises(ValueError): held.recheck()

    def test_worker_refusal_is_redacted_and_cannot_enter(self):
        def factory(**binding):
            raise ModuleNotFoundError("private module path")
        with self.assertRaises(c.bridge.OwnerFailure) as failure:
            pins={"request_id":"a"*32,"policy_sha256":"b"*64,"selection_sha256":"c"*64}
            with c.bridge._hold(pins,factory=factory,prepare=lambda:None,deadline=time.monotonic()+5):
                self.fail("no admission")
        self.assertEqual(failure.exception.args, ("acquire", "module-unavailable"))

    def test_parent_exception_cannot_acknowledge_release(self):
        pins={"request_id":"a"*32,"policy_sha256":"b"*64,"selection_sha256":"c"*64}
        @contextlib.contextmanager
        def factory(**actual):
            yield Proof({**pins,"remote_agentops_scope_held":True,"operator_deploy_lock_held":True})
        with self.assertRaises(c.bridge.Deferred):
            with c.bridge._hold(pins,factory=factory,prepare=lambda:None,deadline=time.monotonic()+10):
                raise ValueError("fixture failure")


if __name__=="__main__":
    unittest.main()
