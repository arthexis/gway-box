"""Installed dispatch integration; fixture authorities only, never a device."""
from datetime import datetime, timezone
from contextlib import contextmanager
import time
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_recovery_coordinator as fixture
import test_recovery_systemd as system_fixture

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("installed",ROOT/"scripts/recovery-installed.py")
installed=importlib.util.module_from_spec(spec)
spec.loader.exec_module(installed)


class InstalledTests(unittest.TestCase):
    def setUp(self):
        f=fixture.IntegrationTests("test_end_to_end_real_capture_assembly_payload_and_journal")
        if hasattr(self, "fixture_node"):
            f.fixture_node = self.fixture_node
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f=f
        self.slot=f.f.root/"opportunities"
        self.slot.mkdir(mode=0o700)
        self.provider=b"# synthetic owner code; never executed\n"
        self.bundle={k:f.kw[k] for k in ("inventory","dependencies","selection","approval","plan","enrollment","review")}
        self.bundle.update(schema_version=1,**{k:str(f.kw[k]) for k in ("state","workspace","base_root","base_firmware")},
                           owner_import_paths=["/reviewed/fixture"],provider_sha256=hashlib.sha256(self.provider).hexdigest(),
                           system_reviews={})
        self.refresh()
        self.calls=[]
        self.legacy_check=lambda:True
        self.restore_ok=True
        self.fresh_ok=True
        for module in (installed.coordinator,installed.selected):
            clock=patch.object(module,"datetime",wraps=datetime)
            clock.start().now.side_effect=lambda *args:f.now
            self.addCleanup(clock.stop)
        mount=patch.object(installed.coordinator.card,"_target_mount",
                         side_effect=fixture.c.card._target_mount)
        mount.start()
        self.addCleanup(mount.stop)

    def refresh(self):
        review=self.bundle["review"]
        review["owner_import_paths_sha256"]=installed.digest(self.bundle["owner_import_paths"])
        review["owner_runtime_sha256"]=installed._runtime_pin(self.bundle)
        self.pin=hashlib.sha256(installed.selected.supervisor.canonical_json(self.bundle)).hexdigest()

    def builder(self,bundle):
        self.calls.append("builder")
        self.assertEqual(bundle,self.bundle)
        f=self.f
        return {"root_scope":f.root_scope,"media_scope":f.media_scope,"assembled_verifier":f.assembled,
                "group_scope_factory":self.group_scope,"verifiers":f.f.kw["verifiers"],
                "reconciliation_scope_factory":self.reconciliation_scope,
                "captures":{"history":f.f.capture_history}}

    @contextmanager
    def group_scope(self,name,directory,attempt,held):
        with self.f.group_scope(name,directory,attempt,held) as existing:
            outer=self
            class Scope:
                def recheck(self):
                    if getattr(outer, "provider_failed", False):
                        raise ValueError("provider snapshot changed")
                    return existing.recheck()
                def restoration_recheck(self,pins):
                    return {**pins,**dict.fromkeys(installed.RESTORE_FLAGS,outer.restore_ok)}
            yield Scope()

    @contextmanager
    def reconciliation_scope(self,pins,directory,deadline):
        self.calls.append("reconciliation-scope")
        self.assertGreater(deadline,time.monotonic())
        outer=self
        class Fresh:
            def recheck(self):
                return {**pins,**dict.fromkeys(installed.FRESH_FLAGS,outer.fresh_ok)}
        yield Fresh()

    def manager(self):
        sf=system_fixture.SystemTests("test_system_plan_durable_resume")
        sf.setUp()
        self.addCleanup(sf.doCleanups)
        for arg,value in (("_invoke",sf.invoke),("_file_digest",lambda _: "a"*64)):
            mock=patch.object(installed.systemd,arg,side_effect=value)
            mock.start()
            self.addCleanup(mock.stop)
        return sf

    def configure_reports(self,sf):
        # A reviewed system group in the real coordinator graph, rather
        # than calling groupscope against an arbitrary fixture directory.
        f=self.f.f; bundle=self.bundle; review=bundle["review"]; d=installed.digest
        for rows in (f.inventory["groups"],f.graph["groups"],f.approval["groups"]):
            for row in rows:
                if row["id"]=="developer-continuation":
                    row["id"]="reports-replay"
        for row in bundle["plan"]["mappings"]:
            if row["group"]=="developer-continuation":
                row["group"]="reports-replay"
        for key in ("inventory","dependencies"):
            review[key+"_sha256"]=d(bundle[key])
            f.selection[key+"_sha256"]=d(bundle[key])
            bundle["plan"][key+"_sha256"]=d(bundle[key])
        f.refresh_review()
        for key in ("selection","approval"):
            review[key+"_sha256"]=d(bundle[key])
            bundle["plan"][key+"_sha256"]=d(bundle[key])
        review["assembly_plan_sha256"]=d(bundle["plan"])
        f.policy["quiescence"]["candidate_units"]=list(set(f.policy["quiescence"]["candidate_units"]) |
                                                       (set(sf.review["plan"])-set(sf.review["drain_only"])))
        f.policy_pins()
        review["policy_sha256"]=f.kw["policy_sha256"]
        f.kw["verifiers"]["reports-replay"]=f.kw["verifiers"].pop("developer-continuation")
        bundle["system_reviews"]={"reports-replay":{"review":sf.review,"sha256":sf.pin,"drain_timeout":5}}
        self.refresh()

    def pending_attempt(self,sf):
        self.configure_reports(sf)
        # Work stops are real SystemAdapter operations against the simulated
        # manager. A lost owner restoration witness deliberately leaves the
        # journal pending for the fresh recovery command.
        original=installed.systemd._invoke.side_effect
        def invoke(args,timeout):
            result=original(args,timeout)
            if args[0]=="stop" and args[-1]==sf.service:
                self.restore_ok=False
                # Cause work admission to fail after the real stop.
                self.f.now=datetime(2026,12,21,0,0,tzinfo=timezone.utc)
            return result
        installed.systemd._invoke.side_effect=invoke
        with self.assertRaises(ValueError): self.dispatch()
        installed.systemd._invoke.side_effect=original
        journal=self.f.workspace/("attempt-"+self.bundle["review"]["request_id"])/"stage/reports-replay/quiescence.json"
        self.assertEqual(json.loads(journal.read_text())["status"],"pending")
        return journal

    def recover(self):
        return installed._reconcile(self.bundle,self.f.f.kw["policy_raw"],self.provider,self.pin,
              "reports-replay",loader=self.loader,package_scope=self.f.package_scope)

    def loader(self,raw):
        self.calls.append("loader")
        self.assertEqual(raw,self.provider)
        return self.builder

    def execute(self,**options):
        self.calls.append("execute")
        f=self.f
        # Real coordinator and real captured/restored disposable payload plus
        # fixture mounts, ownership, pressure and offline checks only.
        seams={k:f.kw[k] for k in ("package_scope","observe","offline","assemble","writer","budget_factory")}
        return installed.coordinator._execute(**options,**seams)

    def dispatch(self):
        return installed._dispatch(self.bundle,self.f.f.kw["policy_raw"],self.provider,self.pin,
              self.bundle["review"]["mode"],now=self.f.now,slot_directory=self.slot,
              loader=self.loader,execute=self.execute,legacy_check=self.legacy_check)

    def scheduled(self):
        self.f.now=datetime(2026,12,20,18,0,30,tzinfo=timezone.utc)
        self.bundle["review"].update(mode="scheduled",
             request_id=hashlib.sha256(b"scheduled-20261220T180000Z").hexdigest()[:32])
        self.refresh()

    def test_live_legacy_blocks_before_claim_or_provider(self):
        self.scheduled()
        def blocked():
            raise ValueError("legacy enabled")
        self.legacy_check=blocked
        with self.assertRaisesRegex(ValueError,"legacy enabled"):
            self.dispatch()
        self.assertEqual(self.calls,[])
        self.assertEqual(list(self.slot.iterdir()),[])

    def test_malformed_projection_blocks_before_provider(self):
        self.scheduled()
        for row in self.bundle["review"]["budget"]["capacity_projection"]["resources"].values():
            row["temporary_bytes"]=-1
        self.refresh()
        with self.assertRaises(ValueError):
            self.dispatch()
        self.assertEqual(self.calls,[])
        self.assertEqual(list(self.slot.iterdir()),[])

    def test_private_generation_api_is_never_called(self):
        original = self.f.root_scope
        @contextmanager
        def private_scope(pins):
            with original(pins) as proof:
                proof.generation_receipts = lambda *args: self.fail("private provider API")
                yield proof
        self.f.root_scope = private_scope
        self.assertEqual(self.dispatch()["status"], "candidate-offline-verified")

    def test_scheduled_provider_failure_stops_before_media(self):
        self.scheduled()
        def reject(*args, **kwargs):
            raise ValueError("provider snapshot unavailable")
        self.f.f.capture_history = reject
        with self.assertRaisesRegex(ValueError, "provider snapshot unavailable"):
            self.dispatch()
        self.assertNotIn("write", self.f.events)

    @contextmanager
    def cli_inputs(self, b):
        if not hasattr(self, "fixture_node"):
            with patch.object(installed,"_installed_inputs",return_value=(b,self.f.kw["policy_raw"],self.provider)):
                yield
            return
        import test_recovery_fleet as local
        from types import SimpleNamespace
        from contextlib import ExitStack
        fx = local.Fleet()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        system = self.f.w.root
        if self.fixture_node=="gway-004":
            self.f.observation["blockdevices"].pop(1)
            self.assertNotIn("group-developer-continuation",b["provider_components"])
        fx.system = system
        (system/"boot").mkdir(exist_ok=True)
        (system/"etc/hostname").write_text(self.fixture_node)
        fx.profile.update(box_id=self.fixture_node, enrollment=b["enrollment"], exclusions={},
                          direct=dict(scope="root-and-firmware",paths={},
                                      base_capture_sha256=installed.digest(b["plan"]["base_capture"])),
                          stage=dict(policy_sha256=b["review"]["policy_sha256"],
                                     approved_sha256=b["review"]["approval_sha256"]))
        claims = local.fleet.legacy_selection(b["inventory"],b["dependencies"])["claims"]
        raw_choices = json.dumps(dict(version=1,box_id=self.fixture_node,
            machine_sha256=fx.profile["machine_sha256"],
            providers={g["id"]:dict(requires=g["requires"]) for g in b["dependencies"]["groups"]},
            resources={key:dict(row,choice="include",present=True) for key,row in claims.items()})).encode()
        app = getattr(self,"application",None)
        if app:
            raw_choices = app.choices(system,b)
        fx.profile["node_profile_sha256"] = local.sha(raw_choices)
        recurring = getattr(self,"recurring",False)
        components = None
        if recurring:
            self.provider = (ROOT/"owners/recovery-provider.py").read_bytes()
            b["provider_sha256"] = local.sha(self.provider)
            components = {name:("from fixture_owner import build\n"
                "def build_authorities(bundle,**kwargs):\n"
                f"    return build({name!r},bundle,kwargs)\n").encode()
                for name in b["provider_components"]}
        if app:
            components.update(app.components())
        fx.packages(b["inventory"],b["dependencies"],sources=components)
        release = system/"etc/gway-box/fleet"
        import shutil
        if not release.exists():
            shutil.copytree(fx.root,release)
        decisions = release.parent/"node-profile.json"
        if not decisions.exists():
            decisions.write_bytes(raw_choices)
        self.assertEqual(decisions.read_bytes(),raw_choices)
        decisions.chmod(0o600)
        system.chmod(0o700)
        (release/"profile.json").chmod(0o600)
        b["fleet"] = local.fleet.dispatch_binding((release/"profile.json").read_bytes(),fx.pin,{})
        checker = local.fleet.load("check-timer-install-target")
        files = checker.preflight_recovery_runtime(stage_root=system, fleet_pin=fx.pin)
        generation = b["plan"]["generation_evidence"]
        runtime = system/"opt/gway-box"
        for name in files:
            target = runtime/name
            target.parent.mkdir(exist_ok=True, parents=True)
            if hasattr(self.f,"resume_from"):
                self.assertEqual(target.read_bytes(),(ROOT/name).read_bytes())
            else:
                shutil.copyfile(ROOT/name,target)
        manifest = {k:local.sha((runtime/k).read_bytes()) for k in files}
        generation.update(runtime_manifest=manifest, runtime_manifest_sha256=fixture.c.assembly.generation.audit.digest(manifest))
        b["custody"]["runtime_manifest_sha256"] = generation["runtime_manifest_sha256"]
        b["review"]["assembly_plan_sha256"] = installed.digest(b["plan"])
        sources = components or {key:key.encode() for key in b["provider_components"]}
        for group in b["inventory"]["groups"]:
            name = group["id"]
            sources["group-"+name] = (release/"providers"/name/"package").read_bytes()
        b["provider_components"] = {k:local.sha(v) for k,v in sources.items()}
        if getattr(self,"drift",False):
            b["fleet"]["exclusions"]={"extra":"/etc"}
        self.refresh()
        document = b
        if getattr(self,"recurring",False):
            composer = local.fleet.load("compose-recovery-dispatch")
            template = {k:v for k,v in b.items() if k!="fleet"}
            with ExitStack() as files:
                if not app:
                    files.enter_context(patch.object(composer.installed,"_sqlite_generation_coverage",return_value=set()))
                def directory(path):
                    fd = os.open(path,local.fleet.discovery.DIRECTORY)
                    files.callback(os.close,fd)
                    return fd
                options = dict(profile_bytes=(release/"profile.json").read_bytes(),profile_pin=fx.pin,
                    release_fd=directory(release),system_fd=directory(system),components=sources,
                    provider=self.provider,policy=self.f.kw["policy_raw"],modes=["manual","scheduled"],services={})
                with self.assertRaisesRegex(ValueError,"node-profile-changed"):
                    composer.compose_node(template,choices=raw_choices+b" ",**options)
                with self.assertRaises(ValueError):
                    composer.compose_node(template,choices=raw_choices,
                        **dict(options,components={**sources,"root":b"x"*(installed.LIMIT+1)}))
                document = composer.compose_node(template,choices=raw_choices,**options)
                self.assertEqual(document["template"],b)
                if hasattr(self,"saved_dispatch"):
                    if self.saved_dispatch.exists():
                        previous = json.loads(self.saved_dispatch.read_bytes())
                        self.assertEqual(previous["template"]["fleet"],document["template"]["fleet"])
                        document = previous
                    else:
                        self.saved_dispatch.write_bytes(installed.selected.supervisor.canonical_json(document))
                self.pin = local.sha(installed.selected.supervisor.canonical_json(document))
        authority_end = int(time.time())+600
        def read(path, **kwargs):
            if path==installed.AUTHORIZATION:
                return json.dumps(dict(schema_version=1,dispatch_sha256=self.pin,enabled=True,
                    erase_enrollment_sha256=b["review"]["enrollment_sha256"],modes=["manual","scheduled"],
                    valid_from=0,valid_until=authority_end)).encode()
            if path==installed.DISPATCH:
                return installed.selected.supervisor.canonical_json(document)
            if path==installed.POLICY:
                return self.f.kw["policy_raw"]
            if path==installed.PROVIDER:
                return self.provider
            if path.parent==installed.COMPONENTS:
                return sources[path.stem]
            return path.read_bytes()
        def unexpected(exc):
            # Expose the original traceback in these synthetic success cases only.
            raise exc
        with ExitStack() as stack:
            stack.enter_context(patch.object(installed,"public_reason",unexpected))
            if getattr(self,"recurring",False):
                def build(name, bundle, kwargs):
                    from functools import partial
                    self.assertEqual(bundle["fleet"],b["fleet"])
                    f = self.f
                    if name=="root" and app:
                        return app.authorities(f,bundle,kwargs["guards"])
                    if name=="root":
                        self.assertIn("guards",kwargs)
                        return dict(root_scope=f.root_scope,assembled_verifier=f.kw["assembled_verifier"])
                    if name=="media":
                        return dict(media_scope=f.media_scope,hold_custody=f.media_scope)
                    group = name.removeprefix("group-")
                    members = next(g["members"] for g in bundle["inventory"]["groups"] if g["id"]==group)
                    captures = {"history":f.f.capture_history} if "history" in members else {}
                    return dict(scope=partial(self.group_scope,group),verify=f.f.kw["verifiers"][group],
                                captures=captures,sqlite_sets=[],hold_admission=self.group_scope,
                                verify_assembled=f.assembled)
                stack.enter_context(patch.dict(sys.modules,fixture_owner=SimpleNamespace(build=build,app=app)))
                def remember(pin,current,template):
                    saved = installed._restoration_record(pin,current,template)
                    installed._history(current["review"]["request_id"]).write_text(json.dumps(saved))
                stack.enter_context(patch.object(installed,"_remember",remember))
                def refresh(evidence,request,deadline,native):
                    # The fixture generated its current simulated observations before
                    # entering the CLI. Use this request's baseline after a restart.
                    self.assertEqual(generation["baseline"]["generation"],request)
                    for key in ("baseline","baseline_sha256"):
                        evidence[key] = generation[key]
                if not app:
                    stack.enter_context(patch.object(installed,"refresh_baseline",refresh))
                stack.enter_context(patch.object(installed,"secrets",SimpleNamespace(
                    token_hex=lambda n:b["review"]["request_id"])))
            for target, name, value in ((installed,"__file__",str(runtime/"scripts/recovery-installed.py")),
                    (installed,"_read",read),(installed,"SYSTEM_ROOT",system),
                    (installed,"FLEET_ROOT",release),(installed.socket,"gethostname",lambda:self.fixture_node),
                    (installed.os,"getresuid",lambda:(0,0,0)),
                    (installed,"sys",SimpleNamespace(flags=SimpleNamespace(isolated=True)))):
                stack.enter_context(patch.object(target,name,value))
            yield

    def run_live_cli(self, mode, fault=None):
        from contextlib import redirect_stdout, nullcontext
        import io
        f=self.f
        def invoke():
            b=self.bundle
            if hasattr(self,"application"):
                self.application.configure(self)
            b.update(schema_version=2,base_root=str(f.kw["base_root"]),base_firmware=str(f.kw["base_firmware"]))
            b["provider_components"]={key:"a"*64 for key in
                ("media","root",*("group-"+row["id"] for row in b["inventory"]["groups"]))}
            self.custody_review()
            generation=b["plan"]["generation_evidence"]
            b["custody"].update(prior_format="disposable-target-v1",prior_mount=None,prior_enrollment=None,
                runtime_manifest_sha256=generation["runtime_manifest_sha256"],
                machine_id_sha256=generation["baseline"]["source_identity"]["machine_sha256"])
            b["review"]["budget"]["capacity_projection"]["metadata_bytes"]=100000
            self.refresh()
            f.media_scope=f.kw["media_scope"]
            verifier=f.kw["assembled_verifier"]
            def provider(raw):
                def build(bundle):
                    return {**self.builder(bundle),"assembled_verifier":verifier}
                return build
            spec=importlib.util.spec_from_file_location("stream_cli",ROOT/"scripts/gway-box.py")
            cli=importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cli)
            output=io.StringIO()
            # The synthetic native DB lives in a temporary fixture, not at
            # its production absolute path. Exercise real dispatch, stage,
            # SQLite restore, assembly, candidate and completion paths.
            with patch.object(cli,"load_script",return_value=installed), \
                 self.cli_inputs(b), \
                 (nullcontext() if hasattr(self,"application") else patch.object(installed,"_sqlite_generation_coverage",return_value=set())), \
                 (nullcontext() if getattr(self,"recurring",False) else patch.object(installed,"_provider",side_effect=provider)), \
                 patch.object(installed,"selected",fixture.c.selected), \
                 patch.object(installed,"coordinator",fixture.c), \
                 patch.object(installed,"OPPORTUNITIES",self.slot), \
                 patch.object(installed.systemd,"verify_legacy_inactive",return_value=True), \
                 patch.object(installed,"datetime",wraps=datetime) as clock, \
                 patch.object(fixture.c,"execute_recovery",side_effect=self.execute),redirect_stdout(output):
                clock.now.return_value=f.now
                command=["backup","run-installed","--mode",mode,"--dispatch-sha256",self.pin]
                if getattr(self,"fixed_dispatch",None):
                    command[-1]=self.fixed_dispatch
                if getattr(f,"resume_from",None):
                    command.extend(["--resume-from",f.resume_from])
                code=cli.main(command)
                if fault:
                    self.assertEqual(code,3)
                    result=json.loads(output.getvalue())
                    self.assertEqual(result["status"],"interrupted")
                    self.assertTrue(result["target_may_have_changed"])
                    self.assertFalse(result["restore_verified"])
                    raise InterruptedError("fixture confirmed")
                self.assertEqual(code,0,output.getvalue())
                if hasattr(self,"fixture_node"):
                    copy_count = f.events.count("usb")
                    resumed = io.StringIO()
                    with redirect_stdout(resumed):
                        self.assertEqual(cli.main(["backup","resume-closed","--request-id",
                            b["review"]["request_id"],"--dispatch-sha256",self.pin]),0)
                    self.assertEqual(json.loads(resumed.getvalue())["status"],"copy-completed-pending-boot")
                    self.assertEqual(copy_count,f.events.count("usb"))
            return json.loads(output.getvalue())
        f.run_stream(mode=mode,invoke=invoke,fault=fault)

    def test_cli_interrupted_target_is_not_an_admission_deferral(self):
        with self.assertRaisesRegex(InterruptedError,"fixture confirmed"):
            self.run_live_cli("manual",fault="interrupt")

    def test_live_manual_cli(self):
        self.run_live_cli("manual")

    def test_live_scheduled_cli(self):
        self.run_live_cli("scheduled")

    def test_manual_dispatch_real_coordinator(self):
        outcome=self.dispatch()
        self.assertEqual(outcome["status"],"candidate-offline-verified")
        self.assertEqual(self.calls,["loader","builder","execute"])
        self.assertFalse(outcome["production_last_good"])

    def custody_review(self):
        old=installed.selected._freeze(self.bundle["enrollment"])
        for p in old["partitions"]:
            for key in ("uuid","partuuid"):
                p[key]="e"+p[key][1:]
        self.bundle["custody"]={"machine_id_sha256":"1"*64,"runtime_manifest_sha256":"2"*64,
            "max_temperature_millicelsius":70000,"prior_mount":"/fixture/prior","prior_enrollment":old,
            "prior_format":"box-completion-v1",
            "target_projection":{k:{"bytes":500000,"entries":100} for k in ("root","firmware")}}

    def test_v2_provider_composition_reaches_real_coordinator(self):
        # No live components; use the source-owned composition with the same
        # disposable owner fixture boundaries as the existing coordinator test.
        source=(ROOT/"owners/recovery-provider.py").read_bytes()
        self.provider=source
        self.bundle["provider_sha256"]=hashlib.sha256(source).hexdigest()
        self.bundle["schema_version"]=2
        self.custody_review()
        names={"root","media","group-system-rebuild","group-developer-continuation"}
        fragments={name:("# fixture component "+name+"\n").encode() for name in names}
        self.bundle["provider_components"]={name:hashlib.sha256(raw).hexdigest() for name,raw in fragments.items()}
        self.refresh()
        f=self.f
        parts={"root":lambda b,**kw:{"root_scope":f.root_scope,"assembled_verifier":f.assembled},
               "media":lambda b,**kw:{"media_scope":lambda pins,end,guard:f.media_scope(pins,end),"hold_custody":f.root_scope}}
        for group in ("system-rebuild","developer-continuation"):
            def build(bundle,group=group):
                return {"scope":lambda directory,attempt,held:self.group_scope(group,directory,attempt,held),
                        "verify":f.f.kw["verifiers"][group],"sqlite_sets":[],
                        "hold_admission":f.root_scope,"verify_assembled":f.assembled,
                        "captures":{"history":f.f.capture_history} if group=="developer-continuation" else {}}
            parts["group-"+group]=build
        compile_real=installed._compile_builder
        def compile_component(raw,path):
            if path==installed.PROVIDER:
                return compile_real(raw,path)
            self.assertEqual(raw,fragments[path.stem])
            return parts[path.stem]
        with patch.object(installed,"_read",side_effect=lambda p,**kw:fragments[p.stem]), \
                patch.object(installed,"_compile_builder",side_effect=compile_component):
            self.loader=installed._provider
            outcome=self.dispatch()
        self.assertEqual(outcome["status"],"candidate-offline-verified")
        self.assertFalse(outcome["boot_tested"])

    def test_v2_component_pin_tamper_blocks_before_claim(self):
        self.scheduled()
        self.bundle["schema_version"]=2
        self.custody_review()
        self.bundle["provider_components"]={name:"a"*64 for name in
            ("root","media","group-system-rebuild","group-developer-continuation")}
        self.refresh()
        self.bundle["provider_components"]["root"]="b"*64
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(self.calls,[])
        self.assertFalse(list(self.slot.iterdir()))

    def test_scheduled_claim_shared_and_duplicate_blocked(self):
        self.scheduled()
        self.assertEqual(self.dispatch()["status"],"candidate-offline-verified")
        record=json.loads((self.slot/"scheduled-20261220T180000Z.json").read_text())
        self.assertEqual(record["status"],"dispatch-intent")
        self.assertFalse(record["backup_admitted"])
        with self.assertRaises(FileExistsError):
            self.dispatch()
        self.assertEqual(self.calls,["loader","builder","execute"])
        with self.assertRaises(ValueError):
            installed.opportunity.record_deferral(self.slot,slot=record["opportunity_id"],
                    policy_sha256=record["policy_sha256"],estimated_seconds=120,reason="local-reservation-unavailable")

    def test_historical_deferral_blocks_installed_dispatch(self):
        self.scheduled()
        installed.opportunity.record_deferral(self.slot,slot="scheduled-20261220T180000Z",
             policy_sha256=self.bundle["review"]["policy_sha256"],estimated_seconds=120,
             reason="local-reservation-unavailable")
        with self.assertRaises(FileExistsError): self.dispatch()
        self.assertEqual(self.calls,[])

    def test_partial_slot_blocks_before_owner_code(self):
        self.scheduled()
        (self.slot/"scheduled-20261220T180000Z.json").touch(mode=0o600)
        with self.assertRaises(FileExistsError): self.dispatch()
        self.assertEqual(self.calls,[])

    def test_missed_slot_no_provider_or_claim(self):
        self.scheduled()
        self.f.now=datetime(2026,12,20,18,1,tzinfo=timezone.utc)
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(self.calls,[])
        self.assertEqual(list(self.slot.iterdir()),[])

    def test_provider_digest_change_no_effect(self):
        self.provider+=b"# changed"
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(self.calls,[])

    def test_missing_owner_callback_no_execution(self):
        self.scheduled()
        def loader(raw):
            def builder(bundle):
                authority=self.builder(bundle)
                authority["captures"]={}
                return authority
            return builder
        self.loader=loader
        with self.assertRaises(ValueError): self.dispatch()
        self.assertNotIn("execute",self.calls)
        self.assertEqual(len(list(self.slot.iterdir())),1)

    def test_installed_timer_plan_fixed_one_shot_no_activation(self):
        self.scheduled()
        result=installed._timer_plan(self.bundle,self.f.f.kw["policy_raw"],self.pin,
                                datetime(2026,12,20,17,50,tzinfo=timezone.utc))
        self.assertFalse(result["activation_authorized"])
        self.assertFalse(result["admitted"])
        service=result["units"]["gway-box-backup.service"]
        self.assertIn("backup run-installed --mode scheduled --dispatch-sha256 "+self.pin,service)
        self.assertIn("python3 -I -B",service)
        self.assertIn("PrivateMounts=yes",service)
        self.assertNotIn("PrivateDevices=yes",service)
        timer=result["units"]["gway-box-backup.timer"]
        self.assertIn("OnCalendar=2026-12-20 18:00:00 UTC",timer)
        self.assertIn("Persistent=false",timer)

    def test_actual_system_scope_is_composed_with_owner_and_journal(self):
        sf=self.manager()
        self.configure_reports(sf)
        self.assertEqual(self.dispatch()["status"],"candidate-offline-verified")
        self.assertEqual(sf.effects,[("stop",sf.trigger),("stop",sf.service),
                                     ("start",sf.service),("start",sf.trigger)])
        journal=self.f.workspace/("attempt-"+self.bundle["review"]["request_id"])/"stage/reports-replay/quiescence.json"
        self.assertEqual(json.loads(journal.read_text())["status"],"reconciled")

    def test_work_window_expiry_restores_without_backup_completion(self):
        sf=self.manager()
        self.configure_reports(sf)
        original=installed.systemd._invoke.side_effect
        def invoke(args,timeout):
            result=original(args,timeout)
            if args[0]=="stop" and args[-1]==sf.service:
                self.f.now=datetime(2026,12,21,0,0,tzinfo=timezone.utc)
            return result
        installed.systemd._invoke.side_effect=invoke
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(sf.effects,[("stop",sf.trigger),("stop",sf.service),
                                     ("start",sf.service),("start",sf.trigger)])
        journal=self.f.workspace/("attempt-"+self.bundle["review"]["request_id"])/"stage/reports-replay/quiescence.json"
        self.assertEqual(json.loads(journal.read_text())["status"],"reconciled")
        self.assertNotIn("write",self.f.events)
        self.assertEqual(installed.coordinator.journal.Journal(self.f.w.state).status()["active_count"],1)

    def test_publication_change_aborts_capture_but_restores_paused_units(self):
        sf = self.manager()
        self.configure_reports(sf)
        original = installed.systemd._invoke.side_effect
        def invoke(args, timeout):
            result = original(args, timeout)
            if args[0] == "stop" and args[-1] == sf.service:
                self.provider_failed = True
            return result
        installed.systemd._invoke.side_effect = invoke
        with self.assertRaisesRegex(ValueError, "provider snapshot changed"):
            self.dispatch()
        self.assertEqual(sf.effects, [("stop", sf.trigger), ("stop", sf.service),
                                      ("start", sf.service), ("start", sf.trigger)])
        self.assertNotIn("write", self.f.events)

    def test_persistent_load_after_stop_restores_services(self):
        sf=self.manager()
        self.configure_reports(sf)
        class Pressure(fixture.Budget):
            def observe(self,*args,**kwargs):
                if ("stop",sf.service) in sf.effects and ("start",sf.service) not in sf.effects:
                    raise installed.coordinator.system.PagingDeferred(False,True,False,True)
                return super().observe(*args,**kwargs)
        self.f.kw["budget_factory"]=Pressure
        with self.assertRaises(ValueError):
            self.dispatch()
        self.assertEqual(sf.effects,[("stop",sf.trigger),("stop",sf.service),
                                     ("start",sf.service),("start",sf.trigger)])
        self.assertNotIn("write",self.f.events)

    def test_pressure_loss_restores_without_backup_completion(self):
        sf=self.manager()
        self.configure_reports(sf)
        class Pressure(fixture.Budget):
            def observe(self,*args,**kwargs):
                value=super().observe(*args,**kwargs)
                if ("stop",sf.service) in sf.effects:
                    value["resource_pressure_clear"]=False
                return value
        self.f.kw["budget_factory"]=Pressure
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(sf.effects,[("stop",sf.trigger),("stop",sf.service),
                                     ("start",sf.service),("start",sf.trigger)])
        self.assertNotIn("write",self.f.events)

    def test_staging_capacity_loss_restores_without_backup_completion(self):
        sf=self.manager()
        self.configure_reports(sf)
        class Space(fixture.Budget):
            def observe(self,*args,**kwargs):
                if ("stop",sf.service) in sf.effects:
                    raise ValueError("fixture staging capacity lost")
                return super().observe(*args,**kwargs)
        self.f.kw["budget_factory"]=Space
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(sf.effects,[("stop",sf.trigger),("stop",sf.service),
                                     ("start",sf.service),("start",sf.trigger)])
        self.assertNotIn("write",self.f.events)

    def test_media_disappearance_restores_without_backup_completion(self):
        sf=self.manager()
        self.configure_reports(sf)
        normal=self.f.observation
        def observe(deadline):
            if ("stop",sf.service) in sf.effects:
                return {"blockdevices":normal["blockdevices"][:-1]}
            return normal
        self.f.kw["observe"]=observe
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(sf.effects,[("stop",sf.trigger),("stop",sf.service),
                                     ("start",sf.service),("start",sf.trigger)])
        self.assertNotIn("write",self.f.events)

    def test_missing_restoration_callback_blocks_stop(self):
        sf=self.manager()
        self.configure_reports(sf)
        self.group_scope=self.f.group_scope
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(sf.effects,[])

    def test_restore_authority_required_before_first_stop(self):
        sf=self.manager()
        self.configure_reports(sf)
        self.restore_ok=False
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(sf.effects,[])
        self.assertNotIn("write",self.f.events)

    def test_fresh_reconciliation_after_interruption_and_expired_window(self):
        sf=self.manager()
        journal=self.pending_attempt(sf)
        self.assertEqual(sf.effects,[("stop",sf.trigger),("stop",sf.service)])
        result=self.recover()
        self.assertEqual(result["status"],"services-reconciled")
        self.assertFalse(result["backup_resumed"])
        self.assertFalse(result["reservation_released"])
        self.assertEqual(sf.effects,[("stop",sf.trigger),("stop",sf.service),
                                     ("start",sf.service),("start",sf.trigger)])
        self.assertEqual(json.loads(journal.read_text())["status"],"reconciled")
        self.assertEqual(self.recover()["status"],"services-reconciled")
        self.assertEqual(len(sf.effects),4)
        self.assertNotIn("write",self.f.events)

    def test_fresh_reconciliation_refuses_missing_ownership_or_changed_binding(self):
        sf=self.manager()
        journal=self.pending_attempt(sf)
        self.fresh_ok=False
        with self.assertRaises(ValueError): self.recover()
        self.assertEqual(len(sf.effects),2)
        self.fresh_ok=True
        self.pin="a"*64
        with self.assertRaises(ValueError): self.recover()
        self.assertEqual(len(sf.effects),2)
        self.assertEqual(json.loads(journal.read_text())["status"],"pending")

    def test_fresh_reconciliation_rejects_changed_topology(self):
        sf=self.manager()
        journal=self.pending_attempt(sf)
        sf.external["tmp.mount"]["LoadState"]="loaded"
        with self.assertRaises(ValueError): self.recover()
        self.assertEqual(len(sf.effects),2)
        self.assertEqual(json.loads(journal.read_text())["status"],"pending")

    def test_fresh_reconciliation_rejects_changed_attempt(self):
        sf=self.manager()
        journal=self.pending_attempt(sf)
        attempt=journal.parent.parent/"attempt.json"
        value=json.loads(attempt.read_text())
        value["request_id"]="e"*32
        attempt.write_bytes(installed.selected.supervisor.canonical_json(value))
        with self.assertRaises(ValueError): self.recover()
        self.assertEqual(len(sf.effects),2)
        self.assertEqual(json.loads(journal.read_text())["status"],"pending")

    def test_reconcile_cli_without_installed_authority_is_deferred(self):
        run=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/gway-box.py"),"backup","reconcile-installed",
                           "--group","reports-replay","--dispatch-sha256","a"*64],capture_output=True,text=True)
        self.assertEqual(run.returncode,3)
        self.assertFalse(json.loads(run.stdout)["admitted"])

    def test_non_group_unit_rejected_before_provider(self):
        self.bundle["system_reviews"]={"system-rebuild":{
            "review":{"plan":{"sshd.service":[]}},"sha256":"b"*64,"drain_timeout":5}}
        self.refresh()
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(self.calls,[])

    def test_development_cli_stays_disconnected(self):
        run=subprocess.run([sys.executable,"-B",str(ROOT/"scripts/gway-box.py"),"backup","run-installed",
                           "--mode","manual","--dispatch-sha256","a"*64],capture_output=True,text=True)
        self.assertEqual(run.returncode,3)
        self.assertFalse(json.loads(run.stdout)["admitted"])

    def test_cli_aggregate_cpu_defer_is_specific_without_leaking_exception(self):
        from contextlib import redirect_stdout
        import io
        spec=importlib.util.spec_from_file_location("cli",ROOT/"scripts/gway-box.py")
        cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)
        for exc, reason in (
                (installed.coordinator.system.AggregateCPUDeferred("private detail"),
                 "installed-recovery-aggregate-cpu-pressure"),
                (ValueError("private detail"), "installed-recovery-dispatch-invalid-value")):
            output=io.StringIO()
            with patch.object(cli,"load_script",return_value=installed), patch.object(
                    installed,"run",side_effect=exc), redirect_stdout(output):
                assert cli.main(["backup","run-installed","--mode","manual",
                                 "--dispatch-sha256","a"*64])==3
            self.assertEqual(json.loads(output.getvalue())["reason"],reason)
            self.assertNotIn("private detail",output.getvalue())



class PrivateReadTests(unittest.TestCase):
    def test_owned_private_file_only(self):
        with tempfile.TemporaryDirectory(dir=Path.home()) as tmp:
            path=Path(tmp)/"review.json"
            path.write_text("{}")
            path.chmod(0o600)
            self.assertEqual(installed._read(path,uid=os.geteuid(),private=True),b"{}")
            path.chmod(0o644)
            with self.assertRaises(ValueError): installed._read(path,uid=os.geteuid(),private=True)
            path.chmod(0o600)
            other=path.with_name("symlink")
            other.symlink_to(path)
            with self.assertRaises(ValueError): installed._read(other,uid=os.geteuid(),private=True)


class AdmissionReceipts(unittest.TestCase):
    def test_all_base_deferrals_have_fixed_redacted_reasons(self):
        import ast
        import inspect
        base=installed.coordinator.assembly.base_capture
        codes=set()
        for call in ast.walk(ast.parse(inspect.getsource(base))):
            if not isinstance(call,ast.Call) or not isinstance(call.func,ast.Name):
                continue
            if call.func.id not in ("require","Deferred"):
                continue
            arg=call.args[-1]
            if isinstance(arg,ast.Constant):
                codes.add(arg.value)
        self.assertGreater(len(codes),50)
        self.assertFalse(codes-installed._BASE_FAILURES)
        for msg in codes:
            reason=installed.public_reason(base.Deferred(msg))
            self.assertRegex(reason,r"^installed-recovery-[a-z0-9-]+$")
            self.assertNotIn("unexpected",reason)

    def test_error_classes_exit_codes_and_pacing_are_private(self):
        c=installed.coordinator
        base=c.assembly.base_capture
        for error,token in ((PermissionError(13,"secret","/private"),"os-errno-13"),
                            (TypeError("secret"),"type-error"),
                            (subprocess.CalledProcessError(23,["secret"]),"process-exit-23"),
                            (TimeoutError("secret"),"timeout"),
                            (base.TransferFailure(23,verifying=True),"rsync-verify-exit-23"),
                            (base.TransferFailure(12,verifying=False),"rsync-copy-exit-12"),
                            (Exception("secret"),"unexpected-exception")):
            def transaction(*,episode):
                episode.phase_name="base"
                episode.pacing_waits=3
                raise error
            with patch.object(c,"_transaction",transaction):
                try:
                    c._execute()
                except Exception as exc:
                    reason=installed.public_reason(exc)
                    self.assertIn(token+"-phase-base-waits-3",reason)
                    self.assertNotIn("secret",reason)
                    self.assertNotIn("/",reason)
                else:
                    self.fail("exception swallowed")

    def test_history_and_live_maintenance_are_distinct(self):
        journal = installed.coordinator.journal
        with tempfile.TemporaryDirectory() as directory:
            ledger = journal.Journal(Path(directory))
            ledger.initialize()
            token = ledger.reserve("previous", "maintenance")
            with self.assertRaises(journal.Busy):
                ledger.require_available("fresh")
            with self.assertRaises(ValueError):
                ledger.finish("previous", "wrong", "failed")
            with self.assertRaises(journal.Busy):
                ledger.require_available("fresh")
            ledger.finish("previous", token, "failed")
            ledger.require_available("fresh")
            with self.assertRaises(journal.Busy):
                ledger.require_available("previous")

    def test_redacted_admission_phase_keeps_original_failure(self):
        c = installed.coordinator
        for error, reason in (
                (c.system.SwapReadDeferred("swap reads exceed reviewed bound"), "swap-read-pressure"),
                (c.system.Deferred("memory paging activity exceeds reviewed bound"), "paging-pressure"),
                (c.system.PagingDeferred(True,True,False,True), "paging-pgmajfault-pgscan-direct-pswpout"),
                (ValueError("/private/selector"), "dispatch-invalid-value")):
            def transaction(*, episode):
                episode.phase_name = "admission"
                raise error
            with patch.object(c, "_transaction", transaction):
                try:
                    c._execute()
                except Exception as exc:
                    self.assertIs(exc, error)
                    self.assertEqual(installed.public_reason(exc),
                                     "installed-recovery-"+reason+"-phase-admission-waits-0")
                else:
                    self.fail("exception swallowed")

    def test_wait_requires_fresh_pass_and_never_repeats_effects(self):
        from unittest.mock import Mock
        c = installed.coordinator
        budget = Mock()
        cold = c.system.SwapReadDeferred("swap reads exceed reviewed bound")
        now=[1.0]
        options = dict(clock=lambda: now[0], sleep=lambda n:now.__setitem__(0,now[0]+n), binding=(1, 2))
        budget.observe.side_effect = [cold, {"resource_pressure_clear": True}]
        self.assertTrue(c._paced_sample(budget, ".", 9, lambda:None, **options)["resource_pressure_clear"])
        self.assertEqual(budget.observe.call_count, 2)
        budget.observe.reset_mock()
        budget.observe.side_effect = cold
        with self.assertRaises(c.system.SwapReadDeferred):
            c._paced_sample(budget, ".", 9, lambda:None, **options)
        self.assertEqual(budget.observe.call_count, 3)
        budget.observe.reset_mock()
        with self.assertRaises(c.system.SwapReadDeferred):
            c._paced_sample(budget, ".", 6, lambda:None, **options)
        budget.observe.assert_called_once_with(".", binding=(1, 2))


class LiveSQLiteBaseline(unittest.TestCase):
    def setUp(self):
        import sqlite3
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "work.db"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.audit = installed.coordinator.assembly.generation.audit
        self.tree = self.audit.Tree(self.root, self.root)
        baseline = {"resources":[dict(kind="sqlite", stage="offline", owner="worker",
                                      selector={"path":"work.db"})]}
        plan = {"mappings":[dict(resource="db", volume="root", source="file", destination="work.db")]}
        binding = dict(method="sqlite-discovery", owner="worker",
                       selectors=[dict(id="file", path="/work.db", kind="sqlite")])
        self.native = installed._sqlite_generation_coverage(plan, {"db":binding}, baseline)
        self.assertEqual(self.native, {("worker","work.db")})
        self.assertEqual(installed._sqlite_generation_coverage(plan, {}, baseline), set())
        binding["method"] = "sqlite"
        self.assertEqual(installed._sqlite_generation_coverage(plan, {"db":binding}, baseline), self.native)
        plan["mappings"][0]["destination"] = "other.db"
        with self.assertRaises(installed.Deferred):
            installed._sqlite_generation_coverage(plan, {"db":binding}, baseline)

    def refresh(self, native):
        row = dict(id="work", owner="worker", category="databases", stage="offline",
                   kind="sqlite", selector={"path":"work.db"}, disposition="required")
        spec = dict(schema_version=1, generation="a"*32, source_node="source",
                    scope="partial", resources=[row])
        identity = dict(machine_sha256="1"*64, root_uuid="a", root_partuuid="b",
                        boot_uuid="c", boot_partuuid="d")
        evidence = {"baseline":dict(spec, spec_sha256=self.audit.digest(spec),
                    source_identity=identity, resources=[dict(row, expected={"integrity":"ok"})])}
        with patch.object(self.audit, "Tree", return_value=self.tree):
            installed.refresh_baseline(evidence, "b"*32, time.monotonic()+10, native)
        return evidence["baseline"]["resources"][0]["expected"]

    def test_committed_wal_with_concurrent_writer(self):
        import sqlite3
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE t(x)")
        self.db.execute("INSERT INTO t VALUES (1)")
        self.db.commit()
        self.db.execute("INSERT INTO t VALUES (2)")
        for missing in (set(), {("other","work.db")}, {("worker","other.db")}):
            with self.assertRaises(installed.SQLiteBaselineRefused) as refused:
                self.refresh(missing)
            self.assertEqual(refused.exception.reason, "sqlite-snapshot-required")
        actual = self.refresh(self.native)
        captured, restored = self.root/"capture", self.root/"restore"
        installed.selected.supervisor.native_roundtrip(
            "sqlite", self.path, captured, restored, time.monotonic()+10)
        self.assertEqual(actual, {"integrity":"ok",
                                  "content_sha256":hashlib.sha256(captured.read_bytes()).hexdigest()})
        from contextlib import closing
        with closing(sqlite3.connect(restored)) as check:
            self.assertEqual(check.execute("SELECT * FROM t").fetchall(), [(1,)])
        self.assertTrue(self.db.in_transaction)
        for suffix in ("-wal", "-shm"):
            self.assertTrue(Path(str(self.path)+suffix).exists())

    def test_rollback_journal_remains_owned_by_writer(self):
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute("CREATE TABLE t(x)")
        self.db.execute("INSERT INTO t VALUES (3)")
        self.assertEqual(self.refresh(self.native)["integrity"], "ok")
        self.assertTrue(Path(str(self.path)+"-journal").is_file())
        self.db.commit()

    def test_changed_access_and_denied_snapshot_refused(self):
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("CREATE TABLE t(x)")
        provider = installed.selected.supervisor.sqlite_capture
        capture = provider.snapshot
        def change_access(*args, **kwargs):
            receipt = capture(*args, **kwargs)
            self.path.chmod(0o400)
            return receipt
        with patch.object(provider, "snapshot", side_effect=PermissionError):
            with self.assertRaises(installed.SQLiteBaselineRefused):
                self.refresh(self.native)
        with patch.object(provider, "snapshot", side_effect=change_access):
            with self.assertRaises(installed.SQLiteBaselineRefused) as refused:
                self.refresh(self.native)
            self.assertEqual(refused.exception.reason, "sqlite-source-changed")

    def test_unsafe_auxiliary_refused(self):
        self.db.execute("CREATE TABLE t(x)")
        self.path.with_name("work.db-shm").symlink_to(self.path)
        with self.assertRaises(installed.SQLiteBaselineRefused):
            self.refresh(self.native)

    def test_corrupt_source_refused(self):
        self.db.close()
        self.path.write_bytes(b"invalid database"*100)
        self.path.with_name("work.db-journal").touch()
        with self.assertRaises(installed.SQLiteBaselineRefused):
            self.refresh(self.native)


class FleetWriterTests(unittest.TestCase):
    def attempt(self, node, mode, recurring=False):
        case = InstalledTests()
        case.recurring = recurring
        case.fixture_node = node
        case.setUp()
        self.addCleanup(case.doCleanups)
        case.run_live_cli(mode)
        self.assertEqual(fixture.c.card.media.local_node(),"gway-001")

    def test_unapproved_exclusion_before_media(self):
        case = InstalledTests()
        case.fixture_node = "gway-004"
        case.drift = True
        case.setUp()
        self.addCleanup(case.doCleanups)
        with self.assertRaisesRegex(installed.Refused,"owner-contract-changed"):
            case.run_live_cli("manual")
        self.assertNotIn("media-enter",case.f.events)
        self.assertNotIn("prepare-target",case.f.events)
        self.assertEqual(fixture.c.card.media.local_node(),"gway-001")

    def test_004_manual(self):
        self.attempt("gway-004","manual")

    def test_004_scheduled(self):
        self.attempt("gway-004","scheduled")

    def test_recurring_manual(self):
        self.attempt("gway-004","manual",True)

    def test_recurring_scheduled(self):
        self.attempt("gway-004","scheduled",True)

    def test_001_cutover(self):
        self.attempt("gway-001","manual")


if __name__=="__main__":
    unittest.main()
