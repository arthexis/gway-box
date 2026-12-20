"""Installed dispatch integration; fixture authorities only, never a device."""
from datetime import datetime, timezone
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
                "group_scope_factory":f.group_scope,"verifiers":f.f.kw["verifiers"],
                "captures":{"history":f.f.capture_history}}

    def loader(self,raw):
        self.calls.append("loader")
        self.assertEqual(raw,self.provider)
        return self.builder

    def execute(self,**options):
        self.calls.append("execute")
        f=self.f
        # Real coordinator and real captured/restored disposable payload plus
        # fixture mounts, ownership, pressure and offline checks only.
        seams={k:f.kw[k] for k in ("package_scope","owner_scope","observe","offline","assemble","writer","budget_factory")}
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

    def test_manual_dispatch_real_coordinator(self):
        outcome=self.dispatch()
        self.assertEqual(outcome["status"],"candidate-offline-verified")
        self.assertEqual(self.calls,["loader","builder","execute"])
        self.assertFalse(outcome["production_last_good"])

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
        sf=system_fixture.SystemTests("test_system_plan_durable_resume")
        sf.setUp()
        self.addCleanup(sf.doCleanups)
        # Only the actual system-manager subprocess and installed hash
        # observation are fixtures. Use source SystemAdapter + pause.
        with patch.object(installed.systemd,"_invoke",side_effect=sf.invoke), \
             patch.object(installed.systemd,"_file_digest",return_value="a"*64):
            self.bundle["system_reviews"]={"reports-replay":{
                "review":sf.review,"sha256":sf.pin,"drain_timeout":5}}
            bindings=installed.selected._review(self.bundle["inventory"],self.bundle["dependencies"],
                          self.bundle["selection"],self.bundle["approval"],self.bundle["review"]["approval_sha256"])
            authority=installed._authorities(self.bundle,bindings,self.builder,self.legacy_check)
            with authority["group_scope_factory"]("reports-replay",sf.root,"b"*64,
                                      fixture.Proof({"root_package_lock_held":True})) as proof:
                self.assertTrue(proof.recheck())
            self.assertEqual(sf.effects,[("stop",sf.trigger),("stop",sf.service),
                                          ("start",sf.service),("start",sf.trigger)])
            self.assertEqual(json.loads((sf.root/"quiescence.json").read_text())["status"],"reconciled")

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


if __name__=="__main__":
    unittest.main()
