import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("manager", ROOT/"scripts/recovery-systemd.py")
manager = importlib.util.module_from_spec(spec)
spec.loader.exec_module(manager)
q = manager.quiescence

class Proof:
    def recheck(self):
        return True

class LegacyTests(unittest.TestCase):
    def setUp(self):
        self.rows={}
        for name in (manager.LEGACY_TIMER,manager.LEGACY_SERVICE):
            self.rows[name]=dict(Id=name,LoadState="loaded",ActiveState="inactive",
                SubState="dead",UnitFileState="disabled",NeedDaemonReload="no",TriggeredBy="")
        self.rows[manager.LEGACY_SERVICE].update(UnitFileState="static",TriggeredBy=manager.LEGACY_TIMER)
        self.addCleanup(patch.stopall)
        patch.object(manager,"_invoke",side_effect=self.invoke).start()

    def invoke(self,args,timeout):
        self.assertEqual(args[0],"show")
        return "\n".join(k+"="+v for k,v in self.rows[args[-1]].items())

    def test_retired_legacy_is_read_only(self):
        self.assertTrue(manager.verify_legacy_inactive())
        for row in self.rows.values():
            row.update(LoadState="not-found",UnitFileState="",TriggeredBy="")
        self.assertTrue(manager.verify_legacy_inactive())

    def test_enabled_elapsed_and_running_legacy_rejected(self):
        timer=self.rows[manager.LEGACY_TIMER]
        timer.update(UnitFileState="enabled",ActiveState="active",SubState="elapsed")
        with self.assertRaises(ValueError): manager.verify_legacy_inactive()
        timer.update(ActiveState="inactive",SubState="dead")
        with self.assertRaises(ValueError): manager.verify_legacy_inactive()
        timer.update(UnitFileState="disabled")
        self.rows[manager.LEGACY_SERVICE].update(ActiveState="activating",SubState="start")
        with self.assertRaises(ValueError): manager.verify_legacy_inactive()

    def test_unknown_trigger_or_stale_manager_rejected(self):
        row=self.rows[manager.LEGACY_SERVICE]
        row["TriggeredBy"]="other.timer"
        with self.assertRaises(ValueError): manager.verify_legacy_inactive()
        row.update(TriggeredBy=manager.LEGACY_TIMER,NeedDaemonReload="yes")
        with self.assertRaises(ValueError): manager.verify_legacy_inactive()


class SystemTests(unittest.TestCase):
    service = "ocpp-reports-ingest.service"
    reader = "ocpp-reports-csms-reader.service"
    trigger = "ocpp-reports-diagnostics-import.timer"
    importer = "ocpp-reports-diagnostics-import.service"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.states = {}
        for name in (self.service, self.reader, self.trigger, self.importer):
            row = dict.fromkeys(manager.PROPERTIES, "")
            row.update(Id=name, LoadState="loaded", ActiveState="active", SubState="running",
                       FragmentPath="/etc/systemd/system/"+name, NeedDaemonReload="no",
                       CanStop="yes", RefuseManualStop="no", RefuseManualStart="no", StopWhenUnneeded="no")
            self.states[name] = row
        self.states[self.service]["ConsistsOf"] = self.reader
        self.states[self.service]["Requires"] = self.reader
        self.states[self.reader]["RequiredBy"] = self.service
        self.states[self.reader]["PartOf"] = self.service
        self.states[self.trigger]["Triggers"] = self.importer
        self.states[self.importer]["TriggeredBy"] = self.trigger
        self.states[self.importer].update(ActiveState="inactive", SubState="dead", Type="oneshot")
        self.states[self.service]["Wants"] = "tmp.mount"
        self.states[self.reader]["Wants"] = "tmp.mount"
        self.external = {"tmp.mount":{"Id":"tmp.mount","LoadState":"not-found",
                         "ActiveState":"inactive","StopWhenUnneeded":"no","FragmentPath":"",
                         "DropInPaths":"","NeedDaemonReload":"no"}}
        self.effects = []
        self.addCleanup(patch.stopall)
        self.file_hash = patch.object(manager, "_file_digest", return_value="a"*64).start()
        patch.object(manager, "_invoke", side_effect=self.invoke).start()
        self.review = {"schema_version":2, "manager":"system", "plan":{
            self.service:[self.reader], self.reader:[], self.trigger:[self.service,self.importer],
            self.importer:[]},
            "absent_optional_wants":["tmp.mount"],
            "drain_only":[self.importer], "effect_groups":{self.service:[self.service,self.reader]},
            "unit_sha256":{}}
        self.refresh()

    def refresh(self):
        self.review["unit_sha256"] = {
            name:manager.digest({"properties":{k:v for k,v in row.items() if k in manager.PROPERTIES and k not in manager.VARIABLE},
                                 "files":{row["FragmentPath"]:"a"*64}}) for name,row in self.states.items()}
        self.pin = manager.digest(self.review)

    def invoke(self, args, timeout):
        if args[0] == "show":
            props = args[1].split("=",1)[1].split(",")
            row = self.states.get(args[-1],self.external.get(args[-1]))
            return "\n".join(k+"="+row[k] for k in props)
        verb, unit = args[0], args[-1]
        self.assertEqual(args[1:3], ["--job-mode=fail","--"])
        self.effects.append((verb,unit))
        state = "active" if verb == "start" else "inactive"
        self.states[unit]["ActiveState"] = state
        if unit == self.service:
            self.states[self.reader]["ActiveState"] = state
        return ""

    def adapter(self):
        return manager.SystemAdapter(self.review, self.pin, Proof())

    def scope(self, adapter):
        return q.pause(self.root, attempt="b"*64, plan=self.review["plan"], allowed=self.review["unit_sha256"],
                       drain_only=self.review["drain_only"], effect_groups=self.review["effect_groups"],
                       adapter=adapter, proof=Proof())

    def test_restoration_only_adapter_refuses_stop(self):
        import time
        adapter=manager.SystemAdapter(self.review,self.pin,Proof(),
                                      restoration_only=True,deadline=time.monotonic()+10)
        adapter.review_plan(self.review["plan"],self.review["unit_sha256"],
                            self.review["drain_only"],self.review["effect_groups"])
        with self.assertRaises(ValueError):
            adapter.stop(self.trigger)
        self.assertEqual(self.effects,[])

    def test_expired_restoration_budget_refuses_observation_or_effect(self):
        import time
        adapter=manager.SystemAdapter(self.review,self.pin,Proof(),
                                      restoration_only=True,deadline=time.monotonic()-1)
        with self.assertRaises(ValueError):
            adapter.review_plan(self.review["plan"],self.review["unit_sha256"],
                                self.review["drain_only"],self.review["effect_groups"])
        self.assertEqual(self.effects,[])

    def test_system_plan_durable_resume(self):
        with self.scope(self.adapter()) as held:
            self.assertTrue(held.recheck())
        self.assertEqual(self.effects, [("stop",self.trigger),("stop",self.service),
                                        ("start",self.service),("start",self.trigger)])

    def test_installed_hash_mismatch_no_effect(self):
        self.file_hash.return_value="c"*64
        with self.assertRaises(ValueError):
            with self.scope(self.adapter()):
                self.fail()
        self.assertEqual(self.effects, [])
        self.assertFalse((self.root/"quiescence.json").exists())

    def test_propagation_outside_review_rejected(self):
        self.states[self.service]["ConsistsOf"] += " sshd.service"
        self.refresh()
        with self.assertRaises(ValueError):
            with self.scope(self.adapter()):
                self.fail()
        self.assertEqual(self.effects, [])

    def test_unreviewed_units_not_admitted(self):
        with self.assertRaises(ValueError):
            q.reviewed_batches({"sshd.service":[]}, {"sshd.service"}, review_binding="a"*64)
        with self.assertRaises(ValueError):
            q.reviewed_batches({self.service:[]},{self.service})

    def test_direct_effect_before_review_rejected(self):
        with self.assertRaises(ValueError):
            self.adapter().stop(self.service)
        self.assertEqual(self.effects, [])

    def test_drain_is_mandatory_and_ordered_after_stop(self):
        for drain, deps in (([],[self.service,self.importer]),([self.importer],[self.service])):
            self.review["drain_only"]=drain
            self.review["plan"][self.trigger]=deps
            self.refresh()
            with self.assertRaises(ValueError):
                self.adapter()
        self.assertEqual(self.effects,[])

    def test_importer_waits_naturally_and_is_never_effect_target(self):
        self.states[self.importer].update(ActiveState="activating",SubState="start")
        original=self.invoke
        def invoke(args,timeout):
            result=original(args,timeout)
            if args[0]=="stop" and args[-1]==self.trigger:
                self.states[self.importer].update(ActiveState="inactive",SubState="dead")
            return result
        with patch.object(manager,"_invoke",side_effect=invoke):
            with self.scope(self.adapter()) as held:
                self.assertTrue(held.recheck())
        self.assertNotIn(self.importer,[name for _,name in self.effects])

    def test_mismatched_live_trigger_rejected(self):
        self.states[self.trigger]["Triggers"]=self.service
        self.refresh()
        with self.assertRaises(ValueError):
            with self.scope(self.adapter()):
                self.fail()
        self.assertEqual(self.effects,[])

    def test_unapproved_absent_wants_rejected(self):
        self.review["schema_version"]=1
        self.review.pop("absent_optional_wants")
        self.refresh()
        with self.assertRaises(ValueError):
            with self.scope(self.adapter()):
                self.fail()
        self.assertEqual(self.effects,[])

    def test_optional_wants_cannot_be_loaded_or_strong(self):
        self.external["tmp.mount"]["LoadState"]="loaded"
        with self.assertRaises(ValueError):
            with self.scope(self.adapter()):
                self.fail()
        self.external["tmp.mount"]["LoadState"]="not-found"
        self.states[self.reader]["Requires"]="tmp.mount"
        self.refresh()
        with self.assertRaises(ValueError):
            with self.scope(self.adapter()):
                self.fail()
        self.assertEqual(self.effects,[])

    def test_changed_absence_after_effect_retains_journal(self):
        original=self.invoke
        def invoke(args,timeout):
            result=original(args,timeout)
            if args[0]=="stop":
                self.external["tmp.mount"]["LoadState"]="loaded"
            return result
        with patch.object(manager,"_invoke",side_effect=invoke):
            with self.assertRaises(ValueError):
                with self.scope(self.adapter()):
                    self.fail()
        self.assertEqual(self.effects,[("stop",self.trigger)])
        self.assertTrue((self.root/"quiescence.json").is_file())
        import json
        self.assertEqual(json.loads((self.root/"quiescence.json").read_text())["status"],"pending")

    def test_review_digest_change_rejects(self):
        self.review["plan"][self.service]=[]
        with self.assertRaises(ValueError):
            self.adapter()


if __name__ == "__main__":
    unittest.main()
