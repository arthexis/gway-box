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

class SystemTests(unittest.TestCase):
    service = "ocpp-reports-ingest.service"
    reader = "ocpp-reports-csms-reader.service"
    trigger = "ocpp-reports-diagnostics-import.timer"

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.states = {}
        for name in (self.service, self.reader, self.trigger):
            row = dict.fromkeys(manager.PROPERTIES, "")
            row.update(Id=name, LoadState="loaded", ActiveState="active", SubState="running",
                       FragmentPath="/etc/systemd/system/"+name, NeedDaemonReload="no",
                       CanStop="yes", RefuseManualStop="no", RefuseManualStart="no", StopWhenUnneeded="no")
            self.states[name] = row
        self.states[self.service]["ConsistsOf"] = self.reader
        self.states[self.trigger]["Triggers"] = self.service
        self.states[self.service]["TriggeredBy"] = self.trigger
        self.effects = []
        self.addCleanup(patch.stopall)
        self.file_hash = patch.object(manager, "_file_digest", return_value="a"*64).start()
        patch.object(manager, "_invoke", side_effect=self.invoke).start()
        self.review = {"schema_version":1, "manager":"system", "plan":{
            self.service:[self.reader], self.reader:[], self.trigger:[self.service]},
            "drain_only":[], "effect_groups":{self.service:[self.service,self.reader]},
            "unit_sha256":{}}
        self.refresh()

    def refresh(self):
        self.review["unit_sha256"] = {
            name:manager.digest({"properties":{k:v for k,v in row.items() if k not in manager.VARIABLE},
                                 "files":{row["FragmentPath"]:"a"*64}}) for name,row in self.states.items()}
        self.pin = manager.digest(self.review)

    def invoke(self, args, timeout):
        if args[0] == "show":
            props = args[1].split("=",1)[1].split(",")
            return "\n".join(k+"="+self.states[args[-1]][k] for k in props)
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

    def test_review_digest_change_rejects(self):
        self.review["plan"][self.service]=[]
        with self.assertRaises(ValueError):
            self.adapter()


if __name__ == "__main__":
    unittest.main()
