import copy
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import tempfile

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("reconcile",ROOT/"scripts/reconcile-recovery-selection.py")
r=importlib.util.module_from_spec(spec);spec.loader.exec_module(r)

class ReconcileTests(unittest.TestCase):
    def setUp(self):
        def doc(name):return r.selection.read(ROOT/"docs/recovery"/("gway-001."+name+".json"))
        self.current,self.graph,self.public=doc("resources"),doc("dependencies"),doc("selection")
        self.previous=copy.deepcopy(self.current)
        self.previous["resources"]=[x for x in self.previous["resources"] if x["id"]!=r.ADDED]
        group=next(g for g in self.previous["groups"] if g["id"]==r.GROUP)
        group["members"].remove(r.ADDED);group["required_evidence"]="prior owner-reviewed job and receipt evidence"
        self.prior=copy.deepcopy(self.public)
        self.prior["inventory_sha256"]=r.selection.canonical_digest(self.previous)
        self.prior["bindings"]=[x for x in self.prior["bindings"] if x["id"]!=r.ADDED]
        binding=next(x for x in self.prior["bindings"] if x["id"]=="codex-primary")
        binding.update(basis={"kind":"owner-source","repository":"fixture/agent","revision":"a"*40},
            selectors=[{"id":"dev","kind":"sqlite","path":"/private/fixture/codex-dev.db"}])
        self.pin=r.selection.canonical_digest(self.prior)

    def run_reconcile(self):return r.reconcile(self.previous,self.graph,self.prior,self.pin,self.current,self.public)

    def test_retain_exact_candidates_not_authority(self):
        old=copy.deepcopy(self.prior);plan,receipt=self.run_reconcile()
        self.assertEqual(self.prior,old)
        self.assertEqual(len(plan["bindings"]),23)
        self.assertEqual([x for x in plan["bindings"] if x["id"]!=r.ADDED],old["bindings"])
        self.assertEqual(next(x for x in plan["bindings"] if x["id"]==r.ADDED)["basis"],{"kind":"historical-inventory"})
        for key in ("approval_carried_forward","site_reuse_authorized","timer_activation_authorized","backup_admitted","inventory_complete"):
            self.assertFalse(receipt[key])
        self.assertNotIn("codex-dev.db",json.dumps(receipt))
        self.assertNotEqual(receipt["selection_sha256"],self.pin)

    def test_pin_and_foreign_changes_refused(self):
        self.pin="f"*64
        with self.assertRaises(ValueError):self.run_reconcile()
        self.pin=r.selection.canonical_digest(self.prior)
        self.current["resources"][0]["scope"]="other"
        self.public["inventory_sha256"]=r.selection.canonical_digest(self.current)
        with self.assertRaises(ValueError):self.run_reconcile()

    def test_no_automatic_owner_promotion(self):
        row=next(x for x in self.public["bindings"] if x["id"]==r.ADDED)
        row["basis"]={"kind":"owner-source","repository":"fixture/remote","revision":"a"*40}
        with self.assertRaises(ValueError):self.run_reconcile()

    def test_old_approval_cannot_bind_new_selection(self):
        plan,receipt=self.run_reconcile()
        self.assertNotEqual(plan["inventory_sha256"],self.prior["inventory_sha256"])
        self.assertNotEqual(receipt["selection_sha256"],self.pin)

    def test_private_check_and_exclusive_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            top=Path(tmp);prior=top/"previous.json";inv=top/"inventory.json";out=top/"draft.json"
            prior.write_text(json.dumps(self.prior));prior.chmod(0o600)
            inv.write_text(json.dumps(self.previous))
            args=["--previous-inventory",str(inv),"--prior-selection",str(prior),"--prior-selection-sha256",self.pin]
            with patch("builtins.print") as emit:
                self.assertEqual(r.main(args),0);self.assertFalse(out.exists());self.assertNotIn("/private/fixture",str(emit.call_args))
                self.assertEqual(r.main(args+["--output",str(out)]),0);self.assertEqual(out.stat().st_mode&0o777,0o600)
                old=out.read_bytes();self.assertEqual(r.main(args+["--output",str(out)]),2);self.assertEqual(out.read_bytes(),old)
