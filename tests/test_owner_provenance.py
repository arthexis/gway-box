"""Ephemeral owner keys and synthetic payloads only."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("provenance",ROOT/"scripts/verify-owner-provenance.py")
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class OwnerSignatureTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.bundle=self.root/"bundle"
        self.bundle.mkdir()
        (self.bundle/"private").mkdir()
        self.signatures=self.root/"signatures"
        self.signatures.mkdir()
        self.trust=self.root/"trust"
        self.trust.mkdir()
        self.index=self.trust/"index.json"
        self.catalog=self.root/"catalog.json"
        self.artifacts=[]
        self.data={"schema_version":2,"architecture":"arm64","private_components":{}}
        base=self.add("base.img","base-image",b"x"*4096)
        self.data["base"]={**base,"family":"Raspberry Pi OS","format":"raw-img",
                           "owner_revision":"a"*40,"raw_sha256":base["sha256"],"raw_size":base["size"]}
        self.add("plan.json","install-plan",b"{}")
        for name in sorted(module.owner.REQUIRED_PRIVATE):
            self.data["private_components"][name]={**self.add("private/"+name+".tar","component",name.encode()),
                "repository":"arthexis/"+name,"revision":"b"*40,"format":"owner-archive"}
        raw=json.dumps({"schema_version":1,"mode":"provision","architecture":"arm64",
                       "source_node":None,"artifacts":self.artifacts}).encode()
        (self.bundle/"manifest.json").write_bytes(raw)
        self.bd=hashlib.sha256(raw).hexdigest()
        raw=json.dumps(self.data).encode()
        self.catalog.write_bytes(raw)
        self.cd=hashlib.sha256(raw).hexdigest()
        keys={}
        for name in sorted(self.data["private_components"]):
            key=self.root/"ephemeral.pem"
            public=self.trust/(name+".pem")
            msg=self.root/"message"
            msg.write_bytes(module.statement(name,self.data,self.cd))
            self.run_openssl("genpkey","-algorithm","ED25519","-out",key)
            self.run_openssl("pkey","-in",key,"-pubout","-out",public)
            self.run_openssl("pkeyutl","-sign","-inkey",key,"-rawin","-in",msg,
                             "-out",self.signatures/(name+".sig"))
            key.unlink()
            keys[name]={"algorithm":"ed25519","sha256":hashlib.sha256(public.read_bytes()).hexdigest()}
        raw=json.dumps({"schema_version":1,"keys":keys}).encode()
        self.index.write_bytes(raw)
        self.td=hashlib.sha256(raw).hexdigest()

    def run_openssl(self,*args):
        subprocess.run(["/usr/bin/openssl",*map(str,args)],check=True,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)

    def add(self,path,role,data):
        (self.bundle/path).write_bytes(data)
        pin={"path":path,"size":len(data),"sha256":hashlib.sha256(data).hexdigest()}
        self.artifacts.append({**pin,"role":role})
        return pin

    def check(self):
        return module.verify_provenance(self.bundle,self.bd,self.catalog,self.cd,
                                        self.index,self.td,self.signatures)

    def test_signed_owner_pins(self):
        result=self.check()
        self.assertTrue(result["owner_signatures_verified"])
        self.assertEqual(result["signed_owner_count"],4)
        self.assertFalse(result["source_provenance_verified"])
        self.assertFalse(result["install_authorized"])

    def seal_plan(self, *, wrong_revision=False, omit_owner=False):
        packages = []
        for name, entry in sorted(self.data["private_components"].items()):
            if omit_owner and name == "gway-guide":
                continue
            pin = "c"*40 if wrong_revision and name == "gway-guide" else entry["revision"]
            packages.append({"id":name,"path":entry["path"],"pin":pin,"requires":[]})
        raw = json.dumps({"schema_version":1,"mode":"provision","architecture":"arm64",
                          "source_node":None,"packages":packages,"roots":[p["id"] for p in packages]}).encode()
        (self.bundle/"plan.json").write_bytes(raw)
        record = next(p for p in self.artifacts if p["role"]=="install-plan")
        record.update(size=len(raw),sha256=hashlib.sha256(raw).hexdigest())
        raw = json.dumps({"schema_version":1,"mode":"provision","architecture":"arm64",
                          "source_node":None,"artifacts":self.artifacts}).encode()
        (self.bundle/"manifest.json").write_bytes(raw)
        self.bd=hashlib.sha256(raw).hexdigest()

    def check_plan(self):
        return module.verify_provenance(self.bundle,self.bd,self.catalog,self.cd,
                                        self.index,self.td,self.signatures,require_declared_plan=True)

    def test_signed_plan_revisions_bound(self):
        self.seal_plan()
        proof=self.check_plan()
        self.assertTrue(proof["signed_private_plan_revisions_verified"])
        self.assertTrue(proof["declared_graph_verified"])
        self.assertFalse(proof["dependency_closure_verified"])
        self.assertFalse(proof["install_authorized"])

    def test_signed_plan_revision_mismatch(self):
        self.seal_plan(wrong_revision=True)
        self.assertTrue(self.check()["owner_signatures_verified"])
        with self.assertRaisesRegex(ValueError,"independent component revision mismatch"):
            self.check_plan()

    def test_signed_plan_missing_owner(self):
        self.seal_plan(omit_owner=True)
        with self.assertRaisesRegex(ValueError,"independent component missing from plan"):
            self.check_plan()

    def test_signed_plan_requires_valid_graph(self):
        with self.assertRaises(ValueError):
            self.check_plan()

    def test_signature_substitution(self):
        path=self.signatures/"gway-guide.sig"
        path.write_bytes((self.signatures/"gway-rpi-ops.sig").read_bytes())
        with self.assertRaises(subprocess.CalledProcessError):
            self.check()

    def test_missing_signature(self):
        (self.signatures/"gway-guide.sig").unlink()
        with self.assertRaises(ValueError):
            self.check()

    def test_key_substitution(self):
        (self.trust/"gway-guide.pem").write_bytes((self.trust/"gway-rpi-ops.pem").read_bytes())
        with self.assertRaises(ValueError):
            self.check()

    def test_tampered_private_payload(self):
        (self.bundle/"private/gway-guide.tar").write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            self.check()

    def test_untrusted_index_digest(self):
        self.td="0"*64
        with self.assertRaises(ValueError):
            self.check()


    def test_owner_prepares_only_own_local_payload(self):
        name="gway-guide"
        dest=self.root/(name+".statement.json")
        artifact=self.bundle/"private/gway-guide.tar"
        # No other private payloads are needed at the owner's location.
        (self.bundle/"private/gway-rpi-ops.tar").unlink()
        proof=module.prepare_owner_statement(self.catalog,self.cd,name,"b"*40,artifact,dest)
        self.assertEqual(dest.read_bytes(),module.statement(name,self.data,self.cd))
        self.assertFalse(proof["signature_created"])
        self.assertEqual(dest.stat().st_mode&0o777,0o600)
        with self.assertRaises(FileExistsError):
            module.prepare_owner_statement(self.catalog,self.cd,name,"b"*40,artifact,dest)

    def test_owner_rejects_wrong_revision_or_payload(self):
        name="gway-guide"
        dest=self.root/(name+".statement.json")
        artifact=self.bundle/"private/gway-guide.tar"
        with self.assertRaises(ValueError):
            module.prepare_owner_statement(self.catalog,self.cd,name,"c"*40,artifact,dest)
        artifact.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            module.prepare_owner_statement(self.catalog,self.cd,name,"b"*40,artifact,dest)
        self.assertFalse(dest.exists())

    def test_rpi_ops_must_verify_base_and_source_revision(self):
        name="gway-rpi-ops"
        dest=self.root/(name+".statement.json")
        artifact=self.bundle/"private/gway-rpi-ops.tar"
        base=self.bundle/"base.img"
        for kwargs in ({},{"base":base,"base_revision":"c"*40}):
            with self.assertRaises(ValueError):
                module.prepare_owner_statement(self.catalog,self.cd,name,"b"*40,artifact,dest,**kwargs)
        proof=module.prepare_owner_statement(self.catalog,self.cd,name,"b"*40,artifact,dest,
                                             base=base,base_revision="a"*40)
        self.assertEqual(dest.read_bytes(),module.statement(name,self.data,self.cd))
        self.assertFalse(proof["install_authorized"])

    def test_same_public_key_with_different_pem_encoding_rejected(self):
        first=self.trust/"gway-guide.pem"
        second=self.trust/"gway-rpi-ops.pem"
        second.write_bytes(first.read_bytes().replace(b"\n",b"\r\n"))
        data=json.loads(self.index.read_bytes())
        data["keys"]["gway-rpi-ops"]["sha256"]=hashlib.sha256(second.read_bytes()).hexdigest()
        raw=json.dumps(data).encode()
        self.index.write_bytes(raw)
        self.td=hashlib.sha256(raw).hexdigest()
        with self.assertRaisesRegex(ValueError,"same public key reused"):
            self.check()
