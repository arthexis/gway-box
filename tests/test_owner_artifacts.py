import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("owner", ROOT/"scripts/verify-owner-artifacts.py")
owner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)


class OwnerContractTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name)/"bundle"
        self.root.mkdir()
        (self.root/"private").mkdir()
        self.catalog = Path(t.name)/"trusted.json"
        self.artifacts = []
        self.data = {"schema_version":1,"architecture":"arm64","private_components":{}}
        self.data["base"] = {**self.add("base.img","base-image",b"synthetic base bytes"),
                             "family":"Raspberry Pi OS","format":"raw-img","owner_revision":"a"*40}
        self.add("plan.json","install-plan",b"{}")
        for name in sorted(owner.REQUIRED_PRIVATE):
            self.data["private_components"][name] = {**self.add("private/"+name+".tar","component",name.encode()),
                "repository":"arthexis/"+name,"revision":"b"*40,"format":"owner-archive"}

    def add(self,path,role,data):
        (self.root/path).write_bytes(data)
        pin = {"path":path,"size":len(data),"sha256":hashlib.sha256(data).hexdigest()}
        self.artifacts.append({**pin,"role":role})
        return pin

    def seal(self):
        raw = json.dumps({"schema_version":1,"mode":"provision","architecture":"arm64",
            "source_node":None,"artifacts":self.artifacts}).encode()
        (self.root/"manifest.json").write_bytes(raw)
        catalog = json.dumps(self.data).encode()
        self.catalog.write_bytes(catalog)
        return hashlib.sha256(raw).hexdigest(),hashlib.sha256(catalog).hexdigest()

    def check(self):
        b,c = self.seal()
        return owner.verify_contract(self.root,b,self.catalog,c)

    def test_complete_pins_only(self):
        result = self.check()
        self.assertEqual(result["private_component_count"],4)
        self.assertTrue(result["base_image_pin_verified"])
        for key in ("image_contents_verified","source_provenance_verified","production_closure_verified",
                    "private_payloads_extracted","install_authorized","boot_tested"):
            self.assertFalse(result[key])

    def test_catalog_tampering(self):
        b,c = self.seal()
        self.catalog.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            owner.verify_contract(self.root,b,self.catalog,c)

    def test_missing_owner(self):
        del self.data["private_components"]["gway-guide"]
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_source_pin(self):
        self.data["private_components"]["gway-guide"]["repository"] = "other/gway-guide"
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_image_digest(self):
        self.data["base"]["sha256"] = "0"*64
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_image_architecture(self):
        self.data["architecture"] = "amd64"
        with self.assertRaises(ValueError):
            self.check()

    def test_unapproved_private_payload(self):
        self.add("private/extra.tar","component",b"unapproved")
        with self.assertRaises(ValueError):
            self.check()

    def test_multiple_base_images(self):
        self.add("other.img","base-image",b"other")
        with self.assertRaises(ValueError):
            self.check()

    def test_private_artifact_wrong_role(self):
        self.artifacts[-1]["role"] = "metadata"
        with self.assertRaises(ValueError):
            self.check()

    def test_catalog_inside_bundle(self):
        self.catalog = self.root/"trusted.json"
        with self.assertRaises(ValueError):
            self.check()

    def test_payload_corruption(self):
        b,c = self.seal()
        (self.root/"private/gway-guide.tar").write_bytes(b"corrupted")
        with self.assertRaises(ValueError):
            owner.verify_contract(self.root,b,self.catalog,c)


if __name__ == "__main__":
    unittest.main()
