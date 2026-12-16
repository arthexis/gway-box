import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("preflight", root / "scripts/preflight-offline-plan.py")
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


class PlanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.payloads = [("base.img", "base-image", b"image"),
                         ("component.tar", "component", b"component"),
                         ("package.deb", "os-package", b"package")]
        self.plan = {"schema_version": 1, "mode": "provision", "architecture": "arm64",
                     "source_node": None, "roots": ["app"], "packages": [
                         {"id": "app", "path": "component.tar", "pin": "a"*40, "requires": ["dep"]},
                         {"id": "dep", "path": "package.deb",
                          "pin": hashlib.sha256(b"package").hexdigest(), "requires": []}]}

    def verify(self):
        payloads = self.payloads + [("plan.json", "install-plan", json.dumps(self.plan).encode())]
        artifacts = []
        for path, role, data in payloads:
            (self.root / path).write_bytes(data)
            artifacts.append({"path": path, "role": role, "size": len(data),
                              "sha256": hashlib.sha256(data).hexdigest()})
        raw = json.dumps({"schema_version": 1, "mode": "provision", "architecture": "arm64",
                          "source_node": None, "artifacts": artifacts}).encode()
        (self.root / "manifest.json").write_bytes(raw)
        return preflight.preflight(self.root, hashlib.sha256(raw).hexdigest(), "provision", "arm64")

    def test_complete_declared_graph_not_install_authority(self):
        result = self.verify()
        self.assertTrue(result["declared_graph_verified"])
        self.assertFalse(result["dependency_closure_verified"])
        self.assertFalse(result["install_authorized"])

    def test_missing_dependency(self):
        self.plan["packages"][0]["requires"] = ["missing"]
        with self.assertRaises(ValueError):
            self.verify()

    def test_cycle(self):
        self.plan["packages"][1]["requires"] = ["app"]
        with self.assertRaises(ValueError):
            self.verify()

    def test_bad_pin(self):
        self.plan["packages"][1]["pin"] = "0"*64
        with self.assertRaises(ValueError):
            self.verify()

    def test_unreachable_package(self):
        self.plan["packages"][0]["requires"] = []
        with self.assertRaises(ValueError):
            self.verify()

    def test_wrong_identity(self):
        self.plan["source_node"] = "gway-001"
        with self.assertRaises(ValueError):
            self.verify()

    def test_unplanned_artifact(self):
        self.payloads.append(("extra.whl", "python-wheel", b"extra"))
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == "__main__":
    unittest.main()
