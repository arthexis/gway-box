import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "offline_bundle", Path(__file__).resolve().parents[1] / "scripts/verify-offline-bundle.py")
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)


class OfflineBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.manifest = {"schema_version": 1, "mode": "provision", "architecture": "arm64",
                         "source_node": None, "artifacts": []}
        self.add_artifact("image.bin", "base-image", b"fixture image")
        self.add_artifact("plan.json", "install-plan", b"{}")

    def add_artifact(self, path, role, data):
        (self.root / path).write_bytes(data)
        self.manifest["artifacts"].append({"path": path, "role": role, "size": len(data),
                                           "sha256": hashlib.sha256(data).hexdigest()})

    def seal(self):
        raw = json.dumps(self.manifest).encode()
        (self.root / "manifest.json").write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def verify(self, digest=None, mode="provision", architecture="arm64", node=None):
        return bundle.verify(self.root, digest or self.seal(), mode, architecture, node)

    def test_valid_provision_is_not_authorization(self):
        result = self.verify()
        self.assertEqual(result["status"], "integrity-verified")
        self.assertFalse(result["install_authorized"])
        self.assertFalse(result["dependency_closure_verified"])
        self.assertFalse(result["boot_tested"])

    def test_manifest_digest_mismatch(self):
        self.seal()
        with self.assertRaises(bundle.InvalidBundle):
            self.verify("0" * 64)

    def test_tampered_artifact(self):
        (self.root / "image.bin").write_bytes(b"changed")
        with self.assertRaises(bundle.InvalidBundle):
            self.verify()

    def test_wrong_architecture(self):
        with self.assertRaises(bundle.InvalidBundle):
            self.verify(architecture="amd64")

    def test_missing_required_role(self):
        self.manifest["artifacts"][0]["role"] = "component"
        with self.assertRaises(bundle.InvalidBundle):
            self.verify()

    def test_traversal(self):
        self.manifest["artifacts"][0]["path"] = "../image.bin"
        with self.assertRaises(bundle.InvalidBundle):
            self.verify()

    def test_duplicate_artifact(self):
        self.manifest["artifacts"].append(self.manifest["artifacts"][0])
        with self.assertRaises(bundle.InvalidBundle):
            self.verify()

    def test_extra_file(self):
        (self.root / "extra").touch()
        with self.assertRaises(bundle.InvalidBundle):
            self.verify()

    def test_symlink(self):
        path = self.root / "image.bin"
        path.unlink()
        path.symlink_to("plan.json")
        with self.assertRaises((OSError, bundle.InvalidBundle)):
            self.verify()

    def test_symlink_parent(self):
        (self.root / "nested").symlink_to(self.root, target_is_directory=True)
        self.manifest["artifacts"][0]["path"] = "nested/image.bin"
        with self.assertRaises((OSError, bundle.InvalidBundle)):
            self.verify()

    def test_recovery_identity(self):
        self.manifest.update(mode="recover", source_node="gway-001")
        self.manifest["artifacts"][0]["role"] = "recovery-image"
        self.manifest["artifacts"][1]["role"] = "restore-plan"
        self.assertEqual(self.verify(mode="recover", node="gway-001")["mode"], "recover")
        with self.assertRaises(bundle.InvalidBundle):
            self.verify(mode="recover", node="gway-003")

    def test_provision_cannot_clone_identity(self):
        self.manifest["source_node"] = "gway-001"
        with self.assertRaises(bundle.InvalidBundle):
            self.verify()

    def test_missing_artifact(self):
        (self.root / "plan.json").unlink()
        with self.assertRaises((OSError, bundle.InvalidBundle)):
            self.verify()


if __name__ == "__main__":
    unittest.main()
