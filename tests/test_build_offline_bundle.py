import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location(
    "builder", Path(__file__).resolve().parents[1] / "scripts/build-offline-bundle.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


class BuildTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "base.img").write_bytes(b"base image fixture")
        (self.source / "plan.json").write_bytes(b"{}")
        self.target = self.root / "bundle"
        self.plan = {"schema_version": 1, "mode": "provision", "architecture": "arm64",
                     "source_node": None, "artifacts": [
                         {"path": "base.img", "role": "base-image"},
                         {"path": "plan.json", "role": "install-plan"}]}

    def test_build_and_independent_verify(self):
        result = builder.build(self.source, self.target, self.plan)
        self.assertEqual(result["status"], "bundle-built")
        self.assertFalse(result["last_good_committed"])
        self.assertFalse(result["install_authorized"])
        self.assertEqual(builder.bundle.verify(self.target, result["manifest_sha256"],
                                               "provision", "arm64")["artifacts"], 2)
        self.assertEqual((self.target / "base.img").stat().st_mode & 0o777, 0o600)

    def test_refuse_existing_target(self):
        self.target.mkdir()
        marker = self.target / "last-good"
        marker.write_text("keep")
        with self.assertRaises(FileExistsError):
            builder.build(self.source, self.target, self.plan)
        self.assertEqual(marker.read_text(), "keep")

    def test_missing_payload_leaves_no_manifest(self):
        (self.source / "plan.json").unlink()
        with self.assertRaises(OSError):
            builder.build(self.source, self.target, self.plan)
        self.assertFalse((self.target / "manifest.json").exists())

    def test_no_recursive_target(self):
        with self.assertRaises(builder.bundle.InvalidBundle):
            builder.build(self.source, self.source / "bundle", self.plan)

    def test_reject_symlink(self):
        path = self.source / "base.img"
        path.unlink()
        path.symlink_to("plan.json")
        with self.assertRaises(OSError):
            builder.build(self.source, self.target, self.plan)
        self.assertFalse((self.target / "manifest.json").exists())

    def test_reject_traversal_before_creating_target(self):
        self.plan["artifacts"][0]["path"] = "../base.img"
        with self.assertRaises(builder.bundle.InvalidBundle):
            builder.build(self.source, self.target, self.plan)
        self.assertFalse(self.target.exists())

    def test_recovery_identity(self):
        self.plan.update(mode="recover", source_node="gway-001")
        self.plan["artifacts"][0]["role"] = "recovery-image"
        self.plan["artifacts"][1]["role"] = "restore-plan"
        result = builder.build(self.source, self.target, self.plan)
        with self.assertRaises(builder.bundle.InvalidBundle):
            builder.bundle.verify(self.target, result["manifest_sha256"],
                                  "recover", "arm64", "gway-003")

    def test_provision_rejects_existing_identity(self):
        self.plan["source_node"] = "gway-001"
        with self.assertRaises(builder.bundle.InvalidBundle):
            builder.build(self.source, self.target, self.plan)
        self.assertFalse(self.target.exists())

    def test_unlisted_source_file_not_copied(self):
        (self.source / "private-unlisted").write_bytes(b"not included")
        builder.build(self.source, self.target, self.plan)
        self.assertFalse((self.target / "private-unlisted").exists())


if __name__ == "__main__":
    unittest.main()
