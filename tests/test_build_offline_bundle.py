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

    def test_delta_creates_independent_full_generation(self):
        first = builder.build(self.source, self.target, self.plan)
        (self.source / "base.img").unlink()
        (self.source / "plan.json").write_bytes(b'{"updated":true}')
        second = self.root / "second"
        result = builder.build(self.source, second, self.plan, previous=self.target,
                               previous_digest=first["manifest_sha256"], reuse=["base.img"])
        self.assertEqual(result["reused_artifacts"], 1)
        self.assertEqual(result["changed_artifacts"], 1)
        self.assertEqual((second / "base.img").read_bytes(), b"base image fixture")
        self.assertNotEqual((second / "base.img").stat().st_ino,
                            (self.target / "base.img").stat().st_ino)
        self.assertEqual((self.target / "plan.json").read_bytes(), b"{}")
        self.assertEqual(builder.bundle.verify(second, result["manifest_sha256"],
                                               "provision", "arm64")["artifacts"], 2)

    def test_delta_wrong_base_digest(self):
        builder.build(self.source, self.target, self.plan)
        second = self.root / "second"
        with self.assertRaises(ValueError):
            builder.build(self.source, second, self.plan, previous=self.target,
                          previous_digest="0"*64, reuse=["base.img"])
        self.assertFalse(second.exists())

    def test_delta_never_implicitly_reuses_missing_file(self):
        first = builder.build(self.source, self.target, self.plan)
        (self.source / "plan.json").unlink()
        second = self.root / "second"
        with self.assertRaises(OSError):
            builder.build(self.source, second, self.plan, previous=self.target,
                          previous_digest=first["manifest_sha256"], reuse=["base.img"])
        self.assertFalse((second / "manifest.json").exists())
        self.assertEqual((self.target / "plan.json").read_bytes(), b"{}")

    def test_delta_rejects_corrupt_previous(self):
        first = builder.build(self.source, self.target, self.plan)
        (self.target / "base.img").write_bytes(b"corrupt")
        second = self.root / "second"
        with self.assertRaises(ValueError):
            builder.build(self.source, second, self.plan, previous=self.target,
                          previous_digest=first["manifest_sha256"], reuse=["base.img"])
        self.assertFalse(second.exists())

    def test_delta_rejects_destination_inside_previous(self):
        first = builder.build(self.source, self.target, self.plan)
        with self.assertRaises(ValueError):
            builder.build(self.source, self.target / "new", self.plan, previous=self.target,
                          previous_digest=first["manifest_sha256"], reuse=["base.img"])


if __name__ == "__main__":
    unittest.main()
