import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("index", root / "scripts/staged-generation-index.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class GenerationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / "state"
        self.staging = self.root / "staging"
        self.state.mkdir(mode=0o700)
        self.staging.mkdir(mode=0o700)
        self.index = module.Index(self.state, self.staging)
        self.index.initialize()

    def create(self, name, data=b"image", node=None):
        directory = self.staging / name
        directory.mkdir(mode=0o700)
        mode = "recover" if node else "provision"
        artifacts = []
        for path, role, content in [
            ("image.bin", "recovery-image" if node else "base-image", data),
            ("plan.json", "restore-plan" if node else "install-plan", b"{}")
        ]:
            (directory / path).write_bytes(content)
            artifacts.append({"path":path,"role":role,"size":len(content),
                              "sha256":hashlib.sha256(content).hexdigest()})
        raw = json.dumps({"schema_version":1,"mode":mode,"architecture":"arm64",
                          "source_node":node,"artifacts":artifacts}).encode()
        (directory / "manifest.json").write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def test_verified_generation_and_idempotency(self):
        digest = self.create("one")
        self.assertTrue(self.index.record("one",digest,"provision","arm64"))
        self.assertFalse(self.index.record("one",digest,"provision","arm64"))
        receipt = self.index.latest("provision","arm64")
        self.assertEqual(receipt["generation"],"one")
        self.assertFalse(receipt["production_last_good"])
        self.assertEqual(len(self.index.history()),1)

    def test_failed_new_generation_preserves_existing_receipt(self):
        digest = self.create("one")
        self.index.record("one",digest,"provision","arm64")
        self.create("two")
        with self.assertRaises(ValueError):
            self.index.record("two","0"*64,"provision","arm64")
        self.assertEqual(self.index.latest("provision","arm64")["generation"],"one")

    def test_new_generation_retains_old(self):
        for name in ("one","two"):
            digest = self.create(name, data=name.encode())
            self.index.record(name,digest,"provision","arm64")
        self.assertEqual(self.index.latest("provision","arm64")["generation"],"two")
        self.assertEqual(len(self.index.history()),2)
        self.assertTrue((self.staging/"one"/"image.bin").exists())

    def test_corrupt_latest_fails_closed(self):
        for name in ("one","two"):
            self.index.record(name,self.create(name),"provision","arm64")
        (self.staging/"two"/"image.bin").write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            self.index.latest("provision","arm64")

    def test_recovery_scope(self):
        self.index.record("one",self.create("one",node="gway-001"),"recover","arm64","gway-001")
        self.assertIsNone(self.index.latest("recover","arm64","gway-003"))
        self.assertIsNone(self.index.latest("provision","arm64"))
        self.assertEqual(self.index.latest("recover","arm64","gway-001")["generation"],"one")

    def test_no_reinitialize(self):
        self.index.record("one",self.create("one"),"provision","arm64")
        with self.assertRaises(FileExistsError):
            self.index.initialize()
        self.assertEqual(len(self.index.history()),1)


if __name__ == "__main__":
    unittest.main()
