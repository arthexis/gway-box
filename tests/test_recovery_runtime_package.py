import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check", ROOT/"scripts/check-timer-install-target.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)


class RuntimePackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.stage = Path(self.tmp.name).resolve()

    def test_preflight_list_is_existing_source_closure_and_no_writes(self):
        sources=check.preflight_recovery_runtime(stage_root=self.stage)
        self.assertEqual(len(sources),len(set(sources)))
        self.assertIn("scripts/recovery-card-writer.py",sources)
        self.assertIn("scripts/recovery-systemd.py",sources)
        self.assertTrue(all((ROOT/name).is_file() for name in sources))
        self.assertFalse(any(self.stage.iterdir()))
        self.assertNotIn("docs/recovery/gway-001.example.json",sources)

    def test_bad_existing_extended_destination_rejected(self):
        destination=self.stage/"opt/gway-box/scripts"
        destination.mkdir(parents=True)
        source=self.stage/"other"
        source.write_text("fixture")
        os.link(source,destination/"recovery-card-writer.py")
        check.preflight(stage_root=self.stage,runtime_only=True)
        with self.assertRaises(ValueError):
            check.preflight_recovery_runtime(stage_root=self.stage)
        self.assertEqual(source.read_text(),"fixture")


if __name__ == "__main__":
    unittest.main()
