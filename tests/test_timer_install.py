import importlib.util
import os
from pathlib import Path
import tempfile
import unittest


root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "timer_install", root / "scripts/check-timer-install-target.py")
install = importlib.util.module_from_spec(spec)
spec.loader.exec_module(install)


class InstallTargetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        self.stage = self.root / "stage"
        self.stage.mkdir(mode=0o700)
        self.policy = self.root / "policy.json"
        self.policy.write_text("{}")
        self.policy.chmod(0o600)

    def preflight(self):
        return install.preflight(self.policy, stage_root=self.stage)

    def test_private_stage_has_no_effects(self):
        self.preflight()
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_runtime_only_needs_no_private_policy(self):
        install.preflight(stage_root=self.stage, runtime_only=True)
        with self.assertRaises(ValueError):
            install.preflight(self.policy, stage_root=self.stage, runtime_only=True)
        self.assertEqual(list(self.stage.iterdir()), [])

    def test_policy_and_stage_permissions_fail_closed(self):
        self.policy.chmod(0o644)
        with self.assertRaises(ValueError):
            self.preflight()
        self.policy.chmod(0o600)
        self.stage.chmod(0o755)
        with self.assertRaises(ValueError):
            self.preflight()

    def test_symlink_directory_rejected(self):
        (self.stage / "etc").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.preflight()
        self.assertEqual(set(self.root.iterdir()), {self.stage, self.policy})

    def test_hardlinked_managed_file_rejected(self):
        path = self.stage / "opt/gway-box/scripts"
        path.mkdir(parents=True)
        (self.root / "original").write_text("unrelated")
        os.link(self.root / "original", path / "gway-box.py")
        with self.assertRaises(ValueError):
            self.preflight()
        self.assertEqual((self.root / "original").read_text(), "unrelated")

    def test_new_runtime_adapter_destination_preflight(self):
        path = self.stage / "opt/gway-box/scripts"
        path.mkdir(parents=True)
        unrelated = self.root / "unrelated"
        unrelated.write_text("unrelated")
        (path / "recovery-opportunity.py").symlink_to(unrelated)
        with self.assertRaises(ValueError):
            install.preflight(stage_root=self.stage, runtime_only=True)
        self.assertEqual(unrelated.read_text(), "unrelated")

    def test_system_root_cannot_be_used_as_stage(self):
        with self.assertRaises(ValueError):
            install.preflight(self.policy, stage_root=Path("/"))

    def test_private_policy_input_cannot_be_destination(self):
        path = self.stage / "etc/gway-box"
        path.mkdir(parents=True)
        moved = path / "recovery-policy.json"
        self.policy.rename(moved)
        with self.assertRaises(ValueError):
            install.preflight(moved, stage_root=self.stage)
