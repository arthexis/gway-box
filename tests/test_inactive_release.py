"""Disposable source and installed-tree checks. No privileges or service calls."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("verify", Path(__file__).resolve().parents[1] / "scripts/verify-inactive-release.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)


class ReleaseTest(unittest.TestCase):
    def test_distinguish_checkout_and_installed_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            source, target = root / "src", root / "runtime"
            source.mkdir()
            def git(*args):
                return subprocess.check_output(["git", "-C", str(source), *args]).decode().strip()
            git("init", "-q")
            cli = "scripts/gway-box.py"
            fleet = "scripts/recovery-fleet.py"
            installer = "packaging/ansible/install-recovery-runtime.yml"
            for name in [cli, fleet, installer, "packaging/ansible/tasks/require-inactive-timer.yml",
                         "scripts/check-timer-install-target.py"]:
                path = source / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(f"RECOVERY_RUNTIME_FILES = ({cli!r},)\nFLEET_FILES = ({fleet!r},)\n")
                if name in (cli, fleet):
                    dest = target / name
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(path.read_bytes())
                    dest.chmod(0o644)
            git("add", ".")
            git("-c", "user.name=Fixture", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
            revision = git("rev-parse", "HEAD")
            self.assertEqual(verify.check(source, revision, target), 2)
            with self.assertRaises(ValueError):
                verify.check(source, revision[:8])
            (target / fleet).write_text("changed")
            self.assertEqual(verify.check(source, revision), 2)
            with self.assertRaises(ValueError):
                verify.check(source, revision, target)
            (target / fleet).unlink()
            (target / fleet).symlink_to(source / fleet)
            with self.assertRaises(ValueError):
                verify.check(source, revision, target)
            (source / installer).write_text("changed")
            with self.assertRaises(ValueError):
                verify.check(source, revision)


if __name__ == "__main__":
    unittest.main()
