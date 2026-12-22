import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/recovery_discovery.py"
BASE = "system-rebuild"


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Discovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.system = self.root / "system"
        self.system.mkdir()
        (self.system / "boot").mkdir()
        self.provider = self.root / "providers" / BASE
        self.provider.mkdir(parents=True)
        package = b"raise AssertionError('never execute packages')"
        raw = json.dumps(dict(
            api=1, id=BASE, requires=[], resources={"boot": "stable-tree"},
            capacity={a + "_" + b: 1 for a in ("capture", "restore", "temporary")
                      for b in ("bytes", "inodes")}, package_sha256=sha(package)
        )).encode()
        (self.provider / "manifest.json").write_bytes(raw)
        (self.provider / "package").write_bytes(package)
        self.config = dict(
            profile=dict(required=[BASE], optional=["mail"],
                         resources={BASE: ["boot"], "mail": ["mail-index"]}),
            catalog={BASE: dict(package_sha256=sha(package), manifest_sha256=sha(raw))},
            previous=[BASE],
            probes={BASE: dict(installation=["boot"], state=["state"]),
                    "mail": dict(installation=["mail", "mail-unit"], state=["queue"])},
        )

    def run_cli(self, success=False, pin=None):
        raw = json.dumps(self.config).encode()
        (self.root / "inventory.json").write_bytes(raw)
        result = subprocess.run(
            [sys.executable, "-B", str(SCRIPT), str(self.root), "--system-root",
             str(self.system), "--inventory-sha256", pin or sha(raw)],
            capture_output=True, text=True, timeout=10)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("deferred", result.stderr)
        self.assertNotIn(str(self.root), result.stderr)

    def test_offline_preview(self):
        plan = self.run_cli(True)
        self.assertFalse(plan["admitted"])
        self.assertEqual(plan["order"], [BASE])
        self.assertIn("mail", plan["omitted"])
        self.assertNotIn(str(self.root), json.dumps(plan))

    def test_stale_data_and_prior_coverage(self):
        (self.system / "queue").touch()
        self.run_cli()
        (self.system / "queue").unlink()
        self.config["previous"].append("mail")
        self.run_cli()
        self.config["previous"] = ["unknown"]
        self.run_cli()

    def test_partial_and_missing_provider(self):
        (self.system / "mail").touch()
        self.run_cli()
        (self.system / "mail-unit").touch()
        self.run_cli()

    def test_pins_and_extra_package(self):
        self.run_cli(pin="0" * 64)
        (self.provider.parent / "unknown").mkdir()
        self.run_cli()
        (self.provider.parent / "unknown").rmdir()
        (self.provider / "package").write_bytes(b"changed")
        self.run_cli()

    def test_unknown_or_unsafe_probe(self):
        (self.system / "link").symlink_to(self.root)
        for path in ("../missing", "/missing", "link", "link/absent", "missing/child"):
            with self.subTest(path=path):
                self.config["probes"]["mail"]["state"] = [path]
                self.run_cli()

    def test_symlinked_package(self):
        source = self.provider / "package"
        target = self.root / "target"
        source.rename(target)
        source.symlink_to(target)
        self.run_cli()
