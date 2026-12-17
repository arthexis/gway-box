from contextlib import redirect_stdout
from datetime import datetime
import hashlib
import io
import tempfile
import importlib.util
import json
from pathlib import Path
import unittest
from zoneinfo import ZoneInfo

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("box_cli", root / "scripts/gway-box.py")
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class PreviewTests(unittest.TestCase):
    def setUp(self):
        self.policy = json.loads((root / "docs/recovery/gway-001.example.json").read_text())
        self.zone = ZoneInfo("America/Monterrey")

    def at(self, hour):
        return datetime(2026, 12, 16, hour, tzinfo=self.zone)

    def test_disabled(self):
        result = cli.preview(self.policy, self.at(3))
        self.assertEqual(result["reason"], "policy-disabled")
        self.assertFalse(result["admitted"])

    def test_enabled_without_reservation(self):
        self.policy["enabled"] = True
        self.assertEqual(cli.preview(self.policy, self.at(3))["reason"], "local-reservation-unavailable")

    def test_window_end_exclusive(self):
        self.policy["enabled"] = True
        self.assertEqual(cli.preview(self.policy, self.at(6))["reason"], "outside-window")

    def test_preview_rejects_same_ambiguous_boundary_as_scheduler(self):
        self.policy["enabled"] = True
        self.policy["schedule"].update(timezone="America/New_York", time="01:00")
        now = datetime(2026, 11, 1, 3, tzinfo=ZoneInfo("America/New_York"))
        with self.assertRaisesRegex(ValueError, "ambiguous or nonexistent"):
            cli.preview(self.policy, now)

    def test_catch_up_rejected(self):
        self.policy["schedule"]["catch_up"] = True
        with self.assertRaises(ValueError):
            cli.preview(self.policy, self.at(3))

    def invoke(self, args):
        output = io.StringIO()
        with redirect_stdout(output):
            code = cli.main(args)
        return code, json.loads(output.getvalue())

    def test_run_schedule_never_admit_or_mutate_policy(self):
        self.policy["enabled"] = True
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            raw = json.dumps(self.policy).encode()
            path.write_bytes(raw)
            results = [self.invoke(["backup", action, "--policy", str(path),
                                    "--estimated-seconds", "60"])
                       for action in ("preview", "run", "schedule")]
            for code, result in results:
                self.assertEqual(code, 3)
                self.assertEqual(result["status"], "deferred")
                self.assertFalse(result["admitted"])
                self.assertFalse(result["live_runner_available"])
                self.assertTrue(result["stale_last_good"])
            self.assertEqual(path.read_bytes(), raw)
            self.assertEqual(list(Path(tmp).iterdir()), [path])

    def test_verify_recovery_only_and_corruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            artifacts = []
            for name, role, raw in (("image.bin", "recovery-image", b"fixture"),
                                    ("plan.json", "restore-plan", b"{}")):
                (path / name).write_bytes(raw)
                artifacts.append({"path": name, "role": role, "size": len(raw),
                                  "sha256": hashlib.sha256(raw).hexdigest()})
            manifest = {"schema_version": 1, "mode": "recover",
                        "architecture": "arm64", "source_node": "gway-001",
                        "artifacts": artifacts}
            raw = json.dumps(manifest).encode()
            (path / "manifest.json").write_bytes(raw)
            argv = ["backup", "verify", str(path), "--manifest-sha256",
                    hashlib.sha256(raw).hexdigest(), "--architecture", "arm64",
                    "--source-node", "gway-001"]
            before = {p.name: p.read_bytes() for p in path.iterdir()}
            code, result = self.invoke(argv)
            self.assertEqual(code, 0)
            self.assertEqual(result["status"], "integrity-verified")
            for flag in ("backup_admitted", "production_last_good", "restore_verified",
                         "install_authorized", "boot_tested", "dependency_closure_verified"):
                self.assertFalse(result[flag])
            self.assertEqual(before, {p.name: p.read_bytes() for p in path.iterdir()})
            self.assertEqual(self.invoke(argv[:-1] + ["gway-003"])[0], 2)
            (path / "image.bin").write_bytes(b"changed")
            self.assertEqual(self.invoke(argv)[0], 2)
            # Even correctly pinned provision bundles cannot be recovery backups.
            manifest["mode"] = "provision"
            manifest["source_node"] = None
            manifest["artifacts"][0]["role"] = "base-image"
            manifest["artifacts"][1]["role"] = "install-plan"
            manifest["artifacts"][0]["sha256"] = hashlib.sha256(b"changed").hexdigest()
            raw = json.dumps(manifest).encode()
            (path / "manifest.json").write_bytes(raw)
            argv[4] = hashlib.sha256(raw).hexdigest()
            self.assertEqual(self.invoke(argv)[0], 2)


if __name__ == "__main__":
    unittest.main()
