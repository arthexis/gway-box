"""Unprivileged release construction and owner scope tests. No system access."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


builder = load("builder", ROOT / "packaging/build-owner-proposal.py")
hook = load("hook", ROOT / "packaging/owner-proposal.py")


class ProposalTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / "var/lib/gway-box-owner-review"
        self.state.mkdir(parents=True, mode=0o700)
        self.output = self.state / "owner-proposal.json"
        self.etc = self.root / "etc/gway-box"
        self.etc.mkdir(parents=True, mode=0o700)
        (self.etc.parent / "machine-id").write_text("12"*16)
        (self.etc.parent / "hostname").write_text("gway-001")
        policy = self.etc / "recovery-policy.json"
        policy.write_bytes((ROOT / "docs/recovery/gway-001.example.json").read_bytes())
        policy.chmod(0o600)
        owners = self.root / "opt/gway-box/owners"
        (owners / "components").mkdir(parents=True)
        (owners / "components/site.py").write_text("raise RuntimeError('never import')")
        (owners / "recovery-provider.py").write_bytes((ROOT / "owners/recovery-provider.py").read_bytes())

    def test_offline_artifact_and_proposal(self):
        import os
        raw = io.BytesIO()
        builder.build(lambda path: (ROOT / path).read_bytes(), raw)
        with tarfile.open(fileobj=io.BytesIO(raw.getvalue())) as archive:
            for item in archive:
                self.assertTrue(item.isfile())
                self.assertNotIn("approval", item.name)
                dest = self.root / item.name
                self.assertTrue(dest.resolve().is_relative_to(self.root))
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(archive.extractfile(item).read())
        release = self.root / "release"
        packaged = load("packaged", release / "proposal.py")
        source = release / "source"
        packaged.verify_tree(source, packaged.PINS, uid=os.geteuid())
        composer = load("composer", source / "scripts/compose-recovery-dispatch.py")
        with self.assertRaises(ValueError):
            packaged.stage(composer, self.root, self.output, iter([1, 2]).__next__)
        self.assertFalse(self.output.exists())
        self.assertEqual(packaged.stage(composer, self.root, self.output, lambda: 1), "created")
        before = self.output.read_bytes()
        self.assertFalse(json.loads(before)["admitted"])
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(packaged.stage(composer, self.root, self.output, lambda: 1), "unchanged")
        (self.etc / "recovery-run-authority.json").touch()
        self.assertEqual(packaged.stage(composer, self.root, self.output, lambda: 1),
                         "existing-configuration-preserved")
        self.assertEqual(self.output.read_bytes(), before)
        self.assertFalse((self.etc / "recovery-dispatch.json").exists())
        (source / "scripts/compose-recovery-dispatch.py").write_text("drift")
        with self.assertRaises(ValueError):
            packaged.verify_tree(source, packaged.PINS, uid=os.geteuid())

    def test_no_arbitrary_arguments_or_sensitive_error(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), patch.object(hook, "authorized") as auth:
            self.assertEqual(hook.main(["--install"]), 1)
            auth.assert_not_called()
        with contextlib.redirect_stdout(out), patch.object(hook, "run", side_effect=OSError("secret")):
            self.assertEqual(hook.main([]), 1)
        self.assertNotIn("secret", out.getvalue())
        for row in out.getvalue().splitlines():
            value = json.loads(row)
            self.assertEqual(value["status"], "refused")
            self.assertFalse(value["activation"] or value["media_authorized"] or value["dispatch_created"])

    def test_fixed_unit(self):
        unit = (ROOT / "packaging/gway-box-owner-proposal.service").read_text()
        self.assertEqual(unit.count("Exec"), 1)
        self.assertIn("ExecStart=/usr/bin/python3 -IBS " + str(hook.ROOT / "proposal.py"), unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("PrivateDevices=yes", unit)
        self.assertIn("CapabilityBoundingSet=\n", unit)
        self.assertNotIn("[Install]", unit)
        self.assertNotIn("sudo", unit)
        self.assertNotIn("ReadWritePaths", unit)
