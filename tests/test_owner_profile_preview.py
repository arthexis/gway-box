"""Synthetic host, real proposal and inventory graph. Never open a device."""
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


owner = load("owner_preview", "packaging/preview-owner-profile.py")
fleet = load("preview_fleet", "scripts/recovery-fleet.py")


class OwnerPreview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.directory = self.root / "etc/gway-box"
        self.directory.mkdir(parents=True)
        self.identity = "ab" * 16
        (self.root / "etc/machine-id").write_text(self.identity)
        (self.root / "etc/hostname").write_text("gway-001\n")
        self.profile = self.directory / "node-profile.json"
        self.grant = self.directory / "recovery-dispatch.json"
        self.grant.write_text("secret-grant-must-not-be-read")
        self.providers = self.directory / "providers.d"
        self.providers.mkdir()
        self.provider = self.providers / "app.json"
        self.provider.write_text(json.dumps(dict(version=1, id="app", requires=[],
            resources={"app-data": dict(marker="etc/private-marker", method="sqlite")})))

    def snapshot(self):
        return {p: (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                for p in self.root.rglob("*")}

    def preview(self, pin=None):
        before = self.snapshot()
        with patch.object(fleet, "apply_proposal", side_effect=AssertionError):
            result = owner.preview(fleet, self.root, pin)
        self.assertEqual(before, self.snapshot())
        raw = json.dumps(result)
        for private in (self.identity, hashlib.sha256(self.identity.encode()).hexdigest(),
                        "secret-grant", "private-marker", "machine_sha256", "node_profile_sha256",
                        "dispatch", "provider_diff", str(self.root)):
            self.assertNotIn(private, raw)
        return result

    def test_discovery_and_preserved_local_choices(self):
        result = self.preview()
        self.assertEqual((result["operation"], result["source"]), ("init", "discovery-only"))
        self.assertEqual(result["counts"]["pending"], 2)
        self.assertFalse(self.profile.exists())
        args = SimpleNamespace(operation="init", from_dispatch=None, include=["app-data"],
                               exclude=["boot-root"], regenerable=[], pending=[])
        _, _, _, data = fleet.proposal(self.root, args)
        self.profile.write_bytes(data)
        self.profile.chmod(0o600)
        result = self.preview()
        self.assertEqual((result["operation"], result["status"]), ("update", "unchanged"))
        self.assertEqual(result["resources"]["app-data"], {"choice": "include", "present": False})
        self.assertEqual(result["resources"]["boot-root"]["choice"], "exclude")
        (self.root / "etc/private-marker").touch()
        changed = self.preview()
        self.assertFalse(changed["resources"]["app-data"]["before"]["present"])
        self.assertTrue(changed["resources"]["app-data"]["present"])
        self.assertNotEqual(result["proposal_sha256"], changed["proposal_sha256"])
        with self.assertRaises(ValueError):
            self.preview("a" * 64)

    def test_pinned_legacy_inclusions_only(self):
        def fixture(key):
            return json.loads((ROOT / ("docs/recovery/gway-001." + key + ".json")).read_text())
        raw = json.dumps(dict(schema_version=3, grant="secret-grant", template=dict(
            inventory=fixture("resources"), dependencies=fixture("dependencies"),
            review=dict(box_id="gway-001")))).encode()
        path = self.directory / "profile-import.json"
        path.write_bytes(raw)
        path.chmod(0o600)
        self.assertEqual(self.preview()["source"], "discovery-only")
        pin = hashlib.sha256(raw).hexdigest()
        result = self.preview(pin)
        self.assertEqual(result["source"], "reviewed-inclusions")
        self.assertEqual(result["counts"]["include"], 23)
        self.assertEqual(result["resources"]["app-data"]["choice"], "pending")
        self.assertNotIn(pin, json.dumps(result))
        path.write_bytes(raw + b" ")
        with self.assertRaises(ValueError):
            self.preview(pin)

    def test_invalid_profile_never_becomes_fresh_init(self):
        self.profile.symlink_to(self.grant)
        with self.assertRaises(ValueError):
            self.preview()

    def test_boundary_does_not_echo_arguments_or_errors(self):
        with patch.object(owner, "sys", SimpleNamespace(flags=SimpleNamespace(isolated=True),
                                                       dont_write_bytecode=True)), \
                patch.object(owner.os, "geteuid", return_value=0), \
                patch.object(owner.socket, "gethostname", return_value="gway-001"), \
                patch.object(owner, "installed", side_effect=PermissionError("secret-grant")) as entry:
            for args in (["--apply", "secret-grant"], ["--root", "/private"], []):
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(owner.main(args), 2)
                self.assertEqual(json.loads(output.getvalue()),
                                 {"version": 1, "status": "preview-unavailable"})
            entry.assert_called_once_with()
