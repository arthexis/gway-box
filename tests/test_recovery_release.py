import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
GROUPS = ("system-rebuild", "remote-continuation", "artifact-recovery")
CLAIMS = [["boot-root", "node-identity", "peripheral-config"],
          ["remote-jobs", "executor-jobs", "remote-receipts"],
          ["desktop-index", "desktop-blobs"]]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class OwnerRelease(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.providers = self.root / "providers"
        self.providers.mkdir()
        self.cap = self.root / "capacity.json"
        self.cap.write_text(json.dumps({a + "_" + b: 1
                                        for a in ("capture", "restore", "temporary")
                                        for b in ("bytes", "inodes")}))

    def package(self, group, suffix=b"", pin=None, fail=False):
        original = ROOT / "owners/components" / ("group-" + group + ".py")
        source = self.root / original.name
        source.write_bytes(original.read_bytes() + suffix)
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/recovery_release.py"), str(source),
             "--source-sha256", pin or sha(source.read_bytes()), "--capacity", str(self.cap),
             "--providers", str(self.providers)], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, int(fail), result.stderr)
        if not fail:
            return json.loads(result.stdout)

    def test_owner_release_to_offline_discovery(self):
        catalog = {}
        for group in GROUPS:
            catalog.update(self.package(group, b"\nraise RuntimeError('never import')\n"))
            (self.root / group).mkdir()
        config = dict(profile=dict(required=GROUPS, optional=[],
                                   resources=dict(zip(GROUPS, CLAIMS))),
                      probes={g: dict(installation=[g], state=[g]) for g in GROUPS},
                      catalog=catalog, previous=[])
        raw = json.dumps(config).encode()
        (self.root / "inventory.json").write_bytes(raw)
        output = subprocess.check_output(
            [sys.executable, "-B", str(ROOT / "scripts/recovery_discovery.py"),
             str(self.root), "--system-root", str(self.root), "--inventory-sha256", sha(raw)],
            timeout=10)
        plan = json.loads(output)
        self.assertEqual(plan["order"], list(GROUPS))
        self.assertEqual(len(plan["claims"]), 8)
        self.assertFalse(plan["admitted"])

    def test_changed_pin_duplicate_builder_and_republication(self):
        self.package(GROUPS[0], pin="0" * 64, fail=True)
        self.package(GROUPS[0], b"\ndef build_authorities(): pass\n", fail=True)
        self.assertFalse(list(self.providers.iterdir()))
        self.package(GROUPS[0])
        self.package(GROUPS[0], fail=True)

    def test_reviewed_source_still_needs_legacy_coverage(self):
        source = self.root / "changed.py"
        original = ROOT / "owners/components/group-system-rebuild.py"
        source.write_bytes(original.read_bytes().replace(b"boot-root", b"other"))
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/recovery_release.py"), str(source),
             "--source-sha256", sha(source.read_bytes()), "--capacity", str(self.cap),
             "--providers", str(self.providers)], capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(list(self.providers.iterdir()))
