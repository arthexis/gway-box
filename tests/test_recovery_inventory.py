import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "recovery_inventory", ROOT / "scripts/recovery-inventory.py")
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


class RecoveryInventoryTest(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(
            (ROOT / "docs/recovery/gway-001.resources.json").read_text())

    def test_source_inventory_remains_non_authoritative(self):
        result = inventory.validate(self.data)
        self.assertEqual(result["resource_count"], 23)
        self.assertEqual(result["group_count"], 9)
        for field in ("inventory_complete", "restore_verified", "backup_admitted"):
            self.assertIs(result[field], False)

    def test_uncovered_resource_rejects(self):
        self.data["groups"][0]["members"].pop()
        with self.assertRaises(ValueError):
            inventory.validate(self.data)

    def test_repeated_membership_rejects(self):
        self.data["groups"][1]["members"].append(self.data["groups"][0]["members"][0])
        with self.assertRaises(ValueError):
            inventory.validate(self.data)

    def test_unknown_membership_rejects(self):
        self.data["groups"][0]["members"].append("unknown")
        with self.assertRaises(ValueError):
            inventory.validate(self.data)

    def test_unsupported_method_rejects(self):
        self.data["resources"][0]["method"] = "raw-live-db-copy"
        with self.assertRaises(ValueError):
            inventory.validate(self.data)

    def test_duplicate_keys_reject(self):
        with self.assertRaises(ValueError):
            json.loads('{"id":"one","id":"two"}', object_pairs_hook=inventory.unique_pairs)

    def test_claimed_completion_rejects(self):
        self.data["inventory_complete"] = True
        with self.assertRaises(ValueError):
            inventory.validate(self.data)

    def test_no_unresolved_claim_rejects(self):
        self.data["unresolved"] = []
        with self.assertRaises(ValueError):
            inventory.validate(self.data)

    def test_duplicate_resources_reject(self):
        self.data["resources"].append(copy.deepcopy(self.data["resources"][0]))
        with self.assertRaises(ValueError):
            inventory.validate(self.data)
