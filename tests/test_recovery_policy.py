from copy import deepcopy
from datetime import datetime
import importlib.util
import json
from pathlib import Path
import unittest
from zoneinfo import ZoneInfo

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("policy", root / "scripts/recovery-policy.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.example = json.loads((root / "docs/recovery/gway-001.example.json").read_text())

    def test_valid_disabled_example(self):
        zone, start, end = policy.validate(self.example)
        self.assertEqual(str(zone), "America/Monterrey")
        self.assertEqual(start.hour, 2)
        self.assertEqual(end.hour, 6)

    def test_default_reader_and_explicit_rotation(self):
        storage = self.example["storage"]
        self.assertFalse(self.example["enabled"])
        self.assertEqual(storage.pop("generation_strategy"), "single-reader")
        self.assertIs(storage["preserve_last_good"], False)
        policy.validate(self.example)
        parsed = policy.parse(json.dumps(self.example))
        self.assertEqual(parsed["storage"]["generation_strategy"], "single-reader")
        storage["preserve_last_good"] = True
        with self.assertRaises(ValueError):
            policy.validate(self.example)
        storage["generation_strategy"] = "independent-media"
        policy.validate(self.example)
        storage["preserve_last_good"] = False
        with self.assertRaises(ValueError):
            policy.validate(self.example)

    def test_unsafe_policy_rejected(self):
        for section, field, value in [
            ("storage", "format_automatically", True),
            ("storage", "preserve_last_good", True),
            ("admission", "require_atomic_reservation", False),
            ("admission", "unknown_state", "admit"),
            ("content", "preserve_credentials", False),
            ("quiescence", "restore_on_failure", False),
            ("schedule", "retry_minutes", True),
            ("schedule", "retry_minutes", 61),
            ("schedule", "timezone", "Unknown/Zone"),
            ("schedule", "window_end", "01:00"),
            ("schedule", "time", "2:00"),
        ]:
            with self.subTest(section=section, field=field, value=value):
                bad = deepcopy(self.example)
                bad[section][field] = value
                with self.assertRaises(ValueError):
                    policy.validate(bad)

    def test_unknown_nested_field(self):
        self.example["admission"]["bypass"] = True
        with self.assertRaises(ValueError):
            policy.validate(self.example)

    def test_missing_required_field(self):
        del self.example["storage"]["verify_before_commit"]
        with self.assertRaises(ValueError):
            policy.validate(self.example)

    def test_duplicate_json_key(self):
        with self.assertRaises(ValueError):
            policy.parse(b'{"enabled": false, "enabled": true}')

    def test_duplicate_paths(self):
        self.example["content"]["include"].append(self.example["content"]["include"][0])
        with self.assertRaises(ValueError):
            policy.validate(self.example)

    def test_unsupported_schema_keyword(self):
        with self.assertRaises(ValueError):
            policy.check(1, {"type": "integer", "not": {"const": 1}})

    def test_bool_not_integer_version(self):
        self.example["schema_version"] = True
        with self.assertRaises(ValueError):
            policy.validate(self.example)


if __name__ == "__main__":
    unittest.main()
