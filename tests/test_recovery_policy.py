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

    def test_legacy_is_read_only_and_schedule_free(self):
        original = deepcopy(self.example)
        original.update(enabled=False, schedule={"time":"02:00","timezone":"America/Monterrey","window_end":"06:00","retry_minutes":15,"catch_up":False,"stale_after_hours":24})
        self.assertEqual(policy.validate(original), self.example)
        self.assertEqual(policy.parse(json.dumps(original)), self.example)
        self.assertFalse(original["enabled"])
        with self.assertRaises(ValueError):
            policy.validate(dict(original, enabled="false"))

    def test_default_reader_and_explicit_rotation(self):
        storage = self.example["storage"]
        self.assertNotIn("enabled", self.example)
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
