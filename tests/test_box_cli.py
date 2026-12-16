from datetime import datetime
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

    def test_catch_up_rejected(self):
        self.policy["schedule"]["catch_up"] = True
        with self.assertRaises(ValueError):
            cli.preview(self.policy, self.at(3))


if __name__ == "__main__":
    unittest.main()
