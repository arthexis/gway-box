import importlib.util
import json
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location(
    "providers", Path(__file__).resolve().parents[1] / "scripts/recovery_providers.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)


class Example:
    def __init__(self):
        self.calls = []

    def discover(self):
        return ["events"]

    def admit(self):
        return True

    def reserve(self):
        self.calls.append("reserve")
        return "lease"

    def capture(self, lease):
        self.calls.append("capture")
        return b"offline"

    def restore(self, lease, snapshot):
        self.calls.append("restore")
        return bytearray(snapshot)

    def verify(self, lease, restored):
        return {"events": p.digest(bytes(restored))}

    def reconcile(self, lease):
        self.calls.append("reconcile")
        return True

    def release(self, lease):
        self.calls.append("release")
        return True


class Providers(unittest.TestCase):
    def setUp(self):
        self.role = dict(required=[p.BASE], optional=["reports", "charging", "mail"],
                         resources={})
        self.obs, self.catalog, self.packages = {}, {}, {}
        for name in [p.BASE, *self.role["optional"]]:
            self.role["resources"][name] = [name]
            self.obs[name] = dict(installed=name != "mail", persistent=False,
                                  previous=False)
            if name != "mail":
                self.add(name, requires=["charging"] if name == "reports" else [])

    def add(self, name, **updates):
        package = name.encode()
        cap = {a + "_" + u: 1 for a in ("capture", "restore", "temporary")
               for u in ("bytes", "inodes")}
        row = dict(id=name, api=1, package_sha256=p.digest(package), requires=[],
                   resources={name: "sqlite"}, capacity=cap)
        row.update(updates)
        raw = json.dumps(row).encode()
        self.packages[name] = dict(manifest=raw, package=package)
        self.catalog[name] = dict(manifest_sha256=p.digest(raw),
                                  package_sha256=p.digest(package))

    def plan(self):
        return p.preview(self.role, self.obs, self.catalog, self.packages)

    def test_minimal_and_mixed(self):
        plan = self.plan()
        self.assertEqual(plan["order"], [p.BASE, "charging", "reports"])
        self.assertFalse(plan["admitted"])
        self.assertEqual(plan["provider_subtotal"], dict(bytes=12, inodes=12))
        self.assertIn("mail", plan["omitted"])
        self.obs["mail"]["installed"] = True
        self.add("mail")
        self.assertEqual(len(self.plan()["claims"]), 4)

    def test_uncertain_absence(self):
        for key, value in (("persistent", True), ("previous", True),
                           ("installed", None), ("installed", True)):
            with self.subTest(key=key, value=value):
                self.obs["mail"][key] = value
                self.assertRaises(ValueError, self.plan)
                self.obs["mail"][key] = False
        self.obs["charging"]["installed"] = False
        del self.packages["charging"]
        self.assertRaisesRegex(ValueError, "dependency", self.plan)

    def test_invalid_manifests(self):
        for change in [dict(api=True), dict(api=2), dict(id="foreign"),
                       dict(capacity={}), dict(resources={"another": "sqlite"}),
                       dict(requires=["reports"]), dict(requires=["charging"]),
                       dict(resources={"charging": "shell"})]:
            with self.subTest(change=change):
                self.add("charging", **change)
                self.assertRaises(ValueError, self.plan)

    def test_duplicate_claim(self):
        self.role["resources"]["reports"] = ["charging"]
        self.add("reports", resources={"charging": "sqlite"})
        self.assertRaisesRegex(ValueError, "duplicate resource", self.plan)

    def test_pins(self):
        for key in ["manifest", "package"]:
            self.add("reports")
            self.packages["reports"][key] += b" "
            self.assertRaisesRegex(ValueError, "pin", self.plan)

    def test_baseline_required(self):
        self.role["required"] = []
        self.assertRaises(ValueError, self.plan)

    def test_lifecycle(self):
        for interrupt in (False, True):
            owner = Example()
            p.exercise(owner, ["events"], {"events": p.digest(b"offline")},
                       interrupt=interrupt)
            self.assertEqual(owner.calls, ["reserve", "capture",
                                           "reconcile" if interrupt else "restore", "release"])

    def test_failure_releases(self):
        owner = Example()
        self.assertRaises(ValueError, p.exercise, owner, ["events"],
                          {"events": p.digest(b"wrong")})
        self.assertEqual(owner.calls[-1], "release")
        owner = Example()
        owner.admit = lambda: False
        self.assertRaises(ValueError, p.exercise, owner, ["events"],
                          {"events": p.digest(b"offline")})
        self.assertEqual(owner.calls, [])

    def test_initial_nine_group_topology(self):
        dependencies = {
            p.BASE: [], "remote-continuation": [], "developer-continuation": [],
            "charging-recovery": [], "reports-replay": ["charging-recovery"],
            "artifact-recovery": ["remote-continuation"], "arthexis-recovery": [],
            "mail-replay": [], "kindle-replay": ["developer-continuation"],
        }
        self.obs.clear()
        self.catalog.clear()
        self.packages.clear()
        self.role = dict(required=list(dependencies), optional=[],
                         resources={name: [name] for name in dependencies})
        for name, deps in dependencies.items():
            self.obs[name] = dict(installed=True, persistent=True, previous=True)
            self.add(name, requires=deps)
        order = self.plan()["order"]
        self.assertEqual(order[0], p.BASE)
        self.assertEqual(len(order), 9)
        for name, deps in dependencies.items():
            for dep in deps:
                self.assertLess(order.index(dep), order.index(name))

    def test_bound_overflow_and_duplicate_keys(self):
        item = self.packages["reports"]
        row = json.loads(item["manifest"])
        row["capacity"]["capture_bytes"] = p.LIMIT
        self.add("reports", capacity=row["capacity"])
        self.assertRaisesRegex(ValueError, "overflow", self.plan)
        item = self.packages["reports"]
        item["manifest"] = b'{"api":1,' + item["manifest"][1:]
        self.catalog["reports"]["manifest_sha256"] = p.digest(item["manifest"])
        self.assertRaisesRegex(ValueError, "duplicate JSON", self.plan)

    def test_release_after_capture_error(self):
        owner = Example()

        def fail(lease):
            raise OSError("fixture interrupted")

        owner.capture = fail
        self.assertRaises(OSError, p.exercise, owner, ["events"],
                          {"events": p.digest(b"offline")})
        self.assertEqual(owner.calls, ["reserve", "release"])
