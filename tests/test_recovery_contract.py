import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from contextlib import redirect_stdout
import io

ROOT = Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


contract = load("verify-recovery-contract")
builder = load("build-offline-bundle")
cli = load("gway-box")


class RestoreContractTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((ROOT / "docs/recovery/gway-001.resources.json").read_text())
        self.plan = json.loads((ROOT / "docs/recovery/gway-001.dependencies.json").read_text())

    def row(self, key):
        return next(row for row in self.plan["groups"] if row["id"] == key)

    def test_order(self):
        order = contract.order_groups(self.data, self.plan)
        self.assertEqual(order[0], "system-rebuild")
        self.assertLess(order.index("charging-recovery"), order.index("reports-replay"))
        self.assertEqual(len(order), 9)

    def test_order_deterministic(self):
        expected = contract.order_groups(self.data, self.plan)
        self.plan["groups"].reverse()
        self.assertEqual(contract.order_groups(self.data, self.plan), expected)

    def test_missing(self):
        self.plan["groups"].pop()
        with self.assertRaises(ValueError):
            contract.order_groups(self.data, self.plan)

    def test_duplicate(self):
        self.plan["groups"].append(copy.deepcopy(self.plan["groups"][0]))
        with self.assertRaises(ValueError):
            contract.order_groups(self.data, self.plan)

    def test_unknown_dependency(self):
        self.row("reports-replay")["requires"].append("unknown")
        with self.assertRaises(ValueError):
            contract.order_groups(self.data, self.plan)

    def test_cycle(self):
        self.row("charging-recovery")["requires"].append("reports-replay")
        with self.assertRaises(ValueError):
            contract.order_groups(self.data, self.plan)

    def test_missing_charging_dependency(self):
        self.row("reports-replay")["requires"] = ["system-rebuild"]
        with self.assertRaises(ValueError):
            contract.order_groups(self.data, self.plan)

    def test_missing_system_dependency(self):
        self.row("mail-replay")["requires"] = []
        with self.assertRaises(ValueError):
            contract.order_groups(self.data, self.plan)

    def test_identity_mismatch(self):
        self.plan["box_id"] = "gway-003"
        with self.assertRaises(ValueError):
            contract.order_groups(self.data, self.plan)

    def stage(self, root, *, include_plan=True, mode="recover", metadata_role="metadata",
              selection=None, selection_role="metadata"):
        source = root / "source"
        source.mkdir()
        payloads = {"image.bin": ("recovery-image" if mode == "recover" else "base-image", b"fixture"),
                    "plan.json": ("restore-plan" if mode == "recover" else "install-plan", b"{}"),
                    contract.INVENTORY: ("metadata", json.dumps(self.data).encode())}
        if include_plan:
            payloads[contract.DEPENDENCIES] = (metadata_role, json.dumps(self.plan).encode())
        if selection is not None:
            payloads[contract.SELECTION] = (selection_role, json.dumps(selection).encode())
        for name, (_, raw) in payloads.items():
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
        build_plan = {"schema_version": 1, "mode": mode, "architecture": "arm64",
                      "source_node": "gway-001" if mode == "recover" else None,
                      "artifacts": [{"path": p, "role": role} for p, (role, _) in payloads.items()]}
        target = root / "generation"
        result = builder.build(source, target, build_plan)
        return target, result["manifest_sha256"]

    def test_bundle_cli_read_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, digest = self.stage(Path(tmp))
            before = {p.relative_to(target): p.read_bytes() for p in target.rglob("*") if p.is_file()}
            with redirect_stdout(io.StringIO()) as output:
                status = cli.main(["backup", "verify-contract", str(target), "--manifest-sha256",
                                   digest, "--architecture", "arm64", "--source-node", "gway-001"])
            self.assertEqual(status, 0)
            result = json.loads(output.getvalue())
            self.assertTrue(result["declared_graph_verified"])
            for flag in ("backup_admitted", "production_last_good", "restore_verified",
                         "owner_contracts_verified", "inventory_complete", "install_authorized"):
                self.assertIs(result[flag], False)
            self.assertEqual(before, {p.relative_to(target): p.read_bytes()
                                      for p in target.rglob("*") if p.is_file()})

    def test_bundle_binds_candidate_selection(self):
        selection = json.loads((ROOT / "docs/recovery/gway-001.selection.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            target, digest = self.stage(Path(tmp), selection=selection)
            result = contract.verify(target, digest, "arm64", "gway-001")
            self.assertTrue(result["candidate_selection_verified"])
            self.assertEqual(result["candidate_path_count"], 11)
            self.assertFalse(result["installed_paths_verified"])
            self.assertFalse(result["backup_admitted"])

    def test_bundle_rejects_invalid_or_wrong_role_selection(self):
        selection = json.loads((ROOT / "docs/recovery/gway-001.selection.json").read_text())
        with tempfile.TemporaryDirectory() as tmp:
            selection["bindings"].pop()
            target, digest = self.stage(Path(tmp), selection=selection)
            with self.assertRaises(ValueError):
                contract.verify(target, digest, "arm64", "gway-001")
        with tempfile.TemporaryDirectory() as tmp:
            selection = json.loads((ROOT / "docs/recovery/gway-001.selection.json").read_text())
            target, digest = self.stage(Path(tmp), selection=selection, selection_role="configuration")
            with self.assertRaises(ValueError):
                contract.verify(target, digest, "arm64", "gway-001")

    def test_bundle_missing_metadata(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, digest = self.stage(Path(tmp), include_plan=False)
            with self.assertRaises(ValueError):
                contract.verify(target, digest, "arm64", "gway-001")

    def test_bundle_wrong_role(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, digest = self.stage(Path(tmp), metadata_role="configuration")
            with self.assertRaises(ValueError):
                contract.verify(target, digest, "arm64", "gway-001")

    def test_bundle_wrong_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, digest = self.stage(Path(tmp), mode="provision")
            with self.assertRaises(ValueError):
                contract.verify(target, digest, "arm64", "gway-001")

    def test_bundle_tamper(self):
        with tempfile.TemporaryDirectory() as tmp:
            target, digest = self.stage(Path(tmp))
            (target / contract.DEPENDENCIES).write_bytes(b"{}")
            with self.assertRaises(ValueError):
                contract.verify(target, digest, "arm64", "gway-001")
