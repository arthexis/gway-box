"""Disposable releases and native SQLite. No host probes or device opens."""
import json
from tempfile import TemporaryDirectory
from pathlib import Path
import sqlite3
import subprocess
import sys
import unittest
from unittest.mock import Mock

import test_recovery_discovery as discovery
import test_recovery_media as media

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / "scripts/gway-box.py"
spec = media.importlib.util.spec_from_file_location("fleet", CLI.with_name("recovery-fleet.py"))
fleet = media.importlib.util.module_from_spec(spec)
spec.loader.exec_module(fleet)
sha = discovery.sha


class Fleet(unittest.TestCase):
    def setUp(self):
        self.fx = discovery.Discovery()
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.root = self.fx.root
        self.system = self.fx.system
        self.dev = media.MediaTests()
        self.dev.setUp()
        self.dev.obs["blockdevices"].pop(1)
        self.source = self.dev.obs["blockdevices"][0]["children"][0]
        self.source["partuuid"] = "fabcde12-02"
        self.dev.policy["box_id"] = "gway-004"
        etc = self.system / "etc"
        etc.mkdir()
        (etc/"hostname").write_text("gway-004\n")
        (etc/"machine-id").write_bytes(b"1"*32+b"\n")
        self.profile = dict(version=1, stage=None, box_id="gway-004", purpose="operational-recovery",
                            modes=["manual", "scheduled"], machine_sha256=sha(b"1"*32),
                            root_partuuid=self.source["partuuid"], protected_mounts=["/"],
                            exclusions={"cache":"regenerable", "private-home":"excluded"},
                            enrollment=self.dev.policy)
        self.release()

    def release(self):
        raw = json.dumps(self.fx.config).encode()
        (self.root/"inventory.json").write_bytes(raw)
        self.profile["inventory_sha256"] = sha(raw)
        raw = json.dumps(self.profile).encode()
        (self.root/"profile.json").write_bytes(raw)
        self.pin = sha(raw)

    def run_plan(self, mode="manual", valid=True, publish=None):
        obs = self.root/"devices.json"
        obs.write_text(json.dumps(self.dev.obs))
        p = subprocess.run([sys.executable, "-IB", CLI, "backup", "profile", self.root,
                            "--system-root", self.system, "--mode", mode,
                            "--profile-sha256", self.pin, "--observation", obs,
                            *(["--publish", publish] if publish else [])],
                           capture_output=True, text=True, timeout=15)
        self.assertEqual(p.returncode, 0 if valid else 2, p.stderr+p.stdout)
        self.assertNotIn("synthetic-reader", p.stdout)
        if not valid and mode == "scheduled":
            self.assertIn("invalid choice", p.stderr)
            return
        data = json.loads(p.stdout)
        self.assertFalse(data["admitted"])
        if not valid:
            self.assertEqual(data["status"], "unverified")
        return data

    def test_durable_publication_and_nonreplacement(self):
        target = self.root/"profile.json"
        candidate = self.root/"candidate"
        target.rename(candidate)
        plan = self.run_plan(publish=candidate)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        self.assertEqual(plan, self.run_plan(publish=candidate))
        self.run_plan("scheduled", valid=False)
        original = target.read_bytes()
        self.profile["exclusions"]["other"] = "excluded"
        candidate.write_bytes(json.dumps(self.profile).encode())
        self.pin = sha(candidate.read_bytes())
        self.run_plan(valid=False, publish=candidate)
        self.assertEqual(target.read_bytes(), original)
        self.assertFalse(list(self.root.glob(".profile-*")))

    def test_publication_separate_from_system(self):
        import os
        with TemporaryDirectory(dir=self.system) as folder:
            root = os.open(folder, fleet.discovery.DIRECTORY)
            system = os.open(self.system, fleet.discovery.DIRECTORY)
            try:
                with self.assertRaises(ValueError):
                    fleet.separate_release(root, system)
            finally:
                os.close(root)
                os.close(system)

    def test_minimal_and_isolation(self):
        plan = self.run_plan()
        self.run_plan("scheduled", valid=False)
        self.assertEqual(plan["order"], [discovery.BASE])
        self.assertIn("mail", plan["omitted"])
        self.assertEqual(plan["exclusions"], self.profile["exclusions"])
        self.assertFalse(plan["media"]["write_authorized"])
        (self.system/"etc/hostname").write_text("gway-001")
        self.run_plan(valid=False)
        (self.system/"etc/hostname").write_text("gway-004")
        (self.system/"etc/machine-id").write_bytes(b"2"*32)
        self.run_plan(valid=False)

    def test_media_and_scope_rejections(self):
        self.dev.card["children"][1]["mountpoints"] = ["/data"]
        self.run_plan(valid=False)
        self.dev.card["children"][1]["mountpoints"] = [None]
        self.source["partuuid"] = "87654321-02"
        self.run_plan(valid=False)
        self.source["partuuid"] = self.profile["root_partuuid"]
        self.profile["exclusions"]["boot"] = "excluded"
        self.release()
        self.run_plan(valid=False)
        self.pin = "0"*64
        self.run_plan(valid=False)

    def test_inactive_fleet_package_is_opt_in(self):
        checker = CLI.with_name("check-timer-install-target.py")
        release = self.system/"etc/gway-box/fleet"
        release.mkdir(parents=True, mode=0o700)
        self.system.chmod(0o700)
        path = release/"profile.json"
        path.write_bytes((self.root/"profile.json").read_bytes())
        path.chmod(0o600)
        def check(*extra):
            return subprocess.run([sys.executable, "-IB", checker, "--recovery-runtime-only",
                                   "--stage-root", self.system, *extra],
                                  capture_output=True, text=True)
        baseline = json.loads(check().stdout)
        args = ["--fleet-profile-sha256",self.pin]
        fleet_check = check(*args)
        self.assertEqual(fleet_check.returncode, 0, fleet_check.stderr)
        self.assertEqual(json.loads(fleet_check.stdout), baseline + [
            "scripts/recovery-fleet.py", "scripts/recovery_discovery.py", "scripts/recovery_providers.py"])
        self.assertEqual(check("--fleet-profile-sha256","0"*64).returncode, 2)
        (self.system/"etc/machine-id").write_bytes(b"2"*32)
        self.assertEqual(check(*args).returncode, 2)
        self.assertFalse((self.system/"opt").exists())

    def test_held_root_recheck_and_reset(self):
        obs = self.dev.obs
        with fleet.media.profile_scope("gway-004",self.source["partuuid"],["/"]):
            first = fleet.media.match(self.dev.policy,obs)
            self.source["partuuid"] = "00000000-02"
            with self.assertRaises(ValueError):
                fleet.media.recheck(first,self.dev.policy,obs)
        with self.assertRaises(ValueError):
            fleet.media.match(self.dev.policy,obs)

    def test_other_role_native_restore(self):
        cfg = self.fx.config
        app = "meter"
        cfg["profile"]["required"].append(app)
        cfg["profile"]["resources"][app] = ["events"]
        cfg["probes"][app] = dict(installation=["meter"], state=["events"])
        (self.system/app).touch()
        folder = self.root/"providers"/app
        folder.mkdir()
        package = b"offline test owner"
        row = json.loads((self.fx.provider/"manifest.json").read_bytes())
        row.update(id=app, requires=[discovery.BASE], resources={"events":"sqlite"},
                   package_sha256=sha(package))
        raw = json.dumps(row).encode()
        cfg["catalog"][app] = dict(package_sha256=sha(package), manifest_sha256=sha(raw))
        (folder/"manifest.json").write_bytes(raw)
        (folder/"package").write_bytes(package)
        self.release()
        plan = self.run_plan()
        self.assertEqual(plan["order"], [discovery.BASE, app])
        owners = {k:Mock(pins=v) for k,v in plan["pins"].items()}
        base = owners[discovery.BASE]
        base.methods = {"boot":"stable-tree"}
        base.verify.return_value = True
        owner = owners[app]
        owner.methods = {"events":"sqlite"}
        live, snapshot, restored = [sqlite3.connect(self.root/k) for k in ("live","snapshot","restored")]
        for db in (live, snapshot, restored):
            self.addCleanup(db.close)
        live.execute("PRAGMA journal_mode=WAL")
        live.execute("create table events as select 41 as id")
        live.commit()
        def capture():
            live.backup(snapshot)
            live.execute("delete from events")
            live.commit()
            return snapshot
        owner.capture.side_effect = capture
        owner.restore.side_effect = lambda db: db.backup(restored)
        owner.verify.side_effect = lambda: restored.execute("select id from events").fetchall() == [(41,)]
        self.assertFalse(fleet.rehearse(plan,owners)["restore_verified"])
        owner.methods = {"events":"stable-tree"}
        with self.assertRaises(ValueError):
            fleet.rehearse(plan,owners)
        base.capture.assert_called_once()
        (folder/"package").write_bytes(b"changed")
        self.run_plan(valid=False)

    def test_real_selected_stage_uses_compiled_closure(self):
        import os
        import test_recovery_selected_stage as native
        fx = native.SelectedStageTests()
        fx.setUp()
        self.addCleanup(fx.doCleanups)
        for row in (fx.inventory, fx.graph, fx.policy, fx.selection, fx.approval):
            row["box_id"] = "gway-004"
        fx.selection.update(inventory_sha256=native.digest(fx.inventory),
                            dependencies_sha256=native.digest(fx.graph))
        fx.refresh_review()
        fx.policy_pins()
        self.profile["stage"] = {k: fx.kw[k] for k in ("policy_sha256","approved_sha256")}
        self.packages(fx.inventory, fx.graph)
        # The baseline includes the private manifest as selected configuration.
        for name in ("profile.json", "inventory.json"):
            (fx.source/"config-one"/name).write_bytes((self.root/name).read_bytes())
        original = fx.kw["verifiers"]["system-rebuild"]
        def restored_config(restored, deps):
            tree = restored["config"]/"one"
            return (original(restored, deps) and sha((tree/"profile.json").read_bytes()) == self.pin
                    and sha((tree/"inventory.json").read_bytes()) == self.profile["inventory_sha256"])
        fx.kw["verifiers"]["system-rebuild"] = restored_config
        plan = self.run_plan()
        root = os.open(self.root, fleet.discovery.DIRECTORY)
        system = os.open(self.system, fleet.discovery.DIRECTORY)
        self.addCleanup(os.close, root)
        self.addCleanup(os.close, system)
        def execute(pins):
            return fleet.execute_profile_stage(root, system, self.pin, "manual", self.dev.obs,
                                               selected=native.selected, destination=fx.dest,
                                               provider_pins=pins, **fx.kw)
        with self.assertRaises(ValueError):
            execute({})
        self.assertFalse(fx.dest.exists())
        fx.policy["enabled"] = False
        fx.policy_pins()
        with self.assertRaises(ValueError):
            execute(plan["pins"])
        self.assertFalse(fx.dest.exists())
        fx.policy.pop("enabled")
        fx.policy_pins()
        result = execute(plan["pins"])
        self.assertEqual(result["status"], "selected-stage-verified")
        self.assertFalse(result["backup_admitted"])

    def test_rich_existing_selection(self):
        def read(kind):
            return json.loads((ROOT/"docs/recovery"/("gway-001."+kind+".json")).read_bytes())
        inv = read("resources")
        migrated = fleet.legacy_selection(inv, read("dependencies"))
        plan = migrated["profile"]
        self.assertEqual(len(plan["required"]), 9)
        self.assertEqual({k for row in plan["resources"].values() for k in row},
                         {r["id"] for r in inv["resources"]})
        self.dev = media.MediaTests()
        self.dev.setUp()
        self.dev.obs["blockdevices"][0]["children"][0]["partuuid"] = self.profile["root_partuuid"]
        (self.system/"etc/hostname").write_text("gway-001")
        self.profile.update(box_id="gway-001", enrollment=self.dev.policy,
                            protected_mounts=["/", "/mnt/bastion-unlock"])
        graph = self.packages(inv, read("dependencies"))
        methods = {r["id"]:r["method"] for r in inv["resources"]}
        self.check_rich(inv, graph, methods, read)

    def packages(self, inv, deps, *, sources=None):
        plan = fleet.legacy_selection(inv, deps)["profile"]
        self.fx.config.update(profile=plan, catalog={}, probes={})
        methods = {r["id"]:r["method"] for r in inv["resources"]}
        sample = json.loads((self.fx.provider/"manifest.json").read_bytes())
        graph = {r["id"]:r["requires"] for r in deps["groups"]}
        for name, members in plan["resources"].items():
            package = name.encode() if sources is None else sources["group-"+name]
            folder = self.root/"providers"/name
            folder.mkdir(exist_ok=True)
            row = dict(sample, id=name, requires=graph[name], package_sha256=sha(package),
                       resources={k: methods[k] for k in members})
            raw = json.dumps(row).encode()
            (folder/"manifest.json").write_bytes(raw)
            (folder/"package").write_bytes(package)
            self.fx.config["catalog"][name] = dict(package_sha256=sha(package), manifest_sha256=sha(raw))
            self.fx.config["probes"][name] = dict(installation=["boot"], state=["boot"])
        self.release()
        return graph

    def check_rich(self, inv, graph, methods, read):
        compiled = self.run_plan()
        self.run_plan("scheduled", valid=False)
        fleet.bind_selection(compiled, inv, read("dependencies"))
        import copy
        changed = copy.deepcopy(compiled)
        changed["claims"]["boot-root"]["method"] = "sqlite"
        with self.assertRaises(ValueError):
            fleet.bind_selection(changed, inv, read("dependencies"))
        changed = copy.deepcopy(compiled)
        changed["requires"]["reports-replay"].remove("charging-recovery")
        with self.assertRaises(ValueError):
            fleet.bind_selection(changed, inv, read("dependencies"))
        self.assertEqual(set(compiled["order"]), set(graph))
        self.assertEqual({k:v["method"] for k,v in compiled["claims"].items()}, methods)
        self.dev.obs["blockdevices"].pop(1)
        self.run_plan(valid=False)
