"""Offline private handoffs on disposable data. No installed inputs."""
import copy
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import test_recovery_groups as groups
import test_recovery_card_writer as writer

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/compose-recovery-dispatch.py"
spec = importlib.util.spec_from_file_location("private_dispatch", SCRIPT)
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
A, B = "a"*64, "b"*64


class ComposeTests(unittest.TestCase):
    def test_writer_layout_restores_only_concrete_outputs(self):
        import sqlite3
        from contextlib import closing
        inventory, _, _, _ = c.source_inputs()
        paths, bindings = {}, []
        work = "/home/operator/repos/kindle-postbox"
        resources = {
            "worktrees": ("git-worktree", [("postbox", "git-worktree", work)]),
            "reports-warehouse": ("sqlite", [("db", "sqlite", "/var/lib/reports/warehouse.db")]),
            "kindle-state": ("owner-contract", [(k, "directory", work + "/" + k)
                                                  for k in ("state", "devices")]),
            "boot-root": ("stable-tree", [("boot", "file", "/boot/firmware/local.conf")]),
        }
        for group in inventory["groups"]:
            group["members"] = [k for k in group["members"] if k in resources]
            for key in group["members"]:
                method, entries = resources[key]
                owner = next(x["owner"] for x in inventory["resources"] if x["id"] == key)
                binding = dict(id=key, owner=owner, method=method, basis=dict(kind="owner-source"),
                               selectors=[dict(id=i, kind=k, path=p) for i,k,p in entries])
                if key == "kindle-state":
                    binding.update(kindle_disposition="archive-only-v1")
                if key == "worktrees":
                    binding.update(git_layout=dict(inactive=[], transfer="direct-v1"))
                bindings.append(binding)
                restored = self.directory / key
                paths[group["id"], key] = restored
                restored.mkdir()
                for label, kind, _ in entries:
                    target = restored / label
                    if kind == "sqlite":
                        with closing(sqlite3.connect(target)) as db, db:
                            db.execute("CREATE TABLE events(n)")
                            db.execute("INSERT INTO events VALUES (17)")
                    elif kind == "git-worktree":
                        subprocess.run(["git", "init", "-q", str(target)], check=True)
                    elif kind == "directory":
                        target.mkdir()
                        (target/"book").write_bytes(b"archive")
                    else:
                        target.write_bytes(b"boot")
        selection = dict(bindings=bindings)
        boot = [dict(group="system-rebuild", resource="boot-root", source="boot",
                     volume="firmware", destination="local.conf")]
        rows = c.writer_layout(inventory, selection, boot)
        self.assertEqual(rows, c.writer_layout(inventory, selection, rows))
        image = self.directory / "image"
        import shutil
        for src, volume, dst in c.runtime.assembly._mapping(dict(mappings=rows), paths):
            out = image / volume / dst
            out.parent.mkdir(parents=True, exist_ok=True)
            (shutil.copytree if src.is_dir() else shutil.copyfile)(src, out)
        self.assertEqual((image/"firmware/local.conf").read_bytes(), b"boot")
        self.assertEqual((image/"root"/work[1:]/"devices/book").read_bytes(), b"archive")
        with closing(sqlite3.connect((image/"root/var/lib/reports/warehouse.db").as_uri()+"?mode=ro",
                                     uri=True)) as db:
            self.assertEqual(db.execute("SELECT n FROM events").fetchone(), (17,))
        self.assertEqual(rows, c.writer_layout(inventory, selection, []))
        with self.assertRaises(ValueError):
            c.writer_layout(inventory, selection, [dict(boot[0], volume="root")])
        wrong = copy.deepcopy(rows)
        wrong[-1]["destination"] = "etc/shadow"
        with self.assertRaises(ValueError):
            c.writer_layout(inventory, selection, wrong)
        next(x for x in bindings if x["id"] == "worktrees")["selectors"][0]["kind"] = "repository-parent"
        with self.assertRaises(ValueError):
            c.writer_layout(inventory, selection, boot)

    def test_absences_project_only_exact_reviewed_inventory(self):
        inventory, _, _, pins = c.source_inputs()
        expected = copy.deepcopy(inventory)
        omitted = c.installed.PILOT_ABSENCES
        for key in omitted:
            expected["resources"].remove(next(x for x in expected["resources"] if x["id"] == key))
            next(g for g in expected["groups"] if key in g["members"])["members"].remove(key)
        selection = dict(bindings=expected["resources"], inventory_sha256=c.digest(expected))
        proposal = dict(template=dict(selection=dict(omitted=omitted)))
        approval = dict(inventory_review_sha256=c.digest(proposal))
        self.assertEqual(c.reviewed_inventory(inventory, selection, approval, proposal), expected)
        self.assertEqual(c.digest(inventory), pins["inventory_sha256"])
        for change in (dict(bindings=selection["bindings"][:-1]), dict(inventory_sha256=A)):
            with self.assertRaises(ValueError):
                c.reviewed_inventory(inventory, {**selection, **change}, approval, proposal)
        with self.assertRaises(ValueError):
            c.reviewed_inventory(inventory, selection, approval, dict(proposal, modified=True))

    def setUp(self):
        g = groups.GroupTests("test_nine_groups_real_selected_stage_and_assembly_checks")
        g.setUp()
        self.addCleanup(g.doCleanups)
        w = writer.WriterTests("test_actual_payload_copy_verification_and_receipt")
        w.setUp()
        self.addCleanup(w.doCleanups)
        self.now = datetime(2026, 12, 20, 17, 0, tzinfo=timezone.utc)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name).resolve()
        self.data = {"policy": g.policy, **{key: c.runtime.supervisor.canonical_json(g.bundle[key])
                                          for key in ("selection", "approval")}}
        prior = copy.deepcopy(w.media)
        for row in prior["partitions"]:
            for key in ("partuuid", "uuid"):
                row[key] = "e" + row[key][1:]
        pins = c.source_inputs()[-1]
        budget = dict(min_memory_bytes=1024, required_bytes=100000000, reserve_bytes=10000,
                      required_inodes=5000, reserve_inodes=20, cpu_some_avg10=30, io_some_avg10=20,
                      io_full_avg10=10, memory_full_avg10=5,
                      capacity_projection=dict(metadata_bytes=4096, metadata_inodes=10,
                          resources={key: dict(capture_bytes=1000, restore_bytes=1000, temporary_bytes=100,
                                               capture_inodes=2, restore_inodes=2, temporary_inodes=1)
                                     for key in g.bindings}))
        self.review = dict(schema_version=1, box_id=c.BOX, source_sha256=c.digest(pins),
            site_sha256=B, inputs={key:c.raw_hash(data) for key,data in self.data.items()},
            paths={key:"/fixture/"+key for key in c.PATHS}, owner_import_paths=["/fixture/owners"],
            system_reviews={}, enrollment=w.media, mappings=g.bundle["plan"]["mappings"],
            base={key:dict(sha256=A, bytes=1500, entries=10) for key in ("root","firmware")},
            allocation_units=dict(root=4096, firmware=4096, staging=4096),
            custody=dict(prior_mount="/fixture/prior", prior_enrollment=prior,
                         prior_format="reviewed-legacy-v1", machine_id_sha256=A,
                         runtime_manifest_sha256=pins["runtime_manifest_sha256"],
                         max_temperature_millicelsius=75000,
                         target_projection={key:dict(bytes=500000, entries=100)
                                            for key in ("root","firmware")}),
            run=dict(mode="scheduled", scheduled_date="2026-12-20", estimated_seconds=10800,
                     capture_seconds=3600, selected_user="fixture", budget=budget,
                     prior_generation_sha256=A, target_reserve_bytes=10000, target_reserve_inodes=10))

    def save(self):
        raw = c.runtime.supervisor.canonical_json(self.review)
        for key, value in {**self.data,"review":raw}.items():
            path = self.directory / (key+".json")
            path.write_bytes(value)
            path.chmod(0o600)
        return c.raw_hash(raw)

    def test_disposable_target_requires_explicit_null_prior_and_single_reader_policy(self):
        self.review["custody"].update(prior_mount=None, prior_enrollment=None,
                                      prior_format="disposable-target-v1")
        self.review["run"]["prior_generation_sha256"] = None
        with self.assertRaises(ValueError):
            c.compose(self.review, self.data, self.now)
        policy = json.loads(self.data["policy"])
        policy["storage"].update(generation_strategy="single-reader", preserve_last_good=False)
        self.data["policy"] = c.runtime.supervisor.canonical_json(policy)
        self.review["inputs"]["policy"] = c.raw_hash(self.data["policy"])
        bundle = c.compose(self.review, self.data, self.now)
        self.assertTrue(bundle["review"]["disposable_target"])
        self.assertIsNone(bundle["review"]["prior_generation_sha256"])
        self.assertNotIn("replacement_sha256", bundle["review"])
        self.review["run"]["prior_generation_sha256"] = A
        with self.assertRaises(ValueError):
            c.compose(self.review, self.data, self.now)

    def test_single_reader_requires_matching_policy_and_digest(self):
        self.review["custody"].update(prior_mount=None, prior_enrollment=None,
                                      prior_format="single-reader-v1")
        with self.assertRaises(ValueError):
            c.compose(self.review, self.data, self.now)
        policy = json.loads(self.data["policy"])
        policy["storage"].update(generation_strategy="single-reader", preserve_last_good=False)
        self.data["policy"] = c.runtime.supervisor.canonical_json(policy)
        self.review["inputs"]["policy"] = c.raw_hash(self.data["policy"])
        bundle = c.compose(self.review, self.data, self.now)
        self.assertTrue(bundle["review"]["single_reader"])
        self.review = copy.deepcopy(self.review)
        for key in ("prior_mount", "prior_format", "prior_enrollment"):
            del self.review["custody"][key]
        self.assertEqual(c.compose(self.review, self.data, self.now), bundle)
        self.review["custody"]["prior_mount"] = "/fixture/prior"
        with self.assertRaises(ValueError):
            c.compose(self.review, self.data, self.now)
        self.assertEqual(bundle["review"]["replacement_sha256"], A)
        bundle["review"]["replacement_sha256"] = B
        with self.assertRaises(ValueError):
            c.installed._custody_review(bundle)

    def test_offline_one_shot_is_dispatch_compatible_and_exclusive(self):
        pin = self.save()
        output = self.directory / "dispatch.draft.json"
        with patch.object(c.installed, "_provider", side_effect=AssertionError), \
             patch.object(c.installed, "_read", side_effect=AssertionError), \
             patch.object(c.runtime, "_observe", side_effect=AssertionError), \
             patch.object(c.installed.opportunity, "claim_dispatch", side_effect=AssertionError):
            check = c.process(self.directory, pin, self.now)
            self.assertFalse(output.exists())
            result = c.process(self.directory, pin, self.now, write=True)
        self.assertEqual(check["dispatch_sha256"], result["dispatch_sha256"])
        self.assertEqual((result["group_count"], result["resource_count"]), (9, 23))
        self.assertFalse(result["admitted"] or result["activation_authorized"] or result["owner_authenticated"])
        raw = output.read_bytes()
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)
        self.assertEqual(c.raw_hash(raw), result["dispatch_sha256"])
        bundle = c.installed._parse(raw)
        self.assertEqual(len(bundle["provider_components"]), 13)
        gate = c.installed._gate(bundle, self.data["policy"], "scheduled", self.now.replace(hour=18))
        self.assertTrue(gate["eligible"])
        plan = c.installed._timer_plan(bundle, self.data["policy"], result["dispatch_sha256"], self.now)
        self.assertEqual(plan["on_calendar"], "2026-12-20 18:00:00 UTC")
        self.assertFalse(plan["activation_authorized"])
        with self.assertRaises(FileExistsError):
            c.process(self.directory, pin, self.now, write=True)
        self.assertEqual(output.read_bytes(), raw)

    def test_reviewed_scheduled_generation_is_pinned_and_budgeted(self):
        request=c.check_window(self.review["run"],self.data["policy"],self.now)
        spec=dict(schema_version=1,source_node=c.BOX,generation=request,scope="partial",
            resources=[dict(id="helper",owner="gway-box",category="backup-tools",stage="next-backup",kind="path",
                        selector={"path":"opt/gway-box/scripts/snapshot-sqlite.py"},disposition="required")])
        selection=json.loads(self.data["selection"])
        sqlite={b["id"]:b for b in selection["bindings"] if b["method"] in ("sqlite","sqlite-discovery")}
        for key,b in sqlite.items():
            for selected in b["selectors"]:
                path=Path(selected["path"]).relative_to("/").as_posix()
                spec["resources"].append(dict(id=key+"-"+selected["id"],owner=b["owner"],category="databases",
                    stage="offline",kind="sqlite",selector={"path":path},disposition="required"))
        for mapping in self.review["mappings"]:
            if mapping["resource"] in sqlite:
                row=sqlite[mapping["resource"]]["selectors"][0]
                mapping.update(source=row["id"],destination=Path(row["path"]).relative_to("/").as_posix())
        baseline={**spec,"source_identity":dict(machine_sha256=A,root_uuid="old-root",boot_uuid="old-boot",
                         root_partuuid="old-root-part",boot_partuuid="old-boot-part"),
                  "spec_sha256":c.media.digest(spec),"resources":[{**row,"expected":None} for row in spec["resources"]]}
        manifest={name:c.raw_hash((c.ROOT/name).read_bytes()) for name in c.package.RECOVERY_RUNTIME_FILES}
        self.review.update(schema_version=2,generation_evidence=dict(baseline=baseline,baseline_sha256=c.media.digest(baseline),
                           runtime_manifest=manifest,runtime_manifest_sha256=c.media.digest(manifest),
                           parent_marker=None,parent_marker_sha256=None))
        budget=self.review["run"]["budget"]["capacity_projection"]
        budget["metadata_bytes"]=65536
        bundle=c.compose(self.review,self.data,self.now)
        self.assertEqual(bundle["plan"]["schema_version"],2)
        self.assertEqual(bundle["plan"]["generation_evidence"]["baseline"]["generation"],request)
        self.assertEqual(bundle["review"]["assembly_plan_sha256"],c.digest(bundle["plan"]))
        self.assertFalse(c.installed._timer_plan(bundle,self.data["policy"],A,self.now)["activation_authorized"])
        old_paths=dict(self.review["paths"])
        self.review["paths"].update(base_root="/fixture/base-once-reviewed/root",
                                    base_firmware="/fixture/base-once-reviewed/firmware")
        self.review["base_transfer"]=c.runtime.assembly.BASE_TRANSFER
        moved=c.compose(self.review,self.data,self.now)
        self.assertEqual(moved["plan"]["base_transfer"],c.runtime.assembly.BASE_TRANSFER)
        self.assertEqual(moved["review"]["assembly_plan_sha256"],c.digest(moved["plan"]))
        self.review["paths"]["base_firmware"]="/fixture/different/firmware"
        with self.assertRaises(ValueError):c.compose(self.review,self.data,self.now)
        self.review["paths"]=old_paths
        del self.review["base_transfer"]
        fault=next(row for row in self.review["mappings"] if row["resource"]=="remote-fault-history")
        original=fault["destination"]
        fault["destination"]="var/lib/wrong-fault-store.sqlite3"
        with self.assertRaisesRegex(ValueError,"SQLite generation restore paths differ"):
            c.compose(self.review,self.data,self.now)
        fault["destination"]=original
        sqlite_row=baseline["resources"].pop()
        def reseal():
            ss={k:baseline[k] for k in ("schema_version","source_node","generation","scope")}
            ss["resources"]=[{k:v for k,v in row.items() if k!="expected"} for row in baseline["resources"]]
            baseline["spec_sha256"]=c.media.digest(ss)
            self.review["generation_evidence"]["baseline_sha256"]=c.media.digest(baseline)
        reseal()
        with self.assertRaisesRegex(ValueError,"SQLite generation baseline missing reviewed database"):
            c.compose(self.review,self.data,self.now)
        baseline["resources"].append(sqlite_row);reseal()
        baseline["resources"].append(dict(id="codex-dev-missing",owner="gway-agent-ops",category="databases",
            stage="offline",kind="sqlite",selector={"path":"home/arthe/.codex/codex-dev.db"},disposition="required",expected=None))
        reseal()
        with self.assertRaisesRegex(ValueError,"was not selected for snapshot"):
            c.compose(self.review,self.data,self.now)
        baseline["resources"].pop();reseal()
        budget["metadata_bytes"]=4096
        with self.assertRaises(ValueError): c.compose(self.review,self.data,self.now)
        budget["metadata_bytes"]=65536
        self.review["generation_evidence"]["baseline"]["source_identity"]["machine_sha256"]=B
        self.review["generation_evidence"]["baseline_sha256"]=c.media.digest(baseline)
        with self.assertRaises(ValueError): c.compose(self.review,self.data,self.now)

    def test_manual_needs_explicit_request_and_remaining_window(self):
        self.review["run"]["mode"] = "manual"
        with self.assertRaises(ValueError):
            c.compose(self.review, self.data, self.now)
        self.review["run"]["request_id"] = "1"*32
        now = self.now.replace(hour=18, minute=10)
        bundle = c.compose(self.review, self.data, now)
        self.assertIsNone(c.installed._gate(bundle, self.data["policy"], "manual", now))
        with self.assertRaises(ValueError):
            c.compose(self.review, self.data, now.replace(hour=20))

    def test_no_late_or_disabled_or_foreign_schedule(self):
        for now in (self.now.replace(hour=18), self.now.replace(day=21)):
            with self.assertRaises(ValueError):
                c.compose(self.review, self.data, now)
        for key, value in (("enabled", False), ("timezone","UTC"), ("catch_up",True)):
            policy = json.loads(self.data["policy"])
            (policy if key=="enabled" else policy["schedule"])[key] = value
            raw = json.dumps(policy).encode()
            self.review["inputs"]["policy"] = c.raw_hash(raw)
            with self.assertRaises(ValueError):
                c.compose(self.review, dict(self.data, policy=raw), self.now)

    def test_foreign_or_incomplete_resources_and_pins(self):
        for key, value in (("source_sha256", A), ("site_sha256", "bad")):
            with self.assertRaises(ValueError):
                c.compose({**self.review, key:value}, self.data, self.now)
        for key, field in (("selection","bindings"), ("approval","groups"), ("approval","resources")):
            data = dict(self.data)
            row = json.loads(data[key])
            row[field].pop()
            data[key] = json.dumps(row).encode()
            review = copy.deepcopy(self.review)
            review["inputs"][key] = c.raw_hash(data[key])
            with self.assertRaises(ValueError):
                c.compose(review, data, self.now)

    def test_layout_rejects_omission_wrong_group_unsafe_destination_and_alias(self):
        rows = self.review["mappings"]
        for change in ({"destination":"../outside"}, {"destination":"etc/fstab"},
                       {"destination":rows[1]["destination"]+"/nested"}, {"group":"mail-replay"},
                       {"source":"missing"}, {"volume":"firmware","destination":"CONFIG.TXT"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                c.compose(dict(self.review, mappings=[{**rows[0],**change},*rows[1:]]), self.data, self.now)
        with self.assertRaises(ValueError):
            c.compose(dict(self.review, mappings=rows[1:]), self.data, self.now)
        for path in ("/fixture/state/sub", "/fixture/prior", "/fixture/../other",
                     json.loads(self.data["selection"])["bindings"][0]["selectors"][0]["path"]):
            with self.assertRaises(ValueError):
                c.compose(dict(self.review, paths=dict(self.review["paths"],workspace=path)), self.data,self.now)

    def test_capacity_and_runtime_review_are_bound(self):
        for path, value in ((("custody","runtime_manifest_sha256"), A),
                            (("custody","prior_enrollment"), self.review["enrollment"]),
                            (("allocation_units","staging"), 0),
                            (("run","budget","required_bytes"), 10),
                            (("run","budget","required_inodes"), 10),
                            (("run","capture_seconds"), 10800),
                            (("run","selected_user"), "root"),
                            (("custody","target_projection","root","bytes"), 1),
                            (("custody","target_projection","firmware","bytes"), 10000000)):
            review = copy.deepcopy(self.review)
            target = review
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path=path), self.assertRaises(ValueError):
                c.compose(review, self.data, self.now)

    def test_metadata_drift_duplicates_permissions_and_aliases(self):
        pin = self.save()
        with self.assertRaises(ValueError):
            c.process(self.directory, A, self.now)
        for key in (*c.INPUTS, "review"):
            path = self.directory / (key+".json")
            path.write_bytes(path.read_bytes()+b" ")
            with self.assertRaises(ValueError):
                c.process(self.directory, pin, self.now)
            self.save()
        path = self.directory / "selection.json"
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            c.process(self.directory, pin, self.now)
        path.chmod(0o600)
        alias = self.directory / "alias"
        os.link(path, alias)
        with self.assertRaises(ValueError):
            c.process(self.directory, pin, self.now)
        path.unlink()
        path.symlink_to(alias)
        with self.assertRaises(OSError):
            c.process(self.directory, pin, self.now)
        path.unlink()
        self.data["approval"] = b'{"duplicate": 1, "duplicate": 2}'
        self.review["inputs"]["approval"] = c.raw_hash(self.data["approval"])
        with self.assertRaises(ValueError):
            c.process(self.directory, self.save(), self.now, write=True)
        self.assertFalse((self.directory / "dispatch.draft.json").exists())

    def test_directory_substitution_before_publication_rejected(self):
        pin = self.save()
        publish = c.private.write_private
        def replace(path, plan, **kwargs):
            saved = self.directory / "old"
            sibling = self.directory.with_name(self.directory.name+"-replacement")
            sibling.mkdir(mode=0o700)
            try:
                self.directory.rename(sibling/"original")
                self.directory.mkdir(mode=0o700)
                publish(path, plan, **kwargs)
            finally:
                (sibling/"original").rename(saved)
                sibling.rmdir()
        with patch.object(c.private, "write_private", side_effect=replace), self.assertRaises(ValueError):
            c.process(self.directory, pin, self.now, write=True)
        self.assertEqual(list(self.directory.iterdir()), [self.directory/"old"])

    def test_public_selection_and_unapproved_policy_are_rejected(self):
        for key, raw in (("selection", c.runtime.supervisor.canonical_json(groups.doc("selection"))),
                         ("policy",self.data["policy"] + b" ")):
            review = copy.deepcopy(self.review)
            if key == "selection":
                review["inputs"][key] = c.raw_hash(raw)
            with self.assertRaises(ValueError):
                c.compose(review, dict(self.data, **{key:raw}), self.now)

    def test_source_pin_and_draft_are_reproducible(self):
        self.assertEqual(c.source_inputs()[-1], c.source_inputs()[-1])
        bundle = c.compose(self.review, self.data, self.now)
        data = c.private.encode_private(bundle)
        self.assertEqual(data, c.private.encode_private(c.compose(self.review,self.data,self.now)))
        self.assertEqual(c.installed._runtime_pin(bundle), bundle["review"]["owner_runtime_sha256"])
        self.assertEqual(bundle["review"]["policy_sha256"], c.raw_hash(self.data["policy"]))

    def test_cli_redacts_invalid_private_data(self):
        self.data["policy"] = b"private-sentinel"
        self.review["inputs"]["policy"] = c.raw_hash(self.data["policy"])
        result = subprocess.run([sys.executable,"-I","-B",str(SCRIPT),"--directory",str(self.directory),
                                 "--review-sha256",self.save()], capture_output=True, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), dict(status="rejected",admitted=False,activation_authorized=False))
