"""Synthetic host, real proposal and inventory graph. Never open a device."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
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


composer = load("composer", "scripts/compose-recovery-dispatch.py")


class OwnerPreview(unittest.TestCase):
    def test_legacy_policy_does_not_enable_or_block_requested_operation(self):
        receiver = composer.installed
        policy = json.loads((ROOT/"docs/recovery/gway-001.example.json").read_bytes())
        for raw in [json.dumps(dict(policy,enabled=v)).encode() for v in (False, True)] + [json.dumps(policy).encode()]:
            with patch.object(receiver, "_read", return_value=raw):
                original, parsed = receiver._archive_policy()
                self.assertEqual(original, raw)
                self.assertNotIn("enabled", parsed)
                self.assertEqual(parsed, policy)
        with patch.object(receiver, "_read", return_value=json.dumps(dict(policy, box_id="gway-004")).encode()):
            with self.assertRaises(ValueError):
                receiver._archive_policy()

    def test_requested_either_side_of_former_close(self):
        import datetime as dt
        r = composer.installed
        data = json.loads((ROOT/"docs/recovery/gway-001.example.json").read_bytes())
        self.assertNotIn("schedule", data)
        for hour, minute in ((11,59), (12,1), (23,59)):
            instant = dt.datetime(2026,12,27,hour,minute,tzinfo=dt.timezone.utc)
            with patch.object(r,"datetime", wraps=dt.datetime) as clock, \
                 patch.object(r,"_archive_inputs",return_value=({},b"{}",data,{},{})), \
                 patch.object(r,"_archive_components"), patch.object(r,"_archive_pins",return_value={}), \
                 patch.object(r.systemd,"verify_legacy_inactive",return_value=True), \
                 patch.object(r.os.path,"lexists",return_value=False):
                clock.now.return_value = instant
                token = r.archive_grant("a"*32)
                self.assertEqual(token["valid_until"], int(instant.timestamp())+14400)
                with patch.object(r.time,"time",return_value=token["valid_until"]), self.assertRaises(ValueError):
                    r._archive_execute(token)

    def test_archive_modules_match_installer_without_using_legacy_provider(self):
        r = composer.installed
        play = (ROOT/"packaging/ansible/install-recovery-runtime.yml").read_text()
        files = {}
        for name in ("media", "root"):
            raw = (ROOT/"owners/components"/(name+".py")).read_bytes()
            pin = hashlib.sha256(raw).hexdigest()
            self.assertIn(pin, play)
            files[ROOT/"scripts"/("archive-"+name+"-"+pin+".py")] = raw

        def read(path, *, uid, private):
            self.assertEqual((uid, private), (0, False))
            return files[path]

        with patch.object(r, "_read", side_effect=read):
            media, power = r._archive_components()
            self.assertTrue(callable(power))
            self.assertTrue(callable(media.__globals__["_require_clean"]))
            # Reproduce the systemd 252 final propagation setting at the
            # real custody boundary. Never call mount(2) or open a device.
            from unittest.mock import Mock
            scope = media.__globals__
            directory = self.root / "private-fixture"
            directory.mkdir()
            owner = Mock(opened={"8:17":(123,)}, isolated=True)
            for propagation in ("shared:7 master:3", "master:3"):
                mountinfo = "29 22 179:2 / / rw " + propagation + " - ext4 /dev/root rw"
                mount = Mock(side_effect=OSError(13, "sensitive-fixture"))
                with patch.dict(scope, _text=lambda path:mountinfo, _mount=mount):
                    try:
                        with scope["Custody"]._partition(owner, "8:17", "vfat", "ro", directory):
                            self.fail("fixture must not mount")
                    except (ValueError, OSError) as error:
                        reason = r.public_reason(error)
                        self.assertNotIn("private-fixture", reason)
                        self.assertNotIn("sensitive-fixture", reason)
                        if propagation.startswith("shared"):
                            self.assertRegex(reason, r"media-mount-propagation-line-\d+-invalid-value")
                            mount.assert_not_called()
                        else:
                            self.assertRegex(reason, r"media-partition-line-\d+-os-errno-13")
                            mount.assert_called_once()

            owner.isolated = False
            shared = "29 22 179:2 / / rw shared:7 - ext4 /dev/root rw"
            with patch.dict(scope, _text=lambda path:shared, _mount=mount), self.assertRaises(OSError):
                with scope["ArchiveCustody"]._partition(owner, "8:17", "vfat", "ro", directory):
                    self.fail("fixture must never mount")
            foreign = "50 29 8:17 / /already-mounted rw - vfat /dev/sdb1 rw"
            try:
                scope["_check_mounts"](scope["_mountinfo"](foreign), ("8:17",), {}, allow_shared=True)
            except ValueError as refusal:
                self.assertRegex(r.public_reason(refusal), r"media-check-mounts-line-")
            else:
                self.fail("foreign target mount must block the archive")
            for path, raw in files.items():
                with patch.dict(files, {path:raw + b"# drift"}), self.assertRaises(ValueError):
                    r._archive_components()

    def test_archive_admission_ignores_unrelated_activity(self):
        receiver = composer.installed
        jobs = (b"51 gway-box-owner-once.service start running\n"
                b"52 gway-remote-health.service start running\n")
        processes = b"python3\nrsync\nRunner.Worker\n"
        with patch.object(receiver.subprocess, "check_output", side_effect=[jobs, processes]) as commands, \
             patch.object(receiver.systemd, "verify_legacy_inactive", return_value=True), \
             patch.object(receiver, "_archive_inputs", return_value=({}, b"{}", {}, {}, {})), \
             patch.object(receiver, "_archive_components"), \
             patch.object(receiver, "_archive_window", return_value=({}, 4102444800)), \
             patch.object(receiver, "_archive_pins", return_value={}), \
             patch.object(receiver.os.path, "lexists", return_value=False):
            self.assertEqual(receiver.archive_grant("a"*32)["request_id"], "a"*32)
        commands.assert_not_called()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path.home())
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

    def test_real_001_graph_without_private_dispatch(self):
        self.grant.unlink()
        before = self.snapshot()
        result = composer.profile_preview(self.root)
        self.assertEqual(result["operation"], "init")
        self.assertEqual(len(result["groups"]), 9)
        self.assertEqual(len(result["resources"]), 23)
        self.assertEqual(result["resources"]["boot-root"]["local"], "pending")
        self.assertEqual(result["resources"]["kindle-state"],
                         {"local":"undeclared", "basis":"unresolved"})
        self.assertFalse(result["paired_archive_selectors"])
        self.assertFalse(result["dispatch_created"] or result["admitted"])
        self.assertEqual(result["additional_local_resources"], 1)
        self.assertEqual(before, self.snapshot())
        for secret in ("app-data", "private-marker", self.identity, "sha256", "/home/"):
            self.assertNotIn(secret, json.dumps(result))

    def test_private_amendment_never_confers_authority(self):
        base = json.loads((ROOT/"docs/recovery/gway-001.selection.json").read_text())
        handoff = dict(schema_version=1, box_id="gway-001", owner="kindle-postbox",
                       repository="example/private", revision="d"*40,
                       base_selection_sha256=composer.private.selection.canonical_digest(base),
                       changes=[dict(resource="kindle-state", reason="Private synthetic owner proposal",
                                     kindle_disposition="archive-only-v1",
                                     selectors=[dict(id="state", kind="directory", path="/lab/private-state")])])
        before = self.snapshot()
        result = composer.profile_preview(self.root, [handoff])
        self.assertEqual(result["proposed_amendments"], 1)
        self.assertFalse(result["paired_archive_selectors"] or result["handoffs_authenticated"])
        self.assertNotIn("private", json.dumps(result))
        with self.assertRaises(ValueError):
            composer.profile_preview(self.root, [dict(handoff, owner="other")])
        self.assertEqual(before, self.snapshot())

    def test_preview_cli_is_read_only_and_respects_existing_decisions(self):
        result, target, prior, data = fleet.proposal(self.root, SimpleNamespace(
            operation="init", from_dispatch=None, include=[], exclude=["app-data"],
            regenerable=[], pending=[]))
        fleet.apply_proposal(result,target,prior,data)
        before = self.snapshot()
        out = io.StringIO()
        with patch.object(composer, "Path", side_effect=lambda p: self.root if p=="/" else Path(p)), \
                contextlib.redirect_stdout(out):
            self.assertEqual(composer.main(["--profile-preview"]), 0)
        self.assertEqual(json.loads(out.getvalue())["operation"], "update")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(composer.main(["--profile-preview", "--write-draft"]), 2)
        self.assertEqual(before, self.snapshot())

    def owner_inputs(self):
        self.grant.unlink()
        self.directory.chmod(0o700)
        policy = self.directory / "recovery-policy.json"
        policy.write_bytes((ROOT / "docs/recovery/gway-001.example.json").read_bytes())
        policy.chmod(0o600)
        owners = self.root / "opt/gway-box/owners"
        (owners / "components").mkdir(parents=True)
        (owners / "recovery-provider.py").write_bytes((ROOT / "owners/recovery-provider.py").read_bytes())
        (owners / "components/site.py").write_text("raise AssertionError('private-site-never-imported')")
        return self.directory / "owner-proposal.json"

    def test_staged_proposal_never_activates_and_is_idempotent(self):
        target = self.owner_inputs()
        before = self.snapshot()
        result = composer.stage_owner_review(self.root)
        self.assertEqual(result["status"], "private-proposal-created")
        self.assertNotIn("sha256", json.dumps(result))
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        data = json.loads(target.read_bytes())
        self.assertFalse(data["admitted"] or data["media_authorized"])
        self.assertEqual(len(data["selection_candidate"]["bindings"]), 23)
        self.assertTrue(all(not row["selectors"] for row in data["selection_candidate"]["bindings"]))
        self.assertEqual(data["node_profile_candidate"]["resources"]["boot-root"]["choice"], "pending")
        after = self.snapshot()
        self.assertEqual(set(after) - set(before), {target})
        self.assertFalse(self.profile.exists() or self.grant.exists())
        self.assertEqual(composer.stage_owner_review(self.root)["status"], "unchanged")
        self.assertEqual(self.snapshot(), after)
        (self.root / "opt/gway-box/owners/components/site.py").write_text("updated")
        drift = composer.stage_owner_review(self.root)
        self.assertEqual(drift["status"], "owner-review-drift")
        self.assertNotIn("coverage", drift)
        self.assertEqual(self.snapshot()[target], after[target])

    def test_normal_install_preserves_prior_review_and_disabled_state(self):
        target = self.owner_inputs()
        for relative in ("opt/gway-box-owner/disabled",
                         "var/lib/gway-box-owner-review/owner-proposal.json",
                         "etc/gway-box/owner-once-review.json"):
            with self.subTest(relative=relative):
                marker = self.root / relative
                marker.parent.mkdir(parents=True, exist_ok=True)
                marker.write_bytes(b"private")
                before = self.snapshot()
                with patch.object(composer, "owner_material", side_effect=AssertionError):
                    result = composer.stage_owner_review(self.root)
                self.assertEqual(result["status"], "existing-configuration-preserved")
                self.assertFalse(target.exists())
                self.assertEqual(self.snapshot(), before)
                marker.unlink()

    def test_existing_or_unsafe_inputs_never_replaced(self):
        self.assertEqual(composer.stage_owner_review(self.root)["status"], "existing-configuration-preserved")
        target = self.owner_inputs()
        policy = self.directory / "recovery-policy.json"
        target.symlink_to(policy)
        before = self.snapshot()
        with self.assertRaises(ValueError):
            composer.stage_owner_review(self.root)
        self.assertEqual(self.snapshot(), before)
        target.unlink()
        policy.chmod(0o644)
        with self.assertRaises(ValueError):
            composer.stage_owner_review(self.root)
        self.assertFalse(target.exists())

    def test_isolated_install_cli_reaches_real_staging_only_in_fixture(self):
        target = self.owner_inputs()
        # Exercise the production flags in a fresh interpreter. Redirect only the
        # fixed root argument, before simulating the installer identity.
        driver = """
import importlib.util, json, pathlib, sys
from unittest.mock import patch
spec = importlib.util.spec_from_file_location("draft", sys.argv[1])
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
root = pathlib.Path(sys.argv[2])
stage = module.stage_owner_review
def isolated(requested):
    assert requested == pathlib.Path("/") and root != requested
    return stage(root)
with patch.object(module, "stage_owner_review", isolated), patch("socket.gethostname", return_value="gway-001"), patch("os.getresuid", return_value=(0, 0, 0)):
    raise SystemExit(module.main(sys.argv[3:]))
"""
        for expected in ("private-proposal-created", "unchanged"):
            result = subprocess.run([sys.executable, "-IB", "-c", driver,
                                     composer.__file__, str(self.root), "--stage-owner-review"],
                                    text=True, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            receipt = json.loads(result.stdout)
            coverage = receipt.pop("coverage")
            self.assertEqual(coverage["unresolved"], sorted(composer.installed.PILOT_RESOURCES))
            self.assertFalse(coverage["candidate_selectors"] or coverage["kindle_pair_candidate"])
            self.assertFalse(coverage["authenticated"] or coverage["admitted"])
            self.assertEqual(coverage["additional_count"], 1)
            for value in ("sha256", "app-data", str(self.root), self.identity, "private-site"):
                self.assertNotIn(value, result.stdout)
            self.assertEqual(receipt, dict(
                status=expected, admitted=False, activation_authorized=False, dispatch_created=False))
            self.assertTrue(target.is_file())
            self.assertFalse(self.grant.exists() or self.profile.exists())

    def test_live_candidates_are_not_approved_or_derived_from_history(self):
        import sqlite3
        target = self.owner_inputs()
        inventory = json.loads((ROOT/"docs/recovery/gway-001.resources.json").read_bytes())
        locations = {r["id"]: self.root / r["scope"].split(";")[0].lstrip("/")
                     for r in inventory["resources"]}
        db = locations["arthexis-app"]
        db.parent.mkdir(parents=True)
        (db.parent/"media").mkdir()
        tree = locations["worktrees"] / "kindle-postbox"
        for name in (".git", "state", "devices"):
            (tree/name).mkdir(parents=True)
        (tree/".git/HEAD").write_text("ref: refs/heads/main\n")
        client = self.root/"usr/lib/postgresql/16/bin/psql"
        client.parent.mkdir(parents=True)
        client.write_bytes(b"client")
        with contextlib.closing(sqlite3.connect(db)) as conn:
            conn.execute("pragma journal_mode=wal")
            conn.execute("create table t(id integer)")
            conn.commit()
            self.assertTrue(Path(str(db)+"-wal").exists())
            first = composer.stage_owner_review(self.root)
            plan = first["coverage"]["local_plan"]
            self.assertEqual(plan["candidates"]["arthexis-app"], "native-sqlite")
            self.assertEqual(plan["candidates"]["arthexis-state"], "historical-media")
            self.assertEqual(plan["candidates"]["kindle-state"], "archive-only")
            self.assertIn("postgres", plan["omitted"])
            self.assertEqual(sum(plan["counts"].values()), 23)
            self.assertFalse(first["admitted"] or first["dispatch_created"])
            self.assertNotIn(str(db), json.dumps(plan))
            self.assertNotIn("inode", json.dumps(plan))
            self.assertEqual(first["coverage"]["candidate_selectors"], [])
            import time
            original = target.read_bytes()
            private = composer.reconcile_local(self.root, json.loads(original))
            self.assertEqual(private["native_sqlite"], ("/" + str(db.relative_to(self.root)),))
            self.assertFalse(private["dispatch_created"] or private["admitted"])
            self.assertIn("boot-root", private["pending"])
            restored = self.root / "snapshot.sqlite"
            composer.runtime.assembly.base_capture._sqlite(
                self.root / private["native_sqlite"][0].lstrip("/"), restored,
                lambda: True, time.monotonic() + 20)
            with contextlib.closing(sqlite3.connect(restored)) as check:
                self.assertEqual(check.execute("select count(*) from t").fetchone(), (0,))
                self.assertEqual(check.execute("pragma integrity_check").fetchone(), ("ok",))
            self.assertTrue(Path(str(db)+"-wal").exists())
            (tree/"devices").rmdir()
            (tree/"devices").symlink_to(tree/"state")
            (self.root/"var/lib/postgresql").mkdir(parents=True)
            (client.parent/"postgres").write_bytes(b"server")
            draft = json.loads(original)
            draft["node_profile_candidate"]["resources"]["arthexis-app"] = {"choice":"exclude"}
            draft["selection_candidate"]["bindings"][0]["selectors"] = [{"path":"/private/hint"}]
            updated = composer.public_plan(self.root, draft)
            self.assertIn("kindle-state", updated["pending"])
            self.assertIn("postgres", updated["pending"])
            self.assertEqual(updated["omitted"]["arthexis-app"], "retained-exclude")
            self.assertNotIn("/private/hint", json.dumps(updated))
            self.assertEqual(original, target.read_bytes())
            self.assertEqual(conn.execute("pragma integrity_check").fetchone(), ("ok",))
            self.assertFalse(self.grant.exists())

    def test_system_directories_and_residual_configuration(self):
        self.owner_inputs()
        client = self.root/"usr/lib/postgresql/16/bin/psql"
        client.parent.mkdir(parents=True)
        client.write_bytes(b"client")
        config = self.root/"etc/postgresql/16/main/conf.d/unused.conf"
        config.parent.mkdir(parents=True)
        config.write_bytes(b"# residual")
        objects = self.root/"var/lib/gway-desktop-artifacts/objects"
        objects.mkdir(parents=True)
        (objects/"opaque").write_bytes(b"keep")
        for name in ("var/lib/gway-mcp-deploy", "etc/gway-mcp-providers",
                     ".local/share/gway-agent-ops", ".config/gway-agent-ops",
                     "etc/gway-agent-ops", "etc/gway-ap-kiosk",
                     ".local/share/gway-rfid", ".config/gway-rfid",
                     ".local/share/gway-lcd-sound", ".config/gway-lcd-sound"):
            path = self.root/"home/arthe"/name if name.startswith(".") else self.root/name
            path.mkdir(parents=True)
        draft = composer.owner_material(self.root)
        before = self.snapshot()
        plan = composer.public_plan(self.root, draft)
        for key in ("agent-state", "desktop-blobs", "remote-receipts", "peripheral-config"):
            self.assertEqual(plan["candidates"][key], "retain-in-system-base")
        self.assertIn("postgres", plan["omitted"])
        self.assertEqual(self.snapshot(), before)
        (config.parent.parent/"postgresql.conf").touch()
        self.assertIn("postgres", composer.public_plan(self.root, draft)["pending"])
        objects.rename(objects.with_name("old"))
        objects.symlink_to(objects.with_name("old"))
        self.assertIn("desktop-blobs", composer.public_plan(self.root, draft)["pending"])

    def test_dynamic_user_alias_is_not_followed_as_a_generic_path(self):
        import sqlite3
        self.owner_inputs()
        draft = composer.owner_material(self.root)
        alias = self.root/"var/lib/gway-fault-retention"
        store = alias.parent/"private"/alias.name
        store.mkdir(parents=True)
        (alias.parent/"private").chmod(0o700)
        (self.root/"proc/42").mkdir(parents=True)
        alias.symlink_to("private/" + alias.name)
        db = store/"faults.sqlite3"
        with contextlib.closing(sqlite3.connect(db)) as conn:
            conn.execute("create table test(i integer)")
        db.chmod(0o600)
        store.chmod(0o700)
        state = dict(MainPID="42", ActiveState="active", StateDirectory=alias.name, DynamicUser="yes")
        with patch.object(composer, "unit_observation", return_value=state):
            plan = composer.reconcile_local(self.root, draft)
            row = plan["candidates"]["remote-fault-history"]
            self.assertEqual([s["kind"] for s in row["sources"]], ["sqlite", "preserve-link"])
            self.assertEqual(plan["native_sqlite"], ("/var/lib/private/gway-fault-retention/faults.sqlite3",))
            state["DynamicUser"] = "no"
            self.assertIn("remote-fault-history", composer.public_plan(self.root, draft)["pending"])
            state["DynamicUser"] = "yes"
            alias.unlink()
            alias.symlink_to("../other")
            self.assertIn("remote-fault-history", composer.public_plan(self.root, draft)["pending"])

    def test_reports_literal_scope_and_no_remote_cursor_inference(self):
        with patch.object(composer, "unit_observation", return_value={
                "ExecStart": "forward --state /var/lib/ocpp-reports/forward.sqlite ;"}):
            self.assertEqual(composer.reports_state(), "/var/lib/ocpp-reports/forward.sqlite")
        for command in ("--state /tmp/x.sqlite", "--state $PRIVATE", "--state /var/lib/ocpp-reports/a.sqlite --state /other"):
            with patch.object(composer, "unit_observation", return_value={"ExecStart": command}):
                with self.assertRaises(ValueError):
                    composer.reports_state()

    def test_optional_cursor_absence_is_not_a_first_ack_or_a_grant(self):
        path = "/var/lib/ocpp-reports/forward.sqlite"
        directory = self.root / "var/lib/ocpp-reports"
        directory.mkdir(parents=True)
        (directory/"warehouse.sqlite").write_bytes(b"preserve")
        def names(relative):
            return [p.name for p in (self.root/relative).iterdir()]
        def idle():
            return True
        before = self.snapshot()
        self.assertTrue(composer.optional_sqlite_absent(names, path, idle=idle))
        self.assertEqual(before, self.snapshot())
        for extra in ("", "-wal", "-shm", "-journal", ".old"):
            side = directory/("forward.sqlite" + extra)
            side.touch()
            self.assertFalse(composer.optional_sqlite_absent(names, path, idle=idle))
            side.unlink()
        guards = iter((True, False))
        self.assertFalse(composer.optional_sqlite_absent(names, path, idle=lambda: next(guards)))
        changes = iter(([], ["forward.sqlite"]))
        self.assertFalse(composer.optional_sqlite_absent(lambda _: next(changes), path, idle=idle))
        with self.assertRaises(FileNotFoundError):
            composer.optional_sqlite_absent(names, "/missing/state.sqlite", idle=idle)

    def test_disabled_forwarder_requires_same_path_and_no_timer(self):
        path = "/var/lib/ocpp-reports/forward.sqlite"
        service = dict(LoadState="loaded", ActiveState="inactive",
                       UnitFileState="disabled", MainPID="0")
        timer = dict(LoadState="not-found", ActiveState="inactive")
        def show(unit, fields):
            if fields == ("ExecStart",):
                return dict(ExecStart="forward --state " + path)
            return timer if unit.endswith(".timer") else service
        with patch.object(composer, "unit_observation", side_effect=show):
            self.assertTrue(composer.forwarder_idle(path))
            def missing(*args):
                raise FileNotFoundError()
            omitted, pending, exceptions = {}, {}, {}
            self.assertIsNone(composer.cursor_disposition(
                path, lambda _: ["warehouse.sqlite"], missing, omitted, pending, exceptions))
            self.assertEqual(omitted, {"reports-cursors":"disabled-forwarder-no-local-state"})
            self.assertFalse(pending)
            self.assertEqual(exceptions, {"reports-cursors":"continuity-unknown-review-before-forwarding"})
            self.assertEqual(composer.cursor_disposition(
                path, lambda _: [], lambda *_: "real", {}, {}, {}), ("paired-cursor-review", ["real"]))
            self.assertFalse(composer.forwarder_idle(path+".other"))
            timer["LoadState"] = "loaded"
            self.assertFalse(composer.forwarder_idle(path))
            timer["LoadState"] = "not-found"
            service["ActiveState"] = "active"
            self.assertFalse(composer.forwarder_idle(path))

    def test_warehouse_restore_and_closed_receipt_preserve_forwarding_limit(self):
        import sqlite3
        import time
        runtime = composer.runtime
        card = runtime.card
        source = self.root/"warehouse.sqlite"
        cursor = self.root/"forward.sqlite"
        restored = self.root/"restored.sqlite"
        with contextlib.closing(sqlite3.connect(source)) as db:
            db.execute("pragma journal_mode=wal")
            db.execute("create table sources(source_id text, cursor integer)")
            db.execute("insert into sources values ('fixture', 17)")
            db.commit()
            runtime.assembly.base_capture._sqlite(source, restored, lambda: True, time.monotonic()+20)
        with contextlib.closing(sqlite3.connect(restored.as_uri()+"?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("select cursor from sources").fetchall(), [(17,)])
            self.assertEqual(db.execute("select name from sqlite_master where name='forward_cursors'").fetchall(), [])
        limits = card.recovery_limits({"bindings":[{"id":"reports-warehouse"}]})
        expected = {"restore_exceptions":{"reports-cursors":"continuity-unknown-review-before-forwarding"}}
        self.assertEqual(limits, expected)
        self.assertEqual(card.recovery_limits({"bindings":[]}), {})
        request = "a"*32
        attempt = self.root/("attempt-"+request)
        attempt.mkdir(mode=0o700)
        outcome = dict(schema_version=2, request_id=request, restore_verified=False, **limits)
        prepared = "closed-"+runtime.digest(outcome)+".json"
        runtime.supervisor.write_receipt(attempt, prepared, outcome)
        result = runtime.publish_closed(attempt, outcome)
        self.assertEqual(card.read_limits(result), expected)
        saved = json.loads(card._boot_file(attempt, "copy-status.json"))
        self.assertEqual(card.read_limits(saved), expected)
        self.assertEqual(runtime.publish_closed(attempt, outcome), result)
        with self.assertRaises(card.Deferred):
            card.read_limits({"restore_exceptions":{"reports-cursors":"cleared"}})
        self.assertFalse(cursor.exists())
        self.assertFalse((self.root/"etc/systemd/system").exists())

    def test_exact_previous_runtime_only_preserves_review(self):
        target = self.owner_inputs()
        draft = composer.owner_material(self.root)
        upgrade = composer.prior_review(draft, on_demand_upgrade=True)
        self.assertNotEqual(upgrade["source_sha256"], draft["source_sha256"])
        target.write_bytes(composer.private.encode_private(upgrade))
        target.chmod(0o600)
        before = self.snapshot()
        self.assertEqual(composer.stage_owner_review(self.root)["status"], "unchanged")
        self.assertEqual(before, self.snapshot())
        old = composer.prior_review(draft)
        self.assertNotEqual(old["source_sha256"], draft["source_sha256"])
        target.write_bytes(composer.private.encode_private(old))
        target.chmod(0o600)
        before = self.snapshot()
        preview = composer.stage_owner_review(self.root)
        self.assertEqual(preview["status"], "unchanged")
        self.assertTrue(preview["coverage"]["system_preview_only"])
        self.assertNotIn("dispatch_proposal", preview["coverage"])
        self.assertEqual(before, self.snapshot())
        old["policy_sha256"] = "a"*64
        target.write_bytes(composer.private.encode_private(old))
        self.assertEqual(composer.stage_owner_review(self.root)["status"], "owner-review-drift")

    def test_owner_adapter_upgrade_reinstall_and_rollback(self):
        box = composer.installed
        adapter = (ROOT/"owners/components/group-adapters.py").read_bytes()
        sha = hashlib.sha256(adapter).hexdigest()
        self.assertEqual(sha, box.ADAPTER_SHA256)
        self.assertIn(sha, (ROOT/"packaging/ansible/install-recovery-runtime.yml").read_text())
        old = b"previous reviewed fixture"
        prev = hashlib.sha256(old).hexdigest()
        folder = self.root/"owners/components"
        folder.mkdir(parents=True)
        original = folder/"group-adapters.py"
        original.write_bytes(old)
        new = self.root/box.ADAPTER_FILE.name
        with patch.object(box, "COMPONENTS", folder), patch.object(box, "ADAPTER_FILE", new), \
             patch.object(box, "_component_pins", side_effect=lambda pin: {"group-adapters": pin}), \
             patch.object(box, "_read", side_effect=lambda path, **kw: path.read_bytes()):
            self.assertEqual(box._component_bytes(prev)["group-adapters"], old)
            with self.assertRaises(FileNotFoundError):
                box._component_bytes(sha)
            new.write_bytes(adapter)
            for pin, expected in ((sha, adapter), (sha, adapter), (prev, old)):
                self.assertEqual(box._component_bytes(pin)["group-adapters"], expected)
            new.write_bytes(old)
            with self.assertRaises(box.Deferred):
                box._component_bytes(sha)
            self.assertEqual(original.read_bytes(), old)

    def test_system_mounts_match_only_exact_devices(self):
        import os
        mounts = ("22 1 179:2 / / rw - ext4 /dev/mmcblk0p2 rw\n"
                  "23 22 179:1 / /boot/firmware rw - vfat /dev/mmcblk0p1 rw\n")
        table = "PARTUUID=abcd-02 / ext4 defaults 0 1\nUUID=CAFE-1234 /boot/firmware vfat defaults 0 2\n"
        devices = {"/dev/disk/by-partuuid/abcd-02": os.makedev(179,2),
                   "/dev/disk/by-uuid/CAFE-1234": os.makedev(179,1)}
        self.assertEqual(composer.boot_devices(mounts, table, devices.get)["/"], os.makedev(179,2))
        for bad in (mounts+mounts, mounts.replace("179:1", "8:1"), mounts.replace("vfat","ext4"),
                    mounts.replace("/ /boot/", "/bind /boot/")):
            with self.assertRaises(ValueError):
                composer.boot_devices(bad, table, devices.get)
        with self.assertRaises(ValueError):
            composer.boot_devices(mounts, table.replace("abcd-02","abcd-01"), devices.get)

    def test_boot_snapshot_keeps_base_rewrites_out_of_overlays(self):
        fw = self.root/"boot/firmware"
        fw.mkdir(parents=True)
        for name in ("cmdline.txt", "config.txt", "kernel8.img", "device.dtb"):
            (fw/name).write_bytes(b"fixture")
        (self.root/"etc/fstab").write_bytes(b"fixture")
        (self.root/"etc/debian_version").write_bytes(b"fixture")
        device = self.root.stat().st_dev
        # Only the mount lookup is simulated. boot_devices separately
        # rejects same-device volumes, wrong identities and duplicate mounts.
        with patch.object(composer, "live_mounts", return_value={"/":device, "/boot/firmware":device}):
            method, files = composer.system_sources(self.root, "boot-root")
            self.assertEqual(method, "system-snapshot")
            self.assertEqual({s["path"] for s in files},
                             {"/etc/debian_version", "/boot/firmware/device.dtb"})
            (fw/"alias.dtb").symlink_to(fw/"device.dtb")
            with self.assertRaises(ValueError):
                composer.system_sources(self.root, "boot-root")

    def test_identity_metadata_only_no_external_links(self):
        etc = self.root/"etc"
        (etc/"hosts").write_text("fixture")
        for path in ("ssh/host_key", "ssl/private/test.key", "NetworkManager/system-connections/test"):
            item = etc/path
            item.parent.mkdir(parents=True)
            item.write_text("synthetic")
            item.chmod(0o600)
        with patch.object(Path, "read_bytes", side_effect=AssertionError), \
                patch.object(Path, "read_text", side_effect=AssertionError):
            method, sources = composer.system_sources(self.root, "node-identity")
        self.assertEqual(method, "system-snapshot")
        self.assertEqual(len(sources), 6)
        self.assertNotIn("synthetic", json.dumps(sources))
        (etc/"ssh/alias").symlink_to(etc/"hostname")
        (etc/"NetworkManager/system-connections/name with spaces").write_bytes(b"fixture")
        self.assertEqual(composer.system_sources(self.root, "node-identity")[1], sources)
        self.assertEqual(sum(x["kind"] == "directory" for x in sources), 3)
        (etc/"wireguard").symlink_to(etc/"ssh")
        with self.assertRaises(ValueError):
            composer.system_sources(self.root, "node-identity")

    def test_first_install_uses_group_contracts_without_previous_dispatch(self):
        encode = composer.runtime.supervisor.canonical_json
        digest = composer.digest
        group = dict(id="reports-replay", members=["reports-warehouse"])
        expected = {"sha256":"a"*64}
        record = {"binding":"b"*64}
        row = dict(group=group["id"], selection=digest({}), valid_from=1, valid_until=100,
                   resources={"reports-warehouse":record}, services={"reports.service":expected})
        bundle = dict(inventory=dict(groups=[group]), selection={}, review={"selection_sha256":digest({})},
                      approval=dict(groups=[dict(id=group["id"], owner_restore_evidence_sha256=digest(row))],
                          resources=[dict(id="reports-warehouse", binding_sha256=record["binding"],
                                          owner_evidence_sha256=digest(record))]))
        def services():
            return composer.initial_services(bundle, {group["id"]:encode(row)}, 50)
        self.assertEqual(services(), {digest([group["id"], "reports.service", expected]):"a"*64})
        for change in (dict(revoked=True), dict(valid_until=50), dict(selection="d"*64),
                       dict(resources={"reports-warehouse":{"binding":"e"*64}})):
            with patch.dict(row, change):
                bundle["approval"]["groups"][0]["owner_restore_evidence_sha256"] = digest(row)
                with self.assertRaises(ValueError):
                    services()

    def test_first_install_missing_inputs_cannot_mint_approvals(self):
        self.owner_inputs()
        before = self.snapshot()
        result = composer.initial_distribution(self.root, {}, lambda: False, None)
        self.assertEqual(result["status"], "private-inputs-incomplete")
        self.assertIn("review", result["missing"])
        self.assertIn("reports-replay", result["missing"])
        self.assertFalse(result["dispatch_created"] or result["admitted"])
        self.assertEqual(before, self.snapshot())

    def test_static_owner_install_has_no_activation(self):
        unit = (ROOT/"packaging/systemd/gway-box-owner-once.service").read_bytes()
        play = (ROOT/"packaging/ansible/install-owner-review-001.yml").read_text()
        self.assertIn(hashlib.sha256(unit).hexdigest(), play)
        self.assertNotIn(b"PrivateMounts=", unit)
        self.assertNotIn(b"MountFlags=", unit)
        isolated = unit.replace(b"UMask=0077\n", b"UMask=0077\nPrivateMounts=yes\n")
        self.assertIn(hashlib.sha256(isolated).hexdigest(), play)
        slave = isolated.replace(b"PrivateMounts=yes\n", b"PrivateMounts=yes\nMountFlags=slave\n")
        self.assertIn(hashlib.sha256(slave).hexdigest(), play)
        self.assertIn("box_unit.results[1].stat.checksum in [isolated_sha, slave_sha]", play)
        self.assertIn("'PrivateMounts=no'", play)
        self.assertIn("BOX_OWNER_UNIT static-inactive", play)
        self.assertIn("force: false", play)
        self.assertNotIn("[Install]", unit.decode())
        for token in ("state: started", "state: restarted", "enabled: true", "ansible.builtin.shell"):
            self.assertNotIn(token, play)

    def exercise_archive_copy(self, proposal):
        import copy
        import sqlite3
        import time
        configured = "/repos/kindle-postbox/profile-runtime"
        legacy = sorted(item["path"] for row in proposal["template"]["selection"]["bindings"]
                        if row["id"] in ("codex-primary", "codex-agent") for item in row["selectors"])
        settings = dict(exclusions=[], mutable_files=[], runtime_ipc=[], swap=[],
                        codex_homes=[configured, *legacy],
                        codex_preserve=[configured+"/worktrees", configured+"/CONTEXT.md",
                                        *(home+"/worktrees" for home in legacy)],
                        max_bytes=32*1024**2, max_inodes=2000, retries=2)
        spec = composer.archive_base_spec(proposal, **settings)
        self.assertEqual(len(spec["native_sqlite"]), 2)
        for excluded in ("/db", "/repos/kindle-postbox", "/var/lib/private"):
            with self.assertRaises(ValueError):
                composer.archive_base_spec(proposal, **dict(settings, exclusions=[excluded]))
        corrupt = copy.deepcopy(proposal)
        corrupt["template"]["plan"]["source_layout"][0]["destination"] = "etc/shadow"
        corrupt["plan_sha256"] = composer.digest(corrupt["template"]["plan"])
        with self.assertRaises(ValueError):
            composer.archive_base_spec(corrupt, **settings)
        if not Path("/usr/bin/rsync").is_file():
            return
        source, boot, dest = self.root/"fixture", self.root/"firmware", self.root/"assembly"
        for path in (source/"etc", boot, dest/"root", dest/"firmware"):
            path.mkdir(parents=True)
        operational = source / configured.lstrip("/")
        operational.mkdir(parents=True)
        (operational.parent/"local-change.md").write_bytes(b"unpublished project change")
        broken = operational/"arbitrary-db-name"
        with broken.open("wb") as handle:
            handle.write(b"SQLite format 3\x00")
            handle.truncate(64*1024**2)
        for suffix in ("-wal", "-shm", "-journal"):
            (operational/(broken.name+suffix)).write_bytes(b"excluded family")
        (operational/"auth.json").write_bytes(b"fixture runtime credentials")
        (operational/"sessions").mkdir()
        (operational/"sessions/thread.md").write_bytes(b"not durable")
        (operational/"worktrees/project").mkdir(parents=True)
        (operational/"worktrees/project/unsaved.txt").write_bytes(b"work in progress")
        (operational/"CONTEXT.md").write_bytes(b"persistent context")
        (source/"etc/fstab").write_text("PARTUUID=r / ext4 defaults 0 1\nPARTUUID=b /boot/firmware vfat defaults 0 2\n")
        dpkg = source/"var/lib/dpkg"
        (dpkg/"info").mkdir(parents=True)
        (dpkg/"status").write_text("Package: fixture\nStatus: install ok installed\n")
        (dpkg/"info/fixture.list").write_text("/etc/fstab\n")
        (boot/"cmdline.txt").write_text("root=PARTUUID=r rootwait\n")
        (boot/"config.txt").write_text("cmdline=alternate.txt\n")
        with self.assertRaises(composer.runtime.assembly.base_capture.Deferred) as failure:
            composer.runtime.assembly.base_capture.archive_command(boot/"cmdline.txt")
        self.assertIn("ambiguous archive boot command", str(failure.exception))
        (source/"etc/gway-box").mkdir(exist_ok=True)
        (source/"etc/gway-box/recovery-run-authority.json").write_text("fixture")
        (boot/"config.txt").write_text("arm_64bit=1\n")
        (boot/"kernel8.img").write_bytes(b"fixture")
        (source/"etc/systemd/system").mkdir(parents=True)
        for name in ("gway-box-backup.timer", "gway-001-recovery-backup.timer", "external.timer"):
            (source/"etc/systemd/system"/name).write_bytes(b"fixture")
        init = source/"usr/lib/systemd/systemd"
        init.parent.mkdir(parents=True)
        init.write_bytes(bytes.fromhex("7f454c460201"+"00"*12+"b700"))
        init.chmod(0o755)
        from socket import AF_UNIX, SOCK_STREAM, socket
        temporary = source/"tmp"
        temporary.mkdir()
        temporary.chmod(0o1777)
        (temporary/"regular").write_bytes(b"temporary")
        (temporary/"link").symlink_to("regular")
        persistent = source/"var/tmp"
        persistent.mkdir(parents=True)
        (persistent/"retained").write_bytes(b"persistent")
        with contextlib.ExitStack() as stack:
            for number in range(5):
                endpoint = stack.enter_context(socket(AF_UNIX, SOCK_STREAM))
                # Use an fd-relative path to fit the Linux Unix socket limit.
                tmp_fd = os.open(temporary, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    endpoint.bind(f"/proc/self/fd/{tmp_fd}/socket-{number}")
                finally:
                    os.close(tmp_fd)
            for number in range(2):
                os.mkfifo(temporary/f"fifo-{number}")
            for row in proposal["template"]["selection"]["bindings"]:
                for item in row["selectors"]:
                    path = source/item["path"][1:]
                    if row["id"] == "boot-root":
                        path = boot/path.name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if item["kind"] == "sqlite":
                        db = stack.enter_context(contextlib.closing(sqlite3.connect(path)))
                        db.execute("PRAGMA journal_mode=WAL")
                        db.execute("CREATE TABLE data(n)")
                        db.execute("INSERT INTO data VALUES(37)")
                        db.commit()
                    elif item["kind"] == "preserve-link":
                        path.symlink_to("private/gway-fault-retention")
                    elif item["kind"] == "directory":
                        path.mkdir(exist_ok=True)
                        (path/"file").write_bytes(b"archive")
                    else:
                        path.write_bytes(b"fixture")
            for home in legacy:
                worktree = source/home.lstrip("/")/"worktrees/project"
                worktree.mkdir(parents=True)
                (worktree/"unpublished.txt").write_bytes(b"legacy worktree change")
            absolute_alias = source/"home/worker/.local/bin/codex"
            absolute_alias.parent.mkdir(parents=True)
            alias_target = legacy[0]+"/packages/standalone/current/bin/codex"
            absolute_alias.symlink_to(alias_target)
            alias_payload = source/alias_target.lstrip("/")
            alias_payload.parent.mkdir(parents=True)
            alias_payload.write_bytes(b"regenerable executable")
            relative_alias = operational.parent/"codex-context-reference"
            relative_alias.symlink_to("profile-runtime/sessions/thread.md")
            blocked_alias = operational.parent/"blocked-reference"
            blocked_alias.symlink_to("/var/cache/reviewed-exclusion/item")
            from unittest.mock import Mock
            enrollment = dict(schema_version=1, box_id="gway-001", model="fixture", reader_serial="test",
                size_bytes=104857600, partitions=[
                    dict(number=1,size_bytes=10485760,partuuid="abcdef00-01",uuid="abcd-0011",fstype="vfat"),
                    dict(number=2,size_bytes=83886080,partuuid="abcdef00-02",
                         uuid="abcdef00-aaaa-bbbb-cccc-000000000001",fstype="ext4")])
            card = composer.runtime.card
            owner = SimpleNamespace(live=True, streaming=True, disposable=True, enrollment=enrollment,
                 binding={"enrollment_sha256": card.media.digest(enrollment)}, bundle={"plan":{"base_capture":spec}},
                 paths={"root":dest/"root","firmware":dest/"firmware"})
            mounted = Mock(custodian=owner, live=True, started=True, target_root=dest/"root",
                           target_firmware=dest/"firmware")
            flags = dict.fromkeys(("owner_media_scope_held","isolated_mount_namespace_held",
                    "all_namespace_mounts_holders_swap_clear","disposable_target_authorized",
                    "target_health_verified","board_power_health_clear"),True)
            mounted.recheck.return_value = flags
            mounted.copy_boundary.return_value = True
            def copy_archive(target=enrollment, prepare=None):
                return composer.write_admitted_archive(proposal, approved_digest=composer.digest(proposal),
                    mounted=mounted, source_root=source, source_firmware=boot, exclusions=[], settings={k:v for k,v in settings.items() if k != "exclusions"},
                    enrollment=target, source_identity=dict(root_uuid="old-r", boot_uuid="old-b",
                    root_partuuid="r",boot_partuuid="b"),guard=lambda:True, deadline=time.monotonic()+60, prepare=prepare)
            with self.assertRaises(ValueError):
                copy_archive(dict(enrollment, reader_serial="other"))
            flags.update(all_namespace_mounts_holders_swap_clear=False, isolated_mount_namespace_held=False)
            with patch.dict(flags, target_health_verified=False), self.assertRaises(ValueError):
                copy_archive()
            mounted.require_capacity.side_effect = ValueError("full")
            with self.assertRaises(ValueError):
                copy_archive()
            mounted.require_capacity.side_effect = None
            self.assertFalse(list((dest/"root").iterdir()))
            self.assertFalse(list((dest/"firmware").iterdir()))
            mounted.started = False
            calls = []
            def prepare():
                calls.append(True)
                mounted.started = True
            with patch.object(composer.runtime.assembly.base_capture.shutil, "disk_usage",
                              return_value=SimpleNamespace(free=0)), self.assertRaises(ValueError):
                copy_archive(prepare=prepare)
            self.assertEqual(calls, [])
            base = composer.runtime.assembly.base_capture
            inputs = dict(source_root=source, source_firmware=boot, parent=dest,
                          exclusions=[], guard=lambda:True, deadline=time.monotonic()+60)
            with self.assertRaisesRegex(ValueError, "retained symlink depends on an excluded disposition"):
                base.prepare_archive_source(owner.bundle["plan"]["base_capture"],
                    **dict(inputs, exclusions=["/var/cache/reviewed-exclusion"]))
            blocked_alias.unlink()
            os.mkfifo(persistent/"persistent-fifo")
            os.link(persistent/"persistent-fifo", persistent/"linked-fifo")
            with self.assertRaises(base.UnsupportedArchiveSpecials) as refused:
                base.prepare_archive_source(owner.bundle["plan"]["base_capture"], **inputs)
            self.assertEqual(refused.exception.counts["linked-fifo"], 2)
            (persistent/"linked-fifo").unlink()
            (persistent/"persistent-fifo").chmod(0o640)
            os.mkfifo(persistent/".lgd-nfy0")
            (persistent/".lgd-nfy1").write_bytes(b"ordinary name collision")
            endpoint = stack.enter_context(socket(AF_UNIX, SOCK_STREAM))
            persistent_fd = os.open(persistent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                endpoint.bind(f"/proc/self/fd/{persistent_fd}/runtime-socket")
            finally:
                os.close(persistent_fd)
            self.assertEqual(calls, [])
            real_open = os.open
            def deny_runtime_open(filename, flags, *args, **kwargs):
                if isinstance(filename, (str, Path)):
                    self.assertFalse(Path(filename).name.startswith(broken.name))
                return real_open(filename, flags, *args, **kwargs)

            with patch.object(base.os, "open", side_effect=deny_runtime_open):
                scan, _ = base.prepare_archive_source(owner.bundle["plan"]["base_capture"], **inputs)
                self.assertNotIn(Path(configured.lstrip("/"))/broken.name, scan[0])
                self.assertGreater(scan[-2]["bytes"], 0)
                self.assertEqual(scan[-1]["codex-links"], 2)
                result = copy_archive(prepare=prepare)
            saved_home = dest/"root"/configured.lstrip("/")
            self.assertFalse((saved_home / broken.name).exists())
            self.assertFalse((saved_home/"auth.json").exists())
            self.assertFalse((saved_home/"sessions").exists())
            self.assertEqual((dest/"root"/absolute_alias.relative_to(source)).readlink(), Path(alias_target))
            self.assertFalse((dest/"root"/alias_payload.relative_to(source)).exists())
            self.assertEqual(alias_payload.read_bytes(), b"regenerable executable")
            self.assertEqual((saved_home.parent/relative_alias.name).readlink(),
                             Path("profile-runtime/sessions/thread.md"))
            self.assertEqual((saved_home/"CONTEXT.md").read_bytes(), b"persistent context")
            self.assertEqual((saved_home/"worktrees/project/unsaved.txt").read_bytes(), b"work in progress")
            self.assertEqual(broken.stat().st_size, 64*1024**2)
            self.assertLess(scan[-2]["bytes"], broken.stat().st_size)
            self.assertEqual((saved_home.parent/"local-change.md").read_bytes(), b"unpublished project change")
            for home in legacy:
                restored = dest/"root"/home.lstrip("/")
                self.assertFalse((restored/"file").exists())
                self.assertEqual((restored/"worktrees/project/unpublished.txt").read_bytes(),
                                 b"legacy worktree change")
            self.assertEqual(calls, [True])
            saved_tmp = dest/"root/tmp"
            self.assertEqual(saved_tmp.stat().st_mode & 0o7777, 0o1777)
            self.assertEqual((saved_tmp.stat().st_uid, saved_tmp.stat().st_gid),
                             (temporary.stat().st_uid, temporary.stat().st_gid))
            self.assertFalse(list(saved_tmp.iterdir()))
            self.assertEqual(len(list(temporary.iterdir())), 9)
            self.assertEqual((dest/"root/var/tmp/retained").read_bytes(), b"persistent")
            self.assertEqual(json.loads((dest/"root/etc/gway-box/archive-manifest.json").read_bytes()),
                             {"volatile_contents_excluded":["/tmp/*"], "sockets_omitted":1,
                              "fifos_recreated":1,"runtime_fifos_omitted":1,"runtime_ipc_excluded":[],
                              "codex_runtime_roots_excluded":3,"codex_links_with_omitted_targets":2})
            copied_fifo = (dest/"root/var/tmp/persistent-fifo").lstat()
            self.assertTrue(__import__("stat").S_ISFIFO(copied_fifo.st_mode))
            self.assertEqual(copied_fifo.st_mode & 0o777, 0o640)
            self.assertFalse((dest/"root/var/tmp/runtime-socket").exists())
            self.assertFalse((dest/"root/var/tmp/.lgd-nfy0").exists())
            self.assertEqual((dest/"root/var/tmp/.lgd-nfy1").read_bytes(), b"ordinary name collision")
            self.assertEqual(result["status"], "base-generated")
            self.assertFalse((dest/"root/etc/gway-box/recovery-run-authority.json").exists())
            self.assertIn("continuity-unknown-review-before-forwarding",
                          (dest/"root/etc/systemd/system/gway-box-archive.target").read_text())
            self.assertTrue(result["boot_reference_verified"])
            self.assertFalse(result["restore_verified"] or result["boot_tested"] or result["application_replay"])
            self.assertEqual(card.read_limits(result), card.recovery_limits(proposal["template"]["selection"]))
            for name in ("gway-box-backup.timer","gway-001-recovery-backup.timer"):
                self.assertEqual((dest/"root/etc/systemd/system"/name).readlink(),Path("/dev/null"))
                self.assertEqual((source/"etc/systemd/system"/name).read_bytes(),b"fixture")
            self.assertEqual((dest/"root/etc/systemd/system/external.timer").read_bytes(),b"fixture")
            self.assertIn("systemd.unit=gway-box-archive.target", (dest/"firmware/cmdline.txt").read_text())
            self.assertNotIn("systemd.unit=", (boot/"cmdline.txt").read_text())
            self.assertNotIn("abcdef00-02", (source/"etc/fstab").read_text())
            self.assertIn("abcdef00-02", (dest/"root/etc/fstab").read_text())
            self.assertTrue((dest/"root/var/lib/gway-fault-retention").is_symlink())
            for name in ("state", "devices"):
                self.assertEqual((dest/"root/repos/kindle-postbox"/name/"file").read_bytes(), b"archive")
            for name in spec["native_sqlite"]:
                target = dest/"root"/name[1:]
                self.assertFalse(Path(str(target)+"-wal").exists())
                with contextlib.closing(sqlite3.connect(target.as_uri()+"?mode=ro&immutable=1", uri=True)) as db:
                    self.assertEqual(db.execute("SELECT n FROM data").fetchone(), (37,))
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchone(), ("ok",))

            # Simulate the source of a second archive after activation has
            # restored the normal command line but kept the generated files.
            (source/base.ARCHIVE_MANIFEST).write_bytes((dest/"root"/base.ARCHIVE_MANIFEST).read_bytes())
            unit = base.ARCHIVE_TARGET
            (source/"etc/systemd/system"/unit).write_bytes((dest/"root/etc/systemd/system"/unit).read_bytes())
            historical = source/"etc/systemd/system/gway-box-backup.timer"
            historical.rename(historical.with_name(historical.name + ".saved"))
            historical.symlink_to("/dev/null")
            # Drive the installed service entrypoint with disposable directories.
            # Only hardware, live credentials, clock window and source locations
            # are substituted. Exercise the real grant, intent and terminal receipt.
            receiver = composer.installed
            state = self.root/"pilot"
            trial = self.root/"second"/"assembly"
            trial.mkdir(parents=True)
            for part in ("root", "firmware"):
                (trial/part).mkdir()
            mounted.started = False
            mounted.target_root, mounted.target_firmware = trial/"root", trial/"firmware"
            owner.paths = {"root":mounted.target_root, "firmware":mounted.target_firmware}
            owner.device = {"device":"/dev/sdb"}
            owner.recheck = lambda: {"target_device_number":"8:16"}
            flags["enrollment_sha256"] = owner.binding["enrollment_sha256"]
            mounted.copy_health.return_value = True
            def activate(pin, check, deadline):
                self.assertFalse(mounted.started)
                self.assertTrue(check())
                self.assertTrue((state/"consumed.json").is_file())
                self.assertEqual(pin, flags["enrollment_sha256"])
                mounted.started = True
            mounted.prepare_disposable.side_effect = activate
            def authorities(bundle, runtime):
                owner.bundle = bundle
                return {"hold_custody":lambda *args: contextlib.nullcontext(owner),
                        "media_scope":lambda *args, **kw: contextlib.nullcontext(mounted)}
            real_writer = receiver.write_admitted_archive
            def local_writer(*args, **kw):
                self.assertEqual(kw["source_root"],Path("/"))
                kw.update(source_root=source, source_firmware=boot)
                return real_writer(*args, **kw)
            def layout(proposal, policy, target, review):
                return (dict(review=review, enrollment=target, plan={"base_capture":spec},
                             custody={"target_projection":{}}), [],
                        {k:v for k,v in settings.items() if k!="exclusions"})
            def mock(obj, name, **kwargs):
                return stack.enter_context(patch.object(obj, name, **kwargs))
            mock(receiver, "PILOT_STATE", new=state)
            mock(receiver, "AUTHORIZATION", new=self.root/"grant")
            mock(receiver, "_pilot_target")
            mock(receiver, "_archive_selection")
            mock(receiver, "_archive_swap", return_value=[])
            mock(receiver, "_archive_layout", side_effect=layout)
            mock(receiver, "_archive_components", return_value=(authorities, lambda *a:None))
            mock(receiver, "write_admitted_archive", side_effect=local_writer)
            real_scan = base.prepare_archive_source
            def local_scan(*args, **kw):
                self.assertEqual(kw["source_root"], Path("/"))
                kw.update(source_root=source, source_firmware=boot)
                return real_scan(*args, **kw)
            mock(base, "prepare_archive_source", side_effect=local_scan)
            real_closure = base.verify_source_closure
            def local_closure(root, *args):
                self.assertEqual(root, Path("/"))
                return real_closure(source, *args)
            mock(base, "verify_source_closure", side_effect=local_closure)
            mock(receiver.systemd, "verify_legacy_inactive", return_value=True)
            packages = SimpleNamespace(recheck=lambda: {"root_package_lock_held":True})
            mock(receiver.coordinator.system, "hold_debian_packages", return_value=contextlib.nullcontext(packages))
            mock(receiver.coordinator.notices, "Episode")
            mock(receiver.coordinator, "_initial_budget", return_value=dict(initial_budget_verified=True,
                 resource_pressure_clear=True, private_staging_storage_verified=True, staging_binding=(1,2)))
            mock(receiver.coordinator, "_paced_sample")
            identity = dict(root_uuid="old-r",boot_uuid="old-b",root_partuuid="r",boot_partuuid="b")
            mock(receiver, "_archive_inputs", return_value=(proposal,b"policy",{},enrollment,identity))
            token = receiver.archive_grant("b"*32)
            self.assertNotIn("enabled", token)
            self.assertEqual(token["valid_until"] - token["valid_from"], 14400)
            state.mkdir(mode=0o700)
            mock(receiver, "sys", new=SimpleNamespace(flags=SimpleNamespace(isolated=True), dont_write_bytecode=True))
            mock(receiver.socket, "gethostname", return_value="gway-001")
            mock(receiver.os, "getresuid", return_value=(0,0,0))
            def read_private(path, **opts):
                return {receiver.AUTHORIZATION:json.dumps(token).encode(), receiver.POLICY:b"policy",
                        receiver.OWNER_PROPOSAL:json.dumps(proposal).encode()}[path]
            mock(receiver, "_read", side_effect=read_private)
            for bad in ({"enabled":False}, {"valid_until":0}, {"selection_sha256":"a"*64},
                        {"erase_enrollment_sha256":"0"*64}, {"dispatch_sha256":"0"*64}):
                with patch.dict(token,bad), self.assertRaises(ValueError):
                    receiver._archive_execute(token)
            mounted.prepare_disposable.assert_not_called()
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(receiver.pilot_main(),0,output.getvalue())
            self.assertEqual((trial/"root"/base.ARCHIVE_MANIFEST).read_bytes(),
                             (dest/"root"/base.ARCHIVE_MANIFEST).read_bytes())
            self.assertEqual((trial/"root/etc/systemd/system"/unit).read_bytes(), base.ARCHIVE_UNIT)
            self.assertEqual((trial/"root/etc/systemd/system/gway-box-backup.timer.saved").read_bytes(), b"fixture")
            self.assertEqual((trial/"root/etc/systemd/system/gway-box-backup.timer").readlink(), Path("/dev/null"))
            terminal=json.loads((state/"terminal.json").read_bytes())
            self.assertEqual(terminal["status"],"pending-boot")
            self.assertEqual(set(terminal["phase_ms"]),
                             {"root_copy", "destination_classify", "firmware_copy", "database_capture"})
            self.assertTrue(all(type(v) is int and v >= 0 for v in terminal["phase_ms"].values()))
            self.assertEqual(terminal["restore_exceptions"],card.REPORTS_WARNING)
            self.assertFalse(terminal["restore_verified"])
            with self.assertRaises(ValueError):
                receiver._pilot_execute()
            mounted.prepare_disposable.assert_called_once()

    def test_private_policy_and_inventory_resolve_configurable_codex_home(self):
        receiver = composer.installed
        proposal = {"template":{"selection":{"bindings":[
            {"id":"codex-primary", "selectors":[{"path":"/home/worker/.codex","kind":"directory"}]},
            {"id":"codex-agent", "selectors":[{"path":"/home/worker/.local/share/agent/codex-home","kind":"directory"}]},
            {"id":"worktrees", "selectors":[{"path":"/srv/code","kind":"directory"}]},
        ]}}}
        policy = {"content":{"include":["/home/worker/.codex","/srv/project-runtime/CONTEXT.md",
                                        "/var/lib/gway-backup/sqlite-snapshots/srv/project-runtime/OWNER.md"],
                             "codex_homes":["/srv/project-runtime"]}}
        homes, preserve = receiver.archive_codex_homes(proposal, policy)
        self.assertEqual(homes, ["/home/worker/.codex", "/home/worker/.local/share/agent/codex-home",
                                 "/srv/project-runtime",
                                 "/var/lib/gway-backup/sqlite-snapshots/home/worker/.codex",
                                 "/var/lib/gway-backup/sqlite-snapshots/home/worker/.local/share/agent/codex-home",
                                 "/var/lib/gway-backup/sqlite-snapshots/srv/project-runtime"])
        self.assertEqual(preserve, ["/home/worker/.codex/worktrees",
                                    "/home/worker/.local/share/agent/codex-home/worktrees",
                                    "/srv/project-runtime/CONTEXT.md",
                                    "/srv/project-runtime/worktrees",
                                    "/var/lib/gway-backup/sqlite-snapshots/home/worker/.codex/worktrees",
                                    "/var/lib/gway-backup/sqlite-snapshots/home/worker/.local/share/agent/codex-home/worktrees",
                                    "/var/lib/gway-backup/sqlite-snapshots/srv/project-runtime/OWNER.md",
                                    "/var/lib/gway-backup/sqlite-snapshots/srv/project-runtime/worktrees"])
        policy["content"]["include"].append("/srv/project-runtime")
        with self.assertRaises(ValueError):
            receiver.archive_codex_homes(proposal, policy)

    def test_archive_device_inputs_require_independent_identity(self):
        import test_recovery_media as fixture
        case = fixture.MediaTests()
        case.setUp()
        root, unlock, disk = case.obs["blockdevices"]
        root["size"] = 128177930240
        root["children"][0].update(size=127632670720, uuid="source-root", partuuid="00000001-02")
        root["children"].append(fixture.device("/dev/mmcblk0p1", "179:1", kind="part",
            size=536870912, mountpoints=["/boot/firmware"], uuid="source-boot", partuuid="00000001-01"))
        unlock.update(size=8086618112, serial="unlock")
        disk["size"] = 125069950976
        first, second = disk["children"]
        first["size"], second["size"] = 536870912, 124524691456
        pins = {disk["serial"]: "ae848fc5b34e3f9b", "unlock": "644a9a1071878326",
                first["partuuid"]: "01f540d8fb73809d", first["uuid"]: "abc7763ad1cc66b6",
                second["partuuid"]: "e5dafa9824e96f06", second["uuid"]: "d0aa4c948e2b029d",
                "00000001-01": "020f0ebc4343f619", "00000001-02": "23ffbfb1f6545740"}
        receiver = composer.installed
        with self.assertRaises(ValueError):
            receiver.archive_device_inputs(case.obs)
        with patch.object(receiver, "_pilot_hash", side_effect=pins.get):
            candidate, source = receiver.archive_device_inputs(case.obs)
            self.assertEqual(source["root_uuid"], "source-root")
            self.assertEqual(candidate["size_bytes"], 125069950976)
            with patch.dict(first, mountpoints=["/media/in-use"]), self.assertRaises(ValueError):
                receiver.archive_device_inputs(case.obs)
            with patch.dict(second, partuuid="deadbeef-02"), self.assertRaises(ValueError):
                receiver.archive_device_inputs(case.obs)

    def system_candidates(self):
        self.owner_inputs()
        draft = composer.owner_material(self.root)
        draft["comparison"]["additional_local_resources"] = 0
        absent = {"postgres":"debian-local-cluster-not-applicable",
                  "reports-cursors":"disabled-forwarder-no-local-state"}
        candidates = {}
        def source(path, kind, i):
            return dict(path=path, kind=kind, device=12, inode=i)
        for i, key in enumerate(sorted(composer.installed.PILOT_RESOURCES - absent.keys()), 10):
            candidates[key] = dict(method="retain-in-system-base",
                                   sources=[source("/lab/"+key, "directory", i)])
        candidates.update({
            "boot-root":dict(method="system-snapshot", sources=[source("/boot/firmware/test.dtb", "file", 1)]),
            "node-identity":dict(method="system-snapshot", sources=[source("/etc/hostname", "file", 8)]),
            "worktrees":dict(method="repository-parent", sources=[source("/repos", "directory", 2)]),
            "kindle-state":dict(method="archive-only", sources=[
                source("/repos/kindle-postbox/state", "directory", 3),
                source("/repos/kindle-postbox/devices", "directory", 4)]),
            "remote-fault-history":dict(method="native-sqlite", sources=[
                source("/var/lib/private/gway-fault-retention/faults.sqlite3", "sqlite", 6),
                source("/var/lib/gway-fault-retention", "preserve-link", 7)]),
            "reports-warehouse":dict(method="native-sqlite", sources=[source("/db/warehouse", "sqlite", 5)])})
        local = dict(candidates=candidates, omitted=absent, pending={}, admitted=False,
                     dispatch_created=False, native_sqlite=("/db/warehouse", "/var/lib/private/gway-fault-retention/faults.sqlite3"),
                     exceptions={"reports-cursors":"continuity-unknown-review-before-forwarding"})
        return draft, local

    def test_retire_missing_databases_through_profile_update(self):
        draft, local = self.system_candidates()
        names = ["arthexis-app", "arthexis-local"]
        for i, key in enumerate(names):
            path = "/var/lib/" + key + "/db.sqlite3"
            local["candidates"][key] = dict(method="native-sqlite", sources=[
                dict(path=path, kind="sqlite", device=12, inode=400+i)])
            local["native_sqlite"] += (path,)
            (self.root / path[1:]).parent.mkdir(parents=True)
        media = self.root / "opt/legacy/app/media"
        local["candidates"]["arthexis-state"] = dict(method="historical-media", sources=[
            dict(path="/opt/legacy/app/media", kind="directory", device=12, inode=402)])
        original = composer.dispatch_proposal(draft, local)
        receiver = composer.installed
        file = self.directory / receiver.OWNER_PROPOSAL.name
        file.write_bytes(receiver.coordinator.supervisor.canonical_json(original))
        file.chmod(0o600)
        before = file.read_bytes()
        args = ["update", "-j", "--retire-absent", names[0], "--retire-absent", names[1]]

        def run(options, code=0):
            stream = io.StringIO()
            with patch.object(fleet, "NODE_ROOT", self.root), contextlib.redirect_stdout(stream):
                self.assertEqual(fleet.profile_cli(options), code)
            return json.loads(stream.getvalue())

        preview = run(args + ["-M"])
        self.assertEqual(set(preview["diff"]), set(names))
        self.assertEqual(preview["retained"], 19)
        self.assertNotIn("/var/lib", json.dumps(preview))
        names.append("arthexis-state")
        args += ["--retire-absent", names[-1]]
        run(args + ["--apply", preview["proposal_sha256"]], 2)
        preview = run(args + ["-M"])
        self.assertEqual(set(preview["diff"]), set(names))
        self.assertEqual(preview["retained"], 18)
        self.assertFalse(media.parent.exists())
        apply = args + ["--apply", preview["proposal_sha256"]]
        media.mkdir(parents=True)
        run(apply, 2)
        media.rmdir()
        media.symlink_to(self.root / "missing")
        run(apply, 2)
        media.unlink()
        media.parent.rmdir()
        media.parent.symlink_to(self.root / "nonexistent")
        run(apply, 2)
        media.parent.unlink()
        run(args + ["--retire-absent", "unknown"], 2)
        run(args + ["--retire-absent", "boot-root"], 2)
        run(args + ["--apply", "0"*64], 2)
        main = self.root / "var/lib/arthexis-app/db.sqlite3"
        for suffix in ("", "-wal", "-shm", "-journal"):
            path = Path(str(main) + suffix)
            path.touch()
            run(apply, 2)
            path.unlink()
        main.symlink_to(self.root / "missing")
        run(apply, 2)
        main.unlink()
        self.assertEqual(file.read_bytes(), before)
        self.assertEqual(run(apply)["status"], "applied")
        self.assertEqual(run(args)["status"], "unchanged")
        self.assertFalse(self.profile.exists() or self.grant.exists())
        after = json.loads(file.read_bytes())
        selection = after["template"]["selection"]
        self.assertEqual(selection["bindings"], [r for r in original["template"]["selection"]["bindings"]
                                                 if r["id"] not in names])
        self.assertEqual(selection["omitted"], local["omitted"])
        self.assertEqual(len(selection["omitted"]), 2)
        self.assertEqual({r["id"] for r in selection["retired"]}, set(names))
        self.assertEqual(len(selection["bindings"]), 18)
        self.assertFalse(media.parent.exists())
        self.assertFalse(set(names) & {r["resource"] for r in after["template"]["plan"]["source_layout"]})
        self.assertEqual(after["template"]["plan"]["restore_exceptions"], local["exceptions"])
        self.assertFalse(after["approved"] or after["media_authorized"])
        self.assertEqual(receiver.archive_sources(after, root=self.root)[1],
                         sorted(local["native_sqlite"][:2]))
        media.mkdir(parents=True)
        with self.assertRaises(ValueError):
            receiver.archive_sources(after, root=self.root)
        run(args, 2)
        media.rmdir()
        # A sibling with a SQLite-looking suffix is unrelated to a directory.
        media.with_name("media-wal").touch()
        receiver.archive_sources(after, root=self.root)
        main.touch()
        with self.assertRaises(ValueError):
            receiver.archive_sources(after, root=self.root)

    def test_effective_plan_no_phantom_destinations_or_approval(self):
        import copy
        draft, local = self.system_candidates()
        candidates, absent = local["candidates"], local["omitted"]
        proposal = composer.dispatch_proposal(draft, local)
        self.exercise_archive_copy(proposal)
        plan = proposal["template"]["plan"]
        self.assertFalse(plan["forwarding_enabled"] or plan["initialize_cursor"])
        self.assertEqual(plan["restore_exceptions"], local["exceptions"])
        self.assertEqual(len(proposal["template"]["selection"]["bindings"]), 21)
        # Exercise distribution matching independently of installed policy and
        # custody (this synthetic layout must never be an executable envelope).
        box = composer.installed
        selection = copy.deepcopy(proposal["template"]["selection"])
        mappings = []
        for row in selection["bindings"]:
            if row["id"] == "remote-fault-history":
                row["selectors"] = [s for s in row["selectors"] if s["kind"] == "sqlite"]
            if row["id"] == "worktrees":
                row["selectors"] = [dict(id="kindle", path="/repos/kindle-postbox", kind="git-worktree")]
            if row["id"] in ("worktrees", "kindle-state"):
                row["basis"] = {"kind":"owner-source"}
            if row["id"] == "worktrees":
                row["method"] = "git-worktree"
            if row["id"] == "kindle-state":
                row.update(owner="kindle-postbox", method="owner-contract", kindle_disposition="archive-only-v1")
            for source in row["selectors"]:
                fw = row["id"] == "boot-root"
                mappings.append(dict(resource=row["id"], source=source["id"], volume="firmware" if fw else "root",
                                     destination=Path(source["path"]).name if fw else source["path"].lstrip("/")))
        bundle = dict(selection=selection, approval=dict(inventory_review_sha256=box.digest(proposal),
                      selection_sha256=box.digest(selection)), plan=dict(
                      base_capture=dict(strategy="local-system-v1"), mappings=mappings))
        self.assertTrue(box._match_distribution(proposal, bundle))
        for change in ("pin", "remap", "invent", "cursor"):
            invalid = copy.deepcopy(bundle)
            if change == "pin":
                invalid["approval"]["inventory_review_sha256"] = "a"*64
            elif change == "remap":
                invalid["plan"]["mappings"][-1]["destination"] = "elsewhere"
            elif change == "invent":
                invalid["plan"]["mappings"].append(dict(resource="postgres"))
            else:
                invalid["selection"]["bindings"].append(dict(id="reports-cursors"))
                invalid["approval"]["selection_sha256"] = box.digest(invalid["selection"])
            with self.assertRaises(ValueError):
                box._match_distribution(proposal, invalid)
        with patch.object(box, "_read", return_value=composer.private.encode_private(proposal)), \
                patch.object(box.os, "getresuid", return_value=(0,0,0)), \
                patch.object(box, "sys", SimpleNamespace(flags=SimpleNamespace(isolated=True))):
            with self.assertRaises((ValueError, KeyError)):
                box.owner_order()
        self.assertFalse(set(absent) & {m["resource"] for m in plan["source_layout"]})
        self.assertFalse(proposal["approved"] or proposal["dispatch_created"] or proposal["admitted"])
        with patch.object(composer, "owner_material", return_value=draft), patch.object(
                composer, "reconcile_local", return_value=local):
            for expected in ("created", "unchanged"):
                result = composer.stage_dispatch_proposal(self.root, draft, local, lambda: False)
                self.assertEqual(result["status"], expected)
                self.assertNotIn("/repos", json.dumps(result))
            target = self.directory/box.OWNER_PROPOSAL.name
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(json.loads(target.read_bytes()), proposal)
            self.assertFalse(self.grant.exists())
            target.write_bytes(b"private drift")
            with self.assertRaises(ValueError):
                composer.stage_dispatch_proposal(self.root, draft, local, lambda: False)
            self.assertEqual(target.read_bytes(), b"private drift")
        with patch.object(composer, "owner_material", return_value=draft), patch.object(
                composer, "reconcile_local", return_value=local):
            target.unlink()
            old = copy.deepcopy(proposal)
            old["inputs_sha256"] = composer.digest(composer.prior_review(draft, proposal_release=True))
            template = old["template"]
            for binding in template["selection"]["bindings"]:
                if binding["id"] == "boot-root":
                    binding.update(method="system-base", selectors=[dict(path="/", kind="system-root")])
                if binding["id"] == "node-identity":
                    binding.update(method="identity-partial")
            template["plan"]["selection_sha256"] = composer.digest(template["selection"])
            old["plan_sha256"] = composer.digest(template["plan"])
            previous = self.directory/"owner-dispatch-proposal-v3.json"
            raw = composer.private.encode_private(old)
            previous.write_bytes(raw)
            previous.chmod(0o600)
            with self.assertRaises(ValueError):
                composer.stage_dispatch_proposal(self.root, draft, local, lambda: True, upgrading=True)
            self.assertFalse(target.exists())
            for expected in ("created", "unchanged"):
                result = composer.stage_dispatch_proposal(self.root, draft, local, lambda: False, upgrading=True)
                self.assertEqual(result["status"], expected)
                self.assertFalse(result["approved"] or result["dispatch_created"])
                self.assertEqual(previous.read_bytes(), raw)
                self.assertEqual(target.stat().st_mode & 0o777, 0o600)
                data = json.loads(target.read_bytes())
                self.assertEqual(data.pop("previous_proposal_sha256"), composer.raw_hash(raw))
                self.assertEqual(data, proposal)
                self.assertFalse(self.grant.exists())
            material = json.loads(target.read_bytes())
            material["inputs_sha256"] = composer.digest(composer.prior_review(draft, system_release=True))
            frozen = composer.private.encode_private(material)
            target.write_bytes(frozen)
            result = composer.stage_dispatch_proposal(self.root, draft, local, lambda: False, upgrading=True)
            self.assertEqual(result["status"], "unchanged")
            self.assertEqual(target.read_bytes(), frozen)
            self.assertFalse(self.grant.exists())
            for change in (dict(inputs_sha256="0"*64), dict(approved=True), dict(previous_proposal_sha256="0"*64)):
                target.write_bytes(composer.private.encode_private(dict(material, **change)))
                with self.assertRaises(ValueError):
                    composer.stage_dispatch_proposal(self.root, draft, local, lambda: False, upgrading=True)
            target.write_bytes(frozen)
            for changes in (dict(approved=True), dict(plan_sha256="0"*64), dict(media_authorized=True)):
                with self.assertRaises(ValueError):
                    composer.link_previous(proposal, draft, composer.private.encode_private(dict(old, **changes)))
        for invalid in (dict(local, pending={"csms":"missing"}), dict(local, exceptions={}),
                        dict(local, admitted=True), dict(local, native_sqlite=())):
            with self.assertRaises(ValueError):
                composer.dispatch_proposal(draft, invalid)
        broken = copy.deepcopy(local)
        broken["candidates"]["kindle-state"]["sources"].pop()
        with self.assertRaises(ValueError):
            composer.dispatch_proposal(draft, broken)

    def test_no_staging_when_preview_requested(self):
        with patch.object(composer, "stage_owner_review", side_effect=AssertionError), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(composer.main(["--stage-owner-review","--profile-preview"]), 2)
