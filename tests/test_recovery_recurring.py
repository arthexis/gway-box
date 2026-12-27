"""Synthetic v21 -> installed daily/manual admission. No hardware or service calls."""
from datetime import datetime, timedelta
import json
from pathlib import Path
import shutil
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_recovery_dispatch_composer as fixtures

migration = fixtures.c.load("migrate-recovery-contracts")
c = migration.c
installed = c.installed
encode = c.runtime.supervisor.canonical_json
A, B = fixtures.A, fixtures.B


def site_source(*, archive_install=False):
    ordinary = """
    def validate_identity():
        for name, x in cfg['executables'].items():
            p = P(name)
            need(p.resolve(strict=True) == p and p.is_file() and sha(p, lambda: None) == x)
    def client_only_proof(phase, prior, guard):
        rows = []
        for item in cfg['client_only_consumers']['rows']:
            need(set(item) == {'id','path','sha256','reviewed_no_local_server'})
            source = P(item['path'])
            need(source.is_absolute() and source.resolve(strict=True)==source and source.is_file())
            need(sha(source, guard) == item['sha256'])
            if candidate is not None:
                restored = candidate/source.relative_to('/')
                need(restored.resolve(strict=True)==restored and restored.is_file())
                need(sha(restored, guard) == item['sha256'])
            rows.append([item['id'], item['sha256']])
        return rows
    def verify_services():
        need(sha(f, lambda: None) == expected['sha256'])
    def recheck():
        need(time.time() < cfg['valid_until'] and time.time() >= cfg['valid_from'])
        need(receipt['valid_until'] > time.time())
    return validate_identity, verify_services, client_only_proof
"""
    archive = """
    def cfg():
        need(value['valid_from'] <= time.time() < value['valid_until'])
    def archive_boundary_recheck(self):
        need(self.active and config['valid_from'] <= time.time() < config['valid_until'])
"""
    if archive_install:
        archive += "    def prepare_archive_installation(self,root,limit,guard):\n        "+migration.ARCHIVE_BASE+"\n"
    return "".join(f"def _box_group_{i}(bundle, *, group):"+(ordinary if i < 8 else archive)
                   for i in range(9)).encode()


class RecurringTests(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.ComposeTests("test_offline_one_shot_is_dispatch_compatible_and_exclusive")
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.directory = fixture.directory
        self.now = fixture.now.replace(hour=18)
        data = fixture.data
        self.policy = data["policy"]
        self.site = site_source(archive_install=True)
        fixture.review["site_sha256"] = c.raw_hash(self.site)
        approval = json.loads(data["approval"])
        members = {r["id"]: r["members"] for r in c.source_inputs()[0]["groups"]}
        resources = {}
        for row in approval["resources"]:
            resources[row["id"]] = dict(binding=row["binding_sha256"])
            row["owner_evidence_sha256"] = c.digest(resources[row["id"]])
        self.expected = dict(sha256=A, path="/fixture/demo", manager="system", allowed=["active"])
        self.contracts = {}
        for row in approval["groups"]:
            name = row["id"]
            cfg = dict(group=name, selection=approval["selection_sha256"], valid_from=1, valid_until=2,
                       resources={k: resources[k] for k in members[name]}, services={"demo": self.expected})
            self.contracts[name] = cfg
            self.save(name+".json", encode(cfg))
            row["owner_restore_evidence_sha256"] = c.digest(cfg)
        data["approval"] = encode(approval)
        fixture.review["inputs"]["approval"] = c.raw_hash(data["approval"])
        self.bundle = c.compose(fixture.review, data, fixture.now)
        self.save("dispatch.json", encode(self.bundle))
        self.save("site.py", self.site)
        self.save("policy.json", self.policy)
        self.old = c.digest(self.bundle)
        self.modes = ["scheduled", "manual"]
        result = migration.migrate(self.directory, self.old, self.modes, True)
        self.pin = result["dispatch_sha256"]
        pair = json.loads((self.directory/"recurring.draft.json").read_bytes())
        self.draft_site = pair["site.py"].encode()
        self.raw = pair["recovery-dispatch.json"].encode()
        self.document = json.loads(self.raw)
        self.record = dict(schema_version=1, dispatch_sha256=self.pin, enabled=True,
                           erase_enrollment_sha256=self.bundle["review"]["enrollment_sha256"],
                           modes=self.modes, valid_from=1, valid_until=4102444800, revisions={})
        self.read = patch.object(installed, "_read", side_effect=self.inputs)
        self.read.start()
        self.addCleanup(self.read.stop)

    def inputs(self, path, **kwargs):
        if path == installed.AUTHORIZATION:
            return encode(self.record)
        if path == installed.DISPATCH:
            return self.raw
        if path == installed.POLICY:
            return self.policy
        if path == installed.PROVIDER:
            return c.source_inputs()[2]
        raise AssertionError(path)

    def save(self, name, raw):
        path = self.directory/name
        path.write_bytes(raw)
        path.chmod(0o600)

    def attempt(self):
        return installed.Attempt(self.document, self.pin, "manual")


    def pilot_grant(self):
        now = int(installed.time.time())
        self.record.update(modes=["manual"], single_use=installed.PILOT,
                           selection_sha256=self.document["template"]["review"]["selection_sha256"],
                           valid_from=now-1, valid_until=now+86300)

    def test_one_shot_is_not_a_general_grant(self):
        with self.assertRaises(ValueError):
            installed.Attempt(self.document, self.pin, "manual", pilot=True)
        self.pilot_grant()
        with self.assertRaises(ValueError):
            self.attempt()
        attempt = installed.Attempt(self.document, self.pin, "manual", pilot=True)
        self.assertTrue(attempt.check())
        with patch.dict(self.record, enabled=False), self.assertRaises(ValueError):
            attempt.check()
        for changed in (dict(valid_until=1), dict(single_use="other"),
                        dict(selection_sha256="0"*64), dict(modes=["manual", "scheduled"]),
                        dict(erase_enrollment_sha256="0"*64)):
            with patch.dict(self.record, changed), self.assertRaises(ValueError):
                installed.Attempt(self.document, self.pin, "manual", pilot=True)

    def test_one_shot_consumed_before_effect_and_no_replay_after_failure(self):
        self.pilot_grant()
        def effect(*args, **kw):
            self.assertTrue((self.directory / "consumed.json").is_file())
            raise ValueError("synthetic-private-cause")
        with patch.object(installed, "PILOT_STATE", self.directory), \
             patch.object(installed, "datetime", wraps=datetime) as clock, \
             patch.object(installed, "_dispatch", side_effect=effect) as execute:
            clock.now.return_value = self.now
            for error in (ValueError, FileExistsError):
                attempt = installed.Attempt(self.document, self.pin, "manual", pilot=True)
                with self.assertRaises(error):
                    installed._run_bound(self.document, self.policy, b"", self.pin,
                                         "manual", pilot=attempt)
                self.assertTrue(attempt.closed)
            execute.assert_called_once()
            terminal = (self.directory / "terminal.json").read_text()
            self.assertNotIn("synthetic-private", terminal)
            self.assertEqual(json.loads(terminal)["request_id"],
                             json.loads((self.directory / "consumed.json").read_bytes())["request_id"])

    def test_owner_unit_entry_to_durable_pending_boot_and_duplicate(self):
        import io
        from contextlib import ExitStack, redirect_stdout
        self.pilot_grant()
        def candidate(**options):
            self.assertNotIn("resume_from", options)
            self.assertIs(options["owner_target_check"], installed._pilot_recheck)
            options["owner_target_check"]({}, {})
            request = options["review"]["request_id"]
            self.assertEqual(json.loads((self.directory/"consumed.json").read_bytes())["request_id"], request)
            return dict(request_id=request, status="copy-completed-pending-boot",
                        copy_complete=True, flushed=True, unmounted=True,
                        boot_reference_verified=True, boot_tested=False, restore_verified=False)
        with ExitStack() as stack:
            def replace(obj, name, *args, **kw):
                return stack.enter_context(patch.object(obj, name, *args, **kw))
            replace(installed.os, "getresuid", return_value=(0, 0, 0))
            replace(installed, "sys", SimpleNamespace(flags=SimpleNamespace(isolated=True),
                                                      dont_write_bytecode=True))
            replace(installed.socket, "gethostname", return_value=c.BOX)
            replace(installed, "PILOT_STATE", self.directory)
            replace(installed, "_component_bytes")
            replace(installed, "_remember")
            replace(installed, "_pilot_selection")
            replace(installed, "_pilot_idle")
            target = replace(installed, "_pilot_target")
            replace(c.runtime, "_observe", return_value={})
            replace(c.runtime.card.media, "match", return_value={})
            replace(installed, "_provider", side_effect=lambda raw, attempt: attempt)
            replace(installed, "_authorities", return_value={})
            replace(installed.systemd, "verify_legacy_inactive", return_value=True)
            replace(installed, "datetime", wraps=datetime).now.return_value = self.now
            writer = replace(c.runtime, "execute_recovery", side_effect=candidate)
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(installed.pilot_main(), 0, output.getvalue())
                self.assertEqual(installed.pilot_main(), 3)
            writer.assert_called_once()
            self.assertEqual(target.call_count, 2)
            status = json.loads((self.directory / "terminal.json").read_bytes())
            self.assertEqual(status["status"], "pending-boot")
            self.assertIs(status["restore_verified"], False)
            self.assertNotIn(self.pin, output.getvalue())

    def test_fixed_system_and_archive_scope(self):
        rows = [{"id": key} for key in sorted(installed.PILOT_RESOURCES - {"kindle-state"})]
        rows.append({"id": "kindle-state", "kindle_disposition": "archive-only-v1"})
        bundle = dict(review=dict(box_id="gway-001", disposable_target=True),
                      custody=dict(prior_format="disposable-target-v1"),
                      selection=dict(bindings=rows), plan=dict(base_capture={}))
        def check():
            installed._pilot_selection(bundle, dict(selection_sha256=installed.digest(bundle["selection"])))
        check()
        with patch.dict(rows[-1], kindle_disposition="replay"), self.assertRaises(ValueError):
            check()
        rows.pop(0)
        with self.assertRaises(ValueError):
            check()

    def test_one_shot_media_binding_and_busy_host(self):
        import test_recovery_media as hardware
        view = hardware.MediaTests()
        view.setUp()
        root, unlock, disk = view.obs["blockdevices"]
        root["size"] = 128177930240
        root["children"][0].update(size=127632670720, partuuid="23ffbfb1f6545740")
        root["children"].append(hardware.device("/dev/mmcblk0p1", "179:1", kind="part",
            size=536870912, mountpoints=["/boot/firmware"], partuuid="020f0ebc4343f619"))
        unlock.update(size=8086618112, serial="644a9a1071878326")
        disk.update(size=125069950976, serial="ae848fc5b34e3f9b")
        disk["children"][0].update(size=536870912, partuuid="01f540d8fb73809d", uuid="abc7763ad1cc66b6")
        disk["children"][1].update(size=124524691456, partuuid="e5dafa9824e96f06", uuid="d0aa4c948e2b029d")
        matched = dict(device="/dev/sdb", protected_devices={"/mnt/bastion-unlock": {"disk": "/dev/sda"}})
        with patch.object(installed, "_pilot_hash", side_effect=lambda value: value):
            installed._pilot_target(matched, view.obs)
            for item, change in ((disk, dict(size=8086618112)), (matched, dict(device="/dev/sda")),
                                 (disk["children"][0], dict(uuid="different-card")),
                                 (root["children"][0], dict(mountpoints=[None]))):
                with patch.dict(item, change), self.assertRaises(ValueError):
                    installed._pilot_target(matched, view.obs)
        with patch.object(installed.subprocess, "check_output", side_effect=[b"[]", b"Runner.Worker\n"]), \
             self.assertRaises(ValueError):
            installed._pilot_idle()

    def test_manual_unit_has_no_schedule_or_argument_channel(self):
        path = Path(__file__).resolve().parents[1] / "packaging/systemd/gway-box-owner-once.service"
        unit = path.read_text()
        self.assertIn("ConditionHost=gway-001", unit)
        self.assertIn("Restart=no", unit)
        self.assertNotIn("[Install]", unit)
        self.assertEqual([line for line in unit.splitlines() if line.startswith("Exec")],
                         ["ExecStart=/usr/bin/python3 -IB /opt/gway-box/scripts/recovery-installed.py --owner-once"])

    def test_archive_migration_changes_only_reviewed_destination(self):
        prefix=b"class Owner:\n    def prepare_archive_installation(self,root,limit,guard):\n        "
        suffix=b"\n        return guard()\n"
        raw=prefix+migration.ARCHIVE_BASE.encode()+suffix
        result=migration.migrate_archive_mount(raw)
        self.assertTrue(result.startswith(prefix) and result.endswith(suffix))
        self.assertIn(migration.ARCHIVE_BASE.encode(),result)
        def need(value):
            if not value:raise ValueError("fixture refused")
        env=dict(bundle={"review":{"disposable_target":True}},need=need)
        exec(result,env)
        owner=env["Owner"]()
        def guard():return True
        guard.archive_mount=lambda root:root=="authorized"
        self.assertTrue(owner.prepare_archive_installation("authorized",1,guard))
        with self.assertRaises(ValueError):
            owner.prepare_archive_installation("source",1,guard)
        for invalid in (result,raw+raw,raw.replace(b"not root.is_mount()",b"True")):
            with self.assertRaises(ValueError):
                migration.migrate_archive_mount(invalid)

    def test_preserve_private_history_and_reject_drift(self):
        self.assertEqual(self.pin, migration.migrate(self.directory, self.old, self.modes)["dispatch_sha256"])
        self.assertIn(b"guard.archive_mount(root)", self.draft_site)
        self.assertEqual(self.document["template"]["provider_components"]["site"], c.raw_hash(self.draft_site))
        self.assertEqual(migration.migrate_archive_mount(self.draft_site, refresh=True), self.draft_site)
        self.assertEqual(self.document["template"]["approval"], self.bundle["approval"])
        self.assertEqual((self.directory/"site.py").read_bytes(), self.site)
        self.assertEqual(migration.migrate_site(self.site).count(b"receipt['valid_until']"), 8)
        with self.assertRaises(FileExistsError):
            migration.migrate(self.directory, self.old, self.modes, True)
        with self.assertRaises(ValueError):
            migration.migrate_site(self.site.replace(b"time.time()", b"0", 1))
        self.save("system-rebuild.json", b"{}")
        with self.assertRaises(ValueError):
            migration.migrate(self.directory, self.old, self.modes)

    def test_installed_cycles_and_cleanup(self):
        seen = []
        def build(bundle, bindings, loader, check, pin):
            attempt = loader
            self.assertTrue(check())
            for name, cfg in self.contracts.items():
                self.assertTrue(attempt.contract(name, cfg))
            seen.append(attempt)
            return {}

        with patch.object(installed.os, "getresuid", return_value=(0,0,0)), \
             patch.object(installed, "sys", SimpleNamespace(flags=SimpleNamespace(isolated=True))), \
             patch.object(installed.socket, "gethostname", return_value=c.BOX), \
             patch.object(installed, "_component_bytes"), patch.object(installed, "_remember"), \
             patch.object(installed, "OPPORTUNITIES", self.directory), \
             patch.object(installed, "_provider", side_effect=lambda raw, attempt: attempt), \
             patch.object(installed, "_authorities", side_effect=build), \
             patch.object(installed.systemd, "verify_legacy_inactive", return_value=True), \
             patch.object(installed, "datetime", wraps=datetime) as clock, \
             patch.object(c.runtime, "execute_recovery", side_effect=lambda **kw: kw["review"]):
            requests = set()
            for day, mode in enumerate(["scheduled", "manual", "scheduled", "manual"]):
                clock.now.return_value = self.now + timedelta(days=day)
                from contextlib import redirect_stdout
                import io
                cli = c.load("gway-box")
                output = io.StringIO()
                with patch.object(cli, "load_script", return_value=installed), redirect_stdout(output):
                    self.assertEqual(cli.main(["backup","run-installed","--mode",mode,
                                               "--dispatch-sha256",self.pin]), 0)
                result = json.loads(output.getvalue())
                self.assertEqual(result["scheduled_date"], clock.now.return_value.date().isoformat())
                requests.add(result["request_id"])
                with self.assertRaisesRegex(ValueError, "replayed"):
                    seen[-1].check()
                if mode == "scheduled":
                    with self.assertRaises(FileExistsError):
                        installed.run(self.pin, mode)
            self.assertEqual(len(requests), 4)
            self.assertEqual(len(seen), 4)

    def test_expiry_revocation_replay_and_wrong_medium(self):
        attempt = self.attempt()
        attempt.derive(self.policy, self.now)
        with self.assertRaisesRegex(ValueError, "replayed"):
            attempt.derive(self.policy, self.now)
        with patch.object(installed.time, "monotonic", return_value=attempt.deadline):
            with self.assertRaisesRegex(ValueError, "evidence-expired"):
                attempt.check()
        for key, value, code in [("enabled",False,"revoked"), ("valid_until",2,"authority-expired"),
                                 ("erase_enrollment_sha256",A,"target-not-authorized"),
                                 ("dispatch_sha256",A,"authority-invalid")]:
            with patch.dict(self.record, {key:value}), self.assertRaisesRegex(ValueError,code):
                attempt.check()

    def test_upgrade_recurring_preserves_scope_and_history(self):
        old = self.site
        for _, before, after in migration.RULES:
            old = old.replace(before.encode(), after.encode())
        doc = json.loads(self.raw)
        bundle = doc["template"]
        bundle["provider_components"]["site"] = c.raw_hash(old)
        bundle["review"]["owner_runtime_sha256"] = installed._runtime_pin(bundle)
        self.save("site.py", old)
        self.save("dispatch.json", encode(doc))
        pin = c.digest(doc)
        (self.directory/"recurring.draft.json").unlink()
        migration.migrate(self.directory, pin, self.modes, True)
        draft = json.loads((self.directory/"recurring.draft.json").read_bytes())
        updated = json.loads(draft["recovery-dispatch.json"])
        self.assertEqual(updated, dict(self.document, legacy_dispatch_sha256=pin))
        self.assertEqual(draft["site.py"].encode(), migration.migrate_archive_mount(migration.migrate_site(self.site)))
        self.assertEqual((self.directory/"dispatch.json").read_bytes(), encode(doc))
        self.assertEqual((self.directory/"site.py").read_bytes(), old)
        self.save("site.py", old+b"# tampered")
        with self.assertRaises(ValueError):
            migration.migrate(self.directory, pin, self.modes)

    def test_refresh_matches_only_exact_prior_bridge_guards(self):
        key = "scripts/recovery-owner-bridge.py"
        site = "".join(f"def _box_group_{i}():\n    need(sha(bridge,lambda:None)=='{A}')\n"
                       for i in range(8)).encode()+b"def _box_group_8(): pass\n"
        updated = migration.refresh_bridge(site, {key:A}, {key:B})
        self.assertEqual(updated, site.replace(A.encode(), B.encode()))
        for invalid in (site.replace(A.encode(), B.encode(), 1), site+A.encode(),
                        site.replace(b"bridge", b"other", 1)):
            with self.assertRaises(ValueError):
                migration.refresh_bridge(invalid, {key:A}, {key:B})

    def test_owner_codes_never_forward_raw_errors(self):
        error = installed.coordinator.bridge.OwnerFailure
        self.assertEqual(installed.public_reason(error("acquire", "typed-broker")),
                         "installed-recovery-remote-agentops-acquire-typed-broker")
        self.assertNotIn("private", installed.public_reason(error("acquire", "/private")))

    def test_isolated_export_pack_is_attempt_local(self):
        source = b"""
def exports():
    need(cfg['executables'][str(module/'ocpp_csms/export_contract.py')] == sha(module/'ocpp_csms/export_contract.py',guard))
    need(hashlib.file_digest(pack,'sha256').hexdigest()==cfg['csms_package_sha256'])
    argv = ['/usr/bin/bwrap','--unshare-all','--clearenv','--uid','65534','--gid','65534','--cap-drop','ALL']
"""
        self.assertIn(b"_box_attempt.export_snapshot", migration.durable_scopes(source))
        with self.assertRaises(ValueError):
            migration.durable_scopes(source.replace(b"65534", b"0"))
        for current, other in ((A,B), (B,A)):
            attempt = self.attempt()
            attempt.derive(self.policy, self.now)
            module = Path("/fixture")
            attempt.observed[module/"ocpp_csms/export_contract.py"] = current
            self.assertTrue(attempt.export_snapshot(module, current))
            with self.assertRaisesRegex(ValueError, "resource-changed"):
                attempt.export_snapshot(module, other)

    def test_candidate_interpreter_uses_running_authority_only(self):
        prior = migration.migrate_site(self.site)
        check = f"""
    def offline(root, guard):
        python = root/'usr/bin/python3.11'
        need(sha(python, guard) == '{A}')
        need(sha(bridge, guard) == '{B}')
        need(receipt['valid_until'] > time.time())
"""
        check += """
    def exports():
        need(sha(module, guard) == expected)
"""
        result = migration.migrate_site(prior+check.encode(), recurring=True)
        lines = migration.review_gates(result)
        for key in ("interpreter", "remaining_literal", "export_comparison"):
            self.assertEqual(len(lines[key]), 1)
        self.assertNotIn(B, str(lines))
        self.assertIn(b"sha(python, guard) == _box_attempt.interpreter_digest(python)", result)
        self.assertIn(f"sha(bridge, guard) == '{B}'".encode(), result)
        self.assertIn(b"receipt['valid_until'] > time.time()", result)
        attempt = self.attempt()
        attempt.derive(self.policy, self.now)
        with self.assertRaisesRegex(ValueError, "interpreter-unverified"):
            attempt.interpreter_digest(Path("/fake/other"))

    def test_durable_measured_site_across_days(self):
        prior = migration.migrate_site(self.site).replace(b"    def verify_services():", b"""
    def disposition_proof(item):
        need(item['source_closure_reviewed'] is True and item['valid_until'] > time.time())
        need(item['dependency_scan_verified'] is True)
    def verify_services():""").replace(b"        rows = []", b"""
        record = cfg['client_only_consumers']
        need(record['complete'] is True and record['valid_until'] > time.time() and record['rows'])
        rows = []""").replace(b"return validate_identity,", b"return disposition_proof,")
        migrated = migration.migrate_site(prior, recurring=True)
        self.assertEqual(migrated.count(b"_box_attempt.review_scope("), 16)
        self.assertEqual(migrated.count(b"receipt['valid_until'] > time.time()"), 8)
        with self.assertRaises(ValueError):
            migration.migrate_site(prior.replace(b" > time.time()", b" > 0", 1), recurring=True)
        consumers = dict(valid_until=2, complete=True, rows=[
            dict(id="app", path="/config", reviewed_no_local_server=True)])
        reviewed = dict(source_closure_reviewed=True, offline_closure_verified=False,
                        valid_until=2, dependency_scan_verified=True)
        rows = [dict(path=f"/home/u{i}/"+suffix, reason=reason, evidence_sha256=A)
                for i in range(4) for suffix, reason in installed.selected.HOME_SUFFIXES.items()]
        base = installed.coordinator.assembly.base_capture
        audit = installed.selected.audit
        with patch.object(base, "verify_source_closure", return_value=True) as scan, \
             patch.object(audit, "Tree"), patch.object(audit, "postgres_client",
             return_value={"client_only": True}) as role:
            for day in (0, 1, 30):
                attempt = self.attempt()
                attempt.derive(self.policy, self.now+timedelta(days=day))
                attempt.content.update(dispositions=rows, postgres_client_only=True)
                attempt.bundle["plan"]["base_capture"] = {"strategy":"local-system-v1"}
                env = dict(_box_attempt=attempt, need=self.assertTrue, P=Path,
                           cfg={"client_only_consumers":consumers}, candidate=None)
                exec(migrated, env)
                disposition, _, client = env["_box_group_0"]({}, group="fixture")
                for row in rows:
                    disposition(dict(reviewed, **row))
                with patch.object(attempt, "resource", return_value=str(day)):
                    self.assertEqual(client(None, None, lambda: None), [["app", str(day)]])
            self.assertEqual(scan.call_count, 3)
            with self.assertRaisesRegex(ValueError, "disposition-review-invalid"):
                disposition(dict(reviewed, revoked=True))
            with self.assertRaisesRegex(ValueError, "disposition-review-invalid"):
                disposition(dict(reviewed, dependency_scan_verified=False))
            role.return_value = {"client_only":False}
            with self.assertRaisesRegex(ValueError, "client-role-unverified") as error:
                client(None, None, lambda: None)
            self.assertEqual(installed.public_reason(error.exception), "installed-recovery-client-role-unverified")
            attempt.closed = True
            with self.assertRaisesRegex(ValueError, "replayed"):
                disposition(reviewed)

    def test_upgrade_measured_client_proof_uses_anchored_reader(self):
        old = site_source()
        for _, before, after in migration.RULES:
            if before.startswith("need("):
                old = old.replace(before.encode(), after.encode())
        for _, before, after in migration.RESOURCE_RULES:
            old = old.replace(before.encode(), after.encode())
        upgraded = migration.migrate_site(old, recurring=True)
        self.assertEqual(upgraded, migration.migrate_site(site_source()))
        self.assertNotIn(b".resolve(", upgraded)
        self.assertNotIn(b"sha(restored", upgraded)

    def test_current_content_across_runs_and_candidate_integrity(self):
        live = self.directory/"live"
        candidate = self.directory/"candidate"
        live.mkdir()
        candidate.mkdir()
        paths = [Path("/tool"), Path("/unit"), Path("/conf")]
        cfg = {"executables": {"/tool": A}, "client_only_consumers": {"rows": [
            dict(id="consumer", path="/conf", reviewed_no_local_server=True)]}}
        def need(value):
            self.assertTrue(value)
        def sha(path, guard):
            guard()
            return c.raw_hash(path.read_bytes())
        self.record.pop("revisions")
        for revision in (b"first", b"second", b"third"):
            for path in paths:
                src = live/path.name
                src.write_bytes(revision)
                src.chmod(0o755)
                shutil.copy2(src, candidate/path.name)
            attempt = self.attempt()
            attempt.derive(self.policy, self.now)
            measure = attempt.measure
            def measured(root, *args):
                return measure(live if root == Path("/") else root, *args)
            attempt.measure = measured
            env = dict(P=Path, cfg=cfg, f=paths[1], need=need, sha=sha, candidate=candidate,
                       _box_attempt=attempt)
            exec(migration.migrate_site(self.site), env)
            identity, services, proof = env["_box_group_0"]({}, group="demo")
            identity()
            services()
            self.assertEqual(proof(None, None, lambda: None), [["consumer", c.raw_hash(revision)]])
            self.assertEqual(set(attempt.observed), set(paths))
            self.assertTrue(attempt.verify_resources(candidate))
            (candidate/"tool").write_bytes(b"corrupt")
            with self.assertRaisesRegex(ValueError, "candidate-mismatch"):
                attempt.verify_resources(candidate)
            (live/"unit").write_bytes(b"race")
            with self.assertRaisesRegex(ValueError, "resource-changed"):
                services()
        with self.assertRaisesRegex(ValueError, "identity-unsafe"):
            attempt.resource(Path("../unsafe"), "service")
        (live/"tool").chmod(0o777)
        with self.assertRaisesRegex(ValueError, "resource-changed"):
            attempt.resource(paths[0], "executable")
        (live/"tool").unlink()
        (live/"tool").symlink_to(live/"conf")
        with self.assertRaisesRegex(ValueError, "changed") as error:
            attempt.resource(paths[0], "executable")
        self.assertEqual(installed.public_reason(error.exception),
                         "installed-recovery-resource-changed-source-executable-0")

    def resource_fixture(self):
        attempt = self.attempt()
        attempt.derive(self.policy, self.now)
        attempt.bundle["plan"]["base_capture"] = dict(strategy="local-system-v1",
            native_sqlite=[], mutable_files=[], raw_sqlite_archives=[], runtime_ipc=[], swap=[])
        attempt.bundle["plan"]["mappings"] = []
        attempt.bundle["selection"]["bindings"] = []
        live = self.directory/"live"
        live.mkdir()
        unit = Path("/home/fixture/.config/systemd/user/demo.service")
        package = Path("/home/fixture/.local/share/demo")
        release = package/"releases/0123456789ab"
        suffix = Path("scripts/deploy/systemd/user")/unit.name
        paths = [
            ("/lib/systemd/system/network.service", "service", 0o644),
            ("/lib/systemd/system/login.service", "service", 0o644),
            (str(unit), "service", 0o644),
            ("/etc/systemd/system/worker.service", "service", 0o664),
            ("/etc/app/mail", "configuration", 0o640),
            ("/etc/reports/settings", "configuration", 0o660),
            ("/home/fixture/venv/module.py", "executable", 0o644),
        ]
        (live/"lib").symlink_to("usr/lib")
        for name, _, mode in paths:
            relative = Path(name).relative_to("/")
            target = live/relative
            if name == str(unit):
                target.parent.mkdir(parents=True)
                target.symlink_to(package/"current"/suffix)
                pointer = live/package.relative_to("/")/"current"
                pointer.parent.mkdir(parents=True)
                pointer.symlink_to(release)
                target = live/release.relative_to("/")/suffix
            if name.startswith("/lib/"):
                target = live/"usr"/relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(name.encode())
            target.chmod(mode)
        (live/"etc/app").chmod(0o775)
        measure = attempt.measure

        def measured(root, *args):
            return measure(live if root == Path("/") else root, *args)
        attempt.measure = measured
        return attempt, live, paths, unit, package, release/suffix

    def test_seven_resource_shapes_assembled_and_direct(self):
        attempt, live, paths, unit, package, target = self.resource_fixture()
        before = {p: installed.coordinator.card._stamp(p.lstat()) for p in live.rglob("*")}
        for name, kind, mode in paths:
            path = Path(name)
            self.assertEqual(attempt.resource(path, kind), c.raw_hash(name.encode()))
            info = (live/(target if path == unit else path).relative_to("/")).stat()
            self.assertEqual(attempt.observed[path][3][2:], (0o100000 | mode, info.st_uid, info.st_gid))
        self.assertEqual(len(attempt.observed[unit][3][1]), 2)
        assembly = self.directory/"assembly"
        direct = self.directory/"direct"
        shutil.copytree(live, assembly/"root", symlinks=True)
        shutil.copytree(live, direct, symlinks=True)
        # Exercise the installed wrapper after the existing custody verifier.
        raw = b"def build_authorities(*args): return {'assembled_verifier': lambda d, r: True}"
        with patch.object(installed, "_component_bytes", return_value={
                k: raw for k in ("site", "media", "root", "group-adapters")}):
            verify = installed._provider(raw, attempt=attempt)(attempt.bundle)["assembled_verifier"]
        for directory, status in ((assembly, "assembled-selected-candidate"), (direct, "direct-candidate")):
            self.assertTrue(verify(directory, dict(status=status)))
        self.assertEqual(before, {p: installed.coordinator.card._stamp(p.lstat()) for p in before})
        (assembly/"root/etc/reports/settings").chmod(0o640)
        with self.assertRaisesRegex(ValueError, "candidate-mismatch") as error:
            verify(assembly, dict(status="assembled-selected-candidate"))
        self.assertEqual(installed.public_reason(error.exception),
                         "installed-recovery-resource-candidate-mismatch-candidate-configuration-5")
        restored = direct/target.relative_to("/")
        restored.write_bytes(b"bad bytes")
        with self.assertRaisesRegex(ValueError, "candidate-mismatch"):
            verify(direct, dict(status="direct-candidate"))
        restored.write_bytes(str(unit).encode())
        # Same bytes and final path, different pointer text.
        pointer = direct/package.relative_to("/")/"current"
        pointer.unlink()
        pointer.symlink_to("releases/0123456789ab")
        with self.assertRaisesRegex(ValueError, "candidate-mismatch"):
            verify(direct, dict(status="direct-candidate"))
        pointer.unlink()
        pointer.symlink_to("/home/fixture/.local/share/demo/releases/0123456789ab")
        restored.unlink()
        with self.assertRaisesRegex(ValueError, "resource-missing"):
            verify(direct, dict(status="direct-candidate"))

    def test_current_numeric_ownership_is_preserved_without_chown(self):
        attempt, live, paths, *_ = self.resource_fixture()
        candidate = self.directory/"candidate"
        shutil.copytree(live, candidate, symlinks=True)
        system = installed.os
        original_stat, original_fstat = system.stat, system.fstat
        owners = {}
        for name, pair in (("etc/app/mail", (1234, 45)), ("etc/reports/settings", (0, 67))):
            for root in (live, candidate):
                owners[(root/name).stat().st_ino] = pair

        def adjusted(info):
            if info.st_ino not in owners:
                return info
            values = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
            values["st_uid"], values["st_gid"] = owners[info.st_ino]
            return SimpleNamespace(**values)

        with patch.object(system, "stat", lambda *a, **kw: adjusted(original_stat(*a, **kw))), \
             patch.object(system, "fstat", lambda fd: adjusted(original_fstat(fd))):
            for name, kind, _ in paths[4:6]:
                attempt.resource(Path(name), kind)
            self.assertTrue(attempt.verify_resources(candidate))
            for wrong in ((0, 45), (1234, 67)):
                owners[(candidate/"etc/app/mail").stat().st_ino] = wrong
                with self.assertRaisesRegex(ValueError, "candidate-mismatch"):
                    attempt.verify_resources(candidate)

    def test_refuse_alias_escape_exclusion_and_link_race(self):
        attempt, live, paths, unit, package, target = self.resource_fixture()
        alias = live/"lib"
        alias.unlink()
        alias.symlink_to("/run/state")
        with self.assertRaisesRegex(ValueError, "link-scope"):
            attempt.resource(Path(paths[0][0]), "service")
        attempt.content["exclude"].append(str(target.parent)+"/***")
        with self.assertRaisesRegex(ValueError, "link-scope"):
            attempt.resource(unit, "service")
        attempt.content["exclude"].pop()
        pointer = live/package.relative_to("/")/"current"
        pointer.unlink()
        pointer.symlink_to("../../../../../../etc")
        with self.assertRaisesRegex(ValueError, "link-scope"):
            attempt.resource(unit, "service")
        pointer.unlink()
        pointer.symlink_to("releases/0123456789ab")
        ticks = []
        def exchange():
            ticks.append(1)
            if len(ticks) == 2:
                pointer.unlink()
                pointer.symlink_to("releases/0123456789ab")
        with self.assertRaisesRegex(ValueError, "resource-changed"):
            attempt.resource(unit, "service", exchange)
        self.assertFalse(attempt.observed)
        attempt.resource(unit, "service")
        candidate = self.directory/"direct"
        shutil.copytree(live, candidate, symlinks=True)
        link = candidate/unit.relative_to("/")
        link.unlink()
        link.symlink_to(live/target.relative_to("/"))
        with self.assertRaisesRegex(ValueError, "candidate-mismatch") as error:
            attempt.verify_resources(candidate)
        self.assertEqual(installed.public_reason(error.exception),
                         "installed-recovery-resource-candidate-mismatch-candidate-service-0")
        link.unlink()
        link.symlink_to(unit)
        with self.assertRaisesRegex(ValueError, "candidate-mismatch"):
            attempt.verify_resources(candidate)

    def test_relative_configuration_links_follow_directory_stack(self):
        attempt, live, *_ = self.resource_fixture()
        (live/"area/sub").mkdir(parents=True)
        (live/"area/files").mkdir()
        (live/"area/files/value").write_bytes(b"right")
        (live/"area/sub/files").mkdir()
        (live/"area/sub/files/value").write_bytes(b"wrong")
        # A lexical normpath would choose the wrong file here.
        (live/"area/sub/redirect").symlink_to("../files")
        (live/"area/sub/settings").symlink_to("redirect/../files/./value")
        path = Path("/area/sub/settings")
        self.assertEqual(attempt.resource(path, "configuration"), c.raw_hash(b"right"))
        self.assertEqual(attempt.observed[path][3][0], Path("/area/files/value"))
        direct = self.directory/"direct"
        shutil.copytree(live, direct, symlinks=True)
        self.assertTrue(attempt.verify_resources(direct))
        cfg = dict(client_only_consumers=dict(rows=[
            dict(id="consumer", path=str(path), reviewed_no_local_server=True)]))
        env = dict(P=Path, cfg=cfg, need=self.assertTrue, candidate=direct, _box_attempt=attempt)
        exec(migration.migrate_site(self.site), env)
        proof = env["_box_group_0"]({}, group="demo")[2]
        self.assertEqual(proof(None, None, lambda: None), [["consumer", c.raw_hash(b"right")]])
        (direct/"area/files/value").write_bytes(b"bad")
        with self.assertRaisesRegex(ValueError, "candidate-mismatch"):
            attempt.verify_resources(direct)

    def test_selected_link_target_requires_matching_assembly_scope(self):
        attempt, live, *_ = self.resource_fixture()
        plan = attempt.bundle["plan"]
        del plan["base_capture"]
        plan["mappings"] = [dict(volume="root", source="entry", resource="data", destination="payload")]
        attempt.bundle["selection"]["bindings"] = [dict(id="data", selectors=[
            dict(id="entry", kind="directory", path="/payload")])]
        (live/"payload").mkdir()
        (live/"payload/report").write_bytes(b"ok")
        (live/"shortcut").symlink_to("/payload/report")
        self.assertEqual(attempt.resource(Path("/shortcut"), "executable"), c.raw_hash(b"ok"))
        (live/"outside").write_bytes(b"no")
        (live/"second").symlink_to("/outside")
        with self.assertRaisesRegex(ValueError, "link-scope"):
            attempt.resource(Path("/second"), "configuration")

    def test_base_omissions_and_above_root_are_never_link_targets(self):
        attempt, live, *_ = self.resource_fixture()
        plan = attempt.bundle["plan"]
        plan["base_capture"]["swap"] = ["/area/swap"]
        plan["base_capture"]["runtime_ipc"] = ["/area/socket"]
        plan["mappings"].append(dict(volume="root", source=".", resource="placeholder",
                                     destination="area/overlay"))
        attempt.bundle["selection"]["bindings"].append(dict(id="placeholder", selectors=[]))
        (live/"area").mkdir()
        for i, text in enumerate(("../proc/info", "swap", "socket", "overlay/item",
                                  "../../etc/app/mail", "/fixture/base_root/secret", "loop")):
            path = Path("/area")/str(i)
            (live/path.relative_to("/")).symlink_to(text)
            if text == "loop":
                (live/"area/loop").symlink_to("loop")
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "link-scope"):
                attempt.resource(path, "configuration")

    def test_diagnostics_are_closed(self):
        self.assertTrue(installed.public_reason(installed.Refused("owner-policy-revoked")).endswith("revoked"))
        self.assertNotIn("private", installed.public_reason(installed.Refused("private")))
        self.assertTrue(installed.public_reason(ValueError("no unique enrolled card")).endswith("wrong-target"))

    def test_history_rejects_changed_scope_and_base_checkpoint_reuse(self):
        template = self.document["template"]
        template["plan"]["base_capture"] = {}
        template.update(base_root="/stage/base-once-approved/root",
                        base_firmware="/stage/base-once-approved/firmware")
        paths = set()
        for _ in range(2):
            attempt = self.attempt()
            bundle = attempt.derive(self.policy, self.now)
            request = bundle["review"]["request_id"]
            paths.add(bundle["base_root"])
            self.assertEqual(bundle["base_root"], "/stage/base-once-approved-"+request+"/root")
            compact = installed._restoration_record(self.pin, bundle, template)
            self.assertNotIn("bundle", compact)
            self.assertEqual(installed.verify_history(self.document, compact, self.pin, request), bundle)
            with self.assertRaises(ValueError):
                installed.verify_history(self.document, dict(compact, scheduled_date="changed"), self.pin, request)
            saved = dict(dispatch_sha256=self.pin, authority_sha256=c.digest(self.record), bundle=bundle)
            self.assertEqual(installed.verify_history(self.document, saved, self.pin, request), bundle)
            bundle["base_root"] = template["base_root"]
            with self.assertRaisesRegex(ValueError, "owner-contract-changed"):
                installed.verify_history(self.document, saved, self.pin, request)
        self.assertEqual(len(paths), 2)

    def test_reobserve_exact_baseline_and_refuse_unknown(self):
        audit = c.runtime.assembly.generation.audit
        spec = dict(schema_version=1, source_node=c.BOX, scope="partial", generation="0"*32,
                    resources=[dict(id="helper", owner="gway-box", category="backup-tools",
                        stage="next-backup", kind="file-hash", selector={"path":"helper"}, disposition="required")])
        identity = dict(machine_sha256=A, root_uuid="old-root", boot_uuid="old-boot",
                        root_partuuid="old-root-part", boot_partuuid="old-boot-part")
        (self.directory/"helper").write_text("synthetic")
        tree = audit.Tree(self.directory, self.directory)
        baseline = audit.capture(spec, tree, identity=identity, deadline=float("inf"))
        evidence = dict(baseline=baseline)
        (self.directory/"helper").write_text("new")
        with patch.object(audit, "Tree", return_value=tree):
            installed.refresh_baseline(evidence, "1"*32, float("inf"))
            self.assertEqual(evidence["baseline"]["generation"], "1"*32)
            self.assertNotEqual(evidence["baseline"]["resources"], baseline["resources"])
            self.assertEqual(evidence["baseline_sha256"], audit.digest(evidence["baseline"]))
            (self.directory/"helper").unlink()
            with self.assertRaisesRegex(ValueError, "baseline-unavailable"):
                installed.refresh_baseline(evidence, "2"*32, float("inf"))

    def test_migrate_private_profile_and_pending_generation(self):
        # Two native system databases and explicit charging client-only mode.
        f = fixtures.groups.GroupTests("test_nine_groups_real_selected_stage_and_assembly_checks")
        f.setUp()
        self.addCleanup(f.doCleanups)
        f.add_system_sqlite()
        f.set_client_only_charging()
        bundle = self.bundle
        review, plan = bundle["review"], bundle["plan"]
        policy = json.loads(f.policy)
        policy["content"]["postgres_client_only"] = True
        self.policy = encode(policy)
        review["policy_sha256"] = c.raw_hash(self.policy)
        self.save("policy.json", self.policy)
        for field in ("inventory", "dependencies", "selection", "approval"):
            bundle[field] = f.bundle[field]
        # Graph ordering is private but the edges must match every real adapter.
        bundle["dependencies"]["groups"].reverse()
        bundle["selection"]["dependencies_sha256"] = c.digest(bundle["dependencies"])
        approval = bundle["approval"]
        approval["selection_sha256"] = c.digest(bundle["selection"])
        groups = {row["id"]: row["members"] for row in bundle["inventory"]["groups"]}
        resources = {}
        for row in approval["resources"]:
            resources[row["id"]] = dict(binding=row["binding_sha256"])
            row["owner_evidence_sha256"] = c.digest(resources[row["id"]])
        for row in approval["groups"]:
            name = row["id"]
            cfg = dict(group=name, selection=approval["selection_sha256"], valid_from=1, valid_until=2,
                       resources={k: resources[k] for k in groups[name]})
            self.save(name+".json", encode(cfg))
            row["owner_restore_evidence_sha256"] = c.digest(cfg)
        for field in ("inventory", "dependencies", "selection", "approval"):
            review[field+"_sha256"] = plan[field+"_sha256"] = c.digest(bundle[field])
        projection = review["budget"]["capacity_projection"]
        projection["metadata_bytes"] = 250000
        projection["resources"] = {k: projection["resources"]["csms"] for k in resources}
        plan["mappings"] = f.bundle["plan"]["mappings"]
        spec = dict(schema_version=1, source_node=c.BOX, generation=review["request_id"],
                    scope="partial", resources=[])
        rows = spec["resources"]
        for mapping in plan["mappings"]:
            binding = f.bindings[mapping["resource"]]
            if binding["method"] in ("sqlite", "sqlite-discovery"):
                selector = binding["selectors"][0]
                path = selector["path"].lstrip("/")
                mapping.update(source=selector["id"], destination=path)
                rows.append(dict(id=binding["id"], owner=binding["owner"], category="databases",
                                 stage="offline", kind="sqlite", selector={"path":path}, disposition="required"))
        while len(rows) < 128:
            key = "worktree-"+str(len(rows))
            rows.append(dict(id=key, owner="fixture", category="worktrees", stage="offline",
                             kind="git-head", selector={"path":key}, disposition="required"))
        for i in range(87):
            key = "observed-"+str(i)
            (self.directory/key).write_text("fresh")
            rows.append(dict(id=key, owner="fixture", category="backup-tools", stage="offline",
                             kind="file-hash", selector={"path":key}, disposition="required"))
        for i in range(12):
            key = "excluded-"+str(i)
            rows.append(dict(id=key, owner="fixture", category="excluded", stage="offline",
                             kind="exclusion", selector={"path":key, "reason":"generated"}, disposition="excluded"))
        baseline = dict(spec, spec_sha256=c.media.digest(spec), source_identity=dict(machine_sha256=A,
            root_uuid="old-root", boot_uuid="old-boot", root_partuuid="old-root-part", boot_partuuid="old-boot-part"),
            resources=[dict(row, expected=None if i < 128 else {"old":True}) for i,row in enumerate(rows)])
        old_manifest = {p: A for p in c.package.RECOVERY_RUNTIME_FILES}
        bundle["custody"]["runtime_manifest_sha256"] = c.media.digest(old_manifest)
        review["owner_runtime_sha256"] = installed._runtime_pin(bundle)
        plan.update(schema_version=2, generation_evidence=dict(baseline=baseline,
            baseline_sha256=c.media.digest(baseline), runtime_manifest=old_manifest,
            runtime_manifest_sha256=c.media.digest(old_manifest), parent_marker=None, parent_marker_sha256=None))
        review["assembly_plan_sha256"] = c.digest(plan)
        directory = self.directory/"review"
        directory.mkdir(mode=0o700)
        for path in self.directory.iterdir():
            if path.name in {"site.py","policy.json"} | {name+".json" for name in groups}:
                self.save("review/"+path.name, path.read_bytes())
        self.save("review/dispatch.json", encode(bundle))
        with patch.object(c,"source_inputs",side_effect=AssertionError):
            result = migration.migrate(directory, c.digest(bundle), self.modes, True)
        self.assertEqual((result["resources"], result["groups"]), (24, 9))
        pair = json.loads((directory/"recurring.draft.json").read_bytes())
        self.raw = pair["recovery-dispatch.json"].encode()
        self.pin = self.record["dispatch_sha256"] = c.raw_hash(self.raw)
        self.document = json.loads(self.raw)
        template = self.document["template"]
        for field in ("inventory", "dependencies", "selection", "approval"):
            self.assertEqual(template[field], bundle[field])
        manifest = template["plan"]["generation_evidence"]["runtime_manifest"]
        self.assertEqual(len(manifest), 34)
        self.assertEqual(c.media.digest(manifest), template["custody"]["runtime_manifest_sha256"])
        self.assertNotEqual(manifest, old_manifest)
        audit = c.runtime.assembly.generation.audit
        tree = audit.Tree(self.directory, self.directory)
        with patch.object(audit, "Tree", return_value=tree):
            for day in (0, 1):
                current = self.attempt().derive(self.policy, self.now+timedelta(days=day))
                installed._validate(current, self.policy, c.source_inputs()[2], "manual")
                compact = installed._restoration_record(self.pin, current, template)
                self.assertLess(len(encode(compact)), len(encode(current)))
                self.assertEqual(installed.verify_history(self.document, json.loads(encode(compact)),
                                 self.pin, current["review"]["request_id"]), current)
                data = current["plan"]["generation_evidence"]["baseline"]["resources"]
                self.assertEqual([r["expected"] for r in data[:128]], [None]*128)
                self.assertEqual(sum(r["disposition"]=="required" and bool(r["expected"]) for r in data), 87)
                self.assertEqual(sum(r["disposition"]=="excluded" for r in data), 12)
                self.assertNotIn("old", data[128]["expected"])
            (self.directory/"observed-0").unlink()
            with self.assertRaisesRegex(ValueError, "baseline-unavailable"):
                self.attempt().derive(self.policy, self.now)
        for row in bundle["inventory"]["resources"]:
            if row["id"] == "lcd-event-history":
                row["owner"] = "unsupported"
        self.save("review/dispatch.json", encode(bundle))
        with self.assertRaisesRegex(ValueError, "group evidence"):
            migration.migrate(directory, c.digest(bundle), self.modes)

    def test_migration_rejects_unsupported_dependency_and_new_resource(self):
        import copy
        for change in ("edge", "member"):
            bundle = copy.deepcopy(self.bundle)
            if change == "edge":
                next(g for g in bundle["dependencies"]["groups"] if g["id"]=="artifact-recovery")["requires"].pop()
            else:
                resource = dict(bundle["inventory"]["resources"][0], id="extra")
                bundle["inventory"]["resources"].append(resource)
                bundle["inventory"]["groups"][0]["members"].append("extra")
            self.save("dispatch.json", encode(bundle))
            with self.assertRaisesRegex(ValueError, "group evidence"):
                migration.migrate(self.directory, c.digest(bundle), self.modes)
