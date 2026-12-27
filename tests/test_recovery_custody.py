"""Disposable system/media admission. Never invoke mount, sudo or block I/O."""
from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import test_recovery_coordinator as fixtures
import test_recovery_installed as dispatch
import test_recovery_provider as sources

ROOT = Path(__file__).resolve().parents[1]
root = sources.load("owner_root", ROOT / "owners/components/root.py")
media = sources.load("owner_media", ROOT / "owners/components/media.py")
checker = sources.load("box_package_check", ROOT / "scripts/check-timer-install-target.py")
runtime = dispatch.installed.coordinator


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.f = dispatch.InstalledTests("test_manual_dispatch_real_coordinator")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.custody_review()
        self.bundle = self.f.bundle
        self.bundle["schema_version"] = 2
        self.bundle["provider_components"] = {name: "f"*64 for name in
            ("root", "media", "group-system-rebuild", "group-developer-continuation")}
        self.f.refresh()
        self.fixture = self.f.f
        self.deadline = time.monotonic() + 30
        self.review = self.bundle["review"]
        self.custody = self.bundle["custody"]

    def test_generation_machine_id_normalization_matches_audit(self):
        raw = b"0123456789abcdef0123456789abcdef"
        self.assertEqual(root._machine_digest(raw + b"\n", True), hashlib.sha256(raw).hexdigest())
        self.assertEqual(root._machine_digest(raw, True), hashlib.sha256(raw).hexdigest())
        self.assertEqual(root._machine_digest(raw + b"\n", False), hashlib.sha256(raw + b"\n").hexdigest())
        with self.assertRaises(ValueError):
            root._machine_digest(raw + b"\nextra", True)

    def test_review_binds_per_volume_capacity_and_blocks_prior_alias(self):
        dispatch.installed._custody_review(self.bundle)
        digest = dispatch.installed._runtime_pin(self.bundle)
        self.custody["target_projection"]["root"]["entries"] = True
        self.assertNotEqual(dispatch.installed._runtime_pin(self.bundle), digest)
        with self.assertRaises(ValueError):
            dispatch.installed._custody_review(self.bundle)
        self.custody["target_projection"]["root"]["entries"] = 20
        self.custody["prior_enrollment"] = self.bundle["enrollment"]
        with self.assertRaises(ValueError):
            dispatch.installed._custody_review(self.bundle)

    def test_prior_real_payload_and_verified_receipt_are_both_required(self):
        w = self.fixture.w
        archive = w.base / "prior"
        archive.mkdir()
        w.root.rename(archive / "root")
        w.firmware.rename(archive / "firmware")
        self.custody.update(prior_mount=str(archive), prior_enrollment=self.fixture.enrollment)
        actual = runtime.card.assembly(archive/"root", archive/"firmware",
                                       self.fixture.enrollment, self.deadline)
        record = {"schema_version": 1, "request_id": "1"*32, "status": "candidate-offline-verified",
                  "offline_fs_check_verified": True, "boot_tested": False, "production_last_good": False,
                  "review_sha256": "a"*64,
                  "execution_sha256": "e"*64, "assembly_sha256": runtime.digest(actual),
                  "assembly_receipt_sha256": "b"*64, "candidate_receipt_sha256": "c"*64}
        data = runtime.supervisor.canonical_json(record)
        receipt = archive / "completion.json"
        receipt.write_bytes(data)
        self.review["prior_generation_sha256"] = hashlib.sha256(data).hexdigest()
        media._verify_prior(runtime, self.bundle, self.deadline)
        receipt.write_bytes(data + b" ")
        with self.assertRaises(ValueError):
            media._verify_prior(runtime, self.bundle, self.deadline)
        receipt.write_bytes(data)
        (archive / "root/state.txt").write_text("changed")
        with self.assertRaises(ValueError):
            media._verify_prior(runtime, self.bundle, self.deadline)

    def test_legacy_prior_requires_external_pin_and_independent_content(self):
        w = self.fixture.w
        archive = w.base / "prior"
        archive.mkdir()
        w.root.rename(archive / "root")
        w.firmware.rename(archive / "firmware")
        self.custody.update(prior_mount=str(archive), prior_enrollment=self.fixture.enrollment,
                            prior_format="reviewed-legacy-v1")
        receipt = archive / "legacy-receipt"
        receipt.write_bytes(b"fixture original verification receipt")
        with self.assertRaises(ValueError):
            media._verify_prior(runtime, self.bundle, self.deadline)
        assembly = runtime.card.assembly(archive / "root",archive / "firmware",
                                         self.fixture.enrollment,self.deadline)
        independent = {"schema_version":1, "scope":"independent-reviewed-legacy-generation",
                       "box_id":"gway-001","machine_id_sha256":self.custody["machine_id_sha256"],
                       "legacy_receipt_sha256":hashlib.sha256(receipt.read_bytes()).hexdigest(),
                       "assembly_sha256":runtime.digest(assembly)}
        self.review["prior_generation_sha256"] = runtime.digest(independent)
        media._verify_prior(runtime, self.bundle, self.deadline)
        self.custody["prior_format"] = "box-completion-v1"
        with self.assertRaises(FileNotFoundError):
            media._verify_prior(runtime, self.bundle, self.deadline)
        self.custody["prior_format"] = "reviewed-legacy-v1"
        receipt.write_bytes(b"different")
        with self.assertRaises(ValueError):
            media._verify_prior(runtime, self.bundle, self.deadline)
        receipt.write_bytes(b"fixture original verification receipt")
        (archive / "root/state.txt").write_text("tampered")
        with self.assertRaises(ValueError):
            media._verify_prior(runtime, self.bundle, self.deadline)

    def test_legacy_mode_must_be_explicit_and_pinned(self):
        before = dispatch.installed._runtime_pin(self.bundle)
        self.custody["prior_format"] = "reviewed-legacy-v1"
        dispatch.installed._custody_review(self.bundle)
        self.assertNotEqual(before, dispatch.installed._runtime_pin(self.bundle))
        self.custody["prior_format"] = "auto"
        with self.assertRaises(ValueError):
            dispatch.installed._custody_review(self.bundle)

    def test_reject_prior_on_sibling_of_protected_or_target_disk(self):
        prior = self.fixture.w.base
        number = media._number(prior.lstat().st_dev)
        obs = copy.deepcopy(self.fixture.observation)
        # Never rely on the runner's temporary filesystem device number.
        for n, (item, _, _) in enumerate(runtime.card.media.flatten(obs)):
            item["maj:min"] = f"{os.major(prior.lstat().st_dev)+1}:{n}"
        device = runtime.card.media.match(self.bundle["enrollment"], obs)
        disk = copy.deepcopy(obs["blockdevices"][2])
        part = disk["children"][1]
        part.update(path="/dev/sdc1", ro=True, mountpoints=[str(prior)])
        part["maj:min"] = number
        disk.update(path="/dev/sdc", children=[part], ro=True)
        disk["maj:min"] = f"{os.major(prior.lstat().st_dev)+2}:80"
        obs["blockdevices"].append(disk)
        rows = media._mountinfo(f"5 1 {number} / {prior} ro - ext4 /dev/sdc1 ro")
        media._prior_device(runtime, prior, device, obs, rows)
        for target in obs["blockdevices"][:3]:
            foreign = copy.deepcopy(obs)
            foreign["blockdevices"].pop()
            foreign["blockdevices"][obs["blockdevices"].index(target)]["children"].append(part)
            with self.assertRaises(ValueError):
                media._prior_device(runtime, prior, device, foreign, rows)
        disk["ro"] = False
        with self.assertRaises(ValueError):
            media._prior_device(runtime, prior, device, obs, rows)

    def test_reuse_volume_does_not_follow_links_or_cross_device(self):
        path = self.fixture.w.dst_root
        outside = self.fixture.w.dst_fw / "protected"
        outside.write_bytes(b"retain")
        (path/"lost+found").mkdir()
        (path/"nested").mkdir()
        (path/"nested"/"link").symlink_to(outside)
        old = path/"nested"/"old"
        old.write_bytes(b"replace")
        number = media._number(path.stat().st_dev)
        with self.assertRaises(ValueError):
            media._volume(path, "wrong", lambda: None, remove=True)
        self.assertTrue(old.exists())
        def expired():
            raise TimeoutError
        with self.assertRaises(TimeoutError):
            media._volume(path, number, expired, remove=True)
        self.assertTrue(old.exists())
        media._volume(path, number, lambda: None, remove=True)
        self.assertEqual(list(path.iterdir()), [path/"lost+found"])
        self.assertEqual(outside.read_bytes(), b"retain")

    def test_replacement_special_inode_can_be_unlinked_only_explicitly(self):
        path = self.fixture.w.dst_root
        fifo = path/"historical-fifo"
        os.mkfifo(fifo)
        number = media._number(path.stat().st_dev)
        with self.assertRaises(ValueError):
            media._volume(path,number,lambda:None)
        self.assertEqual(media._volume(path,number,lambda:None,allow_special=True),0)
        media._volume(path,number,lambda:None,remove=True,allow_special=True)
        self.assertFalse(fifo.exists())

    def test_replacement_socket_is_unlinked_without_open(self):
        import socket
        try:
            sock=socket.socket(socket.AF_UNIX)
        except PermissionError:
            self.skipTest("local sandbox disallows sockets")
        with sock:
            path=self.fixture.w.dst_root
            sockpath=path/"old-socket"
            sock.bind(str(sockpath))
            number=media._number(path.stat().st_dev)
            self.assertEqual(media._volume(path,number,lambda:None,allow_special=True),0)
            media._volume(path,number,lambda:None,remove=True,allow_special=True)
            self.assertFalse(sockpath.exists())

    def test_autonomous_custody_accepts_future_empty_base_without_creation(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            parent=Path(d).resolve()
            state=parent/"state";state.mkdir()
            workspace=parent/"work";workspace.mkdir()
            base=parent/"base-once-new"
            bundle=dict(plan={"base_capture":{}},state=str(state),workspace=str(workspace),
                        base_root=str(base/"root"),base_firmware=str(base/"firmware"))
            evidence=dict(media._staging_evidence(bundle))
            self.assertEqual(evidence[base/"root"],parent)
            self.assertEqual(evidence[base/"firmware"],parent)
            self.assertFalse(base.exists())
            bundle["plan"]={}
            with self.assertRaises((ValueError,OSError)):
                list(media._staging_evidence(bundle))

    def test_reuse_pin_rechecked_before_mutation(self):
        paths = {"root": self.fixture.w.dst_root, "firmware": self.fixture.w.dst_fw}
        previous = paths["firmware"]/"previous"
        previous.write_bytes(b"old")
        owner = SimpleNamespace(single=False, enrollment=self.bundle["enrollment"], deadline=time.monotonic()+10,
                                parts=tuple(media._number(p.stat().st_dev) for p in
                                            (paths["firmware"], paths["root"])))
        self.bundle["review"]["replacement_sha256"] = runtime.card.replacement_digest(
            paths["root"], paths["firmware"], owner.enrollment, owner.deadline)
        projection = self.custody["target_projection"]
        media._check_capacity(runtime, self.bundle, paths, projection, owner)
        previous.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            media._check_capacity(runtime, self.bundle, paths, projection, owner)
        self.assertEqual(previous.read_bytes(), b"changed")

    def test_live_disposable_mount_binds_only_after_assembly_and_unwinds(self):
        self.bundle["plan"]["base_capture"]={"max_bytes":1024,"max_inodes":10}
        self.custody.update(prior_format="disposable-target-v1",prior_mount=None,prior_enrollment=None)
        self.review.update(disposable_target=True,single_reader=True,prior_generation_sha256=None)
        value=media.Custody(runtime,self.bundle,self.deadline,lambda:True)
        value.live=value.ready=True
        value.parts=("8:1","8:2")
        value.devices={"partition_device_numbers":value.parts}
        value.paths={}
        value._inspect=lambda **kw:True
        attempt=Path(self.bundle["workspace"])/("attempt-"+self.review["request_id"])
        attempt.mkdir(mode=0o700)
        pins={**value.devices,"disposable_target":True,**{k:self.review[k] for k in
             ("request_id","policy_sha256","selection_sha256","enrollment_sha256","prior_generation_sha256")}}
        @contextmanager
        def pair(mode):
            self.assertEqual(mode,"rw")
            value.allowed={n:(None,None,mode,None) for n in value.parts}
            try:
                yield value.paths
            finally:
                value.allowed.clear()
        value._pair=pair
        with self.assertRaisesRegex(InterruptedError,"after binding"):
            with value.writable(pins,self.deadline,lambda:True) as mount:
                self.assertEqual(mount.target_root,attempt/"assembly/root")
                self.assertEqual(mount.target_firmware,attempt/"assembly/firmware")
                self.assertNotIn("assembly_sha256",mount.recheck())
                observed={v:{"entries":1,"bytes":1} for v in ("root","firmware")}
                result=dict(assembly_sha256=runtime.digest(observed),execution_sha256="e"*64)
                value.bind_assembly(result,observed)
                self.assertEqual(mount.recheck()["assembly_sha256"],result["assembly_sha256"])
                with self.assertRaises(ValueError):
                    value.bind_assembly(result,observed)
                raise InterruptedError("after binding")
        self.assertFalse((attempt/"assembly").exists())
        self.assertFalse(value.allowed)
        self.assertFalse(mount.live)

    def test_live_root_limit_checked_before_any_writable_mount(self):
        self.review.update(disposable_target=True,single_reader=True,prior_generation_sha256=None)
        self.bundle["plan"]["base_capture"]={"max_bytes":2**60,"max_inodes":1}
        owner=SimpleNamespace(disposable=True)
        with self.assertRaises(ValueError):
            media._check_capacity(runtime,self.bundle,{"root":self.fixture.w.dst_root},
                                  self.custody["target_projection"],owner)

    def test_disposable_capacity_does_not_walk_or_hash_old_content(self):
        paths = {"root": self.fixture.w.dst_root, "firmware": self.fixture.w.dst_fw}
        old = paths["root"]/"unrelated"
        old.write_bytes(b"not a previous backup")
        self.custody.update(prior_format="disposable-target-v1", prior_mount=None, prior_enrollment=None)
        self.review.update(disposable_target=True, single_reader=True, prior_generation_sha256=None)
        dispatch.installed._custody_review(self.bundle)
        owner = SimpleNamespace(disposable=True)
        with patch.object(runtime.card,"replacement_digest",side_effect=AssertionError("old hash forbidden")), patch.object(media,"_volume",side_effect=AssertionError("old walk forbidden")):
            media._check_capacity(runtime,self.bundle,paths,self.custody["target_projection"],owner)
        self.assertTrue(old.exists())
        self.review["prior_generation_sha256"] = "f"*64
        with self.assertRaises(ValueError):
            dispatch.installed._custody_review(self.bundle)

    def test_disposable_clear_removes_entries_without_opening_files(self):
        path = self.fixture.w.dst_root
        old = path/"old"
        old.write_bytes(b"old")
        fifo=path/"fifo"
        os.mkfifo(fifo)
        (path/"lost+found").mkdir()
        (path/"lost+found"/"orphan").write_bytes(b"discardable")
        number=media._number(path.stat().st_dev)
        media._volume(path,number,lambda:None,remove=True,allow_special=True,disposable=True)
        self.assertEqual(list(path.iterdir()),[path/"lost+found"])
        self.assertFalse(any((path/"lost+found").iterdir()))

    def test_occupied_and_too_small_candidate(self):
        paths = {"root": self.fixture.w.dst_root, "firmware": self.fixture.w.dst_fw}
        projection = self.custody["target_projection"]
        media._check_capacity(runtime, self.bundle, paths, projection)
        projection["root"]["bytes"] = 2**62
        with self.assertRaises(ValueError):
            media._check_capacity(runtime, self.bundle, paths, projection)
        projection["root"]["bytes"] = 1
        previous = paths["firmware"] / "previous"
        previous.write_bytes(b"untouched")
        with self.assertRaises(ValueError):
            media._check_capacity(runtime, self.bundle, paths, projection)
        self.assertEqual(previous.read_bytes(), b"untouched")

    def test_task_exit_rechecks_entire_namespace_proof(self):
        name="/proc/55/task/56/ns/mnt"
        error=FileNotFoundError(2,"gone",name)
        with patch.object(media,"_namespace_scan",side_effect=[error,None]) as scan:
            media._namespaces({},{},"mnt",time.monotonic()+5)
        self.assertEqual(scan.call_count,2)
        for exc,count in [(error,3),(PermissionError(13,"denied",name),1),
                          (FileNotFoundError(2,"gone","/proc/1/ns/mnt"),1),
                          (ValueError("mounted"),1)]:
            with patch.object(media,"_namespace_scan",side_effect=exc) as scan:
                with self.assertRaises(type(exc)):
                    media._namespaces({},{},"mnt",time.monotonic()+5)
                self.assertEqual(scan.call_count,count)

    def test_namespace_missing_only_for_exited_task(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            task=Path(d)/"task"
            self.assertTrue(media._exited_task(task))
            task.mkdir()
            self.assertFalse(media._exited_task(task))
            (task/"stat").write_text("1 (weird) name) R 0 0")
            self.assertFalse(media._exited_task(task))
            (task/"stat").write_text("1 (weird) name) Z 0 0")
            self.assertTrue(media._exited_task(task))

    def test_mount_namespace_and_mount_identity(self):
        path = Path("/fixture/storage")
        line = "42 11 8:1 / /fixture/storage rw,nosuid,nodev,noexec - vfat /dev/sdb1 rw"
        allowed = {"8:1": (path, "vfat", "rw", "42")}
        rows = media._mountinfo(line)
        media._check_mounts(rows, ("8:1", "8:2"), allowed)
        for bad in (line.replace("42 ", "67 "), line.replace("noexec", "exec"),
                    line.replace(" - ", " shared:5 - "), line.replace("vfat","ext4"),
                    line.replace("/fixture/storage","/other"), line + "\n" + line,
                    line+"\n54 42 2:9 / /fixture/storage/child ro - ext4 /dev/other ro"):
            with self.subTest(row=bad), self.assertRaises(ValueError):
                media._check_mounts(media._mountinfo(bad), ("8:1","8:2"), allowed)
        with self.assertRaises(ValueError):
            media._check_mounts(rows, ("8:1",), {})
        with self.assertRaises(ValueError):
            media._private(path, media._mountinfo("11 1 1:1 / / rw shared:1 - ext4 /dev/a rw"))

    def test_current_mount_is_accepted_only_at_exact_path(self):
        device = runtime.card.media.match(self.bundle["enrollment"], self.fixture.observation)
        row = self.fixture.observation["blockdevices"][2]["children"][0]
        allowed = {row["maj:min"]: (Path("/fixture/storage"), "vfat", "rw", "42")}
        row["mountpoints"] = ["/fixture/storage"]
        media._normalized_observation(runtime, self.bundle["enrollment"], device,
                                      copy.deepcopy(self.fixture.observation), allowed)
        for value in (["/other"], [None], ["/fixture/storage","/also"]):
            row["mountpoints"] = value
            with self.assertRaises(ValueError):
                media._normalized_observation(runtime, self.bundle["enrollment"], device,
                                              copy.deepcopy(self.fixture.observation), allowed)

    def test_changed_uuid_from_direct_probe(self):
        part = self.bundle["enrollment"]["partitions"][0]
        raw = b"TYPE=vfat\nUUID=1234-5678\nPART_ENTRY_UUID=12345678-01\nPART_ENTRY_NUMBER=1\n"
        with patch.object(media.subprocess, "run", return_value=SimpleNamespace(stdout=raw)) as run:
            media._probe(18, part, 10)
            self.assertEqual(run.call_args.kwargs["pass_fds"], (18,))
            run.return_value.stdout = raw.replace(b"1234-5678", b"1234-5679")
            with self.assertRaises(ValueError):
                media._probe(18, part, 10)

    def test_remote_deployment_allowlist(self):
        # arthexis/gway-remote 45e2af0 scripts/deploy-gway-box-timer.py
        # checks the exact ordered FILES tuple before invoking Ansible.
        raw = json.dumps(checker.RECOVERY_RUNTIME_FILES, separators=(",", ":")).encode("ascii")
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "92cd9cd02002d134ee3a86feefe3dc2705c940a6b240466852df69ece2bb9f3f")

    def test_runtime_manifest_and_board_checks(self):
        self.assertEqual(root.RECOVERY_RUNTIME_FILES, checker.RECOVERY_RUNTIME_FILES)
        with patch.object(root.subprocess,"run",return_value=SimpleNamespace(stdout=b"throttled=0x0\n")) as run, \
                patch.object(Path, "read_text", side_effect=["cpu-thermal", "55000", "cpu-thermal", "70000"]):
            root._power(70000, 2)
            with self.assertRaises(ValueError):
                root._power(70000, 2)
            for data in (b"throttled=0x1", b"throttled=0x10000", b"unknown"):
                run.return_value.stdout = data
                with self.assertRaises(ValueError):
                    root._power(70000, 2)

    def test_custody_refuses_early_repeat_or_unbound_writable_access(self):
        value = media.Custody(runtime, self.bundle, self.deadline, lambda: True)
        value.live = value.ready = True
        value.devices = {"prior_device_number": "9:1"}
        value._inspect = lambda **kwargs: True
        with self.assertRaises(ValueError):
            with value.writable({}, self.deadline, lambda: True):
                self.fail()
        actual = {"root":{"bytes":1,"entries":1}, "firmware":{"bytes":1,"entries":1}}
        result = {"execution_sha256":"d"*64, "assembly_sha256":runtime.digest(actual)}
        value.bind_assembly(result, actual)
        for pins, guard in (({},lambda:True), (value.binding,lambda:False)):
            with self.assertRaises(ValueError):
                with value.writable(pins, self.deadline, guard):
                    self.fail()
        value._preflight = lambda projection: (_ for _ in ()).throw(ValueError("occupied"))
        with self.assertRaisesRegex(ValueError, "occupied"):
            with value.writable(value.binding, self.deadline, lambda:True):
                self.fail()
        with self.assertRaises(ValueError):
            with value.writable(value.binding, self.deadline, lambda:True):
                self.fail()

    def test_direct_candidate_bound_to_exact_writable_mounted_pair(self):
        import tempfile
        value = media.Custody(runtime, self.bundle, self.deadline, lambda: True)
        with tempfile.TemporaryDirectory(dir="/dev/shm") as other:
            root_path = self.fixture.w.root.resolve()
            firmware = Path(other).resolve()
            value.paths = {"root": root_path, "firmware": firmware}
            value.parts = tuple(media._number(path.stat().st_dev)
                                for path in (firmware, root_path))
            self.assertNotEqual(*value.parts)
            value.allowed = {number: (path, kind, "rw", idx)
                             for idx, (number, path, kind) in enumerate(zip(
                                 value.parts, (firmware, root_path), ("vfat", "ext4")))}
            result = dict(request_id="d"*32, policy_sha256="a"*64,
                          selection_sha256="b"*64, execution_sha256="c"*64,
                          assembly_sha256="e"*64)
            value.binding = dict(result)
            value.used = True
            with patch.object(value, "recheck", return_value={}):
                self.assertTrue(value.verify_candidate_paths(root_path, firmware, result))
                for args in ((firmware, firmware, result),
                             (root_path, firmware, dict(result, execution_sha256="f"*64))):
                    with self.assertRaises(ValueError):
                        value.verify_candidate_paths(*args)
                value.allowed[value.parts[0]] = (firmware, "vfat", "ro", 0)
                with self.assertRaises(ValueError):
                    value.verify_candidate_paths(root_path, firmware, result)

    def test_held_guard_cannot_be_replayed_or_lost_during_capture(self):
        flags = {"installed_identity_verified": True, "owner_coverage_verified": True,
                 "customer_impact_clear": True}

        @contextmanager
        def owner(pins, deadline):
            class Proof:
                def recheck(self):
                    return {**pins, **flags}
            yield Proof()

        @contextmanager
        def custody(deadline, check):
            self.assertTrue(check())
            yield fixtures.Proof({"prior_device_number":"9:1","target_device_number":"8:16",
                                  "partition_device_numbers":("8:1","8:2"),
                                  "protected_device_numbers":("179:0","179:2","8:0","8:9")})

        groups = {row["id"]:(owner,lambda *a:True) for row in self.bundle["inventory"]["groups"]}
        api = root.build_authorities(self.bundle,runtime=runtime,hold_custody=custody,guards=groups)
        pins = {key:self.review[key] for key in ("owner_runtime_sha256","enrollment_sha256",
                                                 "prior_generation_sha256")}
        pins["review_sha256"] = runtime.digest(self.review)
        with patch.object(root,"_identity"), patch.object(root,"_power"), \
             patch.object(root,"_reviewed_policy",return_value={}):
            with self.assertRaises(ValueError):
                with api["root_scope"](pins) as held:
                    self.assertTrue(held.recheck()["customer_impact_clear"])
                    flags["customer_impact_clear"] = False
                    held.recheck()
            flags["customer_impact_clear"] = True
            with self.assertRaises(ValueError):
                held.recheck()

    def test_mount_cleanup_and_replacement_refusal(self):
        value = media.Custody(runtime, self.bundle, self.deadline, lambda:True)
        path = self.fixture.w.dst_fw
        number = media._number(path.lstat().st_dev)
        value.opened = {number:(19,)}
        value.namespace = "mnt:[fixture]"
        value._inspect = lambda **kw: True
        base = "1 0 1:1 / / rw - ext4 /dev/fixture rw"
        line = f"42 1 {number} / {path} ro,nosuid,nodev,noexec - vfat /dev/fixture1 ro"
        for changed in (False, True):
            after = line.replace("42 ", "99 ") if changed else line
            with patch.object(media,"_mount") as mount, patch.object(media,"_unmount") as unmount, \
                    patch.object(media,"_text",side_effect=[base,line,after]), \
                    patch.object(media.os,"readlink",return_value=value.namespace):
                with self.assertRaises(ValueError if changed else RuntimeError):
                    with value._partition(number,"vfat","ro",path):
                        raise RuntimeError("interruption")
                mount.assert_called_once_with(19,path,"vfat","ro")
                if changed:
                    unmount.assert_not_called()
                else:
                    unmount.assert_called_once_with(path)
                    self.assertFalse(value.allowed)

    def test_second_partition_failure_unwinds_first(self):
        value = media.Custody(runtime,self.bundle,self.deadline,lambda:True)
        value.parts = ("8:1","8:2")
        value.paths = {"firmware":self.fixture.w.dst_fw,"root":self.fixture.w.dst_root}
        events = []
        @contextmanager
        def partition(number, fs, mode, path):
            events.append(("enter",number))
            if number == "8:2":
                raise OSError("second mount")
            try:
                yield
            finally:
                events.append(("exit",number))
        value._partition = partition
        with self.assertRaises(OSError):
            with value._pair("ro"):
                self.fail()
        self.assertEqual(events,[("enter","8:1"),("enter","8:2"),("exit","8:1")])

    def test_device_sequence_reuse_blocks_before_mount(self):
        value = media.Custody(runtime, self.bundle, self.deadline, lambda: True)
        value.live = True
        value.prior_fd, value.prior_seq = 16, 45
        value.previous = ("9:1", "/dev/fixture-prior", "42", 1, "9:0", 900)
        value.opened = {"8:1":(17,Path("/dev/fixture"),200,44)}
        with patch.object(media,"_block",return_value=45), patch.object(media,"_mount") as mount:
            with self.assertRaises(ValueError):
                value._inspect()
            mount.assert_not_called()

    def test_mount_guard_loss_blocks_first_writable_effect(self):
        value = media.Custody(runtime, self.bundle, self.deadline, lambda: True)
        value._inspect = lambda **kw: True
        value.mount_guard = lambda: False
        with patch.object(media,"_text",return_value="1 0 1:1 / / rw - ext4 /dev/fixture rw"), \
                patch.object(media,"_mount") as mount:
            with self.assertRaises(ValueError):
                with value._partition("8:1","vfat","rw",self.fixture.w.dst_fw):
                    self.fail()
            mount.assert_not_called()

    def test_swap_and_holders_block_use(self):
        header = "Filename Type Size Used Priority\n"
        with patch.object(Path, "iterdir", return_value=iter([Path("dm-0")])):
            with self.assertRaises(ValueError):
                media._holders_swap(["8:1"])
        with patch.object(Path, "iterdir", return_value=iter([])), \
                patch.object(media,"_text",return_value=header + "/dev/fixture partition 1 0 -1\n"), \
                patch.object(Path, "stat", return_value=SimpleNamespace(st_mode=0o060600,st_rdev=os.makedev(8,1))):
            with self.assertRaises(ValueError):
                media._holders_swap(["8:1"])

    def test_real_provider_components_through_entire_disposable_transaction(self):
        f, owner, bundle = self.f, self.fixture, self.bundle
        f.provider = (ROOT/"owners/recovery-provider.py").read_bytes()
        bundle["provider_sha256"] = hashlib.sha256(f.provider).hexdigest()
        sources_by_name = {name: (ROOT/"owners/components"/(name+".py")).read_bytes()
                           for name in ("root","media")}
        for group in ("system-rebuild","developer-continuation"):
            sources_by_name["group-"+group] = b"# disposable group code"
        bundle["provider_components"] = {k:hashlib.sha256(v).hexdigest() for k,v in sources_by_name.items()}
        f.refresh()
        f.loader = dispatch.installed._provider
        checks = []

        @contextmanager
        def admission(pins, deadline):
            checks.append(pins["group"])
            yield fixtures.Proof({**pins, "installed_identity_verified":True,
                                  "owner_coverage_verified":True, "customer_impact_clear":True})

        def component(group):
            return lambda b: {"scope":lambda directory,attempt,held:f.group_scope(group,directory,attempt,held),
                              "verify":owner.f.kw["verifiers"][group],"sqlite_sets":[],
                              "captures":{"history":owner.f.capture_history} if group=="developer-continuation" else {},
                              "hold_admission":admission,"verify_assembled":lambda path,result,end:owner.assembled(path,result)}

        @contextmanager
        def hold(value):
            value.live = value.ready = True
            value.devices = {"prior_device_number":"9:1","target_device_number":"8:16",
                             "partition_device_numbers":("8:1","8:2"),
                             "protected_device_numbers":("179:0","179:2","8:0","8:9")}
            value.parts = ("8:1","8:2")
            value._inspect = lambda **options: value.guard()
            value._preflight = lambda p: checks.append("ro")
            @contextmanager
            def pair(mode):
                self.assertTrue(value.mount_guard())
                value.allowed = {dev:(None, None, mode, None) for dev in value.parts}
                checks.append(mode)
                try:
                    yield {"root":owner.w.dst_root, "firmware":owner.w.dst_fw}
                finally:
                    value.allowed.clear()
                    checks.append("unmounted")
            value._pair = pair
            yield value

        original = dispatch.installed._compile_builder
        def compile_component(raw, path):
            if path.stem.startswith("group-"):
                return component(path.stem[6:])
            builder = original(raw, path)
            if path.stem == "root":
                builder.__globals__.update(_identity=lambda *a:None, _power=lambda *a:None,
                                           _reviewed_policy=lambda *a:{})
            if path.stem == "media":
                builder.__globals__["Custody"].hold = hold
            return builder

        with patch.object(dispatch.installed,"_read",side_effect=lambda path,**kw:sources_by_name[path.stem]), \
                patch.object(dispatch.installed,"_compile_builder",side_effect=compile_component):
            outcome = f.dispatch()
        self.assertEqual(outcome["status"],"candidate-offline-verified")
        self.assertEqual(checks, ["system-rebuild","developer-continuation","ro","rw","unmounted"])
        self.assertFalse(outcome["boot_tested"])
        self.assertFalse(outcome["production_last_good"])


if __name__ == "__main__":
    unittest.main()
