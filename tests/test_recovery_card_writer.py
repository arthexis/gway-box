import importlib.util
import os
from pathlib import Path
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("writer", ROOT/"scripts/recovery-card-writer.py")
writer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(writer)


class WriterTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name).resolve()
        self.root, self.firmware, self.state, self.dst_root, self.dst_fw = (
            self.base/name for name in ("root", "firmware", "state", "dst-root", "dst-fw"))
        for path in (self.root,self.firmware,self.state,self.dst_root,self.dst_fw):
            path.mkdir(mode=0o700)
        self.media = {"schema_version":1, "box_id":"gway-001", "size_bytes":250000000,
            "model":"fixture", "reader_serial":"fixture-reader", "partitions":[
                {"number":1,"size_bytes":10000000,"fstype":"vfat","uuid":"1234-5678","partuuid":"12345678-01"},
                {"number":2,"size_bytes":200000000,"fstype":"ext4","uuid":"12345678-1234-1234-1234-123456789abc","partuuid":"12345678-02"}]}
        (self.root/"etc").mkdir()
        (self.root/"etc/fstab").write_text("PARTUUID=12345678-02 / ext4 defaults 0 1\nPARTUUID=12345678-01 /boot/firmware vfat defaults 0 2\n")
        (self.root/"usr/lib/systemd").mkdir(parents=True)
        init=self.root/"usr/lib/systemd/systemd"
        init.write_bytes(b"\x7fELF\x02\x01"+b"\x00"*12+(183).to_bytes(2,"little")+b"fixture")
        init.chmod(0o755)
        (self.root/"state.txt").write_text("private fixture")
        (self.root/"link").symlink_to("state.txt")
        (self.firmware/"cmdline.txt").write_text("root=PARTUUID=12345678-02 rootwait\n")
        (self.firmware/"config.txt").write_text("arm_64bit=1\n")
        (self.firmware/"kernel8.img").write_bytes(b"fixture kernel")
        self.pins = dict.fromkeys(writer.BINDINGS, "a"*64)
        self.pins["request_id"] = "b"*32
        self.pins["enrollment_sha256"] = writer.media.digest(writer.media.normalize_enrollment(self.media))
        self.refresh()
        self.witness={**self.pins, **dict.fromkeys(writer.HELD,True),
                      "partition_device_numbers":("8:1","8:2"),
                      "protected_device_numbers":("179:2","8:9"), "prior_device_number":"9:1"}
        owner=self
        class Proof:
            def recheck(self):
                return owner.witness
        self.proof=Proof()
        self.effects=[]
        # Synthetic partition device bindings must never coincidentally
        # equal the CI runner's actual temporary filesystem st_dev. Keep
        # the production overlap guard enabled.
        fixture_device = self.base.lstat().st_dev
        self.mount_patch=patch.object(writer,"_target_mount",side_effect=lambda p,n,k,r:
                                     (fixture_device+(1 if k=="vfat" else 2), 21 if k=="vfat" else 22))
        self.mount_patch.start()
        self.addCleanup(self.mount_patch.stop)

    def refresh(self):
        assembled=writer.assembly(self.root,self.firmware,self.media,time.monotonic()+10)
        self.pins["assembly_sha256"]=writer.supervisor.digest(writer.supervisor.canonical_json(assembled))

    def copy(self, source, target, firmware, remaining, *bindings):
        self.effects.append("copy")
        shutil.copytree(source,target,dirs_exist_ok=True,symlinks=True)

    def sync(self, path):
        self.effects.append("sync")

    def run_write(self, **kwargs):
        return writer._write_candidate(self.state,self.root,self.firmware,self.dst_root,self.dst_fw,
                    enrollment=self.media,pins=self.pins,
                    partition_device_numbers=("8:1","8:2"),protected_device_numbers=("179:2","8:9"),
                    prior_devno="9:1",proof=self.proof,timeout=20,reserve_bytes=1,reserve_inodes=1,
                    mount_rows=lambda:[],copy=self.copy,sync=self.sync,**kwargs)

    def replacement(self):
        old = self.dst_root / "old"
        old.write_bytes(b"old generation")
        digest = writer.replacement_digest(self.dst_root, self.dst_fw, self.media, time.monotonic()+10)
        self.witness.update(replacement_sha256=digest, replacement_authorized=True,
                            post_prepare_capacity_verified=True)
        def prepare(pin, check, deadline):
            check()
            self.assertEqual(pin, digest)
            self.assertTrue((self.state/("candidate-"+self.pins["request_id"])/"intent.json").is_file())
            old.unlink()
        self.proof.prepare_replacement = prepare
        return old, digest

    def test_replacement_specials_are_metadata_only_and_not_new_candidate(self):
        fifo = self.dst_root / "old-fifo"
        os.mkfifo(fifo)
        first = writer.replacement_digest(self.dst_root, self.dst_fw, self.media, time.monotonic()+10)
        with self.assertRaisesRegex(ValueError, "unsupported staged filesystem object"):
            writer.manifest(self.dst_root, firmware=False, deadline=time.monotonic()+10)
        fifo.chmod(0o600)
        second = writer.replacement_digest(self.dst_root, self.dst_fw, self.media, time.monotonic()+10)
        self.assertNotEqual(first, second)
        self.assertTrue(fifo.exists())

    def test_replacement_socket_metadata_never_opened(self):
        import socket
        try:
            sock=socket.socket(socket.AF_UNIX)
        except PermissionError:
            self.skipTest("local sandbox disallows sockets")
        with sock:
            sockpath = self.dst_root / "old-socket"
            sock.bind(str(sockpath))
            first = writer.replacement_digest(self.dst_root, self.dst_fw, self.media, time.monotonic()+10)
            with self.assertRaisesRegex(ValueError, "unsupported staged filesystem object"):
                writer.manifest(self.dst_root, firmware=False, deadline=time.monotonic()+10)
            self.assertEqual(first,writer.replacement_digest(self.dst_root,self.dst_fw,self.media,time.monotonic()+10))

    def test_explicit_replacement(self):
        old, digest = self.replacement()
        result = self.run_write(replacement_sha256=digest)
        self.assertEqual(result["replacement_sha256"], digest)
        self.assertFalse(old.exists())
        self.assertFalse(result["backup_admitted"])

    def test_replacement_rejects_changed_payload_and_missing_authority(self):
        old, digest = self.replacement()
        self.witness["replacement_authorized"] = False
        with self.assertRaises(writer.Deferred):
            self.run_write(replacement_sha256=digest)
        self.assertTrue(old.exists())
        self.witness["replacement_authorized"] = True
        (self.dst_fw/"foreign").write_bytes(b"changed")
        with self.assertRaises(writer.Deferred):
            self.run_write(replacement_sha256=digest)
        self.assertTrue(old.exists())
        self.assertFalse(self.effects)

    def test_incomplete_preparation_never_copies(self):
        old, digest = self.replacement()
        self.proof.prepare_replacement = lambda *args: None
        with self.assertRaises(writer.Deferred):
            self.run_write(replacement_sha256=digest)
        self.assertTrue(old.exists())
        self.assertNotIn("copy", self.effects)

    def test_actual_payload_copy_verification_and_receipt(self):
        result=self.run_write()
        self.assertEqual(result["status"],"candidate-filesystems-verified")
        self.assertFalse(result["boot_tested"])
        self.assertFalse(result["production_last_good"])
        self.assertTrue(result["prior_generation_preserved"])
        self.assertEqual(self.effects,["copy","sync","copy","sync"])
        self.assertEqual((self.dst_root/"state.txt").read_text(),"private fixture")
        self.assertTrue((self.dst_root/"link").is_symlink())
        self.assertFalse((self.state/("candidate-"+self.pins["request_id"])/"receipt.json").is_file())
        with self.assertRaises(ValueError):
            self.run_write()

    def disposable(self):
        self.pins["prior_generation_sha256"] = None
        self.witness.update(prior_generation_sha256=None, prior_device_number=None,
                            disposable_target=True, disposable_target_authorized=True,
                            single_reader_authorized=True, post_prepare_capacity_verified=True)
        old = self.dst_root / "obsolete"
        old.write_bytes(b"irrelevant former data")
        def prepare(pin, check, deadline):
            self.assertEqual(pin, self.pins["enrollment_sha256"])
            self.assertTrue((self.state / ("candidate-" + self.pins["request_id"]) / "intent.json").is_file())
            check()
            old.unlink(missing_ok=True)
        self.proof.prepare_disposable = prepare
        return old

    def write_disposable(self):
        return writer._write_candidate(self.state,self.root,self.firmware,self.dst_root,self.dst_fw,
                    enrollment=self.media,pins=self.pins,
                    partition_device_numbers=("8:1","8:2"),protected_device_numbers=("179:2","8:9"),
                    prior_devno=None,proof=self.proof,timeout=20,reserve_bytes=1,reserve_inodes=1,
                    mount_rows=lambda:[],copy=self.copy,sync=self.sync,single_reader=True,disposable_target=True)

    def test_disposable_no_prior_no_old_content_hash(self):
        old = self.disposable()
        with patch.object(writer,"replacement_digest",side_effect=AssertionError("old content hash forbidden")):
            outcome = self.write_disposable()
        self.assertFalse(old.exists())
        self.assertTrue(outcome["disposable_target"])
        self.assertIsNone(outcome["prior_generation_sha256"])
        self.assertFalse(outcome["prior_generation_preserved"])
        self.assertEqual(outcome["status"],"candidate-filesystems-verified")

    def test_disposable_missing_authority_no_write(self):
        old = self.disposable()
        self.witness["disposable_target_authorized"] = False
        with self.assertRaises(writer.Deferred):
            self.write_disposable()
        self.assertTrue(old.exists())
        self.assertFalse(self.effects)
        self.assertFalse(any(self.state.iterdir()))

    def test_disposable_wrong_target_no_write(self):
        old = self.disposable()
        self.witness["partition_device_numbers"] = ("8:7","8:8")
        with self.assertRaises(writer.Deferred):
            self.write_disposable()
        self.assertTrue(old.exists())
        self.assertFalse(self.effects)

    def test_disposable_interrupted_clear_retains_intent_no_replay(self):
        old = self.disposable()
        def fail(*args):
            old.unlink()
            raise OSError("interrupted")
        self.proof.prepare_disposable = fail
        with self.assertRaises(OSError):
            self.write_disposable()
        self.assertFalse(self.effects)
        self.assertFalse((self.state/("candidate-"+self.pins["request_id"])/"receipt.json").exists())
        with self.assertRaises(FileExistsError):
            self.write_disposable()

    def test_existing_target_preserved(self):
        old=self.dst_root/"old-good"
        old.write_text("previous")
        with self.assertRaises(ValueError):
            self.run_write()
        self.assertEqual(old.read_text(),"previous")
        self.assertEqual(self.effects,[])

    def test_missing_prior_guard_prevents_write(self):
        self.witness["prior_generation_independent"]=False
        with self.assertRaises(ValueError):
            self.run_write()
        self.assertEqual(self.effects,[])
        self.assertFalse(any(self.state.iterdir()))

    def test_bad_boot_reference_no_write(self):
        (self.firmware/"cmdline.txt").write_text("root=/dev/mmcblk0p2\n")
        with self.assertRaises(ValueError):
            self.run_write()
        self.assertEqual(self.effects,[])

    def test_assembly_changed_no_write(self):
        (self.root/"state.txt").write_text("changed")
        with self.assertRaises(ValueError):
            self.run_write()
        self.assertEqual(self.effects,[])

    def test_missing_after_write_intent_never_retries_or_certifies(self):
        calls=[]
        def missing(*args,**kwargs):
            calls.append(True)
            raise FileNotFoundError(2,"missing sealed input")
        self.copy=missing
        with self.assertRaises(FileNotFoundError):
            self.run_write()
        self.assertEqual(calls,[True])
        journal=self.state/("candidate-"+self.pins["request_id"])
        self.assertTrue((journal/"intent.json").exists())
        self.assertFalse((journal/"receipt.json").exists())

    def test_copy_corruption_leaves_only_intent(self):
        original=self.copy
        def damaged(source,target,firmware,*rest):
            original(source,target,firmware,*rest)
            if not firmware:
                (target/"state.txt").write_text("corrupt")
        self.copy=damaged
        with self.assertRaises(ValueError):
            self.run_write()
        journal=self.state/("candidate-"+self.pins["request_id"])
        self.assertTrue((journal/"intent.json").exists())
        self.assertFalse((journal/"receipt.json").exists())

    def test_timestamp_replay_preserves_nanoseconds_and_symlink(self):
        shutil.copytree(self.root,self.dst_root,dirs_exist_ok=True,symlinks=True)
        file=self.dst_root/"state.txt"
        link=self.dst_root/"link"
        os.utime(file,ns=(1000000000,1000000000))
        os.utime(link,ns=(1000000000,1000000000),follow_symlinks=False)
        src=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
        dst=os.open(self.dst_root,os.O_RDONLY|os.O_DIRECTORY)
        try:
            writer._restore_mtimes(src,dst,time.monotonic()+10)
        finally:
            os.close(dst)
            os.close(src)
        self.assertEqual(file.lstat().st_mtime_ns,(self.root/"state.txt").lstat().st_mtime_ns)
        self.assertEqual(link.lstat().st_mtime_ns,(self.root/"link").lstat().st_mtime_ns)

    @unittest.skipUnless(Path("/usr/bin/rsync").is_file(), "rsync not installed in local tool environment")
    def test_real_rsync_copy_by_pinned_directory_descriptors(self):
        deadline=time.monotonic()+20
        for source,target,firmware in ((self.root,self.dst_root,False),(self.firmware,self.dst_fw,True)):
            before=writer.manifest(source,firmware=firmware,deadline=deadline)
            src,dst=source.lstat(),target.lstat()
            writer._copy(source,target,firmware,10,(src.st_dev,src.st_ino),(dst.st_dev,dst.st_ino))
            after=writer.manifest(target,firmware=firmware,deadline=deadline)
            if before!=after:
                # Only disposable fixture metadata is reported on mismatch,
                # allowing us to diagnose another precision/metadata problem
                # without weakening the full manifest comparison.
                for rel in (".", "etc", "state.txt", "link", "usr/lib/systemd/systemd"):
                    a,b=source/rel,target/rel
                    if os.path.lexists(a) and os.path.lexists(b):
                        ai,bi=a.lstat(),b.lstat()
                        print("fixture",rel,[(x.st_mode,x.st_uid,x.st_gid,x.st_mtime_ns) for x in (ai,bi)],
                              writer._xattrs(a),writer._xattrs(b))
            self.assertEqual(after,before)

    def test_fat_collision_and_external_hardlink_reject(self):
        (self.firmware/"CONFIG.TXT").write_text("collision")
        with self.assertRaises(ValueError):
            writer.manifest(self.firmware,firmware=True,deadline=time.monotonic()+10)
        os.link(self.root/"state.txt",self.base/"outside")
        with self.assertRaises(ValueError):
            writer.manifest(self.root,firmware=False,deadline=time.monotonic()+10)


if __name__ == "__main__":
    unittest.main()
