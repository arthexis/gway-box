"""Autonomous base generation against disposable source trees only."""
import importlib.util
from pathlib import Path
import os
import shutil
import stat
import sqlite3
import tempfile
import time
import unittest

spec=importlib.util.spec_from_file_location("base",Path(__file__).resolve().parents[1]/"scripts/recovery-base.py")
base=importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def policy(**overrides):
    return dict(schema_version=1,strategy="local-system-v1",native_sqlite=[],mutable_files=[],
                runtime_ipc=[],swap=[],retries=2,max_bytes=32*1024**2,max_inodes=1000,**overrides)


class BaseTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top=Path(tmp.name)
        self.source=self.top/"source"
        self.fw=self.top/"source-fw"
        self.source.mkdir();self.fw.mkdir()
        (self.source/"etc").mkdir()
        (self.source/"etc/fstab").write_text("PARTUUID=old-root / ext4 defaults 0 1\nPARTUUID=old-boot /boot/firmware vfat defaults 0 2\n")
        (self.source/"state").mkdir()
        (self.source/"state/ordinary").write_bytes(b"durable")
        (self.source/"state/cursor").write_bytes(b"1")
        with sqlite3.connect(self.source/"state/active.sqlite") as db:
            db.execute("CREATE TABLE data(value)")
            db.execute("INSERT INTO data VALUES(42)")
        (self.fw/"cmdline.txt").write_text("console=tty1 root=PARTUUID=old-root rootwait\n")
        (self.fw/"config.txt").write_text("arm_64bit=1\n")
        self.parent=self.top/"base-once-test"
        self.enrollment={"partitions":[{"partuuid":"new-boot"},{"partuuid":"new-root"}]}
        self.identity=dict(root_uuid="old-root-uuid",boot_uuid="old-boot-uuid",
                           root_partuuid="old-root",boot_partuuid="old-boot")
        self.spec=policy()
        self.spec.update(native_sqlite=["/state/active.sqlite"],mutable_files=["/state/cursor"])
        self.commands=[]

    def copy_fixture(self,args,guard,deadline):
        self.commands.append(args)
        self.assertTrue(guard())
        if "--dry-run" in args:
            return 0,0
        src,dst=map(Path,args[-2:])
        omitted={a.split("=",1)[1].strip("/") for a in args if a.startswith("--exclude=")}
        def ignore(directory,names):
            rel=Path(directory).relative_to(src)
            return [i for i in names if str(rel/i) in omitted or str(rel/i)+"/***" in omitted]
        shutil.copytree(src,dst,symlinks=True,dirs_exist_ok=True,ignore=ignore)
        return 0,0

    def run_base(self,runner=None,guard=lambda:True):
        return base.build(self.spec,root=self.parent/"root",firmware=self.parent/"firmware",
                source_root=self.source,source_firmware=self.fw,exclusions=[],mappings=[],
                enrollment=self.enrollment,source_identity=self.identity,guard=guard,
                deadline=time.monotonic()+60,capture_pin="a"*64,runner=runner or self.copy_fixture)

    def test_generated_base_from_fresh_destination(self):
        result=self.run_base()
        self.assertEqual(result["status"],"base-generated")
        self.assertFalse(result["media_written"])
        root=self.parent/"root"
        self.assertEqual((root/"state/ordinary").read_bytes(),b"durable")
        self.assertEqual((root/"state/cursor").read_bytes(),b"1")
        with sqlite3.connect(root/"state/active.sqlite") as conn:
            self.assertEqual(conn.execute("SELECT value FROM data").fetchone(),(42,))
        self.assertIn("PARTUUID=new-root",(root/"etc/fstab").read_text())
        self.assertIn("root=PARTUUID=new-root",(self.parent/"firmware/cmdline.txt").read_text())
        self.assertIn("PARTUUID=old-root",(self.source/"etc/fstab").read_text())
        self.assertTrue(any("--dry-run" in command and "--checksum" in command for command in self.commands))

    @unittest.skipUnless(Path("/usr/bin/rsync").is_file(),"real rsync unavailable")
    def test_real_rsync_from_fixture(self):
        os.link(self.source/"state/ordinary",self.source/"state/hardlink")
        self.run_base(base._rsync)
        root=self.parent/"root"
        self.assertTrue(os.path.samestat((root/"state/ordinary").stat(),(root/"state/hardlink").stat()))
        self.assertEqual((root/"state/cursor").read_bytes(),b"1")

    def test_static_drift_retries_and_fails_closed(self):
        def unstable(args,guard,deadline):
            self.commands.append(args)
            return (0,1) if "--dry-run" in args else (0,0)
        with self.assertRaisesRegex(base.Deferred,"did not stabilize"):
            self.run_base(unstable)
        self.assertEqual(sum("--dry-run" in a for a in self.commands),2)

    def test_restart_reuses_only_pinned_private_pair(self):
        def interrupted(args,guard,deadline):
            if "--dry-run" in args:return 0,1
            return self.copy_fixture(args,guard,deadline)
        with self.assertRaises(base.Deferred):
            self.run_base(interrupted)
        identity=(self.parent/"root").stat().st_ino
        with self.assertRaisesRegex(base.Deferred,"approved plan"):
            base.partial_allocation(self.parent/"root",self.parent/"firmware","b"*64)
        result=self.run_base()
        self.assertTrue(result["resumed"])
        self.assertEqual((self.parent/"root").stat().st_ino,identity)

    def test_unowned_partial_rejected(self):
        self.parent.mkdir()
        (self.parent/"root").mkdir();(self.parent/"firmware").mkdir()
        with self.assertRaises((ValueError,OSError)):
            self.run_base()

    def test_custody_failure_precedes_base(self):
        with self.assertRaisesRegex(base.Deferred,"custody"):
            self.run_base(guard=lambda:False)
        self.assertFalse(self.parent.exists())

    def test_unknown_special_object_not_silently_dropped(self):
        os.mkfifo(self.source/"state/fifo")
        with self.assertRaisesRegex(base.Deferred,"special object"):
            self.run_base()
        self.assertFalse(self.parent.exists())

    def test_literal_path_policy_and_overlap(self):
        for values in (["/tmp/*"],["/one","/one/two"],["/one","/one"]):
            self.spec["mutable_files"]=values
            with self.assertRaises(base.Deferred):
                base.validate(self.spec)

    def test_mutable_copy_does_not_publish_torn_source(self):
        orig=base._copy_file
        def change(src,dst,guard,deadline):
            result=orig(src,dst,guard,deadline)
            if src==self.source/"state/cursor":
                src.write_bytes(b"2")
            return result
        from unittest.mock import patch
        with patch.object(base,"_copy_file",side_effect=change):
            with self.assertRaisesRegex(base.Deferred,"mutable base set changed"):
                self.run_base()
