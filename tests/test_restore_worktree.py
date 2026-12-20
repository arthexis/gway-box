"""Real Git worktree fixture, no network and no Codex/AgentOps execution."""
import base64
import errno
import hashlib
import json
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import struct
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/"scripts"/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

capture = load("capture-stable-resource")
restore = load("restore-worktree")

class WorktreeTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root/"repo"
        self.repo.mkdir(mode=0o700)
        self.env = {"PATH":os.environ["PATH"], "HOME":str(self.root),
                    "GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null",
                    "GIT_OPTIONAL_LOCKS":"0","LC_ALL":"C"}
        self.git(self.repo,"init","-q")
        self.git(self.repo,"config","user.name","Fixture")
        self.git(self.repo,"config","user.email","fixture@example.invalid")
        (self.repo/"tracked").write_text("base\n")
        self.git(self.repo,"add","tracked")
        self.git(self.repo,"commit","-qm","fixture")
        (self.repo/"tracked").write_text("staged\n")
        self.git(self.repo,"add","tracked")
        (self.repo/"tracked").write_text("dirty\n")
        (self.repo/"untracked").write_text("untracked\n")
        (self.repo/"untracked").chmod(0o700)

    def git(self,path,*args):
        return subprocess.check_output(["git","-C",str(path),*args],env=self.env,timeout=10)

    def captured(self):
        target = self.root/"captured"
        result = capture.capture(self.repo,target,kind="worktree")
        self.assertEqual(result["status"],"resource-staged")
        return target/"capture",result["receipt_sha256"]

    def test_actual_git_dirty_index_restore(self):
        commands = [("rev-parse","HEAD"),("status","--porcelain=v1"),("diff","--binary"),("diff","--cached","--binary"),("ls-files","--stage")]
        expected = [self.git(self.repo,*args) for args in commands]
        source,digest = self.captured()
        target = self.root/"restored"
        receipt = restore.restore(source,target,digest)
        self.assertTrue(receipt["resource_bytes_verified"])
        self.assertFalse(receipt["resume_authorized"])
        self.assertEqual(expected,[self.git(target,*args) for args in commands])
        self.assertEqual((target/"untracked").read_bytes(),b"untracked\n")
        self.assertEqual((target/"untracked").stat().st_mode & 0o777,0o700)
        with self.assertRaises(FileExistsError):
            restore.restore(source,target,digest)

    def test_tampered_payload(self):
        source,digest = self.captured()
        next((source/"payloads").iterdir()).write_bytes(b"tamper")
        target = self.root/"restored"
        with self.assertRaises(ValueError):
            restore.restore(source,target,digest)
        self.assertFalse(target.exists())

    def test_worktree_links_and_user_metadata(self):
        (self.repo/"symlink").symlink_to("tracked")
        os.link(self.repo/"tracked", self.repo/"hardlink")
        os.setxattr(self.repo/"tracked", "user.fixture", b"\x00\xff")
        source,digest = self.captured()
        target = self.root/"restored"
        receipt = restore.restore(source,target,digest,expected_workspace=str(self.repo))
        self.assertTrue(receipt["resource_metadata_verified"])
        self.assertEqual(os.readlink(target/"symlink"),"tracked")
        self.assertEqual((target/"tracked").stat().st_ino,(target/"hardlink").stat().st_ino)
        self.assertEqual((target/"tracked").stat().st_nlink,2)
        self.assertEqual(os.getxattr(target/"hardlink","user.fixture"),b"\x00\xff")
        self.assertEqual(self.git(self.repo,"status","--porcelain=v1"),
                         self.git(target,"status","--porcelain=v1"))


class StableTreeRestoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root/"source"
        self.source.mkdir(mode=0o700)
        self.stage = self.root/"captured"
        self.destination = self.root/"restored"
        (self.source/"nested").mkdir(mode=0o750)
        (self.source/"data").write_bytes(b"private payload")
        (self.source/"data").chmod(0o640)
        (self.source/"nested/empty").touch(mode=0o600)
        os.link(self.source/"data", self.source/"nested/alias")
        self.external = self.root/"outside"
        self.external.write_bytes(b"do not touch")
        (self.source/"external").symlink_to(self.external)
        (self.source/"dangling").symlink_to("missing")
        os.setxattr(self.source/"nested", "user.directory", b"metadata")
        os.setxattr(self.source/"data", "user.fixture", b"\x00\xff")
        for path in (self.source, self.source/"nested", self.source/"data",
                     self.source/"external", self.source/"dangling"):
            os.utime(path, ns=(1234567890000000000,1234567890000000000), follow_symlinks=False)

    def captured(self):
        result = capture.capture(self.source,self.stage,kind="tree")
        self.assertEqual(result["status"],"resource-staged")
        return self.stage/"capture",result["receipt_sha256"]

    def mutate_receipt(self, source, mutate):
        path=source/"receipt.json"
        record=json.loads(path.read_bytes())
        mutate(record)
        raw=(json.dumps(record,sort_keys=True)+"\n").encode()
        path.write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def test_tree_roundtrip_is_inert_and_metadata_verified(self):
        source,digest=self.captured()
        before=self.external.stat()
        r=restore.restore_tree(source,self.destination,digest,expected_source=str(self.source))
        self.assertEqual(r["status"],"private-tree-restored")
        self.assertTrue(r["resource_bytes_verified"])
        self.assertTrue(r["resource_metadata_verified"])
        self.assertFalse(r["backup_admitted"])
        self.assertFalse(r["production_last_good"])
        self.assertFalse(r["resume_authorized"])
        self.assertEqual((self.destination/"data").read_bytes(),b"private payload")
        self.assertEqual((self.destination/"nested/empty").read_bytes(),b"")
        self.assertEqual((self.destination/"data").stat().st_ino,
                         (self.destination/"nested/alias").stat().st_ino)
        self.assertEqual((self.destination/"data").stat().st_nlink,2)
        self.assertEqual(os.readlink(self.destination/"external"),str(self.external))
        self.assertEqual(os.readlink(self.destination/"dangling"),"missing")
        self.assertEqual(os.getxattr(self.destination/"nested","user.directory"),b"metadata")
        self.assertEqual(os.getxattr(self.destination/"nested/alias","user.fixture"),b"\x00\xff")
        self.assertEqual((self.destination/"data").stat().st_mode & 0o777,0o640)
        self.assertEqual((self.destination/"nested").stat().st_mode & 0o777,0o750)
        self.assertEqual((self.destination/"external").lstat().st_mtime_ns,
                         (self.source/"external").lstat().st_mtime_ns)
        self.assertEqual(self.external.read_bytes(),b"do not touch")
        self.assertEqual(self.external.stat().st_mtime_ns,before.st_mtime_ns)
        self.assertEqual(self.external.stat().st_ctime_ns,before.st_ctime_ns)
        with self.assertRaises(FileExistsError):
            restore.restore_tree(source,self.destination,digest)

    def test_posix_access_and_default_acl_roundtrip(self):
        # Linux POSIX ACL xattr v2; named user is deliberately not the
        # owner. In a restricted UID namespace this operation can be
        # unavailable locally; a regular Linux CI filesystem supports it.
        uid=65534 if os.geteuid()!=65534 else 65533
        acl=struct.pack("<I",2)+b"".join(struct.pack("<HHI",tag,perm,who) for tag,perm,who in
                    ((1,6,0xffffffff),(2,4,uid),(4,4,0xffffffff),
                     (16,4,0xffffffff),(32,0,0xffffffff)))
        try:
            os.setxattr(self.source/"data","system.posix_acl_access",acl)
            os.setxattr(self.source/"nested","system.posix_acl_default",acl)
        except OSError as exc:
            namespace=Path("/proc/self/uid_map").read_text().split()
            if not os.environ.get("GITHUB_ACTIONS") and (exc.errno in (errno.ENOTSUP,errno.EOPNOTSUPP) or
                    (exc.errno==errno.EINVAL and len(namespace)==3 and int(namespace[2])==1)):
                self.skipTest("filesystem or restricted UID namespace does not support fixture ACL")
            raise
        actual_acl=os.getxattr(self.source/"data","system.posix_acl_access")
        actual_default=os.getxattr(self.source/"nested","system.posix_acl_default")
        source,digest=self.captured()
        receipt=restore.restore_tree(source,self.destination,digest)
        self.assertTrue(receipt["resource_metadata_verified"])
        self.assertEqual(os.getxattr(self.destination/"nested/alias","system.posix_acl_access"),actual_acl)
        self.assertEqual(os.getxattr(self.destination/"nested","system.posix_acl_default"),actual_default)
        self.assertNotIn("system.posix_acl_access",os.listxattr(self.destination/"nested/empty"))
        self.assertEqual((self.destination/"data").stat().st_mode & 0o777,
                         (self.source/"data").stat().st_mode & 0o777)

    def test_invalid_hardlinks_rejected_even_with_matching_receipt_digest(self):
        source,digest=self.captured()
        def change(record):
            alias=next(row for row in record["entries"] if row["path"]=="nested/alias")
            alias["link_to"]="external"
        digest=self.mutate_receipt(source,change)
        with self.assertRaisesRegex(ValueError,"hardlink"):
            restore.restore_tree(source,self.destination,digest)
        self.assertFalse(self.destination.exists())

    def test_symlink_parent_cannot_be_traversed(self):
        source,digest=self.captured()
        def change(record):
            row=next(row for row in record["entries"] if row["path"]=="nested/alias")
            row["path"]="external/alias"
        digest=self.mutate_receipt(source,change)
        with self.assertRaisesRegex(ValueError,"directory parent"):
            restore.restore_tree(source,self.destination,digest)
        self.assertFalse(self.destination.exists())
        self.assertEqual(self.external.read_bytes(),b"do not touch")

    def test_privileged_attribute_is_rejected(self):
        source,digest=self.captured()
        def change(record):
            record["entries"][0]["xattrs"]["security.capability"]=base64.b64encode(b"invalid").decode()
        digest=self.mutate_receipt(source,change)
        with self.assertRaisesRegex(ValueError,"unsupported resource attribute"):
            restore.restore_tree(source,self.destination,digest)
        self.assertFalse(self.destination.exists())

    def test_payload_alias_is_independently_checked(self):
        source,digest=self.captured()
        rows=json.loads((source/"receipt.json").read_bytes())["entries"]
        alias=next(row for row in rows if row["path"]=="nested/alias")
        (source/"payloads"/alias["blob"]).write_bytes(b"bad")
        with self.assertRaises(ValueError):
            restore.restore_tree(source,self.destination,digest)
        self.assertFalse(self.destination.exists())

    def test_metadata_failure_does_not_publish(self):
        source,digest=self.captured()
        # Simulate a destination that reports success without persisting
        # the selected user metadata. The post-restore scan must reject.
        with patch.object(restore.os,"setxattr",return_value=None):
            with self.assertRaisesRegex(ValueError,"projection mismatch"):
                restore.restore_tree(source,self.destination,digest)
        self.assertFalse(self.destination.exists())

    def test_no_clobber_even_if_destination_appears_at_publication(self):
        source,digest=self.captured()
        actual=restore.publish_noreplace
        def collide(stage,destination):
            destination.mkdir(mode=0o700)
            # Empty directory is enough to expose os.rename clobber.
            actual(stage,destination)
        with patch.object(restore,"publish_noreplace",side_effect=collide):
            with self.assertRaises(FileExistsError):
                restore.restore_tree(source,self.destination,digest)
        self.assertTrue(self.destination.is_dir())
        self.assertEqual(list(self.destination.iterdir()),[])

    def test_source_binding_and_kind_are_not_interchangeable(self):
        source,digest=self.captured()
        with self.assertRaisesRegex(ValueError,"identity mismatch"):
            restore.restore_tree(source,self.destination,digest,expected_source="/another/resource")
        with self.assertRaisesRegex(ValueError,"verified resource capture"):
            restore.restore(source,self.destination,digest)
        self.assertFalse(self.destination.exists())

if __name__ == "__main__":
    unittest.main()
