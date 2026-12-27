"""Real Git, disposable directories on separate filesystems, synthetic media custody."""
import errno
import hashlib
import os
from pathlib import Path
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

import test_git_layout as layout
import test_recovery_card_writer as card

stage = layout.stage


class DirectTests(unittest.TestCase):
    git = layout.GitLayoutTests.git
    copy = card.WriterTests.copy
    sync = card.WriterTests.sync
    refresh = card.WriterTests.refresh
    run_write = card.WriterTests.run_write

    def setUp(self):
        card.WriterTests.setUp(self)
        self.mount_patch.stop()
        layout.GitLayoutTests.setUp(self)
        tmp = tempfile.TemporaryDirectory(dir="/dev/shm")
        self.addCleanup(tmp.cleanup)
        self.dst_root = Path(tmp.name).resolve()
        st = self.dst_root.stat()
        self.binding = st.st_dev, st.st_ino
        self.assertNotEqual(st.st_dev, self.base.stat().st_dev)
        mounts = patch.object(card.writer, "_target_mount", side_effect=lambda p,n,k,r:
            self.binding if k == "ext4" else (st.st_dev+1000, 33))
        mounts.start()
        self.addCleanup(mounts.stop)
        self.deadline = time.monotonic()+25
        self.work["git_layout"]["transfer"] = "direct-v1"
        self.rows = [dict(resource="worktrees", volume="root", source=i["id"],
                          destination=i["path"][1:]) for i in self.work["selectors"]]
        self.direct = stage["DirectGit"](self.bindings, self.rows, None, ())
        self.journal = self.state / ("candidate-"+self.pins["request_id"])
        self.commit = self.git(self.main, "rev-parse", "HEAD").strip()
        (self.link / "tracked").write_text("local only")
        self.git(self.link, "commit", "-qam", "not pushed")
        (self.link / "tracked").write_text("dirty")
        (self.link / "extra").write_bytes(b"x"*1048576)
        (self.link / "extra").chmod(0o751)
        os.setxattr(self.link/"extra", "user.test", b"metadata")
        os.link(self.link/"extra",self.link/"alias")
        (self.link/"sym").symlink_to("extra")

    def prepare(self):
        self.direct.stage(self.saved,self.restore,self.deadline,lambda:None)
        for row in self.rows:
            shutil.copytree(self.restore/row["source"],self.root/row["destination"])
        self.refresh()
        self.witness.update(self.pins)

    def write(self, verify=lambda root,fw: True):
        return self.run_write(direct=self.direct,verify_direct=verify)

    def test_fast_git_published_before_both_flushes(self):
        self.prepare()
        writer = card.writer
        shutil.copytree(self.root,self.dst_root,dirs_exist_ok=True,symlinks=True)
        shutil.copytree(self.firmware,self.dst_fw,dirs_exist_ok=True)
        self.journal.mkdir(mode=0o700)
        self.proof.started=True
        self.proof.prepare_disposable=lambda *_: self.fail("second preparation")
        self.pins["prior_generation_sha256"]=None
        projection=writer.mounted_base(self.dst_root,self.dst_fw,self.deadline)
        projection.update(kind="mounted-projection-v1",enrollment_sha256=self.pins["enrollment_sha256"])
        for name,path in (("root",self.dst_root),("firmware",self.dst_fw)):
            info=path.stat()
            projection[name]["binding"]=[info.st_dev,info.st_ino]
        self.pins["assembly_sha256"]=writer.supervisor.digest(writer.supervisor.canonical_json(projection))
        self.witness.update(self.pins,prior_device_number=None,disposable_target=True,
                            single_reader_authorized=True,disposable_target_authorized=True,
                            post_prepare_capacity_verified=True)
        events=[]
        def verify(root, firmware):
            self.assertEqual((root/self.link.relative_to("/")/"tracked").read_text(),"dirty")
            events.append("owner")
            return True
        result=writer._write_candidate(self.state,self.dst_root,self.dst_fw,self.dst_root,self.dst_fw,
            enrollment=self.media,pins=self.pins,partition_device_numbers=("8:1","8:2"),
            protected_device_numbers=("179:2","8:9"),prior_devno=None,proof=self.proof,
            timeout=20,reserve_bytes=1,reserve_inodes=1,mount_rows=lambda:[],copy=self.copy,
            sync=events.append,single_reader=True,disposable_target=True,on_target=True,
            direct=self.direct,verify_direct=verify,projection=projection)
        self.assertEqual(events,["owner",self.dst_root,self.dst_fw])
        self.assertEqual(result["status"],"candidate-flushed")
        self.assertEqual(result["git_heads_verified"],2)
        self.assertFalse((self.dst_root/".gway-direct-incomplete").exists())

    def test_direct_recovery_and_staging(self):
        def usage(*paths):
            stats = {(s.st_dev,s.st_ino):s for path in paths
                     for p in [path,*path.rglob("*")] for s in [p.lstat()]}
            return sum(s.st_blocks*512 for s in stats.values()),len(stats)
        old = [self.base/name for name in ("capture","restored","assembly")]
        for p in old[:2]:
            p.mkdir(mode=0o700)
        stage["git_roundtrip"](self.bindings,*old[:2],self.deadline,lambda:None)
        shutil.copytree(old[1],old[2],symlinks=True,copy_function=copy_preserving_links())
        self.prepare()
        new = [self.saved,self.restore,self.root/self.base.relative_to("/")]
        self.measurement = usage(*old),usage(*new)
        self.assertLess(self.measurement[1][0],self.measurement[0][0]//10)
        self.assertLess(self.measurement[1][1],self.measurement[0][1])
        result = self.write()
        self.assertEqual(result["git_heads_verified"],2)
        self.assertFalse(result["boot_tested"])
        # Relocate only the disposable recovered set to its original absolute
        # paths, with the source completely absent, before executing Git.
        for path in (self.main,self.link):
            shutil.rmtree(path)
            shutil.copytree(self.dst_root/path.relative_to("/"),path,symlinks=True,copy_function=copy_preserving_links())
        for path in (self.main,self.link):
            self.git(path,"fsck","--full")
        self.assertEqual(self.git(self.main,"rev-parse","HEAD").strip(),self.commit)
        self.assertEqual(self.git(self.link,"show","HEAD:tracked"),"local only")
        self.assertEqual((self.link/"tracked").read_text(),"dirty")
        self.assertTrue((self.link/"alias").samefile(self.link/"extra"))
        self.assertEqual(os.readlink(self.link/"sym"),"extra")
        self.assertEqual(os.getxattr(self.link/"extra","user.test"),b"metadata")
        self.assertEqual((self.link/"extra").stat().st_mode & 0o777,0o751)

    def shared_hook(self):
        hook=self.base/".config/git/arthexis/pre-push"
        hook.parent.mkdir(parents=True)
        hook.write_bytes(b"#!/bin/sh\nexit 99\n")
        hook.chmod(0o755)
        link=self.main/".git/hooks/pre-push"
        link.symlink_to(hook)
        rule={"path":str(hook),"sha256":hashlib.sha256(hook.read_bytes()).hexdigest(),"members":["main"]}
        self.work["git_layout"]["shared_pre_push"]=rule
        self.direct=stage["DirectGit"](self.bindings,self.rows,(os.geteuid(),os.getegid()),())
        restored_hook=self.root/hook.relative_to("/")
        restored_hook.parent.mkdir(parents=True)
        shutil.copy2(hook,restored_hook)
        return hook,link,restored_hook

    def test_shared_pre_push_link_and_payload_are_preserved_not_executed(self):
        hook,link,_=self.shared_hook()
        self.prepare()
        result=self.write()
        self.assertEqual(result["git_heads_verified"],2)
        self.assertEqual(os.readlink(self.dst_root/link.relative_to("/")),str(hook))
        self.assertEqual((self.dst_root/hook.relative_to("/")).read_bytes(),hook.read_bytes())

    def test_hook_revision_is_measured_at_capture(self):
        hook, _, restored = self.shared_hook()
        hook.write_bytes(b"new generation")
        shutil.copy2(hook, restored)
        self.prepare()
        self.write()
        self.assertEqual((self.dst_root/hook.relative_to("/")).read_bytes(), b"new generation")

    def test_shared_hook_wrong_link_or_unreviewed_metadata_is_rejected(self):
        hook,link,_=self.shared_hook()
        link.unlink()
        link.symlink_to(str(hook)+".elsewhere")
        with self.assertRaises(ValueError):self.prepare()
        link.unlink()
        link.symlink_to(hook)
        (self.main/".git/hooks/post-commit").symlink_to(hook)
        with self.assertRaises(ValueError):self.prepare()

    def test_shared_hook_missing_or_changed_is_rejected_in_candidate_root(self):
        hook,link,restored=self.shared_hook()
        self.prepare()
        def damage(root,fw):
            (root/hook.relative_to("/")).write_bytes(b"changed")
            return True
        with self.assertRaises(ValueError):self.write(damage)
        self.assertRejected()

    def test_shared_hook_payload_cannot_resolve_to_live_host(self):
        hook,link,restored=self.shared_hook()
        self.direct.verify_hooks(self.root,self.deadline)
        restored.unlink()
        restored.symlink_to(hook)
        with self.assertRaises((OSError,ValueError)):
            self.direct.verify_hooks(self.root,self.deadline)

    def test_changed_earlier_source(self):
        self.prepare()
        original = self.direct.source
        def changed(item,deadline,target=None):
            if target and item["id"]=="linked":
                (self.main/"tracked").write_text("racing")
            return original(item,deadline,target)
        self.direct.source = changed
        with self.assertRaisesRegex(ValueError,"changed"):
            self.write()
        self.assertRejected()

    def assertRejected(self):
        self.assertFalse((self.journal/"receipt.json").exists())
        self.assertFalse((self.journal/"direct-failure.json").exists())

    def test_missing_destination(self):
        self.prepare()
        def damage(root,fw):
            (root/self.link.relative_to("/")/"extra").unlink()
            return True
        with self.assertRaises(ValueError):
            self.write(damage)
        self.assertRejected()

    def test_no_space(self):
        self.prepare()
        with patch.object(self.direct,"transfer",side_effect=OSError(errno.ENOSPC,"full")):
            with self.assertRaises(OSError):
                self.write()
        self.assertRejected()

    def test_interrupted(self):
        self.prepare()
        with patch.object(self.direct,"transfer",side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.write()
        self.assertRejected()

    def test_offline_audit_of_actual_linked_destination(self):
        audit = stage["audit"]
        admin = Path((self.link/".git").read_text().strip().split(": ",1)[1])
        selector = dict(path=str(admin.relative_to("/")), companion=str((self.main/".git").relative_to("/")),
                        worktree=str(self.link.relative_to("/")))
        spec = dict(schema_version=1,source_node="fixture",generation="c"*32,scope="partial",
            resources=[dict(id="side",owner="repository-owners",kind="git-head",selector=selector,
                            category="worktrees",stage="offline",disposition="required")])
        identity = dict(machine_sha256="a"*64,root_uuid="source",root_partuuid="root",
                        boot_uuid="boot",boot_partuuid="fw")
        # Map the source namespace to the disposable tree. Never open a host
        # parent outside the fixture (O_NOATIME requires ownership).
        base = self.base
        class SourceTree(audit.Tree):
            def parent(self, selector):
                relative = (Path("/")/selector).relative_to(base)
                return super().parent(str(relative))
        baseline = audit.capture(spec,SourceTree(base,self.firmware),identity=identity,deadline=self.deadline)
        self.prepare()
        self.write()
        def observe():
            return audit.audit(baseline,audit.Tree(self.dst_root,self.dst_fw),stage="offline",
                               identity=dict(identity,root_uuid="candidate"))
        result = observe()
        self.assertEqual(result["resources"][0]["state"],"verified")
        self.assertEqual(result["verdict"],"UNVERIFIED")
        (self.dst_root/admin.relative_to("/")/"HEAD").unlink()
        self.assertEqual(observe()["verdict"],"INCOMPLETE")

    def test_capacity_rejects_before_copy(self):
        self.prepare()
        with patch.object(card.writer,"_capacity",side_effect=ValueError("capacity")):
            with self.assertRaisesRegex(ValueError,"capacity"):
                self.write()
        self.assertEqual(self.effects,[])

    def test_preflight_rejects_stale_source_before_copy(self):
        self.prepare()
        (self.link/"untracked").touch()
        with self.assertRaisesRegex(ValueError,"changed"):
            self.write()
        self.assertEqual(self.effects,[])

    def test_wrong_medium(self):
        self.prepare()
        self.witness["partition_device_numbers"]=("8:1","8:3")
        with self.assertRaises(ValueError):
            self.write()
        self.assertEqual(self.effects,[])
        self.assertEqual(list(self.dst_root.iterdir()),[])

    def test_wrong_destination(self):
        self.rows[0]["destination"]="other"
        with self.assertRaises(ValueError):
            stage["DirectGit"](self.bindings,self.rows,None,())

    def test_trash_alternate_rejected(self):
        trash = self.base/".local/share/Trash/files"
        trash.mkdir(parents=True)
        self.git(self.base,"clone","-q","--no-local",str(self.main),str(trash/"only"))
        self.git(trash/"only","commit","-q","--allow-empty","-m","unpublished")
        head = self.git(trash/"only","rev-parse","HEAD")
        (self.main/".git/HEAD").write_text(head)
        (self.main/".git/objects/info/alternates").write_text(str(trash/"only/.git/objects")+"\n")
        self.direct.exclusions = (trash.parent,)
        with self.assertRaisesRegex(ValueError,"external"):
            self.prepare()
        self.assertFalse(self.effects)


def copy_preserving_links():
    seen = {}
    def copy(src,dst):
        key = os.stat(src).st_ino
        if key in seen:
            return os.link(seen[key],dst)
        seen[key] = dst
        return shutil.copy2(src,dst)
    return copy
