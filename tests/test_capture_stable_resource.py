"""Disposable fixtures only; no live repository or backup media access."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("stable",ROOT/"scripts/capture-stable-resource.py")
stable=importlib.util.module_from_spec(spec)
spec.loader.exec_module(stable)


class StableResourceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.source=self.root/"source"
        self.source.mkdir()
        self.stage=self.root/"staging"
        self.stage.mkdir(mode=0o700)
        self.dest=self.stage/"new"

    def receipt(self):
        return json.loads((self.dest/"capture/receipt.json").read_bytes())

    def test_bytes_links_metadata_and_no_follow(self):
        p=self.source/"file"
        p.write_bytes(b"payload")
        p.chmod(0o640)
        os.setxattr(p,"user.fixture",b"metadata")
        os.link(p,self.source/"hardlink")
        (self.source/"external").symlink_to("/nonexistent/fixture")
        os.utime(p,ns=(1234567890000000000,1234567890000000000))
        result=stable.capture(self.source,self.dest)
        raw=(self.dest/"capture/receipt.json").read_bytes()
        self.assertEqual(result["receipt_sha256"],hashlib.sha256(raw).hexdigest())
        rows={row["path"]:row for row in self.receipt()["entries"]}
        self.assertEqual(rows["file"]["mode"],0o640)
        self.assertEqual(rows["file"]["uid"],os.geteuid())
        self.assertEqual(rows["file"]["mtime_ns"],1234567890000000000)
        self.assertEqual(base64.b64decode(rows["file"]["xattrs"]["user.fixture"]),b"metadata")
        self.assertEqual(rows["hardlink"]["link_to"],"file")
        self.assertEqual(rows["external"]["target"],"/nonexistent/fixture")
        self.assertEqual((self.dest/"capture/payloads"/rows["file"]["blob"]).read_bytes(),b"payload")
        self.assertFalse(result["atomic_point_in_time"])
        self.assertFalse(result["production_last_good"])
        self.assertFalse(result["backup_admitted"])

    def test_retry_then_seal_only_stable_capture(self):
        p=self.source/"file"
        p.write_bytes(b"before")
        original=stable.scan
        count=0
        def changed(*args,**kwargs):
            nonlocal count
            count+=1
            result=original(*args,**kwargs)
            if count==1:
                p.write_bytes(b"after")
            return result
        with patch.object(stable,"scan",side_effect=changed):
            proof=stable.capture(self.source,self.dest,attempts=2)
        self.assertEqual(proof["attempts"],2)
        self.assertEqual(list(self.dest.iterdir()),[self.dest/"capture"])
        row=next(row for row in self.receipt()["entries"] if row["path"]=="file")
        self.assertEqual((self.dest/"capture/payloads"/row["blob"]).read_bytes(),b"after")

    def test_exhaustion_preserves_previous_generation(self):
        previous=self.stage/"last-good"
        previous.mkdir()
        (previous/"receipt.json").write_bytes(b"prior fixture")
        p=self.source/"file"
        p.write_bytes(b"a")
        original=stable.scan
        def changed(*args,**kwargs):
            rows=original(*args,**kwargs)
            if kwargs["payloads"] is not None:
                with p.open("ab") as f:
                    f.write(b"x")
            return rows
        with patch.object(stable,"scan",side_effect=changed):
            result=stable.capture(self.source,self.dest,attempts=2)
        self.assertEqual(result["status"],"deferred")
        self.assertEqual(result["attempts"],2)
        self.assertEqual(list(self.dest.iterdir()),[])
        self.assertEqual((previous/"receipt.json").read_bytes(),b"prior fixture")
        with self.assertRaises(FileExistsError):
            stable.capture(self.source,previous)
        self.assertEqual((previous/"receipt.json").read_bytes(),b"prior fixture")

    def test_special_external_links_and_bounds_rejected(self):
        p=self.source/"file"
        p.write_bytes(b"abc")
        os.link(p,self.root/"outside")
        with self.assertRaises(ValueError):
            stable.capture(self.source,self.dest)
        self.assertFalse((self.dest/"capture").exists())
        (self.root/"outside").unlink()
        with self.assertRaises(ValueError):
            stable.capture(self.source,self.stage/"small",max_bytes=2)
        os.mkfifo(self.source/"fifo")
        with self.assertRaises(ValueError):
            stable.capture(self.source,self.stage/"fifo")

    def test_timeout_never_seals(self):
        (self.source/"file").write_bytes(b"fixture")
        with patch.object(stable,"scan",side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                stable.capture(self.source,self.dest,attempts=2)
        self.assertEqual(list(self.dest.iterdir()),[])

    def git(self,root,*args):
        return subprocess.check_output(["git","-C",str(root),"-c","core.hooksPath=/dev/null",*args],
                                       env={**os.environ,"GIT_CONFIG_NOSYSTEM":"1",
                                            "GIT_CONFIG_GLOBAL":"/dev/null"})

    def test_standalone_worktree_index_dirty_untracked_restore_fixture(self):
        self.git(self.source,"init","-q")
        self.git(self.source,"config","user.name","Fixture")
        self.git(self.source,"config","user.email","fixture@example.invalid")
        p=self.source/"tracked"
        p.write_bytes(b"committed\n")
        self.git(self.source,"add","tracked")
        self.git(self.source,"commit","-qm","fixture")
        p.write_bytes(b"staged\n")
        self.git(self.source,"add","tracked")
        p.write_bytes(b"unstaged\n")
        (self.source/"untracked").write_bytes(b"local\n")
        before=self.git(self.source,"status","--porcelain=v1")
        cached=self.git(self.source,"diff","--cached")
        dirty=self.git(self.source,"diff")
        index=(self.source/".git/index").read_bytes()
        proof=stable.capture(self.source,self.dest,kind="worktree")
        self.assertEqual((self.source/".git/index").read_bytes(),index)
        self.assertFalse(proof["restore_verified"])
        restored=self.root/"restored"
        restored.mkdir()
        # Fixture-only reconstruction; not a production restore command.
        for row in self.receipt()["entries"]:
            target=restored/row["path"]
            if row["kind"]=="directory":
                target.mkdir(exist_ok=True)
            elif row["kind"]=="file":
                target.write_bytes((self.dest/"capture/payloads"/row["blob"]).read_bytes())
                target.chmod(row["mode"])
        self.assertEqual(self.git(restored,"status","--porcelain=v1"),before)
        self.assertEqual(self.git(restored,"diff","--cached"),cached)
        self.assertEqual(self.git(restored,"diff"),dirty)
        self.assertEqual((restored/"untracked").read_bytes(),b"local\n")

    def test_linked_worktree_and_git_locks_rejected(self):
        (self.source/".git").write_text("gitdir: /external\n")
        with self.assertRaises(ValueError):
            stable.capture(self.source,self.dest,kind="worktree")
        (self.source/".git").unlink()
        self.git(self.source,"init","-q")
        (self.source/".git/index.lock").write_bytes(b"fixture")
        with self.assertRaises(ValueError):
            stable.capture(self.source,self.stage/"locked",kind="worktree")
