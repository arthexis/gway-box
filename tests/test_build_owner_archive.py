import importlib.util
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("archive",ROOT/"scripts/build-owner-archive.py")
archive=importlib.util.module_from_spec(spec)
spec.loader.exec_module(archive)


class OwnerArchiveTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.repo=self.root/"repo"
        self.repo.mkdir()
        self.git("init","-q")
        self.git("config","user.name","Fixture")
        self.git("config","user.email","fixture@example.invalid")
        self.owner="arthexis/fixture"
        (self.repo/"bin").mkdir()
        p=self.repo/"bin/tool"
        p.write_text("#!/bin/sh\nexit 0\n")
        p.chmod(0o755)
        self.contract(["bin/tool"])
        self.git("add",".")
        self.git("commit","-qm","fixture")
        self.sha=self.git("rev-parse","HEAD").strip()

    def git(self,*args):
        return subprocess.check_output(["git","-C",str(self.repo),*args],text=True)

    def contract(self,paths):
        (self.repo/"offline-artifact.json").write_text(json.dumps(
            {"schema_version":1,"owner":self.owner,"paths":paths}))

    def test_exact_commit_deterministic_and_no_worktree_state(self):
        (self.repo/"bin/tool").write_text("changed")
        (self.repo/"secret.txt").write_text("untracked fixture")
        one=self.root/"one.tar"
        two=self.root/"two.tar"
        a=archive.build(self.repo,self.sha,one,self.owner)
        b=archive.build(self.repo,self.sha,two,self.owner)
        self.assertEqual(a,b)
        self.assertEqual(one.read_bytes(),two.read_bytes())
        with tarfile.open(one) as t:
            self.assertEqual(t.getnames(),["bin/tool","offline-artifact.json"])
            self.assertEqual(t.extractfile("bin/tool").read(),b"#!/bin/sh\nexit 0\n")
            self.assertEqual(t.getmember("bin/tool").mode,0o755)
        with self.assertRaises(ValueError):
            archive.build(self.repo,self.sha,one,self.owner)

    def test_reject_wrong_owner_and_symbolic_revision(self):
        for revision,owner in ((self.sha,"arthexis/other"),("HEAD",self.owner)):
            with self.assertRaises(ValueError):
                archive.build(self.repo,revision,self.root/"bad.tar",owner)

    def test_symlink_and_directory_rejected(self):
        (self.repo/"alias").symlink_to("bin/tool")
        for path in ("alias","bin"):
            self.contract([path])
            self.git("add",".")
            self.git("commit","-qm","bad contract")
            sha=self.git("rev-parse","HEAD").strip()
            with self.assertRaises(ValueError):
                archive.build(self.repo,sha,self.root/"bad.tar",self.owner)
            self.assertFalse((self.root/"bad.tar").exists())

    def test_output_inside_checkout_rejected(self):
        with self.assertRaises(ValueError):
            archive.build(self.repo,self.sha,self.repo/"bad.tar",self.owner)
