"""Real Git worktree fixture, no network and no Codex/AgentOps execution."""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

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

    def test_unsupported_link_is_deferred(self):
        (self.repo/"symlink").symlink_to("tracked")
        source,digest = self.captured()
        target = self.root/"restored"
        with self.assertRaises(ValueError):
            restore.restore(source,target,digest)
        self.assertFalse(target.exists())

if __name__ == "__main__":
    unittest.main()
