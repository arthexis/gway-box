"""Only disposable Git fixtures are executed. Recovery never invokes Git."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
stage = runpy.run_path(str(ROOT / "scripts/recovery-selected-stage.py"))
Deferred = stage["Deferred"]


class GitLayoutTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.main = self.base / "main"
        self.link = self.base / "linked"
        self.git(self.base, "init", "-q", "-b", "main", "main")
        (self.main / "tracked").write_text("original")
        self.git(self.main, "add", "tracked")
        self.git(self.main, "commit", "-qm", "original")
        self.git(self.main, "worktree", "add", "-q", "-b", "side", str(self.link))
        self.work = dict(git_layout={"inactive": []}, selectors=[
            dict(path=str(path), id=path.name, kind="git-worktree")
            for path in (self.main, self.link)])
        self.bindings = {"worktrees": self.work}
        self.saved, self.restore = self.base / "saved", self.base / "restore"
        for path in (self.saved, self.restore):
            path.mkdir(mode=0o700)

    def git(self, cwd, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", *args],
            cwd=cwd, env=dict(PATH=os.environ["PATH"], HOME=str(self.base),
                              GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0"),
            timeout=10, text=True)

    def capture(self, check=lambda: None):
        stage["git_roundtrip"](self.bindings, self.saved, self.restore, time.monotonic()+30, check)

    def test_real_group_restore_without_original_sources(self):
        (self.link / "tracked").write_text("staged")
        self.git(self.link, "add", "tracked")
        (self.link / "tracked").write_text("dirty")
        (self.link / "new").write_text("untracked")
        self.git(self.base, "clone", "-q", "--shared", str(self.main), "borrower")
        self.git(self.base, "clone", "-q", "--depth=1", self.main.as_uri(), "shallow")
        for label in ("borrower", "shallow"):
            self.work["selectors"].append(dict(id=label, path=str(self.base / label), kind="git-worktree"))
        self.capture()
        for item in self.work["selectors"]:
            path = Path(item["path"])
            path.rename(self.base / ("original-" + item["id"]))
            (self.restore / item["id"]).rename(path)
        self.assertEqual(self.git(self.link, "branch", "--show-current").strip(), "side")
        self.assertEqual(self.git(self.link, "show", ":tracked"), "staged")
        self.assertEqual((self.link / "tracked").read_text(), "dirty")
        self.assertEqual((self.link / "new").read_text(), "untracked")
        self.assertEqual(self.git(self.base / "borrower", "show", "HEAD:tracked"), "original")
        self.assertEqual(self.git(self.base / "shallow", "rev-parse", "--is-shallow-repository").strip(), "true")
        for item in self.work["selectors"]:
            self.git(Path(item["path"]), "fsck", "--full")

    def test_missing_selected_link(self):
        self.work["selectors"].pop()
        with self.assertRaises(Deferred):
            self.capture()

    def test_reciprocal_pointer_required(self):
        (self.link / ".git").write_text("gitdir: /unselected/admin\n")
        with self.assertRaises(Deferred):
            self.capture()

    def test_external_alternate(self):
        (self.main / ".git/objects/info/alternates").write_text("/outside/objects\n")
        with self.assertRaises(Deferred):
            self.capture()

    def test_cyclic_alternate(self):
        objects = self.main / ".git/objects"
        (objects / "info/alternates").write_text(str(objects) + "\n")
        with self.assertRaises(Deferred):
            self.capture()

    def test_lock(self):
        (self.main / ".git/index.lock").touch()
        with self.assertRaises(stage["supervisor"].Deferred):
            self.capture()

    def test_large_set_seal_and_tamper(self):
        for n in range(10001):
            (self.saved / str(n)).symlink_to("never-open")
        seal = stage["supervisor"].artifact
        deadline = time.monotonic() + 60
        with self.assertRaises(ValueError):
            seal(self.saved, deadline)
        first = seal(self.saved, deadline, grouped=True)
        self.assertEqual(first["kind"], "git-set")
        (self.saved / "42").unlink()
        self.assertNotEqual(first, seal(self.saved, deadline, grouped=True))

    def test_hardlinks_preserved(self):
        os.link(self.main / "tracked", self.main / "alias")
        self.capture()
        self.assertTrue((self.restore / "main/alias").samefile(self.restore / "main/tracked"))

    def test_external_hardlink_rejected(self):
        os.link(self.main / "tracked", self.base / "alias")
        with self.assertRaises(stage["supervisor"].Deferred):
            self.capture()

    def test_change_between_trees(self):
        def check():
            if (self.restore / "linked").exists():
                (self.main / "tracked").write_text("changed")
        with self.assertRaises(Deferred):
            self.capture(check)

    def test_inactive_registration_requires_absence_and_pin(self):
        self.work["selectors"].pop()
        admin = self.main / ".git/worktrees/linked"
        pin = stage["_digest"]([str(admin), str(self.link / ".git")])
        self.work["git_layout"]["inactive"].append(pin)
        self.link.rename(self.base / "removed")
        self.capture()
        self.assertTrue((self.restore / "main/.git/worktrees/linked/HEAD").is_file())

    def test_cannot_label_live_registration_inactive(self):
        self.work["selectors"].pop()
        admin = self.main / ".git/worktrees/linked"
        self.work["git_layout"]["inactive"].append(stage["_digest"]([str(admin), str(self.link / ".git")]))
        with self.assertRaises(Deferred):
            self.capture()

    def test_mapping_preserves_paths(self):
        rows = [dict(resource="worktrees", source=s["id"], volume="root",
                     destination=s["path"][1:]) for s in self.work["selectors"]]
        stage["git_destinations"](self.bindings, rows)
        rows[0]["destination"] = "wrong"
        with self.assertRaises(Deferred):
            stage["git_destinations"](self.bindings, rows)

    def test_explicit_set_above_old_limit(self):
        data, graph, plan = [json.loads((ROOT / f"docs/recovery/gway-001.{k}.json").read_text())
                             for k in ("resources", "dependencies", "selection")]
        row = next(x for x in plan["bindings"] if x["id"] == "worktrees")
        row.update(basis=dict(kind="owner-source", repository="fixture/repo", revision="a"*40),
                   selectors=[dict(path=f"/private/repo-{i}", id=f"repo-{i}", kind="git-worktree")
                              for i in range(222)])
        validate = stage["selection_module"].validate
        with self.assertRaises(ValueError):
            validate(data, graph, plan)
        row["git_layout"] = {"inactive": []}
        validate(data, graph, plan)
        row["git_layout"]["inactive"] = ["a"*64]*2
        with self.assertRaises(ValueError):
            validate(data, graph, plan)
