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

    def companion(self, name, kind):
        path = self.base / name
        self.work["selectors"].append(dict(path=str(path), id=name, kind=kind))
        return path

    def test_companion_roundtrip(self):
        note = self.companion("note", "git-note")
        note.write_text("relocated")
        archive = self.companion("archive", "git-bundles")
        archive.mkdir()
        self.git(self.main, "bundle", "create", str(archive / "one.bundle"), "--all")
        bare = self.companion("bare", "git-bare")
        self.git(self.main, "clone", "-q", "--bare", "--no-local", ".", str(bare))
        nested = self.companion("nested", "git-container")
        nested.mkdir()
        self.git(self.main, "clone", "-q", "--no-local", ".", str(nested / "repo"))
        self.capture()
        self.assertEqual((self.restore / "note").read_text(), "relocated")
        self.git(self.main, "bundle", "verify", str(self.restore / "archive/one.bundle"))
        for path in ("bare", "nested/repo"):
            self.assertEqual(self.git(self.restore / path, "show", "HEAD:tracked"), "original")

    def test_companion_external_store_rejected(self):
        bare = self.companion("bare", "git-bare")
        self.git(self.main, "clone", "-q", "--shared", "--bare", ".", str(bare))
        with self.assertRaises(stage["supervisor"].Deferred):
            self.capture()

    def test_companion_note_symlink_rejected(self):
        self.companion("note", "git-note").symlink_to(self.main / "tracked")
        with self.assertRaises(ValueError):
            self.capture()

    def test_account_mismatch(self):
        import pwd
        user = pwd.getpwuid(os.getuid())
        self.work["git_layout"]["owner"] = [user.pw_uid + 1, user.pw_gid]
        with self.assertRaises(Deferred):
            stage["git_owner"](self.bindings, user.pw_name)

    @unittest.skipUnless(os.geteuid() == 0, "isolated root fixture")
    def test_selected_account_ownership(self):
        import pwd
        user = pwd.getpwnam("nobody")
        pair = (user.pw_uid, user.pw_gid)
        self.work["git_layout"]["owner"] = list(pair)
        owner = stage["git_owner"](self.bindings, user.pw_name)
        note = self.companion("note", "git-note")
        note.write_text("original")
        for p in (note, self.main, self.link, *self.main.rglob("*"), *self.link.rglob("*")):
            os.chown(p, *pair, follow_symlinks=False)
        stage["git_roundtrip"](self.bindings, self.saved, self.restore, time.monotonic()+30,
                               lambda: None, owner=owner)
        for p in self.restore.rglob("*"):
            self.assertEqual((p.lstat().st_uid, p.lstat().st_gid), pair)

    def review(self, path, *, root=False):
        s = stage["supervisor"]
        st = path.stat()
        evidence = [str(path.relative_to(self.main)), "file", st.st_uid, st.st_gid,
                    st.st_mode & 0o777, s.digest(path.read_bytes()), st.st_nlink]
        def pin(rows):
            return s.digest(s.canonical_json(rows))
        source = [pin(evidence)]
        self.work["git_layout"]["exceptions"] = {
            "main": dict(source=pin(source), restored=pin(source if root else []))}

    def external(self, name):
        path = self.main / name
        path.parent.mkdir(exist_ok=True)
        path.write_text("payload")
        os.link(path, self.base / "outside")
        self.review(path)
        return path

    def test_reviewed_object_detaches(self):
        path = self.external(".git/objects/example")
        self.capture()
        target = self.restore / "main/.git/objects/example"
        self.assertEqual(target.read_bytes(), path.read_bytes())
        self.assertEqual(target.stat().st_nlink, 1)
        self.assertFalse(target.samefile(path))
        self.assertEqual(path.stat().st_nlink, 2)

    def test_reviewed_venv_detaches(self):
        self.external(".venv/package")
        self.capture()
        self.assertEqual((self.restore / "main/.venv/package").stat().st_nlink, 1)

    def test_exception_scope_authorizes_identity_only(self):
        path = self.external(".venv/package")
        info = path.stat()
        sv = stage["supervisor"]
        def pin(value):
            return sv.digest(sv.canonical_json(value))
        item = pin([".venv/package", "file", info.st_uid, info.st_gid, 0o644, 2])
        self.work["git_layout"]["exceptions"]["main"] = {
            "source": pin(["git-exception-scope-v1", [item]]),
            "restored": pin(["git-exception-scope-v1", []])}
        path.chmod(0o644)
        path.write_text("new payload")
        self.capture()
        self.assertEqual((self.restore/"main/.venv/package").read_text(), "new payload")

    def test_legacy_exact_exception_does_not_expand(self):
        self.external(".venv/package").write_text("changed")
        with self.assertRaises(stage["supervisor"].Deferred):
            self.capture()

    def test_review_does_not_authorize_arbitrary_path(self):
        self.external("other")
        with self.assertRaises(stage["supervisor"].Deferred):
            self.capture()

    def test_review_missing_link_fails(self):
        self.external(".venv/package")
        (self.base / "outside").unlink()
        with self.assertRaises(stage["supervisor"].Deferred):
            self.capture()

    @unittest.skipUnless(os.geteuid() == 0, "isolated root fixture")
    def test_reviewed_root_preserved(self):
        import pwd
        user = pwd.getpwnam("nobody")
        owner = user.pw_uid, user.pw_gid
        self.work["git_layout"]["owner"] = list(owner)
        for p in (self.main, self.link, *self.main.rglob("*"), *self.link.rglob("*")):
            os.chown(p, *owner, follow_symlinks=False)
        path = self.main / "note"
        path.write_text("private")
        path.chmod(0o600)
        self.review(path, root=True)
        stage["git_roundtrip"](self.bindings, self.saved, self.restore, time.monotonic()+30,
                               lambda: None, owner=owner)
        for base in (self.saved, self.restore):
            st = (base / "main/note").stat()
            self.assertEqual((st.st_uid, st.st_gid, st.st_mode & 0o777), (0, 0, 0o600))
            self.assertEqual((base / "main/tracked").stat().st_uid, owner[0])
