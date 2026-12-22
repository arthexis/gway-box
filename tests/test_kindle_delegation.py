"""Exercise the paired owner boundary without a live service or media."""
import json
from pathlib import Path
import runpy
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
assembly = runpy.run_path(str(ROOT / "scripts/recovery-assembly.py"))
selection = assembly["selected"].selection_module
card = assembly["card"]


class KindleDelegationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.repo = self.base / "kindle-postbox"
        for child in (".git", "state", "devices", "src/state"):
            (self.repo / child).mkdir(parents=True)
        (self.repo / ".git/HEAD").write_text("ref: refs/heads/main\n")
        (self.repo / "state/registry").write_bytes(b"private")
        (self.repo / "src/state/code").write_bytes(b"code")
        self.inv, self.graph, self.plan = [
            json.loads((ROOT / f"docs/recovery/gway-001.{name}.json").read_text())
            for name in ("resources", "dependencies", "selection")]
        self.rows = {b["id"]: b for b in self.plan["bindings"]}
        for key, selectors in [
                ("worktrees", [("repo", "git-worktree", self.repo)]),
                ("kindle-state", [(x, "directory", self.repo / x) for x in ("state", "devices")])]:
            self.rows[key].update(
                basis=dict(kind="owner-source", repository="example/kindle-postbox", revision="a"*40),
                selectors=[dict(id=i, kind=k, path=str(Path("/fixture") / p.relative_to(self.base))) for i, k, p in selectors])

    def test_disjoint_roundtrip(self):
        selection.validate(self.inv, self.graph, self.plan)
        self.assertNotIn("mail-queue", self.rows)
        self.assertEqual(self.rows["mail-index"]["method"], "sqlite")
        dst = self.base / "restored" / "kindle-postbox"
        dst.parent.mkdir(mode=0o700)
        deadline = time.monotonic() + 15
        assembly["supervisor"].native_roundtrip(
            "git-worktree", self.repo, self.base / "saved", dst, deadline,
            delegated=selection.kindle_delegation(self.rows, Path("/fixture/kindle-postbox")))
        self.assertEqual((dst / "src/state/code").read_bytes(), b"code")
        before = card.manifest(dst, firmware=False, deadline=deadline)
        info = dst.stat()
        for name in ("state", "devices"):
            self.assertFalse((dst / name).exists())
            (dst / name).mkdir()
        import os
        os.utime(dst, ns=(info.st_atime_ns, info.st_mtime_ns))
        self.assertEqual(card.worktree_manifest(dst, deadline=deadline), before)
        self.assertNotEqual(card.manifest(dst, firmware=False, deadline=deadline), before)

    def test_partial_or_unrelated_overlap_rejected(self):
        for name in ("src", "state", "state/registry"):
            self.rows["kindle-state"]["selectors"][1]["path"] = str(Path("/fixture/kindle-postbox") / name)
            with self.assertRaises(ValueError):
                selection.validate(self.inv, self.graph, self.plan)

    def test_swapped_directory_rejected(self):
        (self.repo / "devices").rmdir()
        (self.repo / "devices").symlink_to(self.repo / "state")
        with self.assertRaises(ValueError):
            assembly["supervisor"].tree.capture(
                self.repo, self.base / "saved", kind="worktree", delegated=("state", "devices"))

    def test_mapping_requires_paired_ordered_owners(self):
        rows = [dict(group="developer-continuation", resource="worktrees",
                     source="repo", volume="root", destination="repos/kindle-postbox")]
        for name in ("devices", "state"):
            rows.append(dict(group="kindle-replay", resource="kindle-state",
                             source=name, volume="root", destination="repos/kindle-postbox/"+name))
        overlays = assembly["kindle_overlays"]
        self.assertEqual(len(overlays(rows)), 2)
        self.assertFalse(overlays(rows[:-1]))
        self.assertFalse(overlays(rows[::-1]))
        rows[-1]["resource"] = "other"
        self.assertFalse(overlays(rows))
