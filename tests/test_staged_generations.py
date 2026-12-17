from contextlib import redirect_stdout
import hashlib
import io
import importlib.util
import json
from pathlib import Path
import tempfile
import shutil
import unittest

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("index", root / "scripts/staged-generation-index.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class GenerationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.state = self.root / "state"
        self.staging = self.root / "staging"
        self.state.mkdir(mode=0o700)
        self.staging.mkdir(mode=0o700)
        self.index = module.Index(self.state, self.staging)
        self.index.initialize()

    def create(self, name, data=b"image", node=None):
        directory = self.staging / name
        directory.mkdir(mode=0o700)
        mode = "recover" if node else "provision"
        artifacts = []
        for path, role, content in [
            ("image.bin", "recovery-image" if node else "base-image", data),
            ("plan.json", "restore-plan" if node else "install-plan", b"{}")
        ]:
            (directory / path).write_bytes(content)
            artifacts.append({"path":path,"role":role,"size":len(content),
                              "sha256":hashlib.sha256(content).hexdigest()})
        raw = json.dumps({"schema_version":1,"mode":mode,"architecture":"arm64",
                          "source_node":node,"artifacts":artifacts}).encode()
        (directory / "manifest.json").write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def test_verified_generation_and_idempotency(self):
        digest = self.create("one")
        self.assertTrue(self.index.record("one",digest,"provision","arm64"))
        self.assertFalse(self.index.record("one",digest,"provision","arm64"))
        receipt = self.index.latest("provision","arm64")
        self.assertEqual(receipt["generation"],"one")
        self.assertFalse(receipt["production_last_good"])
        self.assertEqual(len(self.index.history()),1)

    def test_failed_new_generation_preserves_existing_receipt(self):
        digest = self.create("one")
        self.index.record("one",digest,"provision","arm64")
        self.create("two")
        with self.assertRaises(ValueError):
            self.index.record("two","0"*64,"provision","arm64")
        self.assertEqual(self.index.latest("provision","arm64")["generation"],"one")

    def test_new_generation_retains_old(self):
        for name in ("one","two"):
            digest = self.create(name, data=name.encode())
            self.index.record(name,digest,"provision","arm64")
        self.assertEqual(self.index.latest("provision","arm64")["generation"],"two")
        self.assertEqual(len(self.index.history()),2)
        self.assertTrue((self.staging/"one"/"image.bin").exists())

    def test_corrupt_latest_fails_closed(self):
        for name in ("one","two"):
            self.index.record(name,self.create(name),"provision","arm64")
        (self.staging/"two"/"image.bin").write_bytes(b"corrupt")
        with self.assertRaises(ValueError):
            self.index.latest("provision","arm64")

    def test_explicit_older_generation_no_automatic_fallback(self):
        node = "gway-001"
        first = self.create("one", data=b"first", node=node)
        second = self.create("two", data=b"second", node=node)
        for generation, digest in (("one", first), ("two", second)):
            self.index.record(generation, digest, "recover", "arm64", node)
        (self.staging/"two"/"image.bin").write_bytes(b"corrupt")
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        with self.assertRaises(ValueError):
            self.index.latest("recover", "arm64", node)
        result = self.index.verify_generation("one", first, "recover", "arm64", node)
        self.assertEqual(result["selection"], "explicit")
        self.assertEqual(result["generation"], "one")
        for flag in ("boot_tested", "production_last_good", "restore_verified",
                     "backup_admitted", "install_authorized"):
            self.assertFalse(result[flag])
        for args in (("one", second, "recover", "arm64", node),
                     ("one", first, "recover", "arm64", "gway-003"),
                     ("one", first, "recover", "amd64", node),
                     ("one", first, "provision", "arm64", None),
                     ("missing", first, "recover", "arm64", node),
                     ("two", second, "recover", "arm64", node)):
            with self.assertRaises(ValueError):
                self.index.verify_generation(*args)
        cli_spec = importlib.util.spec_from_file_location("box_cli", root/"scripts/gway-box.py")
        cli = importlib.util.module_from_spec(cli_spec)
        cli_spec.loader.exec_module(cli)
        argv = ["backup", "verify-generation", "--state-directory", str(self.state),
                "--staging-directory", str(self.staging), "--generation", "one",
                "--manifest-sha256", first, "--architecture", "arm64", "--source-node", node]
        for expected, args in ((0, argv), (2, argv[:-1]+["gway-003"])):
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(cli.main(args), expected)
            self.assertEqual(json.loads(out.getvalue())["status"],
                             "staged-integrity-verified" if expected == 0 else "rejected")
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})
        self.assertEqual(self.index.history()[0]["generation"], "two")

    def test_scoped_history_is_bounded_and_does_not_reverify_or_select(self):
        for name, node in (("first", "gway-001"), ("other", "gway-003"),
                           ("latest", "gway-001"), ("fresh", None)):
            digest = self.create(name, node=node)
            self.index.record(name, digest, "recover" if node else "provision", "arm64", node)
        (self.staging/"latest"/"image.bin").write_bytes(b"corrupt")
        before = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        rows = self.index.history(2, mode="recover", architecture="arm64", node="gway-001")
        self.assertEqual([r["generation"] for r in rows], ["latest", "first"])
        self.assertEqual(self.index.history(1, mode="recover", architecture="arm64",
                                            node="gway-001"), rows[:1])
        self.assertEqual(self.index.history(mode="recover", architecture="amd64",
                                            node="gway-001"), [])
        for kwargs in ({"mode":"recover"}, {"node":"gway-001"},
                       {"mode":"provision","architecture":"arm64","node":"gway-001"}):
            with self.assertRaises(ValueError):
                self.index.history(**kwargs)
        with self.assertRaises(ValueError):
            self.index.latest("recover", "arm64", "gway-001")
        cli_spec = importlib.util.spec_from_file_location("box_cli", root/"scripts/gway-box.py")
        cli = importlib.util.module_from_spec(cli_spec)
        cli_spec.loader.exec_module(cli)
        argv = ["backup", "staged-history", "--state-directory", str(self.state),
                "--staging-directory", str(self.staging), "--architecture", "arm64",
                "--source-node", "gway-001", "--limit", "2"]
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(cli.main(argv), 0)
        result = json.loads(out.getvalue())
        self.assertEqual(result["receipts"], rows)
        for flag in ("current_integrity_verified", "restore_verified", "production_last_good",
                     "backup_admitted", "boot_tested", "install_authorized"):
            self.assertFalse(result[flag])
        for bad in (argv[:-1]+["201"], argv[:-1]+["0"]):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(bad), 2)
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()})

    def test_scoped_history_rejects_invalid_receipt_metadata(self):
        self.index.record("one", self.create("one", node="gway-001"), "recover", "arm64", "gway-001")
        with self.index.transaction() as db:
            db.execute("UPDATE generations SET digest='untrusted diagnostic text'")
        with self.assertRaises(ValueError):
            self.index.history(mode="recover", architecture="arm64", node="gway-001")

    def test_recovery_scope(self):
        self.index.record("one",self.create("one",node="gway-001"),"recover","arm64","gway-001")
        self.assertIsNone(self.index.latest("recover","arm64","gway-003"))
        self.assertIsNone(self.index.latest("provision","arm64"))
        self.assertEqual(self.index.latest("recover","arm64","gway-001")["generation"],"one")

    def create_recovery_contract(self, name):
        digest = self.create(name, node="gway-001")
        directory = self.staging / name
        manifest = json.loads((directory / "manifest.json").read_bytes())
        (directory / "recovery").mkdir()
        for source, dest in (("gway-001.resources.json", "inventory.json"),
                             ("gway-001.dependencies.json", "dependencies.json")):
            raw = (root / "docs/recovery" / source).read_bytes()
            path = "recovery/" + dest
            (directory / path).write_bytes(raw)
            manifest["artifacts"].append({"path": path, "role": "metadata", "size": len(raw),
                                          "sha256": hashlib.sha256(raw).hexdigest()})
        raw = json.dumps(manifest).encode()
        (directory / "manifest.json").write_bytes(raw)
        return hashlib.sha256(raw).hexdigest()

    def evidence(self, generation, digest, **overrides):
        raw = json.dumps({"schema_version": 1, "scope": "disposable-fixture",
                          "generation": generation, "manifest_sha256": digest,
                          "source_node": "gway-001", "architecture": "arm64",
                          "group_id": "reports-replay", "fixture_id": "replication-replay",
                          "source_revision": "a"*40, "outcome": "passed",
                          **overrides}).encode()
        return raw, hashlib.sha256(raw).hexdigest()

    def test_attach_evidence_preserves_integrity_receipt(self):
        digest = self.create_recovery_contract("one")
        self.index.record("one", digest, "recover", "arm64", "gway-001")
        before = self.index.history()
        raw, sha = self.evidence("one", digest)
        args = ("one", digest, "arm64", "gway-001")
        self.assertTrue(self.index.attach_fixture_evidence(*args, raw, sha))
        self.assertFalse(self.index.attach_fixture_evidence(*args, raw, sha))
        reopened = module.Index(self.state, self.staging)
        result = reopened.fixture_evidence(*args)
        self.assertEqual(result["fixture_evidence"], [{"group_id": "reports-replay",
                         "fixture_id": "replication-replay", "evidence_sha256": sha}])
        self.assertFalse(result["restore_verified"])
        self.assertFalse(result["production_last_good"])
        self.assertEqual(reopened.history(), before)
        self.assertEqual(reopened.latest("recover", "arm64", "gway-001")["generation"], "one")

    def test_evidence_requires_matching_committed_generation(self):
        digest = self.create_recovery_contract("one")
        raw, sha = self.evidence("one", digest)
        with self.assertRaises(ValueError):
            self.index.attach_fixture_evidence("one", digest, "arm64", "gway-001", raw, sha)

    def test_evidence_rejects_wrong_scope_or_digest_or_group(self):
        digest = self.create_recovery_contract("one")
        self.index.record("one", digest, "recover", "arm64", "gway-001")
        args = ("one", digest, "arm64", "gway-001")
        for overrides in ({"scope": "production"}, {"group_id": "unknown"},
                          {"outcome": "failed"}, {"manifest_sha256": "0"*64},
                          {"source_node": "gway-003"}):
            raw, sha = self.evidence("one", digest, **overrides)
            with self.assertRaises(ValueError):
                self.index.attach_fixture_evidence(*args, raw, sha)
        raw, sha = self.evidence("one", digest)
        with self.assertRaises(ValueError):
            self.index.attach_fixture_evidence(*args, raw, "0"*64)
        self.assertEqual(self.index.fixture_evidence(*args)["fixture_evidence"], [])

    def test_evidence_no_overwrite_and_no_cross_generation(self):
        first = self.create_recovery_contract("one")
        second = self.create_recovery_contract("two")
        for name, digest in (("one", first), ("two", second)):
            self.index.record(name, digest, "recover", "arm64", "gway-001")
        args = ("one", first, "arm64", "gway-001")
        raw, sha = self.evidence("one", first)
        self.index.attach_fixture_evidence(*args, raw, sha)
        with self.assertRaises(ValueError):
            self.index.attach_fixture_evidence("two", second, "arm64", "gway-001", raw, sha)
        changed, new_sha = self.evidence("one", first, source_revision="b"*40)
        with self.assertRaises(ValueError):
            self.index.attach_fixture_evidence(*args, changed, new_sha)
        self.assertEqual(self.index.fixture_evidence(*args)["fixture_evidence"][0]["evidence_sha256"], sha)

    def test_evidence_read_revalidates_complete_schema_and_digest(self):
        digest = self.create_recovery_contract("one")
        self.index.record("one", digest, "recover", "arm64", "gway-001")
        args = ("one", digest, "arm64", "gway-001")
        raw, sha = self.evidence("one", digest)
        self.index.attach_fixture_evidence(*args, raw, sha)
        for overrides in ({"scope":"production"}, {"outcome":"failed"},
                          {"schema_version":2}, {"source_revision":"invalid"},
                          {"unexpected":"field"}, {"fixture_id":"another"}):
            changed, new_sha = self.evidence("one", digest, **overrides)
            with self.index.transaction() as db:
                db.execute("UPDATE fixture_evidence SET raw=?, evidence_digest=?", (changed, new_sha))
            before = self.index.path.read_bytes()
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                self.index.fixture_evidence(*args)
            self.assertEqual(self.index.path.read_bytes(), before)
        for changed in ("not a blob", b"x"*(1024*1024+1), b"{}"):
            with self.index.transaction() as db:
                db.execute("UPDATE fixture_evidence SET raw=?, evidence_digest=?", 
                           (changed, hashlib.sha256(changed.encode() if isinstance(changed,str) else changed).hexdigest()))
            with self.assertRaises(ValueError):
                self.index.fixture_evidence(*args)
        with self.index.transaction() as db:
            db.execute("UPDATE fixture_evidence SET raw=?, evidence_digest=?", (raw, sha))
        self.assertEqual(self.index.fixture_evidence(*args)["fixture_evidence"][0]["evidence_sha256"], sha)

    def test_evidence_read_rejects_corrupted_generation(self):
        digest = self.create_recovery_contract("one")
        self.index.record("one", digest, "recover", "arm64", "gway-001")
        args = ("one", digest, "arm64", "gway-001")
        raw, sha = self.evidence("one", digest)
        self.index.attach_fixture_evidence(*args, raw, sha)
        (self.staging / "one/image.bin").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.index.fixture_evidence(*args)

    def test_retain_export_independent_storage(self):
        digest = self.create_recovery_contract("one")
        raw, sha = self.evidence("one",digest)
        export = self.root/"export"
        export.mkdir(mode=0o700)
        shutil.copytree(self.staging/"one",export/"generation")
        (export/"receipt.json").write_bytes(raw)
        (export/"receipt.sha256").write_text(sha+"\n")
        state,stage = self.root/"retained-state",self.root/"retained-stage"
        state.mkdir(mode=0o700)
        stage.mkdir(mode=0o700)
        retained = module.Index(state,stage)
        retained.initialize()
        with self.assertRaises(ValueError):
            retained.retain_fixture_export(export,"one",digest,"arm64","gway-001","0"*64)
        self.assertEqual(retained.history(),[])
        self.assertFalse((stage/"one").exists())
        # Simulate interruption after integrity receipt but before detached evidence attachment.
        shutil.copytree(export/"generation",stage/"one")
        retained.record("one",digest,"recover","arm64","gway-001")
        self.assertEqual(retained.fixture_evidence("one",digest,"arm64","gway-001")["fixture_evidence"],[])
        result = retained.retain_fixture_export(export,"one",digest,"arm64","gway-001",sha)
        self.assertEqual(retained.retain_fixture_export(export,"one",digest,"arm64","gway-001",sha),result)
        shutil.rmtree(export)
        self.assertEqual(module.Index(state,stage).fixture_evidence("one",digest,"arm64","gway-001"),result)
        self.assertFalse(result["production_last_good"])

    def test_no_reinitialize(self):
        self.index.record("one",self.create("one"),"provision","arm64")
        with self.assertRaises(FileExistsError):
            self.index.initialize()
        self.assertEqual(len(self.index.history()),1)


if __name__ == "__main__":
    unittest.main()
