"""Owner provider wiring and real disposable SQLite set capture; no live node."""
from contextlib import contextmanager, closing
import copy
import hashlib
import importlib.util
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


installed=load("installed_provider_test",ROOT/"scripts/recovery-installed.py")
provider=load("provider_test",ROOT/"owners/recovery-provider.py")


class ProviderTests(unittest.TestCase):
    def setUp(self):
        self.bundle={"schema_version":2,"custody":{},"inventory":{"groups":[
            {"id":"developer-continuation","members":["dbs","history"]},
            {"id":"reports-replay","members":["warehouse"]}]},
            "selection":{"bindings":[
                {"id":"dbs","method":"sqlite-discovery","selectors":[{"kind":"sqlite"}]},
                {"id":"history","method":"owner-contract","selectors":[{"kind":"file"}]},
                {"id":"warehouse","method":"sqlite","selectors":[{"kind":"sqlite"}]}]},
            "system_reviews":{"reports-replay":{}},"provider_sha256":"b"*64,
            "owner_import_paths":["/fixture"]}
        self.names={"root","media","group-developer-continuation","group-reports-replay"}
        self.bundle["provider_components"]={name:"a"*64 for name in self.names}
        self.calls=[]
        @contextmanager
        def scope(*args):
            self.calls.append(args)
            yield args
        self.scope=scope
        self.verify=lambda *a: True
        self.capture=lambda *a: self.calls.append(a)
        self.parts={"root":lambda b,**kw:{"root_scope":scope,"assembled_verifier":self.verify},
            "media":lambda b:{"media_scope":scope,"hold_custody":scope},
            "group-developer-continuation":lambda b:{"scope":scope,"verify":self.verify,"hold_admission":scope,"verify_assembled":self.verify,
                 "captures":{"history":self.capture},"sqlite_sets":["dbs"]},
            "group-reports-replay":lambda b:{"scope":scope,"verify":self.verify,"hold_admission":scope,"verify_assembled":self.verify,
                 "captures":{},"sqlite_sets":[],"reconcile":scope}}

    def test_composes_exact_live_callbacks_without_entering_scopes(self):
        result=provider.build_authorities(self.bundle,self.parts,installed._capture_sqlite_set)
        self.assertEqual(set(result),installed.AUTH_FIELDS)
        self.assertEqual(self.calls,[])
        self.assertEqual(set(result["captures"]),{"dbs","history"})
        self.assertIs(result["captures"]["dbs"],installed._capture_sqlite_set)
        with result["group_scope_factory"]("developer-continuation","dir","attempt","held") as proof:
            self.assertEqual(proof,("dir","attempt","held"))
        with result["reconciliation_scope_factory"]({"group":"reports-replay"},"dir",42) as proof:
            self.assertEqual(proof,({"group":"reports-replay"},"dir",42))
        with self.assertRaises(ValueError):
            with result["reconciliation_scope_factory"]({"group":"developer-continuation"},"dir",42):
                self.fail("unreviewed restoration")

    def test_grouped_git_companions_remain_native_only_with_reviewed_layout(self):
        row = {"method": "git-worktree", "selectors": [
            {"kind": "git-worktree"}, {"kind": "git-note"}, {"kind": "git-bare"}]}
        self.assertFalse(provider._native(row))
        row["git_layout"] = {"transfer": "direct-v1"}
        self.assertTrue(provider._native(row))
        row["selectors"].append({"kind": "directory"})
        self.assertFalse(provider._native(row))

    def test_missing_or_wrong_owner_capture_fails(self):
        for explicit,sqlite_sets in (({},[]),({"history":self.capture,"dbs":self.capture},["dbs"]),
                                     ({"warehouse":self.capture},["dbs"]),({},["history","dbs"]),
                                     ({"history":self.capture},["dbs","dbs"])):
            with self.subTest(explicit=explicit.keys(),sqlite_sets=sqlite_sets):
                parts=dict(self.parts)
                parts["group-developer-continuation"]=lambda b:{"scope":self.scope,"verify":self.verify,"hold_admission":self.scope,"verify_assembled":self.verify,
                                              "captures":explicit,"sqlite_sets":sqlite_sets}
                with self.assertRaises(ValueError):
                    provider.build_authorities(self.bundle,parts,installed._capture_sqlite_set)
        self.assertEqual(self.calls,[])

    def test_missing_component_or_restoration_fails(self):
        parts=dict(self.parts)
        del parts["media"]
        with self.assertRaises(ValueError): provider.build_authorities(self.bundle,parts,self.capture)
        parts=dict(self.parts)
        parts["group-reports-replay"]=lambda b:{"scope":self.scope,"verify":self.verify,"hold_admission":self.scope,"verify_assembled":self.verify,"captures":{},"sqlite_sets":[]}
        with self.assertRaises(ValueError): provider.build_authorities(self.bundle,parts,self.capture)
        self.assertEqual(self.calls,[])

    def test_builder_cannot_change_other_review(self):
        original=copy.deepcopy(self.bundle)
        parts=dict(self.parts)
        def root(bundle,**kw):
            bundle["selection"]["bindings"].clear()
            return self.parts["root"](bundle)
        parts["root"]=root
        def media(bundle):
            self.assertEqual(bundle,original)
            return self.parts["media"](bundle)
        parts["media"]=media
        provider.build_authorities(self.bundle,parts,self.capture)
        self.assertEqual(self.bundle,original)

    def test_component_pin_is_bound_and_exact(self):
        old=installed._runtime_pin(self.bundle)
        self.bundle["provider_components"]["root"]="c"*64
        self.assertNotEqual(old,installed._runtime_pin(self.bundle))
        self.assertEqual(set(installed._component_pins(self.bundle)),self.names)
        for invalid in ({"root":"a"*64},{**self.bundle["provider_components"],"../bad":"a"*64},
                        {**self.bundle["provider_components"],"root":"not-a-sha"}):
            self.bundle["provider_components"]=invalid
            with self.assertRaises(ValueError): installed._component_pins(self.bundle)

    def test_all_component_bytes_required_before_any_code(self):
        raw=b'def build_authorities(bundle): return {}\n'
        self.bundle["provider_components"]={name:hashlib.sha256(raw).hexdigest() for name in self.names}
        def read(path,**kwargs):
            self.assertEqual(kwargs,{"uid":0,"private":False})
            self.assertEqual(path.parent,installed.COMPONENTS)
            return b'changed' if path.stem=="root" else raw
        with patch.object(installed,"_read",side_effect=read), patch.object(installed,"_compile_builder") as compile_builder:
            with self.assertRaises(ValueError): installed._provider(b"provider")(self.bundle)
            compile_builder.assert_not_called()
        provider_source=b'def build_authorities(bundle, parts, sqlite_set): return sorted(parts)\n'
        with patch.object(installed,"_read",return_value=raw):
            self.assertEqual(installed._provider(provider_source)(self.bundle),sorted(self.names))


class SQLiteSetTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=Path.home())
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.stage=self.root/"stage"
        self.stage.mkdir(mode=0o700)
        self.sources=[]
        self.binding={"method":"sqlite-discovery","basis":{"kind":"owner-source"},"selectors":[]}
        for name,extension in (("codex-dev",".db"),("faults",".sqlite3")):
            db=self.root/(name+extension)
            with closing(sqlite3.connect(db)) as connection, connection:
                connection.execute("CREATE TABLE example(value TEXT)")
                connection.execute("INSERT INTO example VALUES (?)",(name,))
            self.sources.append(db)
            self.binding["selectors"].append({"id":name,"kind":"sqlite","path":str(db)})
        self.checks=0
        outer=self
        class Held:
            def recheck(self):
                outer.checks+=1
                return True
        self.proof=Held()

    def capture(self):
        return installed._capture_sqlite_set(self.binding,self.stage/"captured",self.stage/"restored",30,self.proof)

    def test_real_snapshot_and_restore_of_two_selected_databases(self):
        self.capture()
        self.assertGreaterEqual(self.checks,6)
        for database in self.sources:
            name=database.stem
            for output in ("captured","restored"):
                path=self.stage/output/name
                with closing(sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1",uri=True)) as db:
                    self.assertEqual(db.execute("SELECT value FROM example").fetchall(),[(name,)])
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(),[("ok",)])
        with self.assertRaises(ValueError): self.capture()

    def test_unreviewed_or_duplicate_selection_never_stages(self):
        self.binding["selectors"][1]["kind"]="discovery-root"
        with self.assertRaises(ValueError): self.capture()
        self.binding["selectors"][1]["kind"]="sqlite"
        self.binding["selectors"][1]["path"]=self.binding["selectors"][0]["path"]
        with self.assertRaises(ValueError): self.capture()
        self.assertFalse(list(self.stage.iterdir()))

    def test_lost_held_scope_blocks_second_snapshot(self):
        real=installed.selected.supervisor.native_roundtrip
        def capture(*args):
            real(*args)
            self.proof.recheck=lambda:False
        with patch.object(installed.selected.supervisor,"native_roundtrip",side_effect=capture) as call:
            with self.assertRaises(ValueError): self.capture()
            self.assertEqual(call.call_count,1)
        self.assertFalse((self.stage/"restored/faults").exists())


if __name__=="__main__":
    unittest.main()
