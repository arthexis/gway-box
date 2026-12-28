"""Synthetic site builders only. No site-specific implementation or activation."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import test_recovery_dispatch_composer as fixture

SCRIPT = fixture.SCRIPT.with_name("compose-recovery-site.py")
spec = importlib.util.spec_from_file_location("site_composer", SCRIPT)
site = importlib.util.module_from_spec(spec)
spec.loader.exec_module(site)
c = site.dispatch
BODY = '''
    def admission(pins, deadline):
        raise RuntimeError("fixture admission never invoked")
    def capture(pins, directory, held, deadline):
        raise RuntimeError("fixture capture never invoked")
    return {"hold_admission": admission, "capture_scope": capture}
'''


class SiteTests(unittest.TestCase):
    def setUp(self):
        f = fixture.ComposeTests("test_offline_one_shot_is_dispatch_compatible_and_exclusive")
        f.setUp()
        self.addCleanup(f.doCleanups)
        self.f, self.folder = f, f.directory
        inv, _, _, public = c.source_inputs()
        self.keys = [g["id"] for g in inv["groups"]]
        self.sources = {key: (site.HEADER + BODY.replace("fixture", key)).encode() for key in self.keys}
        self.review = dict(schema_version=1, box_id=c.BOX, source_sha256=c.digest(public),
                           selection_sha256=c.digest(c.installed._parse(f.data["selection"])),
                           approval_sha256=c.digest(c.installed._parse(f.data["approval"])),
                           policy_sha256=c.raw_hash(f.data["policy"]), system_groups=[],
                           system_reviews_sha256=c.digest({}))

    def save(self):
        self.review["groups"] = {k:c.raw_hash(v) for k,v in self.sources.items()}
        raw = json.dumps(self.review).encode()
        for name, data in [("site-review.json",raw), *((f"owner-{k}.py",v) for k,v in self.sources.items())]:
            path = self.folder/name
            path.write_bytes(data)
            path.chmod(0o600)
        return c.raw_hash(raw)

    def draft(self):
        raw, _ = site.compose(self.folder,self.save())
        self.f.review["site_sha256"] = c.raw_hash(raw)
        return raw, c.compose(self.f.review,self.f.data,self.f.now)

    def pair_inputs(self):
        pin = self.save()
        raw, _ = site.compose(self.folder, pin)
        self.f.review["site_sha256"] = c.raw_hash(raw)
        return pin, self.f.save()

    def test_pair_is_private_and_round_trips_without_executing_owners(self):
        pins = self.pair_inputs()
        path = self.folder/"recovery-pair.draft.json"
        with patch.object(c.installed, "_compile_builder", side_effect=AssertionError):
            result = site.pair(self.folder, *pins, self.f.now)
            self.assertFalse(path.exists())
            written = site.pair(self.folder, *pins, self.f.now, write=True)
            self.assertEqual(written["files"], result["files"])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            files = json.loads(path.read_bytes())["files"]
            plan = json.loads(files["recovery-dispatch.json"])
            self.assertEqual(c.raw_hash(files["site.py"].encode()), plan["provider_components"]["site"])
            with self.assertRaises(FileExistsError):
                site.pair(self.folder, *pins, self.f.now, write=True)

    def test_mixed_approval_rejected_before_publication(self):
        self.review["approval_sha256"] = "c"*64
        pins = self.pair_inputs()
        with self.assertRaises(ValueError):
            site.pair(self.folder, *pins, self.f.now, write=True)
        self.assertFalse((self.folder/"recovery-pair.draft.json").exists())

    def test_installer_checks_real_package_and_publishes_dispatch_last(self):
        from contextlib import ExitStack
        from types import SimpleNamespace
        pins = self.pair_inputs()
        approved = site.pair(self.folder, *pins, self.f.now)["files"]["recovery-dispatch.json"]
        inst = c.installed
        published = {}
        def read(path, **kwargs):
            if path == inst.ADAPTER_FILE:
                return (c.ROOT/"owners/components/group-adapters.py").read_bytes()
            if path == inst.POLICY:
                return self.f.data["policy"]
            if path in published:
                return published[path]
            return (c.ROOT/path.relative_to("/opt/gway-box")).read_bytes()
        def publish(path, data):
            self.assertNotIn(path, published)
            published[path] = data
        with ExitStack() as stack:
            for target, value in (("os.getresuid", (0,0,0)), ("socket.gethostname", "gway-001"),
                                  ("os.path.lexists", False)):
                stack.enter_context(patch(target, return_value=value))
            stack.enter_context(patch("sys.flags", SimpleNamespace(isolated=1, verbose=0, optimize=0, dont_write_bytecode=1)))
            stack.enter_context(patch.object(site, "_publish", side_effect=publish))
            stack.enter_context(patch.object(inst, "_read", side_effect=read))
            stack.enter_context(patch.object(site, "_trusted_destinations"))
            stack.enter_context(patch.object(inst, "_compile_builder", side_effect=AssertionError))
            with self.assertRaises(ValueError):
                site.install_pair(self.folder, *pins, "a"*64, self.f.now)
            self.assertFalse(published)
            result = site.install_pair(self.folder, *pins, approved, self.f.now)
            self.assertTrue(result["installed"])
            self.assertFalse(result["admitted"])
            self.assertEqual(list(published), [inst.COMPONENTS/"site.py", inst.DISPATCH])
            self.assertEqual(c.raw_hash(published[inst.DISPATCH]), approved)

    def test_no_pair_install_with_foreign_dispatch_digest(self):
        pins = self.pair_inputs()
        with patch.object(site, "_publish", side_effect=AssertionError), self.assertRaises(ValueError):
            site.install_pair(self.folder, *pins, "a"*64, self.f.now)

    def test_publication_never_replaces_an_existing_file(self):
        out = self.folder/"site.py"
        with patch.object(c.installed, "_read", side_effect=lambda path, **kw: path.read_bytes()):
            site._publish(out, b"first")
            site._publish(out, b"first")
            with self.assertRaises(ValueError):
                site._publish(out, b"second")
        self.assertEqual(out.read_bytes(), b"first")

    def test_check_only_exclusive_draft_and_receipt(self):
        pin = self.save()
        out = self.folder/"site.draft.py"
        with patch.object(c.installed,"_compile_builder",side_effect=AssertionError):
            preview = site.process(self.folder,pin)
            self.assertFalse(out.exists())
            result = site.process(self.folder,pin,write=True)
            with self.assertRaises(FileExistsError):
                site.process(self.folder,pin,write=True)
        self.assertEqual(preview["site_sha256"],result["site_sha256"])
        self.assertEqual(c.raw_hash(out.read_bytes()),result["site_sha256"])
        self.assertEqual(out.stat().st_mode & 0o777,0o600)
        self.assertFalse(result["owner_authenticated"] or result["activation_authorized"] or result["admitted"])

    def test_real_provider_builds_nine_groups_without_entering_scopes(self):
        raw,bundle = self.draft()
        def read(path, **kw):
            if path == c.installed.ADAPTER_FILE:
                return (c.ROOT/"owners/components/group-adapters.py").read_bytes()
            if path.stem == "site":
                return raw
            return (c.ROOT/"owners/components"/path.name).read_bytes()
        with patch.object(c.installed,"_read",side_effect=read):
            auth = c.installed._provider(c.source_inputs()[2])(bundle)
        self.assertEqual(set(auth["verifiers"]),set(self.keys))
        self.assertIn("postgres",auth["captures"])
        self.assertIn("codex-primary",auth["captures"])

    def test_builder_refuses_review_or_group_substitution(self):
        raw,bundle = self.draft()
        builder = c.installed._compile_builder(raw,Path("site.py"))
        for name in self.keys:
            callbacks = builder(bundle,group=name)
            with self.assertRaisesRegex(RuntimeError,name):
                callbacks["hold_admission"]({},1)
        with self.assertRaises(ValueError):
            builder(bundle,group="unknown")
        for field in ("approval","selection","inventory","dependencies","system_reviews","provider_components","custody"):
            changed = copy.deepcopy(bundle)
            if field == "custody":
                changed[field]["runtime_manifest_sha256"] = "0"*64
            else:
                changed[field]["extra"] = True
            with self.subTest(field=field),self.assertRaises(ValueError):
                builder(changed,group=self.keys[0])

    def test_incomplete_and_changed_inputs(self):
        pin = self.save()
        with self.assertRaises(ValueError):
            site.process(self.folder,"b"*64)
        path = self.folder/("owner-"+self.keys[0]+".py")
        path.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            site.process(self.folder,pin)
        del self.sources[self.keys[0]]
        with self.assertRaises(ValueError):
            site.process(self.folder,self.save())

    def test_system_scope_requires_separate_reconciliation(self):
        self.review["system_groups"] = ["kindle-replay"]
        with self.assertRaises(ValueError):
            site.process(self.folder,self.save())
        self.sources["kindle-replay"] = (site.HEADER + BODY.replace(
            "    return {", "    def restore(pins, directory, deadline):\n        raise RuntimeError\n"
            "    return {'reconcile':restore, ")).encode()
        self.assertEqual(site.process(self.folder,self.save())["group_count"],9)
        self.review["system_groups"] = ["charging-recovery"]
        with self.assertRaises(ValueError):
            site.process(self.folder,self.save())

    def test_import_effect_default_argument_and_missing_capture_rejected(self):
        for bad in ("import sys\n"+site.HEADER+BODY, site.HEADER+BODY+"print(1)\n",
                    site.HEADER+BODY.replace("pins, deadline", "pins, deadline=effect()"),
                    site.HEADER+BODY.replace("capture_scope","other"),
                    site.HEADER+BODY.replace("capture(pins,", "capture("),
                    site.HEADER+"\n    return {}\n"):
            with self.assertRaises(ValueError):
                site.fragment(bad.encode(),0,False)

    def test_cli_syntax_error_does_not_expose_source(self):
        self.sources[self.keys[0]] = (site.HEADER+"\n    private_marker = !\n").encode()
        result = subprocess.run([sys.executable,"-I","-B",str(SCRIPT),"--directory",str(self.folder),
                                 "--review-sha256",self.save(),"--write-draft"],capture_output=True)
        self.assertEqual(result.returncode,2)
        self.assertEqual(result.stderr,b"")
        self.assertNotIn(b"private_marker",result.stdout)
        self.assertFalse((self.folder/"site.draft.py").exists())
