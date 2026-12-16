import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

import test_build_owner_archive

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("verify_archive",ROOT/"scripts/verify-owner-archive.py")
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ArchiveLayoutTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.path=self.root/"owner.tar"
        self.owner="arthexis/fixture"

    def create(self,paths=("bin/tool",),declared=("bin/tool",),kind=tarfile.REGTYPE,
               uid=0,mode=0o755):
        with tarfile.open(self.path,"w",format=tarfile.USTAR_FORMAT) as t:
            for path in paths:
                member=tarfile.TarInfo(path)
                member.mode=mode
                member.uid=uid
                member.type=kind
                data=b"fixture"
                member.size=len(data) if kind==tarfile.REGTYPE else 0
                t.addfile(member,io.BytesIO(data) if member.size else None)
            data=json.dumps({"schema_version":1,"owner":self.owner,"paths":list(declared)}).encode()
            item=tarfile.TarInfo("offline-artifact.json")
            item.size=len(data)
            t.addfile(item,io.BytesIO(data))

    def check(self,digest=None):
        return module.verify_archive(self.path,digest or hashlib.sha256(self.path.read_bytes()).hexdigest(),self.owner)

    def test_valid_canonical_layout(self):
        self.create()
        proof=self.check()
        self.assertEqual(proof["files"],2)
        self.assertTrue(proof["archive_layout_verified"])
        self.assertFalse(proof["payload_extracted"])
        self.assertFalse(proof["install_authorized"])

    def test_exact_builder_output(self):
        fixture=test_build_owner_archive.OwnerArchiveTests()
        fixture.setUp()
        try:
            proof=module.builder.build(fixture.repo,fixture.sha,self.path,fixture.owner)
            self.assertEqual(self.check(proof["sha256"])["files"],proof["files"])
        finally:
            fixture.doCleanups()

    def test_unlisted_duplicate_traversal_and_special_members(self):
        for kwargs in ({"paths":("bin/tool","secret")},{"paths":("bin/tool","bin/tool")},
                       {"paths":("../escape",),"declared":("../escape",)},
                       {"kind":tarfile.SYMTYPE},{"uid":1},{"mode":0o777}):
            with self.subTest(kwargs=kwargs):
                self.create(**kwargs)
                with self.assertRaises(ValueError):
                    self.check()

    def test_extra_tail_and_wrong_digest(self):
        self.create()
        with self.assertRaises(ValueError):
            self.check("0"*64)
        with self.path.open("ab") as out:
            out.write(bytes(10240))
        with self.assertRaises(ValueError):
            self.check()
