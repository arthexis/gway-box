import copy
from datetime import datetime,timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("generation",BASE/"scripts/recovery-generation.py")
g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)

class GenerationTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.top=Path(self.tmp.name);self.root=self.top/"root";self.firmware=self.top/"boot"
        self.root.mkdir(mode=0o700);self.firmware.mkdir(mode=0o700)
        self.write("etc/fstab",b"PARTUUID=new-root / ext4 defaults 0 1\nPARTUUID=new-boot /boot/firmware vfat defaults 0 2\n")
        self.write("etc/machine-id",b"machine\n")
        (self.firmware/"cmdline.txt").write_text("root=PARTUUID=new-root rootwait")
        (self.root/"var/lib").mkdir(parents=True,exist_ok=True)
        self.machine=hashlib.sha256(b"machine").hexdigest()
        self.source=dict(machine_sha256=self.machine,root_uuid="old-root-uuid",boot_uuid="old-boot-uuid",root_partuuid="old-root",boot_partuuid="old-boot")
        self.candidate=dict(machine_sha256=self.machine,root_uuid="new-root-uuid",boot_uuid="new-boot-uuid",root_partuuid="new-root",boot_partuuid="new-boot")
        self.spec={"schema_version":1,"source_node":"gway-001","generation":"a"*32,"scope":"partial",
          "resources":[{"id":"helper","owner":"gway-box","category":"backup-tools","stage":"next-backup","kind":"path",
                        "selector":{"path":"opt/gway-box/scripts/snapshot-sqlite.py"},"disposition":"required"}]}
        self.baseline={"schema_version":1,"source_node":"gway-001","generation":"a"*32,"scope":"partial",
           "source_identity":self.source,"spec_sha256":g.audit.digest(self.spec),
           "resources":[{**self.spec["resources"][0],"expected":None}]}
        raw=g.audit.canonical(self.baseline)+b"\n";self.basefile=self.top/"baseline.json";self.basefile.write_bytes(raw);self.basefile.chmod(0o600)
        manifest={}
        for name in g.MIN_RUNTIME:
            data=("fixture "+name).encode();self.write("opt/gway-box/"+name,data)
            manifest[name]=hashlib.sha256(data).hexdigest()
        self.review=dict(schema_version=1,source_node="gway-001",generation="a"*32,parent_generation=None,
                         parent_marker_sha256=None,staging_root=str(self.root),staging_firmware=str(self.firmware),source_identity=self.source,candidate_identity=self.candidate,
                         baseline_sha256=hashlib.sha256(raw).hexdigest(),runtime_manifest=manifest,
                         runtime_manifest_sha256=g.audit.digest(manifest))
        self.now=datetime(2026,12,24,8,0,tzinfo=timezone.utc)
    def write(self,rel,raw):
        p=self.root/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw);p.chmod(0o644);return p
    def prepare(self,**kw):
        return g.prepare(self.root,self.firmware,self.review,g.audit.digest(self.review),self.basefile,now=self.now,**kw)
    def status(self,identity=None,pin=None):
        tree=g.audit.Tree(self.root,self.firmware)
        # The real read-only query requires a root-owned marker. A local
        # unprivileged fixture models that metadata, without changing owners.
        original=tree.meta
        def meta(path):
            m=original(path)
            if path==g.MARKER:m=dict(m,uid=0)
            return m
        with patch.object(tree,"meta",side_effect=meta):
            return g.status(tree,identity or self.candidate,pin)
    def test_preserves_baseline_and_runtime_in_staged_generation(self):
        result=self.prepare()
        self.assertEqual(result["status"],"generation-evidence-prepared")
        self.assertEqual((self.root/g.BASELINE).read_bytes(),self.basefile.read_bytes())
        self.assertEqual(statmode(self.root/g.MARKER),0o600)
        self.assertFalse(result["media_written"]);self.assertFalse(result["backup_admitted"])
        self.assertEqual(result["source_scope"],"partial")
        observed=self.status(pin=result["marker_sha256"])
        self.assertEqual(observed["origin"],"restore-derived");self.assertTrue(observed["verified"])
        self.assertEqual(observed["generation"],"a"*32)
        self.assertTrue(observed["runtime_matches_prepared_generation"])
        self.assertFalse(self.status()["verified"])
        with self.assertRaises(FileExistsError):self.prepare()
        self.write("opt/gway-box/scripts/snapshot-sqlite.py",b"changed runtime")
        self.assertFalse(self.status(pin=result["marker_sha256"])["runtime_matches_prepared_generation"])
    def test_copied_marker_wrong_identity_and_missing_baseline(self):
        result=self.prepare()
        self.assertEqual(self.status(self.source,result["marker_sha256"])["reason"],"marker-media-identity-mismatch")
        self.assertEqual(self.status(pin="e"*64)["reason"],"marker-independent-pin-mismatch")
        (self.root/g.BASELINE).unlink()
        self.assertEqual(self.status(pin=result["marker_sha256"])["reason"],"retained-baseline-unavailable")
    def test_missing_snapshot_helper_blocks_without_evidence_write(self):
        (self.root/"opt/gway-box/scripts/snapshot-sqlite.py").unlink()
        with self.assertRaises(FileNotFoundError):self.prepare()
        self.assertFalse((self.root/g.MARKER).exists())
        self.assertFalse((self.root/g.BASELINE).exists())
    def test_noncanonical_parent_and_reused_target_fail_closed(self):
        review=copy.deepcopy(self.review);review["candidate_identity"]=review["source_identity"]
        with self.assertRaises(ValueError):g.validate_review(review)
        with self.assertRaises(ValueError):g.private_stage(Path("/"))
        path=self.root/"var/lib/gway-box";path.symlink_to(self.top)
        with self.assertRaises(ValueError):self.prepare()
        self.assertFalse((self.top/"recovery").exists())
    def test_parent_marker_bound_to_source_media(self):
        parent=dict(schema_version=1,kind="provisioned",source_node="gway-001",generation="b"*32,parent_generation=None,
            source_identity=None,candidate_identity=self.source,created_at="2025-01-01T00:00:00Z",baseline_sha256=None,
            runtime_manifest_sha256=None,review_sha256="c"*64)
        path=self.top/"parent.json";path.write_bytes(g.audit.canonical(parent));path.chmod(0o600)
        self.review["parent_generation"]=parent["generation"];self.review["parent_marker_sha256"]=hashlib.sha256(path.read_bytes()).hexdigest()
        with self.assertRaises(ValueError):self.prepare()
        result=self.prepare(parent_marker=path)
        self.assertEqual(self.status(pin=result["marker_sha256"])["parent_generation"],"b"*32)
    def test_legacy_no_claim_of_original(self):
        self.write(g.LEGACY_RECEIPT,b"legacy!")
        r=self.status()
        self.assertEqual(r["origin"],"unknown");self.assertFalse(r["verified"]);self.assertTrue(r["legacy_receipt_present"])

def statmode(p):return p.stat().st_mode&0o777
if __name__=="__main__":unittest.main()
