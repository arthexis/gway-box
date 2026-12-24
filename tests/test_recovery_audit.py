import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("audit",BASE/"scripts/recovery-audit.py")
a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a)

def row(name,category,kind,selector,stage="offline",owner="gway-box",disposition="required"):
    return dict(id=name,category=category,kind=kind,stage=stage,owner=owner,selector=selector,disposition=disposition)
def path(name,category,selector,kind="path",stage="offline"):
    return row(name,category,kind,{"path":selector},stage)
def receipt(name,category,proof,stage="offline"):
    return row(name,category,"owner-evidence",{"proof":proof},stage)

class AuditTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)/"root";self.root.mkdir()
        self.boot=Path(self.temp.name)/"firmware";self.boot.mkdir()
        self.tree=a.Tree(self.root,self.boot)
        self.ident=dict(machine_sha256="a"*64,root_uuid="root-new",root_partuuid="root-part",
                        boot_uuid="boot-new",boot_partuuid="boot-part")
        self.old=dict(self.ident,root_uuid="root-old",root_partuuid="root-old-part",boot_uuid="boot-old",boot_partuuid="boot-old-part")
        self.write("etc/fstab",b"PARTUUID=root-part / ext4 defaults 0 1\nPARTUUID=boot-part /boot/firmware vfat defaults 0 2\n")
        (self.boot/"cmdline.txt").write_text("root=PARTUUID=root-part rootwait")
        self.write("etc/machine-id",b"machine")
        self.write("var/lib/dpkg/status",b"Package: example\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1\n")
        self.write("home/test/project/.git/HEAD",b"1"*40+b"\n")
        self.write("home/test/project/.git/objects/11/"+"1"*38,b"object")
        self.write("home/test/project/.git/objects/22/"+"2"*38,b"object")
        self.write("etc/systemd/system/example.service",b"[Service]\n")
        self.write("opt/helper.py",b"helper")
        self.write("var/lib/postgresql/15/main/PG_VERSION",b"15\n")
        self.db=self.root/"var/lib/state.sqlite";self.db.parent.mkdir(parents=True,exist_ok=True)
        with sqlite3.connect(self.db) as d: d.execute("create table state(x)");d.execute("insert into state values (42)")
        self.spec={"schema_version":1,"source_node":"gway-001","generation":"b"*32,"scope":"complete","resources":[
            path("root-fstab","boot","etc/fstab","file-hash"),
            path("packages","packages","var/lib/dpkg/status","packages"),
            path("system-unit","units","etc/systemd/system/example.service","file-hash"),
            path("git-head","worktrees","home/test/project/.git","git-head"),
            path("database","databases","var/lib/state.sqlite","sqlite"),
            path("machine-id","identity","etc/machine-id"),
            path("backup-helper","backup-tools","opt/helper.py","file-hash","next-backup"),
            row("postgres-cache","excluded","exclusion",{"path":"var/lib/postgresql/15/main/base/12/pg_internal.init","reason":"pg-cache"},disposition="excluded"),
            receipt("offline-proof","boot","offline-integrity"),
            receipt("release-pin","releases","release"),
            receipt("owner-state","owner-state","owner-restore"),
            receipt("postgres-proof","databases","postgres-logical"),
            receipt("fault-proof","owner-state","fault-continuity"),
            receipt("snapshot-proof","databases","snapshot"),
            receipt("safe-removal","boot","safe-removal"),
            receipt("physical-boot","health","physical-boot","live"),
            receipt("remote-proof","health","remote-registration","live"),
            row("system-health","health","unit",{"name":"example.service","manager":"system"},"live"),
            row("backup-timer","schedule","timer",{"name":"box.timer","manager":"system"},"next-backup")
        ]}
    def write(self,path,data):
        p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data);return p
    @staticmethod
    def probe(row,deadline):
        if row["kind"]=="timer": return dict(LoadState="loaded",ActiveState="active",SubState="waiting",UnitFileState="enabled",NextElapseUSecRealtime="tomorrow")
        return dict(LoadState="loaded",ActiveState="active",SubState="running",UnitFileState="enabled")
    def baseline(self):
        return a.capture(self.spec,self.tree,identity=self.old,deadline=time.monotonic()+15,live=True,probe=self.probe)
    def proofs(self,b):
        obs={r["id"]:dict(status="verified",proof=r["selector"]["proof"],receipt_sha256="c"*64,
                          observed_sha256="d"*64 if r["selector"]["proof"]=="physical-boot" else None)
             for r in b["resources"] if r["kind"]=="owner-evidence"}
        obs["database"]=dict(status="verified",proof="snapshot",receipt_sha256="e"*64,
                             observed_sha256=a.digest(a.sqlite_check(self.tree,"var/lib/state.sqlite",time.monotonic()+10)))
        return dict(schema_version=1,source_node=b["source_node"],generation=b["generation"],
                    baseline_sha256=a.digest(b),candidate_identity=self.ident,observations=obs)
    def run_audit(self,b=None,p=None,stage="live",**kw):
        b=b or self.baseline()
        p=self.proofs(b) if p is None else p
        defaults=dict(stage=stage,identity=self.ident,proof=p,probe=self.probe,boot_valid=True,journal_clean=True,boot_id_sha256="d"*64)
        defaults.update(kw)
        return a.audit(b,self.tree,**defaults)
    def by_id(self,r,name):
        return next(x for x in r["resources"]+(r["next_backup"] or {}).get("resources",[]) if x["id"]==name)
    def test_perfect_live_and_offline_distinct(self):
        r=self.run_audit();self.assertEqual(r["verdict"],"PERFECT");self.assertTrue(r["boot_tested"])
        self.assertEqual(r["next_backup"]["verdict"],"PERFECT")
        self.assertEqual(self.by_id(r,"postgres-cache")["state"],"expected-exclusion")
        r=self.run_audit(stage="offline");self.assertEqual(r["verdict"],"PERFECT");self.assertFalse(r["boot_tested"]);self.assertIsNone(r["next_backup"])
        r=self.run_audit(stage="offline",journal_clean=False)
        self.assertEqual(r["verdict"],"UNVERIFIED")
        self.assertEqual(self.by_id(r,"ext4-journal")["reason"],"journal-needs-replay")
    def test_actual_recovery_gaps_and_unknown(self):
        b=self.baseline();p=self.proofs(b)
        (self.root/"opt/helper.py").unlink()
        del p["observations"]["database"]
        def expired(row,deadline):
            x=self.probe(row,deadline)
            if row["kind"]=="timer": x.update(ActiveState="active",SubState="elapsed",NextElapseUSecRealtime="n/a")
            return x
        r=self.run_audit(b,p,probe=expired)
        self.assertEqual(r["verdict"],"INCOMPLETE")
        self.assertEqual(r["recovered_data_verdict"],"UNVERIFIED")
        self.assertEqual(r["next_backup"]["verdict"],"INCOMPLETE")
        self.assertEqual(self.by_id(r,"backup-helper")["reason"],"not-present")
        self.assertEqual(self.by_id(r,"backup-timer")["reason"],"timer-no-future")
        self.assertEqual(self.by_id(r,"database")["reason"],"snapshot-unproven")
        self.assertFalse(r["media_written"])
    def test_live_changed_and_missing_git(self):
        b=self.baseline();p=self.proofs(b)
        self.write("home/test/project/.git/HEAD",b"2"*40+b"\n")
        changed=a.observe(self.tree,next(x for x in b["resources"] if x["id"]=="git-head"),time.monotonic()+1)
        self.assertEqual(self.run_audit(b,p)["verdict"],"INCOMPLETE")
        p["observations"]["git-head"]=dict(status="changed-after-restore",proof="post-boot-change",
                                        receipt_sha256="f"*64,observed_sha256=a.digest(changed))
        r=self.run_audit(b,p)
        self.assertEqual(self.by_id(r,"git-head")["state"],"changed-after-restore")
        self.assertEqual(r["verdict"],"PERFECT")
        (self.root/"home/test/project/.git/HEAD").unlink()
        self.assertEqual(self.run_audit(b,p)["verdict"],"INCOMPLETE")
    def test_unverified_source_and_stale_boot(self):
        b=self.baseline();p=self.proofs(b)
        r=self.run_audit(b,p,boot_id_sha256="e"*64)
        self.assertEqual(r["verdict"],"UNVERIFIED");self.assertFalse(r["boot_tested"])
        b["scope"]="legacy"
        b["spec_sha256"]=a.digest(dict(self.spec,scope="legacy"))
        p=self.proofs(b)
        self.assertEqual(self.run_audit(b,p)["verdict"],"UNVERIFIED")
        p["generation"]="e"*32
        with self.assertRaises(ValueError):self.run_audit(b,p)
    def test_no_writes_or_symlink_parent_escape(self):
        before={p.relative_to(self.root):p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        r=self.run_audit()
        self.assertEqual(r["verdict"],"PERFECT")
        after={p.relative_to(self.root):p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before,after)
        outside=Path(self.temp.name)/"outside";outside.mkdir();(outside/"secret").write_text("secret")
        (self.root/"escape").symlink_to(outside)
        with self.assertRaises(OSError):self.tree.read("escape/secret")
        self.write("var/lib/state.sqlite-wal",b"wal")
        with self.assertRaises(a.Unknown):a.sqlite_check(self.tree,"var/lib/state.sqlite",time.monotonic()+5)
        self.assertFalse((self.root/"var/lib/state.sqlite-shm").exists())
    def test_pg_cache_not_broad_exclusion(self):
        s=copy.deepcopy(self.spec)
        x=next(r for r in s["resources"] if r["kind"]=="exclusion")
        x["selector"]["path"]="var/lib/postgresql/15/main/pg_wal/record"
        with self.assertRaises(ValueError):a.validate_spec(s)
        x["selector"]["reason"]="ephemeral"
        with self.assertRaises(ValueError):a.validate_spec(s)
    def test_failed_and_settling_units(self):
        b=self.baseline();p=self.proofs(b)
        def probe(row,deadline):
            r=self.probe(row,deadline)
            if row["id"]=="system-health":r["ActiveState"]="failed"
            return r
        self.assertEqual(self.run_audit(b,p,probe=probe)["verdict"],"INCOMPLETE")
        def settling(row,deadline):
            r=self.probe(row,deadline)
            if row["id"]=="system-health":r["ActiveState"]="activating"
            return r
        self.assertEqual(self.run_audit(b,p,probe=settling)["verdict"],"UNVERIFIED")
    def test_legacy_receipt_and_cli_json(self):
        record=dict(schema_version=1,source_node="gway-001",generation="b"*32,copy_exit_code=0,
                    copied_entries=1866685,verified_file_checksums=310463,verified_symlinks=335)
        self.assertEqual(a.legacy_result(record)["verdict"],"UNVERIFIED")
        path=Path(self.temp.name)/"legacy.json";path.write_bytes(a.canonical(record))
        r=subprocess.run([sys.executable,"-B",str(BASE/"scripts/gway-box.py"),"backup","audit","--legacy-receipt",str(path),
                          "--legacy-sha256",hashlib.sha256(path.read_bytes()).hexdigest(),"-j"],capture_output=True)
        self.assertEqual(r.returncode,4,r.stderr);self.assertEqual(json.loads(r.stdout)["verdict"],"UNVERIFIED")
        r=subprocess.run([sys.executable,"-B",str(BASE/"scripts/gway-box.py"),"backup","audit","-j"],capture_output=True)
        self.assertEqual(r.returncode,4);self.assertEqual(json.loads(r.stdout)["verdict"],"UNVERIFIED")
    def test_boot_references(self):
        self.assertTrue(a.boot_references(self.tree,self.ident))
        (self.boot/"cmdline.txt").write_text("root=PARTUUID=wrong")
        self.assertFalse(a.boot_references(self.tree,self.ident))

if __name__=="__main__":unittest.main()
