"""Installed CLI restart across distinct process lifetimes and synthetic mounts."""
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

import test_recovery_installed as installed

c = installed.fixture.c


class Restart(unittest.TestCase):
    def run_case(self, phase, mode="manual", size=65536, recurring=False, application=None):
        t = installed.InstalledTests()
        if recurring:
            t.fixture_node = "gway-004"
            t.recurring = True
        t.setUp()
        if application:
            t.application = application
            application.prepare(t)
        self.addCleanup(t.doCleanups)
        if recurring:
            t.saved_dispatch = t.slot/"approved.json"
        else:
            t.fixed_dispatch = "a"*64
        f = t.f
        git = phase in ("git","boot","flush")
        temp = tempfile.TemporaryDirectory(dir=None if git else "/dev/shm")
        self.addCleanup(temp.cleanup)
        src = Path(temp.name)/"source"
        shutil.copytree(f.w.root,src,symlinks=True)
        f.w.root = src
        if git:
            space = tempfile.TemporaryDirectory(dir="/dev/shm")
            self.addCleanup(space.cleanup)
            f.workspace = f.kw["workspace"] = Path(space.name)
            t.bundle["workspace"] = space.name
            relative = f.configure_direct_git()
            budget = f.review["budget"]["capacity_projection"]["resources"]
            budget["worktrees"] = dict(budget["history"])
            original_verify = f.assembled
            def verify(path,result):
                if result["status"] == "direct-candidate":
                    return (path/relative/"dirty").read_text() == "local"
                return original_verify(path,result)
            f.assembled = verify
            mock = patch.object(c.card,"_target_mount",side_effect=lambda p,n,k,r:
                (p.stat().st_dev,p.stat().st_ino) if k=="ext4" else (p.stat().st_dev+9,25))
            mock.start()
            self.addCleanup(mock.stop)
        if src.stat().st_dev == f.workspace.stat().st_dev:
            self.skipTest("requires two filesystems")
        (src/"probe.bin").write_bytes(b"A"*size)
        (src/"changed").write_bytes(b"old")
        time.sleep(.02)
        transferred = []
        self.stats = []
        def runner(args,source,target):
            if source == src:
                transferred.append(not (target/"probe.bin").exists())
            if shutil.which("rsync"):
                start = time.monotonic()
                out = subprocess.check_output(["rsync","--stats","--no-human-readable",*args],
                                              env={**os.environ,"LC_ALL":"C"})
                if source == src:
                    self.stats.append((time.monotonic()-start,
                        int(re.search(rb"Literal data: ([0-9]+)",out)[1])))
            else:
                def copy(a,b):
                    if not Path(b).exists():
                        shutil.copy2(a,b)
                shutil.copytree(source,target,dirs_exist_ok=True,symlinks=True,copy_function=copy)
        f.transfer_runner = runner
        original = c.Transfer.save
        def stop(cursor, name):
            original(cursor,name)
            if name == phase:
                if self.stats:
                    (Path(temp.name)/"original").write_text(json.dumps(self.stats))
                os._exit(75)
        pid = os.fork()
        if pid == 0:
            try:
                with patch.object(c.Transfer,"save",stop):
                    t.run_live_cli(mode)
            except BaseException:
                import traceback
                traceback.print_exc()
            os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid,0)[1]),75)
        record = f.w.state/"transfer.json"
        row = json.loads(record.read_bytes())["cursor"]
        self.assertEqual(row["phase"],phase)
        self.assertLess(record.stat().st_size,1024)
        self.assertFalse(list(f.workspace.glob("attempt-*/copy-status.json")))
        f.resume_from = row["request"]
        if phase == "providers-active":
            with self.assertRaises(c.Deferred):
                c.Transfer(f.w.state,f.resume_from,"3"*32,row["contract"])
            c.journal.Journal(f.w.state).require_active_maintenance(f.resume_from)
            self.doCleanups()
            return
        old = f.workspace/("attempt-"+f.resume_from)/"assembly/root"
        probe = (old/"probe.bin").stat()
        timestamp = (src/"changed").stat().st_mtime_ns
        (src/"changed").write_bytes(b"new")
        os.utime(src/"changed",ns=(timestamp,timestamp))
        (old/"stale").symlink_to(src/"probe.bin")
        f.review["request_id"]="d"*32 if f.resume_from!="d"*32 else "e"*32
        start = time.monotonic()
        t.run_live_cli("scheduled" if phase=="firmware" else "manual")
        elapsed = time.monotonic()-start
        new = f.workspace/("attempt-"+f.review["request_id"])/"assembly/root"
        self.assertEqual(transferred,[False])
        self.assertNotEqual(f.review["request_id"],f.resume_from)
        if self.stats:
            baseline, = json.loads((Path(temp.name)/"original").read_bytes())
            self.assertGreaterEqual(baseline[1],size)
            self.assertLess(self.stats[0][1],size)
            self.stats.insert(0,baseline)
        self.assertTrue(os.path.samestat(probe,(new/"probe.bin").stat()))
        self.assertEqual((new/"changed").read_bytes(),b"new")
        if git:
            self.assertEqual((new/relative/"dirty").read_text(),"local")
        self.assertFalse(os.path.lexists(new/"stale"))
        self.assertFalse(record.exists())
        with self.assertRaises(FileNotFoundError):
            c.Transfer(f.w.state,f.resume_from,"3"*32,row["contract"])
        history = c.journal.Journal(f.w.state).history()
        self.assertEqual(history[0]["state"],"completed")
        if row["reservation"]:
            self.assertEqual(history[1]["state"],"failed")
            self.assertEqual(history[1]["request_id"],f.resume_from)
        self.assertEqual((src/"probe.bin").stat().st_size,size)
        self.doCleanups()
        return elapsed

    def test_interruption_inside_provider_needs_reconciliation(self):
        self.run_case("providers-active")

    def test_recurring_profile_restart(self):
        self.run_case("root",recurring=True)

    def test_static_restart(self):
        for phase in ("root","firmware","base","between-groups","providers-restored","assembly","git","boot","flush"):
            with self.subTest(phase=phase):
                self.run_case(phase,"scheduled" if phase=="base" else "manual")

    def test_bad_identity_partial_provider_and_live_owner_are_fenced(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            ledger = c.journal.Journal(state)
            ledger.initialize()
            request, fresh, contract = "1"*32, "2"*32, "b"*64
            cursor = c.Transfer(state,None,request,contract)
            cursor.start = time.time_ns()-10000000
            cursor.disk = [["8:0",100,44]]
            cursor.save("root")
            def resume():
                return c.Transfer(state,request,fresh,contract)
            with self.assertRaises(c.Deferred):
                resume()
            with self.assertRaises(c.Deferred):
                c.Transfer(state,request,fresh,"a"*64)
            with self.assertRaises(c.Deferred):
                c.Transfer(state,request,request,contract)
            with patch.object(c.os,"kill",side_effect=ProcessLookupError):
                class Other:
                    def transfer_identity(self):
                        return [["8:0",100,45]]
                with self.assertRaises(c.Deferred):
                    resume().bind(Other(),ledger)
                before = cursor.path.read_bytes()
                cursor.path.write_bytes(before.replace(b'"root"',b'"base"'))
                with self.assertRaises(c.Deferred):
                    resume()
                cursor.path.write_bytes(before)
                ledger.reserve(request,"maintenance")
                cursor.save("providers-active")
                with self.assertRaises(c.Deferred):
                    resume()
                for phase in ("between-groups","providers-restored","git","boot","flush"):
                    cursor.save(phase)
                    with self.assertRaises(c.Deferred):
                        resume().available(ledger)
                ledger.require_active_maintenance(request)

    def test_interrupted_retry_cannot_extend_the_original_transfer_interval(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp)
            ledger = c.journal.Journal(state)
            ledger.initialize()
            class Media:
                def transfer_identity(self):
                    return [["8:0",100,44]]
            original = c.Transfer(state,None,"1"*32,"a"*64)
            original.bind(Media(),ledger)
            time.sleep(.002)
            original.save("root")
            with patch.object(c.os,"kill",side_effect=ProcessLookupError):
                for previous, new in (("1","2"),("2","3")):
                    retry = c.Transfer(state,previous*32,new*32,"a"*64)
                    retry.available(ledger)
                    retry.bind(Media(),ledger)
                    self.assertEqual((retry.start,retry.end),(original.start,original.end))
                    with self.assertRaises(c.Deferred):
                        c.Transfer(state,previous*32,"4"*32,"a"*64)

    def test_partial_root_and_sync_failure_publish_nothing(self):
        for fault in ("interrupt",23,24,"sync"):
            f = installed.fixture.IntegrationTests()
            f.setUp()
            try:
                if fault == "sync":
                    with patch.object(c.card,"_syncfs",side_effect=OSError("fixture")):
                        f.assert_incomplete(None)
                else:
                    f.assert_incomplete(fault)
                self.assertFalse((f.w.state/"transfer.json").exists())
            finally:
                f.doCleanups()
