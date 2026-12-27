"""Offline CLI contract. No mount or physical target is needed."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import unittest
from unittest.mock import patch

import test_recovery_coordinator as fixtures
import test_recovery_installed as installed


class VerifyCopyTests(unittest.TestCase):
    def exercise(self, mode):
        t = installed.InstalledTests()
        t.setUp()
        self.addCleanup(t.doCleanups)
        events = []
        c = fixtures.c
        original = c.notices.Episode.phase
        def phase(instance, name, *args):
            events.append(name)
            return original(instance, name, *args)
        with patch.object(c.notices.Episode, "phase", phase):
            t.run_live_cli(mode)
        self.assertEqual(events[-4:], ["boot","flush","unmount","pending"])
        self.assertLess(events.index("firmware"), events.index("database"))
        self.assertLess(events.index("database"), events.index("assemble"))
        status, = t.f.workspace.glob("attempt-*/copy-status.json")
        saved = status.read_bytes()
        self.assertTrue(json.loads(saved)["copy_complete"])
        cli = installed.fixture.c.load("gway-box")
        writer = cli.load_script("recovery-card-writer.py")
        args = ["backup","verify-copy","--status-file",str(status),"--device","/dev/fixture"]
        candidate = t.f.f.root/"remounted"
        shutil.copytree(status.parent/"assembly",candidate,symlinks=True)
        for name in ("root","firmware"):
            reference = t.f.f.root/("frozen-"+name)
            shutil.copytree(candidate/name,reference,symlinks=True)
            args.extend(["--reference-"+name,str(reference)])
        audit = writer.load("recovery-audit")
        clean = True
        @contextlib.contextmanager
        def mount(device, identity):
            self.assertEqual(identity,json.loads(saved)["candidate_identity"])
            events.append("mounted-ro")
            try:
                yield audit.Tree(candidate/"root",candidate/"firmware"),clean
            finally:
                events.append("closed-ro")
        with_audit = patch.object(writer,"load",return_value=audit)
        with_audit.start()
        self.addCleanup(with_audit.stop)
        with_mount = patch.object(audit,"mounted_candidate",mount)
        with_mount.start()
        self.addCleanup(with_mount.stop)
        def invoke(code, state):
            output = io.StringIO()
            with patch.object(cli,"load_script",return_value=writer), contextlib.redirect_stdout(output):
                self.assertEqual(cli.main(args),code,output.getvalue())
            result = json.loads(output.getvalue())
            self.assertEqual(result["status"],state)
            self.assertEqual(result["exhaustive_verified"],code==0)
            self.assertEqual(status.read_bytes(),saved)
        # Refuse writable trees. Simulate read-only lab mounts only for review.
        invoke(3,"comparison-failed")
        original_open=os.open
        def readonly(path,flags,*args,**kwargs):
            self.assertFalse(flags & (os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC))
            return original_open(path,flags,*args,**kwargs)
        original_hash = writer._file_hash
        def interrupt(*args):
            signal.raise_signal(signal.SIGTERM)
            return original_hash(*args)
        with patch.object(os,"statvfs") as fs, patch.object(os,"open",readonly):
            fs.return_value.f_flag=os.ST_RDONLY
            clean=False
            invoke(3,"comparison-failed")
            clean=True
            with patch.object(writer,"_file_hash",side_effect=interrupt):
                invoke(130,"comparison-cancelled")
            self.assertEqual(events[-1],"closed-ro")
            invoke(0,"matches-supplied-reference")
            refs = args[6:]
            del args[6:]
            invoke(3,"readable-without-reference")
            args.extend(refs)
        cold = candidate/"root/state.txt"
        before = cold.stat()
        cold.write_bytes(b"X"*before.st_size)
        os.utime(cold,ns=(before.st_atime_ns,before.st_mtime_ns))
        with patch.object(os,"statvfs") as fs:
            fs.return_value.f_flag=os.ST_RDONLY
            invoke(3,"comparison-failed")


    def test_manual(self):
        self.exercise("manual")

    def test_scheduled(self):
        self.exercise("scheduled")


class ResumeTests(unittest.TestCase):
    def fixture(self):
        t = installed.InstalledTests()
        t.setUp()
        self.addCleanup(t.doCleanups)
        return t

    def test_held_checkpoints_wait_without_replaying_effects(self):
        c = fixtures.c
        original_phase = c.notices.Episode.phase
        original_sample = c._paced_sample
        for mode in ("manual","scheduled"):
            t = self.fixture()
            stops = []
            pending = []
            def phase(instance, name, *args):
                if name in ("copy","classify","firmware","database","metadata",
                            "prepare","assemble","git","boot","flush"):
                    pending.append(name)
                return original_phase(instance, name, *args)
            class Budget(fixtures.Budget):
                def observe(self,*args,**kwargs):
                    if pending:
                        stops.append(pending.pop())
                        raise c.system.LoadPressure("block activity exceeds reviewed bound")
                    return super().observe(*args,**kwargs)
            t.f.kw["budget_factory"] = Budget
            def sample(*args,**kwargs):
                kwargs["sleep"] = lambda _:None
                return original_sample(*args,**kwargs)
            with patch.object(c.notices.Episode,"phase",phase), patch.object(c,"_paced_sample",sample):
                t.run_live_cli(mode)
            self.assertEqual(stops,["copy","classify","firmware","database","metadata",
                                    "prepare","database","assemble","boot","flush"])
            self.assertEqual(t.f.events.count("prepare-target"),1)
            self.assertEqual(t.f.events.count("usb"),2)
            t.doCleanups()

    def test_resume_closed_publication_once(self):
        c = fixtures.c
        runtime = installed.installed
        cli = c.load("gway-box")
        for mode in ("manual","scheduled"):
            t = self.fixture()
            with patch.object(c,"publish_closed",side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
                t.run_live_cli(mode)
            checkpoint, = t.f.workspace.glob("attempt-*/closed-*.json")
            final = checkpoint.parent/"copy-status.json"
            self.assertFalse(final.exists())
            raw = checkpoint.read_bytes()
            request = json.loads(raw)["request_id"]
            events = list(t.f.events)
            def invoke(request, expected):
                output = io.StringIO()
                with patch.object(cli,"load_script",return_value=runtime), \
                     patch.object(runtime,"_installed_inputs",return_value=(t.bundle,None,None)), \
                     patch.object(runtime,"coordinator",c), contextlib.redirect_stdout(output):
                    code = cli.main(["backup","resume-closed","--dispatch-sha256",t.pin,"--request-id",request])
                self.assertEqual(code,expected,output.getvalue())
                return json.loads(output.getvalue())
            invoke("0"*32 if request!="0"*32 else "1"*32,3)
            checkpoint.write_bytes(c.supervisor.canonical_json({**json.loads(raw),"unmounted":False}))
            invoke(request,3)
            self.assertFalse(final.exists())
            checkpoint.write_bytes(raw)
            first = invoke(request,0)
            before = final.stat()
            self.assertEqual(invoke(request,0),first)
            self.assertEqual(before.st_mtime_ns,final.stat().st_mtime_ns)
            self.assertEqual(first["status"],"copy-completed-pending-boot")
            self.assertEqual(raw,final.read_bytes())
            self.assertFalse(checkpoint.exists())
            self.assertEqual(events,t.f.events)
            t.doCleanups()

    def test_crash_after_durable_closure_before_journal_commit(self):
        c = fixtures.c
        runtime = installed.installed
        cli = c.load("gway-box")
        for mode in ("manual","scheduled"):
            t = self.fixture()
            state = t.f.w.state
            payload = t.f.workspace/"fixture-input"
            def crash(*_):
                payload.write_text(json.dumps([t.bundle,t.pin]))
                os._exit(74)
            pid = os.fork()
            if pid == 0:
                try:
                    with patch.object(c.journal.Journal,"finish",crash):
                        t.run_live_cli(mode)
                finally:
                    os._exit(1)
            self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid,0)[1]),74)
            bundle,pin = json.loads(payload.read_text())
            request = bundle["review"]["request_id"]
            ledger = c.journal.Journal(state)
            ledger.require_active_maintenance(request)
            checkpoint, = t.f.workspace.glob("attempt-*/closed-*.json")
            raw = checkpoint.read_bytes()
            final = checkpoint.parent/"copy-status.json"
            cursor = state/"transfer.json"
            saved = cursor.read_bytes()
            def invoke(code):
                output = io.StringIO()
                with patch.object(cli,"load_script",return_value=runtime), \
                     patch.object(runtime,"_installed_inputs",return_value=(bundle,None,None)), \
                     patch.object(runtime,"coordinator",c), \
                     patch.object(c,"execute_recovery",side_effect=AssertionError("replayed")), \
                     patch.object(c.card,"_syncfs",side_effect=AssertionError("media accessed")), \
                     contextlib.redirect_stdout(output):
                    actual = cli.main(["backup","resume-closed","--dispatch-sha256",pin,
                                       "--request-id",request])
                self.assertEqual(actual,code,output.getvalue())
                return json.loads(output.getvalue())
            with c.transfer_lock(state):
                invoke(3)
            record = json.loads(saved)
            record["cursor"]["phase"] = "boot"
            record["seal"] = c.digest(record["cursor"])
            cursor.write_bytes(c.supervisor.canonical_json(record))
            invoke(3)
            cursor.write_bytes(saved)
            invalid = dict(json.loads(raw),closure_sha256="0"*64)
            wrong = checkpoint.with_name("closed-"+c.digest(invalid)+".json")
            checkpoint.rename(wrong)
            wrong.write_bytes(c.supervisor.canonical_json(invalid))
            invoke(3)
            ledger.require_active_maintenance(request)
            self.assertFalse(final.exists())
            wrong.rename(checkpoint)
            checkpoint.write_bytes(raw)
            first = invoke(0)
            self.assertEqual(first,invoke(0))
            self.assertEqual(first["status"],"copy-completed-pending-boot")
            self.assertFalse(first["exhaustive_verified"])
            self.assertEqual(ledger.history()[0]["state"],"completed")
            self.assertEqual(final.read_bytes(),raw)
            self.assertFalse(cursor.exists())
            t.doCleanups()
