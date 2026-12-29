"""Autonomous base generation against disposable source trees only."""
import importlib.util
from pathlib import Path
import os
import shutil
import stat
import sqlite3
import tempfile
import time
import unittest

spec=importlib.util.spec_from_file_location("base",Path(__file__).resolve().parents[1]/"scripts/recovery-base.py")
base=importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def policy(**overrides):
    return dict(schema_version=1,strategy="local-system-v1",native_sqlite=[],raw_sqlite_archives=[],mutable_files=[],
                runtime_ipc=[],swap=[],retries=2,max_bytes=32*1024**2,max_inodes=1000,**overrides)


class BaseTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top=Path(tmp.name)
        self.source=self.top/"source"
        self.fw=self.top/"source-fw"
        self.source.mkdir();self.fw.mkdir()
        (self.source/"etc").mkdir()
        (self.source/"etc/fstab").write_text("PARTUUID=old-root / ext4 defaults 0 1\nPARTUUID=old-boot /boot/firmware vfat defaults 0 2\n")
        (self.source/"state").mkdir()
        (self.source/"state/ordinary").write_bytes(b"durable")
        (self.source/"state/cursor").write_bytes(b"1")
        with sqlite3.connect(self.source/"state/active.sqlite") as db:
            db.execute("CREATE TABLE data(value)")
            db.execute("INSERT INTO data VALUES(42)")
        (self.fw/"cmdline.txt").write_text("console=tty1 root=PARTUUID=old-root rootwait\n")
        (self.fw/"config.txt").write_text("arm_64bit=1\n")
        self.parent=self.top/"base-once-test"
        self.enrollment={"partitions":[{"partuuid":"new-boot"},{"partuuid":"new-root"}]}
        self.identity=dict(root_uuid="old-root-uuid",boot_uuid="old-boot-uuid",
                           root_partuuid="old-root",boot_partuuid="old-boot")
        self.spec=policy()
        self.spec.update(native_sqlite=["/state/active.sqlite"],mutable_files=["/state/cursor"])
        self.commands=[]

    def copy_fixture(self,args,guard,deadline):
        self.commands.append(args)
        self.assertTrue(guard())
        if "--dry-run" in args:
            return 0,0
        src,dst=map(Path,args[-2:])
        omitted={a.split("=",1)[1].strip("/") for a in args if a.startswith("--exclude=")}
        def ignore(directory,names):
            rel=Path(directory).relative_to(src)
            return [i for i in names if str(rel/i) in omitted or str(rel/i)+"/***" in omitted]
        shutil.copytree(src,dst,symlinks=True,dirs_exist_ok=True,ignore=ignore)
        return 0,0

    def run_base(self,runner=None,guard=lambda:True):
        return base.build(self.spec,root=self.parent/"root",firmware=self.parent/"firmware",
                source_root=self.source,source_firmware=self.fw,exclusions=[],mappings=[],
                enrollment=self.enrollment,source_identity=self.identity,guard=guard,
                deadline=time.monotonic()+60,capture_pin="a"*64,runner=runner or self.copy_fixture)

    def test_codex_path_checks_stay_inside_operational_roots(self):
        from unittest.mock import patch

        outside = self.source/"repository"
        outside.mkdir()
        for index in range(256):
            (outside/f"ordinary-{index}").write_bytes(b"durable")
        home = self.source/"home/configured-codex"
        worktree = home/"worktrees"/"project"
        worktree.mkdir(parents=True)
        for index in range(64):
            (worktree/f"pending-{index}").write_bytes(b"unpublished")
        (home/"session.sqlite").write_bytes(b"SQLite format 3\x00")
        spec = dict(self.spec, codex_homes=["/home/configured-codex"],
                    codex_preserve=["/home/configured-codex/worktrees"])
        with patch.object(base, "_codex_visible", wraps=base._codex_visible) as visible:
            scan, _ = base.prepare_archive_source(
                spec, source_root=self.source, source_firmware=self.fw, parent=self.parent,
                exclusions=[], guard=lambda:True, deadline=time.monotonic()+60)
        self.assertIn(Path("state/active.sqlite"), scan[0])
        self.assertNotIn(Path("home/configured-codex/session.sqlite"), scan[0])
        self.assertGreaterEqual(scan[-2]["entries"], 320)
        inspected = [call.args[0] for call in visible.call_args_list]
        self.assertTrue(inspected)
        self.assertLess(len(inspected), 10)
        self.assertNotIn(Path("/repository/ordinary-0"), inspected)
        self.assertNotIn(Path("/home/configured-codex/worktrees/project/pending-0"), inspected)

    def test_source_walk_timeout_records_only_bounded_timing(self):
        from unittest.mock import patch

        clock = [10.0]
        def checked():
            clock[0] += 2
            return True

        with patch.object(base.time, "monotonic", side_effect=lambda:clock[0]), \
             self.assertRaisesRegex(base.Deferred, "base capture deadline exceeded") as refused:
            base.prepare_archive_source(
                self.spec, source_root=self.source, source_firmware=self.fw, parent=self.parent,
                exclusions=[], guard=checked, deadline=11)
        self.assertEqual(refused.exception.source_plan_timing, ("walk", 2000, 0, 2000, 0))

    def test_live_copy_group_pauses_until_revalidated(self):
        from unittest.mock import patch
        import subprocess
        import sys
        marker=self.top/"progress"
        worker="""import os, sys, time
child=os.fork()
if child:
    os.waitpid(child,0)
else:
    with open(sys.argv[1],"wb",buffering=0) as out:
        for i in range(80):
            out.write(b"x")
            time.sleep(.01)
    os._exit(0)
"""
        popen=subprocess.Popen
        def start(args, **kw):
            return popen([sys.executable,"-IB","-c",worker,str(marker)],**kw)
        seen=[]
        def guard():
            return True
        def check(pause):
            if not seen and marker.exists() and marker.stat().st_size:
                pause()
                time.sleep(.05)
                size=marker.stat().st_size
                self.assertLess(size,80)
                time.sleep(.15)
                self.assertEqual(marker.stat().st_size,size)
                seen.append(size)
            return True
        guard.copy_guard=check
        with patch.object(base.subprocess,"Popen",side_effect=start):
            self.assertEqual(base._rsync([],guard,time.monotonic()+15),(0,0))
        self.assertTrue(seen)
        self.assertEqual(marker.stat().st_size,80)

    def disappearing(self, directory, remove):
        from unittest.mock import patch
        original=os.open
        seen=[]
        def open_directory(path,flags,*args,**kw):
            if (path==directory.name and flags&os.O_DIRECTORY and not seen
                    and kw.get("dir_fd") is not None and directory.parent.exists()
                    and os.path.samestat(directory.parent.stat(),os.fstat(kw["dir_fd"]))):
                seen.append(True)
                remove()
            return original(path,flags,*args,**kw)
        with patch.object(base.os,"open",side_effect=open_directory):
            result=self.run_base()
        self.assertTrue(seen)
        return result

    def test_verification_counts_pipe_bytes_without_spooling(self):
        import subprocess, sys
        from unittest.mock import patch
        popen = subprocess.Popen
        def start(args, **kw):
            self.assertEqual(kw["stderr"], subprocess.DEVNULL)
            self.assertEqual(kw["stdout"], subprocess.PIPE)
            return popen([sys.executable, "-IB", "-c", f"import sys; sys.stdout.buffer.write(b'x'*{count})"], **kw)
        with patch.object(base.subprocess, "Popen", side_effect=start):
            count = 65537
            self.assertEqual(base._rsync([], lambda: True, time.monotonic()+15), (0,count))
            count = 16*1024**2+1
            with self.assertRaisesRegex(base.Deferred, "output bound"):
                base._rsync([], lambda: True, time.monotonic()+15)

    def test_required_mutable_missing_keeps_independent_sqlite(self):
        (self.source/"state/cursor").unlink()
        result=self.run_base()
        self.assertEqual(result["status"],"partial")
        self.assertFalse(result["restore_verified"])
        self.assertEqual(result["mutable_errors"][0]["resource"],"state/cursor")
        self.assertTrue(any(x["resource"]=="state/active.sqlite" and x["status"]=="verified"
                            for x in result["databases"]))

    def test_vanished_live_directory_rechecked_before_verified_copy(self):
        transient=self.source/"temporary"
        transient.mkdir()
        result=self.disappearing(transient,transient.rmdir)
        self.assertEqual(result["vanished_entries"],1)
        self.assertEqual(result["status"],"base-generated")
        self.assertFalse((self.parent/"root/temporary").exists())
        self.assertTrue(any("--dry-run" in a and "--checksum" in a for a in self.commands))

    def test_vanished_candidate_fails_even_for_unselected_directory(self):
        (self.source/"transient").mkdir()
        target=self.parent/"root/transient"
        with self.assertRaises(FileNotFoundError):
            self.disappearing(target,target.rmdir)

    def test_missing_required_subtree_is_not_churn(self):
        directory=self.source/"state"
        with self.assertRaisesRegex(base.Deferred,"required base source disappeared"):
            self.disappearing(directory,lambda:directory.rename(self.top/"moved"))
        self.assertEqual(self.commands,[])

    def test_ancestor_link_cannot_redirect_a_queued_directory(self):
        from unittest.mock import patch
        parent=self.source/"parent"
        (parent/"leaf").mkdir(parents=True)
        original=os.open
        opened=[]
        def replace_parent(path,flags,*args,**kw):
            if path=="parent" and flags&os.O_DIRECTORY:
                opened.append(True)
                if len(opened)==2:
                    parent.rename(self.top/"moved")
                    parent.symlink_to(self.top/"moved")
            return original(path,flags,*args,**kw)
        with patch.object(base.os,"open",side_effect=replace_parent):
            with self.assertRaises(OSError):
                self.run_base()
        self.assertEqual(len(opened),2)
        self.assertEqual(self.commands,[])

    def test_false_enoent_and_replacement_are_rejected(self):
        directory=self.source/"temporary"
        directory.mkdir()
        def false_missing():
            raise FileNotFoundError(2,"simulated")
        with self.assertRaisesRegex(base.Deferred,"identity changed"):
            self.disappearing(directory,false_missing)
        def replace():
            directory.rename(self.top/"old")
            directory.mkdir()
        with self.assertRaisesRegex(base.Deferred,"identity changed"):
            self.disappearing(directory,replace)
        self.assertEqual(self.commands,[])

    def test_generated_base_from_fresh_destination(self):
        result=self.run_base()
        self.assertEqual(result["status"],"base-generated")
        self.assertFalse(result["media_written"])
        root=self.parent/"root"
        self.assertEqual((root/"state/ordinary").read_bytes(),b"durable")
        self.assertEqual((root/"state/cursor").read_bytes(),b"1")
        with sqlite3.connect(root/"state/active.sqlite") as conn:
            self.assertEqual(conn.execute("SELECT value FROM data").fetchone(),(42,))
        self.assertIn("PARTUUID=new-root",(root/"etc/fstab").read_text())
        self.assertIn("root=PARTUUID=new-root",(self.parent/"firmware/cmdline.txt").read_text())
        self.assertIn("PARTUUID=old-root",(self.source/"etc/fstab").read_text())
        self.assertTrue(any("--dry-run" in command and "--checksum" in command for command in self.commands))

    @unittest.skipUnless(Path("/usr/bin/rsync").is_file(),"real rsync unavailable")
    def test_real_direct_transfer_counts_completed_files(self):
        from unittest.mock import Mock
        self.parent=self.top/"assembly"
        for v in ("root","firmware"):
            (self.parent/v).mkdir(parents=True)
        progress=Mock()
        def guard():return True
        original=(self.source/"etc/fstab").read_bytes()
        result=base.build(self.spec,root=self.parent/"root",firmware=self.parent/"firmware",
            source_root=self.source,source_firmware=self.fw,exclusions=[],mappings=[],
            enrollment=self.enrollment,source_identity=self.identity,guard=guard,
            deadline=time.monotonic()+60,capture_pin="a"*64,on_target=True,progress=progress)
        total=len(original)+len(b"durable")
        progress.phase.assert_any_call("copy",total)
        self.assertEqual(sum(a.args[0] for a in progress.advance.call_args_list),total)
        self.assertEqual((self.source/"etc/fstab").read_bytes(),original)
        self.assertFalse(self.parent.with_name("assembly.capture.json").exists())
        self.assertEqual(result["status"],"base-generated")
        with sqlite3.connect(self.parent/"root/state/active.sqlite") as db:
            self.assertEqual(db.execute("select value from data").fetchone(),(42,))

    @unittest.skipUnless(Path("/usr/bin/rsync").is_file(),"real rsync unavailable")
    def test_real_rsync_from_fixture(self):
        os.link(self.source/"state/ordinary",self.source/"state/hardlink")
        self.run_base(base._rsync)
        root=self.parent/"root"
        self.assertTrue(os.path.samestat((root/"state/ordinary").stat(),(root/"state/hardlink").stat()))
        self.assertEqual((root/"state/cursor").read_bytes(),b"1")

    def test_disappearing_sidecar_and_denied_read_isolate_only_owned_inputs(self):
        from unittest.mock import patch
        for name in ("aaa.sqlite","bbb.sqlite"):
            shutil.copyfile(self.source/"state/active.sqlite",self.source/"state"/name)
        original=base._sqlite
        def capture(src,dst,*args):
            if src.name=="aaa.sqlite":
                raise FileNotFoundError(2,"gone",str(src)+"-wal")
            if src.name=="bbb.sqlite":
                raise PermissionError(13,"private",str(src))
            return original(src,dst,*args)
        with patch.object(base,"_sqlite",side_effect=capture):
            result=self.run_base()
        self.assertEqual(result["status"],"partial")
        self.assertEqual([row.get("errno") for row in result["databases"]],[2,None,13])
        self.assertEqual(result["databases"][0]["member"],"state/aaa.sqlite-wal")
        self.assertTrue((self.parent/"root/state/active.sqlite").is_file())

    def test_independent_failures_do_not_publish_partial_databases(self):
        from unittest.mock import patch
        for db in ("aaa.sqlite","aab.sqlite","zzz.sqlite"):
            shutil.copyfile(self.source/"state/active.sqlite",self.source/"state"/db)
        original=base._sqlite
        def capture(src,dst,*args):
            if src.name.startswith("aa"):
                dst.write_bytes(b"unfinished")
                if src.name=="aaa.sqlite":
                    raise FileNotFoundError(2,"private credential",str(src))
                raise base.Deferred("native SQLite source set changed")
            original(src,dst,*args)
        with patch.object(base,"_sqlite",side_effect=capture):
            result=self.run_base()
        self.assertEqual(result["status"],"partial")
        self.assertFalse(result["restore_verified"])
        self.assertFalse(result["media_written"])
        self.assertNotIn("credential",str(result))
        self.assertEqual([row["status"] for row in result["databases"]],
                         ["omitted","omitted","verified","verified"])
        self.assertFalse((self.parent/"root/state/aaa.sqlite").exists())
        self.assertFalse(list(self.parent.glob(".sqlite-*")))
        self.assertTrue((self.parent/"root/state/zzz.sqlite").is_file())

    def test_untrusted_json_constraint_survives_real_wal_snapshot(self):
        from contextlib import closing
        from unittest.mock import patch
        source = self.source/"state/JSON #1?.sqlite"
        target = self.top/"destination #1?.sqlite"
        connect = sqlite3.connect
        with closing(connect(source)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("CREATE TABLE events(payload TEXT CHECK(json_valid(payload)))")
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            writer.execute("INSERT INTO events VALUES ('{}')")
            writer.commit()
            wal = Path(str(source)+"-wal")
            self.assertGreater(wal.stat().st_size, 0)
            before = (source.read_bytes(), wal.read_bytes())
            with patch.object(base.sqlite3, "connect", wraps=connect) as opened:
                base._sqlite(source, target, lambda:True, time.monotonic()+30)
            reads = [call.args[0] for call in opened.call_args_list if call.kwargs.get("uri")]
            self.assertEqual(len(reads), 2)
            self.assertTrue(all(uri.endswith("?mode=ro") for uri in reads))
            self.assertEqual(before, (source.read_bytes(), wal.read_bytes()))
            with closing(connect(target)) as restored:
                self.assertEqual(restored.execute("SELECT count(*) FROM events").fetchone(), (1,))
                self.assertEqual(restored.execute("PRAGMA integrity_check").fetchone(), ("ok",))

    def test_untrusted_json_expression_index_is_verified_or_reported_as_incompatible(self):
        from contextlib import closing
        source = self.source/"state/expression.sqlite"
        target = self.top/"archive"
        (target/"state").mkdir(parents=True)
        rel = Path("state/expression.sqlite")
        with closing(sqlite3.connect(source)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("CREATE TABLE events(payload TEXT)")
            writer.execute("CREATE INDEX by_kind ON events(json_extract(payload, '$.kind'))")
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            writer.execute("INSERT INTO events VALUES (?)", ('{"kind":"new"}',))
            writer.commit()
            wal = Path(str(source)+"-wal")
            self.assertGreater(wal.stat().st_size, 0)
            before = source.read_bytes(), wal.read_bytes()
            record = []
            base._independent_databases(target, self.source, [rel, Path("state/active.sqlite")],
                    lambda:True, time.monotonic()+30, False, record, archive_only=True)
            self.assertEqual(record[0]["status"], "verified")
            row = record[1]
            if row["status"] == "omitted":
                self.assertEqual(row["reason"], "sqlite-schema-engine-incompatible")
                self.assertFalse((target/rel).exists())
            else:
                with closing(sqlite3.connect((target/rel).as_uri()+"?mode=ro", uri=True)) as restored:
                    restored.execute("PRAGMA trusted_schema=OFF")
                    self.assertEqual(restored.execute("SELECT count(*) FROM events").fetchone(), (1,))
            self.assertEqual(before, (source.read_bytes(), wal.read_bytes()))

    def test_sqlite_schema_error_is_distinct_from_page_corruption(self):
        for message in ("unsafe use of json_extract()",
                        "malformed database schema (private_index) - unsafe use of json_extract()"):
            error = sqlite3.DatabaseError(message)
            error.sqlite_errorcode = sqlite3.SQLITE_CORRUPT
            self.assertTrue(base._sqlite_schema_incompatible(error))
        broken = sqlite3.DatabaseError("database disk image is malformed")
        broken.sqlite_errorcode = sqlite3.SQLITE_CORRUPT
        self.assertFalse(base._sqlite_schema_incompatible(broken))

    def test_corrupt_shadow_is_private_and_does_not_stop_independent_archive(self):
        broken = self.source/"state/aaa.sqlite"
        good = self.source/"state/active.sqlite"
        shutil.copyfile(good, broken)
        # Damage only the synthetic sqlite_schema root page type.
        with broken.open("r+b") as stream:
            stream.seek(100)
            stream.write(bytes(1))
        original = broken.read_bytes()
        target = self.top/"archive"
        (target/"state").mkdir(parents=True)
        record = []
        base._independent_databases(target, self.source, [Path("state/aaa.sqlite"),
            Path("state/active.sqlite")], lambda:True, time.monotonic()+30, False, record,
            archive_only=True)
        self.assertEqual(record[0]["resource"], "state/aaa.sqlite")
        self.assertEqual(record[0]["status"], "omitted")
        self.assertEqual(record[0]["stage"], "shadow-integrity")
        self.assertEqual(record[0]["sqlite_code"], sqlite3.SQLITE_CORRUPT)
        self.assertEqual(record[1]["status"], "verified")
        self.assertFalse((target/"state/aaa.sqlite").exists())
        self.assertEqual(broken.read_bytes(), original)
        with sqlite3.connect(target/"state/active.sqlite") as restored:
            self.assertEqual(restored.execute("SELECT value FROM data").fetchone(), (42,))
        with self.assertRaises(sqlite3.DatabaseError):
            base._independent_databases(target, self.source, [Path("state/aaa.sqlite")],
                lambda:True, time.monotonic()+30, False, [])

    def test_archive_destination_corruption_is_fatal(self):
        from unittest.mock import patch
        target = self.top/"archive"
        (target/"state").mkdir(parents=True)
        error = sqlite3.DatabaseError("private")
        error.sqlite_errorcode = sqlite3.SQLITE_CORRUPT
        error.sqlite_stage = "destination-integrity"
        with patch.object(base, "_sqlite", side_effect=error), self.assertRaises(sqlite3.DatabaseError):
            base._independent_databases(target, self.source, [Path("state/active.sqlite")],
                lambda:True, time.monotonic()+30, False, [], archive_only=True)
        self.assertFalse((target/"state/active.sqlite").exists())

    def test_hard_fault_stops_independent_capture(self):
        from unittest.mock import patch
        target=self.top/"private"
        (target/"state").mkdir(parents=True)
        for error in (TypeError("defect"),NameError("bug"),RuntimeError("unknown"),
                      sqlite3.DatabaseError("corrupt"),OSError(28,"full"),
                      base.Deferred("native SQLite source integrity failed")):
            with patch.object(base,"_sqlite",side_effect=error):
                with self.assertRaises(type(error)):
                    base._independent_databases(target,self.source,
                        [Path("state/active.sqlite")],lambda:True,time.monotonic()+1,False,[])

    def test_automatic_sqlite_discovery_and_explicit_archive(self):
        self.spec["native_sqlite"]=[]
        archived=self.source/"state/old.sqlite"
        archived.write_bytes(b"SQLite format 3"+bytes([0])+b"historical damaged bytes")
        self.spec["raw_sqlite_archives"]=["/state/old.sqlite"]
        self.run_base()
        root=self.parent/"root"
        with sqlite3.connect(root/"state/active.sqlite") as conn:
            self.assertEqual(conn.execute("SELECT value FROM data").fetchone(),(42,))
        self.assertEqual((root/"state/old.sqlite").read_bytes(),archived.read_bytes())

    def test_selected_sqlite_sidecars_not_flat_copied(self):
        self.spec["native_sqlite"]=[]
        (self.source/"state/active.sqlite-wal").write_bytes(b"live sidecar")
        result=base.build(self.spec,root=self.parent/"root",firmware=self.parent/"firmware",
                source_root=self.source,source_firmware=self.fw,exclusions=[],
                mappings=[{"volume":"root","destination":"state/active.sqlite"}],
                selected_sqlite=["/state/active.sqlite"],enrollment=self.enrollment,
                source_identity=self.identity,guard=lambda:True,deadline=time.monotonic()+60,
                capture_pin="a"*64,runner=self.copy_fixture)
        self.assertEqual(result["status"],"base-generated")
        self.assertFalse((self.parent/"root/state/active.sqlite").exists())
        self.assertFalse((self.parent/"root/state/active.sqlite-wal").exists())
        self.assertTrue((self.source/"state/active.sqlite-wal").exists())

    def test_package_disposition_closure_uses_actual_candidate(self):
        src=self.source/"var/lib/dpkg"
        (src/"info").mkdir(parents=True)
        (src/"status").write_bytes(b"Package: fixture\n")
        (src/"info/fixture.list").write_text("/usr/bin/fixture\n")
        candidate=self.top/"candidate"
        shutil.copytree(self.source,candidate)
        def check(excluded):
            return base.verify_package_closure(self.source,candidate,[Path(excluded)],lambda:True,time.monotonic()+10)
        self.assertTrue(base.verify_source_closure(self.source, [Path("/var/cache/disposable")],
                                                   lambda: True, time.monotonic()+10))
        with self.assertRaisesRegex(base.Deferred, "intersects package"):
            base.verify_source_closure(self.source, [Path("/usr/bin/fixture")],
                                       lambda: True, time.monotonic()+10)
        self.assertTrue(check("/var/cache/disposable"))
        with self.assertRaisesRegex(base.Deferred,"intersects package"):
            check("/usr/bin/fixture")
        (candidate/"var/lib/dpkg/status").write_bytes(b"different")
        with self.assertRaisesRegex(base.Deferred,"status differs"):
            check("/var/cache/disposable")

    def test_static_drift_retries_and_fails_closed(self):
        def unstable(args,guard,deadline):
            self.commands.append(args)
            return (0,1) if "--dry-run" in args else (0,0)
        with self.assertRaisesRegex(base.Deferred,"did not stabilize"):
            self.run_base(unstable)
        self.assertEqual(sum("--dry-run" in a for a in self.commands),2)

    def test_restart_reuses_only_pinned_private_pair(self):
        def interrupted(args,guard,deadline):
            if "--dry-run" in args:return 0,1
            return self.copy_fixture(args,guard,deadline)
        with self.assertRaises(base.Deferred):
            self.run_base(interrupted)
        identity=(self.parent/"root").stat().st_ino
        with self.assertRaisesRegex(base.Deferred,"approved plan"):
            base.partial_allocation(self.parent/"root",self.parent/"firmware","b"*64)
        result=self.run_base()
        self.assertTrue(result["resumed"])
        self.assertEqual((self.parent/"root").stat().st_ino,identity)

    def test_unowned_partial_rejected(self):
        self.parent.mkdir()
        (self.parent/"root").mkdir();(self.parent/"firmware").mkdir()
        with self.assertRaises((ValueError,OSError)):
            self.run_base()

    def test_custody_failure_precedes_base(self):
        with self.assertRaisesRegex(base.Deferred,"custody"):
            self.run_base(guard=lambda:False)
        self.assertFalse(self.parent.exists())

    def test_retained_symlink_cannot_depend_on_disposable(self):
        (self.source/"state/link").symlink_to("/disposable/something")
        with self.assertRaisesRegex(base.Deferred,"depends on an excluded"):
            base.build(self.spec,root=self.parent/"root",firmware=self.parent/"firmware",
                source_root=self.source,source_firmware=self.fw,exclusions=[Path("/disposable")],
                mappings=[],enrollment=self.enrollment,source_identity=self.identity,
                guard=lambda:True,deadline=time.monotonic()+60,capture_pin="a"*64,runner=self.copy_fixture)
        self.assertFalse(self.parent.exists())

    def test_reviewed_ipc_cannot_become_durable_after_initial_scan(self):
        for initially_present in (False,True):
            item=self.source/"state/ipc"
            self.spec["runtime_ipc"]=["/state/ipc"]
            if initially_present:os.mkfifo(item)
            def runner(args, guard, deadline):
                result=self.copy_fixture(args,guard,deadline)
                if "--dry-run" in args and Path(args[-2])==self.source:
                    if item.exists():item.unlink()
                    item.write_bytes(b"durable")
                return result
            with self.assertRaisesRegex(ValueError,"runtime IPC became durable"):
                self.run_base(runner)
            item.unlink()
            if self.parent.exists():
                shutil.rmtree(self.parent)
                self.parent.with_name(self.parent.name+".capture.json").unlink()

    def test_unknown_special_object_not_silently_dropped(self):
        os.mkfifo(self.source/"state/fifo")
        with self.assertRaisesRegex(base.Deferred,"unclassified base fifo"):
            self.run_base()
        self.assertFalse(self.parent.exists())

    def test_literal_path_policy_and_overlap(self):
        for values in (["/tmp/*"],["/one","/one/two"],["/one","/one"]):
            self.spec["mutable_files"]=values
            with self.assertRaises(base.Deferred):
                base.validate(self.spec)

    def test_mutable_copy_does_not_publish_torn_source(self):
        orig=base._copy_file
        def change(src,dst,guard,deadline):
            result=orig(src,dst,guard,deadline)
            if src==self.source/"state/cursor":
                src.write_bytes(b"2")
            return result
        from unittest.mock import patch
        with patch.object(base,"_copy_file",side_effect=change):
            with self.assertRaisesRegex(base.Deferred,"mutable base set changed"):
                self.run_base()
