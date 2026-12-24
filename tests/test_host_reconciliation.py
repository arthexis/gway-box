import json
from pathlib import Path
import shutil
import time
import unittest

import test_git_layout as layout
import test_recovery_audit as audit

stage = layout.stage


class HostTests(unittest.TestCase):
    setUp = audit.AuditTests.setUp
    write = audit.AuditTests.write
    baseline = audit.AuditTests.baseline
    proofs = audit.AuditTests.proofs
    probe = staticmethod(audit.AuditTests.probe)
    run_audit = audit.AuditTests.run_audit

    def test_client_only_restore_with_sqlite_and_no_server(self):
        shutil.rmtree(self.root/"var/lib/postgresql")
        self.spec["resources"] = [r for r in self.spec["resources"] if not r["id"].startswith("postgres")]
        self.spec["resources"].extend([
            audit.path("client","databases","var/lib/dpkg/status","postgres-client"),
            audit.row("trash","excluded","exclusion",
                      dict(path="home/test/.local/share/Trash",reason="desktop-trash"),disposition="excluded")])
        self.write("var/lib/dpkg/status",b"Package: postgresql-client-15\nStatus: install ok installed\nArchitecture: arm64\nVersion: 15\n")
        baseline = self.baseline()
        self.assertEqual(self.run_audit(baseline,stage="offline")["verdict"],"PERFECT")
        self.write("etc/postgresql/15/main/conf.d/retained.conf",b"# inert configuration")
        self.assertEqual(self.run_audit(baseline,stage="offline")["verdict"],"PERFECT")
        active=self.write("etc/postgresql/15/main/postgresql.conf",b"port=5432")
        self.assertEqual(self.run_audit(baseline,stage="offline")["verdict"],"INCOMPLETE")
        active.unlink()
        linked=self.root/"etc/postgresql/15/main/conf.d/linked.conf"
        linked.symlink_to("retained.conf")
        self.assertEqual(self.run_audit(baseline,stage="offline")["verdict"],"INCOMPLETE")
        linked.unlink()
        self.write("var/lib/postgresql/15/main/PG_VERSION",b"15")
        self.assertEqual(self.run_audit(baseline,stage="offline")["verdict"],"INCOMPLETE")

    def test_fresh_selection_and_projection_without_retired_owners(self):
        def read(name):
            return json.loads((layout.ROOT/"docs/recovery"/("gway-001."+name+".json")).read_text())
        inv,graph,selection,policy = map(read,("resources","dependencies","selection","example"))
        work = next(r for r in selection["bindings"] if r["id"]=="worktrees")
        work.update(basis=dict(kind="owner-source",repository="owner/project",revision="d"*40),
                    git_layout=dict(inactive=[]), selectors=[
                        dict(id=name,kind="git-worktree",path="/home/test/"+path)
                        for name,path in (("saved","Repos/saved"),("discard",".local/share/Trash/files/project"))])
        projection = dict(resources={r["id"]:{} for r in inv["resources"]})
        result = stage["reconcile_host"](inv,graph,selection,policy,projection,
            homes=["/home/test","/root"],evidence_sha256="c"*64,client_only=True,retire_arthexis=True)
        stage["schedule"].policy_module.validate(result["policy"])
        bindings = {r["id"]:r for r in result["selection"]["bindings"]}
        self.assertEqual([i["id"] for i in bindings["worktrees"]["selectors"]],["saved"])
        self.assertFalse({"postgres","arthexis-local","arthexis-app","arthexis-state"} & bindings.keys())
        self.assertEqual(set(result["capacity_projection"]["resources"]),bindings.keys())
        self.assertEqual(len(result["audit_rows"]),7)
        self.assertEqual(len(work["selectors"]),2)
        self.assertIn("postgres",projection["resources"])
        self.assertFalse(result["backup_admitted"])

    def test_nested_disposable_roots_and_dependency(self):
        home = self.root/"home/test"
        excluded = tuple(home / p for p in stage["HOME_SUFFIXES"])
        for path in excluded:
            path.mkdir(parents=True)
            (path/"discard").write_text("discard")
        for p in (".venv/bin/python","uv.lock","offline/private.whl","receipts/deploy"):
            self.write("home/test/"+p,b"retain")
        def scan():
            return stage["supervisor"].tree.scan(home,payloads=None,deadline=time.monotonic()+10,
                max_entries=100,max_bytes=10000,exclusions=excluded)
        paths = {r["path"] for r in scan()}
        self.assertFalse(any("discard" in p for p in paths))
        self.assertTrue({"uv.lock",".venv/bin/python","offline/private.whl","receipts/deploy"} <= paths)
        (home/"dependency").symlink_to(".cache/uv/discard")
        with self.assertRaisesRegex(ValueError,"depends"):
            scan()
        self.assertTrue(all((p/"discard").exists() for p in excluded))

    def test_exact_kernel_closure(self):
        closure = dict(package="linux-image-6.1-rpi",release="6.1-rpi",version="1",
                       initramfs="initramfs8",firmware="start4.elf")
        policy = dict(content=dict(boot_closure=closure,dispositions=[dict(reason="obsolete-kernel")]))
        for name in ("kernel8.img","initramfs8","start4.elf"):
            (self.boot/name).write_bytes(b"pinned base")
        self.write("usr/lib/modules/6.1-rpi/modules.dep",b"fixture")
        status = self.write("var/lib/dpkg/status",b"Package: linux-image-6.1-rpi\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1\n")
        verify = stage["verify_boot_closure"]
        verify(self.root,self.boot,policy)
        status.write_bytes(status.read_bytes()+b"\n"+status.read_bytes().replace(b"6.1",b"5.1"))
        with self.assertRaises(ValueError):
            verify(self.root,self.boot,policy)

    def test_offline_audit_rejects_retained_link_into_cache(self):
        self.spec["resources"].extend([
            audit.path("retained","owner-state","home/test/dependency"),
            audit.row("uv","excluded","exclusion",dict(path="home/test/.cache/uv",
                reason="uv-cache"),disposition="excluded")])
        (self.root/"home/test/dependency").symlink_to("/home/test/.cache/uv/only-copy")
        result = self.run_audit(stage="offline")
        self.assertEqual(result["verdict"],"INCOMPLETE")
        self.assertIn("excluded-dependency",{r["reason"] for r in result["resources"]})

    def test_no_blanket_or_unproved_discard(self):
        for path,pin in (("/var/tmp","a"*64),("/home/user/.codex","a"*64),
                         ("/var/lib/postgresql/15","a"*64),("/var/log/journal","")):
            with self.assertRaises(ValueError):
                stage["reviewed_exclusions"](dict(content=dict(dispositions=[
                    dict(reason="inactive-temporary",path=path,evidence_sha256=pin)])))
