"""Subprocess coverage through the actual Box topic parser, with a synthetic root."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
RUN = """
import importlib.util, sys
from pathlib import Path
spec = importlib.util.spec_from_file_location("cli",sys.argv[1])
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
fleet = cli.load_script("recovery-fleet.py")
fleet.NODE_ROOT = Path(sys.argv[2])
def only_profile(name):
    assert name=="recovery-fleet.py"
    return fleet
cli.load_script = only_profile
raise SystemExit(cli.main(["profile",*sys.argv[3:]]))
"""


class NodeProfile(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.box = self.root/"etc/gway-box"
        self.providers = self.box/"providers.d"
        self.providers.mkdir(parents=True)
        self.profile = self.box/"node-profile.json"
        self.hostname = self.root/"etc/hostname"
        self.hostname.write_text("gway-004\n")
        (self.root/"etc/machine-id").write_text("a"*32)
        self.medium = self.root/"target"
        self.medium.write_bytes(b"unchanged")
        self.runtime = self.root/"opt/gway-box"
        files = json.loads(subprocess.check_output([
            sys.executable,"-IB",str(ROOT/"scripts/check-timer-install-target.py"),
            "--recovery-runtime-only","--stage-root",str(self.root),"--profile-tools"]))
        for relative in files:
            target = self.runtime/relative
            target.parent.mkdir(exist_ok=True,parents=True)
            shutil.copyfile(ROOT/relative,target)
        self.assertFalse(self.profile.exists())
        self.medium_stat = self.medium.stat()
        (self.root/"var/lib").mkdir(parents=True)

    def provider(self, name, key):
        path = self.providers/(name+".json")
        marker = self.root/"var/lib"/key
        marker.touch()
        path.write_text(json.dumps(dict(version=1,id=name,requires=["system-rebuild"],
            resources={key:dict(method="sqlite",marker="var/lib/"+key)})))
        return path, marker

    def invoke(self,*args,rc=0):
        p = subprocess.run([sys.executable,"-IB","-c",RUN,str(self.runtime/"scripts/gway-box.py"),
                            str(self.root),*args],capture_output=True,text=True,timeout=15)
        self.assertEqual(p.returncode,rc,p.stderr+p.stdout)
        self.assertEqual(self.medium.read_bytes(),b"unchanged")
        self.assertEqual(self.medium.stat().st_ctime_ns,self.medium_stat.st_ctime_ns)
        return p

    def query(self,*args,rc=0):
        row = json.loads(self.invoke(*args,"-j",rc=rc).stdout)
        self.assertFalse(row["backup_started"] or row["media_authorized"])
        return row

    def approve(self,*args):
        preview = self.query(*args)
        result = self.query(*args,"--apply",preview["proposal_sha256"])
        self.assertEqual(result["status"],"applied")
        self.assertEqual(hashlib.sha256(self.profile.read_bytes()).hexdigest(),preview["node_profile_sha256"])
        self.assertEqual(self.profile.stat().st_mode & 0o777,0o600)
        return result

    def test_refresh(self):
        path, marker = self.provider("meter","events")
        _, other = self.provider("reports","cache")
        args = ("init","--include","events","--exclude","cache")
        pin = self.query(*args)["proposal_sha256"]
        self.query(*args,"--apply",pin,"-M")
        self.assertFalse(self.profile.exists())
        self.approve(*args)
        original = self.profile.read_bytes()
        path.unlink()
        other.unlink()
        self.provider("discover","catalog")
        preview = self.query("update")
        self.assertEqual(original,self.profile.read_bytes())
        self.assertEqual(set(preview["provider_diff"]),{"meter","discover"})
        rows = self.approve("update")["resources"]
        self.assertEqual(rows["events"]["choice"],"include")
        self.assertFalse(rows["events"]["present"])
        self.assertFalse(rows["cache"]["present"])
        self.assertEqual(rows["catalog"]["choice"],"pending")
        other.touch()
        self.provider("meter","events")
        restored = self.approve("update")["resources"]
        self.assertTrue(restored["cache"]["present"])
        self.assertEqual(restored["cache"]["choice"],"exclude")
        self.assertEqual(restored["events"]["choice"],"include")
        saved = self.profile.read_bytes(),self.profile.stat().st_ino,self.profile.stat().st_ctime_ns
        result = self.query("update")
        self.assertEqual(result["diff"],{})
        self.assertEqual(result["provider_diff"],{})
        self.assertEqual(self.query("update","--apply",result["proposal_sha256"])["status"],"unchanged")
        self.assertEqual(saved,(self.profile.read_bytes(),self.profile.stat().st_ino,self.profile.stat().st_ctime_ns))

    def test_stale_foreign_and_symlink(self):
        self.assertIn("--apply",self.invoke("--help").stdout)
        self.assertIn("profile init",self.invoke("init","-t").stderr)
        pin = self.query("init")["proposal_sha256"]
        _, marker = self.provider("meter","events")
        self.assertEqual(self.query("init","--apply",pin,rc=2)["error"],"stale-proposal")
        self.assertFalse(self.profile.exists())
        self.approve("init")
        self.hostname.write_text("gway-005")
        self.assertEqual(self.query("update",rc=2)["error"],"foreign-profile")
        self.hostname.write_text("gway-004")
        marker.unlink()
        marker.symlink_to(self.medium)
        self.assertEqual(self.query("update",rc=2)["error"],"unsafe-marker")

    def test_migration(self):
        self.hostname.write_text("gway-001")
        def fixture(key):
            return json.loads((ROOT/("docs/recovery/gway-001."+key+".json")).read_bytes())
        inventory = fixture("resources")
        bundle = dict(review=dict(box_id="gway-001"),inventory=inventory,dependencies=fixture("dependencies"))
        source = self.box/"profile-import.json"
        source.write_text(json.dumps(dict(schema_version=3,template=bundle)))
        source.chmod(0o600)
        raw = source.read_bytes()
        rows = self.approve("init","--from-dispatch",hashlib.sha256(raw).hexdigest())["resources"]
        self.assertEqual({k for k,r in rows.items() if r["choice"]=="include"},
                         {key for g in inventory["groups"] for key in g["members"]})
        self.assertEqual(source.read_bytes(),raw)

    def test_writer_selection(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("fleet",self.runtime/"scripts/recovery-fleet.py")
        fleet = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(fleet)
        _, marker = self.provider("meter","events")
        marker.unlink()
        plan = dict(box_id="gway-004",requires={"system-rebuild":[]},claims={"boot-root":dict(owner="system-rebuild",method="stable-tree")})
        def binding():
            data = self.profile.read_bytes()
            return data,dict(node_profile_sha256=hashlib.sha256(data).hexdigest(),
                             machine_sha256=json.loads(data)["machine_sha256"],exclusions={})
        self.approve("init","--include","boot-root")
        raw, profile = binding()
        marker.touch()
        with self.assertRaisesRegex(ValueError,"unreviewed-local-resources"):
            fleet.verify_choices(raw,plan,profile)
        self.approve("update","--exclude","events")
        raw, new = binding()
        with self.assertRaisesRegex(ValueError,"node-profile-changed"):
            fleet.verify_choices(raw,plan,profile)
        with self.assertRaisesRegex(ValueError,"node-selection-changed"):
            fleet.verify_choices(raw,plan,new)
        new["exclusions"]["events"]="excluded"
        fleet.verify_choices(raw,plan,new)

        plan["requires"]["system-rebuild"]=["meter"]
        with self.assertRaisesRegex(ValueError,"node-dependencies-changed"):
            fleet.verify_choices(raw,plan,new)
