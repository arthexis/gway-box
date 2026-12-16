"""Real owner components, isolated native ARM64. No service or physical operations."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

builder = load(ROOT/"scripts/build-offline-bundle.py", "builder")
installer = load(ROOT/"scripts/install-offline-wheelset.py", "installer")
PINS = {"gway-rfid":"5a4502d7f620d35e921787b0a765c4023b17e81a",
        "arthexis":"28458663d2005c90a48a79e082d6ade09f04969c",
        "gway-remote":"55db0e971631ca38acce6f7cd4057f528bf58d35"}


def wheelset(tmp, name, wheelhouse, receipt):
    wheels = sorted(wheelhouse.glob("*.whl"))
    assert wheels and set(wheelhouse.iterdir()) == set(wheels)
    actual = {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in wheels}
    assert actual == receipt["wheelsets"][name]
    source = tmp/(name+"-input")
    source.mkdir(mode=0o700)
    (source/"base.img").write_bytes(b"Fixture marker, not production OS image\n")
    entries = [{"path":"base.img","role":"base-image"},{"path":"plan.json","role":"install-plan"}]
    packages = []
    for path in wheels:
        shutil.copyfile(path,source/path.name)
        entries.append({"path":path.name,"role":"python-wheel"})
        packages.append({"id":path.name,"path":path.name,"pin":actual[path.name],"requires":[]})
    (source/"plan.json").write_text(json.dumps({"schema_version":1,"mode":"provision",
        "architecture":"arm64","source_node":None,"packages":packages,
        "roots":[p["id"] for p in packages]}))
    target = tmp/(name+"-bundle")
    result = builder.build(source,target,{"schema_version":1,"mode":"provision",
        "architecture":"arm64","source_node":None,"artifacts":entries})
    envdir = tmp/(name+"-venv")
    proof = installer.install_wheels(target,envdir,result["manifest_sha256"],"arm64")
    assert proof["pip_check_passed"] and not proof["service_activated"]
    return envdir


def main(acquisition, acquired):
    assert os.geteuid() != 0 and platform.machine() == "aarch64"
    assert {name for _,name in socket.if_nameindex()} == {"lo"}
    receipt = json.loads((acquired/"receipt.json").read_bytes())
    assert receipt["source_revisions"] == PINS
    for name,pin in PINS.items():
        repo = acquisition/name
        assert subprocess.check_output(["git","-C",str(repo),"rev-parse","HEAD"],text=True).strip() == pin
    with tempfile.TemporaryDirectory(prefix="box-owner-wheelsets-") as path:
        tmp = Path(path)
        rfid = wheelset(tmp,"gway-rfid",acquired/"gway-rfid",receipt)
        suite = wheelset(tmp,"arthexis",acquired/"arthexis",receipt)
        # Separate environments preserve incompatible dependency versions;
        # no combined suite/OCPP resolver, no hardware or customer records.
        for dest,code in [(rfid,
            "from gway_rfid.backends import MockReader; r=MockReader(['04:A1:B2:C3']); assert r.scan() is not None and r.scan() is None"),
            (suite,
            "import importlib.metadata as m, importlib.util, django; assert m.version('arthexis'); assert django.get_version() == '5.2.12'; assert importlib.util.find_spec('manage') is not None")]:
            env = {"HOME":str(dest),"PATH":"/usr/bin:/bin","LC_ALL":"C"}
            subprocess.run([str(dest/"bin/python"),"-I","-c",code],env=env,check=True,timeout=30)
        subprocess.run([str(rfid/"bin/gway-rfid"),"--help"],env={"HOME":str(rfid),"PATH":"/usr/bin:/bin","LC_ALL":"C"},
                       check=True,timeout=30,stdout=subprocess.DEVNULL)
        print("Real RFID mock-reader and Arthexis package installation in separate ARM64 offline environments passed")
        # Reuse Remote's committed archive contract. Do not invoke its live
        # installer, switch the package pointer, or select an executor account.
        repo = acquisition/"gway-remote"
        owner = load(repo/"scripts/install-package-archive.py","remote_archive")
        archive = owner._archive(repo)
        assert hashlib.sha256(archive).hexdigest() == receipt["remote_archive_sha256"]
        for name in ("remote-stage","remote-repeat"):
            dest = tmp/name
            dest.mkdir(mode=0o700)
            owner._unpack(archive,dest)
        def hashes(root):
            return {str(p.relative_to(root)):hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in root.rglob("*") if p.is_file()}
        assert hashes(tmp/"remote-stage") == hashes(tmp/"remote-repeat")
        assert (tmp/"remote-stage/node_exec_worker.py").is_file()
        print("Real GWay Remote committed archive extraction and repeated byte verification passed")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
