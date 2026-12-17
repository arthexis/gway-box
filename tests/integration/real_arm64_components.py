"""Acquire/build public source wheels separately from offline acceptance.

CI calls stage with already acquired wheel files. This test never downloads.
The fixture base marker is not a Raspberry Pi OS image.
"""
import hashlib
import importlib.metadata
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
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/"scripts"/(name+".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
builder = load("build-offline-bundle")
importer = load("import-offline-bundle")
installer = load("install-offline-wheelset")
PINS = {"ocpp-csms":"ed787d8908a3cb4c95e514aa974fecb3999dba4d",
        "ocpp-reports":"4dd957ebdc425fb63a522d13515defab12db05d0",
        "ocpp-simulator":"eecf3e08306b27a73643d87d0a727c164ded7826"}


def main(wheelhouse, acquisition_receipt, evidence_output):
    assert os.geteuid() != 0
    assert platform.machine() == "aarch64"
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    receipt = json.loads(acquisition_receipt.read_bytes())
    assert receipt["source_revisions"] == PINS
    files = sorted(wheelhouse.glob("*.whl"))
    assert files and {x.name for x in wheelhouse.iterdir()} == {x.name for x in files}
    assert receipt["wheels"] == {x.name: hashlib.sha256(x.read_bytes()).hexdigest() for x in files}
    with tempfile.TemporaryDirectory(prefix="box-real-arm64-") as tmp:
        tmp = Path(tmp)
        source = tmp/"input"
        source.mkdir(mode=0o700)
        (source/"fixture-base.img").write_bytes(b"Fixture marker only; not a boot image\n")
        (source/"acquisition.json").write_bytes(acquisition_receipt.read_bytes())
        entries = [{"path":"fixture-base.img","role":"base-image"},
                   {"path":"acquisition.json","role":"metadata"},
                   {"path":"plan.json","role":"install-plan"}]
        packages = []
        for path in files:
            shutil.copyfile(path,source/path.name)
            entries.append({"path":path.name,"role":"python-wheel"})
            packages.append({"id":path.name,"path":path.name,"pin":receipt["wheels"][path.name],"requires":[]})
        plan = {"schema_version":1,"mode":"provision","architecture":"arm64",
                "source_node":None,"packages":packages,"roots":[x["id"] for x in packages]}
        (source/"plan.json").write_text(json.dumps(plan))
        built = tmp/"bundle"
        result = builder.build(source,built,{"schema_version":1,"mode":"provision",
            "architecture":"arm64","source_node":None,"artifacts":entries})
        digest = result["manifest_sha256"]
        staged = tmp/"staged"
        assert importer.import_bundle(built,staged,digest,"provision","arm64")["status"] == "bundle-imported"
        destination = tmp/"venv"
        result = installer.install_wheels(staged,destination,digest,"arm64")
        assert result["pip_check_passed"] and not result["service_activated"]
        python = destination/"bin/python"
        # Entry point discovery and help are non-service acceptance only.
        probe = "import importlib.metadata as m; import ocpp_csms, ocpp_reports, ocpp_simulator; print(m.version('ocpp-csms'), m.version('ocpp-reports'), m.version('ocpp-simulator'))"
        env = {"PATH":"/usr/bin:/bin","HOME":str(destination),"LC_ALL":"C"}
        subprocess.run([str(python),"-I","-c",probe],env=env,check=True,timeout=30)
        for command in ("ocpp-csms","ocpp-discover","ocpp-reports","ocpp-simulator","ocpp-simulator-py"):
            subprocess.run([str(destination/"bin"/command),"--help"],env=env,check=True,
                           timeout=30,stdout=subprocess.DEVNULL)
        subprocess.run([str(python), "-B", str(ROOT / "tests/integration/csms_reports_restore_replay.py")],
                       env=env, check=True, timeout=120)
        tested_revision = subprocess.check_output(
            ["git", "-C", str(ROOT), "rev-parse", "HEAD"], text=True, timeout=10).strip()
        subprocess.run([str(python), "-B", str(ROOT / "tests/integration/reports_replication_restore.py"),
                        tested_revision, str(acquisition_receipt.resolve()), str(evidence_output.resolve())],
                       env=env, check=True, timeout=120)
        try:
            installer.install_wheels(staged,destination,digest,"arm64")
        except FileExistsError:
            pass
        else:
            raise AssertionError("existing environment was not protected")
        print("Real OCPP CSMS, Discover, Reports and Simulator ARM64 offline wheel install and entrypoint checks passed")


if __name__ == "__main__":
    main(Path(sys.argv[1]),Path(sys.argv[2]),Path(sys.argv[3]))
