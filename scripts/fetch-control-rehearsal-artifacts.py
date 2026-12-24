"""Acquire exact public GitHub CI artifacts for a disposable runtime rehearsal."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import zipfile

NAMES = {"base": "bookworm-arm64-control-candidate",
         "wheelsets": "public-control-wheelsets-bookworm-arm64-candidate"}
COMPONENTS = {"ocpp-csms", "ocpp-reports", "gway-rfid"}
BASE_ENTRIES = {"SHA256SUMS", "root.tar.zst", "packages.tsv", "size.txt", "profile.txt"}
WHEEL_ENTRIES = {"wheelsets.json", "offline-acceptance.json", "public-control-wheelsets.json"}


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def require(ok):
    if not ok:
        raise ValueError("rehearsal artifact binding differs")


def safe_entries(kind, archive):
    seen = set()
    total = 0
    for m in archive.infolist():
        p = PurePosixPath(m.filename)
        require(not p.is_absolute() and ".." not in p.parts and "\\" not in m.filename
                and m.filename not in seen)
        seen.add(m.filename)
        mode = m.external_attr >> 16
        require(not stat.S_ISLNK(mode))
        if m.is_dir():
            require(kind == "wheelsets" and len(p.parts) == 1 and p.parts[0] in COMPONENTS)
            continue
        if kind == "base":
            require(m.filename in BASE_ENTRIES)
        else:
            require(m.filename in WHEEL_ENTRIES or
                    (len(p.parts) == 2 and p.parts[0] in COMPONENTS and p.suffix == ".whl"))
        total += m.file_size
        require(total <= (1024**3 if kind == "base" else 200*1024**2))
    require(BASE_ENTRIES <= seen if kind == "base" else WHEEL_ENTRIES <= seen)


def fetch(plan, dest, repo):
    require(set(plan) == {"schema_version", *NAMES} and plan["schema_version"] == 1)
    require(repo == "arthexis/gway-box")
    dest.mkdir(mode=0o700)
    for kind,name in NAMES.items():
        row=plan[kind]
        require(set(row)=={"artifact_id","run_id","head_sha","name","sha256"} and row["name"]==name
                and type(row["artifact_id"]) is int and row["artifact_id"]>0
                and type(row["run_id"]) is int and row["run_id"]>0
                and re.fullmatch(r"[a-f0-9]{40}",row["head_sha"])
                and re.fullmatch(r"[a-f0-9]{64}",row["sha256"]))
        api=f"repos/{repo}/actions/artifacts/{row['artifact_id']}"
        meta=json.loads(subprocess.check_output(["gh","api",api],timeout=30))
        require(meta["id"]==row["artifact_id"] and meta["name"]==name and not meta["expired"]
                and meta["digest"]=="sha256:"+row["sha256"]
                and meta["workflow_run"]["id"]==row["run_id"]
                and meta["workflow_run"]["head_sha"]==row["head_sha"]
                and 0<meta["size_in_bytes"]<1024**3)
        zip_path=dest/(kind+".zip")
        with zip_path.open("xb") as stream:
            subprocess.run(["gh","api",api+"/zip"],stdout=stream,check=True,timeout=180)
        require(zip_path.stat().st_size==meta["size_in_bytes"] and digest(zip_path)==row["sha256"])
        directory=dest/kind;directory.mkdir(mode=0o700)
        with zipfile.ZipFile(zip_path) as z:
            safe_entries(kind,z)
            z.extractall(directory)
    print("Both exact artifact hashes and metadata verified")


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("manifest",type=Path)
    p.add_argument("destination",type=Path)
    a=p.parse_args()
    fetch(json.loads(a.manifest.read_text()),a.destination,os.environ["GITHUB_REPOSITORY"])
