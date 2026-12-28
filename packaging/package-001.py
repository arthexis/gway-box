import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import zlib

rev = "17ee6ac11ca04ef5b1df1289f936b7814d130471"
adapter = "9d43fc4b2ed480199bc105f02b48082c52247efc"
unit = "gway-box-owner-proposal.service"


def git(commit, name):
    return subprocess.check_output(["git", "--no-replace-objects", "show", commit + ":" + name])


def sha(data):
    return hashlib.sha256(data).hexdigest()


for name in ["build-owner-proposal.py", "owner-proposal.py", unit]:
    path = "packaging/" + name
    assert Path(path).read_bytes() == git(adapter, path)
with tarfile.open("candidate.tar") as a:
    assert len(a.getmembers()) == len(set(a.getnames())) == 59
    assert all(m.isfile() and m.mode == 0o644 for m in a)
    files = {m.name: a.extractfile(m).read() for m in a}
pins = {}
for path in sorted(files):
    if path.startswith("release/source/"):
        name = path.removeprefix("release/source/")
        assert files[path] == git(rev, name)
        pins[name] = sha(files[path])
assert len(pins) == 56
template = git(adapter, "packaging/owner-proposal.py").decode()
script = template.replace("PINS = {}", "PINS = " + repr(pins)).encode()
assert files["release/proposal.py"] == script
assert files["review/adapter.sha256"] == (sha(script) + "\n").encode()
assert files["review/" + unit] == git(adapter, "packaging/" + unit)
out = Path("dist")
out.mkdir(exist_ok=True)
payload = {k.split("/", 1)[1]: base64.b64encode(v).decode() for k, v in files.items()
           if k != "review/adapter.sha256"}
raw = json.dumps(payload, sort_keys=True).encode()
code = Path("packaging/provision-001.py.in").read_text()
code = code.replace("PIN = None", "PIN = " + repr(sha(raw)))
code = code.replace("DATA = None", "DATA = " + repr(base64.b64encode(zlib.compress(raw, 9))))
(out / "provision-001.py").write_text(code)
(out / "closure.json").write_text(json.dumps({k: sha(v) for k, v in files.items()}, sort_keys=True, indent=2))
print("Adapter", sha(script), "Unit", sha(files["review/" + unit]))
