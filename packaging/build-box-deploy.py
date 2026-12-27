"""Build an offline deployment candidate and review-only manifest on stdout.

No registration, approval, filesystem installation or privilege setup.
Use a trusted Box checkout and a separately reviewed adapter revision.
"""
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tarfile


def build(repo, output):
    runner = Path(__file__).with_name("box-deploy.py")
    adapter = runpy.run_path(str(runner))
    revision = adapter["REVISION"]
    def read(ref):
        return subprocess.check_output(["git", "--no-replace-objects", "-C", str(repo),
                                        "cat-file", "blob", revision + ":" + ref])
    root = str(adapter["ROOT"]).lstrip("/")
    with tarfile.open(fileobj=output, mode="w|") as archive:
        def add(name, data, mode=0o644):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = mode
            archive.addfile(info, io.BytesIO(data))
        for name, pin in sorted(adapter["PINS"].items()):
            data = read(name)
            if hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest() != pin:
                raise ValueError("wrong release input")
            add(root + "/source/" + name, data)
        script = runner.read_bytes()
        add(root + "/box-deploy", script, 0o755)
        digest = hashlib.sha256(script).hexdigest()
        policy = (f'gway-box-deploy gway-001 = (root:root) CWD={adapter["ROOT"]} '
                  f'NOPASSWD: NOSETENV: sha256:{digest} {adapter["RUNNER"]} ""\n')
        add("review/gway-box-deploy", policy.encode(), 0o440)
        add("review/box.json", json.dumps(adapter["declaration"](), sort_keys=True).encode())


if __name__ == "__main__":
    build(Path(__file__).resolve().parents[1], sys.stdout.buffer)
