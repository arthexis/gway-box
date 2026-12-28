"""Create review artifacts offline, without installation or owner consent."""
import ast
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile

REVISION = "17ee6ac11ca04ef5b1df1289f936b7814d130471"


def build(read, output):
    checker = "scripts/check-timer-install-target.py"
    names = {checker, "scripts/compose-recovery-dispatch.py", "scripts/compose-recovery-selection.py",
             "owners/recovery-provider.py", "owners/components/root.py", "owners/components/media.py",
             "owners/components/group-adapters.py"}
    for item in ast.parse(read(checker)).body:
        if (isinstance(item, ast.Assign) and len(item.targets) == 1 and
                getattr(item.targets[0], "id", "") in ("RECOVERY_RUNTIME_FILES", "FLEET_FILES")):
            names.update(ast.literal_eval(item.value))
    for key in ("resources", "dependencies", "selection"):
        names.add("docs/recovery/gway-001." + key + ".json")
    inventory = json.loads(read("docs/recovery/gway-001.resources.json"))
    for group in inventory["groups"]:
        names.add("owners/components/group-" + group["id"] + ".py")
    if len(names) != 56 or any(Path(n).is_absolute() or ".." in Path(n).parts for n in names):
        raise ValueError("unexpected proposal closure")
    pins = {}
    with tarfile.open(fileobj=output, mode="w|") as archive:
        def add(name, data):
            info = tarfile.TarInfo(name)
            info.mode = 0o644
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
        for name in sorted(names):
            data = read(name)
            pins[name] = hashlib.sha256(data).hexdigest()
            add("release/source/" + name, data)
        template = Path(__file__).with_name("owner-proposal.py").read_text()
        if template.count("PINS = {}") != 1:
            raise ValueError("unexpected adapter template")
        script = template.replace("PINS = {}", "PINS = " + repr(pins)).encode()
        add("release/proposal.py", script)
        add("review/gway-box-owner-proposal.service",
            Path(__file__).with_name("gway-box-owner-proposal.service").read_bytes())
        # Do not generate an approval file.
        add("review/adapter.sha256", (hashlib.sha256(script).hexdigest() + "\n").encode())


if __name__ == "__main__":
    def read(name):
        return subprocess.check_output(["git", "--no-replace-objects", "-C",
            str(Path(__file__).resolve().parents[1]), "cat-file", "blob", REVISION + ":" + name])
    build(read, sys.stdout.buffer)
