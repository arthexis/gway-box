"""Real local Ansible import acceptance in isolated network namespace."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("builder", root / "scripts/build-offline-bundle.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


def main():
    assert os.geteuid() != 0
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    with tempfile.TemporaryDirectory() as temp:
        temp = Path(temp)
        input_dir = temp / "input"
        input_dir.mkdir(mode=0o700)
        (input_dir / "image.bin").write_bytes(b"fixture image")
        (input_dir / "plan.json").write_bytes(b"{}")
        source = temp / "source"
        result = builder.build(input_dir, source, {"schema_version":1,"mode":"provision",
            "architecture":"arm64","source_node":None,
            "artifacts":[{"path":"image.bin","role":"base-image"},{"path":"plan.json","role":"install-plan"}]})
        digest = result["manifest_sha256"]
        target = temp / "target"
        vars = {"box_stage_source":str(source),"box_stage_destination":str(target),
                "box_stage_digest":digest,"box_stage_mode":"provision","box_stage_architecture":"arm64",
                "ansible_python_interpreter":sys.executable}
        cmd = ["ansible-playbook","-i","localhost,",str(root/"packaging/ansible/stage-bundle.yml"),
               "--extra-vars",json.dumps(vars)]
        env = dict(os.environ)
        env.update(ANSIBLE_NOCOLOR="1", ANSIBLE_LOCAL_TEMP=str(temp/"ansible-local"))
        def run(*extra, check=True):
            return subprocess.run([*cmd,*extra], env=env, check=check,
                                  timeout=90, capture_output=True, text=True)
        run("--check")
        assert not target.exists()
        first = run()
        assert "changed=1" in first.stdout, first.stdout
        builder.bundle.verify(target,digest,"provision","arm64")
        assert (target/"image.bin").stat().st_ino != (source/"image.bin").stat().st_ino
        inode = (target/"image.bin").stat().st_ino
        second = run()
        assert "changed=0" in second.stdout, second.stdout
        assert (target/"image.bin").stat().st_ino == inode
        (target/"image.bin").write_bytes(b"corrupted")
        failed = run(check=False)
        assert failed.returncode != 0
        assert (target/"image.bin").read_bytes() == b"corrupted"
        assert (source/"image.bin").read_bytes() == b"fixture image"
        print("Ansible offline staging, check mode, idempotence and no-overwrite passed")


if __name__ == "__main__":
    main()
