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
        def recovery_run(command, *extra, check=True):
            result = subprocess.run([*command, *extra], env=env, check=False,
                                    timeout=90, capture_output=True, text=True)
            if check and result.returncode:
                raise AssertionError("Ansible fixture failed:\n" + result.stdout + "\n" + result.stderr)
            return result
        def run(*extra, check=True):
            return recovery_run(cmd, *extra, check=check)
        assert "changed=0" in run("--check").stdout
        assert not target.exists()
        original = (source/"image.bin").read_bytes()
        (source/"image.bin").write_bytes(b"corrupt input")
        assert run("--check", check=False).returncode != 0
        assert not target.exists()
        (source/"image.bin").write_bytes(original)
        # A destination nested inside its source must also reject before writes.
        nested = {**vars, "box_stage_destination": str(source/"nested")}
        nested_result = subprocess.run(
            [*cmd[:-1], json.dumps(nested), "--check"], env=env, check=False,
            timeout=90, capture_output=True, text=True)
        assert nested_result.returncode != 0 and not (source/"nested").exists()
        first = run()
        assert "changed=1" in first.stdout, first.stdout
        builder.bundle.verify(target,digest,"provision","arm64")
        assert (target/"image.bin").stat().st_ino != (source/"image.bin").stat().st_ino
        inode = (target/"image.bin").stat().st_ino
        second = run()
        assert "changed=0" in second.stdout, second.stdout
        assert "changed=0" in run("--check").stdout
        assert (target/"image.bin").stat().st_ino == inode
        (target/"image.bin").write_bytes(b"corrupted")
        failed = run(check=False)
        assert failed.returncode != 0
        assert run("--check", check=False).returncode != 0
        assert (target/"image.bin").read_bytes() == b"corrupted"
        assert (source/"image.bin").read_bytes() == b"fixture image"
        print("Ansible offline staging, check mode, idempotence and no-overwrite passed")

        # Recovery-specific contract: actual local Ansible, same verified
        # importer, no installation or change to existing generations.
        def recovery_fixture(name, valid):
            staged = temp / (name + "-input")
            staged.mkdir(mode=0o700)
            (staged / "image.bin").write_bytes(b"fixture recovery image")
            (staged / "plan.json").write_bytes(b"{}")
            (staged / "recovery").mkdir()
            data = (root / "docs/recovery/gway-001.resources.json").read_bytes()
            plan = json.loads((root / "docs/recovery/gway-001.dependencies.json").read_text())
            if not valid:
                next(row for row in plan["groups"] if row["id"] == "reports-replay")["requires"] = []
            (staged / "recovery/inventory.json").write_bytes(data)
            (staged / "recovery/dependencies.json").write_text(json.dumps(plan))
            source = temp / (name + "-source")
            built = builder.build(staged, source, {"schema_version": 1, "mode": "recover",
                "architecture": "arm64", "source_node": "gway-001",
                "artifacts": [{"path": "image.bin", "role": "recovery-image"},
                              {"path": "plan.json", "role": "restore-plan"},
                              {"path": "recovery/inventory.json", "role": "metadata"},
                              {"path": "recovery/dependencies.json", "role": "metadata"}]})
            target = temp / (name + "-target")
            variables = {**vars, "box_stage_source": str(source), "box_stage_destination": str(target),
                         "box_stage_digest": built["manifest_sha256"], "box_stage_mode": "recover",
                         "box_stage_node": "gway-001", "box_stage_require_recovery_contract": True}
            command = ["ansible-playbook", "-i", "localhost,",
                       str(root / "packaging/ansible/stage-bundle.yml"),
                       "--extra-vars", json.dumps(variables)]
            return source, target, command

        source, target, command = recovery_fixture("recovery", True)
        recovery_run(command, "--check")
        assert not target.exists()
        first = recovery_run(command)
        assert "changed=1" in first.stdout, first.stdout
        for name in ("manifest.json", "recovery/inventory.json", "recovery/dependencies.json"):
            assert (source / name).read_bytes() == (target / name).read_bytes()
        assert "changed=0" in recovery_run(command).stdout
        assert "changed=0" in recovery_run(command, "--check").stdout
        (target/"image.bin").write_bytes(b"corrupt recovery")
        assert recovery_run(command, "--check", check=False).returncode != 0
        assert (target/"image.bin").read_bytes() == b"corrupt recovery"
        _, bad_target, bad_command = recovery_fixture("invalid-graph", False)
        for extra in (("--check",), ()):
            assert recovery_run(bad_command, *extra, check=False).returncode != 0
            assert not bad_target.exists()
        print("Ansible recovery graph preflight, check mode, idempotence and fail-before-write passed")

        # Reuse the existing ephemeral Ed25519 fixture; never obtain private
        # owner artifacts, real signing keys, or trust from the candidate bundle.
        spec = importlib.util.spec_from_file_location(
            "owner_provenance_fixture", root/"tests/test_owner_provenance.py")
        owner_fixture = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(owner_fixture)
        fixture = owner_fixture.OwnerSignatureTests()
        try:
            fixture.setUp()
            fixture.seal_plan()
            target = fixture.root/"signed-target"
            strict = {**vars, "box_stage_source":str(fixture.bundle),
                      "box_stage_destination":str(target), "box_stage_digest":fixture.bd,
                      "box_stage_require_owner_plan":True,
                      "box_stage_owner_catalog":str(fixture.catalog),
                      "box_stage_owner_catalog_digest":fixture.cd,
                      "box_stage_owner_trust":str(fixture.index),
                      "box_stage_owner_trust_digest":fixture.td,
                      "box_stage_owner_signatures":str(fixture.signatures)}
            def strict_run(variables, *extra, check=True):
                return recovery_run([*cmd[:-1], json.dumps(variables)], *extra, check=check)
            assert "changed=0" in strict_run(strict, "--check").stdout
            assert not target.exists()
            assert "changed=1" in strict_run(strict).stdout
            builder.bundle.verify(target,fixture.bd,"provision","arm64")
            inode = (target/"manifest.json").stat().st_ino
            original = (target/"manifest.json").read_bytes()
            assert "changed=0" in strict_run(strict).stdout
            assert "changed=0" in strict_run(strict, "--check").stdout
            assert (target/"manifest.json").stat().st_ino == inode
            invalid = {**strict, "box_stage_destination":str(fixture.root/"invalid-target")}
            absent = dict(invalid)
            del absent["box_stage_owner_trust_digest"]
            assert strict_run(absent, "--check", check=False).returncode != 0
            assert not Path(invalid["box_stage_destination"]).exists()
            signature = fixture.signatures/"gway-guide.sig"
            saved = signature.read_bytes()
            signature.write_bytes(bytes(64))
            for extra in (("--check",), ()):
                assert strict_run(invalid, *extra, check=False).returncode != 0
                assert not Path(invalid["box_stage_destination"]).exists()
            assert strict_run(strict, check=False).returncode != 0
            assert (target/"manifest.json").read_bytes() == original
            signature.write_bytes(saved)
            fixture.seal_plan(wrong_revision=True)
            # The updated manifest is trusted for this synthetic test and
            # owner signatures are valid, but the declared revision differs.
            invalid["box_stage_digest"] = fixture.bd
            for extra in (("--check",), ()):
                assert strict_run(invalid, *extra, check=False).returncode != 0
                assert not Path(invalid["box_stage_destination"]).exists()
            assert (target/"manifest.json").read_bytes() == original
        finally:
            fixture.doCleanups()
        print("Ansible signed owner plan, check mode, idempotence and fail-before-write passed")


if __name__ == "__main__":
    main()
