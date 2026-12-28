"""Verify inactive runtime upgrades in isolation."""
import json
import os
from pathlib import Path
import runpy
import socket
import stat
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]


def main():
    assert os.geteuid() != 0
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp).resolve()
        env = {**os.environ, "ANSIBLE_NOCOLOR":"1", "ANSIBLE_LOCAL_TEMP":str(tmp/"ansible-local")}
        # Stage the larger inactive recovery source closure separately. No
        # system service, policy, device or owner state may be touched.
        recovery_stage = tmp / "recovery-stage"
        recovery_stage.mkdir(mode=0o700)
        recovery = ["ansible-playbook", "-i", "localhost,",
                    str(ROOT / "packaging/ansible/install-recovery-runtime.yml"), "--extra-vars",
                    json.dumps({"box_timer_stage_root": str(recovery_stage), "ansible_python_interpreter": sys.executable})]
        def run_recovery(*extra):
            result = subprocess.run([*recovery, *extra], env=env, capture_output=True, text=True, timeout=180)
            assert result.returncode == 0, result.stdout + "\n" + result.stderr
            return result
        assert "changed=0" in run_recovery("--check").stdout
        assert not list(recovery_stage.iterdir())
        run_recovery()
        recovery_prefix = recovery_stage / "opt/gway-box"
        sources = json.loads(subprocess.check_output([sys.executable, "-B",
                        str(ROOT / "scripts/check-timer-install-target.py"), "--recovery-runtime-only",
                        "--stage-root", str(recovery_stage)]))
        for name in sources:
            assert (recovery_prefix / name).read_bytes() == (ROOT / name).read_bytes()
        for module in ("recovery-selected-stage", "recovery-card-writer", "recovery-systemd",
                       "recovery-system-admission", "recovery-owner-bridge",
                       "recovery-assembly", "recovery-coordinator", "recovery-installed"):
            subprocess.run([sys.executable, "-B", "-c",
                           "import runpy,sys; runpy.run_path(sys.argv[1])",
                           str(recovery_prefix/"scripts"/(module+".py"))], check=True)
        assert not (recovery_stage / "etc").exists() and not (recovery_stage / "var").exists()
        assert "changed=0" in run_recovery().stdout

        # Upgrade an existing inactive package using the owner workflow flag.
        # The only deployment target here remains the private stage.
        tools = {"scripts/recovery-fleet.py", "scripts/recovery_discovery.py",
                 "scripts/recovery_providers.py"}
        assert len(set(sources)) == 34 and not tools.intersection(sources)
        recovery[-1] = json.dumps({**json.loads(recovery[-1]), "box_profile_tools": True})
        run_recovery()
        expected = set(sources) | tools
        candidate = runpy.run_path(str(ROOT / "packaging/box-deploy.py"))
        assert expected == {name for name in candidate["PINS"]
                            if not name.startswith("packaging/")
                            and name != "scripts/check-timer-install-target.py"}
        assert {p.relative_to(recovery_stage).as_posix()
                for p in recovery_stage.rglob("*") if not p.is_dir() or p.is_symlink()} == {
                    "opt/gway-box/" + name for name in expected}
        verify = runpy.run_path(str(ROOT / "scripts/verify-inactive-release.py"))["check"]
        revision = subprocess.check_output(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                                           text=True).strip()
        assert verify(ROOT, revision, recovery_prefix) == 37
        assert "changed=0" in run_recovery().stdout
        assert verify(ROOT, revision, recovery_prefix) == 37
        assert not (recovery_stage / "etc").exists()
        assert not (recovery_stage / "var").exists()
        print("Verified 37 inactive runtime files including three profile tools")

if __name__ == "__main__":
    main()
