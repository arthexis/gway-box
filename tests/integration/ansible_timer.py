"""Exercise the real Ansible timer package without network/system installation."""
from datetime import datetime, timedelta, timezone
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
        stage = tmp / "stage"
        stage.mkdir(mode=0o700)
        policy = json.loads((ROOT / "docs/recovery/gway-001.example.json").read_text())
        policy["enabled"] = True
        policy["schedule"].update(time="12:00", window_end="16:00")
        path = tmp / "policy.json"
        raw = (json.dumps(policy, indent=2) + "\n").encode()
        path.write_bytes(raw)
        path.chmod(0o600)
        day = (datetime.now(timezone.utc).date() + timedelta(days=7)).isoformat()
        variables = {"box_timer_stage_root": str(stage), "box_timer_policy": str(path),
                     "box_timer_estimated_seconds": 7200, "box_timer_scheduled_date": day,
                     "ansible_python_interpreter": sys.executable}
        command = ["ansible-playbook", "-i", "localhost,",
                   str(ROOT / "packaging/ansible/install-timer.yml"), "--extra-vars"]
        env = {**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCAL_TEMP": str(tmp / "ansible-local")}

        def run(*extra, variables=variables, check=True):
            result = subprocess.run([*command, json.dumps(variables), *extra], env=env,
                                    capture_output=True, text=True, timeout=120)
            if check and result.returncode:
                raise AssertionError(result.stdout + "\n" + result.stderr)
            return result

        runtime = ["ansible-playbook", "-i", "localhost,",
                   str(ROOT / "packaging/ansible/install-timer-runtime.yml"), "--extra-vars",
                   json.dumps({"box_timer_stage_root": str(stage), "ansible_python_interpreter": sys.executable})]
        def run_runtime(*extra):
            result = subprocess.run([*runtime, *extra], env=env, capture_output=True, text=True, timeout=90)
            assert result.returncode == 0, result.stdout + "\n" + result.stderr
            return result

        assert "changed=0" in run("--check").stdout
        assert not list(stage.iterdir())
        assert "changed=0" in run_runtime("--check").stdout
        assert not list(stage.iterdir())
        run_runtime()
        assert not (stage / "etc").exists()
        assert (stage / "opt/gway-box/scripts/gway-box.py").is_file()
        assert (stage / "opt/gway-box/scripts/recovery-opportunity.py").is_file()
        assert not (stage / "var").exists()
        assert "changed=0" in run_runtime().stdout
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
        run()
        installed_policy = stage / "etc/gway-box/recovery-policy.json"
        assert installed_policy.read_bytes() == raw
        assert stat.S_IMODE(installed_policy.stat().st_mode) == 0o600
        plan = json.loads(subprocess.check_output([sys.executable, "-B",
                          str(ROOT / "scripts/gway-box.py"), "backup", "timer-plan",
                          "--policy", str(path), "--scheduled-date", day,
                          "--estimated-seconds", "7200"]))
        for name, content in plan["units"].items():
            assert (stage / "etc/systemd/system" / name).read_text() == content
        # No enablement symlink or live timer action was taken.
        assert not (stage / "etc/systemd/system/timers.target.wants").exists()
        assert not (stage / "var").exists()
        assert "changed=0" in run().stdout
        assert "changed=0" in run("--check").stdout
        installed = stage / "opt/gway-box/scripts/gway-box.py"
        launch = subprocess.run([sys.executable, "-B", str(installed), "backup", "run",
                                 "--policy", str(installed_policy), "--scheduled-date", day,
                                 "--policy-sha256", plan["policy_sha256"], "--estimated-seconds", "7200"],
                                capture_output=True, text=True, check=False)
        assert launch.returncode == 3
        assert json.loads(launch.stdout)["reason"] == "outside-scheduled-date"
        disabled = tmp / "disabled"
        disabled.mkdir(mode=0o700)
        policy["enabled"] = False
        path.write_text(json.dumps(policy))
        assert run(variables={**variables, "box_timer_stage_root": str(disabled)}, check=False).returncode != 0
        assert not list(disabled.iterdir())
        path.write_bytes(raw)
        escaped = tmp / "escaped"
        escaped.mkdir(mode=0o700)
        (escaped / "etc").symlink_to(stage / "etc", target_is_directory=True)
        assert run(variables={**variables, "box_timer_stage_root": str(escaped)}, check=False).returncode != 0
        assert installed_policy.read_bytes() == raw
        print("Offline inactive timer packaging: exact unit/policy, check mode, idempotence and rejection passed")


if __name__ == "__main__":
    main()
