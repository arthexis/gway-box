"""Build and test candidate wheels for public control components on Bookworm.
No device access, service installation, private repositories, or recovery admission.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys

NAMES = {"ocpp-csms", "ocpp-reports", "gway-rfid"}


def canon(value):
    return re.sub(r"[-_.]+", "-", value).lower()


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load_lock(path):
    lock = json.loads(path.read_text())
    if (set(lock) != {"schema_version", "python", "architecture", "components"}
            or lock["schema_version"] != 1 or lock["python"] != "3.11"
            or lock["architecture"] != "arm64" or set(lock["components"]) != NAMES):
        raise ValueError("unknown lock")
    for name, entry in lock["components"].items():
        if set(entry) != {"revision", "version", "requirements"}:
            raise ValueError("bad component fields")
        if not re.fullmatch(r"[0-9a-f]{40}", entry["revision"]):
            raise ValueError("source revision required")
        expected(entry, name)
    return lock


def expected(entry, name):
    result = {canon(name): entry["version"]}
    if not re.fullmatch(r"[0-9A-Za-z.+!-]+", entry["version"]):
        raise ValueError("invalid version")
    for row in entry["requirements"]:
        match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([0-9A-Za-z.+!-]+)", row)
        if not match or canon(match[1]) in result or canon(match[1]) in {"pip", "setuptools"}:
            raise ValueError("exact unique application requirement required")
        result[canon(match[1])] = match[2]
    return result


def cmd(args, **kwargs):
    subprocess.run([str(a) for a in args], check=True, timeout=240, **kwargs)


def native():
    if (platform.machine() != "aarch64" or sys.version_info[:2] != (3, 11)
            or os.geteuid() == 0
            or "VERSION_CODENAME=bookworm" not in Path("/etc/os-release").read_text().splitlines()):
        raise ValueError("native unprivileged Bookworm ARM64/Python 3.11 required")


def wheel_hashes(dirpath):
    files = list(dirpath.iterdir())
    if not files or any(not p.is_file() or p.is_symlink() or p.suffix != ".whl" for p in files):
        raise ValueError("unexpected wheelset entry")
    return {p.name: sha(p) for p in sorted(files)}


def acquire(lock_path, sources, output):
    native()
    lock = load_lock(lock_path)
    manifest = {"schema_version": 1, "lock_sha256": sha(lock_path),
                "python": platform.python_version(), "architecture": "arm64",
                "components": {}, "owner_authenticated": False}
    for name, entry in sorted(lock["components"].items()):
        # Host acquisition writes an independently verified archive from exact Git objects.
        source = sources / name
        archive = sources / (name + ".tar")
        receipt = json.loads((sources / (name + ".source.json")).read_text())
        if receipt != {"revision": entry["revision"], "archive_sha256": sha(archive)}:
            raise ValueError("source archive pin differs")
        wheel_dir = output / name
        wheel_dir.mkdir(mode=0o700)
        env = dict(os.environ, PIP_CONFIG_FILE="/dev/null", PIP_DISABLE_PIP_VERSION_CHECK="1")
        base = [sys.executable, "-m", "pip", "--isolated", "wheel", "--no-cache-dir",
                "--no-deps", "--wheel-dir", wheel_dir]
        cmd([*base, source], env=env)
        # Permit source builds only for named native hardware packages.
        native_names = {"rpi-gpio", "mfrc522", "gpiod", "spidev"}
        hardware = [r for r in entry["requirements"] if canon(r.split("==", 1)[0]) in native_names]
        binary = [r for r in entry["requirements"] if r not in hardware]
        if binary:
            cmd([*base, "--only-binary=:all:", *binary], env=env)
        if hardware:
            cmd([*base, "--prefer-binary", *hardware], env=env)
        manifest["components"][name] = {"revision": entry["revision"],
            "archive_sha256": sha(archive), "wheels": wheel_hashes(wheel_dir)}
    (output / "wheelsets.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n")


def verify(lock_path, output, staging):
    native()
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise ValueError("network isolation required for wheel installation")
    lock = load_lock(lock_path)
    manifest = json.loads((output / "wheelsets.json").read_text())
    if (manifest["lock_sha256"] != sha(lock_path) or set(manifest["components"]) != NAMES
            or manifest["architecture"] != "arm64" or manifest["owner_authenticated"] is not False):
        raise ValueError("manifest differs")
    checked = {}
    for name, entry in sorted(lock["components"].items()):
        row = manifest["components"][name]
        wheel_dir = output / name
        if row["revision"] != entry["revision"] or row["wheels"] != wheel_hashes(wheel_dir):
            raise ValueError("wheelset changed")
        venv = staging / name
        if venv.exists():
            raise ValueError("staging must be new")
        cmd([sys.executable, "-m", "venv", venv])
        py = venv / "bin/python"
        cmd([py, "-m", "pip", "--isolated", "install", "--no-index", "--no-deps",
             "--only-binary=:all:", *sorted(wheel_dir.glob("*.whl"))])
        cmd([py, "-m", "pip", "check"])
        observed = json.loads(subprocess.check_output([py, "-I", "-c",
            "import importlib.metadata as m,json; print(json.dumps([(x.metadata['Name'],x.version) for x in m.distributions()]))"], text=True, timeout=20))
        values = {}
        for k, v in observed:
            k = canon(k)
            if k in {"pip", "setuptools"}:
                continue
            if k in values:
                raise ValueError("duplicate distribution")
            values[k] = v
        if values != expected(entry, name):
            raise ValueError("installed application dependency versions differ")
        # Only metadata/help in disposable namespace, never a real daemon.
        cmd([venv / "bin" / name, "--help"], stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        if row["wheels"] != wheel_hashes(wheel_dir):
            raise ValueError("wheelset changed")
        checked[name] = {"application_distributions": len(values), "pip_check": True,
                         "entrypoint_help": True}
    (output / "offline-acceptance.json").write_text(json.dumps({"wheelsets_sha256": sha(output / "wheelsets.json"),
        "components": checked, "network_isolated": True, "service_activated": False,
        "physical_boot_tested": False, "owner_authenticated": False}, sort_keys=True, indent=2) + "\n")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("phase", choices=("acquire", "verify"))
    p.add_argument("--lock", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--sources", type=Path)
    p.add_argument("--staging", type=Path)
    a = p.parse_args()
    if a.phase == "acquire":
        acquire(a.lock, a.sources, a.output)
    else:
        verify(a.lock, a.output, a.staging)


if __name__ == "__main__":
    main()
