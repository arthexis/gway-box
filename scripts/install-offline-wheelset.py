"""Install a verified wheel-only component bundle into a new private staging venv.

Not a host installer or service activation. The caller supplies a trusted
manifest digest and an isolated native target. Failed targets are retained,
never repaired or silently reused.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import venv

spec = importlib.util.spec_from_file_location(
    "resolver", Path(__file__).with_name("resolve-offline-packages.py"))
resolver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resolver)
bundle = resolver.plan.bundle


def install_wheels(root, destination, digest, architecture):
    if os.geteuid() == 0 or {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise ValueError("non-root isolated target required")
    root, destination = Path(root), Path(destination)
    if root.is_symlink():
        raise ValueError("unsafe source")
    root = root.resolve(strict=True)
    st = destination.parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise ValueError("private target parent required")
    destination = destination.parent.resolve() / destination.name
    if root == destination or root in destination.parents or destination in root.parents:
        raise ValueError("source and destination must be separate")
    if os.path.lexists(destination):
        raise FileExistsError("existing target protected")
    proof = resolver.native_resolution(root, digest, "provision", architecture)
    if not proof["pip_native_verified"] or proof["deb_count"]:
        raise ValueError("wheel-only component bundle required")
    raw = bundle.read_regular(root, "manifest.json", bundle.MAX_MANIFEST)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("manifest changed")
    manifest = json.loads(raw, object_pairs_hook=bundle.unique_object)
    # The only installable artifacts are the verified local wheels. The
    # base image and declarative plan are never opened as executable inputs.
    wheels = [root / item["path"] for item in manifest["artifacts"]
              if item["role"] == "python-wheel"]
    if any(item["role"] in {"component","configuration","os-package"}
           for item in manifest["artifacts"]):
        raise ValueError("unsupported installable artifact")
    destination.mkdir(mode=0o700)
    # venv uses bundled ensurepip; acquisition is explicitly separate.
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "PIP_CONFIG_FILE": "/dev/null",
           "HOME": str(destination)}
    def run(args):
        subprocess.run(args, env=env, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       check=True, timeout=180)
    run([sys.executable, "-I", "-m", "venv", str(destination)])
    python = destination / "bin/python"
    run([str(python), "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
         "--no-cache-dir", "install", "--no-index", "--only-binary=:all:", *map(str,wheels)])
    run([str(python), "-I", "-m", "pip", "check"])
    bundle.verify(root, digest, "provision", architecture)
    return {"status": "wheel-staging-installed", "manifest_sha256": digest,
            "wheel_count": len(wheels), "native_architecture": architecture,
            "pip_check_passed": True, "service_activated": False,
            "production_install_authorized": False, "boot_tested": False}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bundle", type=Path)
    p.add_argument("destination", type=Path)
    p.add_argument("--manifest-sha256", required=True)
    p.add_argument("--architecture", choices=["arm64","amd64"], required=True)
    a = p.parse_args(argv)
    try:
        result = install_wheels(a.bundle,a.destination,a.manifest_sha256,a.architecture)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print(json.dumps({"status":"rejected","reason":"offline wheel staging failed"}))
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
