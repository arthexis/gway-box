"""Resolve verified local DEB/wheel payloads with native package managers.

Requires a network-isolated Linux environment and preinstalled reviewed tools.
No package installation, package download, or host package state is consulted.
An empty APT status is deliberately conservative; real base-image compatibility
and installation remain separate acceptance gates.
"""
import argparse
from email.parser import BytesParser
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit
import zipfile

spec = importlib.util.spec_from_file_location(
    "plan", Path(__file__).with_name("preflight-offline-plan.py"))
plan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(plan)

ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "PIP_CONFIG_FILE": "/dev/null"}


def invoke(args, env=None):
    return subprocess.run(args, env=env or ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          check=True, timeout=90, text=True).stdout


def native_resolution(root, digest, mode, architecture, node=None):
    if {name for _, name in socket.if_nameindex()} != {"lo"}:
        raise ValueError("isolated network namespace required")
    root = Path(root).resolve(strict=True)
    result = plan.preflight(root, digest, mode, architecture, node)
    native = invoke(["/usr/bin/dpkg", "--print-architecture"]).strip()
    if native != architecture:
        raise ValueError("native architecture must match bundle")
    raw = plan.bundle.read_regular(root, "manifest.json", plan.bundle.MAX_MANIFEST)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("manifest changed")
    manifest = json.loads(raw, object_pairs_hook=plan.bundle.unique_object)
    debs = [root / x["path"] for x in manifest["artifacts"] if x["role"] == "os-package"]
    wheels = [root / x["path"] for x in manifest["artifacts"] if x["role"] == "python-wheel"]
    if not debs and not wheels:
        raise ValueError("no native package payloads")
    with tempfile.TemporaryDirectory(prefix="gway-box-resolve-") as temp:
        temp = Path(temp)
        if debs:
            names = set()
            for path in debs:
                if path.suffix != ".deb":
                    raise ValueError("invalid DEB extension")
                name = invoke(["/usr/bin/dpkg-deb", "-f", str(path), "Package"]).strip()
                arch = invoke(["/usr/bin/dpkg-deb", "-f", str(path), "Architecture"]).strip()
                if not name or name in names or arch not in {architecture, "all"}:
                    raise ValueError("duplicate package or incompatible DEB architecture")
                names.add(name)
            for path in ("empty", "lists/partial", "archives/partial"):
                (temp / path).mkdir(parents=True)
            (temp / "status").touch()
            config = temp / "apt.conf"
            config.write_text(f'''
Dir::Etc::main "/dev/null";
Dir::Etc::parts "{temp}/empty";
Dir::Etc::sourcelist "/dev/null";
Dir::Etc::sourceparts "{temp}/empty";
Dir::Etc::preferences "/dev/null";
Dir::Etc::preferencesparts "{temp}/empty";
Dir::State::status "{temp}/status";
Dir::State::lists "{temp}/lists";
Dir::Cache::archives "{temp}/archives";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
APT::Architecture "{architecture}";
APT::Architectures {{ "{architecture}"; }};
APT::Install-Recommends "false";
APT::Install-Suggests "false";
''')
            invoke(["/usr/bin/apt-get", "--simulate", "--no-download", "--no-remove",
                    "install", *map(str, debs)], {**ENV, "APT_CONFIG": str(config)})
        if wheels:
            for path in wheels:
                if path.suffix != ".whl":
                    raise ValueError("invalid wheel extension")
                with zipfile.ZipFile(path) as archive:
                    metadata = [x for x in archive.infolist() if x.filename.endswith(".dist-info/METADATA")]
                    if len(metadata) != 1 or metadata[0].file_size > 1024 * 1024:
                        raise ValueError("invalid wheel metadata")
                    parsed = BytesParser().parsebytes(archive.read(metadata[0]))
                    # Reject direct references even when their marker would not
                    # apply. No remote URL or external local file may resolve.
                    if any("@" in value or "://" in value for value in parsed.get_all("Requires-Dist", [])):
                        raise ValueError("direct wheel dependency reference forbidden")
            report = temp / "pip-report.json"
            invoke([sys.executable, "-I", "-m", "pip", "--isolated",
                    "--disable-pip-version-check", "--no-cache-dir", "install",
                    "--dry-run", "--ignore-installed", "--no-index", "--only-binary=:all:",
                    "--report", str(report), *map(str, wheels)])
            records = json.loads(report.read_bytes())["install"]
            observed = set()
            for item in records:
                url = urlsplit(item["download_info"]["url"])
                if url.scheme != "file" or url.netloc or url.query or url.fragment:
                    raise ValueError("nonlocal resolver result")
                observed.add(Path(unquote(url.path)).resolve(strict=True))
            if observed != set(wheels) or len(records) != len(wheels):
                raise ValueError("resolver selected different payloads")
    # Independently recheck staged bytes after resolution. Callers must keep
    # the source immutable during the entire verification.
    plan.bundle.verify(root, digest, mode, architecture, node)
    return {**result, "status": "native-resolver-verified",
            "apt_empty_base_verified": bool(debs), "pip_native_verified": bool(wheels),
            "deb_count": len(debs), "wheel_count": len(wheels),
            "native_python": f"{sys.version_info.major}.{sys.version_info.minor}",
            "dependency_closure_verified": False, "install_authorized": False,
            "execution_performed": False, "boot_tested": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--mode", choices=["provision", "recover"], required=True)
    parser.add_argument("--architecture", choices=["arm64", "amd64"], required=True)
    parser.add_argument("--source-node")
    a = parser.parse_args(argv)
    try:
        result = native_resolution(a.directory, a.manifest_sha256, a.mode, a.architecture, a.source_node)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError, zipfile.BadZipFile):
        print(json.dumps({"status": "rejected", "reason": "native offline resolution failed"}))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
