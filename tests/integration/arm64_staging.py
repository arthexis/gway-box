"""Native ARM64 disposable package installation, never an appliance installer."""
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile
import zipfile

from native_resolution import deb, wheel


def run(*args, **kwargs):
    return subprocess.run(list(map(str, args)), check=True, timeout=90, **kwargs)


def main():
    assert os.geteuid() != 0
    assert platform.machine() == "aarch64"
    assert subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip() == "arm64"
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    # The native resolver exercises actual APT and pip metadata on ARM64.
    run(sys.executable, "-B", Path(__file__).with_name("native_resolution.py"))
    with tempfile.TemporaryDirectory(prefix="box-arm64-") as tmp:
        tmp = Path(tmp)
        # DEB data extraction only: do not run maintainer scripts or modify host dpkg state.
        package = tmp / "package"
        (package / "DEBIAN").mkdir(parents=True)
        (package / "usr/share/box-fixture").mkdir(parents=True)
        (package / "DEBIAN/control").write_text(
            "Package: box-arm64-fixture\nVersion: 1.0\nArchitecture: arm64\n"
            "Maintainer: Fixture <fixture@example.invalid>\nDescription: disposable fixture\n")
        (package / "usr/share/box-fixture/value").write_text("arm64")
        deb_path = tmp / "box-arm64-fixture.deb"
        run("dpkg-deb", "--build", package, deb_path)
        target = tmp / "rootfs"
        target.mkdir(mode=0o700)
        run("dpkg-deb", "--extract", deb_path, target)
        assert (target / "usr/share/box-fixture/value").read_text() == "arm64"

        # Actual isolated Python installation from explicitly constructed local wheels.
        dep = wheel(tmp, "boxfixturedep")
        app = wheel(tmp, "boxfixtureapp", "boxfixturedep==1.0")
        with zipfile.ZipFile(app, "a") as archive:
            archive.writestr("boxfixtureapp.py", "VALUE = 'offline-arm64'\n")
        env = tmp / "venv"
        run(sys.executable, "-m", "venv", env)
        python = env / "bin/python"
        args = [python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
                "--no-cache-dir", "install", "--no-index", "--only-binary=:all:", app, dep]
        run(*args)
        run(python, "-I", "-m", "pip", "check")
        result = subprocess.check_output([str(python), "-I", "-c",
            "import boxfixtureapp; print(boxfixtureapp.VALUE)"], text=True).strip()
        assert result == "offline-arm64"
        run(*args)
        run(python, "-I", "-m", "pip", "check")
        print("ARM64 native resolution, DEB extraction and local wheel install passed")


if __name__ == "__main__":
    main()
