"""Build the versioned Box SQLite package from a verified upstream source archive."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

VERSION = "3.55.0"
AMALGAMATION = "sqlite-amalgamation-3550000"
ARCHIVE_SHA3 = "d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214"
SOURCE_SHA3 = "0ec0baba5c3f7d2a1b50193495f90d4336bf218d7d10ee29af0c7dedf16d3156"
PACKAGE = "gway-box-sqlite-3-55-0"
PREFIX = Path("/opt/gway-box-sqlite") / VERSION
LOADERS = {
    "amd64": "/lib64/ld-linux-x86-64.so.2",
    "arm64": "/lib/ld-linux-aarch64.so.1",
}
SOURCE_DATE_EPOCH = "1796653119"


def build(archive, output):
    architecture = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
    if architecture not in LOADERS:
        raise ValueError("unsupported Box SQLite architecture")
    if hashlib.sha3_256(archive.read_bytes()).hexdigest() != ARCHIVE_SHA3:
        raise ValueError("upstream archive digest mismatch")
    with zipfile.ZipFile(archive) as source_archive:
        source_bytes = source_archive.read(AMALGAMATION + "/sqlite3.c")
    if hashlib.sha3_256(source_bytes).hexdigest() != SOURCE_SHA3:
        raise ValueError("amalgamation digest mismatch")

    output.mkdir(parents=True, exist_ok=True)
    artifact = output / f"{PACKAGE}_{VERSION}-1_{architecture}.deb"
    if artifact.exists():
        raise FileExistsError(artifact)
    with tempfile.TemporaryDirectory(prefix="box-sqlite-package-") as scratch:
        work = Path(scratch)
        staging = work / "package"
        runtime = staging / PREFIX.relative_to("/")
        for name in ("lib", "bin"):
            (runtime / name).mkdir(parents=True)
        control = staging / "DEBIAN"
        control.mkdir()
        for directory in (staging, *(p for p in staging.rglob("*") if p.is_dir())):
            directory.chmod(0o755)

        (work / "sqlite3.c").write_bytes(source_bytes)
        library = runtime / "lib/libsqlite3.so.0"
        subprocess.run([
            "gcc", "-O2", "-fPIC", "-shared", "-Wl,-soname,libsqlite3.so.0",
            "-Wl,-z,relro,-z,now", "-DSQLITE_TRUSTED_SCHEMA=0", "-DSQLITE_ENABLE_FTS5",
            "-DSQLITE_ENABLE_RTREE", "-DSQLITE_ENABLE_COLUMN_METADATA",
            "-DSQLITE_ENABLE_DBSTAT_VTAB", "-DSQLITE_ENABLE_MATH_FUNCTIONS",
            "sqlite3.c", "-o", str(library), "-lm", "-ldl", "-pthread",
        ], cwd=work, check=True)
        library.chmod(0o644)
        launcher = runtime / "bin/python"
        launcher.write_text(
            '#!/bin/sh\n'
            'unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT\n'
            f'exec {LOADERS[architecture]} --library-path {PREFIX}/lib /usr/bin/python3 -IB "$@"\n',
            encoding="ascii",
        )
        launcher.chmod(0o755)
        (control / "control").write_text(
            f"Package: {PACKAGE}\nVersion: {VERSION}-1\nArchitecture: {architecture}\n"
            "Maintainer: GWay Box maintainers\nDepends: libc6 (>= 2.36), python3 (>= 3.11)\n"
            "Section: utils\nPriority: optional\n"
            "Description: Private SQLite runtime for GWay Box\n",
            encoding="ascii",
        )
        (control / "control").chmod(0o644)
        subprocess.run(
            ["dpkg-deb", "--root-owner-group", "--build", str(staging), str(artifact)],
            env={**os.environ, "SOURCE_DATE_EPOCH": SOURCE_DATE_EPOCH}, check=True,
        )
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    artifact.with_suffix(".deb.sha256").write_text(f"{digest}  {artifact.name}\n", encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.archive, args.output)


if __name__ == "__main__":
    main()
