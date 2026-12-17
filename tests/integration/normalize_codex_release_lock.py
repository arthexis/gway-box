"""Reconcile only the pinned upstream release's local lock version metadata."""
import copy
from pathlib import Path
import re
import subprocess
import sys
import tomllib

REVISION = "58a34cdec07973026e933ce8ee6d436df11d22b9"
RELEASE = "0.177.3"
LOCAL_COUNT = 180


def normalize(raw, manifest):
    if tomllib.loads(manifest)["workspace"]["package"]["version"] != RELEASE:
        raise ValueError("unexpected workspace release")
    before = tomllib.loads(raw)
    expected = copy.deepcopy(before)
    packages = expected["package"]
    local = [p for p in packages if "source" not in p]
    if (len(local) != LOCAL_COUNT or any(p["version"] != "0.0.0" or "checksum" in p for p in local)
            or len({p["name"] for p in local}) != LOCAL_COUNT):
        raise ValueError("unexpected upstream local lock inventory")
    for p in packages:
        if any(" 0.0.0" in dep for dep in p.get("dependencies", [])):
            raise ValueError("explicit old dependency version requires review")
    for p in local:
        p["version"] = RELEASE
    parts = raw.split("[[package]]")
    changed = 0
    for i in range(1, len(parts)):
        section = parts[i]
        if "source" not in tomllib.loads("[[package]]" + section)["package"][0]:
            updated, count = re.subn(r'^version = "0[.]0[.]0"$',
                                     'version = "' + RELEASE + '"', section, flags=re.M)
            if count != 1:
                raise ValueError("unexpected local lock representation")
            parts[i] = updated
            changed += count
    result = "[[package]]".join(parts)
    if changed != LOCAL_COUNT or tomllib.loads(result) != expected:
        raise ValueError("lock normalization changed more than local versions")
    return result


def main():
    root = Path(sys.argv[1]).resolve(strict=True)
    def git(*args):
        return subprocess.check_output(["git", "-C", str(root), *args])
    if git("rev-parse", "HEAD").decode().strip() != REVISION:
        raise ValueError("unexpected Codex revision")
    lock = root / "Cargo.lock"
    manifest = root / "Cargo.toml"
    original = lock.read_bytes()
    original_manifest = manifest.read_bytes()
    if (original != git("show", REVISION + ":codex-rs/Cargo.lock")
            or original_manifest != git("show", REVISION + ":codex-rs/Cargo.toml")):
        raise ValueError("dirty pinned upstream inputs")
    fixed = normalize(original.decode(), original_manifest.decode())
    lock.write_bytes(fixed.encode())
    print("Reconciled exactly 180 local release versions; external lock entries unchanged")


if __name__ == "__main__":
    main()
