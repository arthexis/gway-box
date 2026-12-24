"""Exact, bounded CI-only key for the native Codex Cargo target cache."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

FLAGS = {"target": "x86_64-unknown-linux-gnu", "profile": "test",
         "debug": "0", "incremental": "0", "network": "offline",
         "command": "cargo test --locked --offline -p codex-thread-store --test box_native_history"}
ENV_KEYS = ("RUNNER_OS", "RUNNER_ARCH", "ImageOS", "ImageVersion")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def make_key(revision, lock, test, tools, environment):
    if (len(revision) != 40 or any(c not in "0123456789abcdef" for c in revision)
            or not lock or not test or not tools
            or any(not environment.get(k) for k in ENV_KEYS)):
        return ""
    payload = {"revision": revision, "lock_sha256": digest(lock),
               "native_test_sha256": digest(test), "tools": tools,
               "environment": {k: environment[k] for k in ENV_KEYS}, "flags": FLAGS}
    return "box-codex-target-v1-" + digest(json.dumps(payload, sort_keys=True).encode())


def main():
    cwd = Path.cwd()
    revision = os.environ.get("BOX_TIMING_SOURCE_REVISION", "")
    # Missing version/image identity safely disables caching; tests still run.
    try:
        tools = {tool: subprocess.check_output(argv, text=True, timeout=30)
                 for tool, argv in (("rustc", ["rustc", "-Vv"]), ("cargo", ["cargo", "-V"]),
                                    ("cc", ["cc", "--version"]), ("ld", ["ld", "--version"]))}
        key = make_key(revision, (cwd/"Cargo.lock").read_bytes(),
                       (cwd/"thread-store/tests/box_native_history.rs").read_bytes(),
                       tools, os.environ)
    except (OSError, subprocess.SubprocessError, ValueError):
        key = ""
    print("key=" + key)


if __name__ == "__main__":
    main()
