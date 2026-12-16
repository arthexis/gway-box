"""Public owner installer contracts, disposable native ARM64, no service activation."""
import importlib.util
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile

PINS = {"gway-ap-kiosk":"17b3ac1e06789b1b299cc6634ad56941e3c611fb",
        "gway-lcd-sound":"18c0428b22e7e2fdcc6f949044b2cba8d73161d4"}


def run(args, *, env=None, capture=False):
    return subprocess.run(list(map(str,args)),env=env,check=True,timeout=120,
                          text=True,capture_output=capture)


def main(acquisition):
    assert os.geteuid() != 0
    assert platform.machine() == "aarch64"
    assert {name for _, name in socket.if_nameindex()} == {"lo"}
    for name, pin in PINS.items():
        repo = acquisition/name
        assert run(["git","-C",repo,"rev-parse","HEAD"],capture=True).stdout.strip() == pin
        assert not run(["git","-C",repo,"status","--porcelain","--untracked-files=all"],capture=True).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="box-owner-arm64-") as tmp:
        tmp = Path(tmp)
        # Owner API stages exact Git blobs into an isolated root. Never call
        # the activation API or the default /opt CLI entrypoint.
        repo = acquisition/"gway-ap-kiosk"
        spec = importlib.util.spec_from_file_location("kiosk_release",repo/"scripts/kiosk_release.py")
        kiosk = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(kiosk)
        revision = PINS["gway-ap-kiosk"]
        data = kiosk.payload(repo,revision)
        root = tmp/"kiosk"
        with kiosk.locked(root):
            target = kiosk.stage(root,revision,data)
            expected = kiosk.manifest(revision,data)
            assert kiosk.verify(target,expected) == expected
            inode = target.stat().st_ino
            assert kiosk.stage(root,revision,data).stat().st_ino == inode
            assert kiosk.pointer(root,"current") is None and kiosk.pending(root) is None
        print("Real AP Kiosk exact-Git staging and no-activation repeat passed")

        # Owner LCD installation writes only this disposable HOME. A tripwire
        # permits the harmless user daemon-reload request without talking to
        # any manager; every other systemctl invocation is a test failure.
        home = tmp/"home"
        home.mkdir(mode=0o700)
        shim = tmp/"shim"
        shim.mkdir(mode=0o700)
        log = tmp/"service-requests"
        systemctl = shim/"systemctl"
        systemctl.write_text('#!/bin/sh\nif [ "$*" = "--user daemon-reload" ]; then exit 0; fi\nprintf "%s\\n" "$*" >> "$BOX_SERVICE_TRIPWIRE"\nexit 91\n')
        systemctl.chmod(0o700)
        env = {"HOME":str(home),"PATH":str(shim)+":"+str(Path(sys.executable).parent)+":/usr/bin:/bin",
               "LC_ALL":"C","PYTHONDONTWRITEBYTECODE":"1","BOX_SERVICE_TRIPWIRE":str(log),
               "XDG_CONFIG_HOME":str(home/".config"),"XDG_STATE_HOME":str(home/".local/state"),
               "XDG_DATA_HOME":str(home/".local/share")}
        repo = acquisition/"gway-lcd-sound"
        script = repo/"scripts/deploy/install.sh"
        run(["bash",script,"install","--no-restart"],env=env)
        current = home/".local/share/gway-lcd-sound/current"
        assert current.is_symlink() and current.resolve().name == PINS["gway-lcd-sound"][:12]
        original = current.resolve().stat().st_ino
        run(["bash",script,"install","--no-restart"],env=env)
        run(["bash",script,"verify","--no-restart"],env=env)
        assert current.resolve().stat().st_ino == original
        assert not log.exists(), "unexpected service activation attempt"
        print("Real LCD Sound owner installation, repeat and verification passed without service activation")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
