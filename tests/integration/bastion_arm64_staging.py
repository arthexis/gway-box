"""Bastion owner staging contract, with no authentication or service operations."""
import hashlib
import json
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
import tempfile

PIN = "9041238292a5ab5059f598ef077faf3745f256d6"


def main(repo):
    assert os.geteuid() != 0 and platform.machine() == "aarch64"
    assert {name for _,name in socket.if_nameindex()} == {"lo"}
    assert subprocess.check_output(["git","-C",str(repo),"rev-parse","HEAD"],text=True).strip() == PIN
    with tempfile.TemporaryDirectory(prefix="box-bastion-") as tmp:
        tmp = Path(tmp)
        home = tmp/"home"
        home.mkdir(mode=0o700)
        target = tmp/"staging"
        env = {"HOME":str(home),"PATH":str(Path(sys.executable).parent)+":/usr/bin:/bin",
               "LC_ALL":"C.UTF-8","LANG":"C.UTF-8","BASTION_INSTALL_ROOT":str(target),
               "ANSIBLE_NOCOLOR":"1","ANSIBLE_LOCAL_TEMP":str(tmp/"ansible-local")}
        # The pinned owner entrypoint only stages Git archive files into
        # BASTION_INSTALL_ROOT; non-default root means no privilege escalation.
        def stage():
            subprocess.run(["bash",str(repo/"deploy.sh")],env=env,check=True,timeout=120)
        def hashes():
            return {str(p.relative_to(target)):hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in target.rglob("*") if p.is_file()}
        stage()
        initial = hashes()
        assert initial
        release = target/"releases"/PIN
        assert (release/"REVISION").read_text().strip() == PIN
        for name in ("bin/usb-ssh","bin/install-arthexis-git-hook","bin/check-production-routes",
                     "scripts/gway/arthexis-pre-push"):
            staged = release/name
            assert staged.read_bytes() == subprocess.check_output(["git","-C",str(repo),"show",PIN+":"+name])
            assert os.access(staged,os.X_OK)
        stage()
        assert hashes() == initial
        for path in ("current","active","deployment/activated.json"):
            assert not os.path.lexists(target/path)
        status = subprocess.check_output([sys.executable,"-B",str(repo/"deployment_status.py")],
                                         env=env,text=True,timeout=20)
        result = json.loads(status)
        assert result["state"] == "staged" and result["runtime"] == "not_applicable"
        assert result["staged_revision"] == PIN and result["activated_revision"] is None
        print("Real Bastion owner staging, repeated digest verification and staged-only evidence passed")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
