"""Disposable dirty ext4 fixture: prove the audit mount never replays the journal."""
import hashlib
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location("audit",ROOT/"scripts/recovery-audit.py")
audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)

def run(*args):
    return subprocess.check_output(args,stderr=subprocess.STDOUT,text=True).strip()

def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def main():
    if os.geteuid()!=0 or os.stat("/proc/self/ns/mnt").st_ino==os.stat("/proc/1/ns/mnt").st_ino:
        raise RuntimeError("requires disposable private root mount namespace")
    with tempfile.TemporaryDirectory(prefix="box-audit-fixture-") as tmp:
        root=Path(tmp);image=root/"dirty.ext4";mountpoint=root/"mounted";mountpoint.mkdir()
        with image.open("wb") as f:f.truncate(32*1024*1024)
        run("mkfs.ext4","-q","-F",str(image))
        source=root/"source";source.write_text("recovery fixture\n")
        run("debugfs","-w","-R",f"write {source} /fixture",str(image))
        # Set the actual needs_recovery incompatibility bit on a disposable
        # image, rather than merely mocking a dirty mount response.
        run("debugfs","-w","-R","feature needs_recovery",str(image))
        assert not audit.ext4_clean(image),"fixture is not dirty"
        before=sha(image)
        loop=run("losetup","--find","--show","--read-only",str(image))
        try:
            fd=os.open(loop,os.O_RDONLY|os.O_CLOEXEC)
            try:
                audit._read_only_mount(fd,mountpoint,"ext4")
                try:
                    assert (mountpoint/"fixture").read_text()=="recovery fixture\n"
                    opts=audit.find_mount(mountpoint)["options"].split(",")
                    assert "ro" in opts and {"noload","norecovery"}&set(opts),opts
                    assert not audit.ext4_clean(loop),"journal replayed"
                finally:audit._unmount(mountpoint)
            finally:os.close(fd)
        finally:run("losetup","--detach",loop)
        assert sha(image)==before,"read-only audit modified the disposable image"
        print("Dirty ext4 journal was not replayed; complete image SHA-256 unchanged.")

if __name__=="__main__":main()
