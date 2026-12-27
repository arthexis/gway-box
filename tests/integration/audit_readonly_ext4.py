"""Disposable dirty ext4 fixture: prove the audit mount never replays the journal."""
from contextlib import contextmanager
from unittest.mock import patch
import json
import sqlite3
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

def component(file):
    spec = importlib.util.spec_from_file_location("fixture", ROOT/file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def review_fixture(directory):
    """Use one real kernel-RO ext4 loop for both synthetic tree views.

    Only the two-partition topology is substituted. Measure from before
    mount setup through cancellation, retry, unmount and loop detachment.
    """
    writer = component("scripts/recovery-card-writer.py")
    owner = component("owners/components/media.py")
    source = directory/"payload"
    root = source/"root"
    firmware = source/"firmware"
    metadata = root/"var/lib/gway-box/recovery"
    metadata.mkdir(parents=True)
    firmware.mkdir()
    (firmware/"config.txt").write_text("arm_64bit=1")
    identity = dict(root_uuid="abc",boot_uuid="def",root_partuuid="123",
                    boot_partuuid="456",machine_sha256="1"*64)
    request = "e"*32
    marker = metadata/"provenance.json"
    marker.write_text(json.dumps(dict(generation=request,candidate_identity=identity)))
    status = directory/("attempt-"+request)/"copy-status.json"
    status.parent.mkdir(mode=0o700)
    status.write_text(json.dumps(dict(schema_version=2,status="copy-completed-pending-boot",
        copy_complete=True,flushed=True,unmounted=True,boot_reference_verified=True,
        candidate_identity=identity,marker_sha256=sha(marker),request_id=request)))
    image = directory/"clean.ext4"
    with image.open("wb") as f:
        f.truncate(64*1024*1024)
    db = sqlite3.connect(root/"state.db")
    try:
        db.execute("pragma journal_mode=wal")
        db.execute("create table payload(n)")
        db.commit()
        assert (root/"state.db-wal").stat().st_size > 0
        run("mkfs.ext4","-q","-F","-d",str(source),str(image))
    finally:
        db.close()
    before = sha(image),sha(status)
    loop = run("losetup","--find","--show","--read-only",str(image))
    point = directory/"ro-view"
    point.mkdir()
    def counters():
        fields = (Path("/sys/class/block")/Path(loop).name/"stat").read_text().split()
        return tuple(int(fields[n]) for n in (4,6,11,13) if n < len(fields))
    try:
        initial = counters()
        @contextmanager
        def mounted(device, expected):
            assert device==Path(loop) and identity==expected
            fd = os.open(loop,os.O_RDONLY|os.O_CLOEXEC)
            try:
                owner._require_clean(fd,"ext4")
                audit._read_only_mount(fd,point,"ext4")
                try:
                    assert (point/"root/state.db-wal").is_file()
                    assert not (point/"root/state.db-journal").exists()
                    yield audit.Tree(point/"root",point/"firmware"),audit.ext4_clean(loop)
                finally:
                    audit._unmount(point)
            finally:
                os.close(fd)
        with patch.object(writer,"load",return_value=audit), patch.object(audit,"mounted_candidate",mounted):
            checks = []
            def cancel():
                checks.append(1)
                return len(checks)>=3
            try:
                writer.compare_copy(Path(loop),None,None,status,cancel)
            except KeyboardInterrupt:
                pass
            else:
                raise AssertionError("review was not cancelled")
            assert counters()==initial and not os.path.ismount(point)
            result=writer.compare_copy(Path(loop),None,None,status,lambda:False)
            assert result["status"]=="readable-without-reference"
            assert counters()==initial and not os.path.ismount(point)
    finally:
        run("losetup","--detach",loop)
    assert before==(sha(image),sha(status))
    print("Review cancellation and retry: zero loop writes/discards, unchanged WAL image and copy status.")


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
                try:
                    component("owners/components/media.py")._require_clean(fd,"ext4")
                except ValueError:
                    pass
                else:
                    raise AssertionError("dirty volume accepted as closed")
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
        review_fixture(root)
        print("Dirty ext4 journal was not replayed; complete image SHA-256 unchanged.")

if __name__=="__main__":main()
