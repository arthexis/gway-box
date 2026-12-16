"""Expand an independently authenticated XZ image into private staging.

No block devices, mounts, boot, or private component extraction. Both the
compressed and raw hashes and exact raw size must come from trusted inputs.
"""
import argparse
import hashlib
import importlib.util
import json
import lzma
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

spec=importlib.util.spec_from_file_location("layout",Path(__file__).with_name("verify-raw-image-layout.py"))
layout=importlib.util.module_from_spec(spec)
spec.loader.exec_module(layout)
HEX=re.compile(r"[0-9a-f]{64}")


def expand(source,destination,compressed_digest,raw_digest,raw_size):
    source,destination=Path(source),Path(destination)
    if (not source.is_absolute() or not destination.is_absolute()
            or not source.name.endswith(".img.xz") or destination.suffix!=".img"
            or not all(type(x) is str and HEX.fullmatch(x) for x in (compressed_digest,raw_digest))
            or type(raw_size) is not int or not 4096<=raw_size<=128*1024**3 or raw_size%512):
        raise ValueError("invalid image pins")
    parent=destination.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid() or parent.st_mode&0o077:
        raise ValueError("private destination parent required")
    if os.path.lexists(destination):
        raise FileExistsError("destination protected")
    if raw_size>os.statvfs(destination.parent).f_bavail*os.statvfs(destination.parent).f_frsize:
        raise ValueError("insufficient staging capacity")
    fd=os.open(source,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<before.st_size<=128*1024**3:
            raise ValueError("ordinary compressed image required")
        digest=hashlib.sha256()
        for block in iter(lambda:stream.read(1024*1024),b""):
            digest.update(block)
        if digest.hexdigest()!=compressed_digest:
            raise ValueError("compressed digest mismatch")
        stream.seek(0)
        with tempfile.TemporaryDirectory(dir=destination.parent,prefix=".image-expand-") as temp:
            stage=Path(temp)/"expanded.img"
            outfd=os.open(stage,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            raw_hash=hashlib.sha256()
            count=0
            decoder=lzma.LZMADecompressor(format=lzma.FORMAT_XZ,memlimit=128*1024**2)
            with os.fdopen(outfd,"wb") as out:
                while not decoder.eof:
                    block=stream.read(1024*1024) if decoder.needs_input else b""
                    if decoder.needs_input and not block:
                        raise ValueError("truncated xz stream")
                    data=decoder.decompress(block,max_length=min(1024*1024,raw_size-count+1))
                    count+=len(data)
                    if count>raw_size:
                        raise ValueError("raw size exceeded")
                    raw_hash.update(data)
                    out.write(data)
                # Support one XZ stream only; reject concatenation/trailing bytes.
                if decoder.unused_data or stream.read(1):
                    raise ValueError("unexpected trailing compressed data")
                out.flush()
                os.fsync(out.fileno())
            if count!=raw_size or raw_hash.hexdigest()!=raw_digest:
                raise ValueError("raw image pin mismatch")
            after=os.fstat(stream.fileno())
            named=source.lstat()
            if ((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                    !=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                    or (named.st_dev,named.st_ino)!=(before.st_dev,before.st_ino)):
                raise ValueError("compressed source changed")
            proof=layout.inspect_raw_image(stage,raw_digest)
            os.link(stage,destination,follow_symlinks=False)
            stage.unlink()
            dirfd=os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:
                os.fsync(dirfd)
            finally:
                os.close(dirfd)
    return {**proof,"status":"authenticated-image-expanded","compressed_sha256":compressed_digest,
            "image_contents_verified":False,"install_authorized":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("source",type=Path)
    p.add_argument("destination",type=Path)
    p.add_argument("--compressed-sha256",required=True)
    p.add_argument("--raw-sha256",required=True)
    p.add_argument("--raw-size",required=True,type=int)
    a=p.parse_args(argv)
    try:
        result=expand(a.source,a.destination,a.compressed_sha256,a.raw_sha256,a.raw_size)
    except (OSError,ValueError,lzma.LZMAError,EOFError):
        print(json.dumps({"status":"rejected","reason":"authenticated image expansion failed"}))
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__":
    sys.exit(main())
