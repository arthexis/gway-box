"""Read-only raw Raspberry Pi OS image layout check, no mount or media access.

A trusted digest is required. Only an ordinary file with the conventional
two-partition MBR layout (FAT boot and ext root) is supported. This verifies
structural markers, not bootability, actual OS identity or file contents.
Compressed images must first be independently authenticated and expanded
in private staging; this command never decompresses an untrusted stream.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

SECTOR = 512


def inspect_raw_image(path, expected_digest):
    if type(expected_digest) is not str or not re.fullmatch(r"[0-9a-f]{64}",expected_digest):
        raise ValueError("trusted raw image digest required")
    path = Path(path)
    if not path.is_absolute() or path.suffix != ".img":
        raise ValueError("absolute raw image file required")
    fd = os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size % SECTOR:
            raise ValueError("ordinary sector-aligned file required")
        if before.st_size < 4096:
            raise ValueError("truncated image")
        mbr = stream.read(SECTOR)
        if mbr[510:512] != b"\x55\xaa":
            raise ValueError("invalid MBR signature")
        entries = []
        for index in range(4):
            raw = mbr[446+index*16:462+index*16]
            if not any(raw):
                continue
            kind = raw[4]
            start,count = struct.unpack_from("<II",raw,8)
            if raw[0] not in (0,128) or start < 1 or count < 4 or (start+count)*SECTOR > before.st_size:
                raise ValueError("invalid partition bounds")
            entries.append((kind,start,count))
        if len(entries)!=2 or entries[0][0] not in (0x0b,0x0c,0x0e) or entries[1][0]!=0x83:
            raise ValueError("unsupported partition layout")
        _,boot_start,boot_size = entries[0]
        _,root_start,root_size = entries[1]
        if boot_start+boot_size > root_start:
            raise ValueError("overlapping partitions")
        stream.seek(boot_start*SECTOR)
        boot = stream.read(SECTOR)
        if boot[510:512]!=b"\x55\xaa" or struct.unpack_from("<H",boot,11)[0]!=SECTOR:
            raise ValueError("invalid FAT boot sector markers")
        if boot[54:57]!=b"FAT" and boot[82:85]!=b"FAT":
            raise ValueError("missing FAT marker")
        stream.seek(root_start*SECTOR+1024+56)
        if stream.read(2)!=b"\x53\xef":
            raise ValueError("missing ext filesystem superblock marker")
        stream.seek(0)
        digest = hashlib.sha256()
        for block in iter(lambda:stream.read(1024*1024),b""):
            digest.update(block)
        after = os.fstat(stream.fileno())
        named = path.lstat()
        if ((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                != (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                or (named.st_dev,named.st_ino)!=(before.st_dev,before.st_ino)):
            raise ValueError("image changed during verification")
        if digest.hexdigest()!=expected_digest:
            raise ValueError("image digest mismatch")
    return {"status":"raw-image-layout-markers-verified","sha256":expected_digest,
            "bytes":before.st_size,"partition_count":2,"layout":"mbr-fat-ext",
            "image_contents_verified":False,"os_identity_verified":False,
            "boot_tested":False,"install_authorized":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("image",type=Path)
    p.add_argument("--sha256",required=True)
    a=p.parse_args(argv)
    try:
        result=inspect_raw_image(a.image,a.sha256)
    except (OSError,ValueError,struct.error):
        print(json.dumps({"status":"rejected","reason":"raw image layout or digest invalid"}))
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__":
    sys.exit(main())
