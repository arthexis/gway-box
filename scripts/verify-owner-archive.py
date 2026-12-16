"""Verify Box's deterministic owner USTAR contract without extracting anything.

The independently trusted digest binds bytes, not owner identity or Git
provenance. The owner archive is an ordinary file, never a device or stream.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import stat
import sys
import tarfile

spec=importlib.util.spec_from_file_location("builder",Path(__file__).with_name("build-owner-archive.py"))
builder=importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
require=builder.require
BLOCK=512
RECORD=10240
MAX_CONTRACT=65536
MAX_ARCHIVE=builder.MAX_TOTAL+MAX_CONTRACT+256*1024+RECORD*2


def verify_archive(path,expected_digest,expected_owner):
    path=Path(path)
    require(path.is_absolute() and type(expected_digest) is str
            and re.fullmatch(r"[0-9a-f]{64}",expected_digest)
            and type(expected_owner) is str
            and re.fullmatch(r"arthexis/[a-z][a-z0-9-]{1,63}",expected_owner),
            "invalid owner archive pins")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        before=os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_nlink==1
                and 0<before.st_size<=MAX_ARCHIVE and before.st_size%RECORD==0,
                "ordinary bounded owner archive required")
        digest=hashlib.sha256()
        offset=0
        def read(n):
            nonlocal offset
            data=stream.read(n)
            require(len(data)==n,"truncated owner archive")
            digest.update(data)
            offset+=n
            return data
        paths=[]
        total=0
        contract=None
        while True:
            header=read(BLOCK)
            if header==bytes(BLOCK):
                require(contract is not None,"missing owner contract")
                # Python's USTAR writer appends two zero blocks, then pads
                # to its 10 KiB record boundary. Reject even extra zero records.
                require(read(BLOCK)==bytes(BLOCK),"invalid tar terminator")
                pad=(-offset)%RECORD
                require(read(pad)==bytes(pad) and offset==before.st_size,
                        "unexpected archive tail")
                break
            require(contract is None and len(paths)<=256,"unexpected archive member")
            try:
                item=tarfile.TarInfo.frombuf(header,"ascii","strict")
            except (tarfile.HeaderError,UnicodeError,ValueError):
                raise ValueError("invalid USTAR member") from None
            require(builder.path_ok(item.name) and item.type==tarfile.REGTYPE
                    and item.mode in (0o644,0o755)
                    and 0<=item.size<=builder.MAX_FILE,
                    "invalid regular archive member")
            canonical=tarfile.TarInfo(item.name)
            canonical.mode=item.mode
            canonical.size=item.size
            require(header==canonical.tobuf(format=tarfile.USTAR_FORMAT),
                    "noncanonical owner archive header")
            if item.name=="offline-artifact.json":
                require(item.mode==0o644 and 0<item.size<=MAX_CONTRACT,"invalid owner contract member")
                raw=read(item.size)
                contract=json.loads(raw,object_pairs_hook=builder.unique)
                require(type(contract) is dict and set(contract)=={"schema_version","owner","paths"}
                        and type(contract["schema_version"]) is int and contract["schema_version"]==1
                        and contract["owner"]==expected_owner
                        and type(contract["paths"]) is list and 0<len(contract["paths"])<=256
                        and all(builder.path_ok(x) for x in contract["paths"])
                        and len(set(contract["paths"]))==len(contract["paths"])
                        and sorted(contract["paths"])==paths,
                        "archive members do not match owner allowlist")
            else:
                require(len(paths)<256 and (not paths or paths[-1]<item.name),"unordered or duplicate member")
                paths.append(item.name)
                total+=item.size
                require(total<=builder.MAX_TOTAL,"archive payload bound exceeded")
                remaining=item.size
                while remaining:
                    n=min(remaining,1024*1024)
                    read(n)
                    remaining-=n
            padding=(-item.size)%BLOCK
            require(read(padding)==bytes(padding),"nonzero archive padding")
        after=os.fstat(stream.fileno())
        named=path.lstat()
        require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)
                ==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                and (named.st_dev,named.st_ino)==(before.st_dev,before.st_ino),
                "archive identity changed")
        require(digest.hexdigest()==expected_digest,"archive digest mismatch")
    return {"status":"owner-archive-layout-verified","repository":expected_owner,
            "sha256":expected_digest,"size":before.st_size,"files":len(paths)+1,
            "archive_layout_verified":True,"source_provenance_verified":False,
            "owner_signature_verified":False,"payload_extracted":False,
            "install_authorized":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive",type=Path)
    p.add_argument("--sha256",required=True)
    p.add_argument("--owner",required=True)
    a=p.parse_args(argv)
    try:
        proof=verify_archive(a.archive,a.sha256,a.owner)
    except (OSError,ValueError,TypeError,KeyError,RecursionError,tarfile.TarError):
        print(json.dumps({"status":"rejected","reason":"owner archive preflight failed"}))
        return 2
    print(json.dumps(proof,sort_keys=True))
    return 0


if __name__=="__main__":
    sys.exit(main())
