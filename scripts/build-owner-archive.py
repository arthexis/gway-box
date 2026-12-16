"""Build a deterministic opaque owner archive from reviewed committed files.

Never package a working directory, generated state, untracked files, symlinks,
submodules or Git configuration. The owner reviews the explicit path list.
No install, network, signing or artifact upload.
"""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tarfile
import tempfile

SHA=re.compile(r"[0-9a-f]{40}")
PATH=re.compile(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*")
MAX_FILE=16*1024**2
MAX_TOTAL=128*1024**2


def require(ok,reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    result={}
    for k,v in pairs:
        require(k not in result,"duplicate JSON key")
        result[k]=v
    return result


def git(repo,*args):
    # Ignore external config and disable lazy object retrieval.
    env={"PATH":"/usr/bin:/bin","LC_ALL":"C","GIT_CONFIG_NOSYSTEM":"1",
         "GIT_CONFIG_GLOBAL":"/dev/null","GIT_NO_REPLACE_OBJECTS":"1",
         "GIT_NO_LAZY_FETCH":"1","GIT_TERMINAL_PROMPT":"0","GIT_OPTIONAL_LOCKS":"0"}
    return subprocess.check_output(["/usr/bin/git","-C",str(repo),*args],
                                   env=env,stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=30)


def path_ok(value):
    return (type(value) is str and PATH.fullmatch(value) and
            all(x not in (".","..",".git") for x in PurePosixPath(value).parts))


def build(repo,revision,destination,expected_owner):
    repo,destination=Path(repo),Path(destination)
    require(repo.is_absolute() and destination.is_absolute() and not repo.is_symlink(),
            "absolute local checkout and output required")
    require(type(revision) is str and SHA.fullmatch(revision),"exact source SHA required")
    require(re.fullmatch(r"arthexis/[a-z][a-z0-9-]{1,63}",expected_owner),"invalid owner")
    require(git(repo,"rev-parse","--show-toplevel").decode().strip()==str(repo.resolve()),
            "exact checkout root required")
    require(git(repo,"rev-parse",revision+"^{commit}").decode().strip()==revision,
            "source revision mismatch")
    require(not os.path.lexists(destination),"existing output protected")
    require(repo.resolve() not in destination.resolve().parents,"output must be outside checkout")
    parent=destination.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.geteuid()
            and not parent.st_mode&0o077,"private output directory required")
    raw=git(repo,"show",revision+":offline-artifact.json")
    require(len(raw)<=65536,"contract too large")
    config=json.loads(raw,object_pairs_hook=unique)
    require(type(config) is dict and set(config)=={"schema_version","owner","paths"}
            and type(config["schema_version"]) is int and config["schema_version"]==1
            and config["owner"]==expected_owner,"invalid owner contract")
    paths=config["paths"]
    require(type(paths) is list and 0<len(paths)<=256 and all(path_ok(x) for x in paths)
            and len(set(paths))==len(paths) and "offline-artifact.json" not in paths,
            "invalid exact path allowlist")
    total=0
    with tempfile.TemporaryDirectory(prefix=".owner-archive-",dir=destination.parent) as tmp:
        stage=Path(tmp)/"archive"
        fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as stream, tarfile.open(fileobj=stream,mode="w",format=tarfile.USTAR_FORMAT) as out:
            for path in sorted(paths):
                record=git(repo,"ls-tree","-z",revision,"--",path).split(b"\0")
                require(len(record)==2 and record[-1]==b"","missing or ambiguous reviewed path")
                meta,sep,name=record[0].partition(b"\t")
                mode,kind,oid=meta.split()
                require(sep and name.decode("ascii")==path and kind==b"blob"
                        and mode in (b"100644",b"100755"),"only regular Git blobs allowed")
                blob=oid.decode("ascii")
                size=int(git(repo,"cat-file","-s",blob))
                total+=size
                require(0<=size<=MAX_FILE and total<=MAX_TOTAL,"payload bound exceeded")
                data=git(repo,"cat-file","blob",blob)
                require(len(data)==size,"blob size changed")
                item=tarfile.TarInfo(path)
                item.size=size
                item.mode=0o755 if mode==b"100755" else 0o644
                item.uid=item.gid=item.mtime=0
                out.addfile(item,io.BytesIO(data))
            # The exact contract is included as metadata, not mutable local state.
            item=tarfile.TarInfo("offline-artifact.json")
            item.size=len(raw)
            item.mode=0o644
            out.addfile(item,io.BytesIO(raw))
        with stage.open("rb") as stream:
            digest=hashlib.file_digest(stream,"sha256").hexdigest()
            os.fsync(stream.fileno())
        size=stage.stat().st_size
        os.link(stage,destination,follow_symlinks=False)
        stage.unlink()
        dfd=os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    return {"status":"owner-archive-prepared","repository":expected_owner,
            "revision":revision,"format":"owner-archive","sha256":digest,"size":size,
            "files":len(paths)+1,"signature_created":False,"install_authorized":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("checkout",type=Path)
    p.add_argument("destination",type=Path)
    p.add_argument("--revision",required=True)
    p.add_argument("--owner",required=True)
    a=p.parse_args(argv)
    try:
        result=build(a.checkout,a.revision,a.destination,a.owner)
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError,tarfile.TarError):
        print(json.dumps({"status":"rejected","reason":"owner archive preparation failed"}))
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__":
    sys.exit(main())
