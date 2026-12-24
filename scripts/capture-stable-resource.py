"""Bounded stable tree capture for trusted owner-local disposable staging.

No live backup admission, global point-in-time claim, restoration or last-good
mutation. Preserve logical bytes and Linux metadata in a private manifest.
Use native database adapters instead of this generic file capture for live DBs.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import time

CHUNK=1024*1024
MAX_ENTRIES=10000
MAX_BYTES=128*1024**3
MAX_METADATA=8*1024**2
MAX_DEPTH=64
DIR=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
FILE=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC


class Changed(ValueError):
    pass


def sync_dir(path):
    fd=os.open(path,DIR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def stamp(st):
    # atime can change merely by reading; ctime is evidence, not restorable.
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,
            st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def unchanged(a,b):
    if stamp(a)!=stamp(b):
        raise Changed("resource identity or metadata changed")


def attributes(target, *, symlink=False):
    names=sorted(os.listxattr(target,follow_symlinks=False) if symlink else os.listxattr(target))
    if len(names)>128:
        raise ValueError("resource xattr count exceeded")
    result={}
    total=0
    for name in names:
        value=os.getxattr(target,name,follow_symlinks=False) if symlink else os.getxattr(target,name)
        total+=len(os.fsencode(name))+len(value)
        if total>65536:
            raise ValueError("resource xattr bound exceeded")
        result[name]=base64.b64encode(value).decode("ascii")
    return result


def scan(source, *, payloads, deadline, max_entries, max_bytes, delegated=(), sink=None, exclusions=()):
    """Traverse descriptor-relative, never follow links or cross mount devices."""
    if sink is not None and payloads is not None:
        raise ValueError("conflicting capture sinks")
    def omitted(path):
        return any(path == root or root in path.parents for root in exclusions)
    if omitted(source):
        raise ValueError("excluded resource selected")
    root=os.open(source,DIR)
    rows=[]
    total=metadata=0
    device=os.fstat(root).st_dev
    def check():
        if time.monotonic()>=deadline:
            raise TimeoutError("resource capture deadline exceeded")
    def add(path,st,kind,attrs,**extra):
        nonlocal metadata
        row={"path":path,"kind":kind,"mode":stat.S_IMODE(st.st_mode),
             "uid":st.st_uid,"gid":st.st_gid,"mtime_ns":st.st_mtime_ns,
             "ctime_ns":st.st_ctime_ns,"source_device":st.st_dev,
             "source_inode":st.st_ino,"links":st.st_nlink,
             "source_size":st.st_size,"xattrs":attrs,**extra}
        if sink is not None:
            if sink.count >= max_entries:
                raise ValueError("stream entry bound exceeded")
            sink.add(row)
            return row
        metadata+=len(json.dumps(row,ensure_ascii=True))
        if len(rows)>=max_entries or metadata>MAX_METADATA:
            raise ValueError("resource metadata bound exceeded")
        rows.append(row)
    def walk(fd,path,depth):
        nonlocal total
        check()
        if depth>MAX_DEPTH:
            raise ValueError("resource depth exceeded")
        before=os.fstat(fd)
        if before.st_dev!=device:
            raise ValueError("cross-device resource rejected")
        directory=add(path,before,"directory",attributes(fd))
        names=sorted(os.listdir(fd))
        if path == "." and not set(delegated).issubset(names):
            raise ValueError("delegated directory missing")
        if len(names)>max_entries:
            raise ValueError("resource entry bound exceeded")
        for name in names:
            check()
            child=name if path=="." else path+"/"+name
            if exclusions and omitted(source / child):
                continue
            st=os.stat(name,dir_fd=fd,follow_symlinks=False)
            if st.st_dev!=device:
                raise ValueError("cross-device resource rejected")
            if child in delegated:
                if not stat.S_ISDIR(st.st_mode):
                    raise ValueError("delegated directory replaced")
                continue
            if stat.S_ISDIR(st.st_mode):
                sub=os.open(name,DIR,dir_fd=fd)
                try:
                    unchanged(st,os.fstat(sub))
                    walk(sub,child,depth+1)
                    unchanged(st,os.fstat(sub))
                finally:
                    os.close(sub)
            elif stat.S_ISREG(st.st_mode):
                f=os.open(name,FILE,dir_fd=fd)
                with os.fdopen(f,"rb") as stream:
                    unchanged(st,os.fstat(stream.fileno()))
                    attrs=attributes(stream.fileno())
                    if st.st_size>max_bytes-total:
                        raise ValueError("resource byte bound exceeded")
                    total+=st.st_size
                    digest=hashlib.sha256()
                    count=0
                    blob=f"{len(rows):08d}.blob"
                    out=None
                    try:
                        if sink is not None:
                            out=sink.writer(child,st)
                        elif payloads is not None:
                            out=os.fdopen(os.open(payloads/blob,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb")
                        while True:
                            check()
                            block=stream.read(CHUNK)
                            if not block:
                                break
                            count+=len(block)
                            if count>st.st_size:
                                raise Changed("resource grew during read")
                            digest.update(block)
                            if out is not None:
                                out.write(block)
                        if out is not None:
                            out.flush()
                            os.fsync(out.fileno())
                    finally:
                        if out is not None:
                            out.close()
                    if count!=st.st_size:
                        raise Changed("resource size changed")
                    unchanged(st,os.fstat(stream.fileno()))
                    add(child,st,"file",attrs,blob=blob,sha256=digest.hexdigest(),bytes=count)
            elif stat.S_ISLNK(st.st_mode):
                # Only link text and no-follow xattrs; never open its target.
                target=os.readlink(name,dir_fd=fd)
                if exclusions:
                    link = (source / child).parent / target
                    # Compare the link text in the source namespace. Never
                    # dereference an untrusted link into another mount.
                    if omitted(Path(os.path.normpath("/" + str(link).lstrip("/")))):
                        raise ValueError("retained link depends on excluded resource")
                attrs=attributes(f"/proc/self/fd/{fd}/{name}",symlink=True)
                add(child,st,"symlink",attrs,target=target)
            else:
                raise ValueError("special resource file rejected")
            unchanged(st,os.stat(name,dir_fd=fd,follow_symlinks=False))
        unchanged(before,os.fstat(fd))
        if sink is not None:
            sink.finish_directory(directory)
    try:
        walk(root,".",0)
        unchanged(os.fstat(root),source.lstat())
    finally:
        os.close(root)
    # Encode internal hardlink groups; reject links outside the selected tree.
    links={}
    for row in rows:
        if row["kind"]=="file":
            key=(row["source_device"],row["source_inode"])
            links.setdefault(key,[]).append(row)
        elif row["kind"]=="symlink" and row["links"]!=1:
            raise ValueError("hardlinked symlink unsupported")
    for group in links.values():
        if any(row["links"]!=len(group) for row in group):
            raise ValueError("hardlink outside selected resource")
        if len(group)>1:
            if len({(row["sha256"],row["mtime_ns"],row["ctime_ns"]) for row in group})!=1:
                raise Changed("hardlinked resource changed")
            for row in group[1:]:
                row["link_to"]=group[0]["path"]
    return rows


def validate_worktree(rows):
    by_path={row["path"]:row for row in rows}
    if by_path.get(".git",{}).get("kind")!="directory":
        raise ValueError("standalone Git worktree required")
    for row in rows:
        path=row["path"]
        if path in (".git/objects/info/alternates",".git/objects/info/http-alternates",
                    ".git/commondir",".git/worktrees",".git/shallow") or (
                path.startswith(".git/") and (row["kind"]=="symlink" or path.endswith(".lock"))) or (
                path.endswith("/.git") and path!=".git"):
            raise ValueError("external Git metadata or active lock unsupported")
    if by_path.get(".git/HEAD",{}).get("kind")!="file":
        raise ValueError("Git HEAD missing")


def verify_payloads(rows,payloads,deadline):
    for row in rows:
        if row["kind"]!="file":
            continue
        digest=hashlib.sha256()
        count=0
        with os.fdopen(os.open(payloads/row["blob"],FILE),"rb") as stream:
            before=os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or before.st_mode&0o077:
                raise ValueError("unsafe staged payload")
            while True:
                if time.monotonic()>=deadline:
                    raise TimeoutError("resource capture deadline exceeded")
                block=stream.read(CHUNK)
                if not block:
                    break
                count+=len(block)
                digest.update(block)
            unchanged(before,os.fstat(stream.fileno()))
        if (count,digest.hexdigest())!=(row["bytes"],row["sha256"]):
            raise Changed("staged payload verification failed")


def capture(source,destination, *, kind="tree",attempts=3,timeout=120,
            max_entries=MAX_ENTRIES,max_bytes=MAX_BYTES,delegated=(),exclusions=()):
    source,destination=Path(source),Path(destination)
    if delegated and (kind != "worktree" or source.name != "kindle-postbox"
                      or delegated != ("state", "devices")):
        raise ValueError("invalid worktree delegation")
    if (kind not in ("tree","worktree") or type(attempts) is not int or not 1<=attempts<=5
            or type(timeout) not in (int,float) or not 0<timeout<=600
            or type(max_entries) is not int or not 1<=max_entries<=MAX_ENTRIES
            or type(max_bytes) is not int or not 1<=max_bytes<=MAX_BYTES):
        raise ValueError("invalid capture bounds")
    if (not source.is_absolute() or source.resolve(strict=True)!=source
            or not destination.is_absolute() or destination.parent.resolve(strict=True)!=destination.parent
            or source==destination or source in destination.parents or destination in source.parents):
        raise ValueError("separate canonical resource and staging paths required")
    parent=destination.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid() or parent.st_mode&0o077:
        raise ValueError("private staging parent required")
    # A failed attempt cannot overwrite an existing generation, including last-good.
    destination.mkdir(mode=0o700)
    sync_dir(destination.parent)
    deadline=time.monotonic()+timeout
    for attempt in range(1,attempts+1):
        started=time.time_ns()
        try:
            with tempfile.TemporaryDirectory(prefix=".attempt-",dir=destination) as tmp:
                stage=Path(tmp)
                payloads=stage/"payloads"
                payloads.mkdir(mode=0o700)
                args=dict(deadline=deadline,delegated=delegated,exclusions=exclusions,max_entries=max_entries,max_bytes=max_bytes)
                rows=scan(source,payloads=payloads,**args)
                if kind=="worktree":
                    validate_worktree(rows)
                verify_payloads(rows,payloads,deadline)
                second=scan(source,payloads=None,**args)
                if rows!=second:
                    raise Changed("resource changed between scans")
                observed=time.time_ns()
                receipt={"schema_version":1,"scope":"private-resource-staging","kind":kind,
                         "method":"two-pass-content-and-metadata","attempt":attempt,
                         "source_path":str(source),
                         "started_ns":started,"observed_ns":observed,"entries":rows,
                         "resource_stability_verified":True,"atomic_point_in_time":False,
                         "restore_verified":False,"production_last_good":False,
                         "backup_admitted":False,"install_authorized":False}
                raw=(json.dumps(receipt,sort_keys=True,ensure_ascii=True)+"\n").encode("ascii")
                fd=os.open(stage/"receipt.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,"wb") as out:
                    out.write(raw)
                    out.flush()
                    os.fsync(out.fileno())
                sync_dir(payloads)
                sync_dir(stage)
                os.rename(stage,destination/"capture")
                sync_dir(destination)
            return {"status":"resource-staged","kind":kind,"attempts":attempt,
                    "entries":len(rows),"receipt_sha256":hashlib.sha256(raw).hexdigest(),
                    "resource_stability_verified":True,"atomic_point_in_time":False,
                    "restore_verified":False,"production_last_good":False,
                    "backup_admitted":False,"install_authorized":False}
        except (Changed,FileNotFoundError,NotADirectoryError):
            if attempt==attempts or time.monotonic()>=deadline:
                break
    return {"status":"deferred","reason":"resource-changed","attempts":attempt,
            "resource_stability_verified":False,"production_last_good":False,
            "backup_admitted":False,"install_authorized":False}
