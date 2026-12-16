"""Restore an authenticated stable-resource capture into new private staging.

Never operates on an existing target, invokes Git, changes owner, applies
privileged xattrs or commits last-good. Metadata is verified before sealing.
"""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import tempfile
import time

spec=importlib.util.spec_from_file_location("capture",Path(__file__).with_name("capture-stable-resource.py"))
capture=importlib.util.module_from_spec(spec)
spec.loader.exec_module(capture)

HEX=re.compile(r"[0-9a-f]{64}")
BLOB=re.compile(r"[0-9]{8}\.blob")
MAX_RECEIPT=16*1024**2


def require(ok,reason):
    if not ok:
        raise ValueError(reason)


def unique(pairs):
    d={}
    for k,v in pairs:
        require(k not in d,"duplicate receipt key")
        d[k]=v
    return d


def read_receipt(generation,digest):
    require(type(digest) is str and HEX.fullmatch(digest),"independent receipt digest required")
    path=generation/"capture/receipt.json"
    require(path.resolve(strict=True)==path,"unsafe receipt path")
    with os.fdopen(os.open(path,capture.FILE),"rb") as stream:
        st=os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.geteuid()
                and not st.st_mode&0o077 and st.st_size<=MAX_RECEIPT,"unsafe receipt")
        raw=stream.read(MAX_RECEIPT+1)
        capture.unchanged(st,os.fstat(stream.fileno()))
    require(len(raw)==st.st_size and hashlib.sha256(raw).hexdigest()==digest,"receipt digest mismatch")
    data=json.loads(raw,object_pairs_hook=unique)
    require(type(data) is dict and data.get("schema_version")==1
            and data.get("scope")=="private-resource-staging"
            and data.get("method")=="two-pass-content-and-metadata"
            and data.get("resource_stability_verified") is True
            and data.get("kind") in ("tree","worktree","linked-worktrees"),"unsupported capture receipt")
    return data


def validate_rows(rows):
    require(type(rows) is list and 0<len(rows)<=capture.MAX_ENTRIES,"invalid entry set")
    known={}
    blobs=set()
    total=0
    groups={}
    for row in rows:
        require(type(row) is dict,"invalid entry")
        p=row.get("path")
        k=row.get("kind")
        require(type(p) is str and p not in known and (p=="." or (
                not p.startswith("/") and "\0" not in p and
                all(x not in ("",".","..") for x in p.split("/")) and
                len(p.split("/"))<=capture.MAX_DEPTH+1)),"unsafe resource path")
        require(k in ("directory","file","symlink"),"unsupported entry type")
        require((p=="." and not known and k=="directory") or
                known.get(str(PurePosixPath(p).parent),{}).get("kind")=="directory",
                "missing directory parent")
        for field in ("uid","gid","mode","mtime_ns","source_device","source_inode","links"):
            require(type(row.get(field)) is int,"invalid metadata")
        require(row["uid"]==os.geteuid() and row["gid"] in {os.getegid(),*os.getgroups()},
                "ownership not available to current owner")
        mode=row["mode"]
        require(0<=mode<=0o777 and (k!="directory" or mode&0o700==0o700)
                and (k!="file" or mode&0o400),"unsupported mode for disposable restoration")
        attrs=row.get("xattrs")
        require(type(attrs) is dict and len(attrs)<=128,"invalid attributes")
        for name,value in attrs.items():
            require(type(name) is str and (name.startswith("user.") or
                    name in ("system.posix_acl_access","system.posix_acl_default"))
                    and type(value) is str,"unsupported privileged attribute")
            decoded=base64.b64decode(value,validate=True)
            require(len(decoded)<=65536,"attribute bound exceeded")
        if k=="file":
            blob=row.get("blob")
            require(type(blob) is str and BLOB.fullmatch(blob) and blob not in blobs
                    and type(row.get("bytes")) is int and 0<=row["bytes"]<=capture.MAX_BYTES-total
                    and type(row.get("sha256")) is str and HEX.fullmatch(row["sha256"]),"invalid file payload")
            total+=row["bytes"]
            blobs.add(blob)
            groups.setdefault((row["source_device"],row["source_inode"]),[]).append(row)
        elif k=="symlink":
            require(type(row.get("target")) is str and "\0" not in row["target"]
                    and row["links"]==1,"invalid symlink")
        known[p]=row
    for group in groups.values():
        first=group[0]
        for i,row in enumerate(group):
            require(row["links"]==len(group) and row.get("link_to")== (first["path"] if i else None)
                    and all(row[x]==first[x] for x in ("sha256","bytes","mode","uid","gid","mtime_ns","xattrs")),
                    "invalid hardlink group")
    return blobs


def apply_metadata(path,row):
    symlink=row["kind"]=="symlink"
    # Ownership must already match; never chown or request privileges.
    st=path.lstat()
    require((st.st_uid,st.st_gid)==(row["uid"],row["gid"]),"ownership mismatch")
    if not symlink:
        os.chmod(path,row["mode"],follow_symlinks=False)
    current=capture.attributes(path,symlink=symlink)
    for name in current.keys()-row["xattrs"].keys():
        require(name.startswith("user.") or name.startswith("system.posix_acl_"),"unexpected privileged attribute")
        os.removexattr(path,name,follow_symlinks=False)
    for name,value in row["xattrs"].items():
        if current.get(name)!=value:
            os.setxattr(path,name,base64.b64decode(value,validate=True),follow_symlinks=False)
    os.utime(path,ns=(row["mtime_ns"],row["mtime_ns"]),follow_symlinks=False)
    st=path.lstat()
    require((st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode),st.st_mtime_ns)==
            (row["uid"],row["gid"],row["mode"],row["mtime_ns"])
            and capture.attributes(path,symlink=symlink)==row["xattrs"],"restored metadata mismatch")


def restore(generation,destination,digest,*,timeout=120):
    generation,destination=Path(generation),Path(destination)
    require(type(timeout) in (int,float) and 0<timeout<=600,"invalid deadline")
    require(generation.is_absolute() and generation.resolve(strict=True)==generation
            and destination.is_absolute() and destination.parent.resolve(strict=True)==destination.parent
            and generation!=destination and generation not in destination.parents
            and destination not in generation.parents,"separate canonical paths required")
    parent=destination.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.geteuid() and not parent.st_mode&0o077,
            "private destination parent required")
    data=read_receipt(generation,digest)
    rows=data["entries"]
    blobs=validate_rows(rows)
    payloads=generation/"capture/payloads"
    require(payloads.resolve(strict=True)==payloads and {p.name for p in payloads.iterdir()}==blobs,
            "staged payload set mismatch")
    deadline=time.monotonic()+timeout
    capture.verify_payloads(rows,payloads,deadline)
    destination.mkdir(mode=0o700)
    capture.sync_dir(destination.parent)
    with tempfile.TemporaryDirectory(prefix=".restore-",dir=destination) as tmp:
        stage=Path(tmp)
        tree=stage/"tree"
        tree.mkdir(mode=0o700)
        for row in rows:
            if time.monotonic()>=deadline:
                raise TimeoutError("restore deadline exceeded")
            path=tree/row["path"]
            kind=row["kind"]
            if kind=="directory":
                if row["path"]!=".":
                    path.mkdir(mode=0o700)
            elif kind=="symlink":
                path.symlink_to(row["target"])
            elif "link_to" in row:
                os.link(tree/row["link_to"],path,follow_symlinks=False)
            else:
                with os.fdopen(os.open(payloads/row["blob"],capture.FILE),"rb") as src, os.fdopen(
                        os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as out:
                    h=hashlib.sha256()
                    count=0
                    while True:
                        if time.monotonic()>=deadline:
                            raise TimeoutError("restore deadline exceeded")
                        block=src.read(capture.CHUNK)
                        if not block:
                            break
                        count+=len(block)
                        require(count<=row["bytes"],"payload grew")
                        h.update(block)
                        out.write(block)
                    require((count,h.hexdigest())==(row["bytes"],row["sha256"]),"payload changed")
                    out.flush()
                    os.fsync(out.fileno())
        # Directory metadata last, after all descendants exist.
        for row in reversed(rows):
            apply_metadata(tree/row["path"],row)
        # Re-read restored bytes, symlinks, hardlink topology and metadata.
        observed=capture.scan(tree,payloads=None,deadline=deadline,max_entries=capture.MAX_ENTRIES,
                              max_bytes=capture.MAX_BYTES)
        fields=("path","kind","mode","uid","gid","mtime_ns","xattrs","sha256","bytes","link_to","target")
        require([{k:r.get(k) for k in fields} for r in observed]==
                [{k:r.get(k) for k in fields} for r in rows],"restored tree verification failed")
        if data["kind"]=="worktree":
            capture.validate_worktree(observed)
        if data["kind"]=="linked-worktrees":
            from_linked(data,tree,destination/"restored/tree")
        proof={"schema_version":1,"status":"disposable-resource-restored",
               "capture_receipt_sha256":digest,"kind":data["kind"],
               "entries":len(rows),"content_and_metadata_verified":True,
               "linked_paths_relocated":data["kind"]=="linked-worktrees",
               "application_restore_verified":False,"production_last_good":False,
               "backup_admitted":False,"install_authorized":False}
        raw=(json.dumps(proof,sort_keys=True)+"\n").encode()
        with os.fdopen(os.open(stage/"receipt.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as out:
            out.write(raw)
            out.flush()
            os.fsync(out.fileno())
        capture.sync_dir(stage)
        os.rename(stage,destination/"restored")
        capture.sync_dir(destination)
    return {**proof,"receipt_sha256":hashlib.sha256(raw).hexdigest()}


def from_linked(data,tree,final):
    # Only explicitly validated pointers are rewritten; source is untouched.
    spec=importlib.util.spec_from_file_location("linked",Path(__file__).with_name("linked-worktree-layout.py"))
    linked=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(linked)
    linked.relocate(data,tree,final)
