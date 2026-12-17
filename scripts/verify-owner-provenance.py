"""Verify independent owner signatures over exact catalog artifact pins.

No private source, archive extraction, key generation, network or installation.
Trusted public-key index and catalog digests arrive through independent
authorized channels. An attestation is an owner claim, not a reproducible build.
"""
import argparse
import base64
import binascii
import hashlib
import importlib.util
import json
import os
import stat
from pathlib import Path
import subprocess
import sys
import tempfile

spec=importlib.util.spec_from_file_location("owner",Path(__file__).with_name("verify-owner-artifacts.py"))
owner=importlib.util.module_from_spec(spec)
spec.loader.exec_module(owner)
bundle=owner.bundle
require=owner.require


def statement(name,catalog,catalog_digest):
    record={"schema":"gway-box/owner-artifact-attestation/v1",
            "owner":"arthexis/"+name,"catalog_sha256":catalog_digest,
            "architecture":catalog["architecture"],
            "component":catalog["private_components"][name]}
    if name=="gway-rpi-ops":
        record["base"]=catalog["base"]
    return (json.dumps(record,sort_keys=True,separators=(",",":"),ensure_ascii=True)+"\n").encode("ascii")


def verify_provenance(root,bundle_digest,catalog,catalog_digest,trust,trust_digest,signatures, *, require_declared_plan=False):
    proof=owner.verify_contract(root,bundle_digest,catalog,catalog_digest)
    require(proof["raw_image_pins_present"],"owner catalog v2 required")
    root,catalog,trust,signatures=map(Path,(root,catalog,trust,signatures))
    require(trust.is_absolute() and signatures.is_absolute()
            and not trust.is_symlink() and not signatures.is_symlink()
            and signatures.is_dir(),"independent trust and signature inputs required")
    for path in (trust,signatures):
        require(path.resolve()!=root.resolve() and root.resolve() not in path.resolve().parents,
                "trust inputs must be outside bundle")
    require(type(trust_digest) is str and bundle.HEX.fullmatch(trust_digest),"invalid trust digest")
    raw=bundle.read_regular(trust.parent,trust.name,bundle.MAX_MANIFEST)
    require(hashlib.sha256(raw).hexdigest()==trust_digest,"trust index digest mismatch")
    index=owner.strict_json(raw)
    require(type(index) is dict and set(index)=={"schema_version","keys"}
            and type(index["schema_version"]) is int and index["schema_version"]==1
            and type(index["keys"]) is dict,"invalid trust index")
    raw=bundle.read_regular(catalog.parent,catalog.name,bundle.MAX_MANIFEST)
    require(hashlib.sha256(raw).hexdigest()==catalog_digest,"catalog changed")
    data=owner.strict_json(raw)
    names=set(data["private_components"])
    require(set(index["keys"])==names,"exact owner keys required")
    seen=set()
    seen_keys=set()
    require({p.name for p in signatures.iterdir()}=={name+".sig" for name in names},
            "exact signature set required")
    with tempfile.TemporaryDirectory(prefix="box-owner-proof-") as temp:
        stage=Path(temp)
        for name in sorted(names):
            pin=index["keys"][name]
            require(type(pin) is dict and set(pin)=={"algorithm","sha256"}
                    and pin["algorithm"]=="ed25519"
                    and type(pin["sha256"]) is str and bundle.HEX.fullmatch(pin["sha256"])
                    and pin["sha256"] not in seen,"invalid or reused owner public key")
            seen.add(pin["sha256"])
            key=bundle.read_regular(trust.parent,name+".pem",65536)
            require(hashlib.sha256(key).hexdigest()==pin["sha256"],"owner key digest mismatch")
            lines=key.splitlines()
            require(len(lines)>=3 and lines[0]==b"-----BEGIN PUBLIC KEY-----"
                    and lines[-1]==b"-----END PUBLIC KEY-----","public key PEM required")
            der=base64.b64decode(b"".join(lines[1:-1]),validate=True)
            require(len(der)==44 and der[:12]==bytes.fromhex("302a300506032b6570032100"),
                    "Ed25519 public key required")
            require(der not in seen_keys,"same public key reused by multiple owners")
            seen_keys.add(der)
            signature=bundle.read_regular(signatures,name+".sig",64)
            require(len(signature)==64,"invalid Ed25519 signature length")
            # Only the public key, exact generated statement and detached signature
            # are passed to OpenSSL; no untrusted configuration or user credentials.
            (stage/"key.der").write_bytes(der)
            (stage/"statement").write_bytes(statement(name,data,catalog_digest))
            (stage/"signature").write_bytes(signature)
            subprocess.run(["/usr/bin/openssl","pkeyutl","-verify","-pubin",
                "-inkey",str(stage/"key.der"),"-keyform","DER","-rawin","-in",str(stage/"statement"),
                "-sigfile",str(stage/"signature")],
                env={"PATH":"/usr/bin:/bin","LC_ALL":"C","OPENSSL_CONF":"/dev/null"},
                stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                check=True,timeout=10)
    # Reverify payloads after checking signatures; caller keeps staging immutable.
    owner.verify_contract(root,bundle_digest,catalog,catalog_digest)
    plan_proof = {}
    if require_declared_plan:
        # Reuse the existing graph verifier with the same signed catalog.
        spec = importlib.util.spec_from_file_location("offline_plan", Path(__file__).with_name("preflight-offline-plan.py"))
        plan = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(plan)
        pins = {entry["path"]: entry["revision"] for entry in data["private_components"].values()}
        verified = plan.preflight(root, bundle_digest, "provision", "arm64", component_pins=pins)
        require(verified["declared_graph_verified"] is True, "declared plan unavailable")
        plan_proof = {"declared_graph_verified": True, "declared_package_count": verified["declared_package_count"],
                      "signed_private_plan_revisions_verified": True, "dependency_closure_verified": False}
    return {**proof,**plan_proof,"status":"owner-attestations-verified","owner_signatures_verified":True,
            "trust_index_sha256":trust_digest,"signed_owner_count":len(names),
            "source_provenance_verified":False,"reproducible_build_verified":False,
            "install_authorized":False,"boot_tested":False}


def prepare_owner_statement(catalog,catalog_digest,name,revision,artifact,destination,
                            *,base=None,base_revision=None):
    """Produce only one owner's unsigned exact statement from its local bytes.

    The owner independently supplies its reviewed source revision, artifact,
    and (for RPi Ops) base image. Other private owners' payloads are unnecessary.
    The caller must independently establish source-to-artifact provenance.
    """
    data,_=owner.read_catalog(catalog,catalog_digest)
    require(data["schema_version"]==2 and name in data["private_components"],
            "listed catalog v2 owner required")
    entry=data["private_components"][name]
    require(revision==entry["revision"],"owner source revision mismatch")
    def verify_file(path,pin):
        path=Path(path)
        require(path.is_absolute() and not path.is_symlink(),"absolute owner payload required")
        require(bundle.read_regular(path.parent,path.name)==(pin["size"],pin["sha256"]),
                "owner payload pin mismatch")
    verify_file(artifact,entry)
    if name=="gway-rpi-ops":
        require(base is not None and base_revision==data["base"]["owner_revision"],
                "owner base image and revision required")
        verify_file(base,data["base"])
    else:
        require(base is None and base_revision is None,"base belongs to RPi Ops")
    destination=Path(destination)
    require(destination.is_absolute() and destination.name==name+".statement.json",
            "exact owner statement filename required")
    parent=destination.parent.lstat()
    require(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.geteuid()
            and not parent.st_mode&0o077,"private owner output directory required")
    message=statement(name,data,catalog_digest)
    with tempfile.TemporaryDirectory(prefix=".owner-statement-",dir=destination.parent) as temp:
        stage=Path(temp)/"statement"
        fd=os.open(stage,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as out:
            out.write(message)
            out.flush()
            os.fsync(out.fileno())
        os.link(stage,destination,follow_symlinks=False)
        stage.unlink()
        fd=os.open(destination.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return {"status":"owner-statement-prepared","statement_sha256":hashlib.sha256(message).hexdigest(),
            "catalog_sha256":catalog_digest,"owner_payload_pin_verified":True,
            "signature_created":False,"source_provenance_verified":False,
            "install_authorized":False}


def prepare_main(argv=None):
    p=argparse.ArgumentParser(description=prepare_owner_statement.__doc__)
    p.add_argument("--catalog",required=True,type=Path)
    p.add_argument("--catalog-sha256",required=True)
    p.add_argument("--owner",required=True)
    p.add_argument("--revision",required=True)
    p.add_argument("--artifact",required=True,type=Path)
    p.add_argument("--destination",required=True,type=Path)
    p.add_argument("--base",type=Path)
    p.add_argument("--base-revision")
    a=p.parse_args(argv)
    try:
        result=prepare_owner_statement(a.catalog,a.catalog_sha256,a.owner,a.revision,
                    a.artifact,a.destination,base=a.base,base_revision=a.base_revision)
    except (OSError,ValueError,TypeError,KeyError,RecursionError):
        print(json.dumps({"status":"rejected","reason":"owner statement preparation failed"}))
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory",type=Path)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--catalog-sha256",required=True)
    p.add_argument("--trust",type=Path,required=True)
    p.add_argument("--trust-sha256",required=True)
    p.add_argument("--signatures",type=Path,required=True)
    p.add_argument("--require-declared-plan",action="store_true",help="Bind verified owner revisions to the offline plan")
    a=p.parse_args(argv)
    try:
        result=verify_provenance(a.directory,a.manifest_sha256,a.catalog,a.catalog_sha256,
                                 a.trust,a.trust_sha256,a.signatures,require_declared_plan=a.require_declared_plan)
    except (OSError,ValueError,TypeError,KeyError,RecursionError,binascii.Error,subprocess.SubprocessError):
        print(json.dumps({"status":"rejected","reason":"owner attestation verification failed"}))
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__":
    sys.exit(main())
