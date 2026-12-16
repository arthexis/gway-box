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


def verify_provenance(root,bundle_digest,catalog,catalog_digest,trust,trust_digest,signatures):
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
    return {**proof,"status":"owner-attestations-verified","owner_signatures_verified":True,
            "trust_index_sha256":trust_digest,"signed_owner_count":len(names),
            "source_provenance_verified":False,"reproducible_build_verified":False,
            "install_authorized":False,"boot_tested":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory",type=Path)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--catalog-sha256",required=True)
    p.add_argument("--trust",type=Path,required=True)
    p.add_argument("--trust-sha256",required=True)
    p.add_argument("--signatures",type=Path,required=True)
    a=p.parse_args(argv)
    try:
        result=verify_provenance(a.directory,a.manifest_sha256,a.catalog,a.catalog_sha256,
                                 a.trust,a.trust_sha256,a.signatures)
    except (OSError,ValueError,TypeError,KeyError,RecursionError,binascii.Error,subprocess.SubprocessError):
        print(json.dumps({"status":"rejected","reason":"owner attestation verification failed"}))
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__":
    sys.exit(main())
