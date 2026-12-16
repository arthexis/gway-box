"""Verify owner-pinned private component payloads and a Raspberry Pi OS base.

Read-only staging contract. The catalog digest and bundle digest must come
from independent, already authorized trust channels. No private repo access,
decryption, extraction, image mounting, secret discovery or installation.
"""
import argparse
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import re
import sys

spec = importlib.util.spec_from_file_location(
    "bundle", Path(__file__).with_name("verify-offline-bundle.py"))
bundle = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bundle)
require = bundle.require
SHA = re.compile(r"[0-9a-f]{40}")
REQUIRED_PRIVATE = {"gway-guide", "gway-rpi-ops", "gway-jabra-recorder", "kindle-postbox"}


def strict_json(raw):
    def invalid(_):
        raise ValueError("invalid JSON constant")
    return json.loads(raw, object_pairs_hook=bundle.unique_object, parse_constant=invalid)


def path_ok(path):
    return (type(path) is str and bundle.PATH.fullmatch(path)
            and all(part not in (".","..") for part in path.split("/")))


def payload(entry):
    require(type(entry["size"]) is int and entry["size"] > 0
            and type(entry["sha256"]) is str and bundle.HEX.fullmatch(entry["sha256"])
            and path_ok(entry["path"]), "invalid pinned payload")


def read_catalog(catalog, catalog_digest):
    catalog = Path(catalog)
    require(catalog.is_absolute() and not catalog.is_symlink(), "absolute independent catalog required")
    require(type(catalog_digest) is str and bundle.HEX.fullmatch(catalog_digest),
            "invalid trusted catalog digest")
    raw = bundle.read_regular(catalog.parent,catalog.name,bundle.MAX_MANIFEST)
    require(hashlib.sha256(raw).hexdigest() == catalog_digest, "catalog digest mismatch")
    data = strict_json(raw)
    require(type(data) is dict and set(data) == {"schema_version","architecture","base","private_components"}
            and type(data["schema_version"]) is int and data["schema_version"] in (1,2)
            and data["architecture"] == "arm64", "invalid owner catalog")
    base = data["base"]
    base_fields = {"path","size","sha256","family","format","owner_revision"}
    if data["schema_version"] == 2:
        base_fields |= {"raw_sha256","raw_size"}
    require(type(base) is dict and set(base) == base_fields
            and base["family"] == "Raspberry Pi OS"
            and base["format"] in ("raw-img","xz-img")
            and type(base["owner_revision"]) is str and SHA.fullmatch(base["owner_revision"]),
            "invalid base image pin")
    payload(base)
    require(base["path"].endswith(".img" if base["format"] == "raw-img" else ".img.xz"),
            "base format mismatch")
    if data["schema_version"] == 2:
        require(type(base["raw_sha256"]) is str and bundle.HEX.fullmatch(base["raw_sha256"])
                and type(base["raw_size"]) is int and 4096 <= base["raw_size"] <= 128*1024**3
                and base["raw_size"] % 512 == 0, "invalid raw image pins")
        if base["format"] == "raw-img":
            require((base["raw_sha256"],base["raw_size"]) == (base["sha256"],base["size"]),
                    "raw image pins disagree")
    private = data["private_components"]
    require(type(private) is dict and REQUIRED_PRIVATE <= private.keys() and len(private) <= 64,
            "required private owner missing")
    expected = {}
    for name, entry in private.items():
        require(type(name) is str and re.fullmatch(r"[a-z][a-z0-9-]{1,63}", name)
                and type(entry) is dict and set(entry) == {"path","size","sha256","repository","revision","format"}
                and entry["repository"] == "arthexis/" + name
                and type(entry["revision"]) is str and SHA.fullmatch(entry["revision"])
                and entry["format"] in ("owner-archive","wheelset-archive"),
                "invalid private owner pin")
        payload(entry)
        require(entry["path"].startswith("private/") and entry["path"] not in expected,
                "private artifact must have distinct private path")
        expected[entry["path"]] = ("component",entry["size"],entry["sha256"])
    require(base["path"] not in expected and not base["path"].startswith("private/"),
            "invalid base image location")
    expected[base["path"]] = ("base-image",base["size"],base["sha256"])
    return data, expected


def verify_contract(root, bundle_digest, catalog, catalog_digest):
    root, catalog = Path(root), Path(catalog)
    require(type(catalog_digest) is str and bundle.HEX.fullmatch(catalog_digest),
            "invalid trusted catalog digest")
    require(catalog.is_absolute() and root.is_absolute(), "absolute staging paths required")
    require(not root.is_symlink() and not catalog.is_symlink(), "unsafe staging path")
    require(root.resolve() not in catalog.resolve().parents, "catalog must be independent of bundle")
    data, expected = read_catalog(catalog, catalog_digest)
    base, private = data["base"], data["private_components"]
    proof = bundle.verify(root,bundle_digest,"provision","arm64")
    manifest_raw = bundle.read_regular(root,"manifest.json",bundle.MAX_MANIFEST)
    require(hashlib.sha256(manifest_raw).hexdigest() == bundle_digest,"manifest changed")
    manifest = strict_json(manifest_raw)
    actual = {x["path"]:(x["role"],x["size"],x["sha256"]) for x in manifest["artifacts"]}
    for path, expected_record in expected.items():
        require(actual.get(path) == expected_record,"owner artifact pin mismatch")
    require({path for path,rec in actual.items() if rec[0] == "base-image"} == {base["path"]},
            "exactly one pinned base image required")
    require({path for path in actual if path.startswith("private/")} ==
            {path for path in expected if path.startswith("private/")},
            "unapproved private payload")
    # Hashes prove the supplied bytes, not image partition layout, OS contents,
    # source-to-artifact provenance, compression validity or bootability.
    return {**proof,"status":"owner-artifact-pins-verified",
            "catalog_sha256":catalog_digest,"private_component_count":len(private),
            "base_image_pin_verified":True,"raw_image_pins_present":data["schema_version"] == 2,
            "image_contents_verified":False,
            "source_provenance_verified":False,"production_closure_verified":False,
            "private_payloads_extracted":False,"install_authorized":False,"boot_tested":False}


def prepare_image(root, bundle_digest, catalog, catalog_digest, destination=None):
    """Bind the image operation to the complete independently pinned owner catalog."""
    proof = verify_contract(root,bundle_digest,catalog,catalog_digest)
    require(proof["raw_image_pins_present"],"owner catalog v2 required")
    root,catalog = Path(root),Path(catalog)
    raw = bundle.read_regular(catalog.parent,catalog.name,bundle.MAX_MANIFEST)
    require(hashlib.sha256(raw).hexdigest() == catalog_digest,"catalog changed")
    base = strict_json(raw)["base"]
    source = root/base["path"]
    name = "expand-authenticated-image" if base["format"] == "xz-img" else "verify-raw-image-layout"
    spec = importlib.util.spec_from_file_location("image_preflight",Path(__file__).with_name(name+".py"))
    image = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(image)
    if base["format"] == "xz-img":
        require(destination is not None,"private expansion destination required")
        destination = Path(destination)
        require(destination.is_absolute() and root.resolve() not in destination.resolve().parents
                and destination.resolve() != root.resolve() and destination.resolve() != catalog.resolve(),
                "expansion must be outside verified inputs")
        result = image.expand(source,destination,base["sha256"],base["raw_sha256"],base["raw_size"])
    else:
        require(destination is None,"raw image requires no expansion destination")
        result = image.inspect_raw_image(source,base["raw_sha256"])
    require(result["bytes"] == base["raw_size"],"raw size mismatch")
    return {**proof,"status":"owner-image-layout-prepared","raw_sha256":base["raw_sha256"],
            "raw_bytes":base["raw_size"],"image_layout_markers_verified":True,
            "image_contents_verified":False,"install_authorized":False}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory",type=Path)
    p.add_argument("--manifest-sha256",required=True)
    p.add_argument("--catalog",type=Path,required=True)
    p.add_argument("--catalog-sha256",required=True)
    p.add_argument("--prepare-image",action="store_true")
    p.add_argument("--expanded-destination",type=Path)
    a = p.parse_args(argv)
    try:
        if a.prepare_image:
            result = prepare_image(a.directory,a.manifest_sha256,a.catalog,a.catalog_sha256,a.expanded_destination)
        else:
            require(a.expanded_destination is None,"destination requires image preparation")
            result = verify_contract(a.directory,a.manifest_sha256,a.catalog,a.catalog_sha256)
    except (OSError,ValueError,TypeError,KeyError,RecursionError,lzma.LZMAError,EOFError):
        print(json.dumps({"status":"rejected","reason":"owner artifact contract rejected"}))
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
