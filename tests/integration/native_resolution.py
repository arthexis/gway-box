"""Real APT/pip simulation in a disposable offline namespace; no installs."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("resolver", root / "scripts/resolve-offline-packages.py")
resolver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(resolver)


def deb(root, name, depends=None):
    source = root / ("build-" + name)
    (source / "DEBIAN").mkdir(parents=True)
    control = f"Package: {name}\nVersion: 1.0\nArchitecture: all\nMaintainer: Fixture <fixture@example.invalid>\nDescription: offline fixture\n"
    if depends:
        control += f"Depends: {depends}\n"
    (source / "DEBIAN/control").write_text(control)
    target = root / (name + ".deb")
    subprocess.run(["dpkg-deb", "--build", str(source), str(target)],
                   check=True, stdout=subprocess.DEVNULL)
    return target


def wheel(root, name, depends=None):
    info = name + "-1.0.dist-info"
    target = root / (name + "-1.0-py3-none-any.whl")
    metadata = f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n"
    if depends:
        metadata += f"Requires-Dist: {depends}\n"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr(info + "/METADATA", metadata + "\n")
        archive.writestr(info + "/WHEEL", "Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        archive.writestr(info + "/RECORD", "")
    return target


def main():
    arch = subprocess.check_output(["dpkg", "--print-architecture"], text=True).strip()
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        deb_app = deb(tmp, "box-fixture-app", "box-fixture-dep (= 1.0)")
        deb_dep = deb(tmp, "box-fixture-dep")
        wheel_app = wheel(tmp, "boxfixtureapp", "boxfixturedep==1.0")
        wheel_dep = wheel(tmp, "boxfixturedep")

        def build(name, payloads):
            bundle = tmp / name
            bundle.mkdir()
            (bundle / "base.img").write_bytes(b"fixture image")
            artifacts = []
            packages = []
            for path, role in payloads:
                data = path.read_bytes()
                (bundle / path.name).write_bytes(data)
                digest = hashlib.sha256(data).hexdigest()
                artifacts.append({"path": path.name, "role": role, "size": len(data), "sha256": digest})
                # Intentionally leave requires empty: the real resolver must
                # reject missing metadata dependencies despite a valid declared graph.
                packages.append({"id": path.name, "path": path.name, "pin": digest, "requires": []})
            plan = {"schema_version":1,"mode":"provision","architecture":arch,"source_node":None,
                    "packages":packages,"roots":[x["id"] for x in packages]}
            (bundle / "plan.json").write_text(json.dumps(plan))
            for path, role in [("base.img","base-image"),("plan.json","install-plan")]:
                data = (bundle / path).read_bytes()
                artifacts.append({"path":path,"role":role,"size":len(data),"sha256":hashlib.sha256(data).hexdigest()})
            raw = json.dumps({"schema_version":1,"mode":"provision","architecture":arch,
                              "source_node":None,"artifacts":artifacts}).encode()
            (bundle / "manifest.json").write_bytes(raw)
            return bundle, hashlib.sha256(raw).hexdigest()

        all_packages = [(deb_app,"os-package"),(deb_dep,"os-package"),
                        (wheel_app,"python-wheel"),(wheel_dep,"python-wheel")]
        bundle, digest = build("complete", all_packages)
        result = resolver.native_resolution(bundle,digest,"provision",arch)
        assert result["apt_empty_base_verified"] and result["pip_native_verified"]
        assert not result["install_authorized"]
        assert not result["dependency_closure_verified"]
        for name, payloads in [("missing-deb",[(deb_app,"os-package")]),
                               ("missing-wheel",[(wheel_app,"python-wheel")])]:
            bundle, digest = build(name, payloads)
            try:
                resolver.native_resolution(bundle,digest,"provision",arch)
            except subprocess.CalledProcessError:
                pass
            else:
                raise AssertionError("missing metadata dependency accepted: " + name)
        print("Native offline APT/pip positive and missing-dependency tests passed")


if __name__ == "__main__":
    main()
