"""Exercise a pinned Kindle owner replay contract through Box's fixture seal.

Only synthetic private data, no systemd, USB, FTP listener or real node state.
Replay runs on a separate disposable restored copy, never on sealed evidence.
"""
from contextlib import contextmanager
import hashlib
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    loader.exec_module(module)
    return module


class FixtureProof:
    def recheck(self):
        return True


@contextmanager
def fixture_scope(directory, attempt):
    # Synthetic witness only; no assumption about installed producer state.
    yield FixtureProof()


def compose(owner_root, root, *, collision):
    supervisor = load("box_supervisor", ROOT / "scripts/recovery-supervisor.py")
    verifier = load("kindle_stage", owner_root / "bin/verify-recovery-stage.py")
    importer = load("kindle_import", owner_root / "bin/ftp-kindle-import")
    postbox = load("kindle_postbox", owner_root / "bin/kindle-postbox")
    source = root / "source"
    source.mkdir(mode=0o700)
    config = source / "config"
    config.mkdir(mode=0o700)
    (config / "extensions").write_text(".epub")
    kindle = source / "kindle"
    kindle.mkdir(mode=0o700)
    device = "a" * 16
    dev = kindle / "devices" / device
    for path in (kindle / "inbox", kindle / "public", dev / "library", dev / "backup"):
        path.mkdir(mode=0o700, parents=True)
    (kindle / "registry.json").write_text(json.dumps({
        "version": 1, "devices": {device: {"owner": "synthetic-owner"}},
        "last_connected": [device],
    }))
    now = time.time()
    old = now - 120

    def book(path, value):
        path.write_bytes(value)
        os.utime(path, (old, old))

    book(kindle / "inbox/pending.epub", b"pending")
    book(kindle / "inbox/complete.epub", b"complete")
    book(kindle / "public/complete.epub", b"complete")
    book(dev / "library/complete.epub", b"other edition" if collision else b"complete")
    book(dev / "backup/complete.epub", b"historical")
    extensions = (".epub",)
    postbox.update_manifest(dev / "manifest.json", dev / "library", extensions, False)

    inventory = {
        "schema_version": 1, "box_id": "gway-fixture-kindle",
        "resources": [
            {"id": "config", "owner": "box", "method": "stable-tree",
             "scope": "synthetic import policy"},
            {"id": "kindle-state", "owner": "kindle-postbox", "method": "owner-contract",
             "scope": "synthetic registry, inbox, libraries and backups"},
        ],
        "groups": [
            {"id": "system-rebuild", "members": ["config"], "required_evidence": "policy restored"},
            {"id": "kindle-replay", "members": ["kindle-state"],
             "required_evidence": "actual owner stage invariant and disposable FTP replay"},
        ],
        "unresolved": ["synthetic fixture only; no installed inventory or USB delivery"],
    }
    dependencies = {
        "schema_version": 1, "box_id": inventory["box_id"],
        "groups": [{"id": "system-rebuild", "requires": []},
                   {"id": "kindle-replay", "requires": ["system-rebuild"]}],
    }
    capture_receipt = {}

    def capture(dest, remaining):
        receipt = supervisor.tree.capture(kindle, dest, kind="tree", timeout=min(remaining, 120))
        assert receipt["resource_stability_verified"] is True
        capture_receipt.update(receipt)

    def restore(captured, dest, remaining):
        receipt = supervisor.restore_tree.restore_tree(
            captured / "capture", dest, capture_receipt["receipt_sha256"],
            expected_source=str(kindle),
        )
        assert receipt["resource_metadata_verified"] is True

    def verify_group(restored, prior):
        # Read the restored import policy from the verified prerequisite.
        policy = tuple((prior["system-rebuild"]["config"] / "extensions").read_text().split(","))
        stage = restored["kindle-state"]
        evidence = verifier.verify(stage, extensions=policy, now=now)
        assert evidence["status"] == "kindle-replay-stage-verified"
        assert evidence["owner_manifest_verified"] and evidence["replay_conflict_free"]
        assert evidence["pending_imports"] == evidence["backup_books"] == 1
        for key in ("source_boundary_verified", "usb_delivery_verified", "activation_authorized"):
            assert evidence[key] is False
        # Verify real owner replay, on a separate restored copy (the
        # supervisor will rehash the original restored artifact unchanged).
        replay = root / "replay"
        shutil.copytree(stage, replay)
        args = (replay / "inbox", replay / "public", root / "import.jsonl", policy, 30, False)
        first, second = importer.import_once(*args), importer.import_once(*args)
        assert first["action_counts"].get("imported") == 1
        assert second["action_counts"].get("imported", 0) == 0
        assert verifier.verify(replay, extensions=policy, now=now)["pending_imports"] == 0
        assert (replay / "public/pending.epub").read_bytes() == b"pending"
        assert (replay / "inbox/pending.epub").read_bytes() == b"pending"
        assert (replay / "devices" / device / "backup/complete.epub").read_bytes() == b"historical"
        assert not (stage / "public/pending.epub").exists()
        return True

    adapter = supervisor.OwnerAdapter("kindle-postbox", "owner-contract", capture, restore)
    destination = root / "generation"
    kwargs = dict(
        source_root=source, inventory=inventory, dependencies=dependencies,
        sources={"config": config}, owner_adapters={"kindle-state": adapter},
        scopes={g["id"]: fixture_scope for g in inventory["groups"]},
        verifiers={"system-rebuild": lambda restored, deps:
                   (restored["config"] / "extensions").read_text() == ".epub",
                   "kindle-replay": verify_group},
    )
    if collision:
        try:
            supervisor.stage_fixture_generation(destination, **kwargs)
        except verifier.Deferred as exc:
            assert str(exc) == "ambiguous-replay-path"
        else:
            raise AssertionError("ambiguous owner replay was sealed")
        assert (destination / "system-rebuild/receipt.json").is_file()
        assert not (destination / "kindle-replay/receipt.json").exists()
        assert not (destination / "receipt.json").exists()
        assert not (root / "replay").exists()
        assert (dev / "library/complete.epub").read_bytes() == b"other edition"
    else:
        result = supervisor.stage_fixture_generation(destination, **kwargs)
        assert result["fixture_selected_graph_verified"] is True
        assert result["order"] == ["system-rebuild", "kindle-replay"]
        for key in ("production_last_good", "backup_admitted", "production_inventory_complete",
                    "restore_verified", "install_authorized", "boot_tested"):
            assert result[key] is False
        assert hashlib.sha256((destination / "receipt.json").read_bytes()).hexdigest() == result["receipt_sha256"]
        assert not (kindle / "public/pending.epub").exists()


def main(owner_root):
    assert os.geteuid() != 0 and {name for _, name in socket.if_nameindex()} == {"lo"}
    for collision in (False, True):
        with tempfile.TemporaryDirectory(prefix="box-kindle-") as tmp:
            compose(owner_root, Path(tmp).resolve(), collision=collision)
    print("Kindle owner recovery: verified fixture seal, replay/no-op, conflict deferral")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
