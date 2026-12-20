"""Exercise a pinned Kindle owner replay contract through Box's fixture seal.

Only synthetic private data, no systemd, USB, FTP listener or real node state.
Replay runs on a separate disposable restored copy, never on sealed evidence.
"""
from contextlib import contextmanager
from configparser import ConfigParser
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


class KindleFixtureManager:
    """Model source-reviewed unit roles; no systemd manager is contacted."""
    worker = "fixture-kindle-import.service"
    daemon = "fixture-kindle-postbox.service"
    timer = "fixture-kindle-import.timer"
    path = "fixture-kindle-import.path"
    triggers = (timer, path)

    def __init__(self, owner_root):
        def unit(filename):
            parser = ConfigParser(interpolation=None, strict=True)
            with (owner_root / "systemd" / filename).open() as stream:
                parser.read_file(stream)
            return parser

        # Confirm the actual pinned owner unit roles before constructing the
        # synthetic graph. Do not assume an idle oneshot or stop/restart it.
        assert unit("kindle-ftp-import.service")["Service"]["Type"] == "oneshot"
        assert unit("kindle-postbox.service")["Service"]["Type"] == "simple"
        assert unit("kindle-ftp-import.timer")["Timer"]["Unit"] == "kindle-ftp-import.service"
        assert unit("kindle-ftp-import.path")["Path"]["Unit"] == "kindle-ftp-import.service"
        self.plan = {self.worker: [], self.daemon: [],
                     self.timer: [self.worker], self.path: [self.worker]}
        self.states = {name: "active" for name in self.plan}
        # An inactive timer/path/daemon must not be enabled by recovery.
        self.states[self.path] = "inactive"
        self.effects = []

    def observe(self, name):
        # Simulate natural completion only after both source triggers have
        # quiesced. The real importer is exercised on the restored copy below.
        if (name == self.worker and self.states[name] == "active"
                and all(self.states[t] == "inactive" for t in self.triggers)):
            self.states[name] = "inactive"
            self.effects.append(("natural-completion", name))
        return self.states[name]

    def stop(self, name):
        assert name != self.worker
        self.effects.append(("stop", name))
        self.states[name] = "inactive"

    def start(self, name):
        assert name != self.worker
        self.effects.append(("start", name))
        self.states[name] = "active"

    def verify_restored(self):
        assert self.states == {self.worker: "inactive", self.daemon: "active",
                               self.timer: "active", self.path: "inactive"}
        assert self.effects == [
            ("stop", self.timer), ("stop", self.daemon),
            ("natural-completion", self.worker), ("start", self.daemon),
            ("start", self.timer),
        ]


def compose(owner_root, root, *, scenario):
    supervisor = load("box_supervisor", ROOT / "scripts/recovery-supervisor.py")
    quiescence = load("box_quiescence", ROOT / "scripts/recovery-quiescence.py")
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
    book(dev / "library/complete.epub", b"other edition" if scenario == "collision" else b"complete")
    book(dev / "backup/complete.epub", b"historical")
    extensions = (".epub",)
    postbox.update_manifest(dev / "manifest.json", dev / "library", extensions, False)

    # Synthetic completed-upload records are supplied by the fixture producer,
    # not generated by inspecting a live inbox. The independent prerequisite
    # binds the exact receipt to this fixture boundary.
    boundary = "a" * 64
    complete = {"schema_version": 1, "scope": "kindle-ftp-completion",
                "boundary_id": boundary, "completed": {
                    "pending.epub": {"sha256": hashlib.sha256(b"pending").hexdigest(), "size": 7},
                    "complete.epub": {"sha256": hashlib.sha256(b"complete").hexdigest(), "size": 8},
                }}
    raw = json.dumps(complete, sort_keys=True).encode()
    receipt = kindle / "upload-completion.json"
    receipt.write_bytes(raw)
    receipt.chmod(0o600)
    (config / "producer-boundary.json").write_text(json.dumps({
        "completion_sha256": hashlib.sha256(raw).hexdigest(), "completion_boundary_id": boundary}))
    if scenario == "pending":
        book(kindle / "inbox/old.epub.part", b"unfinished")
    elif scenario == "missing":
        receipt.unlink()
    elif scenario == "mismatch":
        book(kindle / "inbox/pending.epub", b"changed")
    elif scenario not in ("compatible", "collision"):
        raise ValueError("unknown fixture scenario")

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
        binding = json.loads((prior["system-rebuild"]["config"] / "producer-boundary.json").read_text())
        evidence = verifier.verify(stage, extensions=policy, now=now, **binding)
        assert evidence["status"] == "kindle-replay-stage-verified"
        assert evidence["owner_manifest_verified"] and evidence["replay_conflict_free"]
        assert evidence["upload_completion_binding_verified"] is True
        assert evidence["producer_completion_attested"] is False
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
        assert verifier.verify(replay, extensions=policy, now=now, **binding)["pending_imports"] == 0
        assert (replay / "public/pending.epub").read_bytes() == b"pending"
        assert (replay / "inbox/pending.epub").read_bytes() == b"pending"
        assert (replay / "devices" / device / "backup/complete.epub").read_bytes() == b"historical"
        assert not (stage / "public/pending.epub").exists()
        return True

    adapter = supervisor.OwnerAdapter("kindle-postbox", "owner-contract", capture, restore)
    destination = root / "generation"
    manager = KindleFixtureManager(owner_root)

    @contextmanager
    def kindle_scope(directory, attempt):
        with quiescence.pause(directory, attempt=attempt, plan=manager.plan,
                              allowed=set(manager.plan), adapter=manager,
                              proof=FixtureProof(), drain_only={manager.worker}) as proof:
            yield proof

    kwargs = dict(
        source_root=source, inventory=inventory, dependencies=dependencies,
        sources={"config": config}, owner_adapters={"kindle-state": adapter},
        scopes={"system-rebuild": fixture_scope, "kindle-replay": kindle_scope},
        verifiers={"system-rebuild": lambda restored, deps:
                   (restored["config"] / "extensions").read_text() == ".epub",
                   "kindle-replay": verify_group},
    )
    if scenario != "compatible":
        reasons = {"collision": "ambiguous-replay-path", "pending": "pending-upload-marker",
                   "missing": "completion-receipt-binding-required", "mismatch": "completion-receipt-content-mismatch"}
        try:
            supervisor.stage_fixture_generation(destination, **kwargs)
        except verifier.Deferred as exc:
            assert str(exc) == reasons[scenario]
        else:
            raise AssertionError("ambiguous owner replay was sealed")
        assert (destination / "system-rebuild/receipt.json").is_file()
        assert not (destination / "kindle-replay/receipt.json").exists()
        assert not (destination / "receipt.json").exists()
        assert not (root / "replay").exists()
        expected = b"other edition" if scenario == "collision" else b"complete"
        assert (dev / "library/complete.epub").read_bytes() == expected
    else:
        result = supervisor.stage_fixture_generation(destination, **kwargs)
        assert result["fixture_selected_graph_verified"] is True
        assert result["order"] == ["system-rebuild", "kindle-replay"]
        for key in ("production_last_good", "backup_admitted", "production_inventory_complete",
                    "restore_verified", "install_authorized", "boot_tested"):
            assert result[key] is False
        assert hashlib.sha256((destination / "receipt.json").read_bytes()).hexdigest() == result["receipt_sha256"]
        assert not (kindle / "public/pending.epub").exists()
    manager.verify_restored()
    journal = json.loads((destination / "kindle-replay/quiescence.json").read_text())
    assert journal["status"] == "reconciled"
    assert manager.worker not in journal["stop_intent"]


def main(owner_root):
    assert os.geteuid() != 0 and {name for _, name in socket.if_nameindex()} == {"lo"}
    for scenario in ("compatible", "collision", "pending", "missing", "mismatch"):
        with tempfile.TemporaryDirectory(prefix="box-kindle-") as tmp:
            compose(owner_root, Path(tmp).resolve(), scenario=scenario)
    print("Kindle owner recovery: explicit synthetic producer completion, fixture drain, trigger restoration, seal, replay/no-op, conflict and incomplete-upload deferral")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
