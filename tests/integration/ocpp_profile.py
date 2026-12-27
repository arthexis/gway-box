"""Disposable application-owned fixtures, no manager, network, charger or block device."""
from pathlib import Path
import importlib.util
import tempfile
import json
from unittest.mock import Mock
import test_recovery_fleet as profiles
from unittest.mock import patch
import unittest

from ocpp_csms.evidence import backup
from ocpp_csms.evidence.store import EventStore
from ocpp_discover import handoff, redirect


def module(name):
    path = Path(__file__).resolve().parents[2]/"scripts"/(name+".py")
    spec = importlib.util.spec_from_file_location(name,path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


adapter = module("recovery-ocpp")


class Laboratory(unittest.TestCase):
    def test_owner_round_trip(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            stage, replay = root/"stage",root/"replay"
            stage.mkdir(mode=0o700)
            replay.mkdir(mode=0o700)
            with self.assertRaises(ValueError):
                adapter.Discovery(handoff,root,stage,stage)
            with self.assertRaises(ValueError):
                adapter.Evidence(backup,None,root,root,stage,30)
            storage = root/"storage"
            active = storage/"schemas"/str(backup.CURRENT_SCHEMA_VERSION)
            store = EventStore(active)
            transaction = store.commit_start("fixture",dict(connector_id=1,id_tag="fixture",
                meter_start=0,timestamp="2026-12-16T00:00:00Z"))
            lock = root/"deploy.lock"
            lock.touch(mode=0o600)
            db = adapter.Evidence(backup,module("restore-sqlite").restore,storage,stage,replay,30)
            with patch.object(backup,"_owner_deploy_lock",return_value=lock), patch.object(
                    backup,"active_storage",return_value=store.data_dir) as observation:
                pin = db.capture()
                self.assertGreaterEqual(observation.call_count,2)
            store.commit_transaction_evidence("fixture","StopTransaction",dict(
                transaction_id=transaction,meter_stop=100,timestamp="2026-12-16T00:01:00Z"))
            with self.assertRaises(ValueError):
                db.restore("0"*64)
            self.assertFalse(db.verify())
            db.restore(pin)
            self.assertTrue(db.verify())
            self.assertEqual(backup.reconcile_snapshot(db.target,expected_sha256=pin)
                             ["open_or_uncertain_transactions"],1)
            state = root/"discover"
            receipt = redirect.RedirectReceipt(interface="eth0",listen_port=9000,
                source_ip="192.168.129.182",destination_ips=["203.0.113.10"],
                requests=[redirect.WebSocketRequest("203.0.113.10","cloud.example","/ocpp/TEST")],
                captured_at="2026-10-04T04:00:00+00:00")
            handoff.persist_discovered(state,receipt)
            discovery = adapter.Discovery(handoff,state,stage,replay)
            digest = discovery.capture()
            with self.assertRaises(ValueError):
                discovery.restore("0"*64)
            self.assertFalse(discovery.verify())
            discovery.restore(digest)
            self.assertTrue(discovery.verify())
            self.assertEqual(handoff.load_discovered(state),receipt)
            with self.assertRaises(RuntimeError):
                discovery.restore(digest)
            self.rehearse_profile(root,storage,lock,store,state)

    def rehearse_profile(self,root,storage,lock,store,state):
        fixture = profiles.Fleet()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        config = fixture.fx.config
        stage,replay = root/"capture2",root/"replay2"
        stage.mkdir(mode=0o700)
        replay.mkdir(mode=0o700)
        owners = {
            "ocpp-csms":adapter.Evidence(backup,module("restore-sqlite").restore,storage,stage,replay,30),
            "ocpp-discover":adapter.Discovery(handoff,state,stage,replay),
        }
        for name,owner in owners.items():
            methods = {"transactions":"owner-contract"} if name=="ocpp-csms" else {"adaptation":"owner-contract"}
            config["profile"]["required"].append(name)
            config["profile"]["resources"][name] = list(methods)
            config["probes"][name] = dict(installation=[name],state=[name])
            (fixture.system/name).touch()
            folder = fixture.root/"providers"/name
            folder.mkdir()
            package = Path(adapter.__file__).read_bytes()
            row = json.loads((fixture.fx.provider/"manifest.json").read_bytes())
            row.update(id=name,requires=[profiles.discovery.BASE],resources=methods,
                       package_sha256=profiles.sha(package))
            raw = json.dumps(row).encode()
            owner.methods = methods
            owner.pins = dict(package_sha256=profiles.sha(package),manifest_sha256=profiles.sha(raw))
            config["catalog"][name] = owner.pins
            (folder/"manifest.json").write_bytes(raw)
            (folder/"package").write_bytes(package)
        fixture.release()
        plan = fixture.run_plan()
        self.assertEqual(plan,fixture.run_plan("scheduled"))
        base = profiles.discovery.BASE
        owners[base] = Mock(pins=plan["pins"][base],methods={"boot":"stable-tree"})
        owners[base].verify.return_value = True
        with patch.object(backup,"_owner_deploy_lock",return_value=lock), patch.object(
                backup,"active_storage",return_value=store.data_dir):
            result = profiles.fleet.rehearse(plan,owners)
        self.assertEqual(set(result["exercised"]),set(owners))
        self.assertFalse(result["admitted"] or result["restore_verified"])


if __name__=="__main__":
    unittest.main()
