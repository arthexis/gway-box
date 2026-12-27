"""Disposable application-owned fixtures, no manager, network, charger or block device."""
from pathlib import Path
import importlib.util
import tempfile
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
            discovery.restore(digest)
            self.assertTrue(discovery.verify())
            self.assertEqual(handoff.load_discovered(state),receipt)
            with self.assertRaises(RuntimeError):
                discovery.restore(digest)


if __name__=="__main__":
    unittest.main()
