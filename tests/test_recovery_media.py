import copy
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("media", ROOT / "scripts/recovery-media.py")
media = importlib.util.module_from_spec(spec)
spec.loader.exec_module(media)


def device(path, devno, *, kind="disk", size=1000, **kwargs):
    return {"path": path, "maj:min": devno, "type": kind, "size": size,
            "tran": None, "ro": False, "model": None, "serial": None, "fstype": None,
            "uuid": None, "partuuid": None, "mountpoints": [None], **kwargs}


class MediaTests(unittest.TestCase):
    def setUp(self):
        self.policy = {"schema_version": 1, "box_id": "gway-001", "size_bytes": 64000000000,
                       "model": "Synthetic USB Reader", "reader_serial": "synthetic-reader",
                       "partitions": [
                           {"number": 1, "size_bytes": 500000000, "fstype": "vfat",
                            "uuid": "1234-abcd", "partuuid": "12345678-01"},
                           {"number": 2, "size_bytes": 63000000000, "fstype": "ext4",
                            "uuid": "11111111-2222-3333-4444-555555555555", "partuuid": "12345678-02"}
                       ]}
        self.card = device("/dev/sdb", "8:16", size=self.policy["size_bytes"], tran="usb",
                           model=self.policy["model"], serial=self.policy["reader_serial"],
                           children=[device("/dev/sdb" + str(row["number"]), "8:" + str(16 + row["number"]),
                                            kind="part", size=row["size_bytes"], fstype=row["fstype"],
                                            uuid=row["uuid"].upper(), partuuid=row["partuuid"])
                                     for row in self.policy["partitions"]])
        root = device("/dev/mmcblk0", "179:0", children=[
            device("/dev/mmcblk0p2", "179:2", kind="part", mountpoints=["/"])])
        unlock = device("/dev/sda", "8:0", tran="usb", children=[
            device("/dev/sda1", "8:1", kind="part", mountpoints=["/mnt/bastion-unlock"])])
        self.obs = {"blockdevices": [root, unlock, self.card]}

    def match(self):
        return media.match(self.policy, self.obs)

    def test_exact_card_match_is_not_admission(self):
        result = self.match()
        self.assertEqual(result["device"], "/dev/sdb")
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["last_good_preserved"])
        self.assertFalse(result["capacity_verified"])
        self.assertEqual(media.recheck(result, self.policy, self.obs), result)
        self.assertNotIn("device", media.redacted(result))
        self.assertNotIn("partition_device_numbers", media.redacted(result))

    def test_reader_size_and_model_alone_never_identify_card(self):
        self.card["children"][0]["uuid"] = "abcd-9876"
        with self.assertRaisesRegex(ValueError, "unique enrolled card"):
            self.match()

    def test_cloned_ids_even_on_other_device_reject(self):
        self.obs["blockdevices"][0]["children"][0]["uuid"] = self.policy["partitions"][1]["uuid"]
        with self.assertRaisesRegex(ValueError, "duplicated"):
            self.match()

    def test_mount_swap_readonly_and_unknown_state_reject(self):
        row = self.card["children"][1]
        for change in ({"mountpoints": ["/mnt/card"]}, {"mountpoints": ["[SWAP]"]},
                       {"mountpoints": []}, {"ro": True}):
            before = dict(row)
            row.update(change)
            with self.assertRaises(ValueError):
                self.match()
            row.clear()
            row.update(before)

    def test_protected_card_rejected(self):
        self.obs["blockdevices"][1]["children"][0]["mountpoints"] = [None]
        self.card["children"][1]["mountpoints"] = ["/mnt/bastion-unlock"]
        with self.assertRaisesRegex(ValueError, "protected device"):
            self.match()

    def test_incomplete_root_or_unlock_observation_reject(self):
        self.obs["blockdevices"][1]["children"][0]["mountpoints"] = [None]
        with self.assertRaisesRegex(ValueError, "unresolved"):
            self.match()

    def test_changed_kernel_binding_requires_new_review(self):
        prior = self.match()
        self.card["path"] = "/dev/sdc"
        self.card["maj:min"] = "8:32"
        for n, row in enumerate(self.card["children"], 1):
            row["path"] = "/dev/sdc" + str(n)
            row["maj:min"] = "8:" + str(32 + n)
        self.assertEqual(self.match()["device"], "/dev/sdc")
        with self.assertRaisesRegex(ValueError, "binding changed"):
            media.recheck(prior, self.policy, self.obs)

    def test_protected_kernel_binding_change_requires_new_review(self):
        prior = self.match()
        self.obs["blockdevices"][1]["children"][0]["maj:min"] = "8:3"
        with self.assertRaisesRegex(ValueError, "binding changed"):
            media.recheck(prior, self.policy, self.obs)

    def test_changed_or_ambiguous_topology_reject(self):
        prior = self.match()
        self.card["children"].append(device("/dev/sdb3", "8:19", kind="part"))
        with self.assertRaises(ValueError):
            media.recheck(prior, self.policy, self.obs)
        self.card["children"].pop()
        self.obs["blockdevices"].append(copy.deepcopy(self.card))
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.match()
