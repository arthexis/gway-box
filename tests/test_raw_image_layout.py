import hashlib
import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("layout",ROOT/"scripts/verify-raw-image-layout.py")
layout=importlib.util.module_from_spec(spec)
spec.loader.exec_module(layout)


class LayoutTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.image=Path(t.name)/"base.img"
        self.data=bytearray(32*512)
        self.data[510:512]=b"\x55\xaa"
        self.data[450]=0x0c
        struct.pack_into("<II",self.data,454,1,8)
        self.data[466]=0x83
        struct.pack_into("<II",self.data,470,9,23)
        self.data[512+510:512+512]=b"\x55\xaa"
        struct.pack_into("<H",self.data,512+11,512)
        self.data[512+82:512+85]=b"FAT"
        self.data[9*512+1080:9*512+1082]=b"\x53\xef"

    def check(self):
        self.image.write_bytes(self.data)
        return layout.inspect_raw_image(self.image,hashlib.sha256(self.data).hexdigest())

    def test_markers_only(self):
        result=self.check()
        self.assertEqual(result["partition_count"],2)
        self.assertFalse(result["os_identity_verified"])
        self.assertFalse(result["boot_tested"])

    def test_partition_overlap(self):
        struct.pack_into("<I",self.data,470,8)
        with self.assertRaises(ValueError):
            self.check()

    def test_partition_outside_image(self):
        struct.pack_into("<I",self.data,474,24)
        with self.assertRaises(ValueError):
            self.check()

    def test_bad_ext_marker(self):
        self.data[9*512+1080]=0
        with self.assertRaises(ValueError):
            self.check()

    def test_bad_fat_marker(self):
        self.data[512+82]=0
        with self.assertRaises(ValueError):
            self.check()

    def test_wrong_digest_and_symlink(self):
        self.check()
        with self.assertRaises(ValueError):
            layout.inspect_raw_image(self.image,"0"*64)
        link=self.image.with_name("alias.img")
        link.symlink_to(self.image)
        with self.assertRaises(OSError):
            layout.inspect_raw_image(link,hashlib.sha256(self.data).hexdigest())
