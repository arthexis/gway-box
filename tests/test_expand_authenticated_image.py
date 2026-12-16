import hashlib
import importlib.util
import lzma
from pathlib import Path
import struct
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("expand",ROOT/"scripts/expand-authenticated-image.py")
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ExpandTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.source=self.root/"base.img.xz"
        self.target=self.root/"base.img"
        data=bytearray(32*512)
        data[510:512]=b"\x55\xaa"
        data[450]=0x0c
        struct.pack_into("<II",data,454,1,8)
        data[466]=0x83
        struct.pack_into("<II",data,470,9,23)
        data[512+510:512+512]=b"\x55\xaa"
        struct.pack_into("<H",data,512+11,512)
        data[512+82:512+85]=b"FAT"
        data[9*512+1080:9*512+1082]=b"\x53\xef"
        self.raw=bytes(data)
        self.source.write_bytes(lzma.compress(self.raw))

    def check(self,**kwargs):
        args={"compressed_digest":hashlib.sha256(self.source.read_bytes()).hexdigest(),
              "raw_digest":hashlib.sha256(self.raw).hexdigest(),"raw_size":len(self.raw)}
        args.update(kwargs)
        return module.expand(self.source,self.target,**args)

    def test_expanded_verified_without_overwrite(self):
        proof=self.check()
        self.assertEqual(self.target.read_bytes(),self.raw)
        self.assertFalse(proof["boot_tested"])
        self.assertFalse(proof["install_authorized"])
        with self.assertRaises(FileExistsError):
            self.check()

    def test_both_digests_required(self):
        for field in ("compressed_digest","raw_digest"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.check(**{field:"0"*64})
            self.assertFalse(self.target.exists())

    def test_expansion_bound(self):
        with self.assertRaises(ValueError):
            self.check(raw_size=4096)
        self.assertFalse(self.target.exists())

    def test_trailing_stream_rejected(self):
        self.source.write_bytes(self.source.read_bytes()+lzma.compress(b"extra"))
        with self.assertRaises(ValueError):
            self.check()
        self.assertFalse(self.target.exists())

    def test_wrong_layout_even_with_valid_hashes(self):
        self.raw=b"x"*len(self.raw)
        self.source.write_bytes(lzma.compress(self.raw))
        with self.assertRaises(ValueError):
            self.check()
        self.assertFalse(self.target.exists())
