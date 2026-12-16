import fcntl
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("lock", root / "scripts/shared-maintenance-lock.py")
lock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lock)


class SharedLockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)
        self.fd = os.open(self.path, os.O_DIRECTORY | os.O_RDONLY)
        self.addCleanup(os.close, self.fd)
        self.uid = os.geteuid()

    def test_existing_cooperator_and_box_exclude_each_other(self):
        path = self.path / "maintenance.lock"
        other = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(lock.Busy):
                with lock._hold(self.fd, self.uid, 0):
                    self.fail("admitted")
            fcntl.flock(other, fcntl.LOCK_UN)
            with lock._hold(self.fd, self.uid, 0):
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertEqual(os.fstat(other).st_ino, path.stat().st_ino)
        finally:
            os.close(other)

    def test_uncertainty_blocks(self):
        (self.path / "maintenance.uncertain").touch()
        with self.assertRaises(ValueError):
            with lock._hold(self.fd, self.uid, 0):
                self.fail("admitted")

    def test_symlink_rejected(self):
        (self.path / "maintenance.lock").symlink_to("other")
        with self.assertRaises(OSError):
            with lock._hold(self.fd, self.uid, 0):
                self.fail("admitted")

    def test_hardlink_rejected(self):
        path = self.path / "maintenance.lock"
        path.touch(mode=0o600)
        os.link(path, self.path / "alias")
        with self.assertRaises(ValueError):
            with lock._hold(self.fd, self.uid, 0):
                self.fail("admitted")

    def test_insecure_mode_rejected(self):
        path = self.path / "maintenance.lock"
        path.touch()
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            with lock._hold(self.fd, self.uid, 0):
                self.fail("admitted")

    def test_wait_bounded(self):
        with self.assertRaises(ValueError):
            with lock._hold(self.fd, self.uid, 21):
                self.fail("admitted")


if __name__ == "__main__":
    unittest.main()
