from contextlib import contextmanager
import fcntl
import importlib.util
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT/"scripts"/(name+".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

system = load("recovery-system-admission")


class PackageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.paths = [self.root/"frontend", self.root/"dpkg"]
        for path in self.paths:
            path.touch(mode=0o600)

    def held(self):
        return system._hold_package_locks(self.paths, uid=os.geteuid(),
            safe_parent=lambda *args: None, observe_locks=lambda: Path("/proc/locks").read_text() or "empty")

    def test_real_posix_exclusion_and_release(self):
        # Use a distinct process, since POSIX locks belong to processes.
        with self.held() as held:
            self.assertTrue(held.recheck()["root_package_lock_held"])
            child = os.fork()
            if child == 0:
                fd = os.open(self.paths[0], os.O_RDWR)
                try:
                    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    os._exit(0)
                os._exit(1)
            self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 0)
        with self.assertRaises(ValueError):
            held.recheck()
        with self.held() as again:
            self.assertTrue(again.recheck()["root_package_lock_held"])

    def test_replaced_inode_rejected(self):
        with self.assertRaises(ValueError):
            with self.held():
                self.paths[1].rename(self.root/"old")
                self.paths[1].touch(mode=0o600)

    def test_lost_posix_lock_is_not_an_open_fd(self):
        with self.assertRaises(ValueError):
            with self.held() as held:
                os.close(os.open(self.paths[0], os.O_RDONLY))
                held.recheck()

    def test_missing_file_is_not_created(self):
        self.paths[1].unlink()
        with self.assertRaises(FileNotFoundError):
            with self.held():
                self.fail()
        self.assertFalse(self.paths[1].exists())


class BudgetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.stage = Path(self.tmp.name).resolve()
        self.budget = system.ResourceBudget(min_memory_bytes=1024, cpu_some_avg10=30,
            io_some_avg10=20, io_full_avg10=10, memory_full_avg10=5,
            required_bytes=1000, reserve_bytes=500, required_inodes=10, reserve_inodes=5)
        self.data = {"/proc/meminfo":"MemAvailable: 2048 kB\n"}
        for item in ("cpu", "io", "memory"):
            self.data["/proc/pressure/"+item] = "some avg10=1.00 avg60=0.50 avg300=0.10 total=12\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n"
        self.fs = SimpleNamespace(f_bavail=10, f_frsize=512, f_favail=30)

    def observe(self, **kw):
        return self.budget.observe(self.stage, read=self.data.__getitem__, statvfs=lambda _:self.fs, **kw)

    def test_measured_budget_and_recheck(self):
        observed = self.observe(initial=True)
        self.assertTrue(observed["private_staging_storage_verified"])
        self.assertFalse(observed["whole_box_admitted"])
        self.assertFalse(observed["power_verified"])
        self.fs.f_bavail = 1
        self.assertTrue(self.observe(initial=False, binding=observed["staging_binding"])["resource_pressure_clear"])
        with self.assertRaises(ValueError):
            self.observe(initial=True)

    def test_pressure_and_memory_fail_closed(self):
        original = self.data["/proc/pressure/io"]
        self.data["/proc/pressure/io"] = original.replace("avg10=1.00", "avg10=99.0")
        with self.assertRaises(ValueError):
            self.observe(initial=True)
        self.data["/proc/pressure/io"] = original
        self.data["/proc/meminfo"] = "MemTotal: 500 kB\n"
        with self.assertRaises(ValueError):
            self.observe(initial=True)

    def test_inode_budget_and_invalid_binding(self):
        self.fs.f_favail = 3
        with self.assertRaises(ValueError):
            self.observe(initial=True)
        self.fs.f_favail = 25
        with self.assertRaises(ValueError):
            self.observe(binding=(0,0))


if __name__ == "__main__":
    unittest.main()
