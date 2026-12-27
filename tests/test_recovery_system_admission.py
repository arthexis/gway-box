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


class ActivityTests(unittest.TestCase):
    """Deterministic kernel-counter fixtures: no actual pressure is generated."""
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.stage=Path(self.tmp.name).resolve()
        self.t=100.0
        self.cpu=[1000,0,500,8000,100,0,0,0]
        self.vm={"pgmajfault":10,"pswpin":0,"pswpout":0,"pgscan_direct":0}
        self.devnos=sorted({(os.major(d),os.minor(d)) for d in
                           (self.stage.stat().st_dev,os.stat("/").st_dev)})
        self.disk_busy=100
        self.disk_weight=200
        self.inflight=0
        self.running=1
        self.blocked=0
        self.advance_hook=lambda:None
        self.limits={"cpu_busy_pct":60,"cpu_iowait_pct":10,"disk_busy_pct":60,
                     "disk_queue":3,"runnable_per_cpu":3,"blocked_tasks":0,
                     "major_faults_per_second":5,"swap_pages_per_second":0,
                     "direct_reclaim_pages_per_second":0}
        self.fs=SimpleNamespace(f_bavail=100000, f_frsize=512, f_favail=10000)
        self.kw={"min_memory_bytes":1024,"required_bytes":1000,"reserve_bytes":100,
                 "required_inodes":10,"reserve_inodes":5}
        self.budget=system.ResourceBudget(**self.kw,pressure_mode="activity",activity_limits=self.limits)

    def read(self,path):
        if path=="/proc/meminfo":
            return "MemAvailable: 2048 kB\n"
        if path=="/proc/stat":
            return ("cpu0 "+" ".join(str(v) for v in self.cpu)+"\n"
                    +f"procs_running {self.running}\nprocs_blocked {self.blocked}\n")
        if path=="/proc/vmstat":
            return "\n".join(f"{k} {v}" for k,v in self.vm.items())+"\n"
        if path=="/proc/diskstats":
            return "\n".join(f"{a} {b} disk{i} 1 0 1 0 1 0 1 0 {self.inflight} {self.disk_busy} {self.disk_weight}"
                             for i,(a,b) in enumerate(self.devnos))+"\n"
        raise system.Deferred("PSI unavailable")

    def advance(self,seconds):
        self.t+=seconds
        self.cpu=[v+d for v,d in zip(self.cpu,[10,0,10,80,0,0,0,0])]
        self.disk_busy+=100
        self.disk_weight+=100
        self.advance_hook()

    def observe(self,**kw):
        return self.budget.observe(self.stage,read=self.read,statvfs=lambda _:self.fs,
                 clock=lambda:self.t,sleep=self.advance,**kw)

    def paging_windows(self, windows, *, spare=system.PAGING_HEADROOM):
        # High swap occupancy is deliberately constant across all samples.
        self.budget.min_memory = 1024**3
        self.available = self.budget.min_memory + spare
        read = self.read
        def synthetic(path):
            if path == "/proc/meminfo":
                return (f"MemAvailable: {self.available // 1024} kB\n"
                        "SwapTotal: 4194304 kB\nSwapFree: 996147 kB\n")
            return read(path)
        self.read = synthetic
        self.windows = 0
        def advance():
            row = windows[self.windows]
            self.windows += 1
            if callable(row):
                row()
            else:
                for name, delta in row.items():
                    self.vm[name] += delta
        self.advance_hook = advance

    def test_spare_ram_isolated_activity_needs_one_clear_confirmation(self):
        self.paging_windows([{"pswpin": 1}, {}, {"pswpout": 1}, {}, {"pgscan_direct": 1}, {}, {}])
        for windows in (2, 4, 6, 7):
            self.t += 15
            self.assertTrue(self.observe()["resource_pressure_clear"])
            self.assertEqual(self.windows, windows)
            self.assertIsNone(self.budget.activity.rejected)

    def test_two_adjacent_breaches_pause_and_recovery_requires_clear_sample(self):
        self.paging_windows([{"pswpin": 1}, {"pgscan_direct": 1}, {"pswpout": 1}, {}])
        with self.assertRaises(system.PagingDeferred) as error:
            self.observe()
        self.assertEqual(system.pressure_sample(error.exception)["reason"], "pgscan_direct")
        self.assertEqual(self.windows, 2)
        self.t += 1
        with self.assertRaises(system.PagingDeferred):
            self.observe()
        self.assertEqual(self.windows, 3)
        self.t += 2
        self.assertTrue(self.observe()["resource_pressure_clear"])

    def test_rate_uses_kernel_page_size(self):
        with patch.object(system.os, "sysconf", return_value=65536):
            self.paging_windows([{"pswpin": 1}, {}, {"pswpin": 2}])
            self.assertTrue(self.observe()["resource_pressure_clear"])
            self.t += 15
            with self.assertRaises(system.SwapReadDeferred):
                self.observe()
            self.assertEqual(self.windows, 3)

    def test_no_confirmation_without_spare_ram(self):
        self.paging_windows([{"pswpout": 1}], spare=system.PAGING_HEADROOM - 1024)
        with self.assertRaises(system.PagingDeferred):
            self.observe()

    def test_confirmation_requires_headroom_throughout(self):
        self.paging_windows([{"pswpin": 1}, lambda: setattr(self, "available", self.available-1024)])
        with self.assertRaises(system.SwapReadDeferred):
            self.observe()
        self.assertIsNotNone(self.budget.activity.rejected)

    def test_confirmation_cannot_bypass_memory_floor(self):
        self.paging_windows([{"pswpin": 1}, lambda: setattr(self, "available", 0)])
        with self.assertRaisesRegex(system.Deferred, "available memory") as error:
            self.observe()
        self.assertNotIsInstance(error.exception, system.LoadPressure)

    def test_high_combined_rate_or_major_faults_pause_immediately(self):
        self.paging_windows([{"pswpin": 9, "pswpout": 8, "pgscan_direct": 1}])
        with patch.object(system.os, "sysconf", return_value=4096):
            with self.assertRaises(system.PagingDeferred):
                self.observe()
        self.assertEqual(self.windows, 1)
        self.budget.activity = system.ActivityGuard(self.limits)
        self.paging_windows([{"pgmajfault": 6, "pswpin": 1}])
        with self.assertRaises(system.PagingDeferred):
            self.observe()

    def test_capacity_precedes_confirmation(self):
        self.paging_windows([{"pswpin": 1}])
        self.fs.f_favail = 0
        with self.assertRaisesRegex(system.Deferred, "capacity"):
            self.observe()

    def test_confirmation_rejects_counter_reset_and_new_disk_pressure(self):
        self.paging_windows([{"pswpin": 1}, {"pswpin": -1}])
        with self.assertRaisesRegex(system.Deferred, "counter reset"):
            self.observe()
        self.budget.activity = system.ActivityGuard(self.limits)
        self.paging_windows([{"pswpin": 1}, lambda: setattr(self, "disk_busy", 10000)])
        with self.assertRaisesRegex(system.LoadPressure, "block activity"):
            self.observe()

    def test_explicit_alternative_without_psi(self):
        first=self.observe(initial=True)
        self.assertEqual(first["pressure_mode"],"activity")
        self.assertTrue(first["resource_pressure_clear"])
        self.assertFalse(first["whole_box_admitted"])
        self.t+=0.1
        self.assertTrue(self.observe(binding=first["staging_binding"])["resource_pressure_clear"])
        self.advance(1.1)
        self.assertTrue(self.observe()["resource_pressure_clear"])
        self.advance(5)
        before=self.t
        self.assertTrue(self.observe()["resource_pressure_clear"])
        self.assertGreater(self.t,before+1)

    def test_absent_psi_does_not_fall_back(self):
        self.budget=system.ResourceBudget(**self.kw,cpu_some_avg10=30,io_some_avg10=20,
                        io_full_avg10=10,memory_full_avg10=5)
        with self.assertRaises(system.Deferred): self.observe(initial=True)
        with self.assertRaises(ValueError):
            system.ResourceBudget(**self.kw,pressure_mode="activity",activity_limits=self.limits,
                                  cpu_some_avg10=30)

    def test_cpu_activity_limit(self):
        self.advance_hook=lambda:self.cpu.__setitem__(0,self.cpu[0]+1000)
        with self.assertRaises(system.Deferred): self.observe(initial=True)

    def test_cpu_headroom_uses_weighted_aggregate_not_single_core_veto(self):
        before = ({"cpu0": (0,)*8, "cpu1": (0,)*8}, {}, self.vm.copy(),
                  {(8, 0, "disk"): (0, 0, 0)})
        def after(a, b):
            return ({"cpu0": a, "cpu1": b}, {}, self.vm.copy(),
                    {(8, 0, "disk"): (0, 0, 0)})
        # One fully busy core, one idle: 50% aggregate at a 60% limit.
        system._activity_delta(before, after((100,0,0,0,0,0,0,0),
                                             (0,0,0,100,0,0,0,0)), 1.05, self.limits)
        # Unequal sample tick counts: weighted 66.7%, not a mean of 50%.
        with self.assertRaisesRegex(system.Deferred, "aggregate CPU"):
            system._activity_delta(before, after((100,0,0,0,0,0,0,0),
                                                 (0,0,0,50,0,0,0,0)), 1.05, self.limits)
        with self.assertRaisesRegex(system.Deferred, "aggregate CPU"):
            system._activity_delta(before, after((95,0,0,5,0,0,0,0),
                                                 (90,0,0,10,0,0,0,0)), 1.05, self.limits)
        # Individual I/O wait remains an independent veto.
        with self.assertRaisesRegex(system.Deferred, "I/O wait"):
            system._activity_delta(before, after((0,0,0,80,20,0,0,0),
                                                 (0,0,0,100,0,0,0,0)), 1.05, self.limits)

    def test_rejected_sample_proves_only_continuity(self):
        self.advance_hook = lambda: self.vm.update(pswpin=1)
        with self.assertRaises(system.SwapReadDeferred):
            self.observe(initial=True)
        self.t += 0.2
        self.vm["pswpin"] = 0
        with self.assertRaisesRegex(system.Deferred, "counter reset"):
            self.observe(initial=True)
        self.vm["pswpin"] = 1
        self.devnos.append((999,999))
        with self.assertRaisesRegex(system.Deferred, "topology changed"):
            self.observe(initial=True)
        self.devnos.pop()
        start = self.t
        result = self.observe(initial=True)
        self.assertTrue(result["initial_budget_verified"])
        self.assertGreaterEqual(self.t-start, 1)
        self.assertIsNone(self.budget.activity.rejected)

    def test_only_isolated_swap_reads_are_eligible_for_resampling(self):
        def cold():
            self.vm["pswpin"] += 1
        self.advance_hook = cold
        with self.assertRaises(system.SwapReadDeferred):
            self.observe(initial=True)
        self.t += 0.2
        for key in ("pswpout", "pgscan_direct", "pgmajfault"):
            def combined():
                cold()
                self.vm[key] += 10
            self.advance_hook = combined
            with self.assertRaises(system.Deferred) as failure:
                self.observe(initial=True)
            self.assertNotIsInstance(failure.exception, system.SwapReadDeferred)
            self.t += 0.2
        def busy_disk():
            cold()
            self.disk_weight += 100000
        self.advance_hook = busy_disk
        with self.assertRaisesRegex(system.Deferred, "block activity"):
            self.observe(initial=True)

    def test_paging_evidence_reports_deltas_and_memory_floor_is_hard(self):
        def cold():
            self.vm["pswpin"]+=6
            self.vm["pgmajfault"]+=8
        self.advance_hook=cold
        with self.assertRaises(system.PagingDeferred) as error:
            self.observe(initial=True)
        result=system.pressure_sample(error.exception)
        self.assertEqual(result["reason"],"pgmajfault+pswpin")
        self.assertEqual(result["sample_us"],1050000)
        self.assertEqual(result["available_bytes"],2048*1024)
        self.assertEqual((result["pgmajfault"],result["pswpin"]),(8,6))
        self.budget.min_memory=2049*1024
        with self.assertRaisesRegex(system.Deferred,"available memory") as failure:
            self.observe(initial=True)
        self.assertNotIsInstance(failure.exception,system.LoadPressure)

    def test_exact_paging_counters_and_capacity_precedence(self):
        for key,flags in (("pgmajfault",(True,False,False,False)),
                          ("pgscan_direct",(False,True,False,False)),
                          ("pswpout",(False,False,False,True))):
            def increase():
                self.vm[key]+=10
            self.advance_hook=increase
            with self.assertRaises(system.PagingDeferred) as error:
                self.observe(initial=True)
            self.assertEqual(error.exception.counters,flags)
            self.t+=1
        self.fs.f_favail=0
        with self.assertRaisesRegex(system.Deferred,"capacity") as error:
            self.observe(initial=True)
        self.assertNotIsInstance(error.exception,system.LoadPressure)

    def test_paging_disk_and_blocked_tasks(self):
        self.advance_hook=lambda:self.vm.__setitem__("pswpout",1)
        with self.assertRaises(system.Deferred): self.observe(initial=True)
        self.advance_hook=lambda:setattr(self,"disk_weight",self.disk_weight+100000)
        with self.assertRaises(system.Deferred): self.observe(initial=True)
        self.advance_hook=lambda:None
        self.blocked=1
        with self.assertRaises(system.Deferred): self.observe(initial=True)

    def test_counter_reset_or_topology_change_rejected_even_during_cache(self):
        self.observe(initial=True)
        self.t+=0.1
        self.cpu[0]=0
        with self.assertRaises(system.Deferred): self.observe()
        self.cpu[0]=100000
        self.devnos=[]
        with self.assertRaises(system.Deferred): self.observe()

    def test_missing_memory_activity_or_block_binding_denied(self):
        self.vm.pop("pgscan_direct")
        with self.assertRaises(system.Deferred): self.observe(initial=True)
        self.vm["pgscan_direct"]=0
        self.devnos=[(99999,99999)]
        with self.assertRaises(system.Deferred): self.observe(initial=True)

    def test_projection_requires_exact_complete_resource_and_peak(self):
        row={"capture_bytes":100,"restore_bytes":200,"temporary_bytes":300,
             "capture_inodes":2,"restore_inodes":3,"temporary_inodes":4}
        projection={"resources":{"a":row},"metadata_bytes":100,"metadata_inodes":2}
        config={**self.kw,"required_bytes":1000000,"required_inodes":1000}
        budget=system.ResourceBudget(**config,pressure_mode="activity",activity_limits=self.limits,
                                    capacity_projection=projection)
        base={"root":{"bytes":1000,"entries":3},"firmware":{"bytes":500,"entries":4}}
        result=budget.verify_projection({"a":{}},base,self.stage,statvfs=lambda _:self.fs)
        self.assertEqual(result["minimum_projected_inodes"],21)
        self.assertEqual(result["minimum_projected_bytes"],2400+21*512)
        consumed=budget.verify_projection({"a":{}},base,self.stage,
                        statvfs=lambda _:self.fs,consume_base=True)
        self.assertEqual(consumed["minimum_projected_inodes"],14)
        self.assertEqual(consumed["minimum_projected_bytes"],900+14*512)
        budget.required_bytes=consumed["minimum_projected_bytes"]
        budget.required_inodes=consumed["minimum_projected_inodes"]
        with self.assertRaises(system.Deferred):
            budget.verify_projection({"a":{}},base,self.stage,statvfs=lambda _:self.fs)
        budget.verify_projection({"a":{}},base,self.stage,statvfs=lambda _:self.fs,consume_base=True)
        budget.required_bytes=1000000
        budget.required_inodes=1000
        with self.assertRaises(system.Deferred):
            budget.verify_projection({"a":{},"b":{}},base,self.stage,statvfs=lambda _:self.fs)
        budget.required_bytes=1000
        with self.assertRaises(system.Deferred):
            budget.verify_projection({"a":{}},base,self.stage,statvfs=lambda _:self.fs)


if __name__ == "__main__":
    unittest.main()
