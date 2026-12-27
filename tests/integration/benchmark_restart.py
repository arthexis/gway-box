"""PYTHONPATH=tests python3 -B tests/integration/benchmark_restart.py.

Disposable source in /dev/shm and a separate temporary destination. Measure
only root rsync wall time and literal bytes, excluding admission and pruning.
"""
import shutil
import statistics

from test_transfer_resume import Restart

if __name__ == "__main__":
    if not shutil.which("rsync"):
        raise SystemExit("rsync required")
    results = []
    for _ in range(6):
        fixture = Restart()
        try:
            elapsed = fixture.run_case("assembly",size=16 << 20)
            first, retry = fixture.stats
            results.append([first[0]*1000,first[1],retry[0]*1000,retry[1],elapsed*1000])
        finally:
            fixture.doCleanups()
    print("first_ms literal_bytes retry_ms literal_bytes retry_cli_ms")
    print(*[round(statistics.median(values),2) for values in zip(*results[1:])])
