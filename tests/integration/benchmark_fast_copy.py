"""Run with PYTHONPATH=tests from either checkout. Logical process I/O only."""
import time,statistics
from pathlib import Path
from test_recovery_installed import InstalledTests
def io():
 return {k:int(v) for k,v in (l.split(':') for l in Path('/proc/self/io').read_text().splitlines())}
for mode in ('manual','scheduled'):
 runs=[]
 for i in range(6):
  t=InstalledTests()
  t.setUp()
  try:
   (t.f.w.root/'probe.bin').write_bytes(b'Z'*(16<<20))
   start=io();a=time.monotonic()
   t.run_live_cli(mode)
   elapsed=time.monotonic()-a;end=io()
   runs.append([round(elapsed*1000,1)]+[end[k]-start[k] for k in ('rchar','wchar','syscr','syscw')])
  finally:t.doCleanups()
 print(mode, list(map(statistics.median,zip(*runs[1:]))),flush=True)
