import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT=Path(__file__).resolve().parent/"integration/ci_timing.py"

class CITimingTests(unittest.TestCase):
    def test_suite_retains_outcomes_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);report=root/"timing.json"
            (root/"test_fixture.py").write_text("import unittest\nclass Example(unittest.TestCase):\n def test_pass(self): pass\n def test_fail(self): self.fail('secret fixture value')\n @unittest.skip('fixture')\n def test_skip(self): pass\n")
            result=subprocess.run([sys.executable,str(SCRIPT),"suite","--output",str(report),"--label","fixture","--start-dir",str(root)],capture_output=True,text=True)
            self.assertEqual(result.returncode,1)
            data=json.loads(report.read_text())
            self.assertEqual(data["tests_run"],3)
            self.assertEqual({row["outcome"] for row in data["tests"]},{"passed","failed","skipped"})
            self.assertTrue(all(row["elapsed_ms"]>=0 for row in data["tests"]))
            self.assertNotIn("secret fixture value",report.read_text())
    def test_phase_preserves_exit_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"phase.json"
            for status in (0,7):
                result=subprocess.run([sys.executable,str(SCRIPT),"phase","--output",str(path),"--label","fixture","--",sys.executable,"-c",f"raise SystemExit({status})"],capture_output=True)
                self.assertEqual(result.returncode,status)
                data=json.loads(path.read_text())
                self.assertEqual(data["exit_code"],status)
                self.assertGreaterEqual(data["elapsed_ms"],0)
