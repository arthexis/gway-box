"""Run only with the pinned provider wheel installed in a disposable environment."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from gway_agent_ops.nonblocking import submit
from gway_agent_ops.dispatch import timestamp
from gway_agent_ops.reporting import enqueue

ADAPTER = Path(__file__).resolve().parents[2] / "scripts/agentops-dispatch.py"
AT = "2025-01-01T00:00:00.000000Z"
FIRST, LATER = "owner/demo#1", "owner/demo#2"


class FreshDispatch(unittest.TestCase):
    def test_next_request_without_inventory(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp).resolve()
            old = timestamp()
            cmd = [sys.executable, "-IB", str(ADAPTER), "restore", str(target)]
            for partial in (["--identities", "1"], [str(target / "missing")]):
                self.assertNotEqual(subprocess.run(cmd + partial, capture_output=True).returncode, 0)
                self.assertFalse(list(target.iterdir()))
            receipt = json.loads(subprocess.check_output(cmd))
            self.assertEqual(receipt["status"], "initialized")
            self.assertFalse(receipt["automatic_resume"])
            self.assertFalse(receipt["activation_authorized"])
            runner = Mock(return_value=Mock(returncode=0))
            with patch("gway_agent_ops.nonblocking.resolve", return_value={"labels": []}), \
                    patch("gway_agent_ops.nonblocking._launch_prerequisites", return_value="/fixture"):
                self.assertEqual(submit(FIRST, old, state_dir=target, runner=runner)["state"], "discarded")
                runner.assert_not_called()
                from gway_agent_ops import mcp_stdio
                def incoming(*args, **kwargs):
                    return submit(*args, **kwargs, state_dir=target, runner=runner)
                with patch("gway_agent_ops.dispatch.DEFAULT_STATE", target), patch.object(
                        mcp_stdio, "issue_submit", incoming):
                    reply = mcp_stdio.call_tool("submit", dict(ref=FIRST, at=old, execution_mode="automatic"))
                new = reply["at"]
                self.assertGreater(new, receipt["cutoff"])
                self.assertEqual(reply["state"], "requested")
                self.assertEqual(submit(FIRST, new, state_dir=target, runner=runner)["state"], "already_requested")
                runner.assert_called_once()
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)


class OfflineDispatch(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.source = self.base / "source"
        self.source.mkdir(mode=0o700)
        enqueue(FIRST, AT, state_dir=self.source, status="finished", exit_code=0, local_only=True)
        self.backup = self.capture(self.source, "backup")

    def call(self, *args, ok=True):
        p = subprocess.run([sys.executable, "-IB", str(ADAPTER), *map(str, args)],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0 if ok else 1, p.stdout + p.stderr)
        row = json.loads(p.stdout)
        self.assertIs(row["activation_authorized"], False)
        if not ok:
            self.assertEqual(row["status"], "unverified")
        return row

    def capture(self, source, name):
        archive = self.base / name
        result = self.call("capture", source, archive)
        self.assertEqual(result["status"], "inventory_captured")
        return archive, result["sha256"], result["identities"]

    def restore(self, target, later, ok=True):
        archive, digest, count = self.backup
        return self.call("restore", target, archive, "--sha256", digest, "--identities", count,
                         "--cutover", later[0], "--cutover-sha256", later[1],
                         "--cutover-identities", later[2], ok=ok)

    def test_cutover_includes_later_request_on_original_and_empty_destination(self):
        original = self.backup[0].read_bytes()
        enqueue(LATER, AT, state_dir=self.source, status="interrupted", local_only=True)
        later = self.capture(self.source, "cutover")
        self.assertEqual((self.backup[2], later[2]), (1, 2))
        other = self.base / "new-node"
        other.mkdir(mode=0o700)
        for target in (other, self.source, other):
            result = self.restore(target, later)
            self.assertEqual(result["status"], "replay_suppressed")
            self.assertIs(result["automatic_resume"], False)
            self.assertIs(result["independent_review_required"], True)
            runner = Mock(side_effect=AssertionError)
            for issue in (FIRST, LATER):
                self.assertEqual(submit(issue, AT, state_dir=target, runner=runner)["reason"],
                                 "effect_unknown")
            runner.assert_not_called()
        self.assertEqual(self.backup[0].read_bytes(), original)

    def test_incomplete_same_size_cutover_and_corruption(self):
        isolated = self.base / "other"
        isolated.mkdir(mode=0o700)
        enqueue(LATER, AT, state_dir=isolated, status="finished", exit_code=0, local_only=True)
        incomplete = self.capture(isolated, "incomplete")
        target = self.base / "target"
        target.mkdir(mode=0o700)
        for evidence in (self.backup, incomplete, (incomplete[0], "0"*64, 1)):
            self.restore(target, evidence, ok=False)
        self.assertEqual(list(target.iterdir()), [])
        self.call("capture", self.source, self.backup[0], ok=False)

    def test_missing_history_is_indistinguishable_from_an_unused_source(self):
        source = self.base / "unused"
        source.mkdir(mode=0o700)
        for label in ("unused", "rolled-back"):
            if label == "rolled-back":
                self.source.rename(self.base / "retained")
                self.source.mkdir(mode=0o700)
                source = self.source
            row = self.call("capture", source, self.base / (label + ".evidence"), ok=False)
            self.assertEqual(row, dict(resource="agentops-dispatch", status="unverified",
                                       activation_authorized=False))

    def test_empty_import_and_wrong_receipt_count(self):
        empty = self.base / "empty"
        empty.mkdir(mode=0o700)
        archive, digest, _ = self.capture(self.source, "second")
        self.restore(empty, (archive, digest, 0), ok=False)
        self.restore(empty, (archive, digest, 2), ok=False)
        self.assertEqual(list(empty.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
