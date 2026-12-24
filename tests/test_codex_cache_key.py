import importlib.util
from pathlib import Path
import unittest

SCRIPT = Path(__file__).resolve().parent / "integration/codex_cache_key.py"
spec = importlib.util.spec_from_file_location("codex_cache_key", SCRIPT)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class CacheKeyTests(unittest.TestCase):
    def test_exact_identity_and_all_inputs(self):
        env = dict(RUNNER_OS="Linux", RUNNER_ARCH="X64", ImageOS="ubuntu24",
                   ImageVersion="20261224.1")
        args = ["a"*40, b"lock", b"test", {"rustc": "1.95", "cargo": "1.95"}, env]
        key = m.make_key(*args)
        self.assertTrue(key.startswith("box-codex-target-v1-"))
        self.assertEqual(key, m.make_key(*args))
        replacements = {0:"b"*40, 1:b"new-lock", 2:b"new-test",
                        3:{"rustc":"1.96"}, 4:dict(env, ImageVersion="new")}
        for i, value in replacements.items():
            changed = list(args)
            changed[i] = value
            self.assertNotEqual(key, m.make_key(*changed))
        for field in env:
            changed = list(args)
            changed[4] = dict(env)
            del changed[4][field]
            self.assertEqual(m.make_key(*changed), "")

    def test_workflow_never_skips_native_test_or_saves_from_pr(self):
        workflow = (SCRIPT.parents[2]/".github/workflows/offline-contract.yml").read_text()
        native = workflow.split("  codex-native-offline:", 1)[1]
        self.assertIn("cargo test --locked --offline -p codex-thread-store --test box_native_history --no-run", native)
        self.assertIn("cargo test --locked --offline -p codex-thread-store --test box_native_history -- --nocapture", native)
        self.assertEqual(native.count("unshare --net -- runuser"), 2)
        self.assertNotIn("restore-keys:", native)
        save = native[native.index("      - name: Save trusted native build cache"):]
        self.assertIn("github.event_name == 'workflow_dispatch'", save)
        self.assertIn("github.ref == 'refs/heads/main'", save)
        self.assertIn("github.repository == 'arthexis/gway-box'", save)
        self.assertIn("steps.cache-bound.outputs.save == 'true'", save)
