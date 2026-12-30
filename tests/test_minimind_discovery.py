"""Regression probes for source-only discovery; never import or execute MiniMind."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts/check_minimind_capability.py"
SOURCE = (
    "README.md", "model/model_minimind.py", "dataset/lm_dataset.py",
    "trainer/train_agent.py", "trainer/rollout_engine.py", "eval_llm.py",
    "trainer/train_pretrain.py", "trainer/train_full_sft.py", "model/tokenizer.json",
)
DATA = ("dataset/pretrain_t2t_mini.jsonl", "dataset/sft_t2t_mini.jsonl")
WEIGHTS = ("out/full_sft_768.pth", "out/agent_768.pth")


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.env = {"PATH": os.environ["PATH"], "HOME": self.temp.name,
                    "LC_ALL": "C", "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CONFIG_GLOBAL": "/dev/null", "PYTHONDONTWRITEBYTECODE": "1"}
        for name in SOURCE:
            self.put(name, "not executing this fixture\n")
        # Source check is against actual Git objects, but no provider is executed.
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "source fixture")
        self.pin = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args],
                                       env=self.env, text=True)

    def put(self, name, content="x"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def check(self, *, production=False, pin=True):
        env = dict(self.env)
        if pin:
            env["MINIMIND_EXPECTED_REV"] = self.pin
        args = [sys.executable, str(CHECK), "--root", str(self.root)]
        if production:
            args.append("--require-available")
        p = subprocess.run(args, cwd=ROOT, env=env, capture_output=True, text=True,
                           timeout=20)
        return p.returncode, json.loads(p.stdout)["MINIMIND_CAPABILITY_CHECK"]

    def test_real_source_layout_no_data_or_weights(self):
        rc, receipt = self.check()
        self.assertEqual(rc, 0)
        self.assertEqual(receipt["status"], "INCONCLUSIVE")
        self.assertEqual(receipt["discovery"]["source"], "PINNED_MATCH")
        self.assertEqual(receipt["discovery"]["training_data"], "MISSING")
        self.assertEqual(receipt["discovery"]["weights"], "MISSING")
        self.assertEqual(receipt["discovery"]["runtime"], "NOT_VERIFIED")
        self.assertEqual(self.check(production=True)[0], 2)

    def test_complete_looking_files_never_certify_runtime(self):
        for name in DATA + WEIGHTS + ("model.py", "dataset.py"):
            self.put(name)
        rc, receipt = self.check(production=True)
        self.assertEqual(rc, 2)
        self.assertEqual(receipt["status"], "INCONCLUSIVE")
        self.assertEqual(receipt["discovery"]["training_data"], "PRESENT_UNVERIFIED")
        self.assertEqual(receipt["discovery"]["weights"], "PRESENT_UNVERIFIED")
        self.assertEqual(receipt["discovery"]["runtime"], "NOT_VERIFIED")

    def test_custom_adapter_cannot_bypass_production_gate(self):
        fake = self.root / "fake.py"
        flag = self.root / "fake-executed"
        fake.write_text(f"from pathlib import Path; Path({str(flag)!r}).touch()")
        p = subprocess.run([sys.executable, str(CHECK), "--root", str(self.root),
                            "--adapter", str(fake), "--require-available"],
                           cwd=ROOT, env=self.env, capture_output=True, text=True, timeout=20)
        self.assertNotEqual(p.returncode, 0)
        self.assertFalse(flag.exists())
        self.assertIn("built-in MiniMind", p.stderr)

    def test_wrong_pin_blocks(self):
        self.pin = "0" * 40
        rc, receipt = self.check()
        self.assertEqual(receipt["status"], "BLOCKED")
        self.assertEqual(receipt["discovery"]["source"], "REVISION_MISMATCH")

    def test_modified_source_blocks_even_if_head_matches(self):
        self.put("model/model_minimind.py", "modified")
        rc, receipt = self.check()
        self.assertEqual(receipt["status"], "BLOCKED")
        self.assertEqual(receipt["discovery"]["source"], "CONTENT_MISMATCH")

    def test_unpinned_source_cannot_be_qualified(self):
        rc, receipt = self.check(pin=False)
        self.assertEqual(receipt["status"], "BLOCKED")
        self.assertEqual(receipt["discovery"]["source"], "UNPINNED")

    def test_directory_cannot_satisfy_source_file(self):
        path = self.root / "dataset/lm_dataset.py"
        path.unlink()
        path.mkdir()
        rc, receipt = self.check()
        self.assertEqual(receipt["status"], "BLOCKED")
        self.assertEqual(receipt["discovery"]["source"], "MISSING_OR_UNSAFE")

    def test_symlink_source_cannot_satisfy_pin(self):
        path = self.root / "model/model_minimind.py"
        path.unlink()
        path.symlink_to(self.root / "README.md")
        rc, receipt = self.check()
        self.assertEqual(receipt["status"], "BLOCKED")
        self.assertEqual(receipt["discovery"]["source"], "MISSING_OR_UNSAFE")


if __name__ == "__main__":
    unittest.main()
