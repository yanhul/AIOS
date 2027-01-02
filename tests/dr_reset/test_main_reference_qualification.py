"""B47: the reference qualification must run on the exact main push, too."""
from pathlib import Path
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[2]
EXACT = ("${{ github.event_name == 'push' && "
         "(github.ref == 'refs/heads/main' || github.ref == 'refs/heads/dot/aios-dr-reset') }}")


class MainReferenceQualificationTests(unittest.TestCase):
    def test_exact_push_scope_includes_main_without_opening_untrusted_triggers(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        triggers = workflow.get("on", workflow.get(True))
        self.assertIn("main", triggers["push"]["branches"])
        self.assertIn("dot/aios-dr-reset", triggers["push"]["branches"])
        job = workflow["jobs"]["vnext-os-qualification"]
        self.assertEqual(job["if"], EXACT)

    def test_reference_job_stays_disposable_and_read_only(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        job = workflow["jobs"]["vnext-os-qualification"]
        self.assertEqual(workflow["permissions"], {"contents": "read"})
        self.assertEqual(job.get("permissions", workflow["permissions"]), {"contents": "read"})
        self.assertEqual(job["runs-on"], "ubuntu-latest")
        self.assertEqual(job["name"], "vnext-os-qualification (reference only)")
        step_text = str(job["steps"])
        self.assertIn("scripts.dr_reset_os_e2e", step_text)
        self.assertIn("scripts.dr_reset_ssh_e2e", step_text)
        self.assertNotIn("secrets.", step_text)


if __name__ == "__main__":
    unittest.main()
