"""B46: public TRY manifest declarations are inert proposal data only."""
import base64
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from core import vnext_migration as migration
from scripts.run_workload_adapter import main

RAW = (Path(__file__).parent / "fixtures" / "try-workload-cfe92d7.json").read_bytes()
WORKLOAD = "yanhul/try"
FIXTURE_BLOB = "3ad6279ef585cc7ee19448863ba58c581a9b45f6"


class TryManifestProposalTests(unittest.TestCase):
    def test_pinned_public_manifest_is_proposal_data(self):
        import hashlib
        self.assertEqual(hashlib.sha1(b"blob " + str(len(RAW)).encode() + b"\0" + RAW).hexdigest(), FIXTURE_BLOB)
        result = migration.manifest_data(WORKLOAD, RAW)
        self.assertEqual(result["verification_classes"], json.loads(RAW)["verification_classes"])
        self.assertEqual(migration.CAPABILITY_ROUTES["try.research@1"][2], "PROPOSAL_ONLY")
        self.assertEqual(migration.VERIFICATION["try.research@1"],
                         {"regression_tests", "locked_validation", "locked_oos", "provenance"})

    def test_unknown_class_still_rejected(self):
        altered = json.loads(RAW)
        altered["verification_classes"].append("unreviewed_claim")
        with self.assertRaisesRegex(ValueError, "verification classes"):
            migration.manifest_data(WORKLOAD, json.dumps(altered).encode())

    def test_case_variant_still_rejected(self):
        altered = json.loads(RAW)
        altered["verification_classes"].append("oos")
        with self.assertRaisesRegex(ValueError, "verification classes"):
            migration.manifest_data(WORKLOAD, json.dumps(altered).encode())

    def test_extra_class_not_allowed_for_other_workload(self):
        altered = json.loads(RAW)
        altered.update(owner="ptn1411/skill", capability="software.audit@1",
                       terminal_states=["PASS"], verification_classes=["provenance", "locked_dataset"])
        with self.assertRaisesRegex(ValueError, "verification classes"):
            migration.manifest_data("ptn1411/skill", json.dumps(altered).encode())

    def test_old_catalog_declarations_still_admitted(self):
        altered = json.loads(RAW)
        altered["verification_classes"] = ["regression_tests", "locked_validation", "locked_oos", "provenance"]
        self.assertEqual(migration.manifest_data(WORKLOAD, json.dumps(altered).encode()), altered)

    def test_proposal_payload_exact_bytes_only(self):
        payload = migration.proposal_data(WORKLOAD, "reference-test", "a" * 64, RAW, b"# inert fixture\n")
        proposal_body = {**payload, "store":"fixture", "tenant":"fixture", "project":"fixture",
                       "manifest":base64.b64encode(RAW).decode(),
                       "adapter":base64.b64encode(b"# inert fixture\n").decode()}
        self.assertEqual(migration.verify_proposal(proposal_body), payload)
        self.assertNotIn("verification_classes", payload)
        proposal_body["manifest"] = base64.b64encode(RAW.rstrip()).decode()
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            migration.verify_proposal(proposal_body)

    def test_legacy_cli_remains_blocked_and_never_runs_adapter(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "aios").mkdir()
            (root / "aios/workload.json").write_bytes(RAW)
            marker = root / "executed"
            (root / "aios/adapter.py").write_text(
                f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n")
            out = io.StringIO()
            with patch("sys.argv", ["run_workload_adapter.py", "--workload-id", WORKLOAD,
                                   "--execution-id", "fixture", "--cwd", d, "--problem",
                                   "inert fixture", "--emit-artifacts", "--", "python", "aios/adapter.py"]), contextlib.redirect_stdout(out):
                rc = main()
            result = json.loads(out.getvalue())
            self.assertEqual(rc, 2)
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(result["classification"], "UNMIGRATED_PROPOSAL")
            self.assertEqual(result["authority"], "NONE")
            self.assertEqual(base64.b64decode(result["proposal"]["manifest"]), RAW)
            self.assertFalse(marker.exists())


if __name__ == "__main__":
    unittest.main()
