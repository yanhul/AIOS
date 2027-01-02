"""Verify the digest printed by the same artifact upload step."""
import unittest
from scripts import ci_workroom_evidence as evidence


class CIArtifactDigest(unittest.TestCase):
    def setUp(self):
        self.artifact = {"name": "aios-full-suite-" + "b" * 40 + "-1", "id": 456, "sha256": "a" * 64}
        self.digest = "SHA256 digest of uploaded artifact zip is " + self.artifact["sha256"] + "\n"
        self.upload = f"Artifact {self.artifact['name']} has been successfully uploaded! Final size is 123 bytes. Artifact ID is 456\n"
        self.step = "##[group]Run actions/upload-artifact@pin\n"

    def check(self, log):
        evidence.check_artifact_upload(log.encode(), self.artifact)

    def assert_digest_rejected(self, log):
        with self.assertRaisesRegex(ValueError, "ZIP digest"):
            self.check(log)

    def test_digest_bound_to_exact_upload(self):
        self.check(self.step + self.digest + self.upload + self.step + self.digest.replace("a" * 64, "c" * 64))

    def test_missing_digest_rejected(self):
        self.assert_digest_rejected(self.step + self.upload)

    def test_mismatched_digest_rejected(self):
        self.assert_digest_rejected(self.step + self.digest.replace("a" * 64, "c" * 64) + self.upload)

    def test_ambiguous_digest_rejected(self):
        self.assert_digest_rejected(self.step + self.digest + self.digest + self.upload)

    def test_previous_step_digest_rejected(self):
        self.assert_digest_rejected(self.step + self.digest + self.step + self.upload)
