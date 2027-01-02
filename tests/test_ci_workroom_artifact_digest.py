"""Verify the digest printed by the same artifact upload step."""
import unittest
from scripts import ci_workroom_evidence as evidence


class CIArtifactDigest(unittest.TestCase):
    def test_digest_bound_to_exact_upload(self):
        artifact = {"name": "aios-full-suite-" + "b" * 40 + "-1", "id": 456, "sha256": "a" * 64}
        digest = "SHA256 digest of uploaded artifact zip is " + artifact["sha256"] + "\n"
        upload = f"Artifact {artifact['name']} has been successfully uploaded! Final size is 123 bytes. Artifact ID is 456\n"
        step = "##[group]Run actions/upload-artifact@pin\n"
        evidence.check_artifact_upload((step + digest + upload + step + digest.replace("a" * 64, "c" * 64)).encode(), artifact)
        for log in (step + upload,
                    step + digest.replace("a" * 64, "c" * 64) + upload,
                    step + digest + digest + upload,
                    step + digest + step + upload):
            with self.subTest(log=log):
                with self.assertRaisesRegex(ValueError, "ZIP digest"):
                    evidence.check_artifact_upload(log.encode(), artifact)
