"""Small, deterministic cases for the offline CI evidence reader."""
import hashlib
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts import ci_workroom_evidence as evidence


class CIWorkroomLogLimits(unittest.TestCase):
    def test_exact_limit_is_accepted_and_larger_log_is_refused(self):
        candidate = "b" * 40
        log = (
            "Complete job name: full-suite\n"
            + evidence.FULL_STEP + "\n"
            + "1 passed in 1.00s\n"
            + "##[group]Run actions/upload-artifact@pin\n"
            + f"Artifact aios-full-suite-{candidate}-1 has been successfully uploaded! Final size is 123 bytes. Artifact ID is 456\n"
        ).encode()
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            (directory / "bundle").write_bytes(b"bundle")
            with zipfile.ZipFile(directory / "tests.zip", "w") as archive:
                archive.writestr("aios-full-suite.xml",
                    b'<testsuites><testsuite tests="1" skipped="0" errors="0" failures="0"><testcase name="a"/></testsuite></testsuites>')
            config = {
                "task": "evidence", "repo": "example/repo",
                "base": "a" * 40, "candidate": candidate, "tree": "c" * 40,
                "ciSha": candidate, "run": 123, "attempt": 1,
                "artifact": {
                    "id": 456, "run": 123, "attempt": 1,
                    "name": f"aios-full-suite-{candidate}-1",
                    "sha256": hashlib.sha256((directory / "tests.zip").read_bytes()).hexdigest(),
                },
                "junit": "tests.zip", "bundle": "bundle",
                "jobs": [{"name":"full-suite", "outcome":"success", "log":"job.log",
                          "id":1, "run":123, "attempt":1, "headSha":candidate,
                          "carriedForward":False}],
            }
            def convert(data):
                (directory / "job.log").write_bytes(data)
                config["jobs"][0]["logSha256"] = hashlib.sha256(data).hexdigest()
                return evidence.convert(config, directory)
            log = log.replace(b"Artifact aios-full-suite-", b"SHA256 digest of uploaded artifact zip is " + config["artifact"]["sha256"].encode() + b"\nArtifact aios-full-suite-")
            with patch.object(evidence, "MAX_LOG_BYTES", len(log), create=True):
                result = convert(log)
                self.assertEqual(result["handoff"]["checkedPass"], 1)
                with self.assertRaisesRegex(ValueError, "log exceeds size limit"):
                    convert(log + b"\n")
