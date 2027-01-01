import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

FULL_LOG = (b'2027-01-01T00:00:00Z ##[group]Run python -m pytest -q --strict-markers -rs --junitxml="$RUNNER_TEMP/aios-full-suite.xml"\n'
            b'2027-01-01T00:00:01Z 1 passed, 1 skipped, 1 error in 1.00s\n'
            b'2027-01-01T00:00:02Z ##[group]Run actions/upload-artifact@pin\n'
            b'2027-01-01T00:00:03Z 1 passed, 83 deselected in 2.00s\n')
SCRIPT = Path(__file__).resolve().parents[1] / "scripts/ci_workroom_evidence.py"


@pytest.fixture
def manifest(tmp_path):
    (tmp_path / "bundle").write_bytes(b"bundle")
    (tmp_path / "job.log").write_bytes(FULL_LOG)
    config = {"task": "fixture", "repo": "example/repo", "base": "a"*40,
              "candidate": "b"*40, "tree": "c"*40, "ciSha": "b"*40,
              "run": 123, "attempt": 1,
              "artifact": {"id": 456, "name": "aios-full-suite-"+"b"*40+"-1"},
              "junit": "tests.zip", "bundle": "bundle",
              "jobs": [{"name": "full-suite", "outcome": "success", "log": "job.log"}]}
    return config


XML = b'<testsuites><testsuite tests="3" failures="0" errors="1" skipped="1"><testcase name="a"/><testcase name="b"><skipped/></testcase><testcase name="c"><error/></testcase></testsuite></testsuites>'


def run(tmp_path, config, xml=XML, name="aios-full-suite.xml", bind=True):
    with zipfile.ZipFile(tmp_path / "tests.zip", "w") as archive:
        archive.writestr(name, xml)
    if bind:
        config["artifact"]["sha256"] = hashlib.sha256((tmp_path / "tests.zip").read_bytes()).hexdigest()
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(config))
    return subprocess.run([sys.executable, str(SCRIPT), str(path)], text=True, capture_output=True)


def test_cli_counts_hashes_and_identity(tmp_path, manifest):
    proc = run(tmp_path, manifest)
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout)
    h = result["handoff"]
    assert (h["checkedPass"], h["checkedSkip"], h["checkedFail"]) == (1, 1, 1)
    assert h["bundleSha256"] == hashlib.sha256(b"bundle").hexdigest()
    assert h["bundleBytes"] == 6
    assert result["ci"]["sha"] == manifest["candidate"]
    assert result["ci"]["jobs"][0]["logSha256"] == hashlib.sha256(FULL_LOG).hexdigest()


@pytest.mark.parametrize("xml", [XML.replace(b'tests="3"', b'tests="4"'), XML.replace(b'<error/>', b'<error/><failure/>'), b"<broken>", b'<!DOCTYPE x>'+XML])
def test_bad_xml_no_output(tmp_path, manifest, xml):
    proc = run(tmp_path, manifest, xml)
    assert proc.returncode == 2 and not proc.stdout


def test_wrong_member(tmp_path, manifest):
    assert run(tmp_path, manifest, name="wrong.xml").returncode == 2


@pytest.mark.parametrize("field", ["ciSha", "attempt"])
def test_wrong_metadata(tmp_path, manifest, field):
    manifest[field] = "d"*40 if field == "ciSha" else 2
    assert run(tmp_path, manifest).returncode == 2

@pytest.mark.parametrize("outcome", ["timed_out", "neutral", "action_required"])
def test_unsupported_workroom_job_outcomes(tmp_path, manifest, outcome):
    manifest["jobs"][0]["outcome"] = outcome
    assert run(tmp_path, manifest).returncode == 2


@pytest.mark.parametrize("outcome", ["success", "failure", "cancelled", "skipped", "unknown"])
def test_workroom_job_outcomes(tmp_path, manifest, outcome):
    manifest["jobs"][0]["outcome"] = outcome
    assert run(tmp_path, manifest).returncode == 0


@pytest.mark.parametrize("log", [
    FULL_LOG.replace(b"1 passed, 1 skipped, 1 error", b"2 passed, 1 skipped, 1 error"),
    FULL_LOG.replace(b"1 passed, 1 skipped, 1 error", b"1 passed, 1 skipped, 1 xfailed"),
    FULL_LOG.replace(b"1 passed, 1 skipped, 1 error in 1.00s", b"missing"),
    FULL_LOG + FULL_LOG,
    FULL_LOG.replace(b"1 passed, 1 skipped, 1 error in 1.00s",
                     b"1 passed, 1 skipped, 1 error in 1.00s\n1 passed, 1 skipped, 1 error in 1.00s"),
])
def test_reject_mismatched_unsupported_or_ambiguous_summary(tmp_path, manifest, log):
    (tmp_path / "job.log").write_bytes(log)
    proc = run(tmp_path, manifest)
    assert proc.returncode == 2 and not proc.stdout


def test_zip_digest_mismatch(tmp_path, manifest):
    manifest["artifact"]["sha256"] = "0"*64
    proc = run(tmp_path, manifest, bind=False)
    assert proc.returncode == 2 and "SHA256 mismatch" in proc.stderr and not proc.stdout
