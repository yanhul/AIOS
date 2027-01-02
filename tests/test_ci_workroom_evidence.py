import hashlib
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

FULL_LOG = (b'2027-01-01T00:00:00Z Complete job name: full-suite\n'
            b'2027-01-01T00:00:00Z ##[group]Run python -m pytest -q --strict-markers -rs --junitxml="$RUNNER_TEMP/aios-full-suite.xml"\n'
            b'2027-01-01T00:00:01Z 1 passed, 1 skipped, 1 error in 1.00s\n'
            b'2027-01-01T00:00:02Z ##[group]Run actions/upload-artifact@pin\n'
            b'2027-01-01T00:00:03Z Artifact aios-full-suite-' + b'b'*40 + b'-1 has been successfully uploaded! Final size is 123 bytes. Artifact ID is 456\n'
            b'2027-01-01T00:00:04Z 1 passed, 83 deselected in 2.00s\n')
SCRIPT = Path(__file__).resolve().parents[1] / "scripts/ci_workroom_evidence.py"


@pytest.fixture
def manifest(tmp_path):
    (tmp_path / "bundle").write_bytes(b"bundle")
    (tmp_path / "job.log").write_bytes(FULL_LOG)
    config = {"task": "fixture", "repo": "example/repo", "base": "a"*40,
              "candidate": "b"*40, "tree": "c"*40, "ciSha": "b"*40,
              "run": 123, "attempt": 1,
              "artifact": {"id": 456, "run": 123, "attempt": 1, "name": "aios-full-suite-"+"b"*40+"-1"},
              "junit": "tests.zip", "bundle": "bundle",
              "jobs": [{"name": "full-suite", "outcome": "failure", "log": "job.log",
                        "id": 1, "run": 123, "attempt": 1, "headSha": "b"*40,
                        "carriedForward": False, "logSha256": hashlib.sha256(FULL_LOG).hexdigest()}]}
    return config


XML = b'<testsuites><testsuite tests="3" failures="0" errors="1" skipped="1"><testcase name="a"/><testcase name="b"><skipped/></testcase><testcase name="c"><error/></testcase></testsuite></testsuites>'


PASSED_LOG = FULL_LOG.replace(b"1 passed, 1 skipped, 1 error", b"2 passed, 1 skipped")
PASSED_XML = XML.replace(b'errors="1"', b'errors="0"').replace(b"<error/>", b"")


def set_passing_pytest(tmp_path, config):
    (tmp_path / "job.log").write_bytes(PASSED_LOG)
    config["jobs"][0]["logSha256"] = hashlib.sha256(PASSED_LOG).hexdigest()


def run(tmp_path, config, xml=XML, name="aios-full-suite.xml", bind=True, log_digest=True):
    with zipfile.ZipFile(tmp_path / "tests.zip", "w") as archive:
        archive.writestr(name, xml)
    digest = hashlib.sha256((tmp_path / "tests.zip").read_bytes()).hexdigest()
    if bind:
        config["artifact"]["sha256"] = digest
    path_log = tmp_path / "job.log"
    old = path_log.read_bytes()
    if log_digest and config["jobs"][0]["logSha256"] == hashlib.sha256(old).hexdigest():
        old = re.sub(rb"^.*SHA256 digest of uploaded artifact zip is [a-f0-9]{64}\n", b"", old, flags=re.M)
        updated = re.sub(rb"^(.*Artifact aios-full-suite-.*has been successfully uploaded!.*)$",
                         lambda m: b"SHA256 digest of uploaded artifact zip is " + digest.encode() + b"\n" + m[0], old, flags=re.M)
        path_log.write_bytes(updated)
        config["jobs"][0]["logSha256"] = hashlib.sha256(updated).hexdigest()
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
    assert result["ci"]["jobs"][0]["logSha256"] == hashlib.sha256((tmp_path / "job.log").read_bytes()).hexdigest()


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
    if outcome == "success":
        set_passing_pytest(tmp_path, manifest)
    assert run(tmp_path, manifest, PASSED_XML if outcome == "success" else XML).returncode == 0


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
    manifest["jobs"][0]["logSha256"] = hashlib.sha256(log).hexdigest()
    proc = run(tmp_path, manifest)
    assert proc.returncode == 2 and not proc.stdout


def test_zip_digest_mismatch(tmp_path, manifest):
    manifest["artifact"]["sha256"] = "0"*64
    proc = run(tmp_path, manifest, bind=False)
    assert proc.returncode == 2 and "SHA256 mismatch" in proc.stderr and not proc.stdout

def test_same_counts_different_attempt_rejects(tmp_path, manifest):
    manifest["attempt"] = manifest["artifact"]["attempt"] = manifest["jobs"][0]["attempt"] = 2
    manifest["artifact"]["name"] = manifest["artifact"]["name"][:-1] + "2"
    proc = run(tmp_path, manifest)
    assert proc.returncode == 2 and "artifact upload" in proc.stderr


def test_artifact_log_id_mismatch(tmp_path, manifest):
    manifest["artifact"]["id"] = 789
    assert run(tmp_path, manifest).returncode == 2


@pytest.mark.parametrize("key,value", [
    ("id", True), ("run", 124), ("attempt", 2), ("headSha", "a"*40),
    ("carriedForward", True), ("logSha256", "0"*64),
])
def test_job_provenance_mismatch(tmp_path, manifest, key, value):
    manifest["jobs"][0][key] = value
    assert run(tmp_path, manifest).returncode == 2


def test_prior_success_explicitly_labeled(tmp_path, manifest):
    manifest["attempt"] = 2
    manifest["jobs"][0].update(carriedForward=True, outcome="success")
    set_passing_pytest(tmp_path, manifest)
    other = b"2027-01-01T00:00:00Z Complete job name: other\n"
    (tmp_path / "other.log").write_bytes(other)
    manifest["jobs"].append(dict(manifest["jobs"][0], id=2, name="other", attempt=2, carriedForward=False,
                                 log="other.log", logSha256=hashlib.sha256(other).hexdigest()))
    proc = run(tmp_path, manifest, PASSED_XML)
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout)
    assert result["ci"]["jobs"][0]["name"] == "full-suite (carried from attempt 1)"
    assert result["ci"]["jobs"][1]["name"] == "other"
    assert "attempt 1 of 2" in result["handoff"]["checkedScope"]
    for label in [result["handoff"]["checkedScope"], *(job["name"] for job in result["ci"]["jobs"])]:
        assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _.()/-]{0,119}", label)


@pytest.mark.parametrize("change", [{"carriedForward": False}, {"outcome": "failure"}])
def test_prior_job_requires_explicit_success(tmp_path, manifest, change):
    manifest["attempt"] = 2
    manifest["jobs"][0].update(carriedForward=True, outcome="success")
    set_passing_pytest(tmp_path, manifest)
    manifest["jobs"][0].update(change)
    assert run(tmp_path, manifest, PASSED_XML).returncode == 2


def test_full_suite_attempt_must_match_artifact(tmp_path, manifest):
    manifest["attempt"] = manifest["jobs"][0]["attempt"] = 2
    proc = run(tmp_path, manifest)
    assert proc.returncode == 2 and "attempt disagrees" in proc.stderr


def test_duplicate_job_ids_rejected(tmp_path, manifest):
    manifest["jobs"].append(dict(manifest["jobs"][0], name="other"))
    assert run(tmp_path, manifest).returncode == 2

def test_job_name_in_raw_log_must_match(tmp_path, manifest):
    bad = FULL_LOG.replace(b"Complete job name: full-suite", b"Complete job name: unrelated")
    (tmp_path / "job.log").write_bytes(bad)
    manifest["jobs"][0]["logSha256"] = hashlib.sha256(bad).hexdigest()
    assert run(tmp_path, manifest).returncode == 2

@pytest.mark.parametrize("name", ["bad;label", "bad[label]", "_bad", "a"*121])
def test_wr8_rejects_unsupported_job_label(tmp_path, manifest, name):
    data = f"Complete job name: {name}\n".encode()
    (tmp_path / "extra.log").write_bytes(data)
    manifest["jobs"].append(dict(manifest["jobs"][0], name=name, id=2, log="extra.log",
                                 logSha256=hashlib.sha256(data).hexdigest()))
    proc = run(tmp_path, manifest)
    assert proc.returncode == 2 and "incompatible with Workroom" in proc.stderr


def test_prior_label_length_includes_suffix(tmp_path, manifest):
    name = "a" * 110
    data = f"Complete job name: {name}\n".encode()
    (tmp_path / "extra.log").write_bytes(data)
    manifest["attempt"] = 2
    manifest["jobs"][0].update(carriedForward=True, outcome="success")
    set_passing_pytest(tmp_path, manifest)
    manifest["jobs"].append(dict(manifest["jobs"][0], name=name, id=2, log="extra.log",
                                 logSha256=hashlib.sha256(data).hexdigest()))
    proc = run(tmp_path, manifest, PASSED_XML)
    assert proc.returncode == 2 and "incompatible with Workroom" in proc.stderr


@pytest.mark.parametrize("patch", [
    {"task": "B39 audit: CI evidence"}, {"task": "B39 kiểm thử"},
    {"task": "a"*121}, {"repo": "example/repo/extra"}, {"repo": "example repo"},
])
def test_incompatible_snapshot_labels_refused(tmp_path, manifest, patch):
    manifest.update(patch)
    proc = run(tmp_path, manifest)
    assert proc.returncode == 2 and not proc.stdout


def test_javascript_safe_run_bound(tmp_path, manifest):
    for value in [9007199254740991, 9007199254740992]:
        manifest["run"] = manifest["artifact"]["run"] = manifest["jobs"][0]["run"] = value
        proc = run(tmp_path, manifest)
        if value == 9007199254740991:
            assert proc.returncode == 0, proc.stderr
        else:
            assert proc.returncode == 2 and not proc.stdout


def test_workroom_jobs_bound(tmp_path, manifest):
    for i in range(2, 32):
        name = f"test-{i}"
        data = f"Complete job name: {name}\n".encode()
        file = f"job-{i}.log"
        (tmp_path / file).write_bytes(data)
        manifest["jobs"].append(dict(manifest["jobs"][0], id=i, name=name,
                                     log=file, logSha256=hashlib.sha256(data).hexdigest()))
        if i == 30:
            proc = run(tmp_path, manifest)
            assert proc.returncode == 0, proc.stderr
    proc = run(tmp_path, manifest)
    assert proc.returncode == 2 and not proc.stdout


def test_workroom_bundle_count_bound(tmp_path, manifest):
    for size in [10000000, 10000001]:
        with (tmp_path / "bundle").open("wb") as stream:
            stream.truncate(size)
        proc = run(tmp_path, manifest)
        if size == 10000000:
            assert proc.returncode == 0, proc.stderr
        else:
            assert proc.returncode == 2 and not proc.stdout


def test_workroom_serialized_size_bound(tmp_path, manifest):
    manifest["repo"] = "a"*33000 + "/repo"
    proc = run(tmp_path, manifest)
    assert proc.returncode == 2 and not proc.stdout


def test_workroom_maximum_valid_task_label(tmp_path, manifest):
    manifest["task"] = "a"*120
    proc = run(tmp_path, manifest)
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("outcome", ["failure", "cancelled", "skipped", "unknown"])
def test_non_success_full_suite_preserves_pytest_error_evidence(tmp_path, manifest, outcome):
    manifest["jobs"][0]["outcome"] = outcome
    proc = run(tmp_path, manifest)
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout)
    assert result["handoff"]["checkedFail"] == 1
    assert result["ci"]["jobs"][0]["outcome"] == outcome


def test_successful_full_suite_cannot_report_pytest_errors(tmp_path, manifest):
    manifest["jobs"][0]["outcome"] = "success"
    proc = run(tmp_path, manifest)
    assert proc.returncode == 2 and not proc.stdout
    assert "full-suite marked success but pytest reports 1 failures/errors" in proc.stderr


def test_successful_full_suite_cannot_report_pytest_failures(tmp_path, manifest):
    manifest["jobs"][0]["outcome"] = "success"
    failed_log = FULL_LOG.replace(b"1 error in", b"1 failed in")
    (tmp_path / "job.log").write_bytes(failed_log)
    manifest["jobs"][0]["logSha256"] = hashlib.sha256(failed_log).hexdigest()
    failed_xml = XML.replace(b'failures="0" errors="1"', b'failures="1" errors="0"').replace(b"<error/>", b"<failure/>")
    proc = run(tmp_path, manifest, failed_xml)
    assert proc.returncode == 2 and not proc.stdout
    assert "full-suite marked success but pytest reports 1 failures/errors" in proc.stderr


@pytest.mark.parametrize("outcome", ["success", "failure"])
def test_zero_pytest_failures_allow_success_or_later_gate_failure(tmp_path, manifest, outcome):
    manifest["jobs"][0]["outcome"] = outcome
    set_passing_pytest(tmp_path, manifest)
    proc = run(tmp_path, manifest, PASSED_XML)
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout)
    assert (result["handoff"]["checkedPass"], result["handoff"]["checkedSkip"], result["handoff"]["checkedFail"]) == (2, 1, 0)
    assert result["ci"]["jobs"][0]["outcome"] == outcome
