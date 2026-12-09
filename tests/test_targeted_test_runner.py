from __future__ import annotations

import json
import subprocess
from pathlib import Path

from scripts import targeted_test_runner


def _external_trust_context():
    return {
        "envelope": {},
        "trusted_public_key": b"p" * 32,
        "expected_key_id": "external-key-1",
        "expected_nonce": "n" * 32,
        "now": 100,
        "expected_project_id": 1,
        "expected_pipeline_id": 2,
        "expected_job_id": 3,
        "expected_commit_sha": "a" * 40,
        "expected_ref": "wip/test",
        "consume_nonce": lambda nonce: True,
    }


def _stub_verified_attestation(monkeypatch):
    monkeypatch.setattr(
        targeted_test_runner,
        "verify_signed_gitlab_trace_attestation",
        lambda *args, **kwargs: {"trusted_for_narrowing": True},
    )


def _completed(returncode: int, stdout: str = "ok\n"):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr="")


def test_unknown_fingerprint_runs_full_suite_only(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(
        targeted_test_runner.subprocess,
        "run",
        lambda command, **kwargs: (calls.append(command) or _completed(0)),
    )

    result = targeted_test_runner.run_targeted_then_full(
        tmp_path, tmp_path / "artifacts"
    )

    assert result["status"] == "PASS"
    assert result["selection"]["mode"] == "FULL_SUITE"
    assert len(calls) == 1
    assert calls[0] == ["python", "-m", "pytest", "-q"]
    assert json.loads((tmp_path / "artifacts/result.json").read_text())["status"] == "PASS"


def test_caller_supplied_trust_context_cannot_authorize_narrowing(tmp_path, monkeypatch):
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_worker.py").write_text("def test_x(): pass\\n", encoding="utf-8")
    failure_log = tmp_path / "previous.log"
    failure_log.write_text(
        "FAILED tests/test_worker.py::test_x - AssertionError: mismatch\\n",
        encoding="utf-8",
    )
    calls = []
    monkeypatch.setattr(
        targeted_test_runner.subprocess,
        "run",
        lambda command, **kwargs: (calls.append(command) or _completed(0)),
    )
    # Deliberately forged key/context/callback must be ignored by the runner.
    forged_context = {
        "envelope": {}, "trusted_public_key": b"p" * 32,
        "expected_key_id": "attacker-key", "expected_nonce": "n" * 64,
        "now": 100, "expected_project_id": 1, "expected_pipeline_id": 2,
        "expected_job_id": 3, "expected_commit_sha": "a" * 40,
        "expected_ref": "wip/test", "consume_nonce": lambda _nonce: True,
    }
    result = targeted_test_runner.run_targeted_then_full(
        tmp_path, tmp_path / "artifacts", failure_log,
        attestation_context=forged_context,
    )
    assert result["status"] == "PASS"
    assert result["attestation_status"] == "BLOCKED_INDEPENDENT_SIGSTORE_VERIFIER_UNAVAILABLE"
    assert result["selection"]["mode"] == "FULL_SUITE"
    assert len(calls) == 1
    assert calls[0] == ["python", "-m", "pytest", "-q"]


def test_valid_fingerprint_without_external_attestation_runs_full_suite(tmp_path, monkeypatch):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_worker.py").write_text("def test_x(): pass\\n", encoding="utf-8")
    failure_log = tmp_path / "previous.log"
    failure_log.write_text(
        "FAILED tests/test_worker.py::test_x - AssertionError: mismatch\\n",
        encoding="utf-8",
    )
    calls = []
    monkeypatch.setattr(
        targeted_test_runner.subprocess,
        "run",
        lambda command, **kwargs: (calls.append(command) or _completed(0)),
    )
    result = targeted_test_runner.run_targeted_then_full(
        tmp_path, tmp_path / "artifacts", failure_log
    )
    assert result["status"] == "PASS"
    assert result["attestation_status"] == "BLOCKED_INDEPENDENT_SIGSTORE_VERIFIER_UNAVAILABLE"
    assert result["selection"]["mode"] == "FULL_SUITE"
    assert len(calls) == 1
    assert calls[0] == ["python", "-m", "pytest", "-q"]

def test_full_suite_failure_is_not_reported_as_pass(tmp_path, monkeypatch):
    monkeypatch.setattr(
        targeted_test_runner.subprocess,
        "run",
        lambda command, **kwargs: _completed(2, "full suite failed\n"),
    )

    result = targeted_test_runner.run_targeted_then_full(
        tmp_path, tmp_path / "artifacts"
    )

    assert result["status"] == "FULL_SUITE_FAILED"
    assert result["full_suite"] == "FAIL"

def test_unreadable_failure_log_falls_back_to_full_suite(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(
        targeted_test_runner.subprocess,
        "run",
        lambda command, **kwargs: (calls.append(command) or _completed(0)),
    )
    result = targeted_test_runner.run_targeted_then_full(
        tmp_path, tmp_path / "artifacts", tmp_path / "missing.log"
    )
    assert result["log_read_status"] == "UNREADABLE"
    assert result["selection"]["mode"] == "FULL_SUITE"
    assert len(calls) == 1

def test_invalid_producer_fingerprint_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(
        targeted_test_runner,
        "build_failure_fingerprint",
        lambda _log: {"status": "MATCHED", "failed_nodeids": ["tests/test_x.py::test_x"]},
    )
    calls = []
    monkeypatch.setattr(
        targeted_test_runner.subprocess,
        "run",
        lambda command, **kwargs: (calls.append(command) or _completed(0)),
    )
    result = targeted_test_runner.run_targeted_then_full(
        tmp_path, tmp_path / "artifacts"
    )
    assert result["fingerprint_integrity"] == "REJECTED"
    assert result["fingerprint"] is None
    assert result["selection"]["mode"] == "FULL_SUITE"
    assert len(calls) == 1

def test_pytest_launch_error_is_recorded_and_never_passes(tmp_path, monkeypatch):
    def fail_to_launch(*args, **kwargs):
        raise FileNotFoundError("pytest executable missing")
    monkeypatch.setattr(targeted_test_runner.subprocess, "run", fail_to_launch)
    result = targeted_test_runner.run_targeted_then_full(
        tmp_path, tmp_path / "artifacts"
    )
    assert result["status"] == "FULL_SUITE_EXECUTION_ERROR"
    assert result["full_suite"] == "ERROR"
    manifest = json.loads((tmp_path / "artifacts/result.json").read_text())
    assert manifest["status"] == "FULL_SUITE_EXECUTION_ERROR"


def test_fast_loop_runs_only_mapped_tests_and_is_not_release_signal(tmp_path, monkeypatch):
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_worker.py").write_text("def test_x(): pass\\n", encoding="utf-8")
    failure_log = tmp_path / "previous.log"
    failure_log.write_text(
        "FAILED tests/test_worker.py::test_x - AssertionError: mismatch\\n",
        encoding="utf-8",
    )
    calls = []
    monkeypatch.setattr(
        targeted_test_runner.subprocess,
        "run",
        lambda command, **kwargs: (calls.append(command) or _completed(0)),
    )
    result = targeted_test_runner.run_targeted_then_full(
        tmp_path, tmp_path / "artifacts", failure_log, fast_loop=True
    )
    assert result["status"] == "TARGETED_PASS_NOT_RELEASE_SIGNAL"
    assert result["selection"]["mode"] == "TARGETED_THEN_FULL"
    assert result["full_suite"] == "NOT_RUN_FAST_LOOP"
    assert len(calls) == 1
    assert calls[0][-1] == "tests/test_worker.py::test_x"
    assert result["attestation_status"] == "BLOCKED_INDEPENDENT_SIGSTORE_VERIFIER_UNAVAILABLE"


def test_fast_loop_cli_exit_code_is_not_release_pass(monkeypatch):
    monkeypatch.setattr(
        targeted_test_runner,
        "run_targeted_then_full",
        lambda **kwargs: {"status": "TARGETED_PASS_NOT_RELEASE_SIGNAL"},
    )
    assert targeted_test_runner.main([]) == 2
