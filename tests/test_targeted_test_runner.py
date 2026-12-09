from __future__ import annotations

import json
import subprocess
from pathlib import Path

from scripts import targeted_test_runner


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


def test_matched_fingerprint_runs_targeted_then_full(tmp_path, monkeypatch):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_worker.py").write_text("def test_x(): pass\n", encoding="utf-8")
    failure_log = tmp_path / "previous.log"
    failure_log.write_text(
        "FAILED tests/test_worker.py::test_x - AssertionError: mismatch\n",
        encoding="utf-8",
    )
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return _completed(0)

    monkeypatch.setattr(targeted_test_runner.subprocess, "run", fake_run)
    result = targeted_test_runner.run_targeted_then_full(
        tmp_path, tmp_path / "artifacts", failure_log
    )

    assert result["status"] == "PASS"
    assert result["selection"]["mode"] == "TARGETED_THEN_FULL"
    assert calls[0][-1] == "tests/test_worker.py::test_x"
    assert calls[1] == ["python", "-m", "pytest", "-q"]


def test_targeted_failure_stops_before_full_suite(tmp_path, monkeypatch):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_worker.py").write_text("def test_x(): pass\n", encoding="utf-8")
    failure_log = tmp_path / "previous.log"
    failure_log.write_text(
        "FAILED tests/test_worker.py::test_x - AssertionError: mismatch\n",
        encoding="utf-8",
    )
    calls = []
    monkeypatch.setattr(
        targeted_test_runner.subprocess,
        "run",
        lambda command, **kwargs: (calls.append(command) or _completed(1, "still failing\n")),
    )

    result = targeted_test_runner.run_targeted_then_full(
        tmp_path, tmp_path / "artifacts", failure_log
    )

    assert result["status"] == "TARGETED_FAILED"
    assert result["full_suite"] == "NOT_RUN_TARGETED_FAILED"
    assert len(calls) == 1
    assert (tmp_path / "artifacts/targeted.log").read_text() == "still failing\n"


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
