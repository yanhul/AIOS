from __future__ import annotations

from core.failure_fingerprint import build_failure_fingerprint

# AIOS-CONTRACT: parser returns only observed identifiers and hashes
# AIOS-REGRESSION: pytest failure nodeids and traceback source paths are retained
# AIOS-OWNER: core.failure_fingerprint
# AIOS-COVERAGE-GAP: dynamic imports and non-pytest log formats remain UNKNOWN
# AIOS-BASELINE: no fingerprint may imply reproduction or PASS


def test_fingerprint_extracts_failed_test_exception_and_source_path():
    log = """
FAILED tests/test_worker.py::test_rejects_bad_input - ValueError: invalid input
  File "/home/runner/work/AIOS/AIOS/core/worker.py", line 41, in execute
E   ValueError: invalid input
"""
    result = build_failure_fingerprint(log)

    assert result["status"] == "MATCHED"
    assert result["failed_nodeids"] == ["tests/test_worker.py::test_rejects_bad_input"]
    assert result["exception_types"] == ["ValueError"]
    assert result["source_paths"] == ["core/worker.py"]
    assert result["fingerprint"].startswith("sha256:")
    assert len(result["log_sha256"]) == 64


def test_fingerprint_is_stable_when_traceback_line_numbers_change():
    first = "FAILED tests/test_worker.py::test_run - AssertionError: mismatch\nFile \"/repo/core/worker.py\", line 10, in run\n"
    second = "FAILED tests/test_worker.py::test_run - AssertionError: mismatch\nFile \"/repo/core/worker.py\", line 99, in run\n"

    a = build_failure_fingerprint(first)
    b = build_failure_fingerprint(second)

    assert a["fingerprint"] == b["fingerprint"]
    assert a["log_sha256"] != b["log_sha256"]


def test_fingerprint_unknown_is_not_a_success_state():
    result = build_failure_fingerprint("workflow completed with warnings only")

    assert result["status"] == "UNKNOWN"
    assert result["failed_nodeids"] == []
    assert result["fingerprint"].startswith("sha256:")


def test_fingerprint_deduplicates_and_sorts_observations():
    log = (
        "FAILED tests/test_b.py::test_b - AssertionError: x\n"
        "FAILED tests/test_a.py::test_a - RuntimeError: y\n"
        "FAILED tests/test_a.py::test_a - RuntimeError: y\n"
    )
    result = build_failure_fingerprint(log)

    assert result["failed_nodeids"] == [
        "tests/test_a.py::test_a",
        "tests/test_b.py::test_b",
    ]
    assert result["exception_types"] == ["RuntimeError"]
