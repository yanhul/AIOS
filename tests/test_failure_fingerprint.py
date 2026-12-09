from __future__ import annotations

import copy

import pytest

from core.failure_fingerprint import build_failure_fingerprint, verify_failure_fingerprint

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
    # Both summary lines carry an exception; dropping either loses evidence.
    assert result["exception_types"] == ["AssertionError", "RuntimeError"]


def test_fingerprint_extracts_exception_from_short_summary_only_log():
    result = build_failure_fingerprint("FAILED tests/test_x.py::test_y - KeyError: 'k'\n")
    assert result["exception_types"] == ["KeyError"]


def test_verify_accepts_producer_output_roundtrip():
    for log in ("FAILED tests/test_x.py::test_y - ValueError: v\n", "no failures recognised"):
        fp = build_failure_fingerprint(log)
        assert verify_failure_fingerprint(copy.deepcopy(fp)) == fp


@pytest.mark.parametrize("mutate, message", [
    (lambda fp: fp.update(fingerprint=fp["fingerprint"][7:]), "digest is malformed"),
    (lambda fp: fp.update(fingerprint="sha256:" + "A" * 64), "digest is malformed"),
    (lambda fp: fp.update(exception_types=["OtherError"]), "digest mismatch"),
    (lambda fp: fp.update(status="UNKNOWN"), "status is inconsistent"),
    (lambda fp: fp.update(schema=True), "schema is unsupported"),
    (lambda fp: fp.update(log_sha256="0" * 63), "log_sha256 is malformed"),
    (lambda fp: fp.update(failed_nodeids=["b", "a"]), "sorted unique"),
    (lambda fp: fp.update(extra="x"), "missing or unexpected"),
])
def test_verify_rejects_tampered_or_malformed_fingerprint(mutate, message):
    fp = build_failure_fingerprint("FAILED tests/test_x.py::test_y - ValueError: v\n")
    mutate(fp)
    with pytest.raises(ValueError, match=message):
        verify_failure_fingerprint(fp)


def test_verify_rejects_unknown_status_claiming_match():
    fp = build_failure_fingerprint("nothing")
    fp["status"] = "MATCHED"
    with pytest.raises(ValueError, match="status is inconsistent"):
        verify_failure_fingerprint(fp)


def test_fingerprint_normalizes_timestamped_gitlab_trace_without_inventing_nodeids():
    log = (
        '2026-12-09T03:38:13.444381Z 01E Traceback (most recent call last):\n'
        '2026-12-09T03:38:13.457293Z 01E   File "/builds/group/AIOS/scripts/targeted_test_runner.py", line 16, in <module>\n'
        '2026-12-09T03:38:13.457294Z 01E ModuleNotFoundError: No module named "core"\n'
    )
    result = build_failure_fingerprint(log)

    assert result["status"] == "UNKNOWN"
    assert result["failed_nodeids"] == []
    assert result["exception_types"] == ["ModuleNotFoundError"]
    assert result["source_paths"] == ["scripts/targeted_test_runner.py"]
    assert len(result["log_sha256"]) == 64
