from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.targeted_test_selection import is_safe_nodeid, select_pytest_targets
from scripts import ci_failure_triage as triage
from scripts.ci_failure_triage import SCHEMA, parse_failures, targeted_nodeids

# AIOS-CONTRACT: triage output is DIAGNOSTIC_ONLY; never PASS/repair evidence
# AIOS-CONTRACT: --run-targeted never exits 0; full suite stays mandatory
# AIOS-REGRESSION: shared raise site groups; unrelated test assertions do not merge
# AIOS-REGRESSION: collection/interrupted/internal/truncated logs are UNKNOWN

REPO = Path(__file__).resolve().parents[1]
THIS = "tests/test_ci_failure_triage.py"

SHARED_ROOT = """=================================== FAILURES ===================================
___________________ test_alpha ___________________
tests/test_alpha.py:10: in test_alpha
    verify()
core/blackbox_contract.py:559: in verify_inventory
    raise ContractError("inventory mismatch")
E   core.blackbox_contract.ContractError: inventory mismatch
___________________ test_beta ____________________
  File "/home/runner/work/AIOS/AIOS/tests/test_beta.py", line 22, in test_beta
  File "/home/runner/work/AIOS/AIOS/core/blackbox_contract.py", line 559, in verify_inventory
E   core.blackbox_contract.ContractError: different manifest text
___________________ test_gamma ___________________
tests/test_gamma.py:5: in test_gamma
    assert 1 == 2
E   AssertionError: assert 1 == 2
___________________ test_delta ___________________
tests/test_delta.py:7: in test_delta
    assert 3 == 4
E   AssertionError: assert 3 == 4
=========================== short test summary info ============================
FAILED tests/test_alpha.py::test_alpha - core.blackbox_contract.ContractError: inventory mismatch
FAILED tests/test_beta.py::test_beta - core.blackbox_contract.ContractError: different manifest text
FAILED tests/test_gamma.py::test_gamma - AssertionError: assert 1 == 2
FAILED tests/test_delta.py::test_delta - AssertionError: assert 3 == 4
FAILED tests/test_delta.py::test_delta - AssertionError: assert 3 == 4
4 failed, 10 passed in 1.00s
"""


def _report(tests):
    return {"schema": SCHEMA, "authority": "DIAGNOSTIC_ONLY", "full_suite_required": True,
            "groups": [{"tests": list(tests)}]}


# ---- grouping -----------------------------------------------------------

def test_shared_root_frame_groups_and_unrelated_assertions_stay_separate():
    report = parse_failures(SHARED_ROOT)
    assert report["schema"] == SCHEMA and report["authority"] == "DIAGNOSTIC_ONLY"
    assert report["final_verdict"] is False and report["full_suite_required"] is True
    assert report["status"] == "MATCHED" and report["anomalies"] == []
    assert report["failed_count"] == 4 and report["group_count"] == 3
    shared = report["groups"][0]
    assert shared["tests"] == ["tests/test_alpha.py::test_alpha", "tests/test_beta.py::test_beta"]
    assert shared["exception_type"] == "ContractError"
    assert shared["root_frame"] == {"file": "core/blackbox_contract.py", "line": 559,
                                    "function": "verify_inventory", "kind": "project"}
    singles = sorted(g["root_frame"]["file"] for g in report["groups"][1:])
    assert singles == ["tests/test_delta.py", "tests/test_gamma.py"]


def test_same_frame_different_exception_type_stays_separate():
    log = """___ test_a ___
core/x.py:3: in f
E   ValueError: a
___ test_b ___
core/x.py:3: in f
E   KeyError: b
FAILED tests/test_a.py::test_a
FAILED tests/test_b.py::test_b
2 failed in 0.1s
"""
    assert parse_failures(log)["group_count"] == 2


def test_missing_traceback_is_unknown_and_never_merged():
    report = parse_failures("FAILED tests/test_a.py::test_a\nFAILED tests/test_b.py::test_b\n2 failed in 0.1s\n")
    assert report["group_count"] == 2
    assert {g["status"] for g in report["groups"]} == {"UNKNOWN"}
    assert report["status"] == "UNKNOWN"


def test_summary_exception_used_when_section_missing():
    group = parse_failures("FAILED tests/test_a.py::TestX::test_y[1-2] - RuntimeError: boom\n1 failed in 0.1s\n")["groups"][0]
    assert group["exception_type"] == "RuntimeError" and group["status"] == "UNKNOWN"


def test_parametrized_nodeid_with_spaces_is_kept_whole():
    report = parse_failures("FAILED tests/test_a.py::test_p[a b] - ValueError: v\n1 failed in 0.1s\n")
    assert report["groups"][0]["tests"] == ["tests/test_a.py::test_p[a b]"]


def test_raises_mismatch_actual_message_is_recorded_for_humans_only():
    log = """___ test_r ___
tests/test_r.py:9: in test_r
E   AssertionError: Regex pattern did not match.
E     Expected regex: 'x'
E     Actual message: 'targeted test fingerprint digests are malformed'
FAILED tests/test_r.py::test_r - AssertionError: Regex pattern did not match.
1 failed in 0.1s
"""
    group = parse_failures(log)["groups"][0]
    assert group["observations"]["tests/test_r.py::test_r"]["raises_actual_message"] == \
        "'targeted test fingerprint digests are malformed'"


# ---- collection errors and UNKNOWN handling ------------------------------

COLLECTION_ERROR = """==================================== ERRORS ====================================
_____________________ ERROR collecting tests/test_broken.py _____________________
ImportError while importing test module '/repo/tests/test_broken.py'.
tests/test_broken.py:3: in <module>
    from core.missing import thing
E   ModuleNotFoundError: No module named 'core.missing'
=========================== short test summary info ============================
ERROR tests/test_broken.py - ModuleNotFoundError: No module named 'core.missing'
!!!!!!!!!!!!!!!!!!!! Interrupted: 1 error during collection !!!!!!!!!!!!!!!!!!!!
1 error in 0.20s
"""


def test_collection_error_is_grouped_and_interrupted_session_is_unknown():
    report = parse_failures(COLLECTION_ERROR)
    group = report["groups"][0]
    assert group["kind"] == "COLLECTION_ERROR"
    assert group["exception_type"] == "ModuleNotFoundError"
    assert group["root_frame"]["file"] == "tests/test_broken.py"
    assert group["tests"] == ["tests/test_broken.py"]
    # Other tests never ran: the session as a whole cannot be MATCHED.
    assert "SESSION_INTERRUPTED" in report["anomalies"]
    assert report["status"] == "UNKNOWN"


def test_setup_error_and_teardown_error_on_failed_test_are_distinguished():
    log = """==================================== ERRORS ====================================
___________________ ERROR at setup of test_s ___________________
tests/conftest.py:4: in fixture_x
E   RuntimeError: fixture broke
___________________ ERROR at teardown of test_t ___________________
core/cleanup.py:8: in close
E   OSError: busy
=================================== FAILURES ===================================
___________________ test_t ___________________
tests/test_t.py:2: in test_t
E   AssertionError: nope
=========================== short test summary info ============================
FAILED tests/test_t.py::test_t - AssertionError: nope
ERROR tests/test_s.py::test_s - RuntimeError: fixture broke
ERROR tests/test_t.py::test_t - OSError: busy
1 failed, 2 errors in 0.3s
"""
    report = parse_failures(log)
    assert report["anomalies"] == [] and report["status"] == "MATCHED"
    by_test = {g["tests"][0]: g for g in report["groups"]}
    assert by_test["tests/test_s.py::test_s"]["kind"] == "SETUP_OR_TEARDOWN_ERROR"
    assert by_test["tests/test_s.py::test_s"]["exception_type"] == "RuntimeError"
    assert by_test["tests/test_t.py::test_t"]["observations"]["tests/test_t.py::test_t"]["outcomes"] == \
        ["ERROR", "FAILED"]


@pytest.mark.parametrize("log, anomaly", [
    ("FAILED tests/test_a.py::test_a - ValueError: v\n", "NO_FINAL_SUMMARY"),          # truncated/killed
    ("FAILED tests/test_a.py::test_a - ValueError: v\n2 failed in 1s\n", "COUNT_MISMATCH"),
    ("INTERNALERROR> Traceback (most recent call last):\n1 passed in 1s\n", "PYTEST_INTERNAL_ERROR"),
    ("============================ no tests ran in 0.01s =============================\n", "NO_TESTS_RAN"),
    ("", "NO_FINAL_SUMMARY"),
    ("workflow completed with warnings only\n", "NO_FINAL_SUMMARY"),
])
def test_incomplete_or_abnormal_logs_are_unknown(log, anomaly):
    report = parse_failures(log)
    assert any(item.startswith(anomaly) for item in report["anomalies"])
    assert report["status"] == "UNKNOWN"


def test_no_failures_is_not_pass():
    report = parse_failures("3 passed in 0.2s")
    assert report["failed_count"] == 0 and report["groups"] == []
    assert report["status"] == "NO_FAILURES_OBSERVED"
    assert "PASS" not in json.dumps(report)


def test_rejects_non_text_log():
    with pytest.raises(TypeError):
        parse_failures(b"FAILED")


# ---- node id safety: syntax + containment + symlinks ---------------------

@pytest.mark.parametrize("bad", [
    "../tests/test_a.py::t", "tests/../core/x.py", "/abs/tests/test_a.py",
    "tests/test_a.py::t; rm -rf /", "tests/test_a.py::t\n", "-p evil", 5, None,
    "tests/test_does_not_exist.py::t",
])
def test_unsafe_or_missing_nodeids_are_refused(bad):
    assert not is_safe_nodeid(bad, REPO)
    with pytest.raises(ValueError):
        targeted_nodeids(_report([bad]), REPO)


def test_is_safe_nodeid_requires_test_root():
    with pytest.raises(TypeError):
        is_safe_nodeid(THIS + "::t", None)
    assert is_safe_nodeid(THIS + "::test_x", REPO)


def _symlink_or_skip(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")


def test_symlinked_test_file_escaping_root_is_refused(tmp_path):
    root = tmp_path / "repo"
    (root / "tests").mkdir(parents=True)
    outside = tmp_path / "outside.py"
    outside.write_text("def test_x(): pass\n")
    _symlink_or_skip(root / "tests" / "test_link.py", outside)
    assert not is_safe_nodeid("tests/test_link.py::test_x", root)
    assert select_pytest_targets(
        {"status": "MATCHED", "failed_nodeids": ["tests/test_link.py::test_x"]}, root)["mode"] == "FULL_SUITE"


def test_symlinked_directory_component_inside_root_is_refused(tmp_path):
    root = tmp_path / "repo"
    (root / "real").mkdir(parents=True)
    (root / "real" / "test_r.py").write_text("def test_x(): pass\n")
    _symlink_or_skip(root / "tests", root / "real")
    assert not is_safe_nodeid("tests/test_r.py::test_x", root)


def test_directory_is_not_a_test_file(tmp_path):
    (tmp_path / "tests" / "test_dir.py").mkdir(parents=True)
    assert not is_safe_nodeid("tests/test_dir.py::t", tmp_path)


def test_targeted_report_must_declare_diagnostic_only():
    with pytest.raises(ValueError, match="schema"):
        targeted_nodeids({"schema": "aios.ci-failure-triage/v1", "groups": []}, REPO)
    with pytest.raises(ValueError, match="DIAGNOSTIC_ONLY"):
        targeted_nodeids({"schema": SCHEMA, "groups": [], "authority": "TRUSTED",
                          "full_suite_required": True}, REPO)
    with pytest.raises(ValueError, match="DIAGNOSTIC_ONLY"):
        targeted_nodeids({"schema": SCHEMA, "groups": [], "authority": "DIAGNOSTIC_ONLY",
                          "full_suite_required": False}, REPO)
    many = _report([f"{THIS}::t{i}" for i in range(51)])
    with pytest.raises(ValueError, match="too many"):
        targeted_nodeids(many, REPO)


# ---- --run-targeted exit status is never 0 ------------------------------

class _Proc:
    def __init__(self, returncode):
        self.returncode = returncode


@pytest.mark.parametrize("returncode, expected", [
    (0, triage.EXIT_TARGETED_PASS_NOT_FINAL),
    (1, triage.EXIT_TARGETED_FAIL),
    (5, triage.EXIT_TARGETED_FAIL),
    (False, triage.EXIT_TARGETED_FAIL),   # look-alike zero is not a PASS
    (None, triage.EXIT_TARGETED_FAIL),
])
def test_run_targeted_never_exits_zero(returncode, expected, capsys):
    seen = {}

    def runner(command, **kwargs):
        seen["command"], seen["kwargs"] = command, kwargs
        return _Proc(returncode)

    code = triage.run_targeted(_report([THIS + "::test_x"]), test_root=REPO, runner=runner)
    assert code == expected and code != 0
    assert seen["command"][-1] == THIS + "::test_x" and seen["kwargs"]["cwd"] == str(REPO)
    verdict = json.loads(capsys.readouterr().out.split("TRIAGE_DIAGNOSTIC ", 1)[1])
    assert verdict["final_verdict"] is False and verdict["full_suite_required"] is True
    assert "PASS" not in verdict["verdict"] or verdict["verdict"] == "TARGETED_PASS_NOT_FINAL"


def test_run_targeted_timeout_and_invalid_report_and_empty_are_nonzero():
    def timeout_runner(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    assert triage.run_targeted(_report([THIS + "::t"]), test_root=REPO,
                               runner=timeout_runner) == triage.EXIT_TARGETED_TIMEOUT
    assert triage.run_targeted({"schema": "bad"}, test_root=REPO) == triage.EXIT_INVALID_REPORT
    assert triage.run_targeted(_report([]), test_root=REPO) == triage.EXIT_NO_TARGETS
    assert 0 not in {triage.EXIT_TARGETED_PASS_NOT_FINAL, triage.EXIT_TARGETED_FAIL,
                     triage.EXIT_NO_TARGETS, triage.EXIT_INVALID_REPORT, triage.EXIT_TARGETED_TIMEOUT}


def test_cli_targeted_pass_is_not_shell_success(tmp_path):
    """End to end: a real passing targeted rerun must not satisfy `&&`."""
    passing = tmp_path / "repo" / "tests" / "test_ok.py"
    passing.parent.mkdir(parents=True)
    passing.write_text("def test_ok():\n    assert True\n")
    report = tmp_path / "report.json"
    report.write_text(json.dumps(_report(["tests/test_ok.py::test_ok"])))
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}
    proc = subprocess.run(
        [sys.executable, "-B", str(REPO / "scripts" / "ci_failure_triage.py"),
         "--run-targeted", "--input", str(report), "--test-root", str(tmp_path / "repo")],
        capture_output=True, text=True, env=env, timeout=300,
    )
    assert proc.returncode == triage.EXIT_TARGETED_PASS_NOT_FINAL, proc.stdout + proc.stderr
    assert "TARGETED_PASS_NOT_FINAL" in proc.stdout


def test_cli_rejects_unreadable_report(tmp_path):
    bad = tmp_path / "r.json"
    bad.write_text("{not json")
    assert triage.main(["--run-targeted", "--input", str(bad)]) == triage.EXIT_INVALID_REPORT
