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
    assert group["evidence"][0]["raises_actual_message"] == \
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


FAILED_PLUS_TEARDOWN = """==================================== ERRORS ====================================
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


def _evidence(report, nodeid):
    return sorted((e for g in report["groups"] for e in g["evidence"] if e["nodeid"] == nodeid),
                  key=lambda e: e["phase"])


def test_failed_and_teardown_error_on_one_node_keep_separate_evidence():
    report = parse_failures(FAILED_PLUS_TEARDOWN)
    assert report["anomalies"] == [] and report["status"] == "MATCHED"
    assert report["evidence_count"] == 3 and report["failed_count"] == 2
    t = _evidence(report, "tests/test_t.py::test_t")
    assert [(e["phase"], e["outcome"], e["exception_type"]) for e in t] == [
        ("call", "FAILED", "AssertionError"), ("teardown", "ERROR", "OSError")]
    # Teardown root frame is preserved, not replaced by the call frame.
    assert t[1]["root_frame"]["file"] == "core/cleanup.py" and t[1]["root_frame"]["kind"] == "project"
    assert t[0]["root_frame"]["file"] == "tests/test_t.py"
    kinds = {g["kind"] for g in report["groups"] if "tests/test_t.py::test_t" in g["tests"]}
    assert kinds == {"TEST_FAILURE", "TEARDOWN_ERROR"}


def test_setup_error_keeps_setup_phase_and_frame():
    s = _evidence(parse_failures(FAILED_PLUS_TEARDOWN), "tests/test_s.py::test_s")
    assert [(e["phase"], e["exception_type"], e["root_frame"]["file"]) for e in s] == [
        ("setup", "RuntimeError", "tests/conftest.py")]


def test_setup_and_teardown_errors_on_one_node_without_failure():
    log = """==================================== ERRORS ====================================
___________________ ERROR at setup of test_u ___________________
core/fixtures.py:3: in open_db
E   ConnectionError: refused
___________________ ERROR at teardown of test_u ___________________
core/fixtures.py:9: in close_db
E   RuntimeError: not open
=========================== short test summary info ============================
ERROR tests/test_u.py::test_u - ConnectionError: refused
ERROR tests/test_u.py::test_u - RuntimeError: not open
2 errors in 0.1s
"""
    report = parse_failures(log)
    u = _evidence(report, "tests/test_u.py::test_u")
    assert [(e["phase"], e["exception_type"], e["root_frame"]["line"]) for e in u] == [
        ("setup", "ConnectionError", 3), ("teardown", "RuntimeError", 9)]
    assert report["group_count"] == 2 and report["status"] == "MATCHED"


def test_error_without_traceback_section_is_unattributed_not_borrowed():
    log = """=================================== FAILURES ===================================
___________________ test_v ___________________
tests/test_v.py:2: in test_v
E   AssertionError: call failed
=========================== short test summary info ============================
FAILED tests/test_v.py::test_v - AssertionError: call failed
ERROR tests/test_v.py::test_v - OSError: teardown
1 failed, 1 error in 0.1s
"""
    report = parse_failures(log)
    v = _evidence(report, "tests/test_v.py::test_v")
    err = next(e for e in v if e["outcome"] == "ERROR")
    assert err["phase"] == "error" and err["root_frame"]["kind"] == "UNKNOWN"
    assert err["exception_type"] == "OSError"  # from the summary line only
    assert report["status"] == "UNKNOWN"


def test_exact_duplicate_summary_lines_count_once():
    log = ("FAILED tests/test_a.py::test_a - ValueError: v\n" * 2) + "1 failed in 0.1s\n"
    assert parse_failures(log)["evidence_count"] == 1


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


# ---- parse mode never masks the original pytest status -------------------

FAILING_LOG = SHARED_ROOT
PASSING_LOG = "10 passed in 1.00s\n"


@pytest.mark.parametrize("log, code, expected", [
    (FAILING_LOG, None, triage.EXIT_PARSE_ONLY_NO_VERDICT),
    (PASSING_LOG, None, triage.EXIT_PARSE_ONLY_NO_VERDICT),
    (FAILING_LOG, 1, 1),
    (PASSING_LOG, 1, 1),            # truncated/odd log: pytest's failure still wins
    (COLLECTION_ERROR, 2, 2),
    (PASSING_LOG, 5, 5),
    (PASSING_LOG, 0, 0),            # pytest's own 0, passed through
    (FAILING_LOG, 0, triage.EXIT_LOG_CONTRADICTS_EXIT),
    ("", 0, triage.EXIT_LOG_CONTRADICTS_EXIT),
    (PASSING_LOG, True, triage.EXIT_LOG_CONTRADICTS_EXIT),
    (PASSING_LOG, -1, triage.EXIT_LOG_CONTRADICTS_EXIT),
    (PASSING_LOG, 256, triage.EXIT_LOG_CONTRADICTS_EXIT),
])
def test_parse_mode_exit_contract(log, code, expected):
    assert triage.parse_mode_exit(parse_failures(log), code) == expected


def test_parse_mode_exit_codes_do_not_collide_with_zero():
    assert 0 not in {triage.EXIT_PARSE_ONLY_NO_VERDICT, triage.EXIT_LOG_CONTRADICTS_EXIT}


@pytest.mark.parametrize("pytest_code", [1, 2])
def test_cli_parse_mode_propagates_failure_through_shell(tmp_path, pytest_code):
    """`pytest ... | tee log; triage log --pytest-exit-code $rc` must stay red."""
    log = tmp_path / "pytest.log"
    log.write_text(FAILING_LOG)
    proc = subprocess.run(
        [sys.executable, "-B", str(REPO / "scripts" / "ci_failure_triage.py"), str(log),
         "--summary", "--pytest-exit-code", str(pytest_code)],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == pytest_code, proc.stdout + proc.stderr


def test_cli_parse_mode_without_exit_code_is_never_success(tmp_path):
    log = tmp_path / "pytest.log"
    log.write_text(PASSING_LOG)
    assert triage.main([str(log), "--summary"]) == triage.EXIT_PARSE_ONLY_NO_VERDICT


# ---- P1: ERROR phase attribution is evidence-based, not order-based -------

def _errors_log(summary_lines, setup=("ZeroDivisionError", "z"), teardown=("AttributeError", "a")):
    return f"""==================================== ERRORS ====================================
___________________ ERROR at setup of test_w ___________________
core/res.py:10: in acquire
E   {setup[0]}: {setup[1]}
___________________ ERROR at teardown of test_w ___________________
core/res.py:20: in release
E   {teardown[0]}: {teardown[1]}
=========================== short test summary info ============================
{summary_lines}
2 errors in 0.1s
"""


@pytest.mark.parametrize("summary", [
    "ERROR tests/test_w.py::test_w - ZeroDivisionError: z\nERROR tests/test_w.py::test_w - AttributeError: a",
    "ERROR tests/test_w.py::test_w - AttributeError: a\nERROR tests/test_w.py::test_w - ZeroDivisionError: z",
])
def test_error_phase_follows_traceback_not_alphabetical_or_line_order(summary):
    # 'AttributeError' sorts before 'ZeroDivisionError'; the previous parser
    # therefore attributed the teardown error to setup.
    w = _evidence(parse_failures(_errors_log(summary)), "tests/test_w.py::test_w")
    # Each summary line is paired with the traceback that evidences it.
    assert [(e["phase"], e["summary_detail"], e["exception_type"], e["root_frame"]["line"]) for e in w] == [
        ("setup", "ZeroDivisionError: z", "ZeroDivisionError", 10),
        ("teardown", "AttributeError: a", "AttributeError", 20)]


def test_ambiguous_identical_setup_and_teardown_errors_are_unattributed():
    summary = ("ERROR tests/test_w.py::test_w - OSError: same\n"
               "ERROR tests/test_w.py::test_w - OSError: other")
    report = parse_failures(_errors_log(summary, setup=("OSError", "same"), teardown=("OSError", "same")))
    w = _evidence(report, "tests/test_w.py::test_w")
    # 'same' matches both sections, 'other' matches none: nothing is guessed.
    assert {e["phase"] for e in w} == {"error"}
    assert report["status"] == "UNKNOWN"


def test_error_whose_exception_has_no_matching_traceback_is_unattributed():
    summary = ("ERROR tests/test_w.py::test_w - KeyError: k\n"
               "ERROR tests/test_w.py::test_w - AttributeError: a")
    w = _evidence(parse_failures(_errors_log(summary)), "tests/test_w.py::test_w")
    by_type = {e["exception_type"]: e for e in w}
    assert by_type["AttributeError"]["phase"] == "teardown"
    assert by_type["KeyError"]["phase"] == "error" and by_type["KeyError"]["root_frame"]["kind"] == "UNKNOWN"


def test_error_without_summary_detail_is_never_attributed_by_position():
    log = """==================================== ERRORS ====================================
___________________ ERROR at setup of test_n ___________________
core/res.py:10: in acquire
E   RuntimeError: boom
=========================== short test summary info ============================
ERROR tests/test_n.py::test_n
1 error in 0.1s
"""
    n = _evidence(parse_failures(log), "tests/test_n.py::test_n")
    assert n[0]["phase"] == "error" and n[0]["root_frame"]["kind"] == "UNKNOWN"


def test_truncated_summary_message_matches_by_prefix():
    long_msg = "x" * 120
    log = _errors_log(f"ERROR tests/test_w.py::test_w - ValueError: {long_msg[:40]}...",
                      setup=("ValueError", long_msg))
    log = log.replace("2 errors in 0.1s", "1 error in 0.1s")
    w = _evidence(parse_failures(log), "tests/test_w.py::test_w")
    assert [(e["phase"], e["root_frame"]["line"]) for e in w] == [("setup", 10)]


def test_failed_call_excludes_setup_attribution():
    log = """==================================== ERRORS ====================================
___________________ ERROR at setup of test_f ___________________
core/res.py:10: in acquire
E   RuntimeError: boom
=================================== FAILURES ===================================
___________________ test_f ___________________
tests/test_f.py:3: in test_f
E   AssertionError: no
=========================== short test summary info ============================
FAILED tests/test_f.py::test_f - AssertionError: no
ERROR tests/test_f.py::test_f - RuntimeError: boom
1 failed, 1 error in 0.1s
"""
    f = _evidence(parse_failures(log), "tests/test_f.py::test_f")
    err = next(e for e in f if e["outcome"] == "ERROR")
    # A failed call proves setup passed; a setup traceback here is inconsistent.
    assert err["phase"] == "error" and err["root_frame"]["kind"] == "UNKNOWN"


# ---- P2: CLI invalid input exits 21 (parse) / 13 (targeted), never 0/2 ------

@pytest.mark.parametrize("extra", [
    ["--pytest-exit-code", "abc"], ["--pytest-exit-code", "256"], ["--pytest-exit-code", "-1"],
    ["--pytest-exit-code", "true"], ["--pytest-exit-code", "1.0"], ["--pytest-exit-code", ""],
    ["--pytest-exit-code"], ["--bogus-flag"],
])
def test_cli_invalid_parse_arguments_exit_21(tmp_path, extra):
    log = tmp_path / "pytest.log"
    log.write_text(FAILING_LOG)
    assert triage.main([str(log), *extra]) == triage.EXIT_INVALID_INPUT == 21


def test_cli_missing_or_unreadable_log_and_unwritable_output_exit_21(tmp_path):
    assert triage.main(["--pytest-exit-code", "1"]) == 21
    assert triage.main([str(tmp_path / "missing.log"), "--pytest-exit-code", "1"]) == 21
    assert triage.main([str(tmp_path), "--pytest-exit-code", "0"]) == 21  # directory, not a file
    log = tmp_path / "pytest.log"
    log.write_text(PASSING_LOG)
    assert triage.main([str(log), "--pytest-exit-code", "0", "--output", str(tmp_path)]) == 21


def test_cli_help_is_not_success():
    assert triage.main(["--help"]) == triage.EXIT_PARSE_ONLY_NO_VERDICT
    assert triage.main(["--run-targeted", "--help"]) == triage.EXIT_INVALID_REPORT


@pytest.mark.parametrize("argv", [
    ["--run-targeted"], ["--run-targeted", "--input", "x.json", "--pytest-exit-code", "0"],
    ["--run-targeted", "--input", "x.json", "--bogus-flag"],
])
def test_cli_invalid_targeted_arguments_exit_13(argv):
    assert triage.main(argv) == triage.EXIT_INVALID_REPORT


def test_cli_subprocess_bad_exit_code_value_is_21_not_argparse_2(tmp_path):
    log = tmp_path / "pytest.log"
    log.write_text(FAILING_LOG)
    proc = subprocess.run(
        [sys.executable, "-B", str(REPO / "scripts" / "ci_failure_triage.py"), str(log),
         "--pytest-exit-code", "not-a-number"],
        capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 21, proc.stdout + proc.stderr
    assert "TRIAGE_INVALID_INPUT" in proc.stderr


# ---- round 5: prefix matching only for pytest-truncated ('...') summaries --

from scripts.ci_failure_triage import _detail_matches_section  # noqa: E402

_SEC = ["core/res.py:10: in acquire", "E   ValueError: permission denied"]


@pytest.mark.parametrize("detail, expected", [
    ("ValueError: permission denied", True),            # exact
    ("ValueError:   permission   denied", True),        # whitespace-normalized exact
    ("ValueError: permission...", True),                # truncated prefix
    ("ValueError: permission", False),                  # untruncated prefix is NOT a match
    ("ValueError: permission denied!", False),
    ("ValueError: perm...", True),
    ("ValueError: other...", False),
    ("ValueError: ...", False),                         # empty kept part
    ("ValueError", False),                              # empty vs non-empty message
    ("KeyError: permission denied", False),
    ("", False), (None, False),
])
def test_detail_match_requires_equality_unless_truncated(detail, expected):
    assert _detail_matches_section(detail, _SEC) is expected
    assert _detail_matches_section(detail, []) is False


def test_detail_match_empty_messages_on_both_sides():
    assert _detail_matches_section("ValueError", ["E   ValueError"]) is True


def test_untruncated_prefix_summary_does_not_attribute_phase():
    log = _errors_log("ERROR tests/test_w.py::test_w - ValueError: permission",
                      setup=("ValueError", "permission denied"))
    log = log.replace("2 errors in 0.1s", "1 error in 0.1s")
    report = parse_failures(log)
    w = _evidence(report, "tests/test_w.py::test_w")
    assert [(e["phase"], e["root_frame"]["kind"]) for e in w] == [("error", "UNKNOWN")]
    assert report["status"] == "UNKNOWN"


# ---- round 6: a message that genuinely ends in '...' ------------------------

from scripts.ci_failure_triage import _detail_match_kind  # noqa: E402


@pytest.mark.parametrize("detail, section_msg, expected", [
    ("ValueError: waiting...", "waiting...", "exact"),       # real '...' in message
    ("ValueError: waiting...", "waiting", None),             # nothing was cut: not truncation
    ("ValueError: waiting...", "waiting for lock", "truncated"),
    ("ValueError: wait... done", "wait... done", "exact"),
    ("ValueError: a...", "a... and more", None),           # dots may be original (round 7)
])
def test_detail_match_kind_tiers(detail, section_msg, expected):
    assert _detail_match_kind(detail, ["E   ValueError: " + section_msg]) == expected


def test_real_ellipsis_message_prefers_exact_phase_over_prefix_phase():
    # Setup message really is 'waiting...'; teardown message merely starts
    # with 'waiting'. Before round 6 both phases matched -> ambiguous.
    log = _errors_log("ERROR tests/test_w.py::test_w - ValueError: waiting...",
                      setup=("ValueError", "waiting..."),
                      teardown=("ValueError", "waiting for lock"))
    log = log.replace("2 errors in 0.1s", "1 error in 0.1s")
    w = _evidence(parse_failures(log), "tests/test_w.py::test_w")
    assert [e["phase"] for e in w] == ["setup"]


def test_real_ellipsis_message_without_any_exact_phase_is_not_misread_as_cut():
    log = _errors_log("ERROR tests/test_w.py::test_w - ValueError: waiting...",
                      setup=("ValueError", "waiting"),
                      teardown=("ValueError", "waiting"))
    log = log.replace("2 errors in 0.1s", "1 error in 0.1s")
    w = _evidence(parse_failures(log), "tests/test_w.py::test_w")
    assert [(e["phase"], e["root_frame"]["kind"]) for e in w] == [("error", "UNKNOWN")]


# ---- round 7: '...' present in the traceback message at the cut point ------

@pytest.mark.parametrize("detail, section_msg", [
    ("ValueError: waiting...", "waiting... for lock"),
    ("ValueError: waiting ...", "waiting ... for lock"),
    ("ValueError: a...", "a...b"),
])
def test_dots_present_in_traceback_are_not_treated_as_truncation(detail, section_msg):
    assert _detail_match_kind(detail, ["E   ValueError: " + section_msg]) is None


def test_genuine_truncation_still_matches_by_prefix():
    assert _detail_match_kind("ValueError: waiting...",
                              ["E   ValueError: waiting for lock"]) == "truncated"


def test_single_candidate_with_dots_in_traceback_stays_unattributed():
    log = _errors_log("ERROR tests/test_w.py::test_w - ValueError: waiting...",
                      setup=("ValueError", "waiting... for lock"),
                      teardown=("KeyError", "k"))
    log = log.replace("2 errors in 0.1s", "1 error in 0.1s")
    report = parse_failures(log)
    w = _evidence(report, "tests/test_w.py::test_w")
    assert [(e["phase"], e["root_frame"]["kind"]) for e in w] == [("error", "UNKNOWN")]
    assert report["status"] == "UNKNOWN"
