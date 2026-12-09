from __future__ import annotations

import pytest

from core.targeted_test_selection import is_safe_nodeid
from scripts.ci_failure_triage import SCHEMA, parse_failures, targeted_nodeids

# AIOS-CONTRACT: triage groups are DIAGNOSTIC_ONLY; never PASS/repair evidence
# AIOS-REGRESSION: shared raise site groups; unrelated test assertions do not merge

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
"""


def test_shared_root_frame_groups_and_unrelated_assertions_stay_separate():
    report = parse_failures(SHARED_ROOT)
    assert report["schema"] == SCHEMA
    assert report["authority"] == "DIAGNOSTIC_ONLY"
    assert report["failed_count"] == 4
    assert report["group_count"] == 3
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
"""
    assert parse_failures(log)["group_count"] == 2


def test_missing_traceback_is_unknown_and_never_merged():
    log = "FAILED tests/test_a.py::test_a\nFAILED tests/test_b.py::test_b\n"
    report = parse_failures(log)
    assert report["group_count"] == 2
    assert {g["status"] for g in report["groups"]} == {"UNKNOWN"}


def test_summary_exception_used_when_section_missing_and_collection_errors_kept():
    log = ("ERROR tests/test_c.py - ModuleNotFoundError: No module named 'zz'\n"
           "FAILED tests/test_a.py::TestX::test_y[1-2] - RuntimeError: boom\n")
    report = parse_failures(log)
    types = {g["tests"][0]: g["exception_type"] for g in report["groups"]}
    assert types == {"tests/test_c.py": "ModuleNotFoundError",
                     "tests/test_a.py::TestX::test_y[1-2]": "RuntimeError"}


def test_no_failures_produces_empty_groups():
    report = parse_failures("3 passed in 0.2s")
    assert report["failed_count"] == 0 and report["groups"] == []


@pytest.mark.parametrize("bad", [
    "../tests/test_a.py::t", "tests/../core/x.py", "/abs/tests/test_a.py",
    "tests/test_a.py::t; rm -rf /", "tests/test_a.py::t\n", "-p evil", 5,
])
def test_targeted_rerun_refuses_unsafe_nodeids(bad):
    report = {"schema": SCHEMA, "groups": [{"tests": [bad]}]}
    with pytest.raises(ValueError):
        targeted_nodeids(report)
    assert not is_safe_nodeid(bad)


def test_targeted_rerun_rejects_wrong_schema_and_caps_size():
    with pytest.raises(ValueError, match="schema"):
        targeted_nodeids({"schema": "other", "groups": []})
    many = {"schema": SCHEMA, "groups": [{"tests": [f"tests/test_a.py::t{i}" for i in range(51)]}]}
    with pytest.raises(ValueError, match="too many"):
        targeted_nodeids(many)


def test_targeted_nodeids_dedupe_and_sort_across_groups():
    report = parse_failures(SHARED_ROOT)
    assert targeted_nodeids(report) == sorted({t for g in report["groups"] for t in g["tests"]})
