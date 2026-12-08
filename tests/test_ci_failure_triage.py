from scripts.ci_failure_triage import parse_failures


def test_failures_with_same_root_signature_are_grouped():
    log = """=================================== FAILURES ===================================
___________________ test_alpha ___________________
core/blackbox_contract.py:559: in verify_inventory
    raise ContractError("inventory mismatch")
E   core.blackbox_contract.ContractError: inventory mismatch
___________________ test_beta ____________________
core/blackbox_contract.py:559: in verify_inventory
    raise ContractError("different manifest text")
E   core.blackbox_contract.ContractError: different manifest text
=========================== short test summary info ============================
FAILED tests/test_alpha.py::test_alpha - ContractError: inventory mismatch
FAILED tests/test_beta.py::test_beta - ContractError: different manifest text
"""
    report = parse_failures(log)
    assert report["failed_count"] == 2
    assert len(report["groups"]) == 1
    assert report["groups"][0]["tests"] == [
        "tests/test_alpha.py::test_alpha",
        "tests/test_beta.py::test_beta",
    ]


def test_different_exception_signatures_remain_separate():
    log = """___________________ test_alpha ___________________
E   ValueError: bad value
___________________ test_beta ____________________
E   RuntimeError: failed
FAILED tests/test_alpha.py::test_alpha
FAILED tests/test_beta.py::test_beta
"""
    report = parse_failures(log)
    assert report["failed_count"] == 2
    assert len(report["groups"]) == 2


def test_no_failures_produces_empty_groups():
    report = parse_failures("3 passed in 0.2s")
    assert report["failed_count"] == 0
    assert report["groups"] == []
