from __future__ import annotations

import hashlib
import json
from pathlib import Path
from core.targeted_test_selection import FULL_PYTEST_COMMAND, select_pytest_targets


# AIOS-CONTRACT: only exact AIOS-stamped nodeids may narrow the first test pass
# AIOS-REGRESSION: unknown, unsafe, absent, or ambiguous targets fall back to full suite
# AIOS-OWNER: core.targeted_test_selection
# AIOS-COVERAGE-GAP: full-suite execution and OS isolation are tested by trusted runner tests
# AIOS-BASELINE: targeted PASS never substitutes for full-suite PASS


def _fingerprint(*nodeids):
    identity = {
        "schema": 1,
        "failed_nodeids": sorted(set(nodeids)),
        "exception_types": [],
        "source_paths": [],
    }
    encoded = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    return {
        **identity,
        "status": "MATCHED" if nodeids else "UNKNOWN",
        "fingerprint": "sha256:" + digest,
        "log_sha256": "0" * 64,
    }

def test_exact_failed_nodeid_selects_one_test(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_worker.py").write_text("def test_x(): pass\n", encoding="utf-8")

    result = select_pytest_targets(_fingerprint("tests/test_worker.py::test_x"), tmp_path)

    assert result["mode"] == "TARGETED_THEN_FULL"
    assert result["nodeids"] == ["tests/test_worker.py::test_x"]
    assert result["command"] == [*FULL_PYTEST_COMMAND, "tests/test_worker.py::test_x"]


def test_unknown_fingerprint_falls_back_to_full_suite(tmp_path):
    result = select_pytest_targets({"status": "UNKNOWN", "failed_nodeids": []}, tmp_path)

    assert result["mode"] == "FULL_SUITE"
    assert result["command"] == FULL_PYTEST_COMMAND


def test_missing_test_file_falls_back_to_full_suite(tmp_path):
    result = select_pytest_targets(_fingerprint("tests/test_missing.py::test_x"), tmp_path)

    assert result["mode"] == "FULL_SUITE"


def test_unsafe_or_ambiguous_nodeid_falls_back_to_full_suite(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_worker.py").write_text("def test_x(): pass\n", encoding="utf-8")

    for nodeid in (
        "../tests/test_worker.py::test_x",
        "tests/test_worker.py::test_x;touch",
        "tests/test_worker.py::test_x with spaces",
        "tests/test_worker.py::test_x[bad value]",
    ):
        result = select_pytest_targets(_fingerprint(nodeid), tmp_path)
        assert result["mode"] == "FULL_SUITE"


def test_symlinked_test_file_falls_back_to_full_suite(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    outside = tmp_path / "outside.py"
    outside.write_text("def test_x(): pass\n", encoding="utf-8")
    (tests / "test_link.py").symlink_to(outside)

    result = select_pytest_targets(_fingerprint("tests/test_link.py::test_x"), tmp_path)

    assert result["mode"] == "FULL_SUITE"


def test_parameterized_nodeid_is_supported_when_unambiguous(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_worker.py").write_text("def test_x(): pass\n", encoding="utf-8")

    result = select_pytest_targets(_fingerprint("tests/test_worker.py::test_x[case-1]"), tmp_path)

    assert result["mode"] == "TARGETED_THEN_FULL"

def test_unstamped_or_tampered_fingerprint_falls_back_to_full_suite(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_worker.py").write_text("def test_x(): pass\\n", encoding="utf-8")
    unstamped = {"status": "MATCHED", "failed_nodeids": ["tests/test_worker.py::test_x"]}
    assert select_pytest_targets(unstamped, tmp_path)["mode"] == "FULL_SUITE"
    tampered = _fingerprint("tests/test_worker.py::test_x")
    tampered["failed_nodeids"] = ["tests/test_other.py::test_other"]
    assert select_pytest_targets(tampered, tmp_path)["mode"] == "FULL_SUITE"

def test_more_than_maximum_nodeids_falls_back_to_full_suite(tmp_path):
    tests = tmp_path / "tests"
    tests.mkdir()
    nodeids = []
    for index in range(51):
        filename = f"test_{index}.py"
        (tests / filename).write_text("def test_x(): pass\\n", encoding="utf-8")
        nodeids.append(f"tests/{filename}::test_x")
    assert select_pytest_targets(_fingerprint(*nodeids), tmp_path)["mode"] == "FULL_SUITE"

def test_symlinked_parent_directory_falls_back_to_full_suite(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "test_worker.py").write_text("def test_x(): pass\\n", encoding="utf-8")
    (tmp_path / "tests").symlink_to(outside, target_is_directory=True)
    result = select_pytest_targets(_fingerprint("tests/test_worker.py::test_x"), tmp_path)
    assert result["mode"] == "FULL_SUITE"
