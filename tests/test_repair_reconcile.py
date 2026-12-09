"""Regression tests for authority -> patch -> receipt -> tests -> reconcile repair lineage."""
from __future__ import annotations

import copy
import json
import os
import subprocess
from pathlib import Path

import pytest

from core.agent_repair_worker import AgentRepairWorker, ProposedFile
from core.authority import persist_contract, persist_permit
from core.capabilities import Capability, CapabilityRegistry
from core.contract import CONTRACT_TYPE
from core.effect_authority import _effect_rel
from core.mutation import TransitionError
from core.policy_registry import persist_policy
from core.repair_reconcile import patch_digest, reconcile_repair, compute_test_evidence_digest
from core.failure_fingerprint import build_failure_fingerprint
from tests.provider_keys import KEYRING_JSON, SIGNING_KEYS_JSON


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, text=True, capture_output=True, check=True).stdout.strip()


def _case(tmp_path, monkeypatch):
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "test-authority-attestation-secret")
    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", SIGNING_KEYS_JSON)
    monkeypatch.setenv("AIOS_PROVIDER_KEYRING", KEYRING_JSON)
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "conftest.py").write_text(
        "import os\n"
        "def pytest_sessionstart(session):\n"
        "    assert 'AIOS_AUTHORITY_ATTESTATION_SECRET' not in os.environ\n"
        "    assert 'AIOS_PROVIDER_SIGNING_KEYS' not in os.environ\n"
        "    assert 'AIOS_PROVIDER_KEYRING' not in os.environ\n",
        encoding="utf-8",
    )
    (repo / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "tests" / "test_repaired.py").write_text(
        "from module import VALUE\ndef test_repaired_value():\n    assert VALUE == 2\n", encoding="utf-8"
    )
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "repair-test@example.invalid")
    _git(repo, "config", "user.name", "AIOS repair test")
    _git(repo, "add", "module.py", "conftest.py", "tests/test_repaired.py")
    _git(repo, "commit", "-qm", "base")
    base = _git(repo, "rev-parse", "HEAD")
    run_id = 731042
    repository = "owner/repo"
    aios = tmp_path / "authority-store"
    aios.mkdir()
    actor = "ci-repair-worker"

    registry = CapabilityRegistry()
    registry.register(Capability("repo_patch", "1", "AIOS", "external_effect",
                                 inputs=("patch",), outputs=("observation",), status="ACTIVE"))
    registry.persist(aios, actor=actor)
    policy_digest = persist_policy(aios, {
        "policy_type": "GOVERNING_POLICY", "task": "ci-repair", "allowed_effects": ["external_effect"],
    })
    contract = {
        "contract_type": CONTRACT_TYPE, "task_id": f"ci-repair-{run_id}", "scope": "repository",
        "actor": actor, "capabilities": ["repo_patch@1"],
        "input_digest": "sha256:" + __import__("hashlib").sha256(
            f"ci-failure:{repository}:{run_id}:{base}".encode()
        ).hexdigest(),
        "allowed_effects": ["external_effect"], "evidence_required": ["OBSERVED"],
        "max_attempts": 3, "terminal_states": ["OBSERVED_SUCCESS", "OBSERVED_FAILURE"],
        "policy_digest": policy_digest,
    }
    stored = persist_contract(aios, contract)
    permit = persist_permit(aios, stored, issuer="ci-repair-test-authority")
    files = [ProposedFile("module.py", "VALUE = 2\n")]
    worker = AgentRepairWorker(
        repo, object(), allowed_test_commands=(("python", "-m", "pytest", "-q"),),
        aios_dir=aios, contract_id=stored["contract_id"], permit_id=permit["permit_id"],
        actor=actor,
    )
    effect = worker.apply_via_aios(
        base_sha=base, files=files, logical_operation_id=f"repair-test:{run_id}:1",
    )
    tested = worker.test()
    proposal = {"schema": 2, "run_id": run_id, "repository": repository, "base_sha": base, "attempt": 1,
                "files": [{"path": x.path, "content": x.content} for x in files]}
    test = {
        "status": tested.status, "run_id": run_id, "repository": repository, "base_sha": base,
        "patch_digest": patch_digest(proposal["files"]),
        "evidence_refs": list(tested.evidence_refs), "results": list(tested.details.get("results", [])),
    }
    test["digest"] = compute_test_evidence_digest(test)
    effects = [{"attempt": 1, "effect_id": effect["effect_id"]}]
    kwargs = dict(
        contract_id=stored["contract_id"], permit_id=permit["permit_id"], actor=actor,
        repository=repository, run_id=run_id, base_sha=base, effects=effects, proposals=[proposal], test=test,
    )
    return aios, kwargs, effect


def test_repair_reconcile_accepts_verified_full_chain(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    assert kwargs["test"]["status"] == "PASS"
    result = reconcile_repair(aios, **kwargs)
    assert result["status"] == "RECONCILED"
    assert result["effects"][0]["state"] == "OBSERVED_SUCCESS"
    assert result["changed_paths"] == ["module.py"]


def test_repair_reconcile_rejects_unknown_effect_even_if_tests_pass(tmp_path, monkeypatch):
    aios, kwargs, effect = _case(tmp_path, monkeypatch)
    path = aios / _effect_rel(effect["effect_id"])
    record = json.loads(path.read_text(encoding="utf-8"))
    record["state"] = "UNKNOWN"
    path.write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(TransitionError, match="not OBSERVED_SUCCESS"):
        reconcile_repair(aios, **kwargs)


def test_repair_reconcile_rejects_changed_proposal_after_receipt(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["proposals"][0]["files"][0]["content"] = "VALUE = 999\n"
    with pytest.raises(TransitionError, match="does not bind the proposal patch/base"):
        reconcile_repair(aios, **kwargs)


def test_repair_reconcile_rejects_tampered_test_evidence(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["test"]["results"][0]["returncode"] = 1
    with pytest.raises(TransitionError, match="trusted test command did not exit successfully"):
        reconcile_repair(aios, **kwargs)


def _attach_targeted_test_evidence(kwargs):
    fingerprint = build_failure_fingerprint(
        "FAILED tests/test_repaired.py::test_repaired_value - AssertionError: original failure\n"
    )
    # Independent copies: production artifacts are JSON round-tripped, so a
    # proposal and the trusted selection never share one mutable object.
    for proposal in kwargs["proposals"]:
        proposal["failure_fingerprint"] = copy.deepcopy(fingerprint)
    nodeids = list(fingerprint["failed_nodeids"])
    kwargs["test"]["selection"] = {
        "mode": "TARGETED_THEN_FULL",
        "nodeids": nodeids,
        "reason": "exact_aios_stamped_failed_nodeids",
        "fingerprint": copy.deepcopy(fingerprint),
    }
    kwargs["test"]["results"] = [
        {"phase": "TARGETED", "command": ["python", "-m", "pytest", "-q", *nodeids], "returncode": 0},
        {"phase": "FULL_SUITE", "command": ["python", "-m", "pytest", "-q"], "returncode": 0},
    ]
    kwargs["test"]["evidence_refs"] = ["test:0:0", "test:1:0"]
    kwargs["test"]["digest"] = compute_test_evidence_digest(kwargs["test"])


def test_repair_reconcile_accepts_targeted_then_full_suite(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    _attach_targeted_test_evidence(kwargs)

    result = reconcile_repair(aios, **kwargs)

    assert result["status"] == "RECONCILED"


def test_repair_reconcile_rejects_targeted_only_without_full_suite(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    _attach_targeted_test_evidence(kwargs)
    kwargs["test"]["results"] = kwargs["test"]["results"][:1]
    kwargs["test"]["evidence_refs"] = ["test:0:0"]
    kwargs["test"]["digest"] = compute_test_evidence_digest(kwargs["test"])

    with pytest.raises(TransitionError, match="targeted test evidence must be followed by the full suite"):
        reconcile_repair(aios, **kwargs)


def test_repair_reconcile_rejects_targeted_selector_not_bound_to_proposal(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    _attach_targeted_test_evidence(kwargs)
    kwargs["proposals"][0]["failure_fingerprint"]["failed_nodeids"] = ["tests/test_other.py::test_other"]

    with pytest.raises(TransitionError, match="proposal failure fingerprint differs"):
        reconcile_repair(aios, **kwargs)


def test_repair_reconcile_accepts_explicit_full_suite_fallback(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["test"]["selection"] = {
        "mode": "FULL_SUITE",
        "nodeids": [],
        "reason": "fingerprint_unavailable_or_ambiguous",
        "fingerprint": build_failure_fingerprint("unrecognized CI output"),
    }
    kwargs["test"]["results"][0]["phase"] = "FULL_SUITE"
    kwargs["test"]["digest"] = compute_test_evidence_digest(kwargs["test"])

    result = reconcile_repair(aios, **kwargs)

    assert result["status"] == "RECONCILED"


# AIOS-REGRESSION: producer emits "sha256:<hex>" fingerprints; reconcile used to
# require bare 64-char digests, so every TARGETED_THEN_FULL run was rejected.
def test_repair_reconcile_accepts_producer_fingerprint_format(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    _attach_targeted_test_evidence(kwargs)
    assert kwargs["test"]["selection"]["fingerprint"]["fingerprint"].startswith("sha256:")
    assert reconcile_repair(aios, **kwargs)["status"] == "RECONCILED"


def _restamp_fingerprint(kwargs, mutate):
    fingerprint = copy.deepcopy(kwargs["test"]["selection"]["fingerprint"])
    mutate(fingerprint)
    kwargs["test"]["selection"]["fingerprint"] = fingerprint
    for proposal in kwargs["proposals"]:
        proposal["failure_fingerprint"] = copy.deepcopy(fingerprint)
    kwargs["test"]["digest"] = compute_test_evidence_digest(kwargs["test"])


def test_repair_reconcile_rejects_bare_hex_fingerprint(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    _attach_targeted_test_evidence(kwargs)
    _restamp_fingerprint(kwargs, lambda fp: fp.update(fingerprint=fp["fingerprint"][len("sha256:"):]))
    with pytest.raises(TransitionError, match="fingerprint digest is malformed"):
        reconcile_repair(aios, **kwargs)


def test_repair_reconcile_rejects_fingerprint_identity_not_matching_digest(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    _attach_targeted_test_evidence(kwargs)
    _restamp_fingerprint(kwargs, lambda fp: fp.update(exception_types=["RuntimeError"]))
    with pytest.raises(TransitionError, match="fingerprint digest mismatch"):
        reconcile_repair(aios, **kwargs)


def test_repair_reconcile_rejects_boolean_false_returncode(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["test"]["results"][0]["returncode"] = False
    kwargs["test"]["evidence_refs"] = ["test:0:False"]
    kwargs["test"]["digest"] = compute_test_evidence_digest(kwargs["test"])
    with pytest.raises(TransitionError, match="did not exit successfully"):
        reconcile_repair(aios, **kwargs)


def test_repair_reconcile_rejects_non_object_command_result(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["test"]["results"] = ["python -m pytest -q"]
    kwargs["test"]["digest"] = compute_test_evidence_digest(kwargs["test"])
    with pytest.raises(TransitionError, match="command results are malformed"):
        reconcile_repair(aios, **kwargs)
