# AIOS-CONTRACT: promotion requires permit, store-bound consumed Ed25519 receipts, exact patch and a
#                verified, consumed runner attestation; anything else raises.
# AIOS-REGRESSION: F3/F4 receipt replay, F6 unsigned PASS.
# AIOS-OWNER: security/L5-F3-F4-F6-F7 remediation (PR #184)
# AIOS-BASELINE: fixture attestation is a synthetic future production runner's black-box contract run;
#                the verifier loads contracts from the trusted base commit itself (F7-AUDIT-04).
# AIOS-COVERAGE-GAP: attestation is synthetic (no production key custody exists).
"""Regression tests for authority -> patch -> receipt -> tests -> reconcile repair lineage."""
from __future__ import annotations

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
from tests.provider_keys import KEYRING_JSON, SIGNING_KEYS_JSON


def _git(root: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=root, text=True, capture_output=True, check=True).stdout.strip()


def _hmac_case(tmp_path, monkeypatch):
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
        # Deliberately forge a PASS claim: this fixture tests that unsigned,
        # self-attested JSON cannot satisfy the asymmetric runner-attestation gate.
        "status": "PASS", "run_id": run_id, "repository": repository, "base_sha": base,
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


T_NOW = None


def _ed_keys():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from core.provider_ed25519 import Ed25519ReceiptSigner
    from core.trusted_test_evidence import TestRunnerSigner
    provider = Ed25519ReceiptSigner("repo_patch", Ed25519PrivateKey.generate())
    runner = TestRunnerSigner(Ed25519PrivateKey.generate())
    return provider, runner


REPAIRED_CONTRACT = {"schema": "aios.blackbox-contract/v1", "cases": [
    {"id": "value", "module": "module", "callable": "value", "args": [], "kwargs": {}, "expect": {"returns": 2}}]}
# base SHA -> trusted repository holding it (the verifier loads contracts from there itself).
BASE_REPOS: dict[str, str] = {}


def _attested_test(runner, *, repository, run_id, base, patch, **overrides):
    """Synthetic statement of a (future) PRODUCTION runner with independently attested execution.

    Every field the verifier recomputes (base tree, protected configuration, contract and
    inventory digests) is taken from the real base commit; no runner in this repository can
    make the execution-attestation claim (see tests/test_f7_audit_remediation.py)."""
    from core import blackbox_contract as bc
    from core.attestation_signer import recompute_base
    from core.trusted_test_evidence import EXECUTION_ATTESTATION_REQUIRED, build_statement, inventory_digest
    # A base that is not a commit of any fixture repository (binding-mismatch tests): digests come
    # from the most recent real base, the statement carries the foreign SHA.
    real = base if base in BASE_REPOS else list(BASE_REPOS)[-1]
    repo = BASE_REPOS[real]
    contracts = bc.load_from_git(repo, real)
    base_tree, config_digest, _ = recompute_base(repo, real)
    inventory = [c["case_id"] for c in contracts["cases"]]
    evidence = {"contract_digest": contracts["digest"],
                "cases": [{"case_id": inventory[0], "observation": {"kind": "returned", "value": 2}}]}
    completion = {"status": "COMPLETE", "verdict": "PASS", "reasons": [],
                  "base_inventory_count": 1, "base_inventory_digest": inventory_digest(inventory),
                  "collected": 1, "passed": 1, "failed": 0, "skipped": 0}
    completion.update(overrides.pop("completion", {}))
    statement = build_statement(
        repository=repository, run_id=run_id, base_sha=base, base_tree=base_tree, patch_digest=patch,
        test_config_digest=config_digest, base_inventory=inventory,
        environment={"runner": "test", "os_sandbox": "REQUIRED_AND_USED",
                     "oracle_isolation": "INDEPENDENT_PROCESS", "verdict_engine": "TRUSTED_ORACLE_INTERPRETER"},
        completion=completion, stdout="1 passed", stderr="", junit_xml=b"<testsuite tests='1'/>",
        verdict_provenance="INDEPENDENT_OF_CANDIDATE",
        **{"command": bc.BLACKBOX_COMMAND, "blackbox_evidence": evidence, "contract_digest": contracts["digest"],
           "test_inventory_digest": contracts["inventory"]["digest"],
           "execution_attestation": EXECUTION_ATTESTATION_REQUIRED, **overrides})
    attestation = runner.sign(statement)
    return {"status": statement["status"], "run_id": run_id, "repository": repository,
            "base_sha": base, "patch_digest": patch, "attestation": attestation}


def _case(tmp_path, monkeypatch):
    """Promotable chain: Ed25519 repo_patch receipt + Ed25519 runner attestation."""
    from core.effect_authority import create_effect, dispatch, observe
    from core.provider_ed25519 import ED25519_KEYRING_ENV
    from core.trusted_test_evidence import TEST_RUNNER_KEYRING_ENV
    provider, runner = _ed_keys()
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "test-authority-attestation-secret")
    monkeypatch.setenv("AIOS_PROVIDER_KEYRING", KEYRING_JSON)
    monkeypatch.setenv(ED25519_KEYRING_ENV, json.dumps({"repo_patch": {
        "key_id": provider.key_id, "public_key": provider.public_key_hex, "revoked": False}}))
    monkeypatch.setenv(TEST_RUNNER_KEYRING_ENV, json.dumps({runner.key_id: {
        "public_key": runner.public_key_hex, "revoked": False}}))
    from tests.f7_audit_support import Repo
    trusted = Repo(contract=REPAIRED_CONTRACT, parent=tmp_path)
    BASE_REPOS[trusted.base] = str(trusted.repo)
    base, run_id, repository, actor = trusted.base, 731042, "owner/repo", "ci-repair-worker"
    aios = tmp_path / "authority-store"
    aios.mkdir()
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
            f"ci-failure:{repository}:{run_id}:{base}".encode()).hexdigest(),
        "allowed_effects": ["external_effect"], "evidence_required": ["OBSERVED"],
        "max_attempts": 3, "terminal_states": ["OBSERVED_SUCCESS", "OBSERVED_FAILURE"],
        "policy_digest": policy_digest,
    }
    stored = persist_contract(aios, contract)
    permit = persist_permit(aios, stored, issuer="ci-repair-test-authority")
    files = [{"path": "module.py", "content": "VALUE = 2\n"}]
    effect = create_effect(str(aios), stored["contract_id"], f"repair-test:{run_id}:1", actor,
                           permit["permit_id"], "external_effect")
    attempt_id = effect["effect_id"] + ":attempt:1"
    effect = dispatch(str(aios), effect["effect_id"], actor, attempt_id, "repo_patch")
    raw = {"patch_digest": patch_digest(files), "base_sha": base, "changed": [
        {"path": "module.py", "content_sha256": __import__("hashlib").sha256(b"VALUE = 2\n").hexdigest()}]}
    auth = provider.sign(effect=effect, attempt_id=attempt_id, provider_operation_id="repo_patch:op-1",
                         outcome="OBSERVED_SUCCESS", observation=raw)
    observe(str(aios), effect["effect_id"], actor, "OBSERVED_SUCCESS", {
        "effect_id": effect["effect_id"], "attempt_id": attempt_id, "provider": "repo_patch",
        "provider_operation_id": "repo_patch:op-1", "observation": raw, "authentication": auth})
    proposal = {"schema": 2, "run_id": run_id, "repository": repository, "base_sha": base, "attempt": 1,
                "files": files}
    test = _attested_test(runner, repository=repository, run_id=run_id, base=base, patch=patch_digest(files))
    kwargs = dict(
        contract_id=stored["contract_id"], permit_id=permit["permit_id"], actor=actor,
        repository=repository, run_id=run_id, base_sha=base,
        effects=[{"attempt": 1, "effect_id": effect["effect_id"]}], proposals=[proposal], test=test,
        trusted_repo=str(trusted.repo),
    )
    kwargs["_runner"] = runner
    return aios, kwargs, effect


def _call(aios, kwargs):
    kw = {k: v for k, v in kwargs.items() if not k.startswith("_")}
    return reconcile_repair(aios, **kw)


def test_repair_reconcile_accepts_verified_full_chain(tmp_path, monkeypatch, downstream_test_only_attestation):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    assert kwargs["test"]["status"] == "PASS"
    result = _call(aios, kwargs)
    assert result["attestation_id"].startswith("TA-")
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
        _call(aios, kwargs)


def test_load_effects_rejects_direct_unsigned_observed_state(tmp_path, monkeypatch):
    from core.external_effect import load_effects
    from core.mutation import commit_batch
    aios, kwargs, effect = _hmac_case(tmp_path, monkeypatch)
    path = aios / _effect_rel(effect["effect_id"])
    forged = json.loads(path.read_text(encoding="utf-8"))
    forged["state"] = "OBSERVED_SUCCESS"
    forged.pop("provider_observation", None)
    commit_batch(str(aios), [(_effect_rel(effect["effect_id"]), forged)])
    with pytest.raises(TransitionError, match="persisted observed effect has no provider receipt"):
        load_effects(str(aios))
    from core.gateway_effect_adapter import _load_persisted_effect
    with pytest.raises(TransitionError, match="persisted observed effect has no provider receipt"):
        _load_persisted_effect(str(aios), effect["effect_id"])


def test_repair_reconcile_rejects_expired_provider_receipt(tmp_path, monkeypatch):
    aios, kwargs, effect = _case(tmp_path, monkeypatch)
    observed = json.loads((aios / _effect_rel(effect["effect_id"])).read_text(encoding="utf-8"))
    expires_at = observed["provider_observation"]["provider_authentication"]["expires_at"]
    import core.effect_authority as effect_authority
    monkeypatch.setattr(effect_authority.time, "time", lambda: float(expires_at) + 1.0)
    with pytest.raises(TransitionError, match="provider receipt has expired"):
        _call(aios, kwargs)


def test_repair_reconcile_rejects_changed_proposal_after_receipt(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["proposals"][0]["files"][0]["content"] = "VALUE = 999\n"
    with pytest.raises(TransitionError, match="does not bind the proposal patch/base"):
        _call(aios, kwargs)


def test_repair_reconcile_rejects_tampered_test_evidence(tmp_path, monkeypatch):
    aios, kwargs, _ = _case(tmp_path, monkeypatch)
    kwargs["test"]["attestation"]["statement"]["completion"]["failed"] = 1
    with pytest.raises(TransitionError, match="signature is invalid"):
        _call(aios, kwargs)


def test_repair_reconcile_rejects_self_attested_hmac_receipt_and_unsigned_pass(tmp_path, monkeypatch):
    """Previously accepted: in-process HMAC receipt + forged PASS JSON with recomputed SHA-256."""
    aios, kwargs, _ = _hmac_case(tmp_path, monkeypatch)
    assert kwargs["test"]["status"] == "PASS"
    assert kwargs["test"]["digest"] == compute_test_evidence_digest(kwargs["test"])
    with pytest.raises(TransitionError, match="not asymmetrically signed"):
        reconcile_repair(aios, **kwargs)
