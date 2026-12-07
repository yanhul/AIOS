import inspect
import os
import pytest

import core.authority as authority
from core.authority import authorize, persist_contract, persist_permit
from core.capabilities import Capability, CapabilityRegistry
from core.mutation import TransitionError
from core.policy_registry import persist_policy


def make_contract(policy_digest):
    return {
        "contract_type": "EXECUTION_CONTRACT", "task_id": "RESEARCH_BC7", "scope": "research",
        "actor": "bc-controller", "capabilities": ["research_is_validation@1"],
        "input_digest": "sha256:input", "allowed_effects": ["persist_evidence"],
        "evidence_required": ["is_validation_report"], "max_attempts": 3,
        "terminal_states": ["PROMOTED", "REJECTED", "HOLD"], "policy_digest": policy_digest,
    }


def setup_authority(td):
    registry = CapabilityRegistry()
    registry.register(Capability("research_is_validation", "1", "test-fixture", "research", status="ACTIVE"))
    registry.persist(td, "test-fixture")
    policy = persist_policy(td, {"policy_type": "GOVERNING_POLICY", "name": "research-fixture"})
    contract = make_contract(policy)
    persist_contract(td, contract)
    return contract


def test_authority_module_exposes_no_shared_secret_signing_api():
    assert not hasattr(authority, "persist_attestation")
    assert not hasattr(authority, "load_attestation")
    assert not hasattr(authority, "AUTHORITY_ATTESTATION_SECRET_ENV")
    assert "secret" not in inspect.signature(authorize).parameters


def test_persist_permit_blocks_legacy_mode_without_fallback(tmp_path, monkeypatch):
    contract = setup_authority(str(tmp_path))
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_MODE", "legacy-hmac")
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "legacy-test-secret-that-must-not-be-used")
    with pytest.raises(TransitionError, match="legacy or unsupported"):
        persist_permit(str(tmp_path), contract, "AIOS_AUTHORITY")
    assert not (tmp_path / "authority" / "attestations").exists()
    assert not (tmp_path / "authority" / "permits").exists()


def test_persist_permit_requires_independent_authority_configuration(tmp_path, monkeypatch):
    contract = setup_authority(str(tmp_path))
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_SOCKET", raising=False)
    monkeypatch.delenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", raising=False)
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "legacy-test-secret-that-must-not-be-used")
    with pytest.raises(TransitionError, match="AIOS_AUTHORITY_SOCKET"):
        persist_permit(str(tmp_path), contract, "AIOS_AUTHORITY")
    assert not (tmp_path / "authority" / "attestations").exists()
    assert not (tmp_path / "authority" / "permits").exists()


def test_persist_permit_rejects_malformed_public_key_before_persisting(tmp_path, monkeypatch):
    contract = setup_authority(str(tmp_path))
    monkeypatch.delenv("AIOS_AUTHORITY_ATTESTATION_MODE", raising=False)
    monkeypatch.setenv("AIOS_AUTHORITY_SOCKET", "/tmp/aios-test-authority.sock")
    monkeypatch.setenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", "ab" * 31 + " ")
    with pytest.raises(TransitionError, match="exactly 32-byte hex"):
        persist_permit(str(tmp_path), contract, "AIOS_AUTHORITY")
    assert not (tmp_path / "authority" / "permits").exists()


def test_authorize_requires_public_key_and_ignores_legacy_secret(tmp_path, monkeypatch):
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "legacy-test-secret-that-must-not-be-used")
    monkeypatch.delenv("AIOS_AUTHORITY_ED25519_PUBLIC_KEY", raising=False)
    with pytest.raises(TransitionError, match="AIOS_AUTHORITY_ED25519_PUBLIC_KEY"):
        authorize(str(tmp_path), "contract-id", "permit-id")
