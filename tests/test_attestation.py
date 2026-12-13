import pytest

from core.attestation import (
    AuthorityVerifier,
    AttestationError,
    issue_attestation,
    verify_attestation,
)
from core.contract import issue_permit
from tests.authority_keys import signer


def contract():
    return {
        "contract_type": "EXECUTION_CONTRACT",
        "task_id": "RESEARCH_BC7",
        "scope": "research",
        "actor": "bc-controller",
        "capabilities": ["research_is_validation"],
        "input_digest": "sha256:input",
        "allowed_effects": ["persist_evidence"],
        "evidence_required": ["is_validation_report"],
        "max_attempts": 3,
        "terminal_states": ["PROMOTED", "REJECTED", "HOLD"],
        "policy_digest": "sha256:policy",
    }


def test_attestation_binds_external_permit():
    c = contract()
    p = issue_permit(c, "AIOS_AUTHORITY")
    authority_signer = signer()
    verifier = AuthorityVerifier.from_env()
    a = issue_attestation(c, p, authority_signer)
    assert verify_attestation(c, p, a, verifier) is True

    forged = dict(a)
    forged["permit_id"] = "PT-forged"
    with pytest.raises(AttestationError, match="not bound to permit"):
        verify_attestation(c, p, forged, verifier)

    forged_signature = dict(a)
    forged_signature["signature"] = "00" * 64
    with pytest.raises(AttestationError, match="signature invalid"):
        verify_attestation(c, p, forged_signature, verifier)


def test_attestation_rejects_legacy_hmac_secret_api():
    c = contract()
    p = issue_permit(c, "AIOS_AUTHORITY")
    with pytest.raises(AttestationError, match="AuthoritySigner"):
        issue_attestation(c, p, "short")
    a = issue_attestation(c, p, signer())
    with pytest.raises(AttestationError, match="AuthorityVerifier"):
        verify_attestation(c, p, a, "short")
