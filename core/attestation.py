"""Legacy shared-secret attestations are disabled.

Production permit authenticity is provided only by the isolated Ed25519
authority service in :mod:`core.authority_service`. This compatibility module
intentionally contains no HMAC implementation and never accepts key material.
"""

ATTESTATION_TYPE = "EXECUTION_PERMIT_ATTESTATION"


class LegacyAttestationDisabled(RuntimeError):
    """Raised when a caller attempts to use the retired shared-secret API."""


def issue_attestation(contract: dict, permit: dict) -> dict:
    """Reject legacy signing; callers must request authority-service attestation."""
    raise LegacyAttestationDisabled(
        "shared-secret attestation is disabled; use the independent Ed25519 authority"
    )


def verify_attestation(contract: dict, permit: dict, attestation: dict) -> bool:
    """Reject legacy verification; use the public-key-only authority verifier."""
    raise LegacyAttestationDisabled(
        "shared-secret attestation verification is disabled; use Ed25519 verification"
    )


__all__ = [
    "ATTESTATION_TYPE",
    "LegacyAttestationDisabled",
    "issue_attestation",
    "verify_attestation",
]
