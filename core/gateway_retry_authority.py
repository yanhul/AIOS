"""L6 authority operations for governed Gateway retry permits.

The L2 transport adapter supplies already-reconciled facts; this module owns
retry authorization and private-key signing/verification. It deliberately
does not import transport, subprocess, or provider code.
"""
from __future__ import annotations

from collections.abc import Mapping

from .effect_authority import issue_retry_authorization
from .gateway_retry_permit import GatewayRetryPermitSigner


def prepare_retry_authorization(aios_dir, effect_id, actor, attempt, issuer, reason,
                                *, issuer_secret, keyring=None, now=None):
    """Create the separation-of-duties authorization in the L6 authority layer."""
    return issue_retry_authorization(
        aios_dir, effect_id, actor, attempt, issuer, reason,
        issuer_secret=issuer_secret, keyring=keyring, now=now,
    )


def seal_retry_permit(signer, fields: Mapping[str, object]) -> dict:
    """Sign the exact permit fields using the deployment-held L6 signer."""
    if not isinstance(signer, GatewayRetryPermitSigner):
        raise ValueError("Gateway retry permit requires the L6 Ed25519 signer")
    return signer.sign(fields)


def verify_retry_permit(signer, permit: Mapping[str, object]) -> bool:
    """Verify a persisted permit using the L6 signer trust context."""
    if not isinstance(signer, GatewayRetryPermitSigner):
        return False
    return signer.verify(permit)


__all__ = ["prepare_retry_authorization", "seal_retry_permit", "verify_retry_permit"]
