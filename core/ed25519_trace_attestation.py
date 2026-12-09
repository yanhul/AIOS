"""Ed25519 verification for externally anchored CI trace attestations.

The trusted public key and fresh challenge MUST come from a trust domain
outside the repository and CI job being evaluated. This module never loads
keys from the repository, never signs attestations, and never persists replay
state. The caller must issue a one-time nonce and consume it atomically.
Without those external controls, verification MUST NOT be treated as trust.
"""
from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from core.gitlab_trace_provenance import verify_gitlab_trace_provenance

_SCHEMA = "aios.signed-gitlab-trace-attestation/v1"
_MAX_VALIDITY_SECONDS = 300
_ENVELOPE_KEYS = {"payload", "signature"}


def canonical_attestation_bytes(payload: dict[str, Any]) -> bytes:
    """Canonical UTF-8 JSON bytes covered by the Ed25519 signature."""
    if not isinstance(payload, dict):
        raise ValueError("attestation payload must be an object")
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")


def verify_signed_gitlab_trace_attestation(
    envelope: Any,
    *,
    trusted_public_key: bytes,
    expected_key_id: str,
    expected_nonce: str,
    now: int,
    expected_project_id: int,
    expected_pipeline_id: int,
    expected_job_id: int,
    expected_commit_sha: str,
    expected_ref: str,
    raw_trace: str,
) -> dict[str, Any]:
    """Verify signature, fresh challenge, validity window and trace binding.

    The returned trusted flag is meaningful only if the supplied key is
    independently pinned and expected_nonce is fresh, unpredictable and
    atomically single-use in the caller's trust domain.
    """
    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_KEYS:
        raise ValueError("attestation envelope is malformed")
    if not isinstance(trusted_public_key, bytes) or len(trusted_public_key) != 32:
        raise ValueError("trusted Ed25519 public key must be 32 raw bytes")
    if not isinstance(expected_key_id, str) or not expected_key_id:
        raise ValueError("expected_key_id is required")
    if not isinstance(expected_nonce, str) or len(expected_nonce) < 32:
        raise ValueError("expected_nonce must be a fresh challenge")
    if type(now) is not int or now < 0:
        raise ValueError("now must be a non-negative integer")

    payload = envelope["payload"]
    if not isinstance(payload, dict):
        raise ValueError("attestation payload is malformed")
    required = {
        "schema", "key_id", "nonce", "issued_at", "expires_at", "provenance",
    }
    if set(payload) != required:
        raise ValueError("attestation payload fields are missing or unexpected")
    if payload["schema"] != _SCHEMA:
        raise ValueError("attestation schema mismatch")
    if payload["key_id"] != expected_key_id:
        raise ValueError("attestation key_id mismatch")
    if payload["nonce"] != expected_nonce:
        raise ValueError("attestation nonce mismatch")
    issued_at, expires_at = payload["issued_at"], payload["expires_at"]
    if type(issued_at) is not int or type(expires_at) is not int:
        raise ValueError("attestation timestamps must be integers")
    if issued_at > now or expires_at < now or expires_at <= issued_at:
        raise ValueError("attestation is not currently valid")
    if expires_at - issued_at > _MAX_VALIDITY_SECONDS:
        raise ValueError("attestation validity window is too long")

    signature_text = envelope["signature"]
    if not isinstance(signature_text, str):
        raise ValueError("attestation signature must be base64 text")
    try:
        signature = base64.b64decode(signature_text, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("attestation signature encoding is invalid") from exc
    if len(signature) != 64:
        raise ValueError("attestation signature length is invalid")

    try:
        Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(
            signature, canonical_attestation_bytes(payload),
        )
    except (InvalidSignature, ValueError) as exc:
        raise ValueError("attestation signature verification failed") from exc

    verify_gitlab_trace_provenance(
        payload["provenance"],
        expected_project_id=expected_project_id,
        expected_pipeline_id=expected_pipeline_id,
        expected_job_id=expected_job_id,
        expected_commit_sha=expected_commit_sha,
        expected_ref=expected_ref,
        raw_trace=raw_trace,
    )
    return {
        "status": "VERIFIED_EXTERNAL_SIGNATURE",
        "key_id": expected_key_id,
        "nonce": expected_nonce,
        "trusted_for_narrowing": True,
        "provenance": payload["provenance"],
    }


__all__ = ["canonical_attestation_bytes", "verify_signed_gitlab_trace_attestation"]
