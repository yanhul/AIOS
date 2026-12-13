"""HMAC binding for same-run pipeline artifacts."""
from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any, Mapping

ATTESTATION_TYPE = "AIOS_PIPELINE_ARTIFACT_ATTESTATION"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _valid_field(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and "\n" not in value
        and "\r" not in value
        and "\x00" not in value
    )


def _valid_secret(secret: Any) -> bool:
    return isinstance(secret, str) and len(secret) >= 16 and bool(secret.strip())


def _message(kind: str, run_id: str, digest: str) -> bytes:
    return f"{ATTESTATION_TYPE}\n{kind}\n{run_id}\n{digest}".encode("utf-8")


def attest_artifact(kind: str, run_id: str, digest: str, secret: str) -> dict[str, str]:
    if not all(_valid_field(v) for v in (kind, run_id, digest)):
        raise ValueError("artifact kind, run_id, and digest are required without control characters")
    if not _valid_secret(secret):
        raise ValueError("artifact signing secret must contain at least 16 characters")
    signature = hmac.new(secret.encode("utf-8"), _message(kind, run_id, digest), hashlib.sha256).hexdigest()
    return {
        "type": ATTESTATION_TYPE,
        "algorithm": "HMAC-SHA256",
        "kind": kind,
        "run_id": run_id,
        "digest": digest,
        "signature": signature,
    }


def verify_artifact_attestation(
    kind: str,
    run_id: str,
    digest: str,
    attestation: Mapping[str, Any] | None,
    secret: str,
) -> bool:
    if not _valid_secret(secret) or not all(_valid_field(v) for v in (kind, run_id, digest)):
        return False
    if not isinstance(attestation, Mapping):
        return False
    if set(attestation) != {"type", "algorithm", "kind", "run_id", "digest", "signature"}:
        return False
    if (
        attestation.get("type") != ATTESTATION_TYPE
        or attestation.get("algorithm") != "HMAC-SHA256"
        or attestation.get("kind") != kind
        or attestation.get("run_id") != run_id
        or attestation.get("digest") != digest
    ):
        return False
    sig = attestation.get("signature")
    if not isinstance(sig, str) or not _HEX64.fullmatch(sig):
        return False
    expected = hmac.new(secret.encode("utf-8"), _message(kind, run_id, digest), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


__all__ = ["ATTESTATION_TYPE", "attest_artifact", "verify_artifact_attestation"]
