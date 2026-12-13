"""AIOS-owned append-only evidence/provenance records with trusted attestations."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import hashlib
import hmac
import json
import re
from typing import Any, Mapping

LEVELS = ("OBSERVED", "EVIDENCED", "VERIFIED_DIGITAL", "VERIFIED_PHYSICAL", "PROMOTED")
ATTESTATION_TYPE = "AIOS_EVIDENCE_ATTESTATION"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _has_control_chars(value: str) -> bool:
    return "\n" in value or "\r" in value or "\x00" in value


def _valid_secret(secret: Any) -> bool:
    return isinstance(secret, str) and len(secret) >= 16 and bool(secret.strip())


@dataclass(frozen=True)
class EvidenceRecord:
    evidence_id: str
    level: str
    source_ref: str
    claim: str
    run_id: str
    provider: str
    artifact_ref: str | None = None
    parent_evidence_id: str | None = None
    source_digest: str | None = None
    evidence_digest: str | None = None
    test_digest: str | None = None
    candidate_digest: str | None = None

    def __post_init__(self) -> None:
        if self.level not in LEVELS:
            raise ValueError("invalid evidence level")
        for field_val in (self.evidence_id, self.source_ref, self.claim, self.run_id, self.provider):
            if not isinstance(field_val, str) or not field_val.strip() or _has_control_chars(field_val):
                raise ValueError("evidence identity/source/claim/run/provider are required without control characters")
        for opt_val in (
            self.artifact_ref,
            self.parent_evidence_id,
            self.source_digest,
            self.evidence_digest,
            self.test_digest,
            self.candidate_digest,
        ):
            if opt_val is not None and (not isinstance(opt_val, str) or _has_control_chars(opt_val)):
                raise ValueError("optional evidence fields must be strings without control characters")

    @property
    def digest(self) -> str:
        data = {
            "evidence_id": self.evidence_id,
            "level": self.level,
            "source_ref": self.source_ref,
            "claim": self.claim,
            "run_id": self.run_id,
            "provider": self.provider,
            "artifact_ref": self.artifact_ref,
            "parent_evidence_id": self.parent_evidence_id,
            "source_digest": self.source_digest,
            "evidence_digest": self.evidence_digest,
            "test_digest": self.test_digest,
            "candidate_digest": self.candidate_digest,
        }
        return sha256(
            json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        ).hexdigest()

    def as_record(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "level": self.level,
            "source_ref": self.source_ref,
            "claim": self.claim,
            "run_id": self.run_id,
            "provider": self.provider,
            "artifact_ref": self.artifact_ref,
            "parent_evidence_id": self.parent_evidence_id,
            "source_digest": self.source_digest,
            "evidence_digest": self.evidence_digest,
            "test_digest": self.test_digest,
            "candidate_digest": self.candidate_digest,
            "digest": self.digest,
        }


def verify_evidence(record: Mapping[str, Any]) -> bool:
    if not isinstance(record, Mapping):
        return False
    required = ("evidence_id", "level", "source_ref", "claim", "run_id", "provider")
    for key in required:
        if not isinstance(record.get(key), str):
            return False
    try:
        obj = EvidenceRecord(
            record["evidence_id"],
            record["level"],
            record["source_ref"],
            record["claim"],
            record["run_id"],
            record["provider"],
            record.get("artifact_ref"),
            record.get("parent_evidence_id"),
            record.get("source_digest"),
            record.get("evidence_digest"),
            record.get("test_digest"),
            record.get("candidate_digest"),
        )
    except (KeyError, TypeError, ValueError):
        return False
    return isinstance(record.get("digest"), str) and obj.digest == record.get("digest")


def _attestation_message(record: Mapping[str, Any]) -> bytes:
    return (
        ATTESTATION_TYPE
        + "\n"
        + str(record["digest"])
        + "\n"
        + str(record["provider"])
        + "\n"
        + str(record["run_id"])
    ).encode("utf-8")


def attest_evidence(record: Mapping[str, Any], secret: str) -> dict[str, str]:
    if not _valid_secret(secret):
        raise ValueError("evidence signing secret must contain at least 16 characters")
    if not verify_evidence(record):
        raise ValueError("cannot attest invalid evidence record")
    signature = hmac.new(secret.encode("utf-8"), _attestation_message(record), hashlib.sha256).hexdigest()
    return {"type": ATTESTATION_TYPE, "algorithm": "HMAC-SHA256", "signature": signature}


def verify_evidence_attestation(record: Mapping[str, Any], secret: str) -> bool:
    if not _valid_secret(secret) or not verify_evidence(record):
        return False
    auth = record.get("attestation")
    if not isinstance(auth, Mapping) or set(auth) != {"type", "algorithm", "signature"}:
        return False
    if auth.get("type") != ATTESTATION_TYPE or auth.get("algorithm") != "HMAC-SHA256":
        return False
    sig = auth.get("signature")
    if not isinstance(sig, str) or not _HEX64.fullmatch(sig):
        return False
    expected = hmac.new(secret.encode("utf-8"), _attestation_message(record), hashlib.sha256).hexdigest()
    return hmac.compare_digest(sig, expected)


__all__ = [
    "LEVELS",
    "EvidenceRecord",
    "verify_evidence",
    "attest_evidence",
    "verify_evidence_attestation",
    "ATTESTATION_TYPE",
]
