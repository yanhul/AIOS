"""Regression tests for P2 security hardening (artifact_attestation, evidence, gateway_retry_permit)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from core.artifact_attestation import attest_artifact, verify_artifact_attestation
from core.evidence import EvidenceRecord, attest_evidence, verify_evidence, verify_evidence_attestation
from core.gateway_retry_permit import GatewayRetryPermitSigner


def test_artifact_attestation_rejects_delimiter_injection_and_malformed_inputs():
    secret = "unit-test-artifact-secret-32"
    att = attest_artifact("proposal", "run-1", "sha256:" + "a" * 64, secret)
    assert verify_artifact_attestation("proposal", "run-1", "sha256:" + "a" * 64, att, secret) is True

    with pytest.raises(ValueError):
        attest_artifact("proposal\nforged", "run-1", "sha256:" + "a" * 64, secret)
    with pytest.raises(ValueError):
        attest_artifact("proposal", "run-1\r\n", "sha256:" + "a" * 64, secret)
    with pytest.raises(ValueError):
        attest_artifact("proposal", "run-1", "sha256:" + "a" * 64, " " * 20)

    bad_sig = dict(att, signature="Z" * 64)
    assert verify_artifact_attestation("proposal", "run-1", "sha256:" + "a" * 64, bad_sig, secret) is False
    assert verify_artifact_attestation("proposal", "run-1", "sha256:" + "a" * 64, att, " " * 20) is False


def test_evidence_rejects_control_chars_and_type_coercion():
    secret = "unit-test-evidence-secret-32"
    rec = EvidenceRecord(
        evidence_id="EV-1",
        level="OBSERVED",
        source_ref="src://1",
        claim="observed",
        run_id="run-1",
        provider="repo_patch",
    ).as_record()
    assert verify_evidence(rec) is True
    rec["attestation"] = attest_evidence(rec, secret)
    assert verify_evidence_attestation(rec, secret) is True

    # Non-string field must not be coerced by str()
    coerced = dict(rec, evidence_id=123)
    assert verify_evidence(coerced) is False

    # Control characters rejected
    with pytest.raises(ValueError):
        EvidenceRecord("EV-1", "OBSERVED", "src://1", "claim", "run\n1", "repo_patch")

    # Whitespace secret and non-hex signature rejected
    assert verify_evidence_attestation(rec, " " * 24) is False
    bad_auth = dict(rec, attestation=dict(rec["attestation"], signature="x" * 64))
    assert verify_evidence_attestation(bad_auth, secret) is False


def test_gateway_retry_permit_from_env_rejects_symlink_and_bad_permissions(tmp_path: Path):
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        pytest.skip("cryptography unavailable")

    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    key_path = tmp_path / "retry.pem"
    key_path.write_bytes(pem)
    os.chmod(key_path, 0o600)

    # Positive control
    signer = GatewayRetryPermitSigner.from_env({"AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": str(key_path)})
    assert signer.key_id.startswith("ed25519:")

    # Symlink rejected
    if hasattr(os, "symlink"):
        link_path = tmp_path / "retry-link.pem"
        try:
            os.symlink(key_path, link_path)
        except OSError:
            pytest.skip("symlink creation not permitted")
        with pytest.raises(ValueError, match="symlink|unreadable"):
            GatewayRetryPermitSigner.from_env({"AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": str(link_path)})

    # Hardlink rejected on POSIX
    if os.name == "posix" and hasattr(os, "link"):
        hard_path = tmp_path / "retry-hard.pem"
        os.link(key_path, hard_path)
        try:
            with pytest.raises(ValueError, match="hard links"):
                GatewayRetryPermitSigner.from_env({"AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": str(key_path)})
        finally:
            hard_path.unlink()

    # Group/world permissions rejected
    os.chmod(key_path, 0o644)
    with pytest.raises(ValueError, match="group/world"):
        GatewayRetryPermitSigner.from_env({"AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE": str(key_path)})
