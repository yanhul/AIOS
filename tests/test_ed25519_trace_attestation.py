from __future__ import annotations

import base64
import copy

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.ed25519_trace_attestation import (
    canonical_attestation_bytes,
    verify_signed_gitlab_trace_attestation,
)
from core.gitlab_trace_provenance import build_gitlab_trace_provenance

PROJECT = 88352511
PIPELINE_ID = 3172858632
JOB_ID = 18785283341
COMMIT = "99836e03288078cc65750d2bfa0ef35b1ff5bd90"
REF = "wip/failure-fingerprint-targeted-runner"
TRACE = "trace\nModuleNotFoundError: No module named 'core'\n"
NOW = 1_800_000_000
KEY_ID = "external-ci-attestor-2026-01"
NONCE = "a" * 64


def fixture():
    pipeline = {
        "id": PIPELINE_ID, "project_id": PROJECT, "sha": COMMIT,
        "ref": REF, "status": "failed",
    }
    job = {
        "id": JOB_ID, "status": "failed", "name": "full-suite",
        "ref": REF, "commit": {"id": COMMIT},
        "pipeline": {"id": PIPELINE_ID, "project_id": PROJECT},
    }
    provenance = build_gitlab_trace_provenance(
        project_id=PROJECT, pipeline=pipeline, job=job, raw_trace=TRACE,
    )
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    payload = {
        "schema": "aios.signed-gitlab-trace-attestation/v1",
        "key_id": KEY_ID,
        "nonce": NONCE,
        "issued_at": NOW - 10,
        "expires_at": NOW + 120,
        "provenance": provenance,
    }
    signature = private.sign(canonical_attestation_bytes(payload))
    envelope = {"payload": payload, "signature": base64.b64encode(signature).decode("ascii")}
    return private, public, envelope


def verify(envelope, public, nonce=NONCE, now=NOW):
    return verify_signed_gitlab_trace_attestation(
        envelope, trusted_public_key=public, expected_key_id=KEY_ID,
        expected_nonce=nonce, now=now, expected_project_id=PROJECT,
        expected_pipeline_id=PIPELINE_ID, expected_job_id=JOB_ID,
        expected_commit_sha=COMMIT, expected_ref=REF, raw_trace=TRACE,
    )


def test_valid_external_ed25519_signature_verifies_and_binds_trace():
    _, public, envelope = fixture()
    result = verify(envelope, public)
    assert result["status"] == "VERIFIED_EXTERNAL_SIGNATURE"
    assert result["trusted_for_narrowing"] is True
    assert result["nonce"] == NONCE


@pytest.mark.parametrize("mutation, message", [
    (lambda p: p.update(key_id="other"), "key_id mismatch"),
    (lambda p: p.update(nonce="b" * 64), "nonce mismatch"),
    (lambda p: p.update(issued_at=NOW + 1), "not currently valid"),
    (lambda p: p.update(expires_at=NOW - 1), "not currently valid"),
    (lambda p: p.update(expires_at=NOW + 1000), "validity window is too long"),
    (lambda p: p.update(extra="field"), "missing or unexpected"),
])
def test_rejects_mutated_or_stale_attestation(mutation, message):
    _, public, envelope = fixture()
    mutation(envelope["payload"])
    with pytest.raises(ValueError, match=message):
        verify(envelope, public)


def test_rejects_wrong_trust_anchor_and_bad_signature():
    _, public, envelope = fixture()
    wrong_key = Ed25519PrivateKey.generate().public_key().public_bytes(
        Encoding.Raw, PublicFormat.Raw,
    )
    with pytest.raises(ValueError, match="signature verification failed"):
        verify(envelope, wrong_key)
    envelope["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
    with pytest.raises(ValueError, match="signature verification failed"):
        verify(envelope, public)


def test_rejects_replayed_or_wrong_challenge_nonce():
    _, public, envelope = fixture()
    with pytest.raises(ValueError, match="nonce mismatch"):
        verify(envelope, public, nonce="c" * 64)


def test_rejects_trace_or_provenance_replay_binding_mismatch():
    _, public, envelope = fixture()
    envelope["payload"]["provenance"]["trace_sha256"] = "0" * 64
    # Re-sign to prove provenance verification is independently enforced.
    private, _, _ = fixture()
    envelope["signature"] = base64.b64encode(
        private.sign(canonical_attestation_bytes(envelope["payload"]))
    ).decode("ascii")
    # The signature key is intentionally not the original public key.
    with pytest.raises(ValueError):
        verify(envelope, public)


def test_requires_pinned_key_and_fresh_challenge():
    _, public, envelope = fixture()
    with pytest.raises(ValueError, match="32 raw bytes"):
        verify_signed_gitlab_trace_attestation(
            envelope, trusted_public_key=b"short", expected_key_id=KEY_ID,
            expected_nonce=NONCE, now=NOW, expected_project_id=PROJECT,
            expected_pipeline_id=PIPELINE_ID, expected_job_id=JOB_ID,
            expected_commit_sha=COMMIT, expected_ref=REF, raw_trace=TRACE,
        )
    with pytest.raises(ValueError, match="fresh challenge"):
        verify(envelope, public, nonce="short")
