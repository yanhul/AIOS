"""Durable authority records for AIOS contract/permit enforcement.

Permit hashes bind fields but do not authenticate the issuer. Every production
authorization therefore requires a deployment-held HMAC attestation secret.
"""
import os
import json
import secrets
from .contract import contract_identity, issue_permit, validate_contract, verify_permit
from .attestation import issue_attestation, verify_attestation
from .capabilities import CapabilityError, CapabilityRegistry
from .policy_registry import resolve_policy
from .mutation import TransitionError, canonical_json
from .authority_store import commit_authority_batch as commit_batch, recover_authority_store as recover_pending

AUTHORITY_DIR = "authority"
CONTRACTS_DIR = "contracts"
PERMITS_DIR = "permits"
ATTESTATIONS_DIR = "attestations"
AUTHORITY_ATTESTATION_SECRET_ENV = "AIOS_AUTHORITY_ATTESTATION_SECRET"
AUTHORITY_ATTESTATION_MODE_ENV = "AIOS_AUTHORITY_ATTESTATION_MODE"
AUTHORITY_ED25519_PUBLIC_KEY_ENV = "AIOS_AUTHORITY_ED25519_PUBLIC_KEY"
AUTHORITY_SOCKET_ENV = "AIOS_AUTHORITY_SOCKET"
_CONTRACT_FIELDS = ("contract_type", "task_id", "scope", "actor", "capabilities", "input_digest",
                    "allowed_effects", "evidence_required", "max_attempts", "terminal_states", "policy_digest")


def _require_id(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


def _path(aios_dir, kind, ident):
    return os.path.join(aios_dir, AUTHORITY_DIR, kind, ident + ".json")


def _load(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _canonical_contract(contract):
    if not isinstance(contract, dict):
        raise ValueError("contract must be a dict")
    extra = set(contract) - set(_CONTRACT_FIELDS)
    allowed_record_metadata = {"record_type", "contract_id"}
    if extra - allowed_record_metadata:
        raise ValueError(f"contract contains unsupported fields: {sorted(extra - allowed_record_metadata)}")
    canonical = {k: contract[k] for k in _CONTRACT_FIELDS if k in contract}
    validate_contract(canonical)
    if "contract_id" in contract and contract["contract_id"] != contract_identity(canonical):
        raise TransitionError("stored contract identity mismatch")
    return canonical


def _resolve_capabilities(aios_dir, contract):
    try:
        CapabilityRegistry.load(aios_dir).resolve_contract(contract)
    except CapabilityError as exc:
        raise TransitionError(f"capability authority rejected contract: {exc}") from exc


def _resolve_policy(aios_dir, contract):
    try:
        resolve_policy(aios_dir, contract["policy_digest"])
    except ValueError as exc:
        raise TransitionError(f"policy authority rejected contract: {exc}") from exc


def persist_contract(aios_dir, contract):
    canonical = _canonical_contract(contract)
    _resolve_capabilities(aios_dir, canonical)
    _resolve_policy(aios_dir, canonical)
    cid = contract_identity(canonical)
    record = dict(canonical)
    record["record_type"] = "EXECUTION_CONTRACT"
    record["contract_id"] = cid
    recover_pending(aios_dir)
    path = _path(aios_dir, CONTRACTS_DIR, cid)
    if os.path.exists(path):
        existing = _load(path)
        if canonical_json(existing) != canonical_json(record):
            raise TransitionError("existing contract identity has different content")
        return existing
    commit_batch(aios_dir, [(os.path.join(AUTHORITY_DIR, CONTRACTS_DIR, cid + ".json"), record)])
    return record


def persist_permit(aios_dir, contract, issuer):
    canonical = _canonical_contract(contract)
    stored = persist_contract(aios_dir, canonical)
    canonical = _canonical_contract(stored)
    permit = issue_permit(canonical, issuer)
    recover_pending(aios_dir)
    path = _path(aios_dir, PERMITS_DIR, permit["permit_id"])
    if os.path.exists(path):
        existing = _load(path)
        if canonical_json(existing) != canonical_json(permit):
            raise TransitionError("existing permit identity has different content")
        verify_permit(canonical, existing)
        permit = existing
    else:
        commit_batch(aios_dir, [(os.path.join(AUTHORITY_DIR, PERMITS_DIR, permit["permit_id"] + ".json"), permit)])
    # In Ed25519 mode, permit attestation is requested from the dedicated
    # authority process. The worker sends only the immutable permit identifier;
    # it never receives or supplies signing material. Missing IPC configuration
    # is a hard failure and never falls back to the legacy HMAC path.
    mode = os.environ.get(AUTHORITY_ATTESTATION_MODE_ENV, "legacy-hmac")
    if mode == "ed25519":
        socket_path = os.environ.get(AUTHORITY_SOCKET_ENV, "")
        if not socket_path:
            raise TransitionError(f"{AUTHORITY_SOCKET_ENV} is required in Ed25519 mode")
        from .authority_service import request_permit_attestation, verify_permit_attestation
        public_key = os.environ.get(AUTHORITY_ED25519_PUBLIC_KEY_ENV, "")
        if not public_key:
            raise TransitionError(f"{AUTHORITY_ED25519_PUBLIC_KEY_ENV} is required in Ed25519 mode")
        try:
            attestation = request_permit_attestation(
                socket_path, permit["permit_id"], secrets.token_hex(16))
            verify_permit_attestation(canonical, permit, attestation, public_key)
        except (OSError, TypeError, ValueError, RuntimeError) as exc:
            raise TransitionError(f"independent authority did not attest permit: {exc}") from exc
    elif mode == "legacy-hmac":
        # Compatibility mode only. This remains a known migration blocker.
        secret = os.environ.get(AUTHORITY_ATTESTATION_SECRET_ENV)
        if secret:
            persist_attestation(aios_dir, canonical, permit, secret)
    else:
        raise TransitionError("unsupported authority attestation mode")
    return permit


def persist_attestation(aios_dir, contract, permit, secret):
    """Atomically persist an authenticity attestation for an issued permit."""
    if not isinstance(secret, str) or len(secret) < 16:
        raise TransitionError("authority attestation secret must contain at least 16 characters")
    canonical = _canonical_contract(contract)
    verify_permit(canonical, permit)
    _resolve_capabilities(aios_dir, canonical)
    _resolve_policy(aios_dir, canonical)
    attestation = issue_attestation(canonical, permit, secret)
    recover_pending(aios_dir)
    path = _path(aios_dir, ATTESTATIONS_DIR, permit["permit_id"])
    if os.path.exists(path):
        existing = _load(path)
        if canonical_json(existing) != canonical_json(attestation):
            raise TransitionError("existing attestation identity has different content")
        return existing
    commit_batch(aios_dir, [(os.path.join(AUTHORITY_DIR, ATTESTATIONS_DIR, permit["permit_id"] + ".json"), attestation)])
    return attestation


def load_contract(aios_dir, contract_id):
    _require_id(contract_id, "contract_id")
    record = _load(_path(aios_dir, CONTRACTS_DIR, contract_id))
    contract = {k: record[k] for k in _CONTRACT_FIELDS}
    if contract_identity(contract) != contract_id:
        raise TransitionError("stored contract identity mismatch")
    validate_contract(contract)
    _resolve_policy(aios_dir, contract)
    return contract


def load_permit(aios_dir, permit_id):
    _require_id(permit_id, "permit_id")
    return _load(_path(aios_dir, PERMITS_DIR, permit_id))


def load_attestation(aios_dir, permit_id):
    _require_id(permit_id, "permit_id")
    return _load(_path(aios_dir, ATTESTATIONS_DIR, permit_id))


def authorize_ed25519(aios_dir, contract_id, permit_id, public_key_hex):
    """Verify an authority-service Ed25519 attestation using public material only."""
    from .authority_service import verify_permit_attestation

    contract = load_contract(aios_dir, contract_id)
    _resolve_capabilities(aios_dir, contract)
    _resolve_policy(aios_dir, contract)
    permit = load_permit(aios_dir, permit_id)
    verify_permit(contract, permit)
    path = os.path.join(aios_dir, AUTHORITY_DIR, "attestations_ed25519", permit_id + ".json")
    try:
        attestation = _load(path)
    except FileNotFoundError as exc:
        raise TransitionError("Ed25519 authority-service attestation is missing") from exc
    try:
        verify_permit_attestation(contract, permit, attestation, public_key_hex)
    except (TypeError, ValueError) as exc:
        raise TransitionError(f"Ed25519 permit attestation rejected: {exc}") from exc
    return True


def authorize(aios_dir, contract_id, permit_id):
    # Explicit cutover mode is fail-closed: it never falls back to the legacy
    # worker-visible HMAC secret if the public key or Ed25519 record is absent.
    mode = os.environ.get(AUTHORITY_ATTESTATION_MODE_ENV, "legacy-hmac")
    if mode == "ed25519":
        public_key = os.environ.get(AUTHORITY_ED25519_PUBLIC_KEY_ENV, "")
        if not public_key:
            raise TransitionError(f"{AUTHORITY_ED25519_PUBLIC_KEY_ENV} is required in Ed25519 mode")
        return authorize_ed25519(aios_dir, contract_id, permit_id, public_key)
    if mode != "legacy-hmac":
        raise TransitionError("unsupported authority attestation mode")
    secret = os.environ.get(AUTHORITY_ATTESTATION_SECRET_ENV)
    if not secret or len(secret) < 16:
        raise TransitionError(f"deployment secret {AUTHORITY_ATTESTATION_SECRET_ENV} is required")
    contract = load_contract(aios_dir, contract_id)
    _resolve_capabilities(aios_dir, contract)
    _resolve_policy(aios_dir, contract)
    permit = load_permit(aios_dir, permit_id)
    verify_permit(contract, permit)
    try:
        attestation = load_attestation(aios_dir, permit_id)
    except FileNotFoundError as exc:
        raise TransitionError("permit issuer attestation is missing") from exc
    try:
        verify_attestation(contract, permit, attestation, secret)
    except ValueError as exc:
        raise TransitionError(f"permit issuer attestation rejected: {exc}") from exc
    return True




__all__ = [
    "AUTHORITY_ATTESTATION_SECRET_ENV", "AUTHORITY_ATTESTATION_MODE_ENV",
    "AUTHORITY_ED25519_PUBLIC_KEY_ENV", "AUTHORITY_SOCKET_ENV", "persist_contract", "persist_permit",
    "persist_attestation", "load_contract", "load_permit", "load_attestation",
    "authorize_ed25519", "authorize",
]
