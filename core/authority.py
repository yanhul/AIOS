"""Durable authority records for AIOS contract/permit enforcement.

Permit hashes bind fields but do not authenticate the issuer. Every production
authorization therefore requires an independently issued Ed25519 attestation verified
against a deployment-pinned public key.
"""
import os
import json
import secrets
import hashlib
from .contract import contract_identity, issue_permit, validate_contract, verify_permit
from .capabilities import CapabilityError, CapabilityRegistry
from .policy_registry import resolve_policy
from .mutation import TransitionError, canonical_json
from .authority_store import commit_authority_batch as commit_batch, recover_authority_store as recover_pending

AUTHORITY_DIR = "authority"
CONTRACTS_DIR = "contracts"
PERMITS_DIR = "permits"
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


def _request_execution_permit(aios_dir, socket_path, contract, request_id):
    """Transport seam; production uses the Unix-socket client."""
    from .authority_service import request_execution_permit
    return request_execution_permit(socket_path, contract, request_id)


def persist_permit(aios_dir, contract, issuer=None, request_id=None):
    """Request service-owned contract/permit issuance; cache only signed output locally."""
    mode = os.environ.get(AUTHORITY_ATTESTATION_MODE_ENV, "ed25519")
    if mode != "ed25519":
        raise TransitionError("legacy or unsupported authority attestation mode is disabled")
    socket_path = os.environ.get(AUTHORITY_SOCKET_ENV, "")
    if not socket_path or not os.path.isabs(socket_path) or os.path.realpath(socket_path) != socket_path:
        raise TransitionError(f"{AUTHORITY_SOCKET_ENV} must be an absolute canonical path in Ed25519 mode")
    public_key = os.environ.get(AUTHORITY_ED25519_PUBLIC_KEY_ENV, "")
    try:
        public_key_bytes = bytes.fromhex(public_key)
    except (TypeError, ValueError) as exc:
        raise TransitionError(f"{AUTHORITY_ED25519_PUBLIC_KEY_ENV} must be exactly 32-byte hex") from exc
    if len(public_key) != 64 or len(public_key_bytes) != 32:
        raise TransitionError(f"{AUTHORITY_ED25519_PUBLIC_KEY_ENV} must be exactly 32-byte hex")

    canonical = _canonical_contract(contract)
    if request_id is None:
        request_id = "issue-" + hashlib.sha256(
            canonical_json(canonical).encode("utf-8")).hexdigest()
    if not isinstance(request_id, str) or not request_id:
        raise TransitionError("authority issuance request_id must be a non-empty string")
    from .authority_service import verify_permit_attestation
    try:
        bundle = _request_execution_permit(
            aios_dir, socket_path, canonical, request_id)
        issued_contract = _canonical_contract(bundle["contract"])
        permit = bundle["permit"]
        attestation = bundle["attestation"]
        if issued_contract != canonical:
            raise TransitionError("authority returned a contract different from the request")
        verify_permit(issued_contract, permit)
        verify_permit_attestation(issued_contract, permit, attestation, public_key)
    except (OSError, TypeError, ValueError, RuntimeError) as exc:
        raise TransitionError(f"independent authority did not issue permit: {exc}") from exc

    # Local files are explicitly a cache of service-signed output, never an
    # authority input. The service has already committed the authoritative bundle.
    cid = permit["contract_id"]
    pid = permit["permit_id"]
    cache_payloads = [
        (os.path.join(AUTHORITY_DIR, "cache", "contracts", cid + ".json"),
         {**issued_contract, "record_type": "EXECUTION_CONTRACT", "contract_id": cid}),
        (os.path.join(AUTHORITY_DIR, "cache", "permits", pid + ".json"), permit),
        (os.path.join(AUTHORITY_DIR, "attestations_ed25519", pid + ".json"), attestation),
    ]
    commit_batch(aios_dir, cache_payloads)
    return permit


def load_contract(aios_dir, contract_id):
    _require_id(contract_id, "contract_id")
    cache_path = os.path.join(aios_dir, AUTHORITY_DIR, "cache", CONTRACTS_DIR, contract_id + ".json")
    try:
        record = _load(cache_path)
    except FileNotFoundError:
        # Legacy/local draft records remain readable for non-authorizing workflows.
        # authorize_ed25519 still requires a service signature and will reject them.
        record = _load(_path(aios_dir, CONTRACTS_DIR, contract_id))
    contract = {k: record[k] for k in _CONTRACT_FIELDS}
    if contract_identity(contract) != contract_id:
        raise TransitionError("stored contract identity mismatch")
    validate_contract(contract)
    return contract


def load_permit(aios_dir, permit_id):
    _require_id(permit_id, "permit_id")
    cache_path = os.path.join(aios_dir, AUTHORITY_DIR, "cache", PERMITS_DIR, permit_id + ".json")
    try:
        return _load(cache_path)
    except FileNotFoundError:
        # Legacy/local draft permits are not authority: authorization still requires
        # a matching independently signed Ed25519 attestation.
        return _load(_path(aios_dir, PERMITS_DIR, permit_id))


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
    """Authorize only against the independent authority's Ed25519 attestation."""
    public_key = os.environ.get(AUTHORITY_ED25519_PUBLIC_KEY_ENV, "")
    if not public_key:
        raise TransitionError(f"{AUTHORITY_ED25519_PUBLIC_KEY_ENV} is required")
    return authorize_ed25519(aios_dir, contract_id, permit_id, public_key)




__all__ = [
    "AUTHORITY_ATTESTATION_MODE_ENV", "AUTHORITY_ED25519_PUBLIC_KEY_ENV", "AUTHORITY_SOCKET_ENV",
    "persist_contract", "persist_permit", "load_contract", "load_permit",
    "authorize_ed25519", "authorize",
]
