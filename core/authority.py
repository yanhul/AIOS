"""Durable authority records for AIOS contract/permit enforcement.

Permit hashes bind fields but do not authenticate the issuer. Every production
authorization therefore requires a deployment-held HMAC attestation secret.
"""
import os
import json
import re
import datetime
from .contract import contract_identity, issue_permit, validate_contract, verify_permit
from .attestation import (ALGORITHM, LEGACY_ALGORITHM, SIGNING_KEY_FILE_ENV, AttestationError, AuthoritySigner,
                          AuthorityVerifier, issue_attestation, signing_material_present)
from .capabilities import CapabilityError, CapabilityRegistry
from .policy_registry import resolve_policy
from .mutation import TransitionError, canonical_json
from .authority_store import commit_authority_batch as commit_batch, recover_authority_store as recover_pending

AUTHORITY_DIR = "authority"
CONTRACTS_DIR = "contracts"
PERMITS_DIR = "permits"
ATTESTATIONS_DIR = "attestations"
LIFECYCLE_DIR = "permit_lifecycle"
_LIFECYCLE_FIELDS = ("permit_id", "status", "lifecycle_sequence", "updated_at", "updated_by", "reason_code")
AUTHORITY_ATTESTATION_SECRET_ENV = "AIOS_AUTHORITY_ATTESTATION_SECRET"  # legacy; never read
_process_signer = None
_CONTRACT_FIELDS = ("contract_type", "task_id", "scope", "actor", "capabilities", "input_digest",
                    "allowed_effects", "evidence_required", "max_attempts", "terminal_states", "policy_digest")
_OPTIONAL_CONTRACT_FIELDS = ("acceptance_predicates",)
_ALL_CONTRACT_FIELDS = _CONTRACT_FIELDS + _OPTIONAL_CONTRACT_FIELDS


def register_process_signer(signer):
    """Install signer only in the authority-signer process or a test harness."""
    global _process_signer
    if signer is not None and not isinstance(signer, AuthoritySigner):
        raise TypeError("process signer must be an AuthoritySigner")
    _process_signer = signer


def _require_text(value, name):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")


def _require_id(value, name, prefix):
    if not isinstance(value, str) or not re.fullmatch(rf"{re.escape(prefix)}-[0-9a-f]{{64}}", value):
        raise ValueError(f"{name} must be a canonical {prefix}-<64 lowercase hex> identifier")


def _authority_root(aios_dir):
    base = os.path.realpath(aios_dir)
    root = os.path.realpath(os.path.join(base, AUTHORITY_DIR))
    try:
        inside_state = os.path.commonpath((base, root)) == base
    except ValueError:
        inside_state = False
    if not inside_state:
        raise ValueError("authority root escapes AIOS state")
    return root


def _path(aios_dir, kind, ident):
    # This is an early lexical/canonical check. _load performs a second check
    # against the actual opened file handle to close the check/open race.
    root = _authority_root(aios_dir)
    target = os.path.realpath(os.path.join(root, kind, ident + ".json"))
    try:
        inside_authority = os.path.commonpath((root, target)) == root
    except ValueError:
        inside_authority = False
    if not inside_authority:
        raise ValueError("authority record path escapes AIOS authority store")
    return target


def _opened_file_path(fd):
    """Return the path bound to an already-open descriptor, or fail closed."""
    if os.name == "nt":
        import ctypes
        import msvcrt
        handle = msvcrt.get_osfhandle(fd)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        get_path = kernel32.GetFinalPathNameByHandleW
        get_path.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
        get_path.restype = ctypes.c_uint32
        buffer = ctypes.create_unicode_buffer(32768)
        length = get_path(handle, buffer, len(buffer), 0)
        if not length or length >= len(buffer):
            raise OSError(ctypes.get_last_error(), "cannot verify opened authority file path")
        path = buffer.value
        return path[4:] if path.startswith("\\\\?\\") else path

    # Linux exposes the descriptor's actual target here. On platforms without
    # a reliable descriptor-to-path facility, refuse the authority read.
    try:
        return os.path.realpath(os.readlink(f"/proc/self/fd/{fd}"))
    except OSError as exc:
        raise ValueError("cannot verify opened authority file path; refusing read") from exc


def _load(path, *, trusted_root=None):
    if trusted_root is None:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        opened = os.path.normcase(os.path.realpath(_opened_file_path(fd)))
        root = os.path.normcase(os.path.realpath(trusted_root))
        try:
            inside = os.path.commonpath((root, opened)) == root
        except ValueError:
            inside = False
        if not inside:
            raise ValueError("opened authority record escapes trusted authority root")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return json.load(fh)
    finally:
        if fd >= 0:
            os.close(fd)



def _canonical_contract(contract):
    if not isinstance(contract, dict):
        raise ValueError("contract must be a dict")
    extra = set(contract) - set(_ALL_CONTRACT_FIELDS)
    allowed_record_metadata = {"record_type", "contract_id"}
    if extra - allowed_record_metadata:
        raise ValueError(f"contract contains unsupported fields: {sorted(extra - allowed_record_metadata)}")
    canonical = {k: contract[k] for k in _ALL_CONTRACT_FIELDS if k in contract}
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
    trusted_root = _authority_root(aios_dir)
    path = _path(aios_dir, CONTRACTS_DIR, cid)
    if os.path.exists(path):
        existing = _load(path, trusted_root=trusted_root)
        if canonical_json(existing) != canonical_json(record):
            raise TransitionError("existing contract identity has different content")
        return existing
    commit_batch(aios_dir, [(os.path.join(AUTHORITY_DIR, CONTRACTS_DIR, cid + ".json"), record)])
    return record


def persist_permit(aios_dir, contract, issuer, signer=None):
    canonical = _canonical_contract(contract)
    stored = persist_contract(aios_dir, canonical)
    canonical = _canonical_contract(stored)
    permit = issue_permit(canonical, issuer)
    recover_pending(aios_dir)
    trusted_root = _authority_root(aios_dir)
    path = _path(aios_dir, PERMITS_DIR, permit["permit_id"])
    if os.path.exists(path):
        existing = _load(path, trusted_root=trusted_root)
        if canonical_json(existing) != canonical_json(permit):
            raise TransitionError("existing permit identity has different content")
        verify_permit(canonical, existing)
        lifecycle = load_permit_lifecycle(aios_dir, permit["permit_id"])
        if lifecycle["status"] != "ACTIVE":
            raise TransitionError(f"existing permit lifecycle is {lifecycle['status']}")
        permit = existing
    else:
        lifecycle = _new_permit_lifecycle(permit["permit_id"], issuer)
        commit_batch(aios_dir, [
            (os.path.join(AUTHORITY_DIR, PERMITS_DIR, permit["permit_id"] + ".json"), permit),
            (os.path.join(AUTHORITY_DIR, LIFECYCLE_DIR, permit["permit_id"] + ".json"), lifecycle),
        ])
    signer = signer if signer is not None else _process_signer
    if signer is not None:
        persist_attestation(aios_dir, canonical, permit, signer)
    return permit


def persist_attestation(aios_dir, contract, permit, signer, *, reissue=False):
    """Persist an Ed25519 attestation; replacing a valid one requires explicit reissue."""
    if not isinstance(signer, AuthoritySigner):
        raise TransitionError("attestations can only be issued by an AuthoritySigner")
    canonical = _canonical_contract(contract)
    verify_permit(canonical, permit)
    _resolve_capabilities(aios_dir, canonical)
    _resolve_policy(aios_dir, canonical)
    attestation = issue_attestation(canonical, permit, signer)
    recover_pending(aios_dir)
    trusted_root = _authority_root(aios_dir)
    path = _path(aios_dir, ATTESTATIONS_DIR, permit["permit_id"])
    if os.path.exists(path):
        existing = _load(path, trusted_root=trusted_root)
        if existing.get("algorithm") == ALGORITHM and not reissue:
            same_binding = all(existing.get(k) == attestation[k] for k in
                               ("attestation_type", "algorithm", "key_id", "contract_id", "permit_id", "issuer"))
            if not same_binding:
                raise TransitionError("existing Ed25519 attestation has different content; revoke and re-issue explicitly")
            try:
                AuthorityVerifier({signer.key_id: {"public_key": signer.public_key_hex(), "status": "active"}}).verify(
                    canonical, permit, existing)
                return existing
            except AttestationError as exc:
                if "expired" not in str(exc) and "F-06" not in str(exc):
                    raise TransitionError(f"existing Ed25519 attestation is invalid: {exc}") from exc
        if existing.get("algorithm") not in (ALGORITHM, LEGACY_ALGORITHM):
            raise TransitionError("existing attestation has an unknown algorithm")
    commit_batch(aios_dir, [(os.path.join(AUTHORITY_DIR, ATTESTATIONS_DIR, permit["permit_id"] + ".json"), attestation)])
    return attestation


def load_contract(aios_dir, contract_id):
    _require_id(contract_id, "contract_id", "CT")
    trusted_root = _authority_root(aios_dir)
    record = _load(_path(aios_dir, CONTRACTS_DIR, contract_id), trusted_root=trusted_root)
    contract = {k: record[k] for k in _CONTRACT_FIELDS}
    contract.update({k: record[k] for k in _OPTIONAL_CONTRACT_FIELDS if k in record})
    if contract_identity(contract) != contract_id:
        raise TransitionError("stored contract identity mismatch")
    validate_contract(contract)
    _resolve_policy(aios_dir, contract)
    return contract


def load_permit(aios_dir, permit_id):
    _require_id(permit_id, "permit_id", "PT")
    trusted_root = _authority_root(aios_dir)
    return _load(_path(aios_dir, PERMITS_DIR, permit_id), trusted_root=trusted_root)


def _new_permit_lifecycle(permit_id, updated_by):
    _require_id(permit_id, "permit_id", "PT")
    _require_text(updated_by, "updated_by")
    return {"permit_id": permit_id, "status": "ACTIVE", "lifecycle_sequence": 1,
            "updated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "updated_by": updated_by, "reason_code": "ISSUED"}


def load_permit_lifecycle(aios_dir, permit_id):
    _require_id(permit_id, "permit_id", "PT")
    trusted_root = _authority_root(aios_dir)
    try:
        record = _load(_path(aios_dir, LIFECYCLE_DIR, permit_id), trusted_root=trusted_root)
    except (OSError, ValueError, TypeError) as exc:
        raise TransitionError(f"permit lifecycle record unavailable: {permit_id}") from exc
    if not isinstance(record, dict) or set(record) != set(_LIFECYCLE_FIELDS):
        raise TransitionError(f"permit lifecycle record malformed: {permit_id}")
    if record.get("permit_id") != permit_id:
        raise TransitionError("stored permit lifecycle identity mismatch")
    if record.get("status") not in ("ACTIVE", "REVOKED"):
        raise TransitionError("unknown permit lifecycle status")
    sequence = record.get("lifecycle_sequence")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise TransitionError("invalid permit lifecycle sequence")
    for field in ("updated_at", "updated_by", "reason_code"):
        _require_text(record.get(field), f"lifecycle.{field}")
    return record


def revoke_permit(aios_dir, permit_id, revoked_by, reason_code="REVOKED", expected_sequence=None):
    _require_id(permit_id, "permit_id", "PT")
    _require_text(revoked_by, "revoked_by")
    _require_text(reason_code, "reason_code")
    recover_pending(aios_dir)
    permit = load_permit(aios_dir, permit_id)
    contract = load_contract(aios_dir, permit["contract_id"])
    verify_permit(contract, permit)
    lifecycle = load_permit_lifecycle(aios_dir, permit_id)
    if lifecycle["status"] == "REVOKED":
        raise TransitionError("permit lifecycle is REVOKED")
    if expected_sequence is not None and lifecycle["lifecycle_sequence"] != expected_sequence:
        raise TransitionError("lifecycle sequence conflict")
    updated = dict(lifecycle)
    updated.update(status="REVOKED", lifecycle_sequence=lifecycle["lifecycle_sequence"] + 1,
                   updated_at=datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                   updated_by=revoked_by, reason_code=reason_code)
    commit_batch(aios_dir, [(os.path.join(AUTHORITY_DIR, LIFECYCLE_DIR, permit_id + ".json"), updated)])
    return updated


def load_attestation(aios_dir, permit_id):
    _require_id(permit_id, "permit_id", "PT")
    trusted_root = _authority_root(aios_dir)
    return _load(_path(aios_dir, ATTESTATIONS_DIR, permit_id), trusted_root=trusted_root)


def authorize(aios_dir, contract_id, permit_id, verifier=None):
    if signing_material_present():
        raise TransitionError(f"authority signing material ({SIGNING_KEY_FILE_ENV} or equivalent) "
                              "must not be configured in a verifying process")
    try:
        verifier = verifier if verifier is not None else AuthorityVerifier.from_env()
    except AttestationError as exc:
        raise TransitionError(f"authority verifier unavailable: {exc}") from exc
    contract = load_contract(aios_dir, contract_id)
    _resolve_capabilities(aios_dir, contract)
    _resolve_policy(aios_dir, contract)
    permit = load_permit(aios_dir, permit_id)
    verify_permit(contract, permit)
    lifecycle = load_permit_lifecycle(aios_dir, permit_id)
    if lifecycle["status"] != "ACTIVE":
        raise TransitionError(f"permit lifecycle is {lifecycle['status']}")
    try:
        attestation = load_attestation(aios_dir, permit_id)
    except FileNotFoundError as exc:
        raise TransitionError("permit issuer attestation is missing") from exc
    try:
        verifier.verify(contract, permit, attestation)
    except ValueError as exc:
        raise TransitionError(f"permit issuer attestation rejected: {exc}") from exc
    return True


__all__ = ["AUTHORITY_ATTESTATION_SECRET_ENV", "register_process_signer", "persist_contract", "persist_permit",
           "persist_attestation", "load_contract", "load_permit", "load_attestation", "load_permit_lifecycle",
           "revoke_permit", "authorize"]
__all__ = ["AUTHORITY_ATTESTATION_SECRET_ENV", "persist_contract", "persist_permit",
           "persist_attestation", "load_contract", "load_permit", "load_attestation", "authorize"]
