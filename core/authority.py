"""Durable authority records for AIOS contract/permit enforcement.

Permit hashes bind fields but do not authenticate the issuer. Every production
authorization therefore requires a deployment-held HMAC attestation secret.
"""
import os
import json
import re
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
_CONTRACT_FIELDS = ("contract_type", "task_id", "scope", "actor", "capabilities", "input_digest",
                    "allowed_effects", "evidence_required", "max_attempts", "terminal_states", "policy_digest")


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
    trusted_root = _authority_root(aios_dir)
    path = _path(aios_dir, CONTRACTS_DIR, cid)
    if os.path.exists(path):
        existing = _load(path, trusted_root=trusted_root)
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
    trusted_root = _authority_root(aios_dir)
    path = _path(aios_dir, PERMITS_DIR, permit["permit_id"])
    if os.path.exists(path):
        existing = _load(path, trusted_root=trusted_root)
        if canonical_json(existing) != canonical_json(permit):
            raise TransitionError("existing permit identity has different content")
        verify_permit(canonical, existing)
        permit = existing
    else:
        commit_batch(aios_dir, [(os.path.join(AUTHORITY_DIR, PERMITS_DIR, permit["permit_id"] + ".json"), permit)])
    # Attestation is created only by the trusted deployment process. Without
    # the secret the permit may be recorded, but authorize() will fail closed.
    secret = os.environ.get(AUTHORITY_ATTESTATION_SECRET_ENV)
    if secret:
        persist_attestation(aios_dir, canonical, permit, secret)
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
    trusted_root = _authority_root(aios_dir)
    path = _path(aios_dir, ATTESTATIONS_DIR, permit["permit_id"])
    if os.path.exists(path):
        existing = _load(path, trusted_root=trusted_root)
        if canonical_json(existing) != canonical_json(attestation):
            raise TransitionError("existing attestation identity has different content")
        return existing
    commit_batch(aios_dir, [(os.path.join(AUTHORITY_DIR, ATTESTATIONS_DIR, permit["permit_id"] + ".json"), attestation)])
    return attestation


def load_contract(aios_dir, contract_id):
    _require_id(contract_id, "contract_id", "CT")
    trusted_root = _authority_root(aios_dir)
    record = _load(_path(aios_dir, CONTRACTS_DIR, contract_id), trusted_root=trusted_root)
    contract = {k: record[k] for k in _CONTRACT_FIELDS}
    if contract_identity(contract) != contract_id:
        raise TransitionError("stored contract identity mismatch")
    validate_contract(contract)
    _resolve_policy(aios_dir, contract)
    return contract


def load_permit(aios_dir, permit_id):
    _require_id(permit_id, "permit_id", "PT")
    trusted_root = _authority_root(aios_dir)
    return _load(_path(aios_dir, PERMITS_DIR, permit_id), trusted_root=trusted_root)


def load_attestation(aios_dir, permit_id):
    _require_id(permit_id, "permit_id", "PT")
    trusted_root = _authority_root(aios_dir)
    return _load(_path(aios_dir, ATTESTATIONS_DIR, permit_id), trusted_root=trusted_root)


def authorize(aios_dir, contract_id, permit_id):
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


__all__ = ["AUTHORITY_ATTESTATION_SECRET_ENV", "persist_contract", "persist_permit",
           "persist_attestation", "load_contract", "load_permit", "load_attestation", "authorize"]
