"""#121: retry-authorization verifier anchored in a pinned offline root (code-verifiable part).

Standalone module. It is NOT wired into ``core.effect_authority.retry_dispatch`` (which still
uses the HMAC keyring from the environment); that switch changes authority semantics and
needs a separate decision.

Chain (REMEDIATION_CONTRACTS A3 / Part D)::

    pinned root key (offline)  --signs-->  IssuerKeyCert, RevocationList
    issuer key (KMS/HSM)       --signs-->  RetryAuthorization

What this module guarantees in code:
* the only trust anchors are root keys pinned in this module (``PINNED_ROOT_KEYS``) or passed
  explicitly by the caller; nothing is read from the environment or from AIOS state;
* Ed25519 only; there is no HMAC code path in this module;
* every document is parsed strictly: exact field sets, exact types, no duplicate keys, no
  NaN, and the bytes must equal their canonical encoding (no encoding ambiguity);
* ``audience`` (the pinned deployment id) is inside every signed body;
* validity uses the verifier's own clock (``time.time()``); there is no ``now=`` parameter;
* the revocation list version is monotonic per audience (durable counter, rollback refused)
  and must be fresh;
* an authorization is bound to effect_id, attempt_id, actor, operation, policy digest and
  effect state digest supplied by the caller's current state, and consumed at most once per
  (audience, authorization_id), atomically, across processes.

What it cannot guarantee (infra-dependent, DEFERRED): the offline root ceremony, the issuer
key living in a KMS/HSM in a separate trust domain, an independent authority store for the
revocation counter and consumption records, and a trusted time source stronger than the host
clock. ``PINNED_ROOT_KEYS`` is empty until the ceremony exists, so ``production()`` refuses.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

# Filled only from a reviewed offline root ceremony: {fingerprint_hex: public_key_hex}.
PINNED_ROOT_KEYS: Mapping[str, str] = {}

CERT_TYPE = "aios.retry_issuer_cert.v1"
REVOCATION_TYPE = "aios.retry_revocation_list.v1"
AUTH_TYPE = "aios.retry_authorization.v1"
RETRY_SCOPE = "retry_approve"
MAX_CLOCK_SKEW_SECONDS = 60
MAX_AUTHORIZATION_TTL_SECONDS = 3600
MAX_CERT_VALIDITY_SECONDS = 400 * 86400
MAX_REVOCATION_AGE_SECONDS = 86400

_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX128 = re.compile(r"[0-9a-f]{128}")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@/-]{0,199}")

_CERT_FIELDS = {"type": str, "serial": str, "issuer": str, "key_id": str, "public_key": str, "scope": str,
                "audience": str, "not_before": int, "not_after": int, "root_fingerprint": str, "signature": str}
_REVOCATION_FIELDS = {"type": str, "version": int, "revoked_serials": list, "issued_at": int, "audience": str,
                      "root_fingerprint": str, "signature": str}
_AUTH_FIELDS = {"type": str, "authorization_id": str, "audience": str, "effect_id": str, "attempt_id": str,
                "actor": str, "operation": str, "policy_digest": str, "effect_state_digest": str,
                "issuer_cert_serial": str, "issued_at": int, "expires_at": int, "nonce": str, "signature": str}
_BINDING_FIELDS = ("effect_id", "attempt_id", "actor", "operation", "policy_digest", "effect_state_digest")


class TrustChainError(RuntimeError):
    """Authorization rejected. Messages are short codes and never echo input values."""


class TrustAnchorMissing(TrustChainError):
    pass


class AuthorizationReplay(TrustChainError):
    pass


def canonical(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def fingerprint(public_key: bytes) -> str:
    return hashlib.sha256(b"aios-ed25519-key:" + public_key).hexdigest()


def signing_message(doc_type: str, body: Mapping[str, object]) -> bytes:
    """Domain-separated bytes signed for a document (body without ``signature``)."""
    return doc_type.encode("ascii") + b"\n" + canonical(dict(body))


def _strict(raw: bytes, fields: Mapping[str, type], doc_type: str) -> dict:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > 65536:
        raise TrustChainError(f"{doc_type}: not bytes or too large")

    def hook(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise TrustChainError(f"{doc_type}: duplicate key")
            out[k] = v
        return out

    def no_const(_):
        raise TrustChainError(f"{doc_type}: non-finite number")

    try:
        obj = json.loads(bytes(raw).decode("ascii"), object_pairs_hook=hook, parse_constant=no_const)
    except (UnicodeDecodeError, ValueError) as exc:
        raise TrustChainError(f"{doc_type}: not strict ASCII JSON") from exc
    if not isinstance(obj, dict) or set(obj) != set(fields):
        raise TrustChainError(f"{doc_type}: field set mismatch")
    for key, typ in fields.items():
        value = obj[key]
        if isinstance(value, bool) or not isinstance(value, typ):
            raise TrustChainError(f"{doc_type}: bad type for {key}")
        if typ is str and not value:
            raise TrustChainError(f"{doc_type}: empty {key}")
    if obj["type"] != doc_type:
        raise TrustChainError(f"{doc_type}: wrong document type")
    if canonical(obj) != bytes(raw):
        raise TrustChainError(f"{doc_type}: non-canonical encoding")
    if not _HEX128.fullmatch(obj["signature"]):
        raise TrustChainError(f"{doc_type}: malformed signature")
    return obj


def _verify_sig(public_key: bytes, doc: Mapping[str, object], doc_type: str) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    body = {k: v for k, v in doc.items() if k != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(bytes.fromhex(doc["signature"]),
                                                             signing_message(doc_type, body))
    except (InvalidSignature, ValueError) as exc:
        raise TrustChainError(f"{doc_type}: signature invalid") from exc


def _fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


@dataclass(frozen=True)
class VerifiedAuthorization:
    audience: str
    authorization_id: str
    issuer: str
    issuer_key_id: str
    issuer_cert_serial: str
    root_fingerprint: str
    binding: Mapping[str, str]
    expires_at: int
    revocation_version: int


class RetryTrustVerifier:
    def __init__(self, *, deployment_id: str, state_dir: str | os.PathLike[str],
                 pinned_root_keys: Mapping[str, str]):
        if not isinstance(deployment_id, str) or not _ID.fullmatch(deployment_id):
            raise TrustChainError("deployment_id invalid")
        roots: dict[str, bytes] = {}
        for fp, key_hex in (pinned_root_keys or {}).items():
            if not isinstance(fp, str) or not _HEX64.fullmatch(fp) or not isinstance(key_hex, str) \
                    or not _HEX64.fullmatch(key_hex):
                raise TrustChainError("pinned root entry malformed")
            key = bytes.fromhex(key_hex)
            if fingerprint(key) != fp:
                raise TrustChainError("pinned root fingerprint does not match its key")
            roots[fp] = key
        if not roots:
            raise TrustAnchorMissing("no pinned root key: retry authorization is unavailable")
        self.deployment_id = deployment_id
        self._roots = roots
        self.state_dir = Path(state_dir).resolve()
        (self.state_dir / "consumed").mkdir(parents=True, exist_ok=True, mode=0o700)

    @classmethod
    def production(cls, *, deployment_id: str, state_dir: str | os.PathLike[str]) -> "RetryTrustVerifier":
        """Only constructor for production code: anchors come from this module's pin, nothing else."""
        return cls(deployment_id=deployment_id, state_dir=state_dir, pinned_root_keys=PINNED_ROOT_KEYS)

    # --- durable state ------------------------------------------------------
    def _lock(self) -> int:
        fd = os.open(self.state_dir / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        return fd

    @staticmethod
    def _unlock(fd: int) -> None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)

    def _revocation_floor(self) -> int:
        path = self.state_dir / "revocation_version.json"
        try:
            obj = json.loads(path.read_text(encoding="ascii"))
        except FileNotFoundError:
            return 0
        except (ValueError, OSError) as exc:
            raise TrustChainError("revocation counter unreadable") from exc
        if not isinstance(obj, dict) or obj.get("audience") != self.deployment_id \
                or isinstance(obj.get("version"), bool) or not isinstance(obj.get("version"), int):
            raise TrustChainError("revocation counter invalid")
        return obj["version"]

    def _raise_floor(self, version: int) -> None:
        path = self.state_dir / "revocation_version.json"
        tmp = self.state_dir / f".revocation_version.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, canonical({"audience": self.deployment_id, "version": version}))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        _fsync_dir(self.state_dir)

    def _consumed_path(self, authorization_id: str) -> Path:
        digest = hashlib.sha256(f"{self.deployment_id}\0{authorization_id}".encode("utf-8")).hexdigest()
        return self.state_dir / "consumed" / digest

    # --- verification -------------------------------------------------------
    def verify(self, *, authorization: bytes, issuer_cert: bytes, revocation_list: bytes,
               expected: Mapping[str, str]) -> VerifiedAuthorization:
        now = int(time.time())
        cert = _strict(issuer_cert, _CERT_FIELDS, CERT_TYPE)
        rev = _strict(revocation_list, _REVOCATION_FIELDS, REVOCATION_TYPE)
        auth = _strict(authorization, _AUTH_FIELDS, AUTH_TYPE)
        if set(expected) != set(_BINDING_FIELDS) or any(not isinstance(expected[k], str) or not expected[k]
                                                         for k in _BINDING_FIELDS):
            raise TrustChainError("expected binding incomplete")

        # root -> cert
        root = self._roots.get(cert["root_fingerprint"])
        if root is None:
            raise TrustChainError("issuer cert: root not pinned")
        _verify_sig(root, cert, CERT_TYPE)
        if not _HEX64.fullmatch(cert["public_key"]):
            raise TrustChainError("issuer cert: malformed key")
        issuer_key = bytes.fromhex(cert["public_key"])
        if cert["key_id"] != fingerprint(issuer_key) or issuer_key in self._roots.values():
            raise TrustChainError("issuer cert: key id mismatch or root used as issuer")
        if cert["scope"] != RETRY_SCOPE or cert["audience"] != self.deployment_id:
            raise TrustChainError("issuer cert: wrong scope or audience")
        if not (cert["not_before"] < cert["not_after"] <= cert["not_before"] + MAX_CERT_VALIDITY_SECONDS):
            raise TrustChainError("issuer cert: invalid validity window")
        if now + MAX_CLOCK_SKEW_SECONDS < cert["not_before"] or now >= cert["not_after"]:
            raise TrustChainError("issuer cert: outside validity window")

        # root -> revocation list (same root, same audience, fresh, monotonic)
        if rev["root_fingerprint"] != cert["root_fingerprint"]:
            raise TrustChainError("revocation list: different root")
        _verify_sig(root, rev, REVOCATION_TYPE)
        if rev["audience"] != self.deployment_id:
            raise TrustChainError("revocation list: wrong audience")
        if rev["issued_at"] > now + MAX_CLOCK_SKEW_SECONDS or now - rev["issued_at"] > MAX_REVOCATION_AGE_SECONDS:
            raise TrustChainError("revocation list: stale or from the future")
        if any(not isinstance(s, str) or not s for s in rev["revoked_serials"]) \
                or len(set(rev["revoked_serials"])) != len(rev["revoked_serials"]):
            raise TrustChainError("revocation list: malformed serials")
        if rev["version"] < 1:
            raise TrustChainError("revocation list: invalid version")
        # Record the newest authentic list before any later check can reject, so a revocation
        # that rejects this request still raises the floor and the older list cannot be replayed.
        lock = self._lock()
        try:
            floor = self._revocation_floor()
            if rev["version"] < floor:
                raise TrustChainError("revocation list: rollback")
            if rev["version"] > floor:
                self._raise_floor(rev["version"])
        finally:
            self._unlock(lock)
        if cert["serial"] in rev["revoked_serials"]:
            raise TrustChainError("issuer cert: revoked")

        # cert -> authorization
        _verify_sig(issuer_key, auth, AUTH_TYPE)
        if auth["audience"] != self.deployment_id:
            raise TrustChainError("authorization: wrong audience")
        if auth["issuer_cert_serial"] != cert["serial"]:
            raise TrustChainError("authorization: issuer cert serial mismatch")
        if not (auth["issued_at"] < auth["expires_at"] <= auth["issued_at"] + MAX_AUTHORIZATION_TTL_SECONDS):
            raise TrustChainError("authorization: invalid validity window")
        if auth["issued_at"] > now + MAX_CLOCK_SKEW_SECONDS or now >= auth["expires_at"]:
            raise TrustChainError("authorization: outside validity window")
        if auth["issued_at"] < cert["not_before"] or auth["expires_at"] > cert["not_after"]:
            raise TrustChainError("authorization: outside issuer cert window")
        if not _ID.fullmatch(auth["authorization_id"]) or not _HEX64.fullmatch(auth["nonce"]):
            raise TrustChainError("authorization: malformed id or nonce")
        for key in _BINDING_FIELDS:
            if auth[key] != expected[key]:
                raise TrustChainError(f"authorization: {key} binding mismatch")
        if auth["actor"] in (cert["issuer"], cert["key_id"]):
            raise TrustChainError("authorization: self-approval")

        if self._consumed_path(auth["authorization_id"]).exists():
            raise AuthorizationReplay("authorization already consumed")
        return VerifiedAuthorization(
            audience=self.deployment_id, authorization_id=auth["authorization_id"], issuer=cert["issuer"],
            issuer_key_id=cert["key_id"], issuer_cert_serial=cert["serial"],
            root_fingerprint=cert["root_fingerprint"], binding={k: auth[k] for k in _BINDING_FIELDS},
            expires_at=auth["expires_at"], revocation_version=rev["version"])

    def consume(self, verified: VerifiedAuthorization) -> None:
        """Mark consumed at most once per (audience, authorization_id); raises on the second call."""
        if not isinstance(verified, VerifiedAuthorization) or verified.audience != self.deployment_id:
            raise TrustChainError("consume: not verified for this audience")
        if int(time.time()) >= verified.expires_at:
            raise TrustChainError("consume: authorization expired")
        lock = self._lock()
        try:
            path = self._consumed_path(verified.authorization_id)
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError as exc:
                raise AuthorizationReplay("authorization already consumed") from exc
            try:
                os.write(fd, canonical({"audience": verified.audience, "authorization_id": verified.authorization_id,
                                        "binding": dict(verified.binding), "issuer_key_id": verified.issuer_key_id,
                                        "consumed_at": int(time.time())}))
                os.fsync(fd)
            finally:
                os.close(fd)
            _fsync_dir(path.parent)
        finally:
            self._unlock(lock)


__all__ = ["AUTH_TYPE", "AuthorizationReplay", "CERT_TYPE", "PINNED_ROOT_KEYS", "REVOCATION_TYPE",
           "RetryTrustVerifier", "TrustAnchorMissing", "TrustChainError", "VerifiedAuthorization",
           "canonical", "fingerprint", "signing_message"]
