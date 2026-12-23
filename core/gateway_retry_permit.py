"""AIOS-only Ed25519 signer for one exact Harness Gateway retry attempt."""
from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Mapping

from .mutation import canonical_json

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except ImportError:  # no signing fallback; Gateway retry remains disabled
    serialization = Ed25519PrivateKey = Ed25519PublicKey = None

PUBLIC_KEYS_ENV = "AIOS_GATEWAY_RETRY_PUBLIC_KEYS"

PERMIT_TYPE = "AIOS_GATEWAY_RETRY_PERMIT_V1"
PERMIT_FIELDS = (
    "type", "permit_id", "key_id", "algorithm", "effect_id", "contract_id", "authority_ref",
    "actor", "issuer", "retry_authorization_id", "ticket_id", "target_sha",
    "prior_gateway_attempt_id", "prior_fence", "prior_gateway_receipt_digest",
    "operation_receipt_digest", "reconciliation_evidence_digest", "reconciliation_outcome",
    "decision_id", "next_attempt_number", "next_attempt_id", "next_fence", "nonce",
    "issued_at", "expires_at",
)


class GatewayRetryPermitSigner:
    """Deployment-held Ed25519 private key; only the public key goes to Gateway."""

    def __init__(self, private_key, key_id=None):
        if Ed25519PrivateKey is None or not isinstance(private_key, Ed25519PrivateKey):
            raise ValueError("Ed25519 private key unavailable")
        self._private_key = private_key
        raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.public_key_hex = raw.hex()
        expected_id = "ed25519:" + hashlib.sha256(raw).hexdigest()[:32]
        if key_id is not None and key_id != expected_id:
            raise ValueError("Gateway retry permit key_id does not match private key")
        self.key_id = expected_id

    @classmethod
    def from_env(cls, environ=None):
        env = os.environ if environ is None else environ
        path = env.get("AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE", "")
        if not path:
            raise ValueError("AIOS_GATEWAY_RETRY_PRIVATE_KEY_FILE is not configured")
        if serialization is None:
            raise ValueError("cryptography Ed25519 support unavailable")
        mode = stat.S_IMODE(os.stat(path).st_mode)
        if mode & 0o077:
            raise ValueError("AIOS Gateway retry private-key file must not be group/world accessible")
        with open(path, "rb") as fh:
            key = serialization.load_pem_private_key(fh.read(), password=None)
        return cls(key)

    def verify(self, permit: Mapping[str, object]) -> bool:
        if not isinstance(permit, Mapping) or set(permit) != set(PERMIT_FIELDS) | {"signature"}:
            return False
        body = {key: permit[key] for key in PERMIT_FIELDS}
        if body.get("key_id") != self.key_id or body.get("algorithm") != "Ed25519" or body.get("type") != PERMIT_TYPE:
            return False
        try:
            self._private_key.public_key().verify(bytes.fromhex(permit["signature"]), canonical_json(body).encode("utf-8"))
        except Exception:
            return False
        return True

    def sign(self, fields: Mapping[str, object]) -> dict:
        if not isinstance(fields, Mapping) or set(fields) != set(PERMIT_FIELDS) - {"key_id", "type", "algorithm", "permit_id"}:
            raise ValueError("Gateway retry permit fields mismatch")
        body = {"type": PERMIT_TYPE, "permit_id": "GRP-" + __import__("secrets").token_hex(16),
                "key_id": self.key_id, "algorithm": "Ed25519", **dict(fields)}
        signature = self._private_key.sign(canonical_json(body).encode("utf-8")).hex()
        return {**body, "signature": signature}


class GatewayRetryPermitVerifier:
    """WS-B: verification-only trust root for Gateway retry permits.

    Holds Ed25519 PUBLIC keys only, loaded from the deployment pin
    ``AIOS_GATEWAY_RETRY_PUBLIC_KEYS`` (``{"ed25519:<id>": "<64 hex>"}``), the
    same set the Gateway trusts. L6 builds this object itself; it never accepts
    a caller-supplied verifier, so a duck-typed ``verify() -> True`` or the
    private-key signer cannot stand in for it. Not subclassable by contract:
    L6 checks the exact type.
    """

    __slots__ = ("_keys",)

    def __init__(self, public_keys: Mapping[str, str]):
        if Ed25519PublicKey is None:
            raise ValueError("cryptography Ed25519 support unavailable")
        if not isinstance(public_keys, Mapping) or not public_keys:
            raise ValueError("Gateway retry public keys must be a non-empty mapping")
        keys = {}
        for key_id, public_hex in public_keys.items():
            if not isinstance(public_hex, str) or len(public_hex) != 64:
                raise ValueError("Gateway retry public key must be 32 bytes hex")
            try:
                raw = bytes.fromhex(public_hex)
            except ValueError as exc:
                raise ValueError("Gateway retry public key must be 32 bytes hex") from exc
            if key_id != "ed25519:" + hashlib.sha256(raw).hexdigest()[:32]:
                raise ValueError("Gateway retry public key_id does not match its key")
            keys[key_id] = Ed25519PublicKey.from_public_bytes(raw)
        self._keys = keys

    @classmethod
    def from_env(cls, environ=None):
        import json
        raw = (os.environ if environ is None else environ).get(PUBLIC_KEYS_ENV, "")
        if not raw:
            raise ValueError(f"{PUBLIC_KEYS_ENV} is not configured")
        try:
            spec = json.loads(raw)
        except ValueError as exc:
            raise ValueError(f"{PUBLIC_KEYS_ENV} is not valid JSON") from exc
        return cls(spec)

    def __repr__(self):
        return f"GatewayRetryPermitVerifier(key_ids={sorted(self._keys)!r})"

    def verify(self, permit: Mapping[str, object]) -> bool:
        if not isinstance(permit, Mapping) or set(permit) != set(PERMIT_FIELDS) | {"signature"}:
            return False
        body = {key: permit[key] for key in PERMIT_FIELDS}
        key = self._keys.get(body.get("key_id"))
        if key is None or body.get("algorithm") != "Ed25519" or body.get("type") != PERMIT_TYPE:
            return False
        signature = permit.get("signature")
        if not isinstance(signature, str) or len(signature) != 128:
            return False
        try:
            key.verify(bytes.fromhex(signature), canonical_json(body).encode("utf-8"))
        except Exception:
            return False
        return True


__all__ = ["GatewayRetryPermitSigner", "GatewayRetryPermitVerifier", "PERMIT_TYPE", "PERMIT_FIELDS",
           "PUBLIC_KEYS_ENV"]
