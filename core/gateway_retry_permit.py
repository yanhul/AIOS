"""AIOS-only Ed25519 signer for one exact Harness Gateway retry attempt."""
from __future__ import annotations

import hashlib
import math
import os
import stat
import threading
import time
from collections.abc import Mapping

from .mutation import canonical_json

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except ImportError:  # no signing fallback; Gateway retry remains disabled
    serialization = Ed25519PrivateKey = Ed25519PublicKey = None

PERMIT_TYPE = "AIOS_GATEWAY_RETRY_PERMIT_V1"
# Validity policy. A RetryPermit is short-lived by design and is checked
# independently of the (longer, 900 s) separation-of-duties retry
# authorization: a valid signature never implies the permit is still valid.
PERMIT_TTL_SECONDS = 300
MAX_PERMIT_TTL_SECONDS = 300
MAX_CLOCK_SKEW_SECONDS = 30


class GatewayRetryPermitInvalid(ValueError):
    """RetryPermit is malformed, unsigned, outside its validity window or not yet valid."""


def _finite_float(value: object) -> float | None:
    """float(value) if it is a finite real number, else None. Never raises:
    ints too large for a float (OverflowError) are treated as non-finite."""
    if type(value) not in (int, float):     # exact types: no bool, no __float__ overrides
        return None
    try:
        result = float(value)
    except (OverflowError, ValueError):
        return None
    return result if math.isfinite(result) else None


def _finite_time(value: object, name: str) -> float:
    result = _finite_float(value)
    if result is None:
        raise GatewayRetryPermitInvalid(f"{name} must be a finite number")
    return result


class NonDecreasingClock:
    """Wall clock (``time.time``) that never moves backwards within this process.

    Permit timestamps are wall-clock epoch seconds, so a monotonic clock
    (``time.monotonic``) cannot be compared with them; this wraps the wall
    clock with a process-local high-water mark instead.

    * Thread-safe: the source read, validation and high-water update happen
      under one lock, so values are returned in lock-acquisition order and
      two concurrent callers can never observe a decrease.
    * Rollback (NTP step back, VM restore) inside a process cannot make an
      expired permit valid again. Rollback across a process restart is NOT
      covered (the high-water mark is not persisted).
    * Jump forward is honoured and then sticks: after a forward step that is
      later corrected, this clock keeps reporting the high-water time until the
      wall clock catches up, so permits look expired / newly issued permits are
      refused. That is fail-closed (availability loss), never a validity gain.
    * Fail-closed: a source that raises or returns a non-finite / non-numeric
      value raises GatewayRetryPermitInvalid and leaves the high-water mark
      unchanged.
    """

    __slots__ = ("_source", "_high_water", "_lock")

    def __init__(self, source=None):
        if source is not None and not callable(source):
            raise TypeError("clock source must be callable")
        self._source = time.time if source is None else source
        self._high_water = -math.inf
        self._lock = threading.Lock()

    def __call__(self) -> float:
        with self._lock:
            try:
                value = self._source()
            except Exception as exc:  # fail closed on any source failure
                raise GatewayRetryPermitInvalid(f"clock source failed: {exc!r}; now must be a finite number") from exc
            current = _finite_float(value)
            if current is None:
                raise GatewayRetryPermitInvalid("clock returned a non-finite time; now must be a finite number")
            if current > self._high_water:
                self._high_water = current
            return self._high_water


# The single process-wide time source for RetryPermit validity decisions.
# Resolved at call time through authority_now(); tests replace it with
# ``monkeypatch.setattr(gateway_retry_permit, "DEFAULT_CLOCK", ...)``.
DEFAULT_CLOCK = NonDecreasingClock()


def authority_now() -> float:
    """Current time for permit issuance and validity decisions (L6 only source)."""
    clock = DEFAULT_CLOCK
    if type(clock) is not NonDecreasingClock:
        raise GatewayRetryPermitInvalid("DEFAULT_CLOCK must be a NonDecreasingClock")
    return clock()


def check_permit_window(issued_at: object, expires_at: object, now: object = None) -> None:
    """Fail closed unless issued_at <= now + skew < ... and now < expires_at.

    ``now=None`` checks only the window shape (used when signing).
    """
    issued = _finite_time(issued_at, "issued_at")
    expires = _finite_time(expires_at, "expires_at")
    if expires <= issued:
        raise GatewayRetryPermitInvalid("expires_at must be later than issued_at")
    if expires - issued > MAX_PERMIT_TTL_SECONDS:
        raise GatewayRetryPermitInvalid(f"permit lifetime exceeds {MAX_PERMIT_TTL_SECONDS} s policy")
    if now is None:
        return
    current = _finite_time(now, "now")
    if issued > current + MAX_CLOCK_SKEW_SECONDS:
        raise GatewayRetryPermitInvalid("permit issued_at is in the future beyond allowed clock skew")
    if current >= expires:
        raise GatewayRetryPermitInvalid("permit has expired")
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

    def verifier(self) -> "GatewayRetryPermitVerifier":
        """Public-key-only verifier; safe to hand to L2/Gateway code."""
        return GatewayRetryPermitVerifier(self.public_key_hex, self.key_id)

    def sign(self, fields: Mapping[str, object]) -> dict:
        if not isinstance(fields, Mapping) or set(fields) != set(PERMIT_FIELDS) - {"key_id", "type", "algorithm", "permit_id"}:
            raise ValueError("Gateway retry permit fields mismatch")
        # The issuer cannot sign an unbounded or inverted validity window.
        check_permit_window(fields["issued_at"], fields["expires_at"])
        body = {"type": PERMIT_TYPE, "permit_id": "GRP-" + __import__("secrets").token_hex(16),
                "key_id": self.key_id, "algorithm": "Ed25519", **dict(fields)}
        signature = self._private_key.sign(canonical_json(body).encode("utf-8")).hex()
        return {**body, "signature": signature}


class GatewayRetryPermitVerifier:
    """Verifies RetryPermits with the public key only (no signing capability)."""

    def __init__(self, public_key_hex: str, key_id: str):
        """No clock or timestamp can be supplied: check()/verify() always read
        authority_now(), so a stale or backdated time cannot revive a permit."""
        if not isinstance(public_key_hex, str) or not isinstance(key_id, str):
            raise ValueError("Gateway retry permit verifier key must be strings")
        if Ed25519PublicKey is None:
            raise ValueError("cryptography Ed25519 support unavailable")
        raw = bytes.fromhex(public_key_hex)
        if key_id != "ed25519:" + hashlib.sha256(raw).hexdigest()[:32]:
            raise ValueError("Gateway retry permit key_id does not match public key")
        self._public_key = Ed25519PublicKey.from_public_bytes(raw)
        self.public_key_hex = public_key_hex
        self.key_id = key_id

    def verify_signature(self, permit: Mapping[str, object]) -> bool:
        """Signature/schema only. Never sufficient to act on a permit; use check()."""
        if not isinstance(permit, Mapping) or set(permit) != set(PERMIT_FIELDS) | {"signature"}:
            return False
        body = {key: permit[key] for key in PERMIT_FIELDS}
        if body.get("key_id") != self.key_id or body.get("algorithm") != "Ed25519" or body.get("type") != PERMIT_TYPE:
            return False
        signature = permit.get("signature")
        if not isinstance(signature, str):
            return False
        try:
            self._public_key.verify(bytes.fromhex(signature), canonical_json(body).encode("utf-8"))
        except Exception:
            return False
        return True

    def check(self, permit: Mapping[str, object]) -> float:
        """Raise GatewayRetryPermitInvalid unless signature AND validity window hold *now*.

        Reads the clock at the moment of the check and returns that time, so a
        caller can bind follow-up decisions to the same instant.
        """
        if not self.verify_signature(permit):
            raise GatewayRetryPermitInvalid("permit signature/schema is invalid")
        now = authority_now()
        check_permit_window(permit["issued_at"], permit["expires_at"], now)
        return now

    def verify(self, permit: Mapping[str, object]) -> bool:
        try:
            self.check(permit)
        except GatewayRetryPermitInvalid:
            return False
        return True


__all__ = [
    "GatewayRetryPermitSigner", "GatewayRetryPermitVerifier", "GatewayRetryPermitInvalid",
    "PERMIT_TYPE", "PERMIT_FIELDS", "PERMIT_TTL_SECONDS", "MAX_PERMIT_TTL_SECONDS",
    "MAX_CLOCK_SKEW_SECONDS", "check_permit_window", "NonDecreasingClock", "DEFAULT_CLOCK",
    "authority_now",
]
