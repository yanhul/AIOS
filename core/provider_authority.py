"""Provider-side receipt signing (audit F-04).

A provider (or the AIOS adapter that directly supervises a local provider
process) signs what it observed with its own deployment-issued key. The key
is supplied by the deployment to the provider side only, e.g. via
``AIOS_PROVIDER_SIGNING_KEYS`` (JSON ``{"<provider>": "<secret>"}``) in the
provider's environment. The verifier side holds ``AIOS_PROVIDER_KEYRING``.
Neither is ever stored in AIOS state or passed to the executing agent.
Externally owned workloads (MiniMind) sign in their own process with a key the
AIOS parent never holds; their adapter has no signer.

Without a signer a receipt stays unauthenticated and ``core.runtime`` records
the effect as UNKNOWN (non-authoritative) instead of OBSERVED_*.
"""
from __future__ import annotations

import dataclasses
import json
import threading
import hmac
import math
import os
import secrets
import time

from .effect_authority import (
    MAX_PROVIDER_RECEIPT_TTL_SECONDS, PROVIDER_RECEIPT_TYPE, provider_receipt_body, provider_receipt_signature,
)

PROVIDER_SIGNING_KEYS_ENV = "AIOS_PROVIDER_SIGNING_KEYS"
# F3: names an inherited one-shot pipe (POSIX fd or "handle:<n>" on Windows);
# never carries key material itself.
PROVIDER_SIGNING_GRANT_FD_ENV = "AIOS_PROVIDER_SIGNING_GRANT_FD"
_MAX_GRANT_READ = 65536
DEFAULT_RECEIPT_TTL_SECONDS = 300



class ProviderGrantConsumed(PermissionError):
    """A provider signing grant was already delivered, or was never issued."""


_GRANT_LOCK = threading.Lock()
_ISSUED_GRANTS: dict[str, bytes] = {}


@dataclasses.dataclass(frozen=True)
class ProviderSigningKeyGrant:
    """Explicit, provider-scoped permission to deliver one signing key to a child.

    Scope (F3, proven by tests/test_b09_remediation_f1_f3_f5.py): the key never
    enters any environment; it is written to a one-shot pipe whose read end is
    passed only to the direct child. It reaches whichever process in the
    child's tree reads the pipe first: a descendant that the child launches
    with inherited fds/handles *before* consuming can read it. Once consumed
    the pipe is empty and (Linux) the child is made non-dumpable so same-UID
    descendants cannot read its memory. This is not process isolation: same-
    user processes on Windows/macOS, and root on Linux, can still read it.

    The secret is intentionally excluded from repr. Grants are created through
    grant_provider_signing_key(), which requires an explicit provider allowlist,
    and are single use: run_bounded() retires a grant (and every copy of it)
    before spawning; reuse raises ProviderGrantConsumed. An adapter that must
    run again needs a freshly issued grant.
    """
    provider: str
    secret: str = dataclasses.field(repr=False)
    _nonce: str = dataclasses.field(default="", repr=False, compare=False)
    _token: bytes = dataclasses.field(default=b"", repr=False, compare=False)

    def __post_init__(self):
        if not isinstance(self.provider, str) or not self.provider.strip():
            raise ValueError("grant provider must be non-empty")
        if not isinstance(self.secret, str) or len(self.secret.strip()) < 16:
            raise ValueError("grant signing secret must be at least 16 characters")

    def take_payload(self) -> bytes:
        """Single use: return the one-provider pipe payload and retire the grant.

        Copies (``copy.copy``, ``dataclasses.replace``) share the issuance
        nonce, so the first delivery retires all of them; a grant constructed
        directly (not via grant_provider_signing_key) was never issued. The
        grant is retired before the spawn, so a failed spawn cannot be replayed.
        """
        with _GRANT_LOCK:
            expected = _ISSUED_GRANTS.pop(self._nonce, None) if self._nonce else None
            if expected is None or not self._token or not hmac.compare_digest(expected, self._token):
                raise ProviderGrantConsumed(
                    "provider signing grant was already delivered or was not issued by "
                    "grant_provider_signing_key()")
        payload = json.dumps({self.provider: self.secret}, separators=(",", ":")).encode("utf-8")
        object.__setattr__(self, "secret", "")  # drop the parent's reference to the key
        return payload


def grant_provider_signing_key(provider: str, *, authorized_providers, environ=None):
    """Create a one-provider signing grant only under an explicit caller policy."""
    if not isinstance(provider, str) or not provider.strip():
        raise ValueError("provider name must be non-empty")
    if isinstance(authorized_providers, (str, bytes)) or not isinstance(
        authorized_providers, (set, frozenset, tuple, list)
    ):
        raise ValueError("authorized_providers must be an explicit collection")
    if provider not in authorized_providers:
        raise PermissionError(f"provider {provider!r} is not authorized for child signing")
    source = os.environ if environ is None else environ
    raw = source.get(PROVIDER_SIGNING_KEYS_ENV)
    if not raw:
        return None
    try:
        keys = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{PROVIDER_SIGNING_KEYS_ENV} is not valid JSON") from exc
    if not isinstance(keys, dict):
        raise ValueError(f"{PROVIDER_SIGNING_KEYS_ENV} must contain a JSON object")
    secret = keys.get(provider)
    if secret is None:
        return None
    nonce, token = secrets.token_hex(16), secrets.token_bytes(32)
    grant = ProviderSigningKeyGrant(provider, secret, nonce, token)
    with _GRANT_LOCK:
        _ISSUED_GRANTS[nonce] = token
    return grant


def consume_inherited_provider_signing_keys():
    """Read the one-shot grant pipe passed by run_bounded, then close and forget it.

    Call before spawning any descendant: until consumed, a descendant that is
    explicitly given inherited fds/handles could read it. Returns ``None`` when
    no grant was delivered.
    """
    raw = os.environ.pop(PROVIDER_SIGNING_GRANT_FD_ENV, None)
    if raw is None:
        return None
    from . import parent_hardening

    if raw.startswith("handle:"):
        if os.name != "nt":
            raise ValueError("Windows grant handle on non-Windows platform")
        import msvcrt

        fd = msvcrt.open_osfhandle(int(raw[len("handle:"):]), os.O_RDONLY)
    else:
        fd = int(raw)
    if parent_hardening.is_linux():
        # Holding the key in memory: hide it from same-UID descendants (fail closed).
        try:
            parent_hardening.make_process_nondumpable()
        except BaseException:
            os.close(fd)  # never leave the pipe holding the key open
            raise
    chunks, total = [], 0
    with os.fdopen(fd, "rb", closefd=True) as stream:
        while True:
            chunk = stream.read(4096)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_GRANT_READ:
                raise ValueError("provider signing grant too large")
            chunks.append(chunk)
    try:
        keys = json.loads(b"".join(chunks).decode("utf-8"))
    except ValueError as exc:
        raise ValueError("inherited provider signing grant is not valid JSON") from exc
    if not isinstance(keys, dict) or len(keys) != 1:
        raise ValueError("inherited provider signing grant must name exactly one provider")
    return keys


class ProviderReceiptSigner:
    def __init__(self, provider: str, secret: str, ttl_seconds: float = DEFAULT_RECEIPT_TTL_SECONDS):
        if not isinstance(provider, str) or not provider.strip():
            raise ValueError("provider must be a non-empty string")
        if not isinstance(secret, str) or len(secret) < 16:
            raise ValueError("provider signing secret must be a string of at least 16 characters")
        if not isinstance(ttl_seconds, (int, float)) or not 0 < ttl_seconds <= MAX_PROVIDER_RECEIPT_TTL_SECONDS:
            raise ValueError("ttl_seconds out of range")
        self.provider = provider
        self._secret = secret.encode("utf-8")
        self.ttl_seconds = float(ttl_seconds)

    @classmethod
    def from_env(cls, provider: str, environ=None):
        raw = (os.environ if environ is None else environ).get(PROVIDER_SIGNING_KEYS_ENV)
        if not raw:
            # F3: a provider child spawned by run_bounded receives its grant over
            # a one-shot pipe instead of the environment.
            return cls.from_inherited_grant(provider) if environ is None else None
        try:
            keys = json.loads(raw)
        except ValueError as exc:
            raise ValueError(f"{PROVIDER_SIGNING_KEYS_ENV} is not valid JSON") from exc
        if not isinstance(keys, dict) or provider not in keys:
            return None
        return cls(provider, keys[provider])

    @classmethod
    def from_inherited_grant(cls, provider: str):
        keys = consume_inherited_provider_signing_keys()
        if not keys or provider not in keys:
            return None
        return cls(provider, keys[provider])

    def __repr__(self):  # never leak the key
        return f"ProviderReceiptSigner(provider={self.provider!r})"

    def sign(self, *, effect: dict, attempt_id: str, provider_operation_id: str, outcome: str,
             observation: dict, now: float | None = None) -> dict:
        issued_at = float(time.time() if now is None else now)
        if not math.isfinite(issued_at):
            raise ValueError("now must be a finite number")
        auth = {
            "type": PROVIDER_RECEIPT_TYPE, "receipt_id": "PR-" + secrets.token_hex(16),
            "contract_id": effect["contract_id"], "permit_id": effect["permit_id"],
            "issued_at": issued_at, "expires_at": issued_at + self.ttl_seconds, "algorithm": "HMAC-SHA256",
        }
        body = provider_receipt_body(
            receipt_id=auth["receipt_id"], effect_id=effect["effect_id"], contract_id=auth["contract_id"],
            permit_id=auth["permit_id"], attempt_id=attempt_id, provider=self.provider,
            provider_operation_id=provider_operation_id, outcome=outcome, observation=observation,
            issued_at=issued_at, expires_at=auth["expires_at"], store_id=effect.get("store_id"))
        auth["signature"] = provider_receipt_signature(self._secret, body)
        return auth


def authenticate_receipt(receipt, effect: dict, signer: ProviderReceiptSigner | None, now: float | None = None):
    """Return ``receipt`` signed by ``signer``; unchanged (unauthenticated) if no signer."""
    if signer is None:
        return receipt
    if signer.provider != receipt.provider:
        raise ValueError("signer provider does not match receipt provider")
    auth = signer.sign(effect=effect, attempt_id=receipt.attempt_id,
                       provider_operation_id=receipt.provider_operation_id, outcome=receipt.outcome,
                       observation=receipt.observation, now=now)
    return dataclasses.replace(receipt, authentication=auth)


__all__ = ["ProviderReceiptSigner", "ProviderSigningKeyGrant", "grant_provider_signing_key", "authenticate_receipt",
           "consume_inherited_provider_signing_keys", "PROVIDER_SIGNING_GRANT_FD_ENV", "PROVIDER_SIGNING_KEYS_ENV"]
