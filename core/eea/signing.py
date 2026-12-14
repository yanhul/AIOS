"""Signing authorization separated from candidate execution (P0 key custody).

The production private key never lives on the runner. The Supervisor sends a signing request to a
signer service (or a KMS/HSM adapter behind it); the service runs ``SigningAuthority``, which signs
only evidence that

  * carries a valid **run authorization** signed by a pinned authorizer key (issued by whoever decided
    this run may happen, not by the Supervisor or the candidate), unexpired and used once;
  * binds exactly the authorized repository, PR, head, merge base and run id;
  * is structurally valid aios.eea/v1 with an EEA status (never PASS) and a fresh nonce;
  * names the service's own key id and custody.

No credentials are bundled. ``KmsBackend`` takes the provider's Sign call as a function; without a
real KMS/HSM or signer service, production custody stays UNKNOWN.
"""
from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import dataclass

from . import ATTESTED, SCHEMA, STATUSES, SIGNING_DOMAIN
from .canonical import CanonicalError, canonical_bytes, digest
from .evidence import TOP_FIELDS
from .signer import key_id_for, verify_signature

AUTH_SCHEMA = "aios.eea.run_authorization/v1"
AUTH_DOMAIN = b"aios.eea.run_authorization/v1\x00"
AUTH_FIELDS = ("schema", "authorization_id", "repository_id", "pr_number", "pr_head_sha", "merge_base_sha",
               "run_id", "issued_at", "expires_at", "authorizer_key_id")
PRODUCTION_CUSTODY_PREFIXES = ("kms:", "hsm:", "signer-service:")
MAX_AUTH_TTL_S = 6 * 3600


class SigningRefused(PermissionError):
    pass


def authorization_bytes(auth: dict) -> bytes:
    return AUTH_DOMAIN + canonical_bytes({k: auth[k] for k in AUTH_FIELDS})


def is_production_custody(custody: str) -> bool:
    """Custody kinds a production verifier may accept. Any provider named test* never qualifies."""
    if not isinstance(custody, str) or not custody.startswith(PRODUCTION_CUSTODY_PREFIXES):
        return False
    provider = custody.split(":", 1)[1]
    return bool(provider) and not provider.lower().startswith("test")


@dataclass
class KmsBackend:
    """Adapter for a KMS/HSM Ed25519 key. ``sign_fn(key_ref, message) -> 64-byte signature`` is the
    provider's Sign API call; ``public_key_hex`` comes from the provider's GetPublicKey."""
    provider: str
    key_ref: str
    public_key_hex: str
    sign_fn: object

    @property
    def custody(self):
        return f"kms:{self.provider}"

    @property
    def key_id(self):
        return key_id_for(self.public_key_hex)

    def sign_message(self, message: bytes) -> str:
        sig = self.sign_fn(self.key_ref, message)
        if not isinstance(sig, (bytes, bytearray)) or len(sig) != 64:
            raise SigningRefused("KMS returned a malformed signature")
        return bytes(sig).hex()


class SigningAuthority:
    """Runs inside the signer service, never on the runner."""

    def __init__(self, backend, *, authorizer_keys: dict, auth_ledger, evidence_nonce_ledger, production: bool,
                 clock=time.time):
        if production and not is_production_custody(backend.custody):
            raise SigningRefused(f"custody {backend.custody!r} is not production custody")
        self.backend, self.authorizers, self.production = backend, dict(authorizer_keys), production
        self.auth_ledger, self.nonces, self.clock = auth_ledger, evidence_nonce_ledger, clock

    def sign(self, unsigned: dict, authorization: dict) -> str:
        now = int(self.clock())
        if not isinstance(authorization, dict) or any(f not in authorization for f in AUTH_FIELDS + ("signature",)):
            raise SigningRefused("run authorization missing or incomplete")
        if authorization["schema"] != AUTH_SCHEMA:
            raise SigningRefused("run authorization schema")
        pub = self.authorizers.get(authorization["authorizer_key_id"])
        if pub is None:
            raise SigningRefused("authorizer is not pinned")
        try:
            body = {k: authorization[k] for k in AUTH_FIELDS}
            ok = verify_signature(pub, body, str(authorization["signature"]), domain=AUTH_DOMAIN)
        except CanonicalError:
            ok = False
        if not ok:
            raise SigningRefused("run authorization signature invalid")
        if not (authorization["issued_at"] - 300 <= now < authorization["expires_at"]) or \
                authorization["expires_at"] - authorization["issued_at"] > MAX_AUTH_TTL_S:
            raise SigningRefused("run authorization expired or not yet valid")
        if not isinstance(unsigned, dict) or set(unsigned) != set(TOP_FIELDS):
            raise SigningRefused("not an aios.eea/v1 evidence body")
        if unsigned["schema"] != SCHEMA or unsigned["status"] not in STATUSES or "PASS" in json.dumps(unsigned):
            raise SigningRefused("evidence schema/status not signable")
        if unsigned["status"] == ATTESTED and not unsigned.get("execution_units"):
            raise SigningRefused("ATTESTED evidence without execution units")
        ref = unsigned.get("base_ref_resolution") or {}
        binding = {"repository_id": ref.get("repository_id"), "pr_number": ref.get("pr_number"),
                   "pr_head_sha": ref.get("pr_head_sha"), "merge_base_sha": ref.get("merge_base_sha"),
                   "run_id": unsigned.get("run_id")}
        if unsigned.get("candidate_commit") != binding["pr_head_sha"] or unsigned.get("base_commit") != \
                binding["merge_base_sha"] or any(binding[k] != authorization[k] for k in binding):
            raise SigningRefused("evidence does not bind the authorized run")
        ident = unsigned.get("supervisor_identity") or {}
        if ident.get("key_id") != self.backend.key_id or ident.get("custody") != self.backend.custody:
            raise SigningRefused("evidence names another key or custody")
        if self.nonces.consumed(str(unsigned["nonce"])):
            raise SigningRefused("evidence nonce already used")
        if not self.auth_ledger.consume(str(authorization["authorization_id"])):
            raise SigningRefused("run authorization already used")
        if not self.nonces.consume(str(unsigned["nonce"])):
            raise SigningRefused("evidence nonce already used")
        return self.backend.sign_message(SIGNING_DOMAIN + canonical_bytes(unsigned))


class RemoteSigner:
    """Supervisor-side client. Holds no key. Checks the returned signature against the pinned key."""

    def __init__(self, url: str, *, key_id: str, public_key_hex: str, custody: str, authorization: dict,
                 transport=None, timeout=30):
        if key_id_for(public_key_hex) != key_id:
            raise ValueError("key id does not match public key")
        self.url, self.key_id, self.public_key_hex, self.custody = url, key_id, public_key_hex, custody
        self.authorization, self.timeout = authorization, timeout
        self._transport = transport or self._http

    def _http(self, payload: bytes) -> bytes:
        req = urllib.request.Request(self.url, data=payload, method="POST",
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 - pinned https URL from config
            return r.read(4096)

    def sign(self, unsigned: dict) -> str:
        payload = json.dumps({"evidence": unsigned, "authorization": self.authorization,
                              "evidence_digest": digest(unsigned)}).encode()
        try:
            sig = json.loads(self._transport(payload))["signature"]
        except (ValueError, KeyError, TypeError, OSError) as exc:
            raise SigningRefused(f"signer service unavailable or refused: {exc}") from None
        if not verify_signature(self.public_key_hex, unsigned, str(sig)):
            raise SigningRefused("signer service returned a signature that does not verify")
        return sig


def serve_request(authority: SigningAuthority, payload: bytes) -> bytes:
    """Request handler body for a signer service."""
    req = json.loads(payload)
    if digest(req["evidence"]) != req.get("evidence_digest"):
        raise SigningRefused("evidence digest mismatch")
    return json.dumps({"signature": authority.sign(req["evidence"], req["authorization"])}).encode()
