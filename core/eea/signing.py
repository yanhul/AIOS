"""Signing authorization separated from candidate execution (P0 key custody).

The production private key never lives on the runner. The Supervisor sends a signing request to a
signer service (or a KMS/HSM adapter behind it); the service runs ``SigningAuthority``, which signs
only evidence that

  * carries a valid **run authorization** signed by a pinned authorizer key (issued by whoever decided
    this run may happen, not by the Supervisor or the candidate), unexpired and used once;
  * binds exactly the authorized repository, environment, PR, head, merge base, run id,
    Supervisor code digest, and (in production / v4) trust_anchors_digest and trust_pin_digest;
  * is structurally valid aios.eea/v1 with an EEA status (never PASS) and a fresh nonce;
  * names the service's own key id and custody.

No credentials are bundled. ``KmsBackend`` takes the provider's Sign call as a function; without a
real KMS/HSM or signer service, production custody stays UNKNOWN.
"""
from __future__ import annotations

import ipaddress
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

from . import ATTESTED, PRODUCTION_ENVIRONMENT, SCHEMA, STATUSES, SIGNING_DOMAIN
from .canonical import CanonicalError, canonical_bytes, digest
from .evidence import TOP_FIELDS
from .ledger import LedgerError, safe_name
from .signer import key_id_for, verify_signature

AUTH_SCHEMA = "aios.eea.run_authorization/v3"
AUTH_DOMAIN = b"aios.eea.run_authorization/v3\x00"
AUTH_SCHEMA_V4 = "aios.eea.run_authorization/v4"
AUTH_DOMAIN_V4 = b"aios.eea.run_authorization/v4\x00"
# supervisor_code_digest (R5): the authorizer computes it from the base commit (baseline.supervisor_code_digest);
# the signer refuses evidence that names any other Supervisor code.
# environment (v3, finding F2): the deployment environment the run is authorized for; the signer refuses
# evidence for any other environment, and a production authority signs only eea-production.
AUTH_FIELDS = ("schema", "authorization_id", "repository_id", "environment", "pr_number", "pr_head_sha",
               "merge_base_sha", "run_id", "supervisor_code_digest", "issued_at", "expires_at", "authorizer_key_id")
AUTH_FIELDS_V4 = AUTH_FIELDS + ("trust_anchors_digest", "trust_pin_digest")
PRODUCTION_CUSTODY_PREFIXES = ("kms:", "hsm:", "signer-service:")
MAX_AUTH_TTL_S = 6 * 3600
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class SigningRefused(PermissionError):
    pass


def _contains_pass(value) -> bool:
    if isinstance(value, str):
        return value.upper() == "PASS"
    if isinstance(value, dict):
        return any(_contains_pass(k) or _contains_pass(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_contains_pass(v) for v in value)
    return False


def authorization_bytes(auth: dict) -> bytes:
    schema = auth.get("schema") if isinstance(auth, dict) else None
    if schema == AUTH_SCHEMA_V4:
        return AUTH_DOMAIN_V4 + canonical_bytes({k: auth[k] for k in AUTH_FIELDS_V4})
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
        if production and (auth_ledger is None or evidence_nonce_ledger is None):
            raise SigningRefused("production SigningAuthority requires durable auth_ledger and evidence_nonce_ledger")
        self.backend, self.authorizers, self.production = backend, dict(authorizer_keys), production
        self.auth_ledger, self.nonces, self.clock = auth_ledger, evidence_nonce_ledger, clock

    def sign(self, unsigned: dict, authorization: dict) -> str:
        if self.auth_ledger is None or self.nonces is None:
            raise SigningRefused("signing authority ledgers are required")
        now = int(self.clock())
        if not isinstance(authorization, dict):
            raise SigningRefused("run authorization missing or incomplete")
        schema = authorization.get("schema")
        if schema not in (AUTH_SCHEMA, AUTH_SCHEMA_V4):
            raise SigningRefused("run authorization schema")
        fields = AUTH_FIELDS_V4 if schema == AUTH_SCHEMA_V4 else AUTH_FIELDS
        domain = AUTH_DOMAIN_V4 if schema == AUTH_SCHEMA_V4 else AUTH_DOMAIN
        if any(f not in authorization for f in fields + ("signature",)):
            raise SigningRefused("run authorization missing or incomplete")
        pub = self.authorizers.get(authorization["authorizer_key_id"])
        if pub is None:
            raise SigningRefused("authorizer is not pinned")
        try:
            body = {k: authorization[k] for k in fields}
            ok = verify_signature(pub, body, str(authorization["signature"]), domain=domain)
        except CanonicalError:
            ok = False
        if not ok:
            raise SigningRefused("run authorization signature invalid")
        if type(authorization["issued_at"]) is not int or type(authorization["expires_at"]) is not int:
            raise SigningRefused("run authorization timestamps malformed")
        if not (authorization["issued_at"] - 300 <= now < authorization["expires_at"]) or \
                authorization["expires_at"] - authorization["issued_at"] > MAX_AUTH_TTL_S:
            raise SigningRefused("run authorization expired or not yet valid")
        if not isinstance(unsigned, dict) or set(unsigned) != set(TOP_FIELDS):
            raise SigningRefused("not an aios.eea/v1 evidence body")
        if unsigned["schema"] != SCHEMA or unsigned["status"] not in STATUSES or _contains_pass(unsigned):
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
        if unsigned.get("environment") != authorization["environment"]:
            raise SigningRefused("evidence environment differs from the authorized environment")
        if schema == AUTH_SCHEMA_V4:
            for f in ("trust_anchors_digest", "trust_pin_digest"):
                if not isinstance(authorization[f], str) or not _HEX64.match(authorization[f]):
                    raise SigningRefused(f"run authorization {f} malformed")
                if unsigned.get(f) != authorization[f]:
                    raise SigningRefused(f"evidence {f} differs from the authorized {f}")
        if self.production and authorization["environment"] != PRODUCTION_ENVIRONMENT:
            raise SigningRefused(f"production authority signs only {PRODUCTION_ENVIRONMENT} runs")
        if self.production and schema != AUTH_SCHEMA_V4:
            raise SigningRefused("production run authorization must bind trust_anchors_digest and trust_pin_digest (v4)")
        ident = unsigned.get("supervisor_identity") or {}
        if ident.get("key_id") != self.backend.key_id or ident.get("custody") != self.backend.custody:
            raise SigningRefused("evidence names another key or custody")
        if ident.get("code_digest") != authorization["supervisor_code_digest"]:
            raise SigningRefused("evidence names a Supervisor other than the authorized one")
        if not safe_name(unsigned["nonce"]) or not safe_name(authorization["authorization_id"]):
            raise SigningRefused("nonce or authorization id is not a safe identifier")
        try:
            if self.nonces.consumed(str(unsigned["nonce"])):
                raise SigningRefused("evidence nonce already used")
            if not self.auth_ledger.consume(str(authorization["authorization_id"])):
                raise SigningRefused("run authorization already used")
            if not self.nonces.consume(str(unsigned["nonce"])):
                raise SigningRefused("evidence nonce already used")
        except LedgerError as exc:
            raise SigningRefused(f"ledger unavailable: {exc}") from None
        return self.backend.sign_message(SIGNING_DOMAIN + canonical_bytes(unsigned))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: PLR0913
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused by EEA signer client", headers, fp)


MAX_TIMEOUT_S = 60
MAX_RESPONSE = 4096


class RemoteSigner:
    """Supervisor-side client. Holds no key. Checks the returned signature against the pinned key.

    Transport rules: https only, server certificate verified against ``ca_file`` (a pinned CA bundle;
    the system store is not used) with hostname checking, TLS >= 1.2, optional client certificate
    (mTLS), environment proxies ignored, redirects refused, bounded timeout and response size.
    ``insecure_loopback_for_tests`` allows plain http to a loopback address only; it is never
    production custody evidence.

    Trust boundary note (P1-3):
    mTLS authenticates the transport channel only; it is NOT proof of key custody or signer
    authorization. Custody and authorization come solely from ``SigningAuthority``, the pinned
    ``trust_anchors.json`` keyring, and the authorizer-signed ``run_authorization``.
    """

    def __init__(self, url: str, *, key_id: str, public_key_hex: str, custody: str, authorization: dict,
                 transport=None, timeout=30, ca_file: str | None = None, client_cert: str | None = None,
                 client_key: str | None = None, insecure_loopback_for_tests: bool = False):
        if key_id_for(public_key_hex) != key_id:
            raise ValueError("key id does not match public key")
        if not (isinstance(timeout, (int, float)) and 0 < timeout <= MAX_TIMEOUT_S):
            raise ValueError(f"timeout must be in (0, {MAX_TIMEOUT_S}] seconds")
        u = urllib.parse.urlsplit(url)
        self.insecure = False
        if transport is None:
            if u.scheme == "https":
                if not ca_file:
                    raise ValueError("https signer requires a pinned CA bundle (ca_file)")
            elif u.scheme == "http" and insecure_loopback_for_tests:
                try:
                    if not ipaddress.ip_address(u.hostname or "").is_loopback:
                        raise ValueError
                except ValueError:
                    raise ValueError("plain http is allowed only to a loopback address in tests") from None
                self.insecure = True
            else:
                raise ValueError("signer URL must be https")
            if u.username or u.password or u.query or u.fragment:
                raise ValueError("signer URL must not carry credentials, query or fragment")
        self.url, self.key_id, self.public_key_hex, self.custody = url, key_id, public_key_hex, custody
        self.authorization, self.timeout = authorization, timeout
        handlers = [urllib.request.ProxyHandler({}), _NoRedirect()]
        if u.scheme == "https" and transport is None:
            ctx = ssl.create_default_context(cafile=ca_file)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname, ctx.verify_mode = True, ssl.CERT_REQUIRED
            if client_cert:
                ctx.load_cert_chain(client_cert, client_key)
            handlers.append(urllib.request.HTTPSHandler(context=ctx))
        self._opener = urllib.request.build_opener(*handlers)
        self._transport = transport or self._http

    def _http(self, payload: bytes) -> bytes:
        req = urllib.request.Request(self.url, data=payload, method="POST",
                                     headers={"Content-Type": "application/json"})
        with self._opener.open(req, timeout=self.timeout) as r:  # noqa: S310 - scheme checked in __init__
            if r.status != 200:
                raise OSError(f"signer HTTP status {r.status}")
            body = r.read(MAX_RESPONSE + 1)
        if len(body) > MAX_RESPONSE:
            raise OSError("signer response too large")
        return body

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
