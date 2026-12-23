"""D8b-C: external monotonic anchor for governed durable state.

Trust boundary
--------------
The anchor is a separate principal: a service that holds its own Ed25519
signing key and its own state, and that the AIOS runtime reaches only over a
local socket. The runtime holds only the anchor's PUBLIC key (deployment
configuration, never AIOS state). The anchor gives three guarantees, and only
if it really runs as another principal (different UID, host or HSM) whose key
and state the runtime UID cannot read or write:

* monotonicity: every committed state version of an execution is recorded
  with its digest; a lower version, a different digest, a missing L3/L6, a
  replaced authority store or WAL, or a downgraded WAL is detected;
* freshness: every answer is signed over a nonce chosen by the runtime, so an
  old answer cannot be replayed;
* write-ahead binding: the digest of the next state is anchored (prepare)
  BEFORE the local write and confirmed after it, so a crash leaves at most one
  well-defined pending write and a forged local append is detected.

It does NOT authenticate the writer: a compromised runtime can ask the anchor
to prepare any digest. Same-UID writer authenticity stays BLOCKED. If the
anchor service runs under the runtime's UID it provides no independent
protection at all. No anchor principal is deployed in this repository; the
reference service in ``core.anchor_service`` is for tests and deployments.

Failure semantics: missing configuration, an unreachable service, a bad
signature, a stale nonce, a refusal or any continuity mismatch raises, and the
governed caller fails closed (BLOCKED, nothing persisted). Missing local state
is never treated as a fresh installation: a namespace must be enrolled by an
operator, and an execution the anchor already knows must be found intact.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import socket
from typing import Any, Mapping

ANCHOR_SOCKET_ENV = "AIOS_ANCHOR_SOCKET"
ANCHOR_PUBLIC_KEY_ENV = "AIOS_ANCHOR_PUBLIC_KEY"
ANCHOR_NAMESPACE_ENV = "AIOS_ANCHOR_NAMESPACE"
RESPONSE_TYPE = "AIOS_ANCHOR_RESPONSE"
ANCHOR_DOMAIN = b"AIOS-ANCHOR\x00v1\x00"
ZERO_DIGEST = "0" * 64
_HEX64 = re.compile(r"[0-9a-f]{64}")
_NAMESPACE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")
_TIMEOUT = 10.0


class AnchorError(RuntimeError):
    """Base class: every anchor failure is fail-closed for the caller."""


class AnchorUnavailable(AnchorError):
    """Not configured, unreachable, malformed or unauthenticated answer."""


class AnchorRefused(AnchorError):
    """The anchor answered (authenticated) but refused the operation."""


class AnchorContinuityError(AnchorError):
    """Local state does not continue what the anchor recorded."""


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def digest(value: Any) -> str:
    """Digest of a state or record; ``None`` (no state) has the zero digest."""
    if value is None:
        return ZERO_DIGEST
    return hashlib.sha256(b"AIOS-ANCHORED-STATE\x00" + canonical(value)).hexdigest()


def _strict_json(raw: bytes) -> Any:
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError(f"duplicate key {key!r}")
            out[key] = value
        return out

    def constant(name):
        raise ValueError(f"non-finite number {name}")

    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)


def _is_int(value: Any) -> bool:
    return type(value) is int


def _check_point(point: Any, *, with_wal: bool) -> dict:
    fields = {"version", "digest", "terminal_status", "terminal_decision_digest"}
    if with_wal:
        fields |= {"wal_id", "generation"}
    if not isinstance(point, dict) or set(point) != fields:
        raise AnchorUnavailable("anchor record point is malformed")
    if not _is_int(point["version"]) or point["version"] < 0:
        raise AnchorUnavailable("anchor record version is malformed")
    if not isinstance(point["digest"], str) or not _HEX64.fullmatch(point["digest"]):
        raise AnchorUnavailable("anchor record digest is malformed")
    if point["terminal_status"] is not None and not isinstance(point["terminal_status"], str):
        raise AnchorUnavailable("anchor record terminal status is malformed")
    tdd = point["terminal_decision_digest"]
    if tdd is not None and (not isinstance(tdd, str) or not _HEX64.fullmatch(tdd)):
        raise AnchorUnavailable("anchor record terminal decision digest is malformed")
    if (point["terminal_status"] is None) != (tdd is None):
        raise AnchorUnavailable("anchor record terminal fields are inconsistent")
    if with_wal:
        if point["wal_id"] is not None and not isinstance(point["wal_id"], str):
            raise AnchorUnavailable("anchor record wal_id is malformed")
        if point["generation"] is not None and not _is_int(point["generation"]):
            raise AnchorUnavailable("anchor record generation is malformed")
    return point


def _check_record(record: Any) -> dict | None:
    if record is None:
        return None
    if not isinstance(record, dict) or set(record) != {"counter", "committed", "pending"}:
        raise AnchorUnavailable("anchor record is malformed")
    if not _is_int(record["counter"]) or record["counter"] < 0:
        raise AnchorUnavailable("anchor counter is malformed")
    _check_point(record["committed"], with_wal=True)
    if record["pending"] is not None:
        _check_point(record["pending"], with_wal=False)
        if record["pending"]["version"] != record["committed"]["version"] + 1:
            raise AnchorUnavailable("anchor pending version is not the committed successor")
    return record


class AnchorClient:
    """Talks to the anchor service; verifies every answer before using it."""

    def __init__(self, socket_path: str, public_key_hex: str, namespace: str):
        if not isinstance(namespace, str) or not _NAMESPACE.fullmatch(namespace):
            raise AnchorUnavailable("anchor namespace is malformed")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            raw = bytes.fromhex(public_key_hex)
            if len(raw) != 32:
                raise ValueError("length")
            self._key = Ed25519PublicKey.from_public_bytes(raw)
        except Exception as exc:  # ImportError, ValueError
            raise AnchorUnavailable(f"anchor public key is unusable: {exc}") from exc
        self.key_id = "ed25519:" + hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:32]
        self.socket_path = socket_path
        self.namespace = namespace

    @classmethod
    def from_environment(cls, environ: Mapping[str, str] | None = None) -> "AnchorClient":
        env = os.environ if environ is None else environ
        missing = [n for n in (ANCHOR_SOCKET_ENV, ANCHOR_PUBLIC_KEY_ENV, ANCHOR_NAMESPACE_ENV) if not env.get(n)]
        if missing:
            raise AnchorUnavailable(f"no external anchor is configured ({', '.join(missing)} unset)")
        return cls(env[ANCHOR_SOCKET_ENV], env[ANCHOR_PUBLIC_KEY_ENV], env[ANCHOR_NAMESPACE_ENV])

    def call(self, op: str, **fields: Any) -> dict:
        nonce = secrets.token_hex(16)
        request = {"op": op, "namespace": self.namespace, "nonce": nonce, **fields}
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(_TIMEOUT)
                sock.connect(self.socket_path)
                sock.sendall(canonical(request) + b"\n")
                chunks = []
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    if chunk.endswith(b"\n"):
                        break
        except OSError as exc:
            raise AnchorUnavailable(f"anchor unreachable: {exc}") from exc
        try:
            envelope = _strict_json(b"".join(chunks))
        except (UnicodeDecodeError, ValueError) as exc:
            raise AnchorUnavailable(f"anchor answer is not valid JSON: {exc}") from exc
        if not isinstance(envelope, dict) or set(envelope) != {"body", "key_id", "signature"}:
            raise AnchorUnavailable("anchor answer envelope is malformed")
        body, signature = envelope["body"], envelope["signature"]
        if envelope["key_id"] != self.key_id or not isinstance(signature, str):
            raise AnchorUnavailable("anchor answer is signed by an untrusted key")
        try:
            self._key.verify(bytes.fromhex(signature), ANCHOR_DOMAIN + canonical(body))
        except Exception as exc:
            raise AnchorUnavailable("anchor answer signature is invalid") from exc
        expected = {"type", "v", "op", "namespace", "execution_id", "nonce", "ok", "error",
                    "enrolled_store_id", "record"}
        if not isinstance(body, dict) or set(body) != expected:
            raise AnchorUnavailable("anchor answer body is malformed")
        if (body["type"] != RESPONSE_TYPE or body["v"] != 1 or body["op"] != op
                or body["namespace"] != self.namespace or body["nonce"] != nonce
                or body["execution_id"] != fields.get("execution_id")):
            raise AnchorUnavailable("anchor answer does not match the request (stale or replayed)")
        if body["ok"] is not True:
            raise AnchorRefused(f"anchor refused {op}: {body['error']}")
        _check_record(body["record"])
        return body


class GovernedAnchor:
    """Binds one governed execution's durable state to the external anchor."""

    def __init__(self, client: AnchorClient, store_id: str, execution_id: str, aios_dir: str | None = None):
        self.aios_dir = aios_dir
        self.client = client
        self.store_id = store_id
        self.execution_id = execution_id
        self.record: dict | None = None

    def _call(self, op: str, **fields: Any) -> dict:
        body = self.client.call(op, store_id=self.store_id, execution_id=self.execution_id, **fields)
        if body["enrolled_store_id"] != self.store_id:
            raise AnchorContinuityError("anchor namespace is bound to another authority store")
        self.record = body["record"]
        return body

    @staticmethod
    def _wal_identity(inner: Any) -> tuple[str | None, int | None]:
        wal = getattr(inner, "wal", None)
        if wal is None:
            return None, None
        replay = wal.replay()
        if not replay.records:
            return None, None
        return replay.wal_id, (1 if replay.wal_id is not None else None)

    def verify_continuity(self, inner: Any, state: Mapping[str, Any] | None, version: int,
                          terminal_decision: Mapping[str, Any] | None) -> None:
        """Fail closed unless local L3 (and L6 terminal decision) continue the anchor."""
        body = self.client.call("read", store_id=self.store_id, execution_id=self.execution_id)
        enrolled = body["enrolled_store_id"]
        if enrolled is None:
            raise AnchorContinuityError(
                "anchor namespace is not enrolled; an operator must enroll it explicitly "
                "(missing state is never treated as a fresh installation)")
        if enrolled != self.store_id:
            raise AnchorContinuityError(
                "authority store identity differs from the anchored one (store replaced or lost)")
        record = body["record"]
        local = digest(state)
        if record is None:
            if version != 0 or state is not None:
                raise AnchorContinuityError("local governed state exists but the anchor never recorded it")
            if terminal_decision is not None:
                raise AnchorContinuityError("an L6 terminal decision exists but the anchor never recorded it")
            self._call("begin")
            return
        self.record = record
        committed, pending = record["committed"], record["pending"]
        if pending is not None:
            if version == pending["version"] and local == pending["digest"]:
                self.confirm(inner, version)          # crash after the local write
            elif version == committed["version"] and local == committed["digest"]:
                self._call("abort", expected_counter=record["counter"])  # crash before it
            else:
                raise AnchorContinuityError(
                    f"local state version {version} matches neither the anchored version "
                    f"{committed['version']} nor the pending write {pending['version']}")
            committed = self.record["committed"]
        elif version != committed["version"] or local != committed["digest"]:
            kind = ("rollback, truncation or loss" if version < committed["version"]
                    else "unanchored or replaced write")
            raise AnchorContinuityError(
                f"local state version {version} does not continue anchored version "
                f"{committed['version']} ({kind})")
        wal_id, generation = self._wal_identity(inner)
        if committed["wal_id"] is not None and (wal_id, generation) != (committed["wal_id"], committed["generation"]):
            raise AnchorContinuityError("WAL identity or generation differs from the anchored one "
                                        "(replaced or downgraded WAL)")
        if committed["terminal_decision_digest"] is not None:
            if terminal_decision is None:
                raise AnchorContinuityError("anchored L6 terminal decision is missing (L6 rollback or loss)")
            if digest(dict(terminal_decision)) != committed["terminal_decision_digest"]:
                raise AnchorContinuityError("L6 terminal decision differs from the anchored one")

    def prepare(self, version: int, state: Mapping[str, Any],
                terminal_decision: Mapping[str, Any] | None) -> None:
        if self.record is None:
            raise AnchorUnavailable("anchor continuity was not verified before writing")
        pending = {"version": version, "digest": digest(dict(state)),
                   "terminal_status": terminal_decision["status"] if terminal_decision else None,
                   "terminal_decision_digest": digest(dict(terminal_decision)) if terminal_decision else None}
        self._call("prepare", expected_counter=self.record["counter"], pending=pending)

    def confirm(self, inner: Any, version: int) -> None:
        wal_id, generation = self._wal_identity(inner)
        self._call("confirm", expected_counter=self.record["counter"], version=version,
                   wal_id=wal_id, generation=generation)

    def abort(self) -> None:
        if self.record is not None and self.record["pending"] is not None:
            self._call("abort", expected_counter=self.record["counter"])


__all__ = ["ANCHOR_NAMESPACE_ENV", "ANCHOR_PUBLIC_KEY_ENV", "ANCHOR_SOCKET_ENV", "AnchorClient",
           "AnchorContinuityError", "AnchorError", "AnchorRefused", "AnchorUnavailable", "GovernedAnchor",
           "ZERO_DIGEST", "digest"]
