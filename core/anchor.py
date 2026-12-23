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
ANCHOR_SERVICE_UID_ENV = "AIOS_ANCHOR_SERVICE_UID"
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


_EXECUTION = re.compile(r"EX-[0-9a-f]{64}")
_WAL_ID = re.compile(r"[0-9a-f]{32}")
# Terminal statuses are set by the governing contract; the anchor only checks shape.
_TERMINAL_STATUS = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
COMMITTED_FIELDS = frozenset({"version", "digest", "wal_id", "generation", "wal_head", "wal_sequence",
                              "terminal_status", "terminal_decision_digest"})
PENDING_FIELDS = frozenset({"version", "digest", "terminal_status", "terminal_decision_digest",
                            "prev_wal_head", "prev_wal_sequence"})
MAX_RESPONSE_BYTES = 1 << 20


def _hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def validate_point(point: Any, *, pending: bool) -> dict:
    """Strict schema shared by the client and the service (D8b-C r3).

    Raises ValueError for unknown or missing fields, wrong types, negative
    numbers, malformed digests and inconsistent field combinations."""
    fields = PENDING_FIELDS if pending else COMMITTED_FIELDS
    if not isinstance(point, dict) or set(point) != fields:
        raise ValueError("anchor point fields are invalid")
    if not _is_int(point["version"]) or point["version"] < 0:
        raise ValueError("anchor point version is invalid")
    if not _hex64(point["digest"]):
        raise ValueError("anchor point digest is invalid")
    status, tdd = point["terminal_status"], point["terminal_decision_digest"]
    if (status is None) != (tdd is None):
        raise ValueError("anchor point terminal fields are inconsistent")
    if status is not None and (not isinstance(status, str) or not _TERMINAL_STATUS.fullmatch(status)):
        raise ValueError("anchor point terminal status is invalid")
    if tdd is not None and not _hex64(tdd):
        raise ValueError("anchor point terminal decision digest is invalid")
    if pending:
        if point["version"] < 1 or point["digest"] == ZERO_DIGEST:
            raise ValueError("anchor pending point must name a written state")
        head, seq = point["prev_wal_head"], point["prev_wal_sequence"]
    else:
        wal = (point["wal_id"], point["generation"], point["wal_head"])
        if any(v is None for v in wal) and not all(v is None for v in wal):
            raise ValueError("anchor point WAL identity fields are inconsistent")
        if point["wal_id"] is not None and (not isinstance(point["wal_id"], str)
                                            or not _WAL_ID.fullmatch(point["wal_id"])):
            raise ValueError("anchor point wal_id is invalid")
        if point["generation"] is not None and (not _is_int(point["generation"]) or point["generation"] < 1):
            raise ValueError("anchor point generation is invalid")
        head, seq = point["wal_head"], point["wal_sequence"]
        if point["version"] == 0 and (head is not None or status is not None):
            # version 0 is "nothing written by the governed path": no WAL head,
            # never terminal (a seeded in-memory store may report state at 0)
            raise ValueError("anchor point version 0 cannot have a WAL head or a terminal status")
        if point["version"] > 0 and point["digest"] == ZERO_DIGEST:
            raise ValueError("anchor point digest of a written state cannot be zero")
    if head is not None and not _hex64(head):
        raise ValueError("anchor point WAL head is invalid")
    if not _is_int(seq) or seq < 0 or (head is None) != (seq == 0):
        raise ValueError("anchor point WAL sequence is invalid")
    return point


def validate_record(record: Any) -> dict | None:
    if record is None:
        return None
    if not isinstance(record, dict) or set(record) != {"counter", "committed", "pending"}:
        raise ValueError("anchor record is invalid")
    if not _is_int(record["counter"]) or record["counter"] < 0:
        raise ValueError("anchor counter is invalid")
    committed = validate_point(record["committed"], pending=False)
    pending = record["pending"]
    if pending is not None:
        validate_point(pending, pending=True)
        if pending["version"] != committed["version"] + 1:
            raise ValueError("anchor pending version is not the committed successor")
        if (pending["prev_wal_head"], pending["prev_wal_sequence"]) != (committed["wal_head"],
                                                                        committed["wal_sequence"]):
            raise ValueError("anchor pending point does not extend the committed WAL head")
        if committed["terminal_status"] is not None:
            raise ValueError("anchor record is terminal but has a pending write")
    return record


def _check_record(record: Any) -> dict | None:
    try:
        return validate_record(record)
    except ValueError as exc:
        raise AnchorUnavailable(str(exc)) from exc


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

    def _check_socket_owner(self) -> None:
        """With AIOS_ANCHOR_SERVICE_UID set (deployment), the socket must be a
        socket owned by that UID in a directory the runtime cannot write.
        Answers are signed anyway; this stops a planted socket early."""
        expected = os.environ.get(ANCHOR_SERVICE_UID_ENV)
        if not expected:
            return
        try:
            info = os.lstat(self.socket_path)
            parent = os.stat(os.path.dirname(self.socket_path) or ".")
        except OSError as exc:
            raise AnchorUnavailable(f"anchor socket unavailable: {exc}") from exc
        import stat as _stat
        if not _stat.S_ISSOCK(info.st_mode) or str(info.st_uid) != expected:
            raise AnchorUnavailable("anchor socket is not owned by the anchor principal")
        if str(parent.st_uid) != expected or parent.st_mode & 0o022:
            raise AnchorUnavailable("anchor socket directory is writable by others than the anchor principal")

    def call(self, op: str, **fields: Any) -> dict:
        nonce = secrets.token_hex(16)
        request = {"op": op, "namespace": self.namespace, "nonce": nonce, **fields}
        if not hasattr(socket, "AF_UNIX"):
            raise AnchorUnavailable("this platform has no AF_UNIX sockets; the anchor is unsupported here")
        self._check_socket_owner()
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(_TIMEOUT)
                sock.connect(self.socket_path)
                sock.sendall(canonical(request) + b"\n")
                chunks, size = [], 0
                while True:
                    chunk = sock.recv(65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > MAX_RESPONSE_BYTES:
                        raise AnchorUnavailable("anchor answer exceeds the maximum size")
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
    """Binds one governed execution's durable state to the external anchor.

    The anchored point commits to the state version and digest, the WAL
    identity (wal_id, generation read from the records) and the WAL head (the
    checksum of the last record and its sequence). The head commitment is
    authenticated by the anchor's signature; it is not writer authentication.
    """

    def __init__(self, client: AnchorClient, store_id: str, execution_id: str, aios_dir: str | None = None):
        if not isinstance(execution_id, str) or not _EXECUTION.fullmatch(execution_id):
            raise AnchorUnavailable("execution_id is malformed")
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
    def wal_identity(inner: Any) -> dict | None:
        """(wal_id, generation, head, sequence, replay) of the store's WAL, or
        None for a store without a WAL (in-memory stores: anchored by version
        and digest only, with no head commitment).

        A WAL with records must carry a v2 identity; a legacy (v1-only) or
        identity-less WAL is refused, and the generation is the one the
        records carry, never a default."""
        wal = getattr(inner, "wal", None)
        if wal is None:
            return None
        replay = wal.replay()
        if not replay.records:
            return {"wal_id": None, "generation": None, "head": None, "sequence": 0, "replay": replay}
        if replay.wal_id is None or replay.generation is None:
            raise AnchorContinuityError("governed WAL has no v2 identity (legacy or downgraded WAL)")
        if not _is_int(replay.generation) or replay.generation < 1 or not _HEX64.fullmatch(replay.head):
            raise AnchorContinuityError("governed WAL identity is malformed")
        return {"wal_id": replay.wal_id, "generation": replay.generation, "head": replay.head,
                "sequence": len(replay.records), "replay": replay}

    @staticmethod
    def _record_checksum(replay: Any, sequence: int) -> str | None:
        if sequence < 1 or sequence > len(replay.records):
            return None
        return replay.records[sequence - 1].get("checksum")

    def _check_wal(self, wal: dict, committed: dict, *, extra: int) -> None:
        """Local WAL must contain the anchored head at its sequence and exactly
        ``extra`` records after it (0, or 1 for a written-but-unconfirmed state)."""
        if wal is None:
            if committed["wal_head"] is not None:
                raise AnchorContinuityError("anchor committed a WAL head but the store has no WAL")
            return
        if committed["wal_head"] is None:
            if committed["version"] > 0:
                raise AnchorContinuityError("anchor committed a state without a WAL head")
            if wal["sequence"] != extra:
                raise AnchorContinuityError("local WAL has records the anchor never committed")
            return
        if (wal["wal_id"], wal["generation"]) != (committed["wal_id"], committed["generation"]):
            raise AnchorContinuityError("WAL identity or generation differs from the anchored one "
                                        "(replaced or downgraded WAL)")
        if self._record_checksum(wal["replay"], committed["wal_sequence"]) != committed["wal_head"]:
            raise AnchorContinuityError("local WAL does not contain the anchored WAL head "
                                        "(rollback, truncation or rewritten history)")
        if wal["sequence"] != committed["wal_sequence"] + extra:
            raise AnchorContinuityError("local WAL has records the anchor never committed")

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
        wal = self.wal_identity(inner)
        if record is None:
            if version != 0 or state is not None or (wal is not None and wal["sequence"] != 0):
                raise AnchorContinuityError("local governed state exists but the anchor never recorded it")
            if terminal_decision is not None:
                raise AnchorContinuityError("an L6 terminal decision exists but the anchor never recorded it")
            self._call("begin")
            return
        self.record = record
        committed, pending = record["committed"], record["pending"]
        if pending is not None:
            if version == pending["version"] and local == pending["digest"]:
                self._check_wal(wal, committed, extra=1)
                self.confirm(inner, version)          # crash after the local write
            elif version == committed["version"] and local == committed["digest"]:
                self._check_wal(wal, committed, extra=0)
                self.abort()                          # crash before it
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
        else:
            self._check_wal(wal, committed, extra=0)
        if committed["terminal_decision_digest"] is not None:
            if terminal_decision is None:
                raise AnchorContinuityError("anchored L6 terminal decision is missing (L6 rollback or loss)")
            if digest(dict(terminal_decision)) != committed["terminal_decision_digest"]:
                raise AnchorContinuityError("L6 terminal decision differs from the anchored one")
            if terminal_decision.get("status") != committed["terminal_status"]:
                raise AnchorContinuityError("L6 terminal status differs from the anchored one")

    def prepare(self, inner: Any, version: int, state: Mapping[str, Any],
                terminal_decision: Mapping[str, Any] | None) -> None:
        """Anchor the next state BEFORE writing it; the local WAL must still be
        exactly at the committed head (no unanchored write since)."""
        if self.record is None:
            raise AnchorUnavailable("anchor continuity was not verified before writing")
        committed = self.record["committed"]
        self._check_wal(self.wal_identity(inner), committed, extra=0)
        pending = {"version": version, "digest": digest(dict(state)),
                   "terminal_status": terminal_decision["status"] if terminal_decision else None,
                   "terminal_decision_digest": digest(dict(terminal_decision)) if terminal_decision else None,
                   "prev_wal_head": committed["wal_head"], "prev_wal_sequence": committed["wal_sequence"]}
        self._call("prepare", expected_counter=self.record["counter"], pending=pending)

    def confirm(self, inner: Any, version: int) -> None:
        wal = self.wal_identity(inner) or {"wal_id": None, "generation": None, "head": None, "sequence": 0}
        self._call("confirm", expected_counter=self.record["counter"], version=version,
                   wal_id=wal["wal_id"], generation=wal["generation"],
                   wal_head=wal["head"], wal_sequence=wal["sequence"])

    def abort(self) -> None:
        if self.record is not None and self.record["pending"] is not None:
            self._call("abort", expected_counter=self.record["counter"],
                       version=self.record["pending"]["version"])


__all__ = ["ANCHOR_NAMESPACE_ENV", "ANCHOR_SERVICE_UID_ENV", "validate_point", "validate_record", "ANCHOR_PUBLIC_KEY_ENV", "ANCHOR_SOCKET_ENV", "AnchorClient",
           "AnchorContinuityError", "AnchorError", "AnchorRefused", "AnchorUnavailable", "GovernedAnchor",
           "ZERO_DIGEST", "digest"]
