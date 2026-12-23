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
import time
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


class AnchorStuck(AnchorContinuityError):
    """D8b v4.2: a terminal pending point can neither be completed nor aborted.
    The execution stays fail-closed until an operator recovers it explicitly."""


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
# D8b v4.2: governed terminal statuses are exactly L6's (effect_authority._TERMINAL_STATUSES).
GOVERNED_TERMINAL_STATUSES = frozenset({"PASS", "BLOCKED", "INCONCLUSIVE"})
COMMITTED_FIELDS = frozenset({"version", "digest", "wal_id", "generation", "wal_head", "wal_sequence",
                              "terminal_status", "terminal_decision_digest", "prepared_at"})
# What the runtime proposes at prepare; the service adds ``prepared_at`` (its own clock).
PENDING_REQUEST_FIELDS = frozenset({"version", "digest", "terminal_status", "terminal_decision_digest",
                                    "prev_wal_head", "prev_wal_sequence", "target_wal_id",
                                    "target_generation", "target_wal_head", "target_wal_sequence"})
PENDING_FIELDS = PENDING_REQUEST_FIELDS | {"prepared_at"}
MAX_RESPONSE_BYTES = 1 << 20
MAX_CLOCK_SKEW_SECONDS = 300


def _hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64.fullmatch(value))


def _wal_identity_ok(wal_id: Any, generation: Any) -> bool:
    return (isinstance(wal_id, str) and bool(_WAL_ID.fullmatch(wal_id))
            and _is_int(generation) and generation >= 1)


def validate_point(point: Any, *, pending: bool, request: bool = False) -> dict:
    """Strict schema shared by the client and the service (D8b-C r3, v4.2).

    Raises ValueError for unknown or missing fields, wrong types, negative
    numbers, malformed digests, terminal statuses outside L6's set and
    inconsistent field combinations."""
    fields = (PENDING_REQUEST_FIELDS if request else PENDING_FIELDS) if pending else COMMITTED_FIELDS
    if not isinstance(point, dict) or set(point) != fields:
        raise ValueError("anchor point fields are invalid")
    if not _is_int(point["version"]) or point["version"] < 0:
        raise ValueError("anchor point version is invalid")
    if not _hex64(point["digest"]):
        raise ValueError("anchor point digest is invalid")
    status, tdd = point["terminal_status"], point["terminal_decision_digest"]
    if (status is None) != (tdd is None):
        raise ValueError("anchor point terminal fields are inconsistent")
    if status is not None and status not in GOVERNED_TERMINAL_STATUSES:
        raise ValueError("anchor point terminal status is not a governed terminal status")
    if tdd is not None and not _hex64(tdd):
        raise ValueError("anchor point terminal decision digest is invalid")
    if "prepared_at" in point:
        at = point["prepared_at"]
        if pending and not request and (not _is_int(at) or at < 0):
            raise ValueError("anchor pending point prepared_at is invalid")
        if not pending and at is not None and (not _is_int(at) or at < 0):
            raise ValueError("anchor point prepared_at is invalid")
    if pending:
        if point["version"] < 1 or point["digest"] == ZERO_DIGEST:
            raise ValueError("anchor pending point must name a written state")
        head, seq = point["prev_wal_head"], point["prev_wal_sequence"]
        target, tseq = point["target_wal_head"], point["target_wal_sequence"]
        if target is None:
            if tseq != 0 or head is not None or point["target_wal_id"] is not None \
                    or point["target_generation"] is not None:
                raise ValueError("anchor pending point without a WAL target must extend a store without a WAL")
        else:
            if not _hex64(target) or not _is_int(tseq) or not _is_int(seq) or tseq != seq + 1 or target == head:
                raise ValueError("anchor pending WAL target is not the successor of the previous head")
            if not _wal_identity_ok(point["target_wal_id"], point["target_generation"]):
                raise ValueError("anchor pending WAL target identity is invalid")
    else:
        wal = (point["wal_id"], point["generation"], point["wal_head"])
        if any(v is None for v in wal) and not all(v is None for v in wal):
            raise ValueError("anchor point WAL identity fields are inconsistent")
        if point["wal_id"] is not None and not _wal_identity_ok(point["wal_id"], point["generation"]):
            raise ValueError("anchor point WAL identity is invalid")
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

    def call(self, op: str, *, nonce: str | None = None, **fields: Any) -> dict:
        """One signed, nonce-bound exchange. ``nonce`` may be supplied by a
        verifying party outside the runtime (Procedure V relay); it must be 32
        lowercase hex characters and is echoed inside the signed answer."""
        if nonce is None:
            nonce = secrets.token_hex(16)
        elif not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{32}", nonce):
            raise AnchorUnavailable("external nonce must be 32 lowercase hex characters")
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
                    "enrolled_store_id", "record", "response_time"}
        if not isinstance(body, dict) or set(body) != expected:
            raise AnchorUnavailable("anchor answer body is malformed")
        if (body["type"] != RESPONSE_TYPE or body["v"] != 1 or body["op"] != op
                or body["namespace"] != self.namespace or body["nonce"] != nonce
                or body["execution_id"] != fields.get("execution_id")):
            raise AnchorUnavailable("anchor answer does not match the request (stale or replayed)")
        if not _is_int(body["response_time"]) or abs(body["response_time"] - int(time.time())) > MAX_CLOCK_SKEW_SECONDS:
            raise AnchorUnavailable("anchor answer time is outside the allowed clock skew")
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
        # The L6 reader used before a terminal confirm (F-01). The runtime
        # passes its own; the default reads L6 from ``aios_dir``.
        self.read_decision = None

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
                self._check_target(wal, pending)
                self.confirm(inner, version)          # crash after the local write
            elif version == committed["version"] and local == committed["digest"]:
                self._check_wal(wal, committed, extra=0)
                if pending["terminal_status"] is not None:
                    # D8b v4.2: a terminal pending point is never aborted (veto
                    # erasure). Roll forward from Q, or AnchorStuck.
                    self._recover_terminal(inner, terminal_decision)
                else:
                    self.abort()                      # crash before it (non-terminal only)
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

    @staticmethod
    def _check_target(wal: dict | None, pending: dict) -> None:
        """The local write must be exactly the WAL record anchored at prepare."""
        if pending["target_wal_head"] is None:
            if wal is not None and wal["sequence"] != 0:
                raise AnchorContinuityError("anchored write has no WAL target but the store has WAL records")
            return
        if wal is None or wal["head"] != pending["target_wal_head"] or wal["sequence"] != pending["target_wal_sequence"] \
                or (wal["wal_id"], wal["generation"]) != (pending["target_wal_id"], pending["target_generation"]):
            raise AnchorContinuityError("local WAL record differs from the one anchored at prepare")

    def prepare(self, inner: Any, version: int, state: Mapping[str, Any],
                terminal_decision: Mapping[str, Any] | None, *, wal_record: Mapping[str, Any] | None = None,
                terminal_decision_digest: str | None = None) -> None:
        """Anchor the next state BEFORE writing it; the local WAL must still be
        exactly at the committed head (no unanchored write since). With a WAL
        store, ``wal_record`` is the exact record that will be appended: the
        service recomputes its head and binds it (D8b v4.2 P0-B)."""
        if self.record is None:
            raise AnchorUnavailable("anchor continuity was not verified before writing")
        committed = self.record["committed"]
        wal = self.wal_identity(inner)
        self._check_wal(wal, committed, extra=0)
        if wal is not None and wal_record is None:
            raise AnchorUnavailable("a WAL-backed store must anchor the exact WAL record before writing")
        if terminal_decision is not None and terminal_decision_digest is None:
            terminal_decision_digest = digest(dict(terminal_decision))
        pending = {"version": version, "digest": digest(dict(state)),
                   "terminal_status": terminal_decision["status"] if terminal_decision else None,
                   "terminal_decision_digest": terminal_decision_digest if terminal_decision else None,
                   "prev_wal_head": committed["wal_head"], "prev_wal_sequence": committed["wal_sequence"],
                   "target_wal_id": wal_record["wal_id"] if wal_record else None,
                   "target_generation": wal_record["generation"] if wal_record else None,
                   "target_wal_head": wal_record["checksum"] if wal_record else None,
                   "target_wal_sequence": wal_record["sequence"] if wal_record else 0}
        if terminal_decision is not None and wal_record is not None and self.aios_dir is not None:
            # D8b v4.2 (A): the recovery bundle Q is durable BEFORE the anchor
            # holds a terminal pending point that can never be aborted.
            from . import recovery_bundle as rb
            rb.write_bundle(self.aios_dir, rb.build_bundle(
                store_id=self.store_id, execution_id=self.execution_id, source_point=committed, pending=pending,
                wal_record=wal_record, decision=terminal_decision, decision_digest=terminal_decision_digest))
        self._call("prepare", expected_counter=self.record["counter"], pending=pending,
                   wal_record=dict(wal_record) if wal_record else None)

    def confirm(self, inner: Any, version: int) -> None:
        pending = self.record["pending"] if self.record else None
        if pending is None:
            raise AnchorUnavailable("nothing is pending at the anchor")
        wal = self.wal_identity(inner)
        self._check_target(wal, pending)
        if pending["terminal_status"] is not None:
            self._check_terminal_before_confirm(wal, pending)
        wal = wal or {"wal_id": None, "generation": None, "head": None, "sequence": 0}
        self._call("confirm", expected_counter=self.record["counter"], version=version,
                   wal_id=wal["wal_id"], generation=wal["generation"],
                   wal_head=wal["head"], wal_sequence=wal["sequence"])
        if pending["terminal_status"] is not None and self.aios_dir is not None:
            from . import recovery_bundle as rb
            rb.delete_bundle(self.aios_dir, self.execution_id)  # Q is spent once confirmed

    def _check_terminal_before_confirm(self, wal: dict | None, pending: dict) -> None:
        """F-01 (v4.2): a terminal pending point is confirmed only when the L6
        decision on disk is exactly the anchored one (digest, status, execution
        and store binding) and the WAL record it targets carries the anchored
        state. Otherwise nothing is confirmed or aborted: the pending point and
        the recovery bundle Q stay in place (AnchorStuck)."""
        why = None
        try:
            if self.read_decision is not None:
                decision = self.read_decision()
            elif self.aios_dir:
                from .effect_authority import read_terminal_decision
                decision = read_terminal_decision(self.aios_dir, self.execution_id)
            else:
                decision = None
        except Exception as exc:  # noqa: BLE001 - unreadable L6 is a mismatch
            decision, why = None, f"L6 terminal decision unreadable ({type(exc).__name__}: {exc})"
        if why is None:
            if decision is None:
                why = "the L6 terminal decision is missing"
            elif digest(dict(decision)) != pending["terminal_decision_digest"]:
                why = "the L6 terminal decision differs from the anchored digest"
            elif decision.get("status") != pending["terminal_status"]:
                why = "the L6 terminal status differs from the anchored status"
            elif decision.get("execution_id") != self.execution_id or decision.get("store_id") != self.store_id:
                why = "the L6 terminal decision is bound to another execution or store"
        if why is None and wal is not None:
            record = wal["replay"].records[-1] if wal["replay"].records else None
            payload = record.get("payload") if isinstance(record, Mapping) else None
            if (not isinstance(payload, Mapping) or record.get("transition") != "STATE_COMMITTED"
                    or payload.get("namespace") != "state" or digest(payload.get("state")) != pending["digest"]):
                why = "the anchored WAL record does not carry the anchored terminal state"
        if why is not None:
            raise AnchorStuck(f"refusing to confirm a terminal pending point: {why}; the pending point and "
                              "the recovery bundle are kept; operator path: reconcile L6 and the WAL against the "
                              "anchor, never abort or re-decide")

    def _recover_terminal(self, inner: Any, terminal_decision: Mapping[str, Any] | None) -> None:
        """K2: the anchor holds a terminal pending point, the local write is
        missing. Complete exactly that write from Q, or raise AnchorStuck."""
        from . import recovery_bundle as rb
        from .durable_wal import DurableTransitionLog
        committed = self.record["committed"]
        operator = ("operator path: keep the anchor pending point, inspect "
                    f"{rb.bundle_path(self.aios_dir or '<aios_dir>', self.execution_id)}, restore the exact "
                    "bundle or reconcile out of band; never abort or re-decide")
        try:
            if self.aios_dir is None or getattr(inner, "wal", None) is None:
                raise rb.RecoveryBundleError("no WAL-backed store or authority directory to recover into")
            bundle = rb.load_bundle(self.aios_dir, self.execution_id)
            rb.verify_bundle(bundle, store_id=self.store_id, execution_id=self.execution_id, record=self.record,
                             decision_on_disk=terminal_decision,
                             record_checksum=DurableTransitionLog.record_checksum,
                             state_digest=lambda s: digest(s), decision_digest=lambda d: digest(dict(d)))
            inner.commit_prepared(bundle["wal_record"], committed["version"])
        except Exception as exc:  # noqa: BLE001 - every failure is fail-closed STUCK
            raise AnchorStuck(
                "a terminal pending point exists but the local write is missing and cannot be recovered "
                f"({type(exc).__name__}: {exc}); held fail-closed; {operator}") from None
        wal = self.wal_identity(inner)
        self._check_wal(wal, committed, extra=1)
        self._check_target(wal, self.record["pending"])
        self.confirm(inner, self.record["pending"]["version"])

    def abort(self) -> bool:
        """Abort a non-terminal pending point. A terminal pending point is never
        aborted (D8b v4.2); returns False and leaves it in place."""
        if self.record is None or self.record["pending"] is None:
            return False
        if self.record["pending"]["terminal_status"] is not None:
            return False
        self._call("abort", expected_counter=self.record["counter"],
                   version=self.record["pending"]["version"])
        return True


__all__ = ["ANCHOR_NAMESPACE_ENV", "ANCHOR_SERVICE_UID_ENV", "validate_point", "validate_record", "ANCHOR_PUBLIC_KEY_ENV", "ANCHOR_SOCKET_ENV", "AnchorClient",
           "AnchorContinuityError", "AnchorError", "AnchorRefused", "AnchorStuck", "AnchorUnavailable",
           "GovernedAnchor", "GOVERNED_TERMINAL_STATUSES",
           "ZERO_DIGEST", "digest"]
