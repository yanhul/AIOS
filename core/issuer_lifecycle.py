"""D8b r3 protocol v4.2 (C, E5): issuer key lifecycle with rollback protection.

The lifecycle log is an append-only, hash-chained list of Ed25519-signed
entries (ENROLL, RETIRE, REVOKE) written by the lifecycle authority key. A log
alone cannot show that it was not rolled back (a restored backup is a valid,
shorter chain) or forked (a rewritten chain of the same length). So every
verification also reads a **monotonic head commitment** - the entry count and
the head digest - from a source the runtime cannot roll back (for example a
TPM NV counter plus digest). The commitment is a witness, not an authority
store: it holds two values and decides nothing.

Rules (fail closed):

* the whole chain is verified from genesis on every read: sequence, prev
  digest, signature, field types, monotonic validity times;
* the log must end exactly at the committed (count, head): shorter is a
  rollback / restored backup, longer is an uncommitted append, same length with
  another head is a fork;
* no commitment source (TPM unavailable, not provisioned) means the capability
  is BLOCKED and every verification raises ``IssuerLifecycleUnavailable``;
  UNKNOWN is never reported as valid;
* RETIRED keys keep verifying signatures made before ``retired_at``
  (re-verification of old evidence); REVOKED keys (compromise) verify nothing
  made at or after ``compromised_at``, and evidence older than that is only
  re-verifiable if it carries a time witnessed independently of the key.

``FileHeadCommitment`` is TEST-ONLY (it is under the runtime UID and can be
rolled back with the log); it refuses to construct without
``AIOS_ISSUER_LIFECYCLE_TEST_ONLY=1``. No production commitment is provided.
"""
from __future__ import annotations

import hashlib
import json
import os
from typing import Any, Iterable, Mapping, Protocol

GENESIS = "0" * 64
_DOMAIN = b"AIOS-ISSUER-LIFECYCLE\x00v1\x00"
_HEAD_DOMAIN = b"AIOS-ISSUER-LIFECYCLE-HEAD\x00v1\x00"
EVENTS = ("ENROLL", "RETIRE", "REVOKE")
_ENTRY_FIELDS = {"seq", "prev", "event", "key_id", "public_key", "valid_from", "valid_until", "at", "signature"}
TEST_ONLY_ENV = "AIOS_ISSUER_LIFECYCLE_TEST_ONLY"


class IssuerLifecycleError(RuntimeError):
    """The lifecycle log is malformed, unsigned, rolled back, forked or uncommitted."""


class IssuerLifecycleUnavailable(IssuerLifecycleError):
    """No monotonic head commitment can be read: capability BLOCKED."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def _body(entry: Mapping[str, Any]) -> dict:
    return {k: entry[k] for k in sorted(_ENTRY_FIELDS) if k != "signature"}


def entry_digest(entry: Mapping[str, Any]) -> str:
    return hashlib.sha256(_DOMAIN + _canonical(dict(entry))).hexdigest()


def head_digest(count: int, head: str) -> str:
    return hashlib.sha256(_HEAD_DOMAIN + _canonical({"count": count, "head": head})).hexdigest()


class HeadCommitment(Protocol):
    def read(self) -> tuple[int, str]:
        """(count, head) or raise IssuerLifecycleUnavailable."""

    def advance(self, old: tuple[int, str], new: tuple[int, str]) -> None:
        """Compare-and-set to ``new`` (count strictly greater); never backwards."""


class UnavailableHeadCommitment:
    """No TPM / no provisioned commitment: the capability is BLOCKED."""

    def __init__(self, reason: str = "no monotonic head commitment source (TPM unavailable)"):
        self.reason = reason

    def read(self) -> tuple[int, str]:
        raise IssuerLifecycleUnavailable(self.reason)

    def advance(self, old, new) -> None:
        raise IssuerLifecycleUnavailable(self.reason)


class FileHeadCommitment:
    """TEST-ONLY commitment in a file (no rollback protection in reality)."""

    def __init__(self, path: str):
        if os.environ.get(TEST_ONLY_ENV) != "1":
            raise IssuerLifecycleUnavailable(f"FileHeadCommitment is test-only; set {TEST_ONLY_ENV}=1")
        self.path = path

    def read(self) -> tuple[int, str]:
        try:
            with open(self.path, "rb") as fh:
                data = json.loads(fh.read())
        except FileNotFoundError:
            return 0, GENESIS
        except (OSError, ValueError) as exc:
            raise IssuerLifecycleUnavailable(f"head commitment unreadable: {exc}") from None
        if not isinstance(data, dict) or set(data) != {"count", "head", "digest"} or type(data["count"]) is not int \
                or not isinstance(data["head"], str) or data["digest"] != head_digest(data["count"], data["head"]):
            raise IssuerLifecycleUnavailable("head commitment is malformed")
        return data["count"], data["head"]

    def advance(self, old: tuple[int, str], new: tuple[int, str]) -> None:
        if self.read() != tuple(old):
            raise IssuerLifecycleError("head commitment changed concurrently")
        if new[0] <= old[0]:
            raise IssuerLifecycleError("head commitment can only move forward")
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(_canonical({"count": new[0], "head": new[1], "digest": head_digest(*new)}))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)


def _public(hex_key: str):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        return Ed25519PublicKey.from_public_bytes(bytes.fromhex(hex_key))
    except (ValueError, TypeError) as exc:
        raise IssuerLifecycleError(f"public key is malformed: {exc}") from None


def key_id_of(public_key_hex: str) -> str:
    return "ed25519:" + hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()[:32]


def make_entry(authority_private_key, entries: list, *, event: str, public_key: str, valid_from: int,
               valid_until: int | None, at: int) -> dict:
    prev = entry_digest(entries[-1]) if entries else GENESIS
    body = {"seq": len(entries) + 1, "prev": prev, "event": event, "key_id": key_id_of(public_key),
            "public_key": public_key, "valid_from": valid_from, "valid_until": valid_until, "at": at}
    return {**body, "signature": authority_private_key.sign(_DOMAIN + _canonical(body)).hex()}


def _int(value: Any) -> bool:
    return type(value) is int and value >= 0


def verify_log(entries: Iterable[Mapping[str, Any]], authority_public_key: str,
               commitment: HeadCommitment) -> dict:
    """Verify the full chain and that it ends exactly at the committed head.
    Returns {key_id: state} for every key."""
    count, committed_head = commitment.read()  # raises IssuerLifecycleUnavailable (BLOCKED)
    authority = _public(authority_public_key)
    entries = list(entries)
    prev, keys, last_at = GENESIS, {}, -1
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, Mapping) or set(entry) != _ENTRY_FIELDS:
            raise IssuerLifecycleError(f"entry {index} fields are invalid")
        if entry["seq"] != index or entry["prev"] != prev:
            raise IssuerLifecycleError(f"entry {index} breaks the chain (reordered, dropped or spliced)")
        if entry["event"] not in EVENTS or not _int(entry["valid_from"]) or not _int(entry["at"]) \
                or not (entry["valid_until"] is None or _int(entry["valid_until"])):
            raise IssuerLifecycleError(f"entry {index} values are invalid")
        if entry["at"] < last_at:
            raise IssuerLifecycleError(f"entry {index} goes back in time")
        try:
            if entry["key_id"] != key_id_of(entry["public_key"]):
                raise IssuerLifecycleError(f"entry {index} key id does not match its key")
            authority.verify(bytes.fromhex(entry["signature"]), _DOMAIN + _canonical(_body(entry)))
        except IssuerLifecycleError:
            raise
        except Exception:  # noqa: BLE001 - InvalidSignature or malformed hex
            raise IssuerLifecycleError(f"entry {index} signature is invalid") from None
        kid, state = entry["key_id"], keys.get(entry["key_id"])
        if entry["event"] == "ENROLL":
            if state is not None:
                raise IssuerLifecycleError(f"entry {index} enrolls a known key again")
            if entry["valid_until"] is not None and entry["valid_until"] <= entry["valid_from"]:
                raise IssuerLifecycleError(f"entry {index} validity window is empty")
            keys[kid] = {"status": "ACTIVE", "public_key": entry["public_key"], "valid_from": entry["valid_from"],
                         "valid_until": entry["valid_until"], "retired_at": None, "compromised_at": None}
        elif state is None:
            raise IssuerLifecycleError(f"entry {index} changes an unknown key")
        elif state["status"] == "REVOKED":
            raise IssuerLifecycleError(f"entry {index} changes a revoked key")
        elif entry["event"] == "RETIRE":
            if state["status"] != "ACTIVE":
                raise IssuerLifecycleError(f"entry {index} retires a key that is not active")
            state.update(status="RETIRED", retired_at=entry["at"])
        else:  # REVOKE: compromise time is valid_from of the revoke entry
            state.update(status="REVOKED", compromised_at=entry["valid_from"])
        prev, last_at = entry_digest(entry), entry["at"]
    if len(entries) < count:
        raise IssuerLifecycleError("lifecycle log is shorter than the committed head (rollback or restored backup)")
    if len(entries) > count:
        raise IssuerLifecycleError("lifecycle log has entries the head commitment never recorded")
    if prev != committed_head:
        raise IssuerLifecycleError("lifecycle log head differs from the committed head (forked or rewritten log)")
    return keys


def append(entries: list, entry: Mapping[str, Any], authority_public_key: str, commitment: HeadCommitment) -> list:
    """Append one entry: verify the current log, check the new one, advance the commitment."""
    verify_log(entries, authority_public_key, commitment)
    new = list(entries) + [dict(entry)]
    old_head = (len(entries), entry_digest(entries[-1]) if entries else GENESIS)
    new_head = (len(new), entry_digest(new[-1]))

    class _Staged:  # verify the candidate against the head it will commit
        def read(self):
            return new_head

        def advance(self, *a):  # pragma: no cover
            raise IssuerLifecycleError("staged")

    verify_log(new, authority_public_key, _Staged())
    commitment.advance(old_head, new_head)
    return new


def key_status(keys: Mapping[str, Any], key_id: str, signed_at: int) -> str:
    """ACTIVE / RETIRED / REVOKED / INVALID / UNKNOWN for a signature made at ``signed_at``.
    Only ACTIVE (inside the validity window) and RETIRED-before-retirement mean
    the signature may be (re-)verified; anything else must not count as PASS."""
    state = keys.get(key_id)
    if state is None or not _int(signed_at):
        return "UNKNOWN"
    if signed_at < state["valid_from"] or (state["valid_until"] is not None and signed_at >= state["valid_until"]):
        return "UNKNOWN"
    if state["status"] == "REVOKED":
        return "REVOKED" if signed_at >= state["compromised_at"] else "UNKNOWN"  # needs an independent time witness
    if state["status"] == "RETIRED" and signed_at >= state["retired_at"]:
        return "INVALID"  # made after retirement
    return state["status"]


def capability(commitment: HeadCommitment) -> str:
    """AVAILABLE only when a commitment can be read; otherwise BLOCKED."""
    try:
        commitment.read()
    except IssuerLifecycleUnavailable:
        return "BLOCKED"
    return "AVAILABLE"


__all__ = ["EVENTS", "FileHeadCommitment", "GENESIS", "HeadCommitment", "IssuerLifecycleError",
           "IssuerLifecycleUnavailable", "TEST_ONLY_ENV", "UnavailableHeadCommitment", "append", "capability",
           "entry_digest", "head_digest", "key_id_of", "key_status", "make_entry", "verify_log"]
