"""D8b r3 protocol v4.2 / v4.1 §1.3-§1.4: M2 caller-verifier attestation (OD-1 DECIDED: M2).

``Att`` is an Ed25519 signature by the M2 verifier principal V over the body
of v4.1 §1.4: decision core digest ``CD``, verdict, target status, namespace,
store, execution, contract, permit, actor, step, effect ids, evidence digests,
the transition ``from (c, v, h, s)`` / ``target (v+1, d', h', s+1)``, key id
and ``issued_at``.

This module is the library: body construction, signing (for the verifier and
for tests), strict parsing, keyring rules and verification with explicit time
semantics (B). It does not decide who runs V, where its key lives or what the
time parameters are: those are deployment and Owner items (Host, Reviewer OPEN;
``T_life``/``delta`` UNKNOWN), so every time bound is a required argument with
no default.

Fail closed: any malformed field, unknown/foreign/revoked key, binding
mismatch, stale or future ``issued_at``, or a PASS target without ACCEPT
raises ``AttestationError``. UNKNOWN never verifies.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

from .issuer_lifecycle import IssuerLifecycleError, _strict_hex, key_id_of, parse_public_key

ATT_TYPE = "AIOS_M2_ATTESTATION"
ATT_VERSION = 1
_DOMAIN = b"AIOS-M2-ATTESTATION\x00v1\x00"
VERDICTS = ("ACCEPT", "REJECT")
KEY_STATUSES = ("ACTIVE", "RETIRED", "REVOKED")
BINDING_FIELDS = ("CD", "verdict", "target_status", "ns", "store", "EX", "contract_id", "permit_id", "actor", "step",
                  "effect_ids")
EVIDENCE_FIELDS = ("receipt_digests", "predicates", "lifecycle_mode", "lifecycle_evidence_digest",
                   "issuer_attestation_digest", "evidence_digest", "evidence_bundle_digest")
TRANSITION_FIELDS = ("from", "target")
BODY_FIELDS = ("type", "v") + BINDING_FIELDS + EVIDENCE_FIELDS + TRANSITION_FIELDS + ("key_id", "issued_at")
_POINT_FROM = ("counter", "version", "wal_head", "wal_sequence")
_POINT_TARGET = ("version", "digest", "wal_head", "wal_sequence")


class AttestationError(RuntimeError):
    """The attestation is malformed, unauthenticated, unbound, stale or not acceptable."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def _int(value: Any) -> bool:
    return type(value) is int and value >= 0


def _hex64(value: Any) -> bool:
    return type(value) is str and len(value) == 64 and set(value) <= set("0123456789abcdef")


def attestation_digest(att: Mapping[str, Any]) -> str:
    return hashlib.sha256(_DOMAIN + _canonical(dict(att))).hexdigest()


def _check_body(body: Mapping[str, Any]) -> None:
    if not isinstance(body, Mapping) or set(body) != set(BODY_FIELDS):
        raise AttestationError("attestation body fields are invalid")
    if body["type"] != ATT_TYPE or type(body["v"]) is not int or body["v"] != ATT_VERSION:
        raise AttestationError("attestation type or version is unsupported")
    if body["verdict"] not in VERDICTS or body["target_status"] not in ("PASS", "BLOCKED", "INCONCLUSIVE"):
        raise AttestationError("attestation verdict or target status is invalid")
    if body["target_status"] == "PASS" and body["verdict"] != "ACCEPT":
        raise AttestationError("a PASS target requires an ACCEPT verdict")
    for name in ("CD", "evidence_digest", "evidence_bundle_digest", "lifecycle_evidence_digest",
                 "issuer_attestation_digest"):
        if not _hex64(body[name]):
            raise AttestationError(f"attestation {name} is malformed")
    for name in ("ns", "store", "EX", "contract_id", "permit_id", "actor", "lifecycle_mode", "key_id"):
        if type(body[name]) is not str or not body[name]:
            raise AttestationError(f"attestation {name} is malformed")
    if not _int(body["step"]) or not _int(body["issued_at"]):
        raise AttestationError("attestation step or issued_at is not a strict integer")
    if type(body["effect_ids"]) is not list or len(body["effect_ids"]) != body["step"] \
            or not all(type(e) is str for e in body["effect_ids"]):
        raise AttestationError("attestation effect ids are invalid")
    if type(body["receipt_digests"]) is not list or not all(_hex64(d) for d in body["receipt_digests"]):
        raise AttestationError("attestation receipt digests are invalid")
    if type(body["predicates"]) is not dict or not all(type(v) is bool for v in body["predicates"].values()):
        raise AttestationError("attestation predicates are invalid")
    if body["verdict"] == "ACCEPT" and not all(body["predicates"].values()):
        raise AttestationError("an ACCEPT verdict with a failed predicate is contradictory")
    frm, tgt = body["from"], body["target"]
    if type(frm) is not dict or set(frm) != set(_POINT_FROM) or type(tgt) is not dict or set(tgt) != set(_POINT_TARGET):
        raise AttestationError("attestation transition points are invalid")
    if not all(_int(frm[k]) for k in ("counter", "version", "wal_sequence")) \
            or not all(_int(tgt[k]) for k in ("version", "wal_sequence")):
        raise AttestationError("attestation transition integers are invalid")
    if not (frm["wal_head"] is None or _hex64(frm["wal_head"])) or not _hex64(tgt["wal_head"]) \
            or not _hex64(tgt["digest"]):
        raise AttestationError("attestation transition digests are invalid")
    if tgt["version"] != frm["version"] + 1 or tgt["wal_sequence"] != frm["wal_sequence"] + 1:
        raise AttestationError("attestation target is not the successor of its source point")


def sign_attestation(private_key, body: Mapping[str, Any]) -> dict:
    """Used by the M2 verifier principal (and tests). The body is validated first."""
    _check_body(body)
    return {"body": dict(body), "signature": private_key.sign(_DOMAIN + _canonical(dict(body))).hex()}


def parse_keyring(entries: Any) -> dict:
    """Pinned keyring (v4.1 §1.3): {key_id, pubkey, status, activated_at,
    retired_at, revoked_at, compromised_since}, provisioned out of band."""
    if type(entries) is not list or not entries:
        raise AttestationError("keyring must be a non-empty list")
    ring = {}
    fields = {"key_id", "pubkey", "status", "activated_at", "retired_at", "revoked_at", "compromised_since"}
    for e in entries:
        if type(e) is not dict or set(e) != fields or e["status"] not in KEY_STATUSES:
            raise AttestationError("keyring entry is malformed")
        try:
            parse_public_key(e["pubkey"], "keyring key")
            if e["key_id"] != key_id_of(e["pubkey"]):
                raise AttestationError("keyring key id does not match its key")
        except IssuerLifecycleError as exc:
            raise AttestationError(str(exc)) from None
        if not _int(e["activated_at"]) or any(not (e[k] is None or _int(e[k]))
                                              for k in ("retired_at", "revoked_at", "compromised_since")):
            raise AttestationError("keyring entry times are invalid")
        if (e["status"] == "RETIRED") != (e["retired_at"] is not None) \
                or (e["status"] == "REVOKED") != (e["revoked_at"] is not None) \
                or (e["compromised_since"] is not None and e["status"] != "REVOKED"):
            raise AttestationError("keyring entry status and times disagree")
        if e["key_id"] in ring:
            raise AttestationError("keyring lists a key twice")
        ring[e["key_id"]] = dict(e)
    return ring


def key_validity(ring: Mapping[str, Any], key_id: str, prepared_at: int) -> str:
    """v4.1 §1.3 PV key-history table, evaluated at the anchor's prepared_at:
    VALID, SUSPENDED (revoked, made at/after compromise: needs a witness) or
    INVALID (unknown key, outside its window)."""
    e = ring.get(key_id)
    if e is None or not _int(prepared_at) or prepared_at < e["activated_at"]:
        return "INVALID"
    if e["status"] == "ACTIVE":
        return "VALID"
    if e["status"] == "RETIRED":
        return "VALID" if prepared_at < e["retired_at"] else "INVALID"
    since = e["compromised_since"] if e["compromised_since"] is not None else e["activated_at"]
    return "VALID" if prepared_at < since else "SUSPENDED"


def verify_attestation(att: Mapping[str, Any], ring: Mapping[str, Any], *, expected: Mapping[str, Any],
                       now: int, max_age: int, max_skew: int, prepared_at: int | None = None,
                       allow_suspended: bool = False) -> dict:
    """Verify ``att`` against the pinned ``ring`` and the expected bindings.

    ``expected`` must give every binding field, ``from``, ``target`` and
    ``evidence_bundle_digest``. Time (B): at prepare, ``issued_at`` must be no
    older than ``max_age`` and no more than ``max_skew`` ahead of ``now``;
    later checks (confirm, Procedure V) pass the anchor's ``prepared_at`` and
    the key is judged at that time, never at ``issued_at``.
    Returns the verified body; raises AttestationError otherwise."""
    if not _int(now) or not _int(max_age) or not _int(max_skew):
        raise AttestationError("time parameters must be strict non-negative integers")
    if type(att) is not dict or set(att) != {"body", "signature"}:
        raise AttestationError("attestation fields are invalid")
    body = att["body"]
    _check_body(body)
    e = ring.get(body["key_id"])
    if e is None:
        raise AttestationError("attestation key is not in the pinned keyring")
    try:
        sig = _strict_hex(att["signature"], 64, "attestation signature")
        parse_public_key(e["pubkey"]).verify(sig, _DOMAIN + _canonical(dict(body)))
    except IssuerLifecycleError as exc:
        raise AttestationError(str(exc)) from None
    except Exception:  # noqa: BLE001 - InvalidSignature
        raise AttestationError("attestation signature is invalid") from None
    for name in BINDING_FIELDS + TRANSITION_FIELDS + ("evidence_bundle_digest",):
        if name not in expected:
            raise AttestationError(f"expected binding {name} was not supplied")
        if body[name] != expected[name]:
            raise AttestationError(f"attestation {name} does not match (replayed or foreign attestation)")
    if prepared_at is None:  # at prepare: freshness against the verifier-relayed clock
        if body["issued_at"] > now + max_skew:
            raise AttestationError("attestation issued_at is in the future beyond the allowed skew")
        if now - body["issued_at"] > max_age:
            raise AttestationError("attestation is older than the maximum attestation age")
        when = now
    else:
        if not _int(prepared_at):
            raise AttestationError("prepared_at is not a strict integer")
        if body["issued_at"] > prepared_at + max_skew or prepared_at - body["issued_at"] > max_age:
            raise AttestationError("attestation was not fresh when the anchor prepared the transition")
        when = prepared_at
    validity = key_validity(ring, body["key_id"], when)
    if validity == "SUSPENDED" and allow_suspended:
        return {**dict(body), "_key_validity": "SUSPENDED"}  # Procedure V then requires witnesses
    if validity != "VALID":
        raise AttestationError(f"attestation key is {validity} at the evaluated time")
    return {**dict(body), "_key_validity": "VALID"}


__all__ = ["ATT_TYPE", "AttestationError", "BODY_FIELDS", "VERDICTS", "attestation_digest", "key_validity",
           "parse_keyring", "sign_attestation", "verify_attestation"]
