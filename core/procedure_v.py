"""D8b r3 protocol v4.2 (E6): Procedure V, the independent verification of a
committed governed terminal (v4.1 §1.3, §1.4, §2, §4 I2/I3/I9/I13/I15).

Procedure V is read-only. It takes the anchor's committed record (from a
signature- and nonce-checked read), the L6 decision ``D``, the WAL records,
the M2 attestation ``Att``, the evidence bundle and any re-verification
witnesses, and returns one result:

* ``GOVERNED_PASS``: every check below holds;
* ``NOT_GOVERNED``: a PASS without an attestation (an ungoverned PASS is never
  a governed PASS; DR-13 decides how consumers label it);
* ``TERMINAL_NON_PASS``: a consistent BLOCKED / INCONCLUSIVE terminal;
* ``BLOCKED``: anything missing, malformed, inconsistent, suspended or not
  allowed by an Owner decision. Missing trust evidence never yields PASS.

Checks: committed terminal; ``DD`` = digest(D) and status; D's core digest;
WAL chain to the committed head carrying the committed state; projection Pi
(L3 state re-derives D's step, effects, digests, caller evidence and cause);
for PASS: ``Att`` signature, keyring, every binding (CD, target, from,
execution, store, namespace, contract, permit, actor, step, effects), freshness
at the anchor's ``prepared_at``, key history (RETIRED/REVOKED/compromise), the
evidence bundle digest, and the lifecycle mode against the Owner-approved set
(DR-15 OPEN: no approved set exists, so production calls return BLOCKED).
Re-verification witnesses (``AIOS_CALLER_REVERIFICATION`` v1) are verified as
specified; the anchor op that appends them is NOT implemented (see report).
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Iterable, Mapping

from .anchor import digest
from .durable_wal import DurableTransitionLog, WAL_GENESIS
from .m2_attestation import AttestationError, _canonical, key_validity, verify_attestation

WITNESS_TYPE = "AIOS_CALLER_REVERIFICATION"
_WITNESS_DOMAIN = b"AIOS-CALLER-REVERIFICATION\x00v1\x00"
_WITNESS_FIELDS = {"type", "v", "EX", "ns", "store", "DD", "CD", "committed_counter", "committed_version",
                   "prepared_at", "original_key_id", "new_key_id", "evidence_bundle_digest", "verdict", "issued_at"}


def evidence_bundle_digest(bundle: Mapping[str, Any]) -> str:
    return hashlib.sha256(b"AIOS-EVIDENCE-BUNDLE\x00v1\x00" + _canonical(dict(bundle))).hexdigest()


def sign_witness(private_key, body: Mapping[str, Any]) -> dict:
    return {"body": dict(body), "signature": private_key.sign(_WITNESS_DOMAIN + _canonical(dict(body))).hex()}


class _Blocked(Exception):
    pass


def _check_wal(records: list, committed: Mapping[str, Any]) -> Mapping[str, Any]:
    prev = WAL_GENESIS
    for index, rec in enumerate(records, start=1):
        if not isinstance(rec, Mapping) or rec.get("sequence") != index or rec.get("prev") != prev \
                or DurableTransitionLog.record_checksum(rec) != rec.get("checksum"):
            raise _Blocked(f"WAL record {index} breaks the chain")
        if (rec.get("wal_id"), rec.get("generation")) != (committed["wal_id"], committed["generation"]):
            raise _Blocked(f"WAL record {index} has another WAL identity")
        prev = rec["checksum"]
    if len(records) != committed["wal_sequence"] or prev != committed["wal_head"]:
        raise _Blocked("WAL does not end at the committed head")
    last = records[-1]
    payload = last.get("payload")
    if last.get("transition") != "STATE_COMMITTED" or not isinstance(payload, Mapping) \
            or payload.get("namespace") != "state" or digest(payload.get("state")) != committed["digest"]:
        raise _Blocked("committed WAL record does not carry the committed state")
    return last


def _projection(state: Mapping[str, Any], decision: Mapping[str, Any], max_steps: int) -> None:
    from .orchestrator import (caller_verification_evidence, derive_execution_id, derive_operation_identity,
                               terminal_cause, terminal_evidence_digest, terminal_history_digest)
    step = state.get("step")
    if type(step) is not int or step < 0:
        raise _Blocked("Pi: L3 step is invalid")
    expected = {
        "execution_id": derive_execution_id(decision["contract_id"], decision["actor"]),
        "status": state.get("status"), "step": step, "contract_id": state.get("contract_id"),
        "permit_id": state.get("permit_id"),
        "effect_ids": [derive_operation_identity(decision["contract_id"], decision["actor"], k)["effect_id"]
                       for k in range(step)],
        "history_digest": terminal_history_digest(state), "terminal_evidence_digest": terminal_evidence_digest(state),
        "caller_verification": caller_verification_evidence(state), "terminal_cause": terminal_cause(state, max_steps)}
    for key, value in expected.items():
        if decision.get(key) != value:
            raise _Blocked(f"Pi: L3 does not project to the L6 decision ({key})")
    if state.get("execution_id") not in (None, expected["execution_id"]) or state.get("actor") not in (None, decision["actor"]):
        raise _Blocked("Pi: L3 identity differs from the L6 decision")


def _witnesses(witnesses: Iterable[Mapping[str, Any]], ring, *, body, dd, committed, record, prepared_at, ns, bundle_digest):
    accepted, rejected = 0, 0
    for w in witnesses:
        if type(w) is not dict or set(w) != {"body", "signature"} or type(w["body"]) is not dict \
                or set(w["body"]) != _WITNESS_FIELDS or w["body"]["type"] != WITNESS_TYPE or w["body"]["v"] != 1:
            raise _Blocked("re-verification witness is malformed")
        b = w["body"]
        if (b["EX"], b["ns"], b["store"], b["DD"], b["CD"], b["committed_version"], b["prepared_at"],
                b["original_key_id"], b["evidence_bundle_digest"]) != (
                body["EX"], ns, body["store"], dd, body["CD"], committed["version"], prepared_at, body["key_id"],
                bundle_digest):
            raise _Blocked("re-verification witness is bound to another decision")
        if b["new_key_id"] == b["original_key_id"] or b["verdict"] not in ("ACCEPT", "REJECT"):
            raise _Blocked("re-verification witness key or verdict is invalid")
        entry = ring.get(b["new_key_id"])
        if entry is None or key_validity(ring, b["new_key_id"], b["issued_at"]) != "VALID" \
                or entry["status"] == "REVOKED":
            raise _Blocked("re-verification witness key is not trusted")
        from .issuer_lifecycle import _strict_hex, parse_public_key
        try:
            parse_public_key(entry["pubkey"]).verify(_strict_hex(w["signature"], 64, "witness signature"),
                                                     _WITNESS_DOMAIN + _canonical(b))
        except Exception:  # noqa: BLE001
            raise _Blocked("re-verification witness signature is invalid") from None
        if b["verdict"] == "REJECT":
            rejected += 1
        else:
            accepted += 1
    if rejected:
        raise _Blocked("a re-verification witness REJECTED the decision (permanent)")
    if not accepted:
        raise _Blocked("the attestation key was compromised at prepare time and no ACCEPT witness exists")


def procedure_v(*, record: Mapping[str, Any], namespace: str, store_id: str, decision: Mapping[str, Any] | None,
                wal_records: list, attestation: Mapping[str, Any] | None, evidence_bundle: Mapping[str, Any] | None,
                keyring: Mapping[str, Any] | None, witnesses: list | None, max_steps: int, max_age: int,
                max_skew: int, accepted_lifecycle_modes: frozenset | None) -> dict:
    """Return {"result", "status", "reasons"}; never raises for bad evidence."""
    status = None
    try:
        if not isinstance(record, Mapping) or record.get("pending") is not None:
            raise _Blocked("anchor record is missing or a write is still pending")
        committed = record["committed"]
        status = committed.get("terminal_status")
        if status is None:
            raise _Blocked("the anchor holds no committed terminal")
        if decision is None:
            raise _Blocked("the L6 terminal decision is missing")
        from .effect_authority import decision_core_digest
        dd = digest(dict(decision))
        if dd != committed["terminal_decision_digest"] or decision.get("status") != status:
            raise _Blocked("the L6 decision is not the anchored decision")
        if decision.get("store_id") != store_id or decision.get("decision_core_digest") != decision_core_digest(decision):
            raise _Blocked("the L6 decision core or store binding is invalid")
        last = _check_wal(list(wal_records), committed)
        _projection(last["payload"]["state"], decision, max_steps)
        if status != "PASS":
            return {"result": "TERMINAL_NON_PASS", "status": status, "reasons": []}
        if attestation is None:
            return {"result": "NOT_GOVERNED", "status": status,
                    "reasons": ["PASS has no M2 attestation (ungoverned PASS)"]}
        if keyring is None:
            raise _Blocked("no pinned M2 keyring")
        if evidence_bundle is None:
            raise _Blocked("the evidence bundle is missing")
        bundle_digest = evidence_bundle_digest(evidence_bundle)
        prepared_at = committed.get("prepared_at")
        n_wit = len(witnesses or [])
        prev = last["prev"]
        expected = {
            "CD": decision["decision_core_digest"], "verdict": "ACCEPT", "target_status": "PASS", "ns": namespace,
            "store": store_id, "EX": decision["execution_id"], "contract_id": decision["contract_id"],
            "permit_id": decision["permit_id"], "actor": decision["actor"], "step": decision["step"],
            "effect_ids": decision["effect_ids"],
            "from": {"counter": record["counter"] - 2 - n_wit, "version": committed["version"] - 1,
                     "wal_head": None if prev == WAL_GENESIS else prev, "wal_sequence": committed["wal_sequence"] - 1},
            "target": {"version": committed["version"], "digest": committed["digest"],
                       "wal_head": committed["wal_head"], "wal_sequence": committed["wal_sequence"]},
            "evidence_bundle_digest": bundle_digest}
        try:
            body = verify_attestation(attestation, keyring, expected=expected, now=prepared_at or 0, max_age=max_age,
                                      max_skew=max_skew, prepared_at=prepared_at, allow_suspended=True)
        except AttestationError as exc:
            raise _Blocked(f"attestation: {exc}") from None
        if body["evidence_digest"] != decision["caller_verification"]["evidence_digest"]:
            raise _Blocked("attestation evidence digest differs from the L6 caller evidence")
        if accepted_lifecycle_modes is None or body["lifecycle_mode"] not in accepted_lifecycle_modes:
            raise _Blocked("lifecycle mode is not Owner-approved (DR-15 OPEN)")
        if body["_key_validity"] == "SUSPENDED":
            _witnesses(witnesses or [], keyring, body=body, dd=dd, committed=committed, record=record,
                       prepared_at=prepared_at, ns=namespace, bundle_digest=bundle_digest)
        return {"result": "GOVERNED_PASS", "status": status, "reasons": []}
    except _Blocked as exc:
        return {"result": "BLOCKED", "status": status, "reasons": [str(exc)]}
    except (KeyError, TypeError, ValueError) as exc:
        return {"result": "BLOCKED", "status": status, "reasons": [f"malformed input: {type(exc).__name__}: {exc}"]}


__all__ = ["WITNESS_TYPE", "evidence_bundle_digest", "procedure_v", "sign_witness"]
