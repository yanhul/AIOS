"""Authoritative external-effect transitions for M6.

This module is the single write boundary for provider-facing effects. An
external effect cannot be created, dispatched, retried, or observed unless the
immutable contract and permit authorize the requested effect. Identity fields
are immutable after creation; attempt IDs are deterministic and tied to the
effect/attempt number. Terminal OBSERVED_* states are reachable only through
``observe()``, which mints the AIOS evidence envelope itself (SHA-256 content
binding of the exact raw observation to the current attempt; this is integrity
binding, not issuer authenticity).

UNKNOWN is deliberately non-terminal. It can only re-enter DISPATCHED through
the explicit retry path, subject to the contract attempt budget and a retry
authorization signed by a deployment-registered issuer (see RetryIssuerKeyring).
"""

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import time
from collections.abc import Mapping

from .authority import authorize, load_contract, load_permit
from .contract import verify_permit
from .evidence import EvidenceRecord, verify_evidence
from .mutation import TransitionError, canonical_json
from .gateway_retry_permit import GatewayRetryPermitVerifier
from .authority_store import commit_authority_batch as commit_batch, recover_authority_store as recover_pending
from .authority_store import STORE_ID_RE, StoreIdentityError, load_store_identity
from . import provider_ed25519 as _ed

STATES = ("PLANNED", "DISPATCHED", "UNKNOWN", "OBSERVED_SUCCESS", "OBSERVED_FAILURE")
_ALLOWED = {
    "PLANNED": {"DISPATCHED"},
    "DISPATCHED": {"UNKNOWN", "OBSERVED_SUCCESS", "OBSERVED_FAILURE"},
    "UNKNOWN": {"OBSERVED_SUCCESS", "OBSERVED_FAILURE"},
    "OBSERVED_SUCCESS": set(),
    "OBSERVED_FAILURE": set(),
}
_OBSERVED = frozenset({"OBSERVED_SUCCESS", "OBSERVED_FAILURE"})


def _id(contract_id, logical_operation_id, actor):
    value = {"contract_id": contract_id, "logical_operation_id": logical_operation_id, "actor": actor}
    return "EF-" + hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _path(aios_dir, effect_id):
    return os.path.join(aios_dir, "effects", effect_id + ".json")


def _load(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _validate_strings(*pairs):
    for name, value in pairs:
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")


def _authorized_contract(aios_dir, contract_id, permit_id, actor, effect_type):
    _validate_strings(("contract_id", contract_id), ("permit_id", permit_id),
                      ("actor", actor), ("effect_type", effect_type))
    authorize(aios_dir, contract_id, permit_id)
    contract = load_contract(aios_dir, contract_id)
    permit = load_permit(aios_dir, permit_id)
    verify_permit(contract, permit)
    if actor != contract["actor"]:
        raise TransitionError("effect actor does not match contract actor")
    if effect_type not in contract["allowed_effects"]:
        raise TransitionError(f"effect type is not authorized by contract: {effect_type}")
    return contract, permit


def _validate_persisted_effect(aios_dir, effect):
    required = ("effect_id", "contract_id", "permit_id", "actor", "effect_type",
                "policy_digest", "max_attempts", "state", "attempt")
    if any(key not in effect for key in required):
        raise TransitionError("persisted effect schema is incomplete")
    _require_store_binding(aios_dir, effect)
    contract, permit = _authorized_contract(
        aios_dir, effect["contract_id"], effect["permit_id"],
        effect["actor"], effect["effect_type"])
    if effect["policy_digest"] != contract["policy_digest"]:
        raise TransitionError("effect policy digest differs from authorized contract")
    if effect["max_attempts"] != contract["max_attempts"]:
        raise TransitionError("effect attempt budget differs from authorized contract")
    # Gateway metadata is an indivisible, persisted attempt binding. Legacy
    # non-Gateway effects remain valid, but a partial Gateway binding fails closed.
    gateway_fields = ("gateway_attempt_id", "attempt_fence", "target_sha", "evidence_ref",
                      "lineage_ref", "idempotency_key")
    present = [key for key in gateway_fields if key in effect]
    if present and len(present) != len(gateway_fields):
        raise TransitionError("persisted Gateway attempt binding is incomplete")
    if present:
        _validate_strings(*((key, effect[key]) for key in gateway_fields if key != "attempt_fence"))
        fence = effect["attempt_fence"]
        if not isinstance(fence, int) or isinstance(fence, bool) or fence < 1:
            raise TransitionError("persisted Gateway attempt fence is invalid")
    operation_binding = effect.get("try_operation_binding")
    if operation_binding is not None:
        required_binding = {"request_id", "request_digest", "repository", "sha", "attempt"}
        if not isinstance(operation_binding, dict) or set(operation_binding) != required_binding:
            raise TransitionError("persisted TRY operation binding is malformed")
        if (effect.get("provider") != "try.repair"
                or operation_binding.get("request_id") != effect.get("attempt_id")
                or operation_binding.get("sha") != effect.get("target_sha")
                or operation_binding.get("attempt") != effect.get("attempt")
                or not isinstance(operation_binding.get("request_digest"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", operation_binding["request_digest"])
                or not isinstance(operation_binding.get("repository"), str)
                or not operation_binding["repository"].strip()):
            raise TransitionError("persisted TRY operation binding does not match current attempt")
    if not isinstance(effect["attempt"], int) or isinstance(effect["attempt"], bool) or effect["attempt"] < 0:
        raise TransitionError("persisted effect attempt is invalid")
    if effect.get("state") in _OBSERVED:
        observed = effect.get("provider_observation")
        if not isinstance(observed, dict):
            raise TransitionError("persisted observed effect has no provider receipt")
        raw = observed.get("observation")
        auth = observed.get("provider_authentication")
        if (observed.get("effect_id") != effect.get("effect_id")
                or observed.get("attempt_id") != effect.get("attempt_id")
                or observed.get("provider") != effect.get("provider")
                or not isinstance(raw, dict) or not isinstance(auth, dict)):
            raise TransitionError("persisted observed effect receipt binding is incomplete")
        verifier_input = {
            "provider": observed["provider"],
            "provider_operation_id": observed.get("provider_operation_id"),
            "observation": raw,
            "authentication": auth,
        }
        # N-1: expiry limits when a receipt may be ACCEPTED, not how long accepted
        # evidence stays valid. When L6 recorded the acceptance time (observe(),
        # same atomic batch as the consumption ledger), the signed validity window
        # is re-checked at that time, never at the wall-clock time of recovery.
        # Without it (legacy record, or the proof was stripped) the wall clock
        # applies, so removing the proof can never extend validity.
        accepted_at = None
        if "accepted_at" in observed:
            accepted_at = observed["accepted_at"]
            if not _is_finite_number(accepted_at):
                raise TransitionError("persisted receipt acceptance time is invalid")
            if accepted_at > _now(None) + _CLOCK_SKEW_SECONDS:
                raise TransitionError("persisted receipt acceptance time is in the future")
        _verify_provider_receipt(effect, effect["state"], verifier_input, None, accepted_at)
        ledger_rel = _receipt_consumption_rel(auth.get("receipt_id"))
        ledger = _load_json_dict(aios_dir, ledger_rel, "provider receipt consumption record")
        if canonical_json(ledger) != canonical_json(
                _receipt_consumption_record(effect, effect["state"], verifier_input, auth, accepted_at)):
            raise TransitionError("persisted observed effect receipt consumption record mismatch")
        expected_evidence = mint_observation_evidence(
            effect["effect_id"], effect["attempt_id"], effect["provider"],
            observed["provider_operation_id"], raw,
        )
        if canonical_json(observed.get("evidence")) != canonical_json(expected_evidence):
            raise TransitionError("persisted observed effect evidence is not AIOS-minted")
    return contract, permit



def validate_persisted_effect(aios_dir, effect):
    """Public L6 validation boundary for persisted external-effect records.

    Callers receive the same fail-closed contract/permit/evidence validation
    without importing a private authority implementation detail.
    """
    return _validate_persisted_effect(aios_dir, effect)

def read_validated_effect(aios_dir, effect_id):
    """Public read-only L6 boundary (WS-A, D8a): the persisted effect record
    for ``effect_id`` after journal recovery and full fail-closed validation
    (schema, store binding, contract/permit, evidence), or None if absent."""
    _validate_strings(("effect_id", effect_id))
    if not re.fullmatch(r"EF-[0-9a-f]{64}", effect_id):
        raise TransitionError("effect_id is malformed")
    recover_pending(aios_dir)
    path = _path(aios_dir, effect_id)
    if not os.path.lexists(path):
        return None
    try:
        record = _load(path)
    except (OSError, ValueError) as exc:
        raise TransitionError(f"persisted effect is unreadable: {exc}") from exc
    if not isinstance(record, dict) or record.get("effect_id") != effect_id:
        raise TransitionError("persisted effect record is malformed")
    _validate_persisted_effect(aios_dir, record)
    return record


# --- D8b-A: governed terminal decisions are L6 records ----------------------
#
# The terminal outcome of a governed execution (PASS / BLOCKED / INCONCLUSIVE)
# is recorded once, in the L5 authority store, through this L6 API, BEFORE the
# L3 state that claims it is persisted. A PASS decision is accepted only if L6
# itself finds, for every step k < step, a validated store-bound effect of this
# execution (logical_operation_id "<execution_id>:step:<k>") in
# OBSERVED_SUCCESS, and no effect at k == step. A decision is immutable: once
# INCONCLUSIVE or BLOCKED is recorded, no PASS can be recorded for the same
# execution, so editing L3 alone can no longer turn a vetoed run into PASS.
# L3 binds to the decision through history and terminal-evidence digests that
# the governed reader recomputes on every resume.
#
# Limit (stated): records live in the same L5 tree as every other authority
# record; a writer with the store's UID can edit those files too (design
# challenge C-2, writer-side authenticity BLOCKED, see D8b-B).

TERMINAL_DECISION_DIR = "terminal_decisions"
TERMINAL_DECISION_TYPE = "GOVERNED_TERMINAL_DECISION"
_TERMINAL_STATUSES = frozenset({"PASS", "BLOCKED", "INCONCLUSIVE"})
_EXECUTION_ID = re.compile(r"EX-[0-9a-f]{64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_TERMINAL_FIELDS = ("record_type", "store_id", "execution_id", "contract_id", "permit_id", "actor", "status",
                    "step", "effect_ids", "history_digest", "terminal_evidence_digest", "caller_verification",
                    "terminal_cause", "decision_core_digest", "decided_at")
# D8b v4.2 (E1): why the execution ended is part of the immutable L6 decision.
# PASS has exactly one cause; a non-PASS decision can never claim it.
TERMINAL_CAUSES = frozenset({"VERIFIED_PASS", "VERIFIER_REJECTED", "EXECUTION_FAILURE", "BUDGET_EXHAUSTED",
                             "AUTHORITY_BLOCK", "POLICY_TERMINAL"})
_DECISION_CORE_DOMAIN = b"AIOS-DECISION-CORE\x00v1\x00"


def decision_core_digest(record):
    """Digest of the decision core: every field except decided_at and the
    digest itself (an attestation, when M2 exists, signs this value)."""
    core = {k: record[k] for k in _TERMINAL_FIELDS if k not in ("decided_at", "decision_core_digest")}
    return hashlib.sha256(_DECISION_CORE_DOMAIN + canonical_json(core).encode("utf-8")).hexdigest()


def _validate_terminal_cause(value, status):
    if (not isinstance(value, dict) or set(value) != {"kind", "detail_digest"}
            or not isinstance(value["kind"], str) or value["kind"] not in TERMINAL_CAUSES
            or not isinstance(value["detail_digest"], str) or not _HEX64.fullmatch(value["detail_digest"])):
        raise TransitionError("terminal cause is malformed")
    if (status == "PASS") != (value["kind"] == "VERIFIED_PASS"):
        raise TransitionError("terminal cause does not match the terminal status")
    return dict(value)


class TerminalDecisionConflict(TransitionError):
    """A different terminal decision is already recorded for this execution."""


def _terminal_rel(execution_id):
    if not isinstance(execution_id, str) or not _EXECUTION_ID.fullmatch(execution_id):
        raise TransitionError("execution_id is malformed")
    return os.path.join(TERMINAL_DECISION_DIR, execution_id + ".json")


_EFFECT_ID = re.compile(r"EF-[0-9a-f]{64}")


def _reject_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key {key!r}")
        out[key] = value
    return out


def _reject_constant(name):
    raise ValueError(f"non-finite JSON number {name}")


def _load_strict(path):
    """Load JSON refusing symlinks, duplicate keys and NaN/Infinity."""
    if os.path.islink(path):
        raise ValueError("record must not be a symlink")
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)


def _is_int(value):
    return type(value) is int


def _validate_terminal_record(record, execution_id):
    """D8b-A: exact schema, types, identities and derived evidence references."""
    if not isinstance(record, dict) or set(record) != set(_TERMINAL_FIELDS):
        raise TransitionError("terminal decision record is malformed: fields")
    if record["record_type"] != TERMINAL_DECISION_TYPE or record["execution_id"] != execution_id:
        raise TransitionError("terminal decision record is malformed: type or execution")
    if not isinstance(record["store_id"], str) or not STORE_ID_RE.fullmatch(record["store_id"]):
        raise TransitionError("terminal decision record is malformed: store_id")
    for key in ("contract_id", "permit_id", "actor"):
        if not isinstance(record[key], str) or not record[key].strip():
            raise TransitionError(f"terminal decision record is malformed: {key}")
    if not isinstance(record["status"], str) or record["status"] not in _TERMINAL_STATUSES:
        raise TransitionError("terminal decision record is malformed: status")
    step = record["step"]
    if not _is_int(step) or step < 0:
        raise TransitionError("terminal decision record is malformed: step")
    effect_ids = record["effect_ids"]
    if (not isinstance(effect_ids, list) or len(effect_ids) != step
            or not all(isinstance(e, str) and _EFFECT_ID.fullmatch(e) for e in effect_ids)):
        raise TransitionError("terminal decision record is malformed: effect_ids")
    expected = [_id(record["contract_id"], f"{execution_id}:step:{k}", record["actor"]) for k in range(step)]
    if effect_ids != expected:
        raise TransitionError("terminal decision record names effects of another execution")
    for key in ("history_digest", "terminal_evidence_digest"):
        if not isinstance(record[key], str) or not _HEX64.fullmatch(record[key]):
            raise TransitionError(f"terminal decision record is malformed: {key}")
    if type(record["decided_at"]) is not float or not _is_finite_number(record["decided_at"]):
        raise TransitionError("terminal decision record is malformed: decided_at")
    _validate_caller_verification(record["caller_verification"], record["status"])
    try:
        _validate_terminal_cause(record["terminal_cause"], record["status"])
    except TransitionError as exc:
        raise TransitionError(f"terminal decision record is malformed: {exc}") from None
    if record["decision_core_digest"] != decision_core_digest(record):
        raise TransitionError("terminal decision record is malformed: decision_core_digest")


def _validate_caller_verification(value, status):
    """D8b r3 P0-3: the caller verifier's outcome is first-class L6 evidence.
    PASS requires an explicit acceptance; OBSERVED_SUCCESS alone never implies it."""
    if (not isinstance(value, dict) or set(value) != {"verified", "evidence_digest"}
            or type(value["verified"]) is not bool or not isinstance(value["evidence_digest"], str)
            or not _HEX64.fullmatch(value["evidence_digest"])):
        raise TransitionError("caller verification evidence is malformed")
    if status == "PASS" and value["verified"] is not True:
        raise TransitionError("PASS refused: the caller verifier did not accept")
    return value


def _same_decision(a, b):
    return {k: a.get(k) for k in _TERMINAL_FIELDS if k != "decided_at"} == \
        {k: b.get(k) for k in _TERMINAL_FIELDS if k != "decided_at"}


def record_terminal_decision(aios_dir, *, execution_id, contract_id, permit_id, actor, status, step,
                             effect_ids, history_digest, terminal_evidence_digest, caller_verification,
                             terminal_cause):
    """Record the governed terminal decision once (idempotent for an identical decision)."""
    _validate_strings(("contract_id", contract_id), ("permit_id", permit_id), ("actor", actor))
    rel = _terminal_rel(execution_id)
    if status not in _TERMINAL_STATUSES:
        raise TransitionError(f"terminal status {status!r} is not recordable")
    if not _is_int(step) or step < 0:
        raise TransitionError("terminal step is invalid")
    for label, value in (("history_digest", history_digest), ("terminal_evidence_digest", terminal_evidence_digest)):
        if not isinstance(value, str) or not _HEX64.fullmatch(value):
            raise TransitionError(f"{label} is malformed")
    caller_verification = _validate_caller_verification(
        dict(caller_verification) if isinstance(caller_verification, Mapping) else caller_verification, status)
    terminal_cause = _validate_terminal_cause(
        dict(terminal_cause) if isinstance(terminal_cause, Mapping) else terminal_cause, status)
    if not isinstance(effect_ids, (list, tuple)) or len(effect_ids) != step:
        raise TransitionError("terminal decision must name exactly one effect per completed step")
    if list(effect_ids) != [_id(contract_id, f"{execution_id}:step:{k}", actor) for k in range(step)]:
        raise TransitionError("terminal decision must name this execution's derived step effects")
    _authorized_contract(aios_dir, contract_id, permit_id, actor, "external_effect")
    recover_pending(aios_dir)
    try:
        store_id = load_store_identity(aios_dir, create=True)
    except StoreIdentityError as exc:
        raise TransitionError(str(exc)) from exc
    checks = []
    if status == "PASS":
        for k, effect_id in enumerate(effect_ids):
            effect = read_validated_effect(aios_dir, effect_id)
            if effect is None:
                raise TransitionError(f"PASS refused: step {k} has no L6 effect")
            if (effect.get("contract_id"), effect.get("permit_id"), effect.get("actor")) != (contract_id, permit_id, actor):
                raise TransitionError(f"PASS refused: step {k} effect is bound to another execution")
            if effect.get("logical_operation_id") != f"{execution_id}:step:{k}":
                raise TransitionError(f"PASS refused: step {k} effect is not this execution's step {k}")
            if effect.get("state") != "OBSERVED_SUCCESS":
                raise TransitionError(f"PASS refused: step {k} effect is {effect.get('state')}")
            checks.append(_expect_unchanged(_effect_rel(effect_id), effect))
        pending = _id(contract_id, f"{execution_id}:step:{step}", actor)
        checks.append(_expect_absent(_effect_rel(pending), "PASS refused: an L6 effect exists at the terminal step"))
    record = {"record_type": TERMINAL_DECISION_TYPE, "store_id": store_id, "execution_id": execution_id,
              "contract_id": contract_id, "permit_id": permit_id, "actor": actor, "status": status, "step": step,
              "effect_ids": list(effect_ids), "history_digest": history_digest,
              "terminal_evidence_digest": terminal_evidence_digest,
              "caller_verification": caller_verification, "terminal_cause": terminal_cause}
    record["decision_core_digest"] = decision_core_digest(record)
    record["decided_at"] = _trusted_now()
    existing = read_terminal_decision(aios_dir, execution_id)
    if existing is not None:
        if _same_decision(existing, record):
            return existing
        raise TerminalDecisionConflict(
            f"terminal decision {existing['status']} is already recorded for this execution; refusing {status}")
    try:
        commit_batch(aios_dir, [(rel, record)], precondition=_all_of(
            _expect_absent(rel, "a terminal decision was recorded concurrently"), *checks))
    except TransitionError:
        # Lost a race (or a precondition failed): the record on disk decides.
        winner = read_terminal_decision(aios_dir, execution_id)
        if winner is None:
            raise
        if _same_decision(winner, record):
            return winner
        raise TerminalDecisionConflict(
            f"terminal decision {winner['status']} was recorded concurrently; refusing {status}") from None
    written = read_terminal_decision(aios_dir, execution_id)
    if written is None or not _same_decision(written, record):
        raise TransitionError("terminal decision did not read back as written")
    return written


def read_terminal_decision(aios_dir, execution_id):
    """The recorded terminal decision of ``execution_id`` (validated), or None."""
    rel = _terminal_rel(execution_id)
    recover_pending(aios_dir)
    path = os.path.join(aios_dir, rel)
    if not os.path.lexists(path):
        return None
    try:
        record = _load_strict(path)
    except (OSError, ValueError) as exc:
        raise TransitionError(f"terminal decision is unreadable: {exc}") from exc
    _validate_terminal_record(record, execution_id)
    try:
        actual = load_store_identity(aios_dir)
    except StoreIdentityError as exc:
        raise TransitionError(str(exc)) from exc
    if record["store_id"] != actual:
        raise TransitionError("terminal decision belongs to a different authority store")
    return record


def _require_store_binding(aios_dir, effect):
    """The effect must belong to THIS store (cross-store replay defence)."""
    store_id = effect.get("store_id")
    if not isinstance(store_id, str) or not STORE_ID_RE.fullmatch(store_id):
        raise TransitionError("persisted effect is not bound to an authority store identity")
    try:
        actual = load_store_identity(aios_dir)
    except StoreIdentityError as exc:
        raise TransitionError(str(exc)) from exc
    if store_id != actual:
        raise TransitionError("persisted effect belongs to a different authority store")
    return store_id


PROVIDER_RECEIPT_LEDGER_DIR = "provider_receipts"
_RECEIPT_CONSUMPTION_TYPE = "PROVIDER_RECEIPT_CONSUMPTION"


def _receipt_consumption_rel(receipt_id):
    if not isinstance(receipt_id, str) or not _PROVIDER_RECEIPT_ID.fullmatch(receipt_id):
        raise TransitionError("provider receipt id is malformed")
    return os.path.join(PROVIDER_RECEIPT_LEDGER_DIR, receipt_id + ".json")


def _receipt_consumption_record(effect, outcome, record, auth, accepted_at=None):
    """Create-once ledger entry binding a receipt to exactly one transition."""
    entry = {
        "record_type": _RECEIPT_CONSUMPTION_TYPE, "receipt_id": auth["receipt_id"],
        "store_id": effect["store_id"], "effect_id": effect["effect_id"],
        "contract_id": effect["contract_id"], "permit_id": effect["permit_id"],
        "attempt_id": effect["attempt_id"], "provider": effect["provider"],
        "provider_operation_id": record["provider_operation_id"], "outcome": outcome,
        "observation_digest": observation_digest(record["observation"]),
        "signature_sha256": hashlib.sha256(str(auth.get("signature")).encode("utf-8")).hexdigest(),
    }
    # N-1: L6 acceptance time, written once with the transition. Legacy entries lack it.
    if accepted_at is not None:
        entry["accepted_at"] = accepted_at
    return entry


def _attempt_id(effect_id, attempt):
    return f"{effect_id}:attempt:{attempt}"


def _effect_rel(effect_id):
    return os.path.join("effects", effect_id + ".json")


def _expect_unchanged(rel_path, snapshot):
    """Build a CAS precondition: ``rel_path`` must still equal ``snapshot``.

    ``snapshot`` of ``None`` means the file must not exist yet. Evaluated
    under the mutation lock by ``commit_batch``.
    """
    expected = None if snapshot is None else canonical_json(snapshot)

    def _check(aios_dir):
        path = os.path.join(aios_dir, rel_path)
        if not os.path.exists(path):
            actual = None
        else:
            try:
                actual = canonical_json(_load(path))
            except (OSError, ValueError) as exc:
                raise TransitionError(f"concurrent modification: unreadable {rel_path}: {exc}") from exc
        if actual != expected:
            raise TransitionError(f"concurrent modification detected for {rel_path}; transition aborted")
    return _check


def _all_of(*checks):
    def _check(aios_dir):
        for check in checks:
            check(aios_dir)
    return _check


def _require_provider_authorized(contract, provider):
    refs = contract.get("capabilities", [])
    if not any(isinstance(ref, str) and ref.split("@", 1)[0] == provider for ref in refs):
        raise TransitionError(f"provider is not authorized by contract capabilities: {provider}")


def _load_owned_effect(aios_dir, effect_id, actor, label):
    _validate_strings(("effect_id", effect_id), ("actor", actor))
    recover_pending(aios_dir)
    path = _path(aios_dir, effect_id)
    if not os.path.exists(path):
        raise KeyError(f"unknown effect: {effect_id}")
    current = _load(path)
    contract, permit = _validate_persisted_effect(aios_dir, current)
    if current.get("effect_id") != effect_id:
        raise TransitionError("persisted effect identity does not match requested effect")
    if actor != current.get("actor"):
        raise TransitionError(f"{label} actor does not match effect owner")
    if permit.get("actor") not in (None, actor):
        raise TransitionError(f"{label} actor does not match permit actor")
    return current, contract


def create_effect(aios_dir, contract_id, logical_operation_id, actor, permit_id, effect_type):
    _validate_strings(("contract_id", contract_id), ("logical_operation_id", logical_operation_id),
                      ("actor", actor), ("permit_id", permit_id), ("effect_type", effect_type))
    contract, _permit = _authorized_contract(aios_dir, contract_id, permit_id, actor, effect_type)
    recover_pending(aios_dir)
    try:
        store_id = load_store_identity(aios_dir, create=True)
    except StoreIdentityError as exc:
        raise TransitionError(str(exc)) from exc
    effect_id = _id(contract_id, logical_operation_id, actor)
    rec = {
        "record_type": "EXTERNAL_EFFECT", "effect_id": effect_id, "store_id": store_id,
        "contract_id": contract_id, "logical_operation_id": logical_operation_id,
        "actor": actor, "effect_type": effect_type, "permit_id": permit_id,
        "policy_digest": contract["policy_digest"], "max_attempts": contract["max_attempts"],
        "state": "PLANNED", "attempt": 0,
    }
    path = _path(aios_dir, effect_id)
    if os.path.exists(path):
        existing = _load(path)
        if canonical_json(existing) == canonical_json(rec):
            return existing
        raise TransitionError("external effect identity collision with different content")
    event = {"kind": "external_effect", "action": "create", "effect_id": effect_id,
             "contract_id": contract_id, "permit_id": permit_id, "effect_type": effect_type,
             "state": "PLANNED", "actor": actor}
    try:
        commit_batch(aios_dir, [(_effect_rel(effect_id), rec),
                                (os.path.join("events", "effect-create-" + effect_id + ".json"), event)],
                     precondition=_expect_unchanged(_effect_rel(effect_id), None))
    except TransitionError:
        # Lost a create race: idempotent only if the winner wrote identical content.
        existing = _load(path)
        if canonical_json(existing) == canonical_json(rec):
            return existing
        raise TransitionError("external effect identity collision with different content")
    return rec


def transition(aios_dir, effect_id, target, actor, **fields):
    _validate_strings(("effect_id", effect_id), ("actor", actor))
    if target not in STATES:
        raise ValueError("invalid effect state")
    allowed_fields = {
        "DISPATCHED": {"attempt", "attempt_id", "provider", "target_sha", "evidence_ref",
                       "lineage_ref", "idempotency_key", "attempt_fence", "gateway_attempt_id"},
        "UNKNOWN": {"unknown_reason"},
        "OBSERVED_SUCCESS": {"provider_observation"},
        "OBSERVED_FAILURE": {"provider_observation"},
    }.get(target, set())
    if set(fields) - allowed_fields:
        raise TransitionError("effect transition attempted to mutate protected or unsupported fields")
    if target == "DISPATCHED":
        raise TransitionError("undefined external-effect transition: direct DISPATCHED entry is not allowed")
    if target in _OBSERVED:
        raise TransitionError("observation outcomes can only be recorded through observe(); "
                              f"direct {target} transition is not allowed")
    current, _contract = _load_owned_effect(aios_dir, effect_id, actor, "effect transition")
    return _commit_transition(aios_dir, current, actor, target, fields)


def _commit_transition(aios_dir, current, actor, target, fields, extra_payloads=(), extra_checks=()):
    effect_id = current["effect_id"]
    if current.get("state") not in _ALLOWED or target not in _ALLOWED[current["state"]]:
        raise TransitionError(f"undefined external-effect transition: {current.get('state')} -> {target}")
    updated = dict(current)
    updated.update(fields)
    updated["state"] = target
    event = {
        "kind": "external_effect", "action": "transition", "effect_id": effect_id,
        "from_state": current["state"], "to_state": target, "actor": actor,
        "attempt": updated.get("attempt", 0),
    }
    payloads = [(_effect_rel(effect_id), updated),
                (os.path.join("events", "effect-" + effect_id + "-" + target + ".json"), event)]
    payloads.extend(extra_payloads)
    commit_batch(aios_dir, payloads,
                 precondition=_all_of(_expect_unchanged(_effect_rel(effect_id), current), *extra_checks))
    return updated


def _transition_dispatch(aios_dir, current, actor, *, attempt, attempt_id, provider,
                         extra_fields=None, extra_payloads=(), extra_checks=()):
    """Dispatch mutation. ``current`` is the validated snapshot; the commit is a
    CAS against it so a concurrent writer cannot be silently overwritten."""
    effect_id = current["effect_id"]
    updated = dict(current)
    updated.update({"state": "DISPATCHED", "attempt": attempt,
                    "attempt_id": attempt_id, "provider": provider})
    if extra_fields:
        updated.update(extra_fields)
    event = {
        "kind": "external_effect", "action": "dispatch", "effect_id": effect_id,
        "from_state": current["state"], "to_state": "DISPATCHED", "actor": actor,
        "attempt": attempt, "attempt_id": attempt_id, "provider": provider,
    }
    if extra_fields:
        for key in ("gateway_attempt_id", "attempt_fence", "target_sha", "evidence_ref",
                    "lineage_ref", "idempotency_key"):
            if key in extra_fields:
                event[key] = extra_fields[key]
    payloads = [(_effect_rel(effect_id), updated),
                (os.path.join("events", "effect-" + effect_id + "-DISPATCHED-attempt-" + str(attempt) + ".json"), event)]
    payloads.extend(extra_payloads)
    commit_batch(aios_dir, payloads,
                 precondition=_all_of(_expect_unchanged(_effect_rel(effect_id), current), *extra_checks))
    return updated


def dispatch(aios_dir, effect_id, actor, attempt_id, provider, *, target_sha=None,
             evidence_ref=None, lineage_ref=None, idempotency_key=None, attempt_fence=None,
             gateway_attempt_id=None):
    _validate_strings(("attempt_id", attempt_id), ("provider", provider))
    gateway_values = (target_sha, evidence_ref, lineage_ref, idempotency_key, attempt_fence, gateway_attempt_id)
    if any(value is not None for value in gateway_values):
        _validate_strings(("target_sha", target_sha), ("evidence_ref", evidence_ref),
                          ("lineage_ref", lineage_ref), ("idempotency_key", idempotency_key),
                          ("gateway_attempt_id", gateway_attempt_id))
        if not isinstance(attempt_fence, int) or isinstance(attempt_fence, bool) or attempt_fence < 1:
            raise ValueError("attempt_fence must be a positive integer")
    current, contract = _load_owned_effect(aios_dir, effect_id, actor, "dispatch")
    _require_provider_authorized(contract, provider)
    if current.get("state") != "PLANNED":
        raise TransitionError(f"initial dispatch requires PLANNED effect, got {current.get('state')}")
    expected = _attempt_id(effect_id, 1)
    if attempt_id != expected:
        raise ValueError("attempt_id does not match initial effect attempt")
    if int(current.get("max_attempts", 0)) < 1:
        raise TransitionError("effect has no authorized execution attempts")
    extra = None
    if any(value is not None for value in gateway_values):
        extra = {"target_sha": target_sha, "evidence_ref": evidence_ref,
                 "lineage_ref": lineage_ref, "idempotency_key": idempotency_key,
                 "attempt_fence": attempt_fence, "gateway_attempt_id": gateway_attempt_id}
    return _transition_dispatch(aios_dir, current, actor,
                                attempt=1, attempt_id=attempt_id, provider=provider,
                                extra_fields=extra)


def bind_try_operation_request(aios_dir, effect_id, actor, *, request_id, request_digest, repository, sha):
    """Persist exact TRY request identity before the external POST can be sent."""
    _validate_strings(("request_id", request_id), ("repository", repository), ("sha", sha))
    if not isinstance(request_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", request_digest):
        raise ValueError("request_digest must be a lowercase SHA-256 digest")
    current, _contract = _load_owned_effect(aios_dir, effect_id, actor, "TRY operation binding")
    if current.get("state") != "DISPATCHED" or current.get("provider") != "try.repair":
        raise TransitionError("TRY operation binding requires a dispatched try.repair attempt")
    binding = {"request_id": request_id, "request_digest": request_digest,
               "repository": repository, "sha": sha.lower(), "attempt": current["attempt"]}
    if (request_id != current.get("attempt_id") or sha.lower() != current.get("target_sha")):
        raise TransitionError("TRY operation request does not match dispatched AIOS/Gateway attempt")
    prior = current.get("try_operation_binding")
    if prior is not None:
        if canonical_json(prior) == canonical_json(binding):
            return current
        raise TransitionError("TRY operation binding is immutable for a dispatched attempt")
    updated = dict(current, try_operation_binding=binding)
    event = {"kind": "external_effect", "action": "try_operation_bound", "effect_id": effect_id,
             "attempt_id": current["attempt_id"], "request_digest": request_digest,
             "repository": repository, "sha": sha.lower(), "actor": actor}
    commit_batch(aios_dir, [(_effect_rel(effect_id), updated),
                            (os.path.join("events", "effect-" + effect_id + "-TRY-OPERATION-BOUND.json"), event)],
                 precondition=_expect_unchanged(_effect_rel(effect_id), current))
    return updated


def gateway_retry_dispatch(aios_dir, effect_id, actor, provider, gateway_attempt, retry_permit,
                           *, signer=None, retry_keyring=None, now=None):
    """Map a first-use Gateway v5 retry attempt into AIOS atomically.

    This is the only Gateway-backed UNKNOWN -> DISPATCHED transition. It
    requires the exact persisted AIOS-signed permit and consumes both the
    existing separation-of-duties retry authorization and the Gateway permit.
    Replayed Gateway responses are deliberately rejected here.
    """
    _validate_strings(("effect_id", effect_id), ("actor", actor), ("provider", provider))
    _refuse_caller_clock(now)
    # WS-B: the permit verifier is the deployment-pinned public-key trust root,
    # built here. A caller-supplied object (duck-typed verify(), or the
    # private-key signer) is never consulted.
    if signer is not None:
        raise TransitionError("L6 does not accept a caller-supplied Gateway permit verifier")
    try:
        permit_verifier = GatewayRetryPermitVerifier.from_env()
    except ValueError as exc:
        raise TransitionError(f"Gateway retry permit trust root unavailable: {exc}") from exc
    if not isinstance(gateway_attempt, Mapping) or not isinstance(retry_permit, Mapping):
        raise TransitionError("Gateway retry attempt and permit must be mappings")
    if gateway_attempt.get("execute_allowed") is not True or gateway_attempt.get("replayed") is not False:
        raise TransitionError("replayed Gateway retry attempt is non-executable")
    current, contract = _load_owned_effect(aios_dir, effect_id, actor, "Gateway retry dispatch")
    if current.get("state") != "UNKNOWN" or current.get("gateway_attempt_id") is None:
        raise TransitionError("Gateway retry requires the exact current Gateway-backed UNKNOWN effect")
    permit_id = retry_permit.get("permit_id")
    if not isinstance(permit_id, str) or not re.fullmatch(r"GRP-[0-9a-f]{32}", permit_id):
        raise TransitionError("Gateway retry permit identity is invalid")
    permit_rel = os.path.join("gateway_retry_permits", permit_id + ".json")
    stored_permit = _load_json_dict(aios_dir, permit_rel, "Gateway retry permit")
    if canonical_json(stored_permit) != canonical_json(dict(retry_permit)):
        raise TransitionError("supplied Gateway retry permit differs from persisted AIOS permit")
    if type(permit_verifier) is not GatewayRetryPermitVerifier or not permit_verifier.verify(stored_permit):
        raise TransitionError("Gateway retry permit signature is invalid at AIOS mapping boundary")
    evidence_rel = os.path.join("gateway_retry_permits", permit_id + ".evidence.json")
    evidence = _load_json_dict(aios_dir, evidence_rel, "Gateway retry reconciliation evidence")
    evidence_digest = hashlib.sha256(canonical_json(evidence).encode("utf-8")).hexdigest()
    if (evidence_digest != stored_permit.get("reconciliation_evidence_digest")
            or evidence.get("effect_id") != effect_id
            or evidence.get("contract_id") != current.get("contract_id")
            or evidence.get("authority_permit_id") != current.get("permit_id")
            or evidence.get("actor") != actor
            or evidence.get("gateway_attempt_id") != current.get("gateway_attempt_id")
            or evidence.get("gateway_fence") != current.get("attempt_fence")
            or evidence.get("gateway_ticket_id") != stored_permit.get("ticket_id")
            or evidence.get("try_operation_receipt_digest") != stored_permit.get("operation_receipt_digest")
            or evidence.get("try_request_id") != (current.get("try_operation_binding") or {}).get("request_id")
            or evidence.get("try_request_digest") != (current.get("try_operation_binding") or {}).get("request_digest")
            or evidence.get("gateway_receipt_digest") != stored_permit.get("prior_gateway_receipt_digest")
            or evidence.get("execution_state") != "NOT_SUBMITTED"
            or evidence.get("reconciliation_outcome") != "PROVEN_NOT_SUBMITTED"):
        raise TransitionError("Gateway retry reconciliation evidence is not bound to the current effect/receipt")
    attempt = int(current["attempt"]) + 1
    attempt_id = _attempt_id(effect_id, attempt)
    gateway_fields = {
        "gateway_attempt_id": gateway_attempt.get("attempt_id"),
        "attempt_fence": gateway_attempt.get("fence"),
        "target_sha": gateway_attempt.get("target_sha"),
        "evidence_ref": gateway_attempt.get("evidence_ref"),
        "lineage_ref": gateway_attempt.get("lineage_ref"),
        "idempotency_key": gateway_attempt.get("idempotency_key"),
    }
    expected = {
        "effect_id": effect_id, "contract_id": current["contract_id"],
        "authority_ref": current["permit_id"], "actor": actor,
        "ticket_id": retry_permit.get("ticket_id"), "target_sha": current.get("target_sha"),
        "prior_gateway_attempt_id": current.get("gateway_attempt_id"),
        "prior_fence": current.get("attempt_fence"),
        "next_attempt_number": attempt, "next_attempt_id": gateway_fields["gateway_attempt_id"],
        "next_fence": gateway_fields["attempt_fence"],
    }
    for key, value in expected.items():
        if retry_permit.get(key) != value:
            raise TransitionError(f"Gateway retry permit {key} binding mismatch")
    if (gateway_attempt.get("effect_id") != effect_id
            or gateway_attempt.get("ticket_id") != retry_permit.get("ticket_id")
            or gateway_attempt.get("contract_id") != current.get("contract_id")
            or gateway_attempt.get("authority_ref") != current.get("permit_id")
            or gateway_attempt.get("actor") != actor
            or gateway_attempt.get("action") != current.get("effect_type")):
        raise TransitionError("Gateway retry response effect/contract/authority/actor/ticket binding mismatch")
    if gateway_attempt.get("retry_permit_id") != permit_id:
        raise TransitionError("Gateway retry response permit binding mismatch")
    if gateway_attempt.get("attempt_number") != attempt:
        raise TransitionError("Gateway retry response attempt number mismatch")
    if gateway_fields["attempt_fence"] != int(current["attempt_fence"]) + 1:
        raise TransitionError("Gateway retry fence did not increase by exactly one")
    if gateway_fields["target_sha"] != current.get("target_sha"):
        raise TransitionError("Gateway retry target SHA mismatch")
    if gateway_fields["evidence_ref"] != current.get("evidence_ref") or gateway_fields["lineage_ref"] != current.get("lineage_ref"):
        raise TransitionError("Gateway retry evidence/lineage binding mismatch")
    if gateway_fields["idempotency_key"] != current.get("idempotency_key"):
        raise TransitionError("Gateway retry idempotency binding mismatch")
    _require_provider_authorized(contract, provider)
    retry_auth_id = retry_permit.get("retry_authorization_id")
    auth_rel, auth = _verify_retry_authorization(
        aios_dir, retry_auth_id, current, actor, attempt, attempt_id, retry_keyring)
    if (stored_permit.get("issuer") != auth.get("issuer")
            or stored_permit.get("retry_authorization_id") != auth.get("authorization_id")
            or stored_permit.get("decision_id") != auth.get("authorization_id")):
        raise TransitionError("Gateway RetryPermit does not bind the verified AIOS issuer decision")
    auth_consumption = {
        "record_type": "RETRY_AUTHORIZATION_CONSUMPTION", "authorization_id": retry_auth_id,
        "authorization_signature": auth["signature"], "effect_id": effect_id,
        "consumed_by_attempt_id": attempt_id, "consumed_provider": provider,
        "consumed_from_state_digest": auth["effect_state_digest"],
    }
    auth_consumption["digest"] = _consumption_digest(auth_consumption)
    permit_digest = hashlib.sha256(canonical_json(stored_permit).encode("utf-8")).hexdigest()
    permit_consumption_rel = os.path.join("gateway_retry_permits", permit_id + ".consumed.json")
    permit_consumption = {"permit_id": permit_id, "permit_digest": permit_digest,
                          "gateway_attempt_id": gateway_fields["gateway_attempt_id"],
                          "attempt_fence": gateway_fields["attempt_fence"],
                          "consumed_at": _trusted_now()}
    permit_consumption["digest"] = hashlib.sha256(canonical_json(permit_consumption).encode("utf-8")).hexdigest()
    consumed = list(current.get("consumed_retry_authorizations", [])) + [retry_auth_id]
    extra = {**gateway_fields, "consumed_retry_authorizations": consumed,
             "retry_authorization_id": retry_auth_id, "gateway_retry_permit_id": permit_id,
             "gateway_retry_operation_receipt_digest": retry_permit["operation_receipt_digest"],
             "gateway_retry_reconciliation_evidence_digest": retry_permit["reconciliation_evidence_digest"],
             "try_operation_binding": None}
    return _transition_dispatch(
        aios_dir, current, actor, attempt=attempt, attempt_id=attempt_id, provider=provider,
        extra_fields=extra,
        extra_payloads=[(_retry_consumption_rel(retry_auth_id), auth_consumption),
                        (permit_consumption_rel, permit_consumption)],
        extra_checks=[_expect_unchanged(auth_rel, auth),
                      _expect_unchanged(permit_rel, stored_permit),
                      _expect_unchanged(permit_consumption_rel, None),
                      _expect_unchanged(_retry_consumption_rel(retry_auth_id), None),
                      *_retry_consume_checks(retry_auth_id, auth)],
    )


# --- Retry authority -------------------------------------------------------
#
# Trust model (audit F-03). Files under ``aios_dir`` are NOT a trust anchor for
# retry approval: anything an agent can write there it could also forge. Retry
# issuers are registered in a deployment-supplied ``RetryIssuerKeyring``
# (explicit ``keyring=`` argument, or the ``AIOS_RETRY_ISSUER_KEYRING`` JSON
# environment variable), which is never persisted in AIOS state. This reuses
# the existing deployment-secret/HMAC authority model of ``core.attestation``.
# An authorization is an HMAC-SHA256 signature by the issuer's registered
# secret over the complete retry context, including the digest of the exact
# UNKNOWN effect record it approves, so it can only ever match one state.
#
# Limitation (by design of the existing model): HMAC is symmetric. It
# authenticates the issuer against principals that do not hold the issuer's
# secret (e.g. the executing agent), not against the deployment itself.

RETRY_AUTH_DIR = "retry_authorizations"
RETRY_APPROVE_SCOPE = "effect.retry.approve"
DEFAULT_RETRY_AUTH_TTL_SECONDS = 900
MAX_RETRY_AUTH_TTL_SECONDS = 86400
_CLOCK_SKEW_SECONDS = 60
_RETRY_AUTH_ID = re.compile(r"RA-[0-9a-f]{32}")
_RETRY_SIGNED_FIELDS = (
    "record_type", "authorization_id", "effect_id", "contract_id", "permit_id", "actor",
    "issuer", "scope", "effect_state_digest", "previous_attempt", "previous_attempt_id",
    "attempt", "attempt_id", "reason", "unknown_reason", "issued_at", "expires_at",
    "mode", "algorithm",
)
_CONSUMPTION_FIELDS = (
    "record_type", "authorization_id", "authorization_signature", "effect_id",
    "consumed_by_attempt_id", "consumed_provider", "consumed_from_state_digest",
)


class _HmacKeyring:
    """Deployment-supplied HMAC trust anchor. Never persisted in AIOS state."""

    ENV_VAR = None
    LABEL = "principal"

    def __init__(self, issuers):
        label = self.LABEL
        if not isinstance(issuers, Mapping) or not issuers:
            raise ValueError(f"{label} keyring must be a non-empty mapping")
        parsed = {}
        for issuer, entry in issuers.items():
            _validate_strings((label, issuer))
            if not isinstance(entry, Mapping):
                raise ValueError(f"{label} entry must be a mapping: {issuer}")
            secret = entry.get("secret")
            if not isinstance(secret, str) or len(secret) < 16:
                raise ValueError(f"{label} secret must be a string of at least 16 characters: {issuer}")
            scopes = entry.get("scopes", ())
            if not isinstance(scopes, (list, tuple)) or not all(isinstance(x, str) for x in scopes):
                raise ValueError(f"{label} scopes must be a list of strings: {issuer}")
            revoked = entry.get("revoked", False)
            if not isinstance(revoked, bool):
                raise ValueError(f"{label} revoked flag must be boolean: {issuer}")
            parsed[issuer] = {"secret": secret.encode("utf-8"), "scopes": frozenset(scopes), "revoked": revoked}
        self._issuers = parsed

    @classmethod
    def from_env(cls, environ=None):
        raw = (os.environ if environ is None else environ).get(cls.ENV_VAR)
        if not raw:
            return None
        try:
            data = json.loads(raw)
        except ValueError as exc:
            raise TransitionError(f"{cls.LABEL} keyring environment is not valid JSON") from exc
        try:
            return cls(data)
        except ValueError as exc:
            raise TransitionError(f"{cls.LABEL} keyring environment is invalid: {exc}") from exc

    def secret_for(self, issuer, scope):
        label = self.LABEL
        entry = self._issuers.get(issuer) if isinstance(issuer, str) else None
        if entry is None:
            raise TransitionError(f"{label} is not registered in the trusted keyring: {issuer!r}")
        if entry["revoked"]:
            raise TransitionError(f"{label} has been revoked: {issuer}")
        if scope not in entry["scopes"]:
            raise TransitionError(f"{label} is not authorized for {scope}: {issuer}")
        return entry["secret"]

    def __repr__(self):  # never leak secrets into logs/evidence
        return f"{type(self).__name__}(principals={sorted(self._issuers)})"


class RetryIssuerKeyring(_HmacKeyring):
    """Trusted retry issuers (scope ``effect.retry.approve``)."""

    ENV_VAR = "AIOS_RETRY_ISSUER_KEYRING"
    LABEL = "retry issuer"


RETRY_KEYRING_ENV = RetryIssuerKeyring.ENV_VAR
PROVIDER_KEYRING_ENV = "AIOS_PROVIDER_KEYRING"


def _deployment_trust_root(supplied, loaded, kind, error=TransitionError):
    """WS-B: a verifier trust root is the deployment-pinned one (environment),
    never one constructed by the caller. A caller may pass an object only if it
    is exactly the deployment root (same type, same key material); otherwise a
    caller could register its own key and verify its own forgery."""
    if loaded is None:
        raise error(f"{kind} requires a deployment-pinned trust root; none is configured")
    if supplied is None or supplied is loaded:
        return loaded
    if type(supplied) is not type(loaded) or _trust_material(supplied) != _trust_material(loaded):
        raise error(f"caller-supplied {kind} does not match the deployment-pinned trust root")
    return loaded


def _trust_material(root):
    if isinstance(root, _HmacKeyring):
        return root._issuers
    if isinstance(root, _ed.ProviderPublicKeyring):
        return root._keys
    raise TransitionError("unsupported trust root type")


def _resolve_keyring(keyring):
    if keyring is not None and type(keyring) is not RetryIssuerKeyring:
        raise TransitionError("retry authorization requires a deployment-supplied trusted issuer keyring")
    return _deployment_trust_root(keyring, RetryIssuerKeyring.from_env(), "retry authorization (trusted issuer keyring)")


def _is_finite_number(value):
    """True only for a real, finite int/float (bool, NaN and +/-Infinity rejected)."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:  # int too large for float
        return False


def _now(now):
    value = time.time() if now is None else now
    if not _is_finite_number(value):
        raise ValueError("now must be a finite number")
    return float(value)


def _refuse_caller_clock(now):
    """WS-B: L6 authority decisions use only the L6 clock (C-8, A-06)."""
    if now is not None:
        raise TransitionError("L6 does not accept a caller-supplied clock (now=); it uses its trusted clock")


def _clock():
    """L6 trusted time source (host clock). Callers cannot supply it."""
    return time.time()


def _trusted_now():
    value = _clock()
    if not _is_finite_number(value):
        raise ValueError("L6 trusted clock returned a non-finite value")
    return float(value)


# --- Retry authorization revocation (WS-A, A-01 linearization) --------------
#
# A revocation record lives in the same L5 store as the consumption record and
# the effect. ``revoke_retry_authorization`` commits only if the authorization
# is not consumed; every consuming dispatch commits only if no revocation
# exists and the authorization is still unexpired by the L6 clock. Both checks
# run under the one L5 mutation lock inside ``commit_batch``, so exactly one of
# {revoke, consume} wins and "revoked => never consumed afterwards" holds.
# Revocation is deny-only: it can only remove authority, never grant it.
# Distribution of revocations from an external issuer and any latency bound
# (OD-A3) are NOT implemented here.

RETRY_REVOCATION_DIR = "retry_revocations"
_RETRY_REVOCATION_TYPE = "RETRY_AUTHORIZATION_REVOCATION"


def _retry_revocation_rel(authorization_id):
    return os.path.join(RETRY_REVOCATION_DIR, authorization_id + ".json")


def _expect_absent(rel_path, message):
    def _check(aios_dir):
        if os.path.lexists(os.path.join(aios_dir, rel_path)):
            raise TransitionError(message)
    return _check


def _expect_unexpired(record):
    """Expiry re-checked at the linearization point with the L6 clock."""
    def _check(_aios_dir):
        t = _trusted_now()
        if t > record["expires_at"]:
            raise TransitionError("retry authorization has expired at the consume linearization point")
        if record["issued_at"] > t + _CLOCK_SKEW_SECONDS:
            raise TransitionError("retry authorization is issued in the future at the consume linearization point")
    return _check


def _retry_consume_checks(authorization_id, record):
    return [_expect_absent(_retry_revocation_rel(authorization_id),
                           "retry authorization was revoked before consumption"),
            _expect_unexpired(record)]


def revoke_retry_authorization(aios_dir, authorization_id, revoker, reason):
    """Durably revoke an issued, not yet consumed retry authorization."""
    _validate_strings(("authorization_id", authorization_id), ("revoker", revoker), ("reason", reason))
    if not _RETRY_AUTH_ID.fullmatch(authorization_id):
        raise TransitionError("retry authorization identity is invalid")
    recover_pending(aios_dir)
    if not os.path.lexists(os.path.join(aios_dir, _retry_auth_rel(authorization_id))):
        raise TransitionError("retry authorization was not issued by AIOS")
    rel = _retry_revocation_rel(authorization_id)
    record = {"record_type": _RETRY_REVOCATION_TYPE, "authorization_id": authorization_id,
              "revoker": revoker, "reason": reason, "revoked_at": _trusted_now()}
    commit_batch(aios_dir, [(rel, record)], precondition=_all_of(
        _expect_absent(_retry_consumption_rel(authorization_id),
                       "retry authorization already consumed; revocation is no longer effective"),
        _expect_absent(rel, "retry authorization is already revoked")))
    return record


def _effect_state_digest(effect):
    return hashlib.sha256(canonical_json(effect).encode("utf-8")).hexdigest()


def _retry_auth_rel(authorization_id):
    return os.path.join(RETRY_AUTH_DIR, authorization_id + ".json")


def _retry_consumption_rel(authorization_id):
    return os.path.join(RETRY_AUTH_DIR, authorization_id + ".consumed.json")


def _retry_signature(secret, record):
    body = {key: record.get(key) for key in _RETRY_SIGNED_FIELDS}
    return hmac.new(secret, canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()


def _consumption_digest(record):
    body = {key: record.get(key) for key in _CONSUMPTION_FIELDS}
    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def _load_json_dict(aios_dir, rel, label):
    path = os.path.join(aios_dir, rel)
    if os.path.islink(path):
        raise TransitionError(f"{label} must not be a symlink")
    try:
        record = _load(path)
    except (OSError, ValueError) as exc:
        raise TransitionError(f"{label} is unreadable: {exc}") from exc
    if not isinstance(record, dict):
        raise TransitionError(f"{label} failed integrity check")
    return record


def _verify_consumption_history(aios_dir, current):
    """Fail closed if any previously consumed authorization record was tampered."""
    consumed = current.get("consumed_retry_authorizations", [])
    if not isinstance(consumed, list) or len(set(map(str, consumed))) != len(consumed):
        raise TransitionError("effect retry consumption history is malformed")
    for authorization_id in consumed:
        if not isinstance(authorization_id, str) or not _RETRY_AUTH_ID.fullmatch(authorization_id):
            raise TransitionError("effect retry consumption history is malformed")
        rec = _load_json_dict(aios_dir, _retry_consumption_rel(authorization_id), "retry consumption record")
        auth = _load_json_dict(aios_dir, _retry_auth_rel(authorization_id), "consumed retry authorization")
        if (set(rec) != set(_CONSUMPTION_FIELDS) | {"digest"}
                or rec.get("record_type") != "RETRY_AUTHORIZATION_CONSUMPTION"
                or rec.get("authorization_id") != authorization_id
                or rec.get("effect_id") != current["effect_id"]
                or rec.get("digest") != _consumption_digest(rec)
                or not isinstance(auth.get("signature"), str)
                or not hmac.compare_digest(rec.get("authorization_signature") or "", auth["signature"])
                or auth.get("attempt_id") != rec.get("consumed_by_attempt_id")):
            raise TransitionError("retry consumption record failed integrity check")


def issue_retry_authorization(aios_dir, effect_id, actor, attempt, issuer, reason, *,
                              issuer_secret, keyring=None, ttl_seconds=DEFAULT_RETRY_AUTH_TTL_SECONDS, now=None):
    """Persist a signed, single-use authorization to retry one exact UNKNOWN effect state.

    ``issuer`` must be registered in the trusted keyring with the
    ``effect.retry.approve`` scope and must prove possession of its registered
    secret. It must differ from the executing actor (separation of duties).
    """
    _validate_strings(("issuer", issuer), ("reason", reason))
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 2:
        raise ValueError("retry attempt must be an integer >= 2")
    if issuer == actor:
        raise TransitionError("retry authorization issuer must differ from the executing actor (self-approval)")
    if (not isinstance(ttl_seconds, (int, float)) or isinstance(ttl_seconds, bool)
            or not 0 < ttl_seconds <= MAX_RETRY_AUTH_TTL_SECONDS):
        raise ValueError("ttl_seconds must be within (0, 86400]")
    if not isinstance(issuer_secret, str) or not issuer_secret:
        raise TransitionError("retry authorization requires the issuer's signing secret")
    registered = _resolve_keyring(keyring).secret_for(issuer, RETRY_APPROVE_SCOPE)
    if not hmac.compare_digest(registered, issuer_secret.encode("utf-8")):
        raise TransitionError(f"retry issuer failed authentication: {issuer}")
    current, contract = _load_owned_effect(aios_dir, effect_id, actor, "retry authorization")
    if issuer == contract["actor"]:
        raise TransitionError("retry authorization issuer must differ from the contract actor (self-approval)")
    _verify_consumption_history(aios_dir, current)
    if current.get("state") != "UNKNOWN":
        raise TransitionError(f"retry authorization requires UNKNOWN effect, got {current.get('state')}")
    if attempt != int(current["attempt"]) + 1:
        raise TransitionError(f"retry authorization attempt must be {int(current['attempt']) + 1}, got {attempt}")
    if attempt > int(current["max_attempts"]):
        raise TransitionError("retry authorization exceeds contract attempt budget")
    issued_at = _now(now)
    authorization_id = "RA-" + secrets.token_hex(16)
    rec = {
        "record_type": "RETRY_AUTHORIZATION", "authorization_id": authorization_id,
        "effect_id": effect_id, "contract_id": current["contract_id"], "permit_id": current["permit_id"],
        "actor": actor, "issuer": issuer, "scope": RETRY_APPROVE_SCOPE,
        "effect_state_digest": _effect_state_digest(current),
        "previous_attempt": int(current["attempt"]), "previous_attempt_id": current.get("attempt_id"),
        "attempt": attempt, "attempt_id": _attempt_id(effect_id, attempt),
        "reason": reason, "unknown_reason": current.get("unknown_reason"),
        "issued_at": issued_at, "expires_at": issued_at + float(ttl_seconds),
        "mode": "EXPLICIT", "algorithm": "HMAC-SHA256",
    }
    rec["signature"] = _retry_signature(registered, rec)
    rel = _retry_auth_rel(authorization_id)
    event = {"kind": "external_effect", "action": "retry_authorized", "effect_id": effect_id,
             "authorization_id": authorization_id, "attempt": attempt, "issuer": issuer, "actor": actor}
    commit_batch(aios_dir, [(rel, rec),
                            (os.path.join("events", "effect-" + effect_id + "-RETRY-AUTH-" + authorization_id + ".json"), event)],
                 precondition=_all_of(_expect_unchanged(_effect_rel(effect_id), current),
                                      _expect_unchanged(rel, None)))
    return dict(rec)


def _verify_retry_authorization(aios_dir, supplied, current, actor, attempt, attempt_id, keyring):
    if isinstance(supplied, str):
        authorization_id = supplied
    elif isinstance(supplied, dict):
        authorization_id = supplied.get("authorization_id")
    else:
        authorization_id = None
    if not isinstance(authorization_id, str) or not _RETRY_AUTH_ID.fullmatch(authorization_id):
        raise TransitionError("UNKNOWN retry requires an AIOS-issued retry authorization")
    rel = _retry_auth_rel(authorization_id)
    if not os.path.lexists(os.path.join(aios_dir, rel)):
        raise TransitionError("retry authorization was not issued by AIOS")
    record = _load_json_dict(aios_dir, rel, "retry authorization record")
    if (set(record) != set(_RETRY_SIGNED_FIELDS) | {"signature"}
            or record.get("record_type") != "RETRY_AUTHORIZATION"
            or record.get("authorization_id") != authorization_id
            or record.get("mode") != "EXPLICIT" or record.get("algorithm") != "HMAC-SHA256"
            or record.get("scope") != RETRY_APPROVE_SCOPE
            or not isinstance(record.get("signature"), str)
            or not _is_finite_number(record.get("issued_at"))
            or not _is_finite_number(record.get("expires_at"))):
        raise TransitionError("retry authorization record failed integrity check")
    secret = _resolve_keyring(keyring).secret_for(record["issuer"], RETRY_APPROVE_SCOPE)
    if not hmac.compare_digest(record["signature"], _retry_signature(secret, record)):
        raise TransitionError("retry authorization record failed integrity/authenticity check")
    if record["issuer"] in (actor, current.get("actor")):
        raise TransitionError("retry authorization issuer must differ from the executing actor (self-approval)")
    if (authorization_id in current.get("consumed_retry_authorizations", [])
            or os.path.lexists(os.path.join(aios_dir, _retry_consumption_rel(authorization_id)))):
        raise TransitionError("retry authorization already consumed")
    if os.path.lexists(os.path.join(aios_dir, _retry_revocation_rel(authorization_id))):
        raise TransitionError("retry authorization was revoked before consumption")
    for key, value in (("effect_id", current["effect_id"]), ("contract_id", current["contract_id"]),
                       ("permit_id", current["permit_id"]), ("actor", actor), ("attempt", attempt),
                       ("attempt_id", attempt_id), ("previous_attempt", int(current["attempt"])),
                       ("previous_attempt_id", current.get("attempt_id")),
                       ("unknown_reason", current.get("unknown_reason")),
                       ("effect_state_digest", _effect_state_digest(current))):
        if record.get(key) != value:
            raise TransitionError(f"retry authorization {key} binding mismatch")
    t = _trusted_now()
    if not _is_finite_number(record["issued_at"]) or not _is_finite_number(record["expires_at"]):
        raise TransitionError("retry authorization record failed integrity check")
    if t > record["expires_at"]:
        raise TransitionError("retry authorization has expired")
    if record["issued_at"] > t + _CLOCK_SKEW_SECONDS:
        raise TransitionError("retry authorization is issued in the future")
    if isinstance(supplied, dict):
        for key in supplied:
            if key not in record or supplied[key] != record[key]:
                raise TransitionError(f"supplied retry authorization differs from issued record: {key}")
    return rel, record


def retry_dispatch(aios_dir, effect_id, actor, attempt_id, provider, attempt, retry_authorization=None, *,
                   keyring=None, now=None):
    """Explicitly dispatch the next attempt for an UNKNOWN effect.

    Consumes the signed retry authorization atomically with the dispatch: the
    effect CAS, the create-once consumption record and the unchanged issued
    record are all checked under the mutation lock in one commit batch.
    """
    _validate_strings(("effect_id", effect_id), ("actor", actor),
                      ("attempt_id", attempt_id), ("provider", provider))
    _refuse_caller_clock(now)
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 2:
        raise ValueError("retry attempt must be an integer >= 2")
    current, contract = _load_owned_effect(aios_dir, effect_id, actor, "retry")
    if current.get("gateway_attempt_id") is not None:
        raise TransitionError("Gateway-backed retry is blocked until Gateway issues and authorizes a new attempt")
    _require_provider_authorized(contract, provider)
    _verify_consumption_history(aios_dir, current)
    if current.get("state") != "UNKNOWN":
        raise TransitionError(f"retry requires UNKNOWN effect, got {current.get('state')}")
    expected = int(current.get("attempt", 0)) + 1
    if attempt != expected:
        raise TransitionError(f"retry attempt must be {expected}, got {attempt}")
    if attempt > int(current.get("max_attempts", 0)):
        raise TransitionError("retry exceeds contract attempt budget")
    if attempt_id != _attempt_id(effect_id, attempt):
        raise ValueError("attempt_id does not match retry attempt")
    auth_rel, auth = _verify_retry_authorization(aios_dir, retry_authorization, current, actor,
                                                 attempt, attempt_id, keyring)
    authorization_id = auth["authorization_id"]
    consumption = {
        "record_type": "RETRY_AUTHORIZATION_CONSUMPTION", "authorization_id": authorization_id,
        "authorization_signature": auth["signature"], "effect_id": effect_id,
        "consumed_by_attempt_id": attempt_id, "consumed_provider": provider,
        "consumed_from_state_digest": auth["effect_state_digest"],
    }
    consumption["digest"] = _consumption_digest(consumption)
    consumption_rel = _retry_consumption_rel(authorization_id)
    history = list(current.get("consumed_retry_authorizations", [])) + [authorization_id]
    return _transition_dispatch(aios_dir, current, actor,
                                attempt=attempt, attempt_id=attempt_id, provider=provider,
                                extra_fields={"consumed_retry_authorizations": history,
                                              "retry_authorization_id": authorization_id},
                                extra_payloads=[(consumption_rel, consumption)],
                                extra_checks=[_expect_unchanged(auth_rel, auth),
                                              _expect_unchanged(consumption_rel, None),
                                              *_retry_consume_checks(authorization_id, auth)])


def unknown(aios_dir, effect_id, actor, reason):
    _validate_strings(("reason", reason))
    return transition(aios_dir, effect_id, "UNKNOWN", actor, unknown_reason=reason)


def observation_digest(observation):
    """Content digest AIOS binds into its evidence envelope for a raw observation.

    This is integrity binding of the exact bytes AIOS accepted, NOT proof of
    who produced them.
    """
    return hashlib.sha256(json.dumps(observation, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True, allow_nan=False).encode("utf-8")).hexdigest()


MAX_OBSERVATION_BYTES = 1024 * 1024
_OBSERVATION_KEYS = {"provider", "provider_operation_id", "effect_id", "attempt_id", "observation",
                     "authentication", "evidence", "gateway_attempt_id"}
EVIDENCE_AUTHORITY = "AIOS_OBSERVE_BOUNDARY:HMAC_PROVIDER_RECEIPT+SHA256_CONTENT_BINDING"

# --- Provider receipt authority (audit F-04) --------------------------------
#
# A caller-supplied observation is an untrusted assertion. OBSERVED_* is only
# committed when the receipt carries an HMAC-SHA256 signature by the
# *dispatched* provider's key, registered in a deployment-supplied
# ProviderKeyring (``AIOS_PROVIDER_KEYRING``; never persisted in AIOS state),
# over effect, contract, permit, attempt, provider, provider operation id,
# outcome, raw-observation digest, a random receipt id and a validity window.
# Same symmetric-key limitation as core.attestation / retry authority: this
# authenticates against callers that do not hold the provider's signing key.

PROVIDER_RECEIPT_SCOPE = "provider.receipt.sign"
PROVIDER_RECEIPT_TYPE = "PROVIDER_RECEIPT_AUTHENTICATION"
MAX_PROVIDER_RECEIPT_TTL_SECONDS = 3600
_PROVIDER_RECEIPT_ID = re.compile(r"PR-[0-9a-f]{32}")
_PROVIDER_AUTH_FIELDS = ("type", "receipt_id", "contract_id", "permit_id", "issued_at", "expires_at",
                         "algorithm", "signature")
_PROVIDER_SIGNED_FIELDS = ("type", "receipt_id", "store_id", "effect_id", "contract_id", "permit_id", "attempt_id",
                           "provider", "provider_operation_id", "outcome", "observation_digest",
                           "issued_at", "expires_at", "algorithm")


class ProviderAuthenticationError(TransitionError):
    """A provider receipt is missing, unauthenticated, expired or mismatched."""


class ProviderKeyring(_HmacKeyring):
    """Trusted provider receipt signers (scope ``provider.receipt.sign``)."""

    ENV_VAR = "AIOS_PROVIDER_KEYRING"
    LABEL = "provider"


def provider_receipt_body(*, receipt_id, effect_id, contract_id, permit_id, attempt_id, provider,
                          provider_operation_id, outcome, observation, issued_at, expires_at, store_id):
    """Canonical body a provider signs (shared by signer and verifier)."""
    return {
        "type": PROVIDER_RECEIPT_TYPE, "receipt_id": receipt_id, "store_id": store_id, "effect_id": effect_id,
        "contract_id": contract_id, "permit_id": permit_id, "attempt_id": attempt_id,
        "provider": provider, "provider_operation_id": provider_operation_id, "outcome": outcome,
        "observation_digest": observation_digest(observation),
        "issued_at": issued_at, "expires_at": expires_at, "algorithm": "HMAC-SHA256",
    }


def provider_receipt_signature(secret: bytes, body) -> str:
    signed = {key: body.get(key) for key in _PROVIDER_SIGNED_FIELDS}
    return hmac.new(secret, canonical_json(signed).encode("utf-8"), hashlib.sha256).hexdigest()


def _ed25519_keyring(public_keyring):
    """Deployment Ed25519 public keyring (or None if not configured). A caller
    object is accepted only if it is exactly the deployment keyring."""
    try:
        loaded = _ed.ProviderPublicKeyring.from_env()
    except ValueError as exc:
        raise ProviderAuthenticationError(str(exc)) from exc
    if public_keyring is None:
        return loaded
    if type(public_keyring) is not _ed.ProviderPublicKeyring:
        raise ProviderAuthenticationError("observation requires a deployment-supplied Ed25519 public keyring")
    return _deployment_trust_root(public_keyring, loaded, "Ed25519 provider public keyring",
                                  ProviderAuthenticationError)


def _check_validity_window(auth, now):
    # Fail closed on non-finite bounds: NaN compares False everywhere and
    # inf - inf is NaN, so ordinary comparisons alone would accept them.
    if not _is_finite_number(auth.get("issued_at")) or not _is_finite_number(auth.get("expires_at")):
        raise ProviderAuthenticationError("provider receipt validity window is invalid")
    t = _now(now)
    if auth["expires_at"] - auth["issued_at"] > MAX_PROVIDER_RECEIPT_TTL_SECONDS or auth["expires_at"] <= auth["issued_at"]:
        raise ProviderAuthenticationError("provider receipt validity window is invalid")
    if t > auth["expires_at"]:
        raise ProviderAuthenticationError("provider receipt has expired")
    if auth["issued_at"] > t + _CLOCK_SKEW_SECONDS:
        raise ProviderAuthenticationError("provider receipt is issued in the future")


def _verify_ed25519_receipt(current, outcome, record, public_keyring, now):
    """Ed25519-only path (audit F-04.1). No HMAC fallback; the verifier holds public keys only."""
    auth = record.get("authentication")
    if auth is None:
        raise ProviderAuthenticationError("provider receipt is not authenticated; observation is non-authoritative")
    if not isinstance(auth, dict) or set(auth) != set(_ed.ED25519_AUTH_FIELDS):
        raise ProviderAuthenticationError("Ed25519 provider receipt authentication schema mismatch "
                                          "(Ed25519 required for this provider)")
    if (auth["type"] != _ed.ED25519_RECEIPT_TYPE or auth["algorithm"] != _ed.ED25519_ALGORITHM
            or not isinstance(auth["key_id"], str)
            or not isinstance(auth["receipt_id"], str) or not _PROVIDER_RECEIPT_ID.fullmatch(auth["receipt_id"])
            or any(not _is_finite_number(auth[k]) for k in ("issued_at", "expires_at"))):
        raise ProviderAuthenticationError("Ed25519 provider receipt authentication is malformed")
    if not isinstance(public_keyring, _ed.ProviderPublicKeyring):
        raise ProviderAuthenticationError("observation requires a deployment-supplied Ed25519 public keyring")
    for key in ("contract_id", "permit_id"):
        if auth[key] != current[key]:
            raise ProviderAuthenticationError(f"provider receipt {key} binding mismatch")
    # Every signed field is rebuilt from trusted effect state + the exact raw observation.
    payload = _ed.ed25519_payload(
        key_id=auth["key_id"], receipt_id=auth["receipt_id"], effect_id=current["effect_id"],
        contract_id=current["contract_id"], permit_id=current["permit_id"], attempt_id=current["attempt_id"],
        provider=current["provider"], provider_operation_id=record["provider_operation_id"], outcome=outcome,
        observation=record["observation"], issued_at=auth["issued_at"], expires_at=auth["expires_at"],
        store_id=current["store_id"])
    try:
        public_keyring.verify(current["provider"], auth["key_id"], auth["signature"], payload)
    except ValueError as exc:
        raise ProviderAuthenticationError(str(exc)) from exc
    _check_validity_window(auth, now)
    return auth


def _verify_provider_receipt(current, outcome, record, keyring, now, public_keyring=None):
    if not isinstance(current.get("store_id"), str) or not STORE_ID_RE.fullmatch(current["store_id"]):
        raise ProviderAuthenticationError("effect is not bound to an authority store; receipt cannot be verified")
    public_keyring = _ed25519_keyring(public_keyring)
    provider = current["provider"]
    if provider in _ed.ED25519_REQUIRED_PROVIDERS or (public_keyring is not None and provider in public_keyring):
        return _verify_ed25519_receipt(current, outcome, record, public_keyring, now)
    auth = record.get("authentication")
    if auth is None:
        raise ProviderAuthenticationError("provider receipt is not authenticated; observation is non-authoritative")
    if not isinstance(auth, dict) or set(auth) != set(_PROVIDER_AUTH_FIELDS):
        raise ProviderAuthenticationError("provider receipt authentication schema mismatch")
    if (auth["type"] != PROVIDER_RECEIPT_TYPE or auth["algorithm"] != "HMAC-SHA256"
            or not isinstance(auth["receipt_id"], str) or not _PROVIDER_RECEIPT_ID.fullmatch(auth["receipt_id"])
            or not isinstance(auth["signature"], str)
            or any(not _is_finite_number(auth[k]) for k in ("issued_at", "expires_at"))):
        raise ProviderAuthenticationError("provider receipt authentication is malformed")
    if keyring is not None and type(keyring) is not ProviderKeyring:
        raise ProviderAuthenticationError("observation requires a deployment-supplied trusted provider keyring")
    keyring = _deployment_trust_root(keyring, ProviderKeyring.from_env(), "observation (trusted provider keyring)",
                                     ProviderAuthenticationError)
    # The key is selected by the DISPATCHED provider, never by a claim in the receipt.
    try:
        secret = keyring.secret_for(current["provider"], PROVIDER_RECEIPT_SCOPE)
    except TransitionError as exc:
        raise ProviderAuthenticationError(str(exc)) from exc
    for key in ("contract_id", "permit_id"):
        if auth[key] != current[key]:
            raise ProviderAuthenticationError(f"provider receipt {key} binding mismatch")
    body = provider_receipt_body(
        receipt_id=auth["receipt_id"], effect_id=current["effect_id"], contract_id=current["contract_id"],
        permit_id=current["permit_id"], attempt_id=current["attempt_id"], provider=current["provider"],
        provider_operation_id=record["provider_operation_id"], outcome=outcome,
        observation=record["observation"], issued_at=auth["issued_at"], expires_at=auth["expires_at"],
        store_id=current["store_id"])
    if not hmac.compare_digest(auth["signature"], provider_receipt_signature(secret, body)):
        raise ProviderAuthenticationError("provider receipt signature is invalid or not bound to this "
                                          "effect/attempt/outcome/observation")
    _check_validity_window(auth, now)
    return auth


def mint_observation_evidence(effect_id, attempt_id, provider, provider_operation_id, observation):
    """AIOS-owned evidence envelope, minted only at the observe() boundary."""
    raw_digest = observation_digest(observation)
    return EvidenceRecord(
        evidence_id="EV-" + hashlib.sha256(f"{effect_id}:{attempt_id}:{raw_digest}".encode("utf-8")).hexdigest()[:24],
        level="OBSERVED",
        source_ref=f"provider://{provider}/{provider_operation_id}",
        claim="provider returned a bounded execution observation",
        run_id=attempt_id,
        provider=provider,
        artifact_ref=raw_digest,
    ).as_record()


def observe(aios_dir, effect_id, actor, outcome, provider_observation, *, provider_keyring=None, now=None,
            provider_public_keyring=None):
    """The ONLY path into OBSERVED_SUCCESS / OBSERVED_FAILURE.

    The submitted observation is untrusted. It becomes authoritative only if
    its ``authentication`` is a valid receipt signature by the dispatched
    provider's deployment-registered key, bound to this effect, contract,
    permit, attempt, provider operation, outcome and the exact raw
    observation. Otherwise ``ProviderAuthenticationError`` is raised and the
    effect is not changed. AIOS then mints its own evidence envelope; a
    caller-supplied ``evidence`` record is accepted only if identical to it.
    """
    _refuse_caller_clock(now)
    if outcome not in ("OBSERVED_SUCCESS", "OBSERVED_FAILURE"):
        raise ValueError("invalid observation outcome")
    if not isinstance(provider_observation, dict) or not provider_observation:
        raise ValueError("provider_observation must be a non-empty dict")
    extra = set(provider_observation) - _OBSERVATION_KEYS
    if extra:
        raise ValueError(f"provider_observation contains unsupported fields: {sorted(extra)}")
    current, _contract = _load_owned_effect(aios_dir, effect_id, actor, "observation")
    if current.get("state") not in {"DISPATCHED", "UNKNOWN"}:
        raise TransitionError("observation requires a DISPATCHED or same-attempt Gateway UNKNOWN effect")
    if current.get("state") == "UNKNOWN" and current.get("gateway_attempt_id") is None:
        raise TransitionError("late observation after UNKNOWN requires a Gateway-bound attempt")
    attempt_id = provider_observation.get("attempt_id")
    provider = provider_observation.get("provider")
    if attempt_id != current.get("attempt_id"):
        raise TransitionError("observation attempt does not match dispatched attempt")
    if provider != current.get("provider"):
        raise TransitionError("observation provider does not match dispatched provider")
    if provider_observation.get("effect_id") != effect_id:
        raise TransitionError("observation effect does not match effect")
    if current.get("gateway_attempt_id") is not None:
        if provider_observation.get("gateway_attempt_id") != current.get("gateway_attempt_id"):
            raise TransitionError("observation Gateway attempt binding mismatch")
    elif provider_observation.get("gateway_attempt_id") is not None:
        raise TransitionError("non-Gateway effect cannot accept a Gateway attempt assertion")
    raw = provider_observation.get("observation")
    if not isinstance(raw, dict) or not raw:
        raise ValueError("observation requires a non-empty raw provider observation")
    try:
        encoded = json.dumps(raw, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"raw provider observation is malformed: {exc}") from exc
    if len(encoded) > MAX_OBSERVATION_BYTES:
        raise ValueError("raw provider observation exceeds size limit")
    operation_id = provider_observation.get("provider_operation_id")
    if not isinstance(operation_id, str) or not operation_id.strip():
        raise ValueError("provider_operation_id must be a non-empty string")
    minted = mint_observation_evidence(effect_id, attempt_id, provider, operation_id, raw)
    supplied = provider_observation.get("evidence")
    if supplied is not None:
        if not isinstance(supplied, dict) or not verify_evidence(supplied):
            raise ValueError("observation requires a valid AIOS evidence record")
        if supplied.get("provider") != provider:
            raise ValueError("evidence provider does not match effect provider")
        if supplied.get("run_id") != current.get("attempt_id"):
            raise ValueError("evidence run_id is not bound to the current attempt")
        if supplied.get("artifact_ref") != minted["artifact_ref"]:
            raise ValueError("evidence artifact_ref is not bound to the provider observation")
        if canonical_json(supplied) != canonical_json(minted):
            raise ValueError("supplied evidence is not the AIOS-minted envelope for this observation")
    # Acceptance-time validation: the expiry check runs here, at one instant
    # that is also recorded durably as the L6 acceptance time (N-1).
    accepted_at = _trusted_now()
    auth = _verify_provider_receipt(current, outcome, provider_observation, provider_keyring, accepted_at,
                                    provider_public_keyring)
    record = {
        "provider": provider, "provider_operation_id": operation_id, "effect_id": effect_id,
        "attempt_id": attempt_id, "observation": raw, "provider_authentication": dict(auth),
        "evidence": minted, "evidence_authority": EVIDENCE_AUTHORITY, "accepted_at": accepted_at,
    }
    # One-time consumption: the ledger entry and the state transition are one
    # journaled L5 batch (atomic under crash) guarded by create-once + effect CAS.
    ledger_rel = _receipt_consumption_rel(auth["receipt_id"])
    if os.path.lexists(os.path.join(aios_dir, ledger_rel)):
        raise ProviderAuthenticationError("provider receipt has already been consumed")
    ledger = _receipt_consumption_record(current, outcome, provider_observation, auth, accepted_at)
    return _commit_transition(aios_dir, current, actor, outcome, {"provider_observation": record},
                              extra_payloads=[(ledger_rel, ledger)],
                              extra_checks=[_expect_unchanged(ledger_rel, None)])


__all__ = ["STATES", "create_effect", "transition", "dispatch", "retry_dispatch", "unknown", "observe",
           "issue_retry_authorization", "observation_digest", "mint_observation_evidence",
           "RetryIssuerKeyring", "ProviderKeyring", "ProviderAuthenticationError", "provider_receipt_body",
           "provider_receipt_signature", "PROVIDER_RECEIPT_SCOPE", "RETRY_AUTH_DIR", "RETRY_APPROVE_SCOPE", "RETRY_KEYRING_ENV",
           "bind_try_operation_request", "gateway_retry_dispatch", "validate_persisted_effect",
           "read_validated_effect", "revoke_retry_authorization", "RETRY_REVOCATION_DIR",
           "record_terminal_decision", "read_terminal_decision", "TerminalDecisionConflict",
           "TERMINAL_DECISION_DIR"]
