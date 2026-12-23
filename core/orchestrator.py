"""Central governed execution bridge."""
from __future__ import annotations
import hashlib
import os
import json
from copy import deepcopy
from dataclasses import dataclass, replace
from typing import Any, Callable, Mapping
from .authority import authorize, load_contract
from .durable_loop import Executor, LoopPolicy, StateStore, run_durable_loop
from .effect_authority import (
    TerminalDecisionConflict,
    TransitionError,
    create_effect,
    read_terminal_decision,
    read_validated_effect,
    record_terminal_decision,
)
from .mutation import canonical_json
from .anchor import GOVERNED_TERMINAL_STATUSES, AnchorClient, AnchorError, GovernedAnchor
from .authority_store import StoreIdentityError, load_store_identity
from .wal_state_store import StateVersionConflict as StateVersionConflictError
from .runtime import ProviderAdapter, execute

# B2 (H-04): deterministic execution identity.
#   execution_id         = "EX-" + sha256(canonical_json({"v": 1, "contract_id", "actor"}))
#   logical_operation_id = f"{execution_id}:step:{step}"   (step = protected durable counter)
#   effect_id            = existing L6 formula (core.effect_authority._id), recomputed here
#   attempt_id           = f"{effect_id}:attempt:1"       (B2 supports attempt 1 only)
# Only AIOS derives these values; deciders, verifiers and resume inputs cannot supply them.
IDENTITY_VERSION = 1
_IDENTITY_FIELDS = ("execution_id", "identity_version", "actor")


def _require_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"{label} must be a non-empty string without surrounding whitespace")
    return value


def _sha256(value: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_json(dict(value)).encode("utf-8")).hexdigest()


def derive_execution_id(contract_id: str, actor: str) -> str:
    """One authorized contract and actor identify exactly one logical execution (D1)."""
    _require_text(contract_id, "contract_id")
    _require_text(actor, "actor")
    return "EX-" + _sha256({"v": IDENTITY_VERSION, "contract_id": contract_id, "actor": actor})


def derive_operation_identity(contract_id: str, actor: str, step: int) -> dict[str, Any]:
    """Derive the full identity chain for one durable step."""
    if not isinstance(step, int) or isinstance(step, bool) or step < 0:
        raise ValueError("step must be a non-negative integer")
    execution_id = derive_execution_id(contract_id, actor)
    logical_operation_id = f"{execution_id}:step:{step}"
    # D4: recompute the existing L6 effect id formula; L6 itself is not modified.
    effect_id = "EF-" + _sha256({"contract_id": contract_id, "logical_operation_id": logical_operation_id, "actor": actor})
    return {
        "execution_id": execution_id,
        "logical_operation_id": logical_operation_id,
        "effect_id": effect_id,
        "attempt_id": f"{effect_id}:attempt:1",
        "step": step,
    }


def _contract_has_l6_effects(aios_dir: str, contract_id: str) -> bool:
    """Read-only: does any L6 effect record already exist for this contract?

    Legacy states keyed effects by decider-chosen ids, so the derived id alone
    cannot prove that no effect happened. Any unreadable, unlistable or
    unidentifiable record fails closed (True): ownership must be proven foreign.
    """
    directory = os.path.join(aios_dir, "effects")
    if not os.path.exists(directory):
        return False
    if not os.path.isdir(directory):
        return True
    try:
        names = os.listdir(directory)
    except OSError:
        return True
    for name in names:
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(directory, name), encoding="utf-8") as fh:
                record = json.load(fh)
        except (OSError, ValueError):
            return True
        if not isinstance(record, Mapping):
            return True
        owner = record.get("contract_id")
        if not isinstance(owner, str) or not owner.strip() or owner == contract_id:
            return True
    return False


# --- WS-A: reader-side verification of governed terminal state (D8a, I8.2/I8.3)
#
# A governed PASS is accepted only when every step it claims is backed by a
# validated L6 OBSERVED_SUCCESS record of the deterministically derived
# effect, in THIS authority store. L3 data that L6 cannot reconstruct is never
# acted upon: a mismatch is persisted as BLOCKED with a repair obligation and
# never upgraded. This is reader-side only; writer-side integrity of L3 (D8b)
# needs F7 key custody or OS isolation and stays OPEN.

ANCHOR_REASON = "GOVERNED_STATE_NOT_CONTINUOUS_WITH_ANCHOR"
L6_BACKING_REASON = "GOVERNED_STATE_NOT_BACKED_BY_L6"


class GovernedStateConflict(RuntimeError):
    """A governed CAS write lost against a concurrent writer; nothing was written."""


class GovernedStateMismatch(ValueError):
    """Persisted L3 governed state is not reconstructible from L6."""


def _load_l6_effect(aios_dir: str, effect_id: str) -> Mapping[str, Any] | None:
    try:
        return read_validated_effect(aios_dir, effect_id)
    except (TransitionError, PermissionError, ValueError, OSError) as exc:
        raise GovernedStateMismatch(f"L6 effect {effect_id} failed validation: {exc}") from exc


def verify_governed_l6_backing(aios_dir: str, contract_id: str, actor: str, permit_id: str,
                               state: Mapping[str, Any], max_steps: int) -> None:
    """Raise ``GovernedStateMismatch`` unless L3 ``state`` is backed by L6.

    * every completed step k < state.step has a validated, store-bound L6
      effect derive(contract, actor, k) in OBSERVED_SUCCESS whose effect and
      attempt ids equal the ones recorded in history (I8.2);
    * no L6 effect exists for any derived step k > state.step (rollback of L3
      to an older genuine snapshot or deleted history, I8.3);
    * a record at k == state.step is tolerated as crash residue only while
      RUNNING. A terminal PASS must have no L6 record at that step.
    """
    step = state.get("step", 0)
    if not isinstance(step, int) or isinstance(step, bool) or step < 0:
        raise GovernedStateMismatch("persisted step is invalid")
    history = state.get("history", [])
    if not isinstance(history, list) or len(history) != step:
        raise GovernedStateMismatch("persisted history length does not equal the durable step")
    for k in range(step):
        identity = derive_operation_identity(contract_id, actor, k)
        effect = _load_l6_effect(aios_dir, identity["effect_id"])
        if effect is None:
            raise GovernedStateMismatch(f"step {k} has no L6 effect record")
        for key, value in (("contract_id", contract_id), ("actor", actor), ("permit_id", permit_id),
                           ("logical_operation_id", identity["logical_operation_id"])):
            if effect.get(key) != value:
                raise GovernedStateMismatch(f"step {k} L6 effect {key} binding mismatch")
        if effect.get("state") != "OBSERVED_SUCCESS":
            raise GovernedStateMismatch(f"step {k} L6 effect is {effect.get('state')}, not OBSERVED_SUCCESS")
        entry = history[k]
        action = entry.get("action") if isinstance(entry, Mapping) else None
        if (not isinstance(entry, Mapping) or entry.get("step") != k + 1 or not isinstance(action, Mapping)
                or action.get("effect_id") != identity["effect_id"]
                or action.get("attempt_id") != effect.get("attempt_id")):
            raise GovernedStateMismatch(f"history[{k}] does not match the L6 effect of step {k}")
    # A terminal PASS claims that no further operation is in progress.
    # An L6 record at k == state.step is therefore unaccounted work, not
    # permissible crash residue. RUNNING may retain that current-step residue
    # for explicit reconciliation, but PASS must not.
    if state.get("status") == "PASS":
        terminal_identity = derive_operation_identity(contract_id, actor, step)
        if _load_l6_effect(aios_dir, terminal_identity["effect_id"]) is not None:
            raise GovernedStateMismatch(
                f"L6 effect exists at terminal PASS step {step}; L3 PASS does not account for it"
            )
    for k in range(step + 1, max(max_steps, step + 1) + 1):
        if _load_l6_effect(aios_dir, derive_operation_identity(contract_id, actor, k)["effect_id"]) is not None:
            raise GovernedStateMismatch(f"L6 effect exists for step {k} beyond the durable step {step}")


# --- D8b-A: L3 <-> L6 terminal decision binding ------------------------------

def terminal_history_digest(state: Mapping[str, Any]) -> str:
    """Digest of what the caller verifier decided at each completed step, bound
    to the step's L6 effect/attempt. Recomputed from L3 on every resume."""
    entries = []
    for entry in state.get("history", []) or []:
        action = entry.get("action") if isinstance(entry, Mapping) else None
        entries.append({
            "step": entry.get("step") if isinstance(entry, Mapping) else None,
            "verification": entry.get("verification") if isinstance(entry, Mapping) else None,
            "effect_id": action.get("effect_id") if isinstance(action, Mapping) else None,
            "attempt_id": action.get("attempt_id") if isinstance(action, Mapping) else None,
        })
    return _sha256({"v": 1, "history": entries})


def terminal_evidence_digest(state: Mapping[str, Any]) -> str:
    return _sha256({"v": 1, "status": state.get("status"), "step": state.get("step"),
                    "terminal_evidence": state.get("terminal_evidence")})


def caller_verification_evidence(state: Mapping[str, Any]) -> dict[str, Any]:
    """D8b r3 P0-3: the caller verifier's outcome for a terminal L3 state, as
    the L6 decision records it. ``verified`` is True only for an explicit
    boolean acceptance in the terminal evidence; anything else is False."""
    evidence = state.get("terminal_evidence")
    verification = evidence.get("verification") if isinstance(evidence, Mapping) else None
    verified = isinstance(verification, Mapping) and verification.get("verified") is True
    return {"verified": verified,
            "evidence_digest": _sha256({"v": 1, "verification": verification if isinstance(verification, Mapping)
                                        else None})}


def terminal_cause(state: Mapping[str, Any], max_steps: int) -> dict[str, str]:
    """D8b v4.2 (E1): the cause of a terminal L3 state, recorded in L6.

    Deterministic over the state: PASS is only ever VERIFIED_PASS (L6 also
    requires the caller verifier's explicit acceptance); an authority repair
    obligation, an explicit verifier rejection, a block reason and budget
    exhaustion are told apart; anything else is the terminal evaluator's own
    choice (POLICY_TERMINAL). ``detail_digest`` binds the block reason text."""
    status = state.get("status")
    evidence = state.get("terminal_evidence")
    verification = evidence.get("verification") if isinstance(evidence, Mapping) else None
    if status == "PASS":
        kind = "VERIFIED_PASS"
    elif isinstance(state.get("repair_obligation"), Mapping):
        kind = "AUTHORITY_BLOCK"
    elif isinstance(verification, Mapping) and verification.get("verified") is False:
        kind = "VERIFIER_REJECTED"
    elif state.get("block_reason"):
        kind = "EXECUTION_FAILURE"
    elif isinstance(state.get("step"), int) and state.get("step") >= max_steps:
        kind = "BUDGET_EXHAUSTED"
    else:
        kind = "POLICY_TERMINAL"
    return {"kind": kind, "detail_digest": _sha256({"v": 1, "kind": kind, "status": status,
                                                    "block_reason": state.get("block_reason")})}


def _completed_effect_ids(contract_id: str, actor: str, step: int) -> list[str]:
    return [derive_operation_identity(contract_id, actor, k)["effect_id"] for k in range(step)]


def verify_terminal_decision(aios_dir: str, contract_id: str, actor: str, permit_id: str,
                             state: Mapping[str, Any], *, max_steps: int) -> None:
    """Raise ``GovernedStateMismatch`` unless L3 agrees with the L6 terminal decision.

    * PASS requires an L6 PASS decision for this execution whose step, effects,
      history digest and terminal-evidence digest equal those recomputed from L3;
    * RUNNING is refused once any terminal decision exists (L6 wins; L3 lags or
      was rolled back);
    * other terminal states are never upgraded and are not checked here.
    """
    execution_id = derive_execution_id(contract_id, actor)
    try:
        decision = read_terminal_decision(aios_dir, execution_id)
    except (TransitionError, PermissionError, ValueError, OSError) as exc:
        raise GovernedStateMismatch(f"L6 terminal decision failed validation: {exc}") from exc
    status = state.get("status", "RUNNING")
    if status == "RUNNING":
        if decision is not None:
            raise GovernedStateMismatch(
                f"L6 already recorded terminal {decision['status']} for this execution; L3 is not terminal")
        return
    # D8b r3: every terminal L3 state (not only PASS) must equal the L6 decision,
    # including the caller verifier's outcome; recovery re-evaluates the same
    # predicates the live path used, so INCONCLUSIVE/BLOCKED can never be
    # promoted by editing L3.
    if decision is None:
        raise GovernedStateMismatch(f"L3 {status} has no L6 terminal decision")
    step = state.get("step")
    expected = {"status": status, "step": step, "contract_id": contract_id, "permit_id": permit_id, "actor": actor,
                "effect_ids": _completed_effect_ids(contract_id, actor, step) if isinstance(step, int)
                and not isinstance(step, bool) else None,
                "history_digest": terminal_history_digest(state),
                "terminal_evidence_digest": terminal_evidence_digest(state),
                "caller_verification": caller_verification_evidence(state),
                # F-04 (v4.2): the cause is re-derived from authoritative L3, never
                # trusted because the stored one is well formed.
                "terminal_cause": terminal_cause(state, max_steps)}
    for key, value in expected.items():
        if decision.get(key) != value:
            raise GovernedStateMismatch(f"L3 {status} does not match the L6 terminal decision ({key})")
    if status == "PASS" and decision["caller_verification"].get("verified") is not True:
        raise GovernedStateMismatch("L6 PASS decision lacks caller verification acceptance")


class _VersionedStore:
    """Governed CAS adapter (WS-A, H-02/I-VR(i)).

    Writes through ``save_if`` against the version observed at the last
    load, so a concurrent governed writer is detected instead of being
    silently overwritten. Stores without both CAS methods are rejected.
    """

    def __init__(self, inner: StateStore, before_save: Callable[[Mapping[str, Any]], None] | None = None,
                 anchor: GovernedAnchor | None = None,
                 terminal_lookup: Callable[[Mapping[str, Any]], Mapping[str, Any] | None] | None = None):
        self._inner = inner
        self._before_save = before_save
        self._anchor = anchor
        self._terminal_lookup = terminal_lookup
        load_versioned = getattr(inner, "load_versioned", None)
        save_if = getattr(inner, "save_if", None)
        if not callable(load_versioned) or not callable(save_if):
            raise TypeError(
                "governed execution requires a CAS-capable state store "
                "(load_versioned and save_if); refusing non-CAS persistence"
            )
        self._version: int | None = None

    def load(self) -> Mapping[str, Any] | None:
        state, version = self._inner.load_versioned()
        self._version = self._check_version(version, "version")
        return state

    @staticmethod
    def _check_version(version: Any, label: str) -> int:
        if not isinstance(version, int) or isinstance(version, bool) or version < 0:
            raise TypeError(f"CAS state store returned an invalid {label}")
        return version

    def save(self, state: Mapping[str, Any]) -> None:
        if self._version is None:
            _state, version = self._inner.load_versioned()
            self._version = self._check_version(version, "version")
        if self._before_save is not None:
            self._before_save(state)  # D8b-A: L6 terminal decision precedes the L3 claim
        prepared = None
        if self._anchor is not None:
            # D8b-C write-ahead: anchor the next state's digest (and its L6
            # decision) BEFORE the local write, confirm it after. With a WAL
            # store the exact record is prepared first so the anchor binds its
            # head (v4.2 P0-B) and the local write appends exactly that record.
            decision = self._terminal_lookup(state) if self._terminal_lookup else None
            prepare_save = getattr(self._inner, "prepare_save_if", None)
            if callable(prepare_save) and getattr(self._inner, "wal", None) is not None:
                prepared = prepare_save(state, self._version)
            self._anchor.prepare(self._inner, self._version + 1, state, decision, wal_record=prepared)
        try:
            if prepared is not None:
                result = self._inner.commit_prepared(prepared, self._version)
            else:
                result = self._inner.save_if(state, self._version)
            if result is False:  # store reports a lost CAS by return value
                raise GovernedStateConflict(
                    f"governed state version conflict at version {self._version}; nothing written")
            new_version = self._check_version(result, "version after save_if")
            if new_version != self._version + 1:
                raise TypeError("CAS state store returned a non-successor version after save_if")
        except (GovernedStateConflict, StateVersionConflictError):
            if self._anchor is not None:
                self._anchor.abort()  # nothing was written locally (non-terminal only; v4.2)
            raise
        self._version = new_version
        if self._anchor is not None:
            self._anchor.confirm(self._inner, new_version)


def _is_fresh_legacy_state(state: Mapping[str, Any]) -> bool:
    return (
        state.get("step", 0) == 0
        and not isinstance(state.get("step"), bool)
        and state.get("status", "RUNNING") == "RUNNING"
        and not state.get("history")
        and state.get("in_flight_attempt") is None
        and "terminal_evidence" not in state
    )

@dataclass(frozen=True)
class GovernedRuntimeExecutor(Executor):
    aios_dir: str
    contract_id: str
    permit_id: str
    actor: str
    adapter: ProviderAdapter
    observer: Callable[[Mapping[str, Any]], Any]
    decider: Callable[[Any, Mapping[str, Any]], Any]
    verifier: Callable[[Any, Mapping[str, Any]], Any]
    def observe(self, state: Mapping[str, Any]) -> Any: return self.observer(deepcopy(state))
    def decide(self, observation: Any, state: Mapping[str, Any]) -> Any: return self.decider(deepcopy(observation), deepcopy(state))
    def act(self, decision: Any, state: Mapping[str, Any]) -> Any:
        if not isinstance(decision, Mapping): raise ValueError("runtime decision must be a mapping")
        if not isinstance(state, Mapping): raise ValueError("runtime state must be a mapping")
        # B2: identity comes from the authorized execution context and the
        # protected durable step, never from the decider.
        expected_execution_id = derive_execution_id(self.contract_id, self.actor)
        if state.get("execution_id") != expected_execution_id or state.get("identity_version") != IDENTITY_VERSION:
            raise ValueError("execution identity is missing or does not match the governing authority")
        identity = derive_operation_identity(self.contract_id, self.actor, state.get("step"))
        operation_id = identity["logical_operation_id"]
        supplied = decision.get("logical_operation_id")
        if supplied is not None and supplied != operation_id:
            raise ValueError("decider may not choose logical_operation_id; it is derived from the protected execution identity")
        planned = create_effect(self.aios_dir, self.contract_id, operation_id, self.actor, self.permit_id, "external_effect")
        if not isinstance(planned, Mapping):
            raise ValueError("L6 effect identity is missing")
        for key, value in (("effect_id", identity["effect_id"]), ("logical_operation_id", operation_id),
                           ("contract_id", self.contract_id), ("actor", self.actor), ("permit_id", self.permit_id)):
            if planned.get(key) != value:
                raise ValueError(f"L6 effect identity mismatch: {key}")
        if planned.get("state") != "PLANNED":
            # Attempt 1 only: never replay, never retry automatically.
            raise RuntimeError("logical operation already has a non-planned effect; explicit reconciliation required")
        result = execute(self.aios_dir, self.contract_id, self.permit_id, operation_id, self.actor, self.adapter)
        if not isinstance(result, Mapping):
            raise ValueError("L6 effect identity is missing from runtime result")
        if result.get("effect_id") != identity["effect_id"]:
            raise ValueError("L6 effect identity mismatch in runtime result: effect_id")
        if result.get("attempt_id") != identity["attempt_id"] or result.get("attempt") != 1:
            raise ValueError("L6 effect identity mismatch in runtime result: attempt")
        if "provider_observation" in result:
            return {**deepcopy(dict(result)), "evidence": deepcopy(result["provider_observation"])}
        return result
    def verify(self, action_result: Any, state: Mapping[str, Any]) -> Any: return self.verifier(deepcopy(action_result), deepcopy(state))

# B3.1: LoopPolicy fields the governed path sets itself. Every other field is
# preserved from the caller via dataclasses.replace(). Order matters only for
# readability; tests pin this set against dataclasses.fields(LoopPolicy)
# and against the keyword arguments passed to replace() below.
GOVERNED_POLICY_OVERRIDES = (
    "resume_validator",          # governed validate_resume, then caller (reject only)
    "policy_digest",             # from the governing contract
    "terminal_states",           # from the governing contract
    "intent_identity",           # B2 derived identity; caller value is rejected
    "require_execution_receipt", # forced False until B3.2
)


def run_governed_execution(*, executor: GovernedRuntimeExecutor, store: StateStore, policy: LoopPolicy) -> Mapping[str, Any]:
    """Run/resume the single AIOS durable loop with authority-bound state."""
    authorize(executor.aios_dir, executor.contract_id, executor.permit_id)
    contract = load_contract(executor.aios_dir, executor.contract_id)
    if policy.policy_digest != contract["policy_digest"]:
        raise PermissionError("execution policy digest does not match governing contract")
    if policy.max_steps > contract["max_attempts"]:
        raise PermissionError("execution budget exceeds governing contract max_attempts")
    governing_terminal_states = frozenset(contract["terminal_states"])
    if not governing_terminal_states:
        raise PermissionError("governing execution must define terminal states")
    if policy.terminal_states != governing_terminal_states:
        raise PermissionError("execution terminal states do not match governing contract")
    if not governing_terminal_states <= GOVERNED_TERMINAL_STATUSES:
        # D8b v4.2: L6 and the anchor only record PASS / BLOCKED / INCONCLUSIVE.
        # A custom terminal status could never be recorded as an L6 decision, so
        # it is refused before any effect runs (fail closed, not UNKNOWN later).
        raise PermissionError("governed terminal states must be a subset of "
                              + ", ".join(sorted(GOVERNED_TERMINAL_STATUSES)))
    if policy.failure_state not in governing_terminal_states:
        raise PermissionError("execution failure state is not authorized by governing contract")
    if policy.budget_exhaustion_state not in governing_terminal_states:
        raise PermissionError("budget exhaustion state is not authorized by governing contract")

    execution_id = derive_execution_id(executor.contract_id, executor.actor)

    def verify_identity(state: Mapping[str, Any]) -> None:
        if state.get("identity_version") != IDENTITY_VERSION: raise ValueError("persisted execution identity version is missing or unsupported")
        if state.get("actor") != executor.actor: raise ValueError("persisted execution identity actor does not match execution context")
        if state.get("execution_id") != execution_id: raise ValueError("persisted execution identity does not match execution context")

    def validate_resume(state: Mapping[str, Any]) -> None:
        if state.get("contract_id") != executor.contract_id: raise ValueError("persisted contract binding does not match execution context")
        if state.get("permit_id") != executor.permit_id: raise ValueError("persisted permit binding does not match execution context")
        # B2: recompute and verify; persisted identity is never trusted as input.
        if state.get("identity_version") != IDENTITY_VERSION: raise ValueError("persisted execution identity version is missing or unsupported")
        if state.get("actor") != executor.actor: raise ValueError("persisted execution identity actor does not match execution context")
        if state.get("execution_id") != execution_id: raise ValueError("persisted execution identity does not match execution context")
        authorize(executor.aios_dir, executor.contract_id, executor.permit_id)

    # B3.1: receipt-governed execution is enabled only with B3.2/B3.3. Until then
    # a caller may not switch it on: the governed path has no authoritative
    # receipt producer yet, so a caller validator would be the only authority.
    if policy.require_execution_receipt:
        raise PermissionError("governed receipt mode is not enabled until B3.2; caller may not enable require_execution_receipt")

    # B3.1 follow-up: execution identity is derived from (contract_id, actor, step)
    # only (B2). A caller-supplied intent_identity is refused, never silently
    # replaced, and the refusal happens before any state load or L6 effect.
    if policy.intent_identity is not None:
        raise PermissionError("governed execution identity is derived by B2; caller may not supply intent_identity")

    caller_resume_validator = policy.resume_validator

    def governed_then_caller_resume(state: Mapping[str, Any]) -> None:
        # Governed authority first; the caller may only add rejection.
        validate_resume(state)
        if caller_resume_validator is not None:
            if caller_resume_validator(deepcopy(dict(state))) is not None:
                raise ValueError("caller resume_validator must return None or raise to reject")

    # B3.1 (H-01): preserve every caller field; override only governed authority.
    bound_policy = replace(
        policy,
        resume_validator=governed_then_caller_resume,
        policy_digest=contract["policy_digest"],
        terminal_states=governing_terminal_states,
        intent_identity=lambda state, step: derive_operation_identity(executor.contract_id, executor.actor, step),
        require_execution_receipt=False,
    )
    identity = {"execution_id": execution_id, "identity_version": IDENTITY_VERSION, "actor": executor.actor}
    def record_terminal(state: Mapping[str, Any]) -> None:
        """D8b-A: no L3 terminal state is persisted unless THIS execution's L6
        decision for it is durably recorded and reads back validated. Every
        failure or conflict propagates and aborts the L3 write (fail closed),
        whatever the terminal status."""
        status = state.get("status")
        if status not in governing_terminal_states:
            return
        if state.get("contract_id") != executor.contract_id or state.get("permit_id") != executor.permit_id:
            raise TransitionError("refusing to persist a terminal L3 state that is not bound to this execution")
        legacy = not any(field in state for field in _IDENTITY_FIELDS)
        if not legacy and (state.get("execution_id") != execution_id
                           or state.get("identity_version") != IDENTITY_VERSION or state.get("actor") != executor.actor):
            raise TransitionError("refusing to persist a terminal L3 state that is not bound to this execution")
        # A legacy state (no identity fields) under this contract and permit is
        # this execution: its identity is derived from (contract_id, actor).
        step = state.get("step", 0)
        record_terminal_decision(
            executor.aios_dir, execution_id=execution_id, contract_id=executor.contract_id,
            permit_id=executor.permit_id, actor=executor.actor, status=status, step=step,
            effect_ids=_completed_effect_ids(executor.contract_id, executor.actor, step),
            history_digest=terminal_history_digest(state), terminal_evidence_digest=terminal_evidence_digest(state),
            caller_verification=caller_verification_evidence(state),
            terminal_cause=terminal_cause(state, bound_policy.max_steps))

    def unpersisted_block(reason: str, state: Mapping[str, Any] | None) -> Mapping[str, Any]:
        result = deepcopy(dict(state)) if state else {
            "contract_id": executor.contract_id, "permit_id": executor.permit_id, **identity}
        result.update({"status": bound_policy.failure_state, "block_reason": reason, "persisted": False})
        return result

    # D8b-C: the external anchor is mandatory for governed execution. Without
    # one, or when local L3/L6 do not continue what it recorded, fail closed
    # before anything is read as authoritative or written.
    raw_store = store
    try:
        raw_store.load_versioned  # noqa: B018 - CAS capability is enforced by _VersionedStore
        client = AnchorClient.from_environment()
        try:
            store_id = load_store_identity(executor.aios_dir, create=True)
        except StoreIdentityError as exc:
            raise AnchorError(f"authority store identity unavailable: {exc}") from exc
        anchor = GovernedAnchor(client, store_id, execution_id, executor.aios_dir)
        anchor.read_decision = lambda: read_terminal_decision(executor.aios_dir, execution_id)
    except AttributeError:
        anchor = None  # non-CAS store: _VersionedStore refuses it below
    except AnchorError as exc:
        return unpersisted_block(f"{ANCHOR_REASON}: {exc}", None)

    def terminal_lookup(state: Mapping[str, Any]) -> Mapping[str, Any] | None:
        if state.get("status") not in governing_terminal_states:
            return None
        return read_terminal_decision(executor.aios_dir, execution_id)

    store = _VersionedStore(raw_store, before_save=record_terminal, anchor=anchor, terminal_lookup=terminal_lookup)
    if anchor is not None:
        try:
            local_state, local_version = raw_store.load_versioned()
            try:
                local_decision = read_terminal_decision(executor.aios_dir, execution_id)
            except TransitionError as exc:
                raise AnchorError(f"L6 terminal decision unreadable: {exc}") from exc
            anchor.verify_continuity(raw_store, local_state, local_version, local_decision)
        except AnchorError as exc:
            return unpersisted_block(f"{ANCHOR_REASON}: {exc}", None)

    def block_unbacked(state: dict[str, Any], exc: Exception) -> Mapping[str, Any]:
        previous_status = state.get("status")
        state["status"] = bound_policy.failure_state
        state["block_reason"] = f"{L6_BACKING_REASON}: {exc}"
        state["repair_obligation"] = {
            "kind": L6_BACKING_REASON,
            "previous_status": previous_status,
            "step": state.get("step"),
            "required_action": "reconcile the governed L3 state against L6 effect records; L6 wins",
        }
        state["terminal_evidence"] = {
            "step": state.get("step", 0),
            "status": bound_policy.failure_state,
            "verification": {"reason": state["block_reason"]},
        }
        return persist_blocked(state)

    def persist_blocked(state: dict[str, Any]) -> Mapping[str, Any]:
        """Persist a BLOCKED L3 state only through its L6 decision. If L6
        refuses (another decision exists, or the write fails), L3 is left as it
        is and the BLOCKED result is returned unpersisted; nothing is swallowed:
        the refusal is part of the returned block_reason."""
        try:
            store.save(state)
        except (TransitionError, GovernedStateConflict, AnchorError) as exc:
            state["block_reason"] = f"{state['block_reason']} [not persisted: {exc}]"
            state["persisted"] = False
        return state

    def check_backing(state: Mapping[str, Any]) -> None:
        verify_governed_l6_backing(executor.aios_dir, executor.contract_id, executor.actor,
                                   executor.permit_id, state, bound_policy.max_steps)
        verify_terminal_decision(executor.aios_dir, executor.contract_id, executor.actor,
                                 executor.permit_id, state, max_steps=bound_policy.max_steps)

    loaded = store.load()
    if loaded is None:
        try:
            prior = read_terminal_decision(executor.aios_dir, execution_id)
        except TransitionError as exc:
            prior, unreadable = None, exc
        else:
            unreadable = None
        if prior is not None or unreadable is not None:
            # D8b-A/C: L6 already decided this execution (or cannot be read)
            # but L3 is empty: that is state loss, never a fresh start.
            why = f"L6 terminal decision {prior['status']} exists" if prior else f"L6 unreadable: {unreadable}"
            return {"contract_id": executor.contract_id, "permit_id": executor.permit_id, **identity,
                    "status": bound_policy.failure_state, "persisted": False,
                    "block_reason": f"{L6_BACKING_REASON}: L3 state is missing but {why}; refusing to restart"}
        store.save({"contract_id": executor.contract_id, "permit_id": executor.permit_id,
                    "policy_digest": bound_policy.policy_digest, **identity})
    else:
        state = deepcopy(dict(loaded))
        if state.get("contract_id") != executor.contract_id or state.get("permit_id") != executor.permit_id:
            state["status"] = bound_policy.failure_state
            state["block_reason"] = "persisted execution binding does not match current authority context"
            state["persisted"] = False  # D8b-A: not this execution's state; no L6 decision, so no L3 write
            return state
        if not any(field in state for field in _IDENTITY_FIELDS):
            # D3: legacy state without execution identity.
            if _is_fresh_legacy_state(state) and not _contract_has_l6_effects(executor.aios_dir, executor.contract_id):
                state.update(identity)
                store.save(state)
            else:
                previous_status = state.get("status")
                state["status"] = bound_policy.failure_state
                state["block_reason"] = "legacy state without execution identity; manual reconcile required"
                state["repair_obligation"] = {
                    "kind": "LEGACY_EXECUTION_IDENTITY",
                    "previous_status": previous_status,
                    "step": state.get("step"),
                    "required_action": "manual reconcile of the legacy execution against L6 effect records",
                }
                state["terminal_evidence"] = {
                    "step": state.get("step", 0),
                    "status": bound_policy.failure_state,
                    "verification": {"reason": state["block_reason"]},
                }
                return persist_blocked(state)  # D8b-A: through this execution's L6 decision
        else:
            # D8b-A: an identity that does not verify is refused here, before
            # the loop, so the BLOCKED answer is never persisted as a terminal
            # L3 state without this execution's L6 decision.
            try:
                verify_identity(state)
            except ValueError as exc:
                state["status"] = bound_policy.failure_state
                state["block_reason"] = f"invalid durable state: {type(exc).__name__}: {exc}"
                state["persisted"] = False
                return state
        if loaded is not None and any(field in state for field in _IDENTITY_FIELDS) and (
                state.get("status", "RUNNING") in ("PASS", "RUNNING")
                or state.get("status") in governing_terminal_states):
            # Resume: a persisted PASS or progress claim must be reconstructible
            # from L6 before any governed consumer acts on it (D8 P1/P3/P4).
            try:
                check_backing(state)
            except GovernedStateMismatch as exc:
                return block_unbacked(state, exc)
    result = run_durable_loop(executor, store, bound_policy)
    if isinstance(result, Mapping) and result.get("status") == "PASS":
        # Live path: lower layers cannot grant an authoritative PASS on their
        # own; the caller verifier's PASS must be backed by L6 OBSERVED_SUCCESS.
        try:
            check_backing(result)
        except GovernedStateMismatch as exc:
            return block_unbacked(deepcopy(dict(result)), exc)
    return result

__all__ = ["ANCHOR_REASON", "GovernedRuntimeExecutor", "GovernedStateMismatch", "L6_BACKING_REASON", "run_governed_execution",
           "terminal_evidence_digest", "terminal_history_digest", "caller_verification_evidence", "verify_governed_l6_backing",
           "verify_terminal_decision", "terminal_cause"]
