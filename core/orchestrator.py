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
from .effect_authority import create_effect
from .mutation import canonical_json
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
    if policy.failure_state not in governing_terminal_states:
        raise PermissionError("execution failure state is not authorized by governing contract")
    if policy.budget_exhaustion_state not in governing_terminal_states:
        raise PermissionError("budget exhaustion state is not authorized by governing contract")

    execution_id = derive_execution_id(executor.contract_id, executor.actor)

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
    loaded = store.load()
    if loaded is None:
        store.save({"contract_id": executor.contract_id, "permit_id": executor.permit_id,
                    "policy_digest": bound_policy.policy_digest, **identity})
    else:
        state = deepcopy(dict(loaded))
        if state.get("contract_id") != executor.contract_id or state.get("permit_id") != executor.permit_id:
            state["status"] = bound_policy.failure_state
            state["block_reason"] = "persisted execution binding does not match current authority context"
            store.save(state)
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
                store.save(state)
                return state
    return run_durable_loop(executor, store, bound_policy)

__all__ = ["GovernedRuntimeExecutor", "run_governed_execution"]
