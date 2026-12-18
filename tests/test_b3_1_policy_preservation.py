"""B3.1: governed LoopPolicy preservation (H-01).

run_governed_execution must preserve every caller LoopPolicy field except the
ones it governs, compose resume validation (governed first, caller may only
reject), and refuse caller-enabled receipt mode until B3.2.
"""
from __future__ import annotations

import dataclasses

import pytest

import core.orchestrator as orch
from core.acceptance import AcceptancePredicate
from core.durable_loop import LoopPolicy, MemoryStateStore
from core.fix_protocol import FixPlan
from core.orchestrator import GOVERNED_POLICY_OVERRIDES, run_governed_execution
from tests.test_b2_execution_identity import (
    Adapter, effects_for, make_executor, make_world, oracle_execution_id, oracle_identity,
)

# Fields the caller owns. Any new LoopPolicy field must be added to exactly one
# of GOVERNED_POLICY_OVERRIDES or this set, or the exhaustive test fails.
CALLER_PRESERVED = frozenset({
    "max_steps", "terminal_evaluator", "action_authorizer", "budget_exhaustion_state", "failure_state",
    "execution_receipt_validator", "fix_plan", "fix_success_state", "blocked_continuation",
    "acceptance_predicates", "continue_contract_builder", "state_patch_validator",
})


def _terminal(verification, state):
    return "PASS" if verification["verified"] else "INCONCLUSIVE"


def caller_policy(world, **overrides) -> LoopPolicy:
    base = dict(
        max_steps=1,
        terminal_evaluator=_terminal,
        action_authorizer=lambda decision, state: None,
        policy_digest=world["contract"]["policy_digest"],
        terminal_states=frozenset(world["contract"]["terminal_states"]),
    )
    base.update(overrides)
    return LoopPolicy(**base)


def run_with(world, policy, store=None, adapter=None, spy=None, monkeypatch=None):
    if spy is not None:
        real = orch.run_durable_loop

        def capture(executor, store_, bound):
            spy.append(bound)
            return real(executor, store_, bound)

        monkeypatch.setattr(orch, "run_durable_loop", capture)
    adapter = adapter or Adapter()
    store = store or MemoryStateStore()
    result = run_governed_execution(executor=make_executor(world, adapter), store=store, policy=policy)
    return result, adapter, store


def _non_default_caller_policy(world):
    fix_plan = FixPlan("inv", "life", "boundary", "cause", "fix", "regression", "runtime", "terminal")
    return caller_policy(
        world,
        budget_exhaustion_state="INCONCLUSIVE",
        failure_state="BLOCKED",
        execution_receipt_validator=lambda receipt, state: None,
        state_patch_validator=lambda patch, receipt, state: None,
        fix_plan=fix_plan,
        fix_success_state="PASS",
        blocked_continuation=lambda verification, state: None,
        acceptance_predicates=(AcceptancePredicate("A-ok", "verification.verified", "eq", True),),
        continue_contract_builder=lambda state: {"contract": "ok"},
        resume_validator=lambda state: None,
    )


# ------------------------------------------------------------ field coverage

def test_policy_field_classification_is_exhaustive():
    fields = {f.name for f in dataclasses.fields(LoopPolicy)}
    overridden = set(GOVERNED_POLICY_OVERRIDES)
    assert len(overridden) == len(GOVERNED_POLICY_OVERRIDES)
    assert not overridden & CALLER_PRESERVED
    assert fields == overridden | CALLER_PRESERVED, (
        f"unclassified LoopPolicy fields: {sorted(fields - overridden - CALLER_PRESERVED)}; "
        f"stale entries: {sorted((overridden | CALLER_PRESERVED) - fields)}")


def test_every_caller_field_reaches_the_loop_unchanged(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    policy = _non_default_caller_policy(world)
    seen: list[LoopPolicy] = []
    run_with(world, policy, spy=seen, monkeypatch=monkeypatch)
    assert len(seen) == 1
    bound = seen[0]
    for name in sorted(CALLER_PRESERVED):
        assert getattr(bound, name) is getattr(policy, name), f"caller field dropped or replaced: {name}"


def test_governed_overrides_are_applied_and_not_caller_values(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    policy = _non_default_caller_policy(world)
    seen: list[LoopPolicy] = []
    run_with(world, policy, spy=seen, monkeypatch=monkeypatch)
    bound = seen[0]
    assert bound.policy_digest == world["contract"]["policy_digest"]
    assert bound.terminal_states == frozenset(world["contract"]["terminal_states"])
    assert bound.require_execution_receipt is False
    assert bound.resume_validator is not policy.resume_validator
    assert bound.intent_identity is not policy.intent_identity
    for step in (0, 3):
        expected = oracle_identity(world["contract_id"], world["actor"], step)
        got = dict(bound.intent_identity({}, step))
        assert {k: got[k] for k in ("logical_operation_id", "effect_id", "attempt_id")} == \
            {k: expected[k] for k in ("logical_operation_id", "effect_id", "attempt_id")}


def test_governed_run_with_preserved_fields_still_passes(tmp_path):
    world = make_world(tmp_path)
    policy = caller_policy(world, acceptance_predicates=(
        AcceptancePredicate("A-ok", "verification.verified", "eq", True),))
    result, adapter, _ = run_with(world, policy)
    assert result["status"] == "PASS", result
    assert adapter.calls == 1


# ------------------------------------------------------ acceptance predicates

def test_caller_acceptance_predicate_failure_rejects_pass(tmp_path):
    world = make_world(tmp_path)
    policy = caller_policy(world, acceptance_predicates=(
        AcceptancePredicate("A-never", "verification.verified", "eq", "never-true"),))
    result, adapter, store = run_with(world, policy)
    assert result["status"] != "PASS", result
    assert result["status"] == "BLOCKED"
    assert "acceptance predicates failed" in result["block_reason"]
    assert "A-never" in result["block_reason"]
    assert store.state["status"] == "BLOCKED"


def test_acceptance_predicates_cannot_be_bypassed_by_terminal_evaluator(tmp_path):
    world = make_world(tmp_path)
    policy = caller_policy(
        world,
        terminal_evaluator=lambda verification, state: "PASS",  # unconditional PASS attempt
        acceptance_predicates=(AcceptancePredicate("A-present", "verification.missing_field", "exists"),),
    )
    result, _, _ = run_with(world, policy)
    assert result["status"] == "BLOCKED", result
    assert "A-present" in result["block_reason"]


def test_acceptance_predicates_still_apply_on_resume(tmp_path):
    world = make_world(tmp_path)
    store = MemoryStateStore()
    two_step = dict(max_steps=1)
    first, _, _ = run_with(world, caller_policy(world, terminal_evaluator=lambda v, s: None, **two_step), store=store)
    assert first["status"] == "INCONCLUSIVE"  # budget exhausted, not PASS
    # A resumed terminal state returns as is; predicates never turn it into PASS.
    again, adapter, _ = run_with(world, caller_policy(world, acceptance_predicates=(
        AcceptancePredicate("A-never", "verification.verified", "eq", "never-true"),)), store=store)
    assert again["status"] == "INCONCLUSIVE"
    assert adapter.calls == 0


# ----------------------------------------------------- resume composition

def test_governed_resume_validation_runs_before_caller(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    events: list[str] = []
    real_authorize = orch.authorize
    monkeypatch.setattr(orch, "authorize", lambda *a, **k: events.append("governed.authorize") or real_authorize(*a, **k))

    def caller(state):
        events.append("caller.resume")
        assert state["execution_id"] == oracle_execution_id(world["contract_id"], world["actor"])

    result, _, _ = run_with(world, caller_policy(world, resume_validator=caller))
    assert result["status"] == "PASS", result
    # entry authorize, then validate_resume's own authorize (its last step), then caller.
    assert events == ["governed.authorize", "governed.authorize", "caller.resume"], events


def test_caller_resume_not_called_when_governed_validation_rejects(tmp_path):
    world = make_world(tmp_path)
    calls: list[dict] = []
    store = MemoryStateStore({
        "contract_id": world["contract_id"], "permit_id": world["permit_id"],
        "policy_digest": world["contract"]["policy_digest"],
        "execution_id": "EX-" + "0" * 64, "identity_version": 1, "actor": world["actor"],
        "step": 0, "status": "RUNNING", "history": [],
    })
    result, adapter, _ = run_with(world, caller_policy(world, resume_validator=calls.append), store=store)
    assert result["status"] == "BLOCKED"
    assert "execution identity" in result["block_reason"]
    assert calls == []
    assert adapter.calls == 0


def test_caller_resume_validator_can_only_reject(tmp_path):
    world = make_world(tmp_path)

    def reject(state):
        raise ValueError("caller says no")

    result, adapter, store = run_with(world, caller_policy(world, resume_validator=reject))
    assert result["status"] == "BLOCKED"
    assert "caller says no" in result["block_reason"]
    assert adapter.calls == 0
    assert effects_for(world["aios"], world["contract_id"]) == []


def test_caller_resume_validator_returning_a_value_is_a_rejection(tmp_path):
    world = make_world(tmp_path)
    result, adapter, _ = run_with(world, caller_policy(world, resume_validator=lambda state: True))
    assert result["status"] == "BLOCKED"
    assert "must return None or raise" in result["block_reason"]
    assert adapter.calls == 0


def test_caller_resume_validator_cannot_mutate_state(tmp_path):
    world = make_world(tmp_path)

    def mutate(state):
        state["execution_id"] = "EX-forged"
        state["step"] = 99

    result, adapter, store = run_with(world, caller_policy(world, resume_validator=mutate))
    assert result["status"] == "PASS", result
    assert store.state["execution_id"] == oracle_execution_id(world["contract_id"], world["actor"])
    assert store.state["step"] == 1
    assert adapter.calls == 1


# -------------------------------------------------- receipt mode refused

def test_caller_cannot_enable_receipt_mode_before_b3_2(tmp_path):
    world = make_world(tmp_path)
    policy = caller_policy(
        world, require_execution_receipt=True,
        execution_receipt_validator=lambda receipt, state: None,
        state_patch_validator=lambda patch, receipt, state: None,
    )
    store = MemoryStateStore()
    adapter = Adapter()
    with pytest.raises(PermissionError, match="receipt mode"):
        run_governed_execution(executor=make_executor(world, adapter), store=store, policy=policy)
    assert store.state == {}
    assert adapter.calls == 0
    assert effects_for(world["aios"], world["contract_id"]) == []


def test_governed_bound_policy_never_enables_receipt_mode(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    seen: list[LoopPolicy] = []
    run_with(world, _non_default_caller_policy(world), spy=seen, monkeypatch=monkeypatch)
    assert seen[0].require_execution_receipt is False


# ------------------------------------- caller intent_identity refused (B3.1 follow-up)

def _caller_identity(calls):
    def identity(state, step):
        calls.append(step)
        return {"logical_operation_id": "caller", "effect_id": "caller", "attempt_id": "caller:attempt:1"}
    return identity


def _forbid(monkeypatch, name, hits):
    def tripwire(*args, **kwargs):
        hits.append(name)
        raise AssertionError(f"{name} reached after a rejected caller intent_identity")
    monkeypatch.setattr(orch, name, tripwire)


def test_caller_intent_identity_rejected_before_l6_on_fresh_run(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    identity_calls: list[int] = []
    hits: list[str] = []
    for name in ("create_effect", "run_durable_loop", "_contract_has_l6_effects"):
        _forbid(monkeypatch, name, hits)
    policy = caller_policy(world, intent_identity=_caller_identity(identity_calls))
    store = MemoryStateStore()
    adapter = Adapter()
    with pytest.raises(PermissionError, match="intent_identity"):
        run_governed_execution(executor=make_executor(world, adapter), store=store, policy=policy)
    assert hits == []
    assert identity_calls == []
    assert store.state == {}
    assert adapter.calls == 0
    assert effects_for(world["aios"], world["contract_id"]) == []


def test_caller_intent_identity_rejected_before_l6_on_resume(tmp_path):
    world = make_world(tmp_path)
    store = MemoryStateStore()
    first, adapter, _ = run_with(world, caller_policy(world), store=store)
    assert first["status"] == "PASS" and adapter.calls == 1
    persisted = dict(store.state)
    effects_before = effects_for(world["aios"], world["contract_id"])
    calls_before = adapter.calls
    identity_calls: list[int] = []
    policy = caller_policy(world, intent_identity=_caller_identity(identity_calls))
    with pytest.raises(PermissionError, match="intent_identity"):
        run_governed_execution(executor=make_executor(world, adapter), store=store, policy=policy)
    assert identity_calls == []
    assert dict(store.state) == persisted
    assert adapter.calls == calls_before
    assert effects_for(world["aios"], world["contract_id"]) == effects_before


def test_caller_intent_identity_none_uses_b2_derived_identity(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    policy = caller_policy(world)
    assert policy.intent_identity is None
    seen: list[LoopPolicy] = []
    result, adapter, _ = run_with(world, policy, spy=seen, monkeypatch=monkeypatch)
    assert result["status"] == "PASS"
    assert adapter.calls == 1
    expected = oracle_identity(world["contract_id"], world["actor"], 0)
    got = dict(seen[0].intent_identity({}, 0))
    assert got["effect_id"] == expected["effect_id"]
    ids = [e.get("effect_id") for e in effects_for(world["aios"], world["contract_id"])]
    assert ids == [expected["effect_id"]]
