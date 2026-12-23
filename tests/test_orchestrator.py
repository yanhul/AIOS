import hashlib

import pytest

from core.durable_loop import LoopPolicy, MemoryStateStore
from core.mutation import canonical_json
from core.orchestrator import GovernedRuntimeExecutor, derive_operation_identity, run_governed_execution


class FakeAdapter:
    name = "fake"


GOVERNING_CONTRACT = {
    "policy_digest": "policy-1",
    "max_attempts": 1,
    "terminal_states": ["PASS", "BLOCKED", "INCONCLUSIVE"],
}


def _patch_authority(monkeypatch, calls):
    monkeypatch.setattr("core.orchestrator.authorize", lambda *args: calls.append("authorize"))
    monkeypatch.setattr("core.orchestrator.load_contract", lambda *args: dict(GOVERNING_CONTRACT))


def _l6_ids(contract_id, operation_id, actor):
    effect_id = "EF-" + hashlib.sha256(canonical_json(
        {"contract_id": contract_id, "logical_operation_id": operation_id, "actor": actor}).encode("utf-8")).hexdigest()
    return {"effect_id": effect_id, "attempt_id": f"{effect_id}:attempt:1", "attempt": 1}


def _fake_l6(monkeypatch, calls=None):
    """B2: governed act now verifies L6 identity (create_effect) before execute."""
    def create_effect(aios_dir, contract_id, operation_id, actor, permit_id, effect_type):
        return {"effect_id": _l6_ids(contract_id, operation_id, actor)["effect_id"], "state": "PLANNED",
                "logical_operation_id": operation_id, "contract_id": contract_id, "actor": actor,
                "permit_id": permit_id}

    def execute(aios_dir, contract_id, permit_id, operation_id, actor, adapter):
        if calls is not None:
            calls.append(("execute", operation_id))
        return {"ok": True, **_l6_ids(contract_id, operation_id, actor)}

    executed = {}

    def tracking_execute(aios_dir, contract_id, permit_id, operation_id, actor, adapter):
        result = execute(aios_dir, contract_id, permit_id, operation_id, actor, adapter)
        executed[result["effect_id"]] = {
            "effect_id": result["effect_id"], "attempt_id": result["attempt_id"], "state": "OBSERVED_SUCCESS",
            "contract_id": contract_id, "actor": actor, "permit_id": permit_id,
            "logical_operation_id": operation_id}
        return result

    # WS-A (D8a): a governed PASS must be backed by validated L6 OBSERVED_SUCCESS
    # records; the fake L6 serves exactly the effects this test executed.
    monkeypatch.setattr("core.orchestrator.create_effect", create_effect)
    monkeypatch.setattr("core.orchestrator.execute", tracking_execute)
    monkeypatch.setattr("core.orchestrator.read_validated_effect", lambda aios_dir, effect_id: executed.get(effect_id))
    decisions = {}

    def record_terminal_decision(aios_dir, *, execution_id, **fields):
        from core.effect_authority import load_store_identity
        decisions.setdefault(execution_id, {"execution_id": execution_id,
                                            "store_id": load_store_identity(aios_dir), **fields})
        return decisions[execution_id]

    # D8b-A: the fake L6 also keeps the governed terminal decisions.
    monkeypatch.setattr("core.orchestrator.record_terminal_decision", record_terminal_decision)
    monkeypatch.setattr("core.orchestrator.read_terminal_decision", lambda aios_dir, execution_id: decisions.get(execution_id))


def make_policy(**overrides):
    values = {
        "max_steps": 1,
        "terminal_evaluator": lambda verification, state: "PASS" if verification["verified"] else None,
        "action_authorizer": lambda decision, state: None,
        "policy_digest": "policy-1",
        "terminal_states": frozenset(GOVERNING_CONTRACT["terminal_states"]),
    }
    values.update(overrides)
    return LoopPolicy(**values)


def test_governed_execution_resolves_authority_before_loop(monkeypatch):
    calls = []
    _patch_authority(monkeypatch, calls)
    _fake_l6(monkeypatch, calls)

    executor = GovernedRuntimeExecutor(
        aios_dir="/tmp/aios",
        contract_id="c1",
        permit_id="p1",
        actor="agent",
        adapter=FakeAdapter(),
        observer=lambda state: {"ready": True},
        decider=lambda observation, state: {},
        verifier=lambda result, state: {"verified": result["ok"]},
    )

    result = run_governed_execution(executor=executor, store=MemoryStateStore(), policy=make_policy())
    assert result["status"] == "PASS"
    derived = derive_operation_identity("c1", "agent", 0)["logical_operation_id"]
    assert calls == ["authorize", "authorize", ("execute", derived)]


def test_policy_digest_mismatch_fails_closed(monkeypatch):
    calls = []
    _patch_authority(monkeypatch, calls)
    executor = GovernedRuntimeExecutor(
        aios_dir="/tmp/aios", contract_id="c1", permit_id="p1", actor="agent",
        adapter=FakeAdapter(), observer=lambda state: None,
        decider=lambda observation, state: {"logical_operation_id": "op"},
        verifier=lambda result, state: result,
    )
    with pytest.raises(PermissionError, match="policy digest"):
        run_governed_execution(
            executor=executor,
            store=MemoryStateStore(),
            policy=make_policy(policy_digest="attacker-policy"),
        )


def test_budget_cannot_exceed_contract(monkeypatch):
    calls = []
    _patch_authority(monkeypatch, calls)
    executor = GovernedRuntimeExecutor(
        aios_dir="/tmp/aios", contract_id="c1", permit_id="p1", actor="agent",
        adapter=FakeAdapter(), observer=lambda state: None,
        decider=lambda observation, state: {"logical_operation_id": "op"},
        verifier=lambda result, state: result,
    )
    with pytest.raises(PermissionError, match="execution budget"):
        run_governed_execution(
            executor=executor,
            store=MemoryStateStore(),
            policy=make_policy(max_steps=2),
        )


def test_runtime_action_requires_protected_execution_identity():
    # B2: the operation id is derived, not supplied; missing identity fails closed.
    executor = GovernedRuntimeExecutor(
        aios_dir="/tmp/aios", contract_id="c1", permit_id="p1", actor="agent",
        adapter=FakeAdapter(), observer=lambda state: None,
        decider=lambda observation, state: {}, verifier=lambda result, state: result,
    )
    with pytest.raises(ValueError, match="execution identity"):
        executor.act({}, {})


def test_resume_reauthorizes_current_contract_and_permit(monkeypatch, tmp_path):
    calls = []
    _patch_authority(monkeypatch, calls)
    _fake_l6(monkeypatch)

    store = MemoryStateStore({
        "contract_id": "c1", "permit_id": "p1", "step": 0,
        "status": "RUNNING", "history": [], "policy_digest": "policy-1",
    })
    executor = GovernedRuntimeExecutor(
        aios_dir=str(tmp_path), contract_id="c1", permit_id="p1", actor="agent",
        adapter=FakeAdapter(), observer=lambda state: None,
        decider=lambda observation, state: {},
        verifier=lambda result, state: {"verified": True},
    )

    result = run_governed_execution(executor=executor, store=store, policy=make_policy())
    assert result["status"] == "PASS"
    assert calls == ["authorize", "authorize"]


def test_resume_binding_mismatch_fails_closed(monkeypatch):
    calls = []
    _patch_authority(monkeypatch, calls)
    store = MemoryStateStore({
        "contract_id": "attacker-contract", "permit_id": "p1", "step": 0,
        "status": "RUNNING", "history": [],
    })
    executor = GovernedRuntimeExecutor(
        aios_dir="/tmp/aios", contract_id="c1", permit_id="p1", actor="agent",
        adapter=FakeAdapter(), observer=lambda state: None,
        decider=lambda observation, state: {"logical_operation_id": "op"},
        verifier=lambda result, state: result,
    )

    result = run_governed_execution(executor=executor, store=store, policy=make_policy())
    assert result["status"] == "BLOCKED"
    assert "binding" in result["block_reason"]


def test_terminal_states_must_match_governing_contract(monkeypatch):
    calls = []
    _patch_authority(monkeypatch, calls)
    executor = GovernedRuntimeExecutor(
        aios_dir="/tmp/aios", contract_id="c1", permit_id="p1", actor="agent",
        adapter=FakeAdapter(), observer=lambda state: None,
        decider=lambda observation, state: {"logical_operation_id": "op"},
        verifier=lambda result, state: result,
    )
    with pytest.raises(PermissionError, match="terminal states"):
        run_governed_execution(
            executor=executor,
            store=MemoryStateStore(),
            policy=make_policy(terminal_states=frozenset({"PROMOTE", "REJECT", "INCONCLUSIVE", "BLOCKED"})),
        )


def test_custom_terminal_states_are_refused_in_the_governed_path(monkeypatch):
    calls = []
    contract = dict(GOVERNING_CONTRACT)
    contract["terminal_states"] = ["PROMOTE", "REJECT", "INCONCLUSIVE", "BLOCKED"]
    monkeypatch.setattr("core.orchestrator.authorize", lambda *args: calls.append("authorize"))
    monkeypatch.setattr("core.orchestrator.load_contract", lambda *args: dict(contract))
    _fake_l6(monkeypatch)
    executor = GovernedRuntimeExecutor(
        aios_dir="/tmp/aios", contract_id="c1", permit_id="p1", actor="agent",
        adapter=FakeAdapter(), observer=lambda state: None,
        decider=lambda observation, state: {},
        verifier=lambda result, state: {"verified": True},
    )
    policy = make_policy(
        terminal_states=frozenset(contract["terminal_states"]),
        terminal_evaluator=lambda verification, state: "PROMOTE",
    )
    # D8b v4.2: a terminal status that L6 cannot record is refused before any
    # effect runs (fail closed instead of an unrecorded custom terminal).
    with pytest.raises(PermissionError, match="subset"):
        run_governed_execution(executor=executor, store=MemoryStateStore(), policy=policy)
    assert calls == ["authorize"]
