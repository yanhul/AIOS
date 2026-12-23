"""B2: deterministic execution identity (H-04).

Identity chain, derived by AIOS only:
    execution_id -> logical_operation_id -> effect_id -> attempt_id

The expected values are computed here by an independent oracle (not by the
code under test) so that a change of formula in production is detected.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

import pytest

import core.effect_authority as ea
from core.authority import persist_contract, persist_permit
from core.capability_catalog import load_catalog
from core.contract import contract_identity
from core.durable_loop import LoopPolicy, MemoryStateStore, run_durable_loop
from core.mutation import canonical_json
from core.orchestrator import GovernedRuntimeExecutor, run_governed_execution
from core.policy_registry import persist_policy
from core.runtime import ProviderReceipt
from core.wal_state_store import WalStateStore
from tests.provider_keys import signed

REPO = Path(__file__).resolve().parents[1]
CAPABILITY = "try.research"
IDENTITY_FIELDS = ("execution_id", "identity_version", "contract_id", "permit_id", "actor")


# ----------------------------------------------------------------- oracle

def _sha(value) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def oracle_execution_id(contract_id: str, actor: str) -> str:
    return "EX-" + _sha({"v": 1, "contract_id": contract_id, "actor": actor})


def oracle_identity(contract_id: str, actor: str, step: int) -> dict:
    execution_id = oracle_execution_id(contract_id, actor)
    logical_operation_id = f"{execution_id}:step:{step}"
    effect_id = "EF-" + _sha({"contract_id": contract_id, "logical_operation_id": logical_operation_id, "actor": actor})
    return {
        "execution_id": execution_id,
        "logical_operation_id": logical_operation_id,
        "effect_id": effect_id,
        "attempt_id": f"{effect_id}:attempt:1",
    }


# ----------------------------------------------------------------- world

class Adapter:
    def __init__(self, name=CAPABILITY, crash=False):
        self.name = name
        self.crash = crash
        self.calls = 0

    def execute(self, *, contract, effect, attempt_id):
        self.calls += 1
        if self.crash:
            os._exit(137)  # real process death after L6 dispatch, before any receipt
        return signed(ProviderReceipt(
            self.name, effect["effect_id"], attempt_id, f"{self.name}:operation:{self.calls}",
            "OBSERVED_SUCCESS", {"workload": self.name, "effect": effect["effect_id"]},
        ), effect)


def make_world(aios_dir, task="b2") -> dict:
    aios_dir = str(aios_dir)
    os.makedirs(aios_dir, exist_ok=True)
    load_catalog("capabilities/registry.yaml").persist(aios_dir, "test:b2")
    policy_digest = persist_policy(aios_dir, {"policy_type": "GOVERNING_POLICY", "name": "b2-identity"})
    contract = {
        "contract_type": "EXECUTION_CONTRACT",
        "task_id": f"b2-{task}",
        "scope": "b2-execution-identity",
        "actor": "agent:b2",
        "capabilities": [f"{CAPABILITY}@1"],
        "input_digest": "b2-input-v1",
        "allowed_effects": ["external_effect"],
        "evidence_required": ["provider_receipt"],
        "max_attempts": 1,
        "terminal_states": ["PASS", "BLOCKED", "INCONCLUSIVE"],
        "policy_digest": policy_digest,
    }
    persist_contract(aios_dir, contract)
    permit = persist_permit(aios_dir, contract, "aios:root")
    return {
        "aios": aios_dir, "contract": contract, "contract_id": contract_identity(contract),
        "permit_id": permit["permit_id"], "actor": contract["actor"],
    }


def _default_verifier(result, state):
    return {"verified": result["state"] == "OBSERVED_SUCCESS", "evidence": result["evidence"]}


def make_executor(world, adapter, decider=None, verifier=None, *, permit_id=None):
    return GovernedRuntimeExecutor(
        aios_dir=world["aios"], contract_id=world["contract_id"],
        permit_id=permit_id or world["permit_id"], actor=world["actor"], adapter=adapter,
        observer=lambda state: {"phase": "OBSERVE"},
        decider=decider or (lambda observation, state: {}),
        verifier=verifier or _default_verifier,
    )


def make_policy(world):
    return LoopPolicy(
        max_steps=1,
        terminal_evaluator=lambda verification, state: "PASS" if verification["verified"] else "INCONCLUSIVE",
        action_authorizer=lambda decision, state: None,
        policy_digest=world["contract"]["policy_digest"],
        terminal_states=frozenset(world["contract"]["terminal_states"]),
    )


def run(world, adapter, store, **kwargs):
    return run_governed_execution(
        executor=make_executor(world, adapter, **kwargs), store=store, policy=make_policy(world))


def effects_for(aios_dir, contract_id) -> list[dict]:
    directory = os.path.join(aios_dir, "effects")
    if not os.path.isdir(directory):
        return []
    out = []
    for name in sorted(os.listdir(directory)):
        if name.endswith(".json"):
            with open(os.path.join(directory, name), encoding="utf-8") as fh:
                record = json.load(fh)
            if record.get("contract_id") == contract_id:
                out.append(record)
    return out


def _child_env() -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO) + os.pathsep + env.get("PYTHONPATH", "")
    return env


# ------------------------------------------------- 1. determinism (spawned)

def identity_worker(aios_dir: str) -> list:
    """Spawned worker: build an identical world in its own dir and run one step."""
    world = make_world(aios_dir)
    store = MemoryStateStore()
    result = run(world, Adapter(), store)
    return [result["status"], result.get("execution_id"), result["history"][0]["action"]["effect_id"]
            if result.get("history") else None, world["contract_id"], world["actor"]]


def test_identity_is_deterministic_across_spawned_processes(tmp_path):
    from tests.helpers.multiproc import race

    results = race("tests.test_b2_execution_identity:identity_worker",
                   [(str(tmp_path / f"w{i}"),) for i in range(2)])
    assert all(r.outcome == "ok" for r in results), results
    values = [r.detail for r in results]
    status, execution_id, effect_id, contract_id, actor = values[0]
    assert values[1] == values[0], values
    assert status == "PASS"
    expected = oracle_identity(contract_id, actor, 0)
    assert execution_id == expected["execution_id"]
    assert effect_id == expected["effect_id"]
    assert len({r.pid for r in results}) == 2


def test_identity_does_not_collide_across_step_contract_or_actor():
    from core.orchestrator import derive_operation_identity

    seen = {}
    for contract_id in ("CT-a", "CT-b"):
        for actor in ("agent:1", "agent:2"):
            for step in range(4):
                identity = derive_operation_identity(contract_id, actor, step)
                assert identity == {**oracle_identity(contract_id, actor, step), "step": step}
                for field in ("logical_operation_id", "effect_id", "attempt_id"):
                    assert identity[field] not in seen, (field, identity[field])
                    seen[identity[field]] = (contract_id, actor, step)


# ------------------------------------------- 2. crash after PREPARED (L3)

class _Crash(BaseException):
    pass


class _ReceiptExecutor:
    def __init__(self, crash=False, receipt_override=None):
        self.crash = crash
        self.receipt_override = receipt_override or {}
        self.act_calls = 0

    def observe(self, state):
        return {"step": state["step"]}

    def decide(self, observation, state):
        return {"operation": "effect"}

    def act(self, decision, state):
        self.act_calls += 1
        if self.crash:
            raise _Crash("process died after PREPARED intent, before provider")
        intent = state["in_flight_attempt"]
        return {"effect_id": intent["effect_id"], "attempt_id": intent["attempt_id"]}

    def verify(self, action_result, state):
        receipt = {"effect_id": action_result["effect_id"], "attempt_id": action_result["attempt_id"],
                   "status": "OBSERVED", "evidence": {"provider_ref": "provider://receipt/1"}}
        receipt.update(self.receipt_override)
        return {"status": "OK", "receipt": receipt}


def _receipt_policy(intent_identity, terminal=lambda v, s: "PASS"):
    return LoopPolicy(
        max_steps=3, terminal_evaluator=terminal, action_authorizer=lambda d, s: None,
        require_execution_receipt=True,
        execution_receipt_validator=lambda r, s: None,
        state_patch_validator=lambda p, r, s: None,
        intent_identity=intent_identity,
    )


def _governed_intent(contract_id="CT-b2", actor="agent:b2"):
    from core.orchestrator import derive_operation_identity
    return lambda state, step: derive_operation_identity(contract_id, actor, step)


def test_crash_after_prepared_keeps_l6_identity_and_never_acts_again(tmp_path):
    store = WalStateStore(str(tmp_path / "state.json"))
    executor = _ReceiptExecutor(crash=True)
    with pytest.raises(_Crash):
        run_durable_loop(executor, store, _receipt_policy(_governed_intent()))
    intent = WalStateStore(str(tmp_path / "state.json")).load()["in_flight_attempt"]
    expected = oracle_identity("CT-b2", "agent:b2", 0)
    assert intent["status"] == "PREPARED"
    assert intent["effect_id"] == expected["effect_id"]
    assert intent["attempt_id"] == expected["attempt_id"]
    assert intent["logical_operation_id"] == expected["logical_operation_id"]
    assert intent["step"] == 0

    again = _ReceiptExecutor()
    result = run_durable_loop(again, WalStateStore(str(tmp_path / "state.json")), _receipt_policy(_governed_intent()))
    assert result["status"] == "BLOCKED"
    assert again.act_calls == 0
    assert result["in_flight_attempt"]["effect_id"] == expected["effect_id"]


def test_tampered_in_flight_identity_is_rejected_on_load(tmp_path):
    path = str(tmp_path / "state.json")
    with pytest.raises(_Crash):
        run_durable_loop(_ReceiptExecutor(crash=True), WalStateStore(path), _receipt_policy(_governed_intent()))
    raw = WalStateStore(path)
    state = dict(raw.load())
    state["in_flight_attempt"] = {**state["in_flight_attempt"], "effect_id": "EF-" + "0" * 64,
                                  "attempt_id": "EF-" + "0" * 64 + ":attempt:1"}
    raw.save_if(state, raw.load_versioned()[1])  # R-A1: governed state only via CAS
    again = _ReceiptExecutor()
    result = run_durable_loop(again, WalStateStore(path), _receipt_policy(_governed_intent()))
    assert result["status"] == "BLOCKED"
    assert "invalid durable state" in result["block_reason"]
    assert "in-flight execution identity" in result["block_reason"]
    assert again.act_calls == 0


def test_uuid_in_flight_intent_is_rejected_in_governed_identity_mode():
    store = MemoryStateStore({
        "step": 0, "status": "RUNNING", "history": [],
        "in_flight_attempt": {"effect_id": "effect-" + uuid.uuid4().hex,
                              "attempt_id": "attempt-" + uuid.uuid4().hex, "status": "PREPARED"},
    })
    executor = _ReceiptExecutor()
    result = run_durable_loop(executor, store, _receipt_policy(_governed_intent()))
    assert result["status"] == "BLOCKED"
    assert "in-flight execution identity" in result["block_reason"]
    assert executor.act_calls == 0


# ------------------------------------ 3/4. crash after dispatch (real L6)

def crash_child_main(args_json: str) -> None:
    from tests.helpers.multiproc import install_trust_anchors

    install_trust_anchors()
    args = json.loads(args_json)
    world = make_world(args["aios"])
    if args["decider"] == "uuid":
        decider = lambda observation, state: {"logical_operation_id": "op-" + uuid.uuid4().hex}
    else:
        decider = lambda observation, state: {}
    run(world, Adapter(crash=True), WalStateStore(args["state"]), decider=decider)
    os._exit(3)  # reached only when no dispatch happened


def _run_crash_child(tmp_path, decider):
    args = json.dumps({"aios": str(tmp_path / "aios"), "state": str(tmp_path / "state.json"), "decider": decider})
    code = "import sys; from tests.test_b2_execution_identity import crash_child_main; crash_child_main(sys.argv[1])"
    return subprocess.run([sys.executable, "-c", code, args], cwd=REPO, env=_child_env(),
                          capture_output=True, text=True, timeout=180)


def test_crash_after_dispatch_resume_never_dispatches_again(tmp_path):
    proc = _run_crash_child(tmp_path, "none")
    assert proc.returncode == 137, (proc.returncode, proc.stderr[-2000:])
    world = make_world(tmp_path / "aios")
    expected = oracle_identity(world["contract_id"], world["actor"], 0)
    effects = effects_for(world["aios"], world["contract_id"])
    assert len(effects) == 1, effects
    assert effects[0]["effect_id"] == expected["effect_id"]
    assert effects[0]["logical_operation_id"] == expected["logical_operation_id"]
    assert effects[0]["state"] == "DISPATCHED"
    assert effects[0]["attempt_id"] == expected["attempt_id"]

    adapter = Adapter()
    result = run(world, adapter, WalStateStore(str(tmp_path / "state.json")))
    assert result["status"] == "BLOCKED", result
    # L6 re-create of a DISPATCHED record is a content collision: fail closed, no dispatch.
    assert "collision" in result["block_reason"] or "non-planned" in result["block_reason"]
    assert adapter.calls == 0
    after = effects_for(world["aios"], world["contract_id"])
    assert [e["effect_id"] for e in after] == [expected["effect_id"]]
    assert after[0]["state"] == "DISPATCHED"


def test_decider_cannot_change_identity_between_crash_and_resume(tmp_path):
    proc = _run_crash_child(tmp_path, "uuid")
    assert proc.returncode in (3, 137), (proc.returncode, proc.stderr[-2000:])
    world = make_world(tmp_path / "aios")
    adapter = Adapter()
    run(world, adapter, WalStateStore(str(tmp_path / "state.json")),
        decider=lambda observation, state: {"logical_operation_id": "op-" + uuid.uuid4().hex})
    effects = effects_for(world["aios"], world["contract_id"])
    assert len(effects) <= 1, [e["logical_operation_id"] for e in effects]
    allowed = oracle_identity(world["contract_id"], world["actor"], 0)["logical_operation_id"]
    assert all(e["logical_operation_id"] == allowed for e in effects), effects


# ---------------------------------------------- 5. decider substitution

def test_decider_supplied_operation_id_is_rejected_before_any_effect(tmp_path):
    world = make_world(tmp_path)
    adapter = Adapter()
    result = run(world, adapter, MemoryStateStore(),
                 decider=lambda observation, state: {"logical_operation_id": "evil.op"})
    assert result["status"] == "BLOCKED"
    assert "logical_operation_id" in result["block_reason"]
    assert adapter.calls == 0
    assert effects_for(world["aios"], world["contract_id"]) == []


def test_decider_echoing_the_derived_operation_id_is_accepted(tmp_path):
    world = make_world(tmp_path)
    expected = oracle_identity(world["contract_id"], world["actor"], 0)
    adapter = Adapter()
    result = run(world, adapter, MemoryStateStore(),
                 decider=lambda observation, state: {"logical_operation_id": expected["logical_operation_id"]})
    assert result["status"] == "PASS", result
    assert result["history"][0]["action"]["effect_id"] == expected["effect_id"]
    assert result["history"][0]["action"]["attempt_id"] == expected["attempt_id"]


def test_governed_state_carries_protected_identity(tmp_path):
    world = make_world(tmp_path)
    result = run(world, Adapter(), MemoryStateStore())
    assert result["status"] == "PASS"
    assert result["execution_id"] == oracle_execution_id(world["contract_id"], world["actor"])
    assert result["identity_version"] == 1
    assert result["actor"] == world["actor"]
    assert result["contract_id"] == world["contract_id"]
    assert result["permit_id"] == world["permit_id"]


# --------------------------------------------- 6. verifier patch mutation

@pytest.mark.parametrize("field", IDENTITY_FIELDS)
def test_verifier_patch_cannot_change_identity_fields(tmp_path, field):
    world = make_world(tmp_path)
    store = MemoryStateStore()

    def verifier(result, state):
        return {**_default_verifier(result, state), "state_patch": {field: "tampered"}}

    result = run(world, Adapter(), store, verifier=verifier)
    assert result["status"] == "BLOCKED", result
    assert "protected fields" in result["block_reason"]
    assert store.state["execution_id"] == oracle_execution_id(world["contract_id"], world["actor"])
    assert store.state[field] != "tampered"


# ------------------------------------------------- 7. raw WAL tampering

@pytest.mark.parametrize("tamper", ["execution_id", "identity_version", "actor", "drop_execution_id", "drop_all_identity"])
def test_raw_wal_identity_tampering_blocks_resume(tmp_path, tamper):
    world = make_world(tmp_path / "aios")
    path = str(tmp_path / "state.json")
    adapter = Adapter()
    first = run(world, adapter, WalStateStore(path))
    assert first["status"] == "PASS"
    assert first["execution_id"] == oracle_execution_id(world["contract_id"], world["actor"])

    raw = WalStateStore(path)
    state = dict(raw.load())
    if tamper == "execution_id":
        state["execution_id"] = "EX-" + "0" * 64
    elif tamper == "identity_version":
        state["identity_version"] = 2
    elif tamper == "actor":
        state["actor"] = "agent:other"
    elif tamper == "drop_execution_id":
        state.pop("execution_id")
    else:
        for field in ("execution_id", "identity_version", "actor"):
            state.pop(field)
    raw.save_if(state, raw.load_versioned()[1])  # R-A1: governed state only via CAS

    result = run(world, adapter, WalStateStore(path))
    assert result["status"] == "BLOCKED", result
    assert result["status"] != "PASS"
    assert adapter.calls == 1
    if tamper == "drop_all_identity":
        assert result["repair_obligation"]["kind"] == "LEGACY_EXECUTION_IDENTITY"
    else:
        assert "execution identity" in result["block_reason"]


# ------------------------------------------------------------ 8. legacy

def test_fresh_legacy_bootstrap_is_initialised(tmp_path):
    world = make_world(tmp_path)
    store = MemoryStateStore({"contract_id": world["contract_id"], "permit_id": world["permit_id"],
                              "policy_digest": world["contract"]["policy_digest"],
                              "step": 0, "status": "RUNNING", "history": []})
    adapter = Adapter()
    result = run(world, adapter, store)
    assert result["status"] == "PASS", result
    assert result["execution_id"] == oracle_execution_id(world["contract_id"], world["actor"])
    assert adapter.calls == 1


@pytest.mark.parametrize("legacy", ["with_history", "step_advanced", "in_flight", "terminal_pass", "terminal_blocked"])
def test_non_fresh_legacy_state_is_blocked_with_repair_obligation(tmp_path, legacy):
    world = make_world(tmp_path)
    state = {"contract_id": world["contract_id"], "permit_id": world["permit_id"],
             "policy_digest": world["contract"]["policy_digest"], "step": 0, "status": "RUNNING", "history": []}
    if legacy == "with_history":
        state["step"] = 1
        state["history"] = [{"step": 1, "decision": {"logical_operation_id": "old-op"}}]
    elif legacy == "step_advanced":
        state["step"] = 1
    elif legacy == "in_flight":
        state["in_flight_attempt"] = {"effect_id": "effect-x", "attempt_id": "attempt-x", "status": "PREPARED"}
    else:
        status = "PASS" if legacy == "terminal_pass" else "BLOCKED"
        state["status"] = status
        state["step"] = 1
        state["terminal_evidence"] = {"step": 1, "status": status, "verification": {"verified": True}}
    store = MemoryStateStore(state)
    adapter = Adapter()
    result = run(world, adapter, store)
    assert result["status"] == "BLOCKED", result
    assert result["repair_obligation"]["kind"] == "LEGACY_EXECUTION_IDENTITY"
    assert "execution_id" not in store.state
    assert adapter.calls == 0
    assert effects_for(world["aios"], world["contract_id"]) == []
    # idempotent: a second run stays BLOCKED and never acts
    again = run(world, adapter, store)
    assert again["status"] == "BLOCKED"
    assert adapter.calls == 0


def test_fresh_looking_legacy_state_with_prior_l6_effect_is_blocked(tmp_path):
    world = make_world(tmp_path)
    # Old code keyed effects by a decider-chosen id; it may have dispatched before crashing.
    effect = ea.create_effect(world["aios"], world["contract_id"], "legacy-op", world["actor"],
                              world["permit_id"], "external_effect")
    ea.dispatch(world["aios"], effect["effect_id"], world["actor"], f"{effect['effect_id']}:attempt:1", CAPABILITY)
    store = MemoryStateStore({"contract_id": world["contract_id"], "permit_id": world["permit_id"],
                              "policy_digest": world["contract"]["policy_digest"]})
    adapter = Adapter()
    result = run(world, adapter, store)
    assert result["status"] == "BLOCKED", result
    assert result["repair_obligation"]["kind"] == "LEGACY_EXECUTION_IDENTITY"
    assert adapter.calls == 0
    assert len(effects_for(world["aios"], world["contract_id"])) == 1


# ------------------------------------------------------- 9. L6 conflicts

def test_l6_identity_collision_blocks_before_dispatch(tmp_path):
    world = make_world(tmp_path)
    expected = oracle_identity(world["contract_id"], world["actor"], 0)
    ea.create_effect(world["aios"], world["contract_id"], expected["logical_operation_id"], world["actor"],
                     world["permit_id"], "external_effect")
    path = os.path.join(world["aios"], "effects", expected["effect_id"] + ".json")
    with open(path, encoding="utf-8") as fh:
        record = json.load(fh)
    record["permit_id"] = "PT-" + "0" * 64  # same identity, different content
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(record, fh)
    adapter = Adapter()
    result = run(world, adapter, MemoryStateStore())
    assert result["status"] == "BLOCKED", result
    assert "collision" in result["block_reason"]
    assert adapter.calls == 0


def test_existing_non_planned_effect_blocks_without_dispatch(tmp_path):
    world = make_world(tmp_path)
    expected = oracle_identity(world["contract_id"], world["actor"], 0)
    ea.create_effect(world["aios"], world["contract_id"], expected["logical_operation_id"], world["actor"],
                     world["permit_id"], "external_effect")
    ea.dispatch(world["aios"], expected["effect_id"], world["actor"], expected["attempt_id"], CAPABILITY)
    adapter = Adapter()
    result = run(world, adapter, MemoryStateStore())
    assert result["status"] == "BLOCKED", result
    assert "collision" in result["block_reason"] or "non-planned" in result["block_reason"]
    assert adapter.calls == 0
    assert effects_for(world["aios"], world["contract_id"])[0]["state"] == "DISPATCHED"


def test_l6_returned_identity_mismatch_blocks_before_dispatch(tmp_path, monkeypatch):
    world = make_world(tmp_path)
    real = ea.create_effect

    def lying_create_effect(*args, **kwargs):
        record = dict(real(*args, **kwargs))
        record["effect_id"] = "EF-" + "f" * 64
        return record

    monkeypatch.setattr("core.orchestrator.create_effect", lying_create_effect, raising=False)
    adapter = Adapter()
    result = run(world, adapter, MemoryStateStore())
    assert result["status"] == "BLOCKED", result
    assert "L6 effect identity" in result["block_reason"]
    assert adapter.calls == 0
    assert all(e["state"] == "PLANNED" for e in effects_for(world["aios"], world["contract_id"]))


def test_permit_rotation_during_execution_is_blocked(tmp_path):
    """D2: existing binding check; a changed permit never migrates."""
    world = make_world(tmp_path)
    store = MemoryStateStore()
    first = run_governed_execution(
        executor=make_executor(world, Adapter()), store=store,
        policy=LoopPolicy(max_steps=1, terminal_evaluator=lambda v, s: None,
                          action_authorizer=lambda d, s: None,
                          policy_digest=world["contract"]["policy_digest"],
                          terminal_states=frozenset(world["contract"]["terminal_states"])))
    assert first["status"] == "INCONCLUSIVE"
    store.state["status"] = "RUNNING"  # pretend the execution is still open
    store.state.pop("terminal_evidence", None)
    rotated = persist_permit(world["aios"], world["contract"], "aios:root2")  # valid, externally issued
    assert rotated["permit_id"] != world["permit_id"]
    adapter = Adapter()
    result = run(world, adapter, store, permit_id=rotated["permit_id"])
    assert result["status"] == "BLOCKED"
    assert "binding" in result["block_reason"]
    assert store.state["permit_id"] == world["permit_id"]
    assert adapter.calls == 0


# --------------------------------------------- 10. forged receipt lineage

@pytest.mark.parametrize("override", [
    {"attempt_id": None},  # filled below: attempt 2 of the same effect
    {"effect_id": "EF-" + "0" * 64},
])
def test_forged_receipt_lineage_is_rejected(override):
    expected = oracle_identity("CT-b2", "agent:b2", 0)
    if "attempt_id" in override:
        override = {"attempt_id": expected["effect_id"] + ":attempt:2"}
    executor = _ReceiptExecutor(receipt_override=override)
    result = run_durable_loop(executor, MemoryStateStore(), _receipt_policy(_governed_intent()))
    assert result["status"] == "BLOCKED"
    assert "lineage" in result["block_reason"]


@pytest.mark.parametrize("bad", ["attempt_2", "attempt_suffix", "foreign_effect_attempt", "missing_operation"])
def test_intent_identity_must_be_exact_attempt_one(bad):
    expected = oracle_identity("CT-b2", "agent:b2", 0)

    def identity(state, step):
        value = dict(expected)
        if bad == "attempt_2":
            value["attempt_id"] = expected["effect_id"] + ":attempt:2"
        elif bad == "attempt_suffix":
            value["attempt_id"] = expected["attempt_id"] + "x"
        elif bad == "foreign_effect_attempt":
            value["attempt_id"] = "EF-" + "0" * 64 + ":attempt:1"
        else:
            value.pop("logical_operation_id")
        return value

    executor = _ReceiptExecutor()
    result = run_durable_loop(executor, MemoryStateStore(), _receipt_policy(identity))
    assert result["status"] == "BLOCKED"
    assert executor.act_calls == 0
    assert "intent identity" in result["block_reason"]


def test_governed_receipt_mode_intent_equals_l6_identity_and_passes():
    executor = _ReceiptExecutor()
    result = run_durable_loop(executor, MemoryStateStore(), _receipt_policy(_governed_intent()))
    assert result["status"] == "PASS"
    receipt = result["history"][0]["verification"]["receipt"]
    expected = oracle_identity("CT-b2", "agent:b2", 0)
    assert receipt["effect_id"] == expected["effect_id"]
    assert receipt["attempt_id"] == expected["attempt_id"]


# ------------------------------------------- 11. ungoverned compatibility

def test_ungoverned_receipt_loop_keeps_uuid_intents(tmp_path):
    ids = []
    for _ in range(2):
        store = MemoryStateStore()
        policy = LoopPolicy(max_steps=3, terminal_evaluator=lambda v, s: "PASS",
                            action_authorizer=lambda d, s: None, require_execution_receipt=True,
                            execution_receipt_validator=lambda r, s: None,
                            state_patch_validator=lambda p, r, s: None)
        with pytest.raises(_Crash):
            run_durable_loop(_ReceiptExecutor(crash=True), store, policy)
        intent = store.state["in_flight_attempt"]
        assert re.fullmatch(r"effect-[0-9a-f]{32}", intent["effect_id"])
        assert re.fullmatch(r"attempt-[0-9a-f]{32}", intent["attempt_id"])
        assert "logical_operation_id" not in intent
        ids.append(intent["effect_id"])
    assert ids[0] != ids[1]


def test_ungoverned_non_receipt_loop_still_accepts_data_patches():
    class Ex:
        def observe(self, s): return {}
        def decide(self, o, s): return {}
        def act(self, d, s): return {"done": True}
        def verify(self, r, s): return {"ok": True, "state_patch": {"note": "kept"}}

    policy = LoopPolicy(max_steps=1, terminal_evaluator=lambda v, s: "PASS", action_authorizer=lambda d, s: None)
    result = run_durable_loop(Ex(), MemoryStateStore(), policy)
    assert result["status"] == "PASS"
    assert result["note"] == "kept"
    assert "execution_id" not in result


# --------------------------------------- 12. concurrency: BLOCKED on B4

def test_end_to_end_concurrent_state_safety_is_blocked_on_b4():
    pytest.skip("BLOCKED on B4: L6 dispatch CAS gives one winner (B0), but the durable WAL "
                "state save has no compare-and-swap, so a losing worker can overwrite the "
                "winner's state (H-02). Not claimed as passing in B2.")
