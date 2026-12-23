"""D8b-A: the governed terminal decision is an L6 record, decided before L3.

Reproducer #3 of the D8b review (caller-verifier veto erased by editing L3)
must end BLOCKED. Residual same-UID forgery of the L6 record itself is kept as
an explicit residual test (not hidden), see test_residual_*.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

import core.effect_authority as ea
from core.mutation import canonical_json
from core.orchestrator import (
    L6_BACKING_REASON, derive_execution_id, derive_operation_identity, terminal_evidence_digest,
    terminal_history_digest,
)
from core.wal_state_store import WalStateStore
from tests.test_ws_a_authority_state import Adapter, governed, make_world


def _records(store):
    return [json.loads(l) for l in Path(store.wal_path).read_text().splitlines() if l.strip()]


def _last_state(store):
    return [r["payload"]["state"] for r in _records(store) if "state" in r["payload"]][-1]


def _forge_pass(state, verification):
    s = json.loads(json.dumps(state))
    s.update({"status": "PASS", "terminal_evidence": {"step": s["step"], "status": "PASS",
                                                      "verification": verification}})
    s["history"][-1]["verification"] = verification
    s.pop("block_reason", None)
    return s


def _cas_write(store, state):
    store.save_if(state, store.load_versioned()[1])


def _decision(world):
    return ea.read_terminal_decision(world["aios"], derive_execution_id(world["contract_id"], world["actor"]))


def _vetoed(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    veto = governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False, "evidence": "vetoed"})
    assert veto["status"] == "INCONCLUSIVE"
    return world, store


def test_reproducer_3_veto_erasure_is_blocked(tmp_path):
    world, store = _vetoed(tmp_path)
    assert _decision(world)["status"] == "INCONCLUSIVE"
    _cas_write(store, _forge_pass(_last_state(store), {"verified": True, "evidence": "forged-approval"}))
    adapter = Adapter()
    result = governed(world, adapter, WalStateStore(str(tmp_path / "s.json")))
    assert result["status"] == "BLOCKED"
    assert result["block_reason"].startswith(L6_BACKING_REASON)
    assert adapter.calls == 0
    assert _decision(world)["status"] == "INCONCLUSIVE"  # L6 decision is immutable


def test_l6_refuses_pass_for_an_execution_already_decided(tmp_path):
    world, store = _vetoed(tmp_path)
    state = _forge_pass(_last_state(store), {"verified": True, "evidence": "x"})
    ex = derive_execution_id(world["contract_id"], world["actor"])
    with pytest.raises(ea.TerminalDecisionConflict):
        ea.record_terminal_decision(
            world["aios"], execution_id=ex, contract_id=world["contract_id"], permit_id=world["permit_id"],
            actor=world["actor"], status="PASS", step=1,
            effect_ids=[derive_operation_identity(world["contract_id"], world["actor"], 0)["effect_id"]],
            history_digest=terminal_history_digest(state), terminal_evidence_digest=terminal_evidence_digest(state))


def _direct_pass(world, step, effect_ids):
    return ea.record_terminal_decision(
        world["aios"], execution_id=derive_execution_id(world["contract_id"], world["actor"]),
        contract_id=world["contract_id"], permit_id=world["permit_id"], actor=world["actor"], status="PASS",
        step=step, effect_ids=effect_ids, history_digest="0" * 64, terminal_evidence_digest="1" * 64)


def test_l6_refuses_pass_without_observed_success(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    governed(world, Adapter(sign=False), store, verifier=lambda r, s: {"verified": False, "evidence": None})
    os.unlink(os.path.join(world["aios"], ea._terminal_rel(derive_execution_id(world["contract_id"], world["actor"]))))
    effect = derive_operation_identity(world["contract_id"], world["actor"], 0)["effect_id"]
    with pytest.raises(ea.TransitionError, match="PASS refused: step 0 effect is UNKNOWN"):
        _direct_pass(world, 1, [effect])


def test_l6_refuses_pass_with_missing_effect_or_pending_terminal_step(tmp_path):
    world = make_world(tmp_path / "aios")
    ea.create_effect(world["aios"], world["contract_id"], "unrelated-op", world["actor"], world["permit_id"],
                     "external_effect")  # establishes the store identity
    with pytest.raises(ea.TransitionError, match="no L6 effect"):
        _direct_pass(world, 1, [derive_operation_identity(world["contract_id"], world["actor"], 0)["effect_id"]])
    pending = derive_operation_identity(world["contract_id"], world["actor"], 0)
    ea.create_effect(world["aios"], world["contract_id"], pending["logical_operation_id"], world["actor"],
                     world["permit_id"], "external_effect")
    with pytest.raises(ea.TransitionError, match="effect exists at the terminal step"):
        _direct_pass(world, 0, [])


def test_l6_refuses_pass_naming_another_executions_effect(tmp_path):
    world = make_world(tmp_path / "aios")
    other = ea.create_effect(world["aios"], world["contract_id"], "not-this-execution", world["actor"],
                             world["permit_id"], "external_effect")
    with pytest.raises(ea.TransitionError, match="not this execution's step 0"):
        _direct_pass(world, 1, [other["effect_id"]])


def test_genuine_pass_records_l6_decision_and_resume_accepts_it(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    assert governed(world, Adapter(), store)["status"] == "PASS"
    decision = _decision(world)
    assert decision["status"] == "PASS" and decision["step"] == 1
    assert decision["history_digest"] == terminal_history_digest(store.load())
    adapter = Adapter()
    assert governed(world, adapter, WalStateStore(str(tmp_path / "s.json")))["status"] == "PASS"
    assert adapter.calls == 0


def test_identical_decision_is_idempotent(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    governed(world, Adapter(), store)
    d = _decision(world)
    again = ea.record_terminal_decision(world["aios"], **{k: d[k] for k in (
        "execution_id", "contract_id", "permit_id", "actor", "status", "step", "effect_ids", "history_digest",
        "terminal_evidence_digest")})
    assert again == d


def test_pass_whose_history_differs_from_the_l6_decision_is_blocked(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    governed(world, Adapter(), store)
    _cas_write(store, _forge_pass(store.load(), {"verified": True, "evidence": "rewritten"}))
    result = governed(world, Adapter(), WalStateStore(str(tmp_path / "s.json")))
    assert result["status"] == "BLOCKED" and "does not match the L6 terminal decision" in result["block_reason"]


def test_pass_without_any_l6_decision_is_blocked(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    governed(world, Adapter(), store)
    os.unlink(os.path.join(world["aios"], ea._terminal_rel(derive_execution_id(world["contract_id"], world["actor"]))))
    result = governed(world, Adapter(), WalStateStore(str(tmp_path / "s.json")))
    assert result["status"] == "BLOCKED" and "no L6 terminal decision" in result["block_reason"]


def test_running_l3_after_a_recorded_decision_is_blocked(tmp_path):
    world, store = _vetoed(tmp_path)
    boot = _records(store)[0]["payload"]["state"]
    _cas_write(store, boot)  # roll L3 back to the bootstrap to re-run the vetoed execution
    adapter = Adapter()
    result = governed(world, adapter, WalStateStore(str(tmp_path / "s.json")))
    assert result["status"] == "BLOCKED" and "already recorded terminal INCONCLUSIVE" in result["block_reason"]
    assert adapter.calls == 0


def test_crash_between_l6_decision_and_l3_commit_resumes_blocked(tmp_path, monkeypatch):
    """Process death after the L6 decision, before the terminal L3 record: L6
    wins, the resume is BLOCKED and nothing is executed again."""
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))

    class Death(BaseException):
        pass

    real = WalStateStore.save_if

    def dying_save_if(self, state, expected):
        if state.get("status") == "PASS":
            raise Death()
        return real(self, state, expected)

    with monkeypatch.context() as m:
        m.setattr(WalStateStore, "save_if", dying_save_if)
        with pytest.raises(Death):
            governed(world, Adapter(), store)
    assert _decision(world)["status"] == "PASS"
    assert store.load().get("status", "RUNNING") == "RUNNING"
    adapter = Adapter()
    result = governed(world, adapter, WalStateStore(str(tmp_path / "s.json")))
    assert result["status"] == "BLOCKED" and "already recorded terminal PASS" in result["block_reason"]
    assert adapter.calls == 0


def test_residual_same_uid_forgery_of_l6_decision_and_l3_is_accepted(tmp_path):
    """RESIDUAL (not fixed, C-2 / D8b-B BLOCKED): a writer with the store's UID
    can rewrite the L6 decision file and L3 together. This test documents the
    gap; it must start failing once writer-side authenticity exists."""
    world, store = _vetoed(tmp_path)
    forged = _forge_pass(_last_state(store), {"verified": True, "evidence": "forged-approval"})
    path = os.path.join(world["aios"], ea._terminal_rel(derive_execution_id(world["contract_id"], world["actor"])))
    record = json.loads(Path(path).read_text())
    record.update({"status": "PASS", "history_digest": terminal_history_digest(forged),
                   "terminal_evidence_digest": terminal_evidence_digest(forged)})
    Path(path).write_text(canonical_json(record))
    _cas_write(store, forged)
    assert governed(world, Adapter(), WalStateStore(str(tmp_path / "s.json")))["status"] == "PASS"
