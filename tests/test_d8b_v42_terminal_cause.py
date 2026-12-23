"""D8b r3 v4.2 (E1): terminal cause in the L6 decision core (AUTHOR-EXECUTED)."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import core.effect_authority as ea
from core.mutation import canonical_json
from core.orchestrator import derive_execution_id, terminal_cause
from core.wal_state_store import WalStateStore
from tests.test_ws_a_authority_state import Adapter, governed, make_world


def _decision(world):
    return ea.read_terminal_decision(world["aios"], derive_execution_id(world["contract_id"], world["actor"]))


def _path(world):
    return Path(world["aios"]) / ea._terminal_rel(derive_execution_id(world["contract_id"], world["actor"]))


def test_pass_records_verified_pass_and_a_matching_core_digest(tmp_path):
    world = make_world(tmp_path / "aios")
    assert governed(world, Adapter(), WalStateStore(str(tmp_path / "s.json")))["status"] == "PASS"
    d = _decision(world)
    assert d["terminal_cause"]["kind"] == "VERIFIED_PASS"
    assert d["decision_core_digest"] == ea.decision_core_digest(d)


def test_verifier_veto_records_verifier_rejected(tmp_path):
    world = make_world(tmp_path / "aios")
    governed(world, Adapter(), WalStateStore(str(tmp_path / "s.json")),
             verifier=lambda r, s: {"verified": False, "evidence": "veto"})
    assert _decision(world)["terminal_cause"]["kind"] == "VERIFIER_REJECTED"


@pytest.mark.parametrize("state,kind", [
    ({"status": "PASS"}, "VERIFIED_PASS"),
    ({"status": "BLOCKED", "repair_obligation": {"kind": "x"}, "block_reason": "r"}, "AUTHORITY_BLOCK"),
    ({"status": "INCONCLUSIVE", "terminal_evidence": {"verification": {"verified": False}}}, "VERIFIER_REJECTED"),
    ({"status": "BLOCKED", "block_reason": "adapter failed"}, "EXECUTION_FAILURE"),
    ({"status": "INCONCLUSIVE", "step": 3}, "BUDGET_EXHAUSTED"),
    ({"status": "INCONCLUSIVE", "step": 1}, "POLICY_TERMINAL"),
])
def test_cause_derivation_is_deterministic(state, kind):
    assert terminal_cause(state, 3)["kind"] == kind
    assert terminal_cause(state, 3) == terminal_cause(dict(state), 3)


def test_block_reason_text_is_bound_by_the_detail_digest():
    a = terminal_cause({"status": "BLOCKED", "block_reason": "one"}, 3)
    b = terminal_cause({"status": "BLOCKED", "block_reason": "two"}, 3)
    assert a["kind"] == b["kind"] and a["detail_digest"] != b["detail_digest"]


@pytest.mark.parametrize("mutate,match", [
    (lambda r: r["terminal_cause"].update(kind="VERIFIER_REJECTED"), "cause|decision_core_digest"),
    (lambda r: r["terminal_cause"].update(kind="SOMETHING"), "cause"),
    (lambda r: r.pop("terminal_cause"), "fields"),
    (lambda r: r.update(decision_core_digest="0" * 64), "decision_core_digest"),
])
def test_tampered_cause_or_core_digest_makes_the_decision_unreadable(tmp_path, mutate, match):
    world = make_world(tmp_path / "aios")
    governed(world, Adapter(), WalStateStore(str(tmp_path / "s.json")))
    record = json.loads(_path(world).read_text())
    mutate(record)
    _path(world).write_text(canonical_json(record))
    with pytest.raises(ea.TransitionError, match=match):
        _decision(world)


def test_non_pass_decision_cannot_claim_verified_pass(tmp_path):
    world = make_world(tmp_path / "aios")
    with pytest.raises(ea.TransitionError, match="does not match the terminal status"):
        ea.record_terminal_decision(
            world["aios"], execution_id=derive_execution_id(world["contract_id"], world["actor"]),
            contract_id=world["contract_id"], permit_id=world["permit_id"], actor=world["actor"],
            status="INCONCLUSIVE", step=0, effect_ids=[], history_digest="c" * 64, terminal_evidence_digest="d" * 64,
            caller_verification={"verified": False, "evidence_digest": "e" * 64},
            terminal_cause={"kind": "VERIFIED_PASS", "detail_digest": "9" * 64})


def test_pass_decision_must_claim_verified_pass(tmp_path):
    world = make_world(tmp_path / "aios")
    with pytest.raises(ea.TransitionError, match="does not match the terminal status"):
        ea.record_terminal_decision(
            world["aios"], execution_id=derive_execution_id(world["contract_id"], world["actor"]),
            contract_id=world["contract_id"], permit_id=world["permit_id"], actor=world["actor"],
            status="PASS", step=0, effect_ids=[], history_digest="c" * 64, terminal_evidence_digest="d" * 64,
            caller_verification={"verified": True, "evidence_digest": "e" * 64},
            terminal_cause={"kind": "POLICY_TERMINAL", "detail_digest": "9" * 64})
