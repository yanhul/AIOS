"""D8b r3 v4.2 (D): projection Pi from L6 effects to the governed decision
(AUTHOR-EXECUTED). Pi maps execution EX and step k to exactly one effect id
EF(contract, "EX:step:k", actor); retries are attempts of that one effect.
The L6 decision, the anchor point and Q bind store_id, namespace, WAL id and
generation (the anchor record is keyed by namespace, store and execution)."""
from __future__ import annotations

import pytest

import core.effect_authority as ea
from core.anchor import AnchorClient
from core.orchestrator import derive_execution_id, derive_operation_identity
from core.wal_state_store import WalStateStore
from tests.test_ws_a_authority_state import Adapter, governed, make_world

CAUSE = {"kind": "VERIFIED_PASS", "detail_digest": "9" * 64}


def _pass(world, step, effect_ids):
    return ea.record_terminal_decision(
        world["aios"], execution_id=derive_execution_id(world["contract_id"], world["actor"]),
        contract_id=world["contract_id"], permit_id=world["permit_id"], actor=world["actor"], status="PASS",
        step=step, effect_ids=effect_ids, history_digest="0" * 64, terminal_evidence_digest="1" * 64,
        caller_verification={"verified": True, "evidence_digest": "2" * 64}, terminal_cause=CAUSE)


def _ids(world, steps):
    return [derive_operation_identity(world["contract_id"], world["actor"], k)["effect_id"] for k in steps]


def test_pi_is_injective_over_steps_and_executions():
    a = {derive_operation_identity("CT-a", "actor", k)["effect_id"] for k in range(50)}
    b = {derive_operation_identity("CT-b", "actor", k)["effect_id"] for k in range(50)}
    c = {derive_operation_identity("CT-a", "other", k)["effect_id"] for k in range(50)}
    assert len(a) == len(b) == len(c) == 50 and not (a & b) and not (a & c)


@pytest.mark.parametrize("steps", [[1, 0], [0, 0], [0, 2], [1], [0, 1, 2]])
def test_sparse_duplicated_reordered_or_extra_step_effects_are_refused(tmp_path, steps):
    world = make_world(tmp_path / "aios")
    with pytest.raises(ea.TransitionError, match="one effect per completed step|derived step effects"):
        _pass(world, 2, _ids(world, steps))


def test_foreign_execution_effects_are_refused(tmp_path):
    world = make_world(tmp_path / "aios")
    foreign = [derive_operation_identity(world["contract_id"], "someone-else", k)["effect_id"] for k in range(1)]
    with pytest.raises(ea.TransitionError, match="derived step effects"):
        _pass(world, 1, foreign)


def test_a_second_effect_for_the_same_step_is_the_same_effect(tmp_path):
    world = make_world(tmp_path / "aios")
    op = derive_operation_identity(world["contract_id"], world["actor"], 0)
    first = ea.create_effect(world["aios"], world["contract_id"], op["logical_operation_id"], world["actor"],
                             world["permit_id"], "external_effect")
    again = ea.create_effect(world["aios"], world["contract_id"], op["logical_operation_id"], world["actor"],
                             world["permit_id"], "external_effect")
    assert first["effect_id"] == again["effect_id"] == op["effect_id"]  # idempotent: no second effect


def test_retried_run_produces_one_effect_per_step_and_l6_agrees(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    assert governed(world, Adapter(), store)["status"] == "PASS"
    assert governed(world, Adapter(), WalStateStore(str(tmp_path / "s.json")))["status"] == "PASS"  # resume
    d = ea.read_terminal_decision(world["aios"], derive_execution_id(world["contract_id"], world["actor"]))
    assert d["effect_ids"] == _ids(world, range(d["step"]))
    for effect_id in d["effect_ids"]:
        assert ea.read_validated_effect(world["aios"], effect_id)["state"] == "OBSERVED_SUCCESS"


def test_l6_anchor_and_wal_bind_store_namespace_wal_id_and_generation(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    assert governed(world, Adapter(), store)["status"] == "PASS"
    ex = derive_execution_id(world["contract_id"], world["actor"])
    store_id = ea.load_store_identity(world["aios"])
    d = ea.read_terminal_decision(world["aios"], ex)
    assert d["store_id"] == store_id
    client = AnchorClient.from_environment()
    body = client.call("read", store_id=store_id, execution_id=ex)
    assert body["namespace"] == client.namespace and body["enrolled_store_id"] == store_id
    replay = store.wal.replay()
    committed = body["record"]["committed"]
    assert (committed["wal_id"], committed["generation"], committed["wal_head"], committed["wal_sequence"]) == \
        (replay.wal_id, replay.generation, replay.head, len(replay.records))
    from core.anchor import digest
    assert committed["terminal_decision_digest"] == digest(dict(d))
    # another store id cannot read this namespace's execution as its own
    other = "AS-" + "f" * 32
    assert client.call("read", store_id=other, execution_id=ex)["enrolled_store_id"] == store_id != other
