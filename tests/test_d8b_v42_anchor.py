"""D8b r3 protocol v4.2, increment 1: anchor hardening (AUTHOR-EXECUTED tests).

Covers: exact prepared WAL record (prepare_save_if / commit_prepared), governed
WAL exclusivity for namespace writes, client freshness (response_time skew,
external nonce), and the client's refusal to abort a terminal pending point.
"""
from __future__ import annotations

import pytest

import core.anchor as anchor_mod
import core.effect_authority as ea
from core.anchor import AnchorClient, AnchorUnavailable, GovernedAnchor
from core.durable_wal import DurableWalIntegrityError
from core.orchestrator import derive_execution_id
from core.wal_state_store import StateVersionConflict, StateWriteRequiresCAS, WalStateStore
from tests.test_ws_a_authority_state import Adapter, governed, make_world


def _vetoed(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    assert governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False,
                                                                   "evidence": "veto"})["status"] == "INCONCLUSIVE"
    return world, store


def test_namespace_writes_are_refused_on_a_governed_wal(tmp_path):
    _world, store = _vetoed(tmp_path)
    with pytest.raises(StateWriteRequiresCAS):
        store.commit_namespace("memory", {"x": 1})
    with pytest.raises(StateWriteRequiresCAS):
        store.append_namespace("memory", {"x": 1})


def test_namespace_writes_still_work_on_an_ungoverned_wal(tmp_path):
    store = WalStateStore(str(tmp_path / "u.json"))
    store.append_namespace("memory", {"e": 1})
    store.commit_namespace("memory", [{"e": 1}, {"e": 2}])


def test_prepared_record_is_written_exactly_and_idempotently(tmp_path):
    store = WalStateStore(str(tmp_path / "u.json"))
    state = {"note": "plain"}
    record = store.prepare_save_if(state, 0)
    assert store.wal.replay().records == [] or len(store.wal.replay().records) == 0  # nothing written yet
    assert store.commit_prepared(record, 0) == 1
    assert store.wal.replay().records[-1] == record
    # recovery: the same record again is a no-op success at the same version
    store.wal.append_prepared(record, lambda replay: None)
    assert len(store.wal.replay().records) == 1


def test_prepared_record_cannot_be_tampered_or_replayed_out_of_order(tmp_path):
    store = WalStateStore(str(tmp_path / "u.json"))
    first = store.prepare_save_if({"n": 1}, 0)
    second_early = store.prepare_save_if({"n": 2}, 0)  # also built against the empty WAL
    store.commit_prepared(first, 0)
    with pytest.raises((DurableWalIntegrityError, StateVersionConflict)):
        store.commit_prepared(second_early, 0)          # stale successor
    nxt = store.prepare_save_if({"n": 3}, 1)
    with pytest.raises(DurableWalIntegrityError):
        store.wal.append_prepared({**nxt, "checksum": "0" * 64}, lambda r: None)
    bad = dict(nxt, payload={"namespace": "state", "state": {"n": 4}})  # body changed, checksum stale
    with pytest.raises(DurableWalIntegrityError):
        store.wal.append_prepared(bad, lambda r: None)


def test_client_rejects_an_answer_with_a_skewed_service_time(tmp_path, monkeypatch):
    client = AnchorClient.from_environment()
    store_id = ea.load_store_identity(make_world(tmp_path / "aios")["aios"], create=True)
    real = anchor_mod.time.time
    monkeypatch.setattr(anchor_mod.time, "time", lambda: real() + anchor_mod.MAX_CLOCK_SKEW_SECONDS + 60)
    with pytest.raises(AnchorUnavailable, match="time"):
        client.call("read", store_id=store_id, execution_id="EX-" + "c" * 64)


@pytest.mark.parametrize("nonce", ["short", "A" * 32, 123, "g" * 32])
def test_client_refuses_a_malformed_external_nonce(nonce):
    with pytest.raises(AnchorUnavailable, match="nonce"):
        AnchorClient.from_environment().call("read", nonce=nonce, store_id="AS-" + "0" * 32,
                                             execution_id="EX-" + "0" * 64)


def test_client_accepts_and_binds_an_external_nonce(tmp_path):
    store_id = ea.load_store_identity(make_world(tmp_path / "aios")["aios"], create=True)
    body = AnchorClient.from_environment().call("read", nonce="ab" * 16, store_id=store_id,
                                                execution_id="EX-" + "d" * 64)
    assert body["nonce"] == "ab" * 16 and type(body["response_time"]) is int


def test_client_never_aborts_a_terminal_pending_point(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    store_id = ea.load_store_identity(world["aios"], create=True)
    ex = derive_execution_id(world["contract_id"], world["actor"])
    anchor = GovernedAnchor(AnchorClient.from_environment(), store_id, ex, world["aios"])
    anchor._call("begin")
    state = {"forged": True}
    rec = store.wal.prepare_append(transition="STATE_COMMITTED", payload={"namespace": "state", "state": state})
    anchor.prepare(store, 1, state, {"status": "BLOCKED"}, wal_record=rec)
    assert anchor.record["pending"]["terminal_status"] == "BLOCKED"
    assert anchor.abort() is False
    assert anchor.client.call("read", store_id=store_id, execution_id=ex)["record"]["pending"] is not None


def test_wal_backed_prepare_without_the_exact_record_is_refused(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    store_id = ea.load_store_identity(world["aios"], create=True)
    anchor = GovernedAnchor(AnchorClient.from_environment(), store_id,
                            derive_execution_id(world["contract_id"], world["actor"]), world["aios"])
    anchor._call("begin")
    with pytest.raises(AnchorUnavailable, match="exact WAL record"):
        anchor.prepare(store, 1, {"x": 1}, None)
