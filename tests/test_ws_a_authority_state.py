"""WS-A (Authority & State) adversarial regression tests.

Covers: unauthorized terminal-state writes (D8 P3/P4 reader side), stale
version / concurrent mutation (WAL CAS), revoked authorization at consume,
crash between consume and dispatch, replay / duplicate dispatch, missing or
invalid L6 evidence behind a governed PASS, and rollback of L3 against L6.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import core.effect_authority as ea
from core.authority import persist_contract, persist_permit
from core.authority_store import recover_authority_store
from core.capability_catalog import load_catalog
from core.contract import contract_identity
from core.durable_loop import LoopPolicy, MemoryStateStore, run_durable_loop
from core.mutation import RecoveryQuarantineError, TransitionError
from core.orchestrator import (
    L6_BACKING_REASON,
    GovernedStateConflict,
    GovernedStateMismatch,
    _VersionedStore,
    verify_governed_l6_backing,
    GovernedRuntimeExecutor,
    derive_operation_identity,
    run_governed_execution,
)
from core.policy_registry import persist_policy
from core.runtime import ProviderReceipt
from core.wal_state_store import StateVersionConflict, StateWriteRequiresCAS, WalStateStore
from tests.helpers.multiproc import race, trust_anchor_env
from tests.provider_keys import signed
from tests.retry_issuers import signed_retry_auth

REPO = Path(__file__).resolve().parents[1]
CAPABILITY = "try.research"


# --- fixtures ---------------------------------------------------------------

def make_world(aios_dir, *, max_attempts=1, task="ws-a"):
    aios_dir = str(aios_dir)
    os.makedirs(aios_dir, exist_ok=True)
    load_catalog(str(REPO / "capabilities" / "registry.yaml")).persist(aios_dir, "test:ws-a")
    policy_digest = persist_policy(aios_dir, {"policy_type": "GOVERNING_POLICY", "name": "ws-a"})
    contract = {
        "contract_type": "EXECUTION_CONTRACT", "task_id": task, "scope": "ws-a", "actor": "agent:ws-a",
        "capabilities": [f"{CAPABILITY}@1"], "input_digest": "ws-a-input-v1",
        "allowed_effects": ["external_effect"], "evidence_required": ["provider_receipt"],
        "max_attempts": max_attempts, "terminal_states": ["PASS", "BLOCKED", "INCONCLUSIVE"],
        "policy_digest": policy_digest,
    }
    persist_contract(aios_dir, contract)
    permit = persist_permit(aios_dir, contract, "aios:root")
    return {"aios": aios_dir, "contract": contract, "contract_id": contract_identity(contract),
            "permit_id": permit["permit_id"], "actor": contract["actor"]}


class Adapter:
    def __init__(self, *, sign=True):
        self.name = CAPABILITY
        self.sign = sign
        self.calls = 0

    def execute(self, *, contract, effect, attempt_id):
        self.calls += 1
        receipt = ProviderReceipt(self.name, effect["effect_id"], attempt_id, f"op:{self.calls}",
                                  "OBSERVED_SUCCESS", {"effect": effect["effect_id"]})
        return signed(receipt, effect) if self.sign else receipt


def executor(world, adapter, verifier=None):
    return GovernedRuntimeExecutor(
        aios_dir=world["aios"], contract_id=world["contract_id"], permit_id=world["permit_id"],
        actor=world["actor"], adapter=adapter, observer=lambda state: {"phase": "OBSERVE"},
        decider=lambda observation, state: {},
        verifier=verifier or (lambda result, state: {"verified": result["state"] == "OBSERVED_SUCCESS",
                                                     "evidence": result.get("evidence")}),
    )


def policy(world, *, max_steps=1, evaluator=None):
    return LoopPolicy(
        max_steps=max_steps,
        terminal_evaluator=evaluator or (lambda v, s: "PASS" if v["verified"] else "INCONCLUSIVE"),
        action_authorizer=lambda d, s: None,
        policy_digest=world["contract"]["policy_digest"],
        terminal_states=frozenset(world["contract"]["terminal_states"]),
    )


def governed(world, adapter, store, **kw):
    return run_governed_execution(executor=executor(world, adapter, kw.pop("verifier", None)),
                                  store=store, policy=policy(world, **kw))


def cas_save(store, state):
    """Test helper for an explicit versioned state write."""
    _current, version = store.load_versioned()
    return store.save_if(state, version)


def l6_bytes(aios_dir):
    root = os.path.join(aios_dir, "effects")
    if not os.path.isdir(root):
        return {}
    return {n: Path(root, n).read_bytes() for n in sorted(os.listdir(root))}


def forged_pass(state):
    forged = dict(state)
    verification = {"verified": True, "evidence": {"forged": True}}
    forged.update({"status": "PASS", "step": 1,
                   "history": [{"step": 1, "observation": None, "decision": {}, "action": {"forged": True},
                                "verification": verification}],
                   "terminal_evidence": {"step": 1, "status": "PASS", "verification": verification}})
    return forged


# --- WAL CAS / terminal write guard ------------------------------------------

def test_wal_save_if_rejects_stale_version(tmp_path):
    store = WalStateStore(str(tmp_path / "state.json"))
    _, v0 = store.load_versioned()
    assert v0 == 0
    v1 = store.save_if({"n": 1}, v0)
    with pytest.raises(StateVersionConflict):
        store.save_if({"n": "stale"}, v0)
    state, version = store.load_versioned()
    assert state == {"n": 1} and version == v1 == 1


GOVERNED = {"execution_id": "EX-" + "a" * 64, "identity_version": 1, "status": "RUNNING"}


def test_wal_unconditional_writes_refused_for_governed_state(tmp_path):
    """R-A1: save()/commit_namespace('state') cannot carry governed state."""
    store = WalStateStore(str(tmp_path / "state.json"))
    for field in ("execution_id", "identity_version"):
        with pytest.raises(StateWriteRequiresCAS, match="governed"):
            store.save({field: GOVERNED[field], "status": "RUNNING"})
        with pytest.raises(StateWriteRequiresCAS, match="governed"):
            store.commit_namespace("state", {field: GOVERNED[field], "status": "RUNNING"})
    assert store.load_versioned() == (None, 0)
    assert store.save_if(GOVERNED, 0) == 1


def test_wal_unconditional_write_cannot_overwrite_committed_governed_state(tmp_path):
    """Dropping the identity fields does not turn a governed state into an ungoverned one."""
    store = WalStateStore(str(tmp_path / "state.json"))
    store.save_if(GOVERNED, 0)
    with pytest.raises(StateWriteRequiresCAS, match="overwrite committed governed"):
        store.save({"status": "PASS_FORGED"})
    with pytest.raises(StateWriteRequiresCAS, match="overwrite committed governed"):
        store.commit_namespace("state", {"status": "PASS_FORGED"})
    assert store.load_versioned() == (GOVERNED, 1)


def test_wal_unconditional_writes_still_work_for_ungoverned_state(tmp_path):
    store = WalStateStore(str(tmp_path / "state.json"))
    store.save({"n": 1})
    store.commit_namespace("state", {"n": 2})
    store.append_namespace("memory", {"m": 1})  # other namespace: no state version
    with pytest.raises(StateVersionConflict):
        store.save_if({"n": 3}, 0)
    assert store.load_versioned() == ({"n": 2}, 2)


@pytest.mark.parametrize("bad", [True, False, -1, 1.0, "1", None])
def test_versioned_store_rejects_invalid_versions(bad):
    class Store:
        def __init__(self, load_version=0, save_result=1):
            self.load_version, self.save_result, self.writes = load_version, save_result, 0
        def load_versioned(self):
            return None, self.load_version
        def save_if(self, state, expected):
            self.writes += 1
            return self.save_result

    with pytest.raises(TypeError, match="invalid version"):
        _VersionedStore(Store(load_version=bad)).load()
    if bad is False:
        return  # False from save_if is the conflict signal, covered below
    wrapped = _VersionedStore(Store(save_result=bad))
    wrapped.load()
    with pytest.raises(TypeError, match="invalid version after save_if"):
        wrapped.save({"n": 1})


def test_versioned_store_rejects_non_successor_version():
    class Store:
        def load_versioned(self):
            return None, 3
        def save_if(self, state, expected):
            return 7

    wrapped = _VersionedStore(Store())
    wrapped.load()
    with pytest.raises(TypeError, match="non-successor"):
        wrapped.save({"n": 1})


def test_memory_store_lost_cas_returns_false_without_writing():
    store = MemoryStateStore()
    _, v0 = store.load_versioned()
    assert store.save_if({"n": 1}, v0) == 1
    assert store.save_if({"n": "stale"}, v0) is False
    assert store.load_versioned() == ({"n": 1}, 1)


def test_governed_adapter_fails_closed_when_memory_store_loses_cas():
    store = MemoryStateStore()
    wrapped = _VersionedStore(store)
    wrapped.load()
    store.save_if({"interloper": True}, 0)  # concurrent writer wins
    with pytest.raises(GovernedStateConflict):
        wrapped.save({"n": 1})
    assert store.load_versioned() == ({"interloper": True}, 1)


def _cas_increment(path, rounds):
    store = WalStateStore(path)
    conflicts = 0
    for _ in range(rounds):
        while True:
            state, version = store.load_versioned()
            try:
                store.save_if({"n": (state or {"n": 0})["n"] + 1}, version)
                break
            except StateVersionConflict:
                conflicts += 1
    return conflicts


def test_wal_cas_multiprocess_no_lost_update(tmp_path):
    path = str(tmp_path / "state.json")
    workers, rounds = 4, 10
    results = race("tests.test_ws_a_authority_state:_cas_increment", [(path, rounds)] * workers)
    assert all(r.outcome == "ok" for r in results), results
    state, version = WalStateStore(path).load_versioned()
    assert state == {"n": workers * rounds}
    assert version == workers * rounds


@pytest.mark.parametrize("state", [
    {"status": "PASS"},
    {"status": "PASS", "terminal_evidence": {"step": 0, "status": "PASS", "verification": {"reason": "x"}}},
    {"status": "PASS", "terminal_evidence": {"step": 0, "status": "PASS", "verification": {}}},
    {"status": "PASS", "terminal_evidence": {"step": 0, "status": "BLOCKED", "verification": {"v": 1}}},
], ids=["no-evidence", "synthesized-reason", "empty-verification", "status-mismatch"])
def test_wal_refuses_pass_without_terminal_evidence(tmp_path, state):
    store = WalStateStore(str(tmp_path / "state.json"))
    for write in (store.save, lambda s: store.commit_namespace("state", s), lambda s: store.save_if(s, 0)):
        with pytest.raises(ValueError, match="PASS cannot be persisted"):
            write(state)
    assert store.load_versioned() == (None, 0)


def test_governed_execution_refuses_store_without_cas(tmp_path):
    world = make_world(tmp_path / "aios")
    adapter = Adapter()

    class LegacyStore:
        def load(self):
            return None
        def save(self, state):
            raise AssertionError("non-CAS store must be refused before any write")

    with pytest.raises(TypeError, match="CAS-capable state store"):
        governed(world, adapter, LegacyStore())
    assert adapter.calls == 0


# --- D8 reader side: a forged governed PASS is never accepted ---------------

def test_d8_p3_forged_pass_via_cas_write_blocks_next_governed_run(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "state.json"))
    adapter = Adapter()
    governed(world, Adapter(sign=False), store,  # bootstrap only: verifier says INCONCLUSIVE
             verifier=lambda r, s: {"verified": False, "evidence": None})
    raw = store.load()
    store2 = WalStateStore(str(tmp_path / "state2.json"))
    boot = {k: raw[k] for k in ("contract_id", "permit_id", "policy_digest", "execution_id",
                                "identity_version", "actor")}
    cas_save(store2, forged_pass(boot))
    before = l6_bytes(world["aios"])
    result = governed(world, adapter, store2)
    assert result["status"] == "BLOCKED"
    assert result["block_reason"].startswith(L6_BACKING_REASON)
    assert result["repair_obligation"]["kind"] == L6_BACKING_REASON
    assert adapter.calls == 0
    assert l6_bytes(world["aios"]) == before
    # Persisted as BLOCKED; a later run never upgrades it.
    assert governed(world, adapter, store2)["status"] == "BLOCKED"


def test_d8_p4_raw_loop_pass_without_l6_blocks_next_governed_run(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "state.json"))
    # Raw L3 loop with a fake executor: no L6 effect is ever created.
    from core.orchestrator import derive_execution_id
    cas_save(store, {"contract_id": world["contract_id"], "permit_id": world["permit_id"],
                "policy_digest": world["contract"]["policy_digest"], "actor": world["actor"],
                "execution_id": derive_execution_id(world["contract_id"], world["actor"]),
                "identity_version": 1})

    class Fake:
        def observe(self, s): return None
        def decide(self, o, s): return {}
        def act(self, d, s): return {"forged": True}
        def verify(self, a, s): return {"verified": True, "evidence": "forged"}

    raw_store = MemoryStateStore(dict(store.load()))
    raw = run_durable_loop(Fake(), raw_store, policy(world))
    assert raw["status"] == "PASS"  # writer side (D8b) stays open: documented
    cas_save(store, raw)
    adapter = Adapter()
    result = governed(world, adapter, store)
    assert result["status"] == "BLOCKED" and result["block_reason"].startswith(L6_BACKING_REASON)
    assert adapter.calls == 0


def test_live_pass_with_unauthenticated_receipt_is_blocked(tmp_path):
    """L2/L3 cannot grant PASS on their own: the caller verifier says PASS but
    L6 holds UNKNOWN (unsigned receipt), so the governed result is BLOCKED."""
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "state.json"))
    result = governed(world, Adapter(sign=False), store, verifier=lambda r, s: {"verified": True, "evidence": "x"})
    assert result["status"] == "BLOCKED"
    # D8b-A: L6 itself refuses the PASS decision before L3 can persist it.
    assert "PASS refused: step 0 effect is UNKNOWN" in result["block_reason"] or "not OBSERVED_SUCCESS" in result["block_reason"]
    assert store.load()["status"] == "BLOCKED"


def test_genuine_pass_is_backed_and_accepted(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "state.json"))
    assert governed(world, Adapter(), store)["status"] == "PASS"
    adapter = Adapter()
    assert governed(world, adapter, store)["status"] == "PASS"  # resume re-verifies against L6
    assert adapter.calls == 0


def test_pass_rejects_l6_effect_at_state_step(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "state.json"))
    assert governed(world, Adapter(), store)["status"] == "PASS"

    # Step 0 is accounted for by history[0]. A new L6 effect at step 1 is
    # outside that history and must invalidate the terminal PASS.
    next_identity = derive_operation_identity(world["contract_id"], world["actor"], 1)
    created = ea.create_effect(
        world["aios"], world["contract_id"], next_identity["logical_operation_id"],
        world["actor"], world["permit_id"], "external_effect",
    )
    assert created["effect_id"] == next_identity["effect_id"]

    adapter = Adapter()
    result = governed(world, adapter, store)
    assert result["status"] == "BLOCKED"
    assert "at terminal PASS step 1" in result["block_reason"]
    assert adapter.calls == 0


def test_running_residue_at_state_step_is_left_to_reconciliation(tmp_path):
    """R-A2 applies to PASS only: a RUNNING state may carry an L6 effect at
    k == state.step (crash residue). The L6-backing check accepts it, and the
    durable loop never re-executes it."""
    world = make_world(tmp_path / "aios", max_attempts=2)
    store = WalStateStore(str(tmp_path / "state.json"))
    evaluator = lambda v, s: "PASS" if s["step"] >= 2 else None
    first = Adapter()

    class CrashAfterFirstStep(BaseException):  # escapes the loop like process death: nothing persisted
        pass

    def verifier(result, state):
        if state["step"] == 1:  # second act: L6 dispatched/observed, L3 not yet committed
            raise CrashAfterFirstStep()
        return {"verified": result["state"] == "OBSERVED_SUCCESS", "evidence": result.get("evidence")}

    with pytest.raises(CrashAfterFirstStep):
        governed(world, first, store, max_steps=2, evaluator=evaluator, verifier=verifier)
    # Rebuild the RUNNING snapshot at step 1 (history[0] committed, step 1 residue in L6).
    records = [json.loads(line) for line in Path(store.wal_path).read_text().splitlines()]
    running = next(r["payload"]["state"] for r in reversed(records)
                   if r["payload"].get("state", {}).get("status") == "RUNNING" and r["payload"]["state"]["step"] == 1)
    residue = derive_operation_identity(world["contract_id"], world["actor"], 1)["effect_id"]
    assert ea.read_validated_effect(world["aios"], residue) is not None
    verify_governed_l6_backing(world["aios"], world["contract_id"], world["actor"], world["permit_id"], running, 2)
    as_pass = dict(running, status="PASS")
    with pytest.raises(GovernedStateMismatch, match="at terminal PASS step 1"):
        verify_governed_l6_backing(world["aios"], world["contract_id"], world["actor"], world["permit_id"],
                                   as_pass, 2)
    store2 = WalStateStore(str(tmp_path / "state2.json"))
    store2.save_if(running, 0)
    again = Adapter()
    resumed = governed(world, again, store2, max_steps=2, evaluator=evaluator)
    assert not resumed.get("block_reason", "").startswith(L6_BACKING_REASON)
    assert again.calls == 0  # residue is never replayed


def test_invalid_l6_evidence_behind_pass_is_blocked(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "state.json"))
    assert governed(world, Adapter(), store)["status"] == "PASS"
    effect_id = derive_operation_identity(world["contract_id"], world["actor"], 0)["effect_id"]
    path = Path(world["aios"], "effects", effect_id + ".json")
    record = json.loads(path.read_text())
    record["provider_observation"]["evidence"]["claim"] = "tampered"
    path.write_text(json.dumps(record))
    result = governed(world, Adapter(), store)
    assert result["status"] == "BLOCKED" and result["block_reason"].startswith(L6_BACKING_REASON)


def test_l3_rollback_to_older_genuine_snapshot_is_blocked(tmp_path):
    world = make_world(tmp_path / "aios", max_attempts=2)
    store = WalStateStore(str(tmp_path / "state.json"))
    evaluator = lambda v, s: "PASS" if s["step"] >= 2 else None
    assert governed(world, Adapter(), store, max_steps=2, evaluator=evaluator)["status"] == "PASS"
    # Restore the bootstrap snapshot (step 0) while L6 holds effects for k=0 and k=1.
    records = [json.loads(line) for line in Path(store.wal_path).read_text().splitlines()]
    bootstrap = records[0]["payload"]["state"]
    cas_save(store, bootstrap)
    adapter = Adapter()
    result = governed(world, adapter, store, max_steps=2, evaluator=evaluator)
    assert result["status"] == "BLOCKED"
    assert "beyond the durable step" in result["block_reason"]
    assert adapter.calls == 0


def test_concurrent_governed_writer_is_detected_not_overwritten(tmp_path, monkeypatch):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "state.json"))
    interloper = WalStateStore(str(tmp_path / "state.json"))

    def verifier(result, state):
        # A second writer commits between the governed load and its next save.
        cas_save(interloper, {**interloper.load(), "interloper": True})
        return {"verified": True, "evidence": result.get("evidence")}

    with pytest.raises(RuntimeError, match="durable persistence is UNKNOWN"):
        governed(world, Adapter(), store, verifier=verifier)
    assert store.load().get("interloper") is True  # the concurrent write survived


# --- Retry authorization: revocation and consume linearization --------------

def unknown_effect(world):
    contract_id, actor = world["contract_id"], world["actor"]
    effect = ea.create_effect(world["aios"], contract_id, "op-retry", actor, world["permit_id"], "external_effect")
    ea.dispatch(world["aios"], effect["effect_id"], actor, f"{effect['effect_id']}:attempt:1", CAPABILITY)
    ea.unknown(world["aios"], effect["effect_id"], actor, "timeout")
    auth = signed_retry_auth(world["aios"], effect["effect_id"], actor, 2, "operator:x", "retry")
    return effect, auth


def retry(world, effect, auth):
    return ea.retry_dispatch(world["aios"], effect["effect_id"], world["actor"],
                             f"{effect['effect_id']}:attempt:2", CAPABILITY, 2, auth["authorization_id"])


def consumed(world, auth):
    return os.path.lexists(os.path.join(world["aios"], ea._retry_consumption_rel(auth["authorization_id"])))


def test_revoked_authorization_is_refused_at_consume(tmp_path):
    world = make_world(tmp_path, max_attempts=2)
    effect, auth = unknown_effect(world)
    ea.revoke_retry_authorization(world["aios"], auth["authorization_id"], "operator:y", "compromised")
    with pytest.raises(TransitionError, match="revoked"):
        retry(world, effect, auth)
    assert ea.read_validated_effect(world["aios"], effect["effect_id"])["state"] == "UNKNOWN"
    assert not consumed(world, auth)


def test_revocation_between_verify_and_commit_wins(tmp_path, monkeypatch):
    """Revocation committed after verification but before the batch commit is
    still enforced: the check runs inside the L5 commit precondition."""
    world = make_world(tmp_path, max_attempts=2)
    effect, auth = unknown_effect(world)
    real = ea._verify_retry_authorization

    def verify_then_revoke(*args, **kwargs):
        out = real(*args, **kwargs)
        ea.revoke_retry_authorization(world["aios"], auth["authorization_id"], "operator:y", "race")
        return out

    monkeypatch.setattr(ea, "_verify_retry_authorization", verify_then_revoke)
    with pytest.raises(TransitionError, match="revoked"):
        retry(world, effect, auth)
    assert ea.read_validated_effect(world["aios"], effect["effect_id"])["state"] == "UNKNOWN"
    assert not consumed(world, auth)


def test_expiry_rechecked_at_linearization_point(tmp_path, monkeypatch):
    world = make_world(tmp_path, max_attempts=2)
    effect, auth = unknown_effect(world)
    monkeypatch.setattr(ea, "_clock", lambda: auth["expires_at"] + 1)
    with pytest.raises(TransitionError, match="expired"):
        retry(world, effect, auth)
    assert not consumed(world, auth)


def test_revoke_after_consume_is_refused(tmp_path):
    world = make_world(tmp_path, max_attempts=2)
    effect, auth = unknown_effect(world)
    assert retry(world, effect, auth)["state"] == "DISPATCHED"
    with pytest.raises(TransitionError, match="already consumed"):
        ea.revoke_retry_authorization(world["aios"], auth["authorization_id"], "operator:y", "late")
    assert not os.path.lexists(os.path.join(world["aios"], ea._retry_revocation_rel(auth["authorization_id"])))


def test_replay_of_consumed_authorization_is_refused(tmp_path):
    world = make_world(tmp_path, max_attempts=2)
    effect, auth = unknown_effect(world)
    assert retry(world, effect, auth)["state"] == "DISPATCHED"
    with pytest.raises(TransitionError):
        retry(world, effect, auth)


def _race_consume(aios_dir, effect_id, actor, authorization_id):
    import core.effect_authority as l6
    return l6.retry_dispatch(aios_dir, effect_id, actor, f"{effect_id}:attempt:2", CAPABILITY, 2,
                             authorization_id)["state"]


def _race_revoke(aios_dir, authorization_id):
    import core.effect_authority as l6
    l6.revoke_retry_authorization(aios_dir, authorization_id, "operator:y", "race")
    return "REVOKED"


def _race_dispatch_or_revoke(kind, *args):
    return _race_consume(*args) if kind == "consume" else _race_revoke(args[0], args[3])


ROUNDS = 20


def test_multiprocess_revoke_vs_consume_exactly_one_wins(tmp_path):
    for i in range(ROUNDS):
        world = make_world(tmp_path / f"r{i}", max_attempts=2)
        effect, auth = unknown_effect(world)
        args = (world["aios"], effect["effect_id"], world["actor"], auth["authorization_id"])
        results = race("tests.test_ws_a_authority_state:_race_dispatch_or_revoke",
                       [("consume", *args), ("revoke", *args), ("consume", *args)])
        winners = [r for r in results if r.outcome == "ok"]
        revoked = os.path.lexists(os.path.join(world["aios"], ea._retry_revocation_rel(auth["authorization_id"])))
        state = ea.read_validated_effect(world["aios"], effect["effect_id"])["state"]
        assert len(winners) == 1, (i, results)
        assert revoked != consumed(world, auth), i
        assert (state == "DISPATCHED") == consumed(world, auth), i


_CRASH_CHILD = r"""
import os, sys
import core.mutation as m
limit = int(sys.argv[2]); calls = [0]
def counted(real):
    def inner(*a, **k):
        calls[0] += 1
        if calls[0] >= limit:
            os._exit(137)
        return real(*a, **k)
    return inner
m._replace = counted(m._replace); m._publish_journal = counted(m._publish_journal); m._fsync = counted(m._fsync)
import core.effect_authority as ea
aios, effect_id, actor, auth_id = sys.argv[1], sys.argv[3], sys.argv[4], sys.argv[5]
ea.retry_dispatch(aios, effect_id, actor, effect_id + ":attempt:2", "try.research", 2, auth_id)
print("COMPLETED")
"""


def test_crash_between_consume_and_dispatch_never_diverges(tmp_path):
    """Kill the dispatching process at every journal/replace/fsync step of the
    consume+dispatch batch; after L5 recovery consume and DISPATCHED are
    either both present or both absent, and a second dispatch is refused."""
    env = {**os.environ, **trust_anchor_env(), "PYTHONPATH": str(REPO)}
    n, completed, quarantined = 0, False, 0
    while not completed:
        n += 1
        assert n < 200, "crash injection did not converge"
        world = make_world(tmp_path / f"c{n}", max_attempts=2)
        effect, auth = unknown_effect(world)
        proc = subprocess.run([sys.executable, "-c", _CRASH_CHILD, world["aios"], str(n), effect["effect_id"],
                               world["actor"], auth["authorization_id"]],
                              env=env, cwd=str(REPO), capture_output=True, text=True, timeout=60)
        completed = proc.returncode == 0 and "COMPLETED" in proc.stdout
        assert completed or proc.returncode == 137, proc.stderr
        try:
            recover_authority_store(world["aios"])
        except RecoveryQuarantineError:
            # Crash before the journal was published: L5 quarantines the orphan
            # batch (fail closed, operator review). Nothing was applied.
            quarantined += 1
            raw = json.loads(Path(world["aios"], "effects", effect["effect_id"] + ".json").read_text())
            assert raw["state"] == "UNKNOWN" and not consumed(world, auth), n
            with pytest.raises(Exception):
                retry(world, effect, auth)
            continue
        state = ea.read_validated_effect(world["aios"], effect["effect_id"])["state"]
        assert (state == "DISPATCHED") == consumed(world, auth), (n, state)
        if state == "DISPATCHED":
            with pytest.raises(TransitionError):
                retry(world, effect, auth)
        else:
            assert state == "UNKNOWN"
    assert n > 3  # the batch really was interrupted at several points
    print(f"crash points exercised={n - 1} quarantined={quarantined}")
