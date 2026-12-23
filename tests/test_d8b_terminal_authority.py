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
    L6_BACKING_REASON, caller_verification_evidence, derive_execution_id, derive_operation_identity,
    terminal_evidence_digest, terminal_history_digest,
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
            history_digest=terminal_history_digest(state), terminal_evidence_digest=terminal_evidence_digest(state),
            caller_verification=caller_verification_evidence(state),
            terminal_cause={"kind": "VERIFIED_PASS", "detail_digest": "9" * 64})


def _direct_pass(world, step, effect_ids):
    return ea.record_terminal_decision(
        world["aios"], execution_id=derive_execution_id(world["contract_id"], world["actor"]),
        contract_id=world["contract_id"], permit_id=world["permit_id"], actor=world["actor"], status="PASS",
        step=step, effect_ids=effect_ids, history_digest="0" * 64, terminal_evidence_digest="1" * 64,
        caller_verification={"verified": True, "evidence_digest": "2" * 64},
        terminal_cause={"kind": "VERIFIED_PASS", "detail_digest": "9" * 64})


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
    with pytest.raises(ea.TransitionError, match="not this execution's step 0|this execution's derived step effects"):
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
        "terminal_evidence_digest", "caller_verification", "terminal_cause")})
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

    real = WalStateStore.commit_prepared

    def dying_commit(self, record, expected):
        if record["payload"]["state"].get("status") == "PASS":
            raise Death()
        return real(self, record, expected)

    with monkeypatch.context() as m:
        m.setattr(WalStateStore, "commit_prepared", dying_commit)
        with pytest.raises(Death):
            governed(world, Adapter(), store)
    assert _decision(world)["status"] == "PASS"
    assert store.load().get("status", "RUNNING") == "RUNNING"
    adapter = Adapter()
    result = governed(world, adapter, WalStateStore(str(tmp_path / "s.json")))
    # v4.2: the anchor holds the terminal pending point (never aborted), so the
    # resume is refused fail-closed before anything runs again.
    assert result["status"] == "BLOCKED" and (
        "already recorded terminal PASS" in result["block_reason"] or "terminal pending" in result["block_reason"])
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
                   "terminal_evidence_digest": terminal_evidence_digest(forged),
                   "caller_verification": caller_verification_evidence(forged),
                   "terminal_cause": __import__("core.orchestrator", fromlist=["x"]).terminal_cause(forged, 1)})
    # F-04: the cause must equal the one re-derived from L3, so the attacker
    # derives it too. v4.2: decision_core_digest is an unkeyed digest, not writer authentication:
    # the same-UID attacker simply recomputes it.
    record["decision_core_digest"] = ea.decision_core_digest(record)
    Path(path).write_text(canonical_json(record))
    _cas_write(store, forged)
    # This module runs with anchor ADOPTION: the attacker also re-baselines the
    # anchor (operator power / same-UID anchor). Without that, the anchor blocks
    # it (tests/test_d8b_r3_verifier.py).
    _r = governed(world, Adapter(), WalStateStore(str(tmp_path / "s.json")))
    assert _r["status"] == "PASS", _r.get("block_reason")


def test_forged_l6_pass_that_keeps_the_recorded_veto_is_refused(tmp_path):
    """The caller verifier's veto is part of the L6 record: flipping only the
    status (and digests) leaves ``verified: False`` and the read refuses it."""
    world, store = _vetoed(tmp_path)
    forged = _forge_pass(_last_state(store), {"verified": True, "evidence": "forged-approval"})
    path = os.path.join(world["aios"], ea._terminal_rel(derive_execution_id(world["contract_id"], world["actor"])))
    record = json.loads(Path(path).read_text())
    assert record["caller_verification"]["verified"] is False
    record.update({"status": "PASS", "history_digest": terminal_history_digest(forged),
                   "terminal_evidence_digest": terminal_evidence_digest(forged)})
    Path(path).write_text(canonical_json(record))
    _cas_write(store, forged)
    adapter = Adapter()
    result = governed(world, adapter, WalStateStore(str(tmp_path / "s.json")))
    assert result["status"] == "BLOCKED" and "did not accept" in result["block_reason"], result
    assert adapter.calls == 0


# --- D8b-A round 2: no terminal L3 without a durable, validated L6 decision ---

class _FailingAdapter(Adapter):
    def execute(self, *, contract, effect, attempt_id):
        self.calls += 1
        raise RuntimeError("provider down")


def _run_to(status, world, store):
    if status == "PASS":
        return governed(world, Adapter(), store)
    if status == "INCONCLUSIVE":
        return governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False, "evidence": "no"})
    # BLOCKED: a legacy (identity-less) state that is not fresh must be reconciled.
    if store.load_versioned()[1] == 0:
        store.save_if({"contract_id": world["contract_id"], "permit_id": world["permit_id"],
                       "policy_digest": world["contract"]["policy_digest"], "step": 1, "status": "RUNNING",
                       "history": [{"step": 1, "observation": None, "decision": {}, "action": {},
                                    "verification": {"verified": False}}]}, 0)
    return governed(world, _FailingAdapter(), store)


@pytest.mark.parametrize("status", ["PASS", "INCONCLUSIVE", "BLOCKED"])
def test_each_terminal_status_is_reachable_and_matched_by_l6(tmp_path, status):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    result = _run_to(status, world, store)
    assert result["status"] == status, result
    assert _last_state(store)["status"] == status
    decision = _decision(world)
    assert decision["status"] == status
    assert decision["history_digest"] == terminal_history_digest(_last_state(store))


@pytest.mark.parametrize("status", ["PASS", "INCONCLUSIVE", "BLOCKED"])
def test_l6_write_failure_leaves_no_terminal_l3_state(tmp_path, monkeypatch, status):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    real = ea.commit_batch

    def failing(aios_dir, payloads, precondition=None):
        if any(str(rel).startswith(ea.TERMINAL_DECISION_DIR) for rel, _ in payloads):
            raise OSError("L6 disk full")
        return real(aios_dir, payloads, precondition=precondition)

    monkeypatch.setattr(ea, "commit_batch", failing)
    with pytest.raises(Exception, match="L6 disk full"):
        _run_to(status, world, store)
    assert _last_state(store).get("status", "RUNNING") not in ("PASS", "BLOCKED", "INCONCLUSIVE")
    assert _decision(world) is None


@pytest.mark.parametrize("status", ["PASS", "INCONCLUSIVE", "BLOCKED"])
def test_l6_conflict_is_not_swallowed_for_any_terminal_status(tmp_path, monkeypatch, status):
    """A different decision lands concurrently just before L3's terminal write."""
    import core.orchestrator as orch
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    other = "BLOCKED" if status != "BLOCKED" else "INCONCLUSIVE"
    real = orch.record_terminal_decision

    def racing(aios_dir, **kw):
        real(aios_dir, **{**kw, "status": other, "history_digest": "a" * 64})
        return real(aios_dir, **kw)

    monkeypatch.setattr(orch, "record_terminal_decision", racing)
    result = None
    try:
        result = _run_to(status, world, store)
    except Exception as exc:
        assert "already recorded" in str(exc) or "conflict" in str(exc).lower(), exc
    if result is not None:  # BLOCKED path: returned, never persisted, conflict reported
        assert result["persisted"] is False and "not persisted" in result["block_reason"]
    assert _decision(world)["status"] == other
    assert _last_state(store).get("status", "RUNNING") != status


def test_bootstrap_with_an_existing_l6_decision_is_state_loss_not_a_fresh_start(tmp_path):
    world = make_world(tmp_path / "aios")
    _record(world, "INCONCLUSIVE")
    store = WalStateStore(str(tmp_path / "s.json"))
    adapter = Adapter()
    result = governed(world, adapter, store)
    assert result["status"] == "BLOCKED" and result["persisted"] is False
    assert "L3 state is missing" in result["block_reason"] or "anchor never recorded" in result["block_reason"]
    assert adapter.calls == 0 and store.load_versioned() == (None, 0)


def _write_decision(world, mutate=None, raw=None):
    execution_id = derive_execution_id(world["contract_id"], world["actor"])
    path = Path(world["aios"]) / ea.TERMINAL_DECISION_DIR / (execution_id + ".json")
    record = json.loads(path.read_text())
    if raw is not None:
        path.write_text(raw(record))
    else:
        mutate(record)
        path.write_text(json.dumps(record))
    return execution_id


@pytest.mark.parametrize("name,mutate", [
    ("step_bool", lambda r: r.update(step=False)),
    ("step_float", lambda r: r.update(step=0.0)),
    ("step_negative", lambda r: r.update(step=-1)),
    ("status_unknown", lambda r: r.update(status="DONE")),
    ("status_type", lambda r: r.update(status=["PASS"])),
    ("store_id", lambda r: r.update(store_id="AS-bad")),
    ("actor_empty", lambda r: r.update(actor=" ")),
    ("digest_upper", lambda r: r.update(history_digest="A" * 64)),
    ("decided_at_int", lambda r: r.update(decided_at=1)),
    ("decided_at_str", lambda r: r.update(decided_at="now")),
    ("extra_field", lambda r: r.update(signed_by="x")),
    ("missing_field", lambda r: r.pop("terminal_evidence_digest")),
    ("effect_ids_type", lambda r: r.update(effect_ids="EF-")),
])
def test_strict_l6_read_rejects_malformed_decision(tmp_path, name, mutate):
    world = make_world(tmp_path / "aios")
    _run_to("INCONCLUSIVE", world, WalStateStore(str(tmp_path / "s.json")))
    execution_id = _write_decision(world, mutate)
    with pytest.raises(ea.TransitionError, match="malformed|unreadable|another"):
        ea.read_terminal_decision(world["aios"], execution_id)


def test_strict_l6_read_rejects_foreign_effect_references(tmp_path):
    world = make_world(tmp_path / "aios")
    _run_to("PASS", world, WalStateStore(str(tmp_path / "s.json")))
    execution_id = _write_decision(world, lambda r: r.update(effect_ids=["EF-" + "0" * 64]))
    with pytest.raises(ea.TransitionError, match="another execution"):
        ea.read_terminal_decision(world["aios"], execution_id)


@pytest.mark.parametrize("raw", [
    lambda r: json.dumps(r)[:-1] + ', "status": "PASS"}',
    lambda r: json.dumps({**r, "decided_at": "__NAN__"}).replace('"__NAN__"', "NaN"),
    lambda r: json.dumps({**r, "decided_at": "__INF__"}).replace('"__INF__"', "Infinity"),
])
def test_strict_l6_read_rejects_duplicate_keys_and_non_finite_numbers(tmp_path, raw):
    world = make_world(tmp_path / "aios")
    _run_to("INCONCLUSIVE", world, WalStateStore(str(tmp_path / "s.json")))
    execution_id = _write_decision(world, raw=raw)
    with pytest.raises(ea.TransitionError, match="unreadable"):
        ea.read_terminal_decision(world["aios"], execution_id)


def test_strict_l6_read_rejects_a_symlinked_decision(tmp_path):
    world = make_world(tmp_path / "aios")
    _run_to("INCONCLUSIVE", world, WalStateStore(str(tmp_path / "s.json")))
    execution_id = derive_execution_id(world["contract_id"], world["actor"])
    path = Path(world["aios"]) / ea.TERMINAL_DECISION_DIR / (execution_id + ".json")
    target = tmp_path / "elsewhere.json"
    target.write_text(path.read_text())
    path.unlink()
    path.symlink_to(target)
    with pytest.raises(ea.TransitionError, match="unreadable"):
        ea.read_terminal_decision(world["aios"], execution_id)


def _record(world, status, digest="c" * 64):
    return ea.record_terminal_decision(
        world["aios"], execution_id=derive_execution_id(world["contract_id"], world["actor"]),
        contract_id=world["contract_id"], permit_id=world["permit_id"], actor=world["actor"],
        status=status, step=0, effect_ids=[], history_digest=digest, terminal_evidence_digest="d" * 64,
        caller_verification={"verified": False, "evidence_digest": "e" * 64},
        terminal_cause={"kind": "VERIFIED_PASS" if status == "PASS" else "POLICY_TERMINAL",
                        "detail_digest": "9" * 64})


def test_concurrent_identical_decisions_both_succeed_with_one_record(tmp_path):
    import threading
    world = make_world(tmp_path / "aios")
    barrier, results, errors = threading.Barrier(6), [], []

    def worker():
        barrier.wait()
        try:
            results.append(_record(world, "BLOCKED"))
        except Exception as exc:  # pragma: no cover - surfaced by the assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [] and len(results) == 6
    assert len({r["decided_at"] for r in results}) == 1  # one record on disk, read back by all


def test_concurrent_conflicting_decisions_have_exactly_one_winner(tmp_path):
    import threading
    world = make_world(tmp_path / "aios")
    barrier, won, lost = threading.Barrier(6), [], []

    def worker(i):
        barrier.wait()
        try:
            won.append(_record(world, "BLOCKED" if i % 2 else "INCONCLUSIVE")["status"])
        except ea.TerminalDecisionConflict:
            lost.append(i)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(set(won)) == 1 and len(won) + len(lost) == 6 and lost
    assert _decision(world)["status"] == won[0]
