# AIOS-CONTRACT: D8b round 3 P0-3: a caller-verifier veto can never become PASS
# AIOS-REGRESSION: INCONCLUSIVE from a verifier veto could be rewritten to PASS via L6+L3 edits
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: no anchor adoption here; a same-UID anchor or operator re-baseline is out of scope (residual)
# AIOS-BASELINE: D8b round-2 review finding (veto erasure) at 309ae6f
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import core.effect_authority as ea
from core.anchor import AnchorClient, AnchorRefused, GovernedAnchor
from core.mutation import canonical_json
from core.orchestrator import (ANCHOR_REASON, L6_BACKING_REASON, caller_verification_evidence, derive_execution_id,
                               derive_operation_identity, terminal_evidence_digest, terminal_history_digest)
from core.wal_state_store import WalStateStore
from tests.test_ws_a_authority_state import Adapter, governed, make_world



def _rows(store):
    return [json.loads(l) for l in Path(store.wal_path).read_text().splitlines() if l.strip()]


def _vetoed(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    result = governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False, "evidence": "vetoed"})
    assert result["status"] == "INCONCLUSIVE"
    return world, store


def _ex(world):
    return derive_execution_id(world["contract_id"], world["actor"])


def _decision_path(world):
    return Path(world["aios"]) / ea._terminal_rel(_ex(world))


def _forge_pass(state):
    s = json.loads(json.dumps(state))
    v = {"verified": True, "evidence": "forged-approval"}
    s.update({"status": "PASS", "terminal_evidence": {"step": s["step"], "status": "PASS", "verification": v}})
    s["history"][-1]["verification"] = v
    s.pop("block_reason", None)
    return s


def _resume(world, store):
    adapter = Adapter()
    return governed(world, adapter, WalStateStore(str(store.snapshot_path))), adapter


def test_effects_observed_success_alone_do_not_imply_acceptance(tmp_path):
    world, store = _vetoed(tmp_path)
    effect = ea.read_validated_effect(world["aios"], derive_operation_identity(world["contract_id"],
                                                                             world["actor"], 0)["effect_id"])
    assert effect["state"] == "OBSERVED_SUCCESS"  # the provider succeeded ...
    decision = ea.read_terminal_decision(world["aios"], _ex(world))
    assert decision["status"] == "INCONCLUSIVE" and decision["caller_verification"]["verified"] is False
    forged = _forge_pass(store.load())
    with pytest.raises(ea.TransitionError):  # ... but L6 will not decide PASS without acceptance
        ea.record_terminal_decision(
            world["aios"], execution_id=_ex(world), contract_id=world["contract_id"], permit_id=world["permit_id"],
            actor=world["actor"], status="PASS", step=1, effect_ids=[effect["effect_id"]],
            history_digest=terminal_history_digest(forged), terminal_evidence_digest=terminal_evidence_digest(forged),
            caller_verification={"verified": False, "evidence_digest": "0" * 64},
            terminal_cause={"kind": "VERIFIED_PASS", "detail_digest": "9" * 64})


def test_forged_l3_pass_alone_is_rejected(tmp_path):
    world, store = _vetoed(tmp_path)
    rows = _rows(store)
    store.wal.append(transition=rows[-1]["transition"],
                     payload={**rows[-1]["payload"], "state": _forge_pass(store.load())})
    result, adapter = _resume(world, store)
    assert result["status"] == "BLOCKED" and result["block_reason"].startswith(ANCHOR_REASON)
    assert adapter.calls == 0


def test_veto_cannot_be_erased_by_rewriting_l6_and_l3_together(tmp_path):
    """The strongest file-level attacker: L6 decision rewritten consistently
    (status, digests, caller verification) and a CAS-written forged L3 PASS.
    The anchor still holds the INCONCLUSIVE decision digest."""
    world, store = _vetoed(tmp_path)
    forged = _forge_pass(store.load())
    record = json.loads(_decision_path(world).read_text())
    record.update({"status": "PASS", "history_digest": terminal_history_digest(forged),
                   "terminal_evidence_digest": terminal_evidence_digest(forged),
                   "caller_verification": caller_verification_evidence(forged)})
    _decision_path(world).write_text(canonical_json(record))
    store.save_if(forged, store.load_versioned()[1])
    result, adapter = _resume(world, store)
    assert result["status"] == "BLOCKED" and result["block_reason"].startswith(ANCHOR_REASON), result
    assert adapter.calls == 0


def test_attacker_with_anchor_socket_cannot_re_anchor_a_decided_execution(tmp_path):
    world, store = _vetoed(tmp_path)
    anchor = GovernedAnchor(AnchorClient.from_environment(), ea.load_store_identity(world["aios"]), _ex(world),
                            world["aios"])
    state, version = store.load_versioned()
    anchor.verify_continuity(store, state, version, ea.read_terminal_decision(world["aios"], _ex(world)))
    assert anchor.record["committed"]["terminal_status"] == "INCONCLUSIVE"
    with pytest.raises(AnchorRefused, match="terminal"):
        forged = _forge_pass(state)
        anchor.prepare(store, version + 1, forged, {"status": "PASS", "forged": True},
                       wal_record=store.wal.prepare_append(transition="STATE_COMMITTED",
                                                           payload={"namespace": "state", "state": forged}))


@pytest.mark.parametrize("corrupt", [
    lambda r: r.update(caller_verification={"verified": "yes", "evidence_digest": "0" * 64}),
    lambda r: r.update(caller_verification={"verified": True}),
    lambda r: r.pop("caller_verification"),
    lambda r: r.update(caller_verification={"verified": True, "evidence_digest": "0" * 64}),  # inconsistent
])
def test_malformed_or_inconsistent_l6_verifier_evidence_blocks(tmp_path, corrupt):
    world, store = _vetoed(tmp_path)
    record = json.loads(_decision_path(world).read_text())
    corrupt(record)
    _decision_path(world).write_text(canonical_json(record))
    result, adapter = _resume(world, store)
    assert result["status"] == "BLOCKED", result
    assert result["block_reason"].startswith((ANCHOR_REASON, L6_BACKING_REASON)), result["block_reason"]
    assert adapter.calls == 0


def test_recovery_never_promotes_an_inconclusive_execution(tmp_path):
    world, store = _vetoed(tmp_path)
    for _ in range(3):
        result, adapter = _resume(world, store)
        assert result["status"] == "INCONCLUSIVE" and adapter.calls == 0
    assert ea.read_terminal_decision(world["aios"], _ex(world))["status"] == "INCONCLUSIVE"


def test_unavailable_l6_evidence_blocks(tmp_path):
    world, store = _vetoed(tmp_path)
    os.chmod(_decision_path(world), 0o000)
    try:
        if os.geteuid() == 0:  # root reads anyway: remove the file instead
            os.chmod(_decision_path(world), 0o600)
            _decision_path(world).unlink()
        result, adapter = _resume(world, store)
    finally:
        if _decision_path(world).exists():
            os.chmod(_decision_path(world), 0o600)
    assert result["status"] == "BLOCKED" and adapter.calls == 0


def test_valid_caller_acceptance_reaches_pass_through_the_authorized_transition(tmp_path):
    world = make_world(tmp_path / "aios")
    store = WalStateStore(str(tmp_path / "s.json"))
    result = governed(world, Adapter(), store)
    assert result["status"] == "PASS"
    decision = ea.read_terminal_decision(world["aios"], _ex(world))
    assert decision["caller_verification"] == caller_verification_evidence(store.load())
    assert decision["caller_verification"]["verified"] is True
    again, adapter = _resume(world, store)
    assert again["status"] == "PASS" and adapter.calls == 0
