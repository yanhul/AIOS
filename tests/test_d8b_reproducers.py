# AIOS-CONTRACT: D8b writer-side integrity of governed L3 state (23 reproducers from 747934f)
# AIOS-REGRESSION: File-level WAL tampering (forged/deleted/reordered records, veto erasure) went undetected
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: test_residual_* assert gaps that stay open (writer auth BLOCKED, rollback needs D8b-C)
# AIOS-BASELINE: audits/ws-abc-20261223/d8b reproducers; no xfail is used here
"""Each reproducer from the D8b read-only review, now a mandatory regression.

``blocked`` tests must stay blocked. ``test_residual_*`` tests assert that a
known gap is still open, so closing a gap fails the test and forces its
expectation (and the report) to be updated; they do not hide anything.

D8b-C: these reproducers run with anchor ADOPTION (see tests/conftest.py):
the attacker is assumed to drive the anchor socket too, so what is checked
here is the L6 layer behind the anchor. Plain WalStateStore tests are
ungoverned and not anchored at all. Anchor-only detection of the same
attacks is in tests/test_d8b_anchor.py.

Two forgers are modelled:
* the naive forger re-checksums a v1 record (the attack seen at 747934f);
* the chain-aware forger recomputes a full valid v2 chain, which any same-UID
  writer can do because the checksum is unkeyed (writer auth BLOCKED).
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from core.durable_wal import WAL_DOMAIN, WAL_GENESIS, DurableWalIntegrityError
from core.orchestrator import L6_BACKING_REASON
from core.wal_state_store import StateVersionConflict, WalStateStore
from tests.test_ws_a_authority_state import Adapter, governed, make_world


def _canon(body):
    return (json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True) + "\n").encode()


def _v1(sequence, payload, transition="STATE_COMMITTED"):
    body = {"version": 1, "sequence": sequence, "transition": transition, "payload": payload}
    return {**body, "checksum": hashlib.sha256(_canon(body)).hexdigest()}


def _lines(store):
    return [json.loads(l) for l in Path(store.wal_path).read_text().splitlines() if l.strip()]


def _write_all(store, records):
    Path(store.wal_path).write_bytes(b"".join(_canon(r) for r in records))


def _rechain(rows):
    """Chain-aware forger: renumber and recompute every v2 link and checksum."""
    wal_id = next(r["wal_id"] for r in rows if r.get("version") == 2)
    out, prev = [], WAL_GENESIS
    for i, r in enumerate(rows):
        body = {"version": 2, "sequence": i + 1, "transition": r["transition"], "payload": r["payload"],
                "wal_id": wal_id, "generation": 1, "prev": prev}
        prev = hashlib.sha256(WAL_DOMAIN + _canon(body)).hexdigest()
        out.append({**body, "checksum": prev})
    return out


def _append_naive(store, state):
    recs = _lines(store)
    recs.append(_v1(len(recs) + 1, {"namespace": "state", "state": state}))
    _write_all(store, recs)


def _append_chained(store, state):
    recs = _lines(store)
    recs.append({"transition": "STATE_COMMITTED", "payload": {"namespace": "state", "state": state}})
    _write_all(store, _rechain(recs))


def _last_state(store):
    return [r["payload"]["state"] for r in _lines(store) if "state" in r["payload"]][-1]


def _pass_state(state, verification):
    s = dict(state)
    s.update({"status": "PASS", "terminal_evidence": {"step": s["step"], "status": "PASS",
                                                      "verification": verification}})
    s["history"][-1] = {**s["history"][-1], "verification": verification}
    s.pop("block_reason", None)
    return s


def _store(tmp_path):
    return WalStateStore(str(tmp_path / "s.json"))


# --- 1. forged record ---------------------------------------------------------

def test_naive_forged_v1_record_onto_a_v2_wal_is_refused(tmp_path):
    store = _store(tmp_path)
    store.save({"n": 1})
    _append_naive(store, {"n": 999, "forged": True})
    with pytest.raises(DurableWalIntegrityError, match="legacy WAL record after v2"):
        _store(tmp_path).load_versioned()


def test_residual_chain_aware_forged_record_is_replayed(tmp_path):
    store = _store(tmp_path)
    store.save({"n": 1})
    _append_chained(store, {"n": 999, "forged": True})
    assert _store(tmp_path).load_versioned() == ({"n": 999, "forged": True}, 2)


def test_blocked_forged_governed_pass_without_l6_is_rejected_by_reader(tmp_path):
    world = make_world(tmp_path / "aios")
    store = _store(tmp_path)
    governed(world, Adapter(sign=False), store, verifier=lambda r, s: {"verified": False, "evidence": None})
    boot = dict(_lines(store)[0]["payload"]["state"])
    v = {"verified": True, "evidence": {"forged": True}}
    boot.update({"status": "PASS", "step": 1,
                 "history": [{"step": 1, "observation": None, "decision": {}, "action": {}, "verification": v}],
                 "terminal_evidence": {"step": 1, "status": "PASS", "verification": v}})
    _append_chained(store, boot)
    assert _store(tmp_path).load()["status"] == "PASS"  # L3 itself is forged
    adapter = Adapter()
    result = governed(world, adapter, _store(tmp_path))
    assert result["status"] == "BLOCKED" and result["block_reason"].startswith(L6_BACKING_REASON)
    assert adapter.calls == 0


# --- 2. caller-verifier veto erased at file level (D8b-A) ---------------------

def test_blocked_veto_erasure_cannot_turn_inconclusive_into_pass(tmp_path):
    world = make_world(tmp_path / "aios")
    store = _store(tmp_path)
    veto = governed(world, Adapter(), store, verifier=lambda r, s: {"verified": False, "evidence": "vetoed"})
    assert veto["status"] == "INCONCLUSIVE"
    _append_chained(store, _pass_state(_last_state(store), {"verified": True, "evidence": "forged-approval"}))
    adapter = Adapter()
    result = governed(world, adapter, _store(tmp_path))
    assert result["status"] == "BLOCKED" and result["block_reason"].startswith(L6_BACKING_REASON)
    assert "terminal decision" in result["block_reason"]
    assert adapter.calls == 0


# --- 3. deletion / rollback ---------------------------------------------------

def test_residual_deleting_tail_records_is_an_undetected_l3_rollback(tmp_path):
    store = _store(tmp_path)
    for n in range(1, 4):
        store.save({"n": n})
    _write_all(store, _lines(store)[:-1])
    assert _store(tmp_path).load_versioned() == ({"n": 2}, 2)  # needs the D8b-C anchor


def test_blocked_deleting_a_middle_record_breaks_the_chain(tmp_path):
    store = _store(tmp_path)
    for n in range(1, 4):
        store.save({"n": n})
    recs = _lines(store)
    _write_all(store, [recs[0], recs[2]])
    with pytest.raises(DurableWalIntegrityError, match="chain broken|sequence"):
        _store(tmp_path).load()


def _naive_renumbered_deletion(tmp_path):
    store = _store(tmp_path)
    for n in range(1, 4):
        store.save({"n": n})
    recs = _lines(store)
    _write_all(store, [_v1(i + 1, r["payload"], r["transition"]) for i, r in enumerate([recs[0], recs[2]])])
    return store, recs[0]["wal_id"]


def test_blocked_naive_renumbered_middle_deletion_is_refused_when_identity_is_pinned(tmp_path):
    from core.durable_wal import DurableTransitionLog
    store, wal_id = _naive_renumbered_deletion(tmp_path)
    with pytest.raises(DurableWalIntegrityError, match="no v2 identity"):
        DurableTransitionLog(str(store.wal_path), expected_wal_id=wal_id).replay()


def test_residual_unpinned_wholesale_v1_downgrade_is_accepted_as_legacy(tmp_path):
    """A whole-file rewrite to legacy v1 is accepted unless the identity is pinned
    by something outside the writer's control (D8b-C)."""
    store, _ = _naive_renumbered_deletion(tmp_path)
    assert _store(tmp_path).load_versioned() == ({"n": 3}, 2)


def test_residual_chain_aware_renumbered_middle_deletion_is_undetected(tmp_path):
    store = _store(tmp_path)
    for n in range(1, 4):
        store.save({"n": n})
    recs = _lines(store)
    _write_all(store, _rechain([recs[0], recs[2]]))
    assert _store(tmp_path).load_versioned() == ({"n": 3}, 2)


def test_blocked_governed_rollback_from_pass_to_bootstrap_never_reexecutes(tmp_path):
    world = make_world(tmp_path / "aios")
    store = _store(tmp_path)
    assert governed(world, Adapter(), store)["status"] == "PASS"
    _write_all(store, _lines(store)[:1])
    adapter = Adapter()
    result = governed(world, adapter, _store(tmp_path))
    assert result["status"] == "BLOCKED" and adapter.calls == 0


def test_blocked_terminal_upgrade_over_unknown_l6_is_rejected(tmp_path):
    world = make_world(tmp_path / "aios")
    store = _store(tmp_path)
    first = governed(world, Adapter(sign=False), store, verifier=lambda r, s: {"verified": False, "evidence": None})
    assert first["status"] == "INCONCLUSIVE"
    _append_chained(store, _pass_state(_last_state(store), {"verified": True, "evidence": "x"}))
    result = governed(world, Adapter(), _store(tmp_path))
    assert result["status"] == "BLOCKED" and result["block_reason"].startswith(L6_BACKING_REASON)


# --- 4. truncation and snapshot replacement -----------------------------------

def test_blocked_wal_removed_while_snapshot_remains(tmp_path):
    store = _store(tmp_path)
    store.save({"n": 1})
    os.unlink(store.wal_path)
    with pytest.raises(DurableWalIntegrityError, match="snapshot exists"):
        _store(tmp_path).load()


def test_residual_wal_and_snapshot_removed_reads_as_fresh_state(tmp_path):
    store = _store(tmp_path)
    store.save({"n": 1})
    os.unlink(store.wal_path)
    os.unlink(store.snapshot_path)
    assert _store(tmp_path).load_versioned() == (None, 0)


def test_blocked_governed_restart_after_total_wal_loss_does_not_replay(tmp_path):
    world = make_world(tmp_path / "aios")
    store = _store(tmp_path)
    assert governed(world, Adapter(), store)["status"] == "PASS"
    os.unlink(store.wal_path)
    os.unlink(store.snapshot_path)
    adapter = Adapter()
    result = governed(world, adapter, _store(tmp_path))
    assert result["status"] == "BLOCKED" and adapter.calls == 0


def test_blocked_truncated_tail_is_dropped_not_applied(tmp_path):
    store = _store(tmp_path)
    store.save({"n": 1})
    torn = _rechain(_lines(store) + [{"transition": "STATE_COMMITTED",
                                       "payload": {"namespace": "state", "state": {"n": 2}}}])[-1]
    with open(store.wal_path, "ab") as fh:
        fh.write(_canon(torn)[:-20])
    assert _store(tmp_path).load() == {"n": 1}


def test_blocked_mid_file_truncation_fails_closed(tmp_path):
    store = _store(tmp_path)
    for n in range(1, 4):
        store.save({"n": n})
    data = Path(store.wal_path).read_bytes()
    first_nl = data.index(b"\n")
    Path(store.wal_path).write_bytes(data[: first_nl + 10] + data[data.index(b"\n", first_nl + 1):])
    with pytest.raises(DurableWalIntegrityError):
        _store(tmp_path).load()


def test_blocked_snapshot_replacement_is_ignored_by_the_store(tmp_path):
    store = _store(tmp_path)
    store.save({"n": 1})
    Path(store.snapshot_path).write_text(json.dumps({"n": 999, "status": "PASS"}))
    assert _store(tmp_path).load() == {"n": 1}


def test_residual_replaced_snapshot_is_served_to_direct_file_readers(tmp_path):
    """The snapshot is a projection; a consumer that reads it directly is unprotected."""
    store = _store(tmp_path)
    store.save({"n": 1})
    Path(store.snapshot_path).write_text(json.dumps({"n": 999, "status": "PASS"}))
    assert json.loads(Path(store.snapshot_path).read_text())["status"] == "PASS"


# --- 5. governed identity overwrite at file level -----------------------------

@pytest.mark.parametrize("tamper", ["drop_identity", "other_execution", "other_contract"])
def test_blocked_identity_overwrite_blocks_governed_resume(tmp_path, tamper):
    world = make_world(tmp_path / "aios", max_attempts=2)
    store = _store(tmp_path)
    governed(world, Adapter(sign=False), store, verifier=lambda r, s: {"verified": False, "evidence": None})
    boot = dict(_lines(store)[0]["payload"]["state"])
    if tamper == "drop_identity":
        boot.pop("execution_id"); boot.pop("identity_version")
    elif tamper == "other_execution":
        boot["execution_id"] = "EX-" + "0" * 64
    else:
        boot["contract_id"] = "attacker-contract"
    _append_chained(store, boot)
    adapter = Adapter()
    result = governed(world, adapter, _store(tmp_path))
    assert result["status"] == "BLOCKED" and adapter.calls == 0


def test_residual_chain_aware_write_bypasses_the_governed_save_refusal(tmp_path):
    """R-A1 refuses save() of governed state at the API; the file itself is unprotected."""
    store = _store(tmp_path)
    store.save_if({"execution_id": "EX-a", "identity_version": 1, "status": "RUNNING"}, 0)
    _append_chained(store, {"status": "RUNNING", "note": "identity silently dropped"})
    assert _store(tmp_path).load() == {"status": "RUNNING", "note": "identity silently dropped"}


# --- 6. concurrency and crash ------------------------------------------------

def test_blocked_cas_detects_a_file_level_writer_between_load_and_save(tmp_path):
    store = _store(tmp_path)
    store.save_if({"execution_id": "EX-a", "identity_version": 1, "n": 1}, 0)
    _state, version = store.load_versioned()
    _append_chained(store, {"execution_id": "EX-a", "identity_version": 1, "n": 999})
    with pytest.raises(StateVersionConflict):
        store.save_if({"execution_id": "EX-a", "identity_version": 1, "n": 2}, version)


def test_residual_lock_is_advisory_and_an_unlocked_writer_is_not_excluded(tmp_path):
    store = _store(tmp_path)
    store.save({"n": 1})
    from core.durable_wal import _ProcessFileLock
    with _ProcessFileLock(str(store.wal_path)):
        _append_chained(store, {"n": 999})
    assert _store(tmp_path).load() == {"n": 999}


def test_blocked_crash_after_wal_append_before_snapshot_uses_wal(tmp_path):
    store = _store(tmp_path)
    store.save({"n": 1})
    original = WalStateStore._write_snapshot

    def crash(self, state):
        raise OSError("crash")

    WalStateStore._write_snapshot = crash
    try:
        with pytest.raises(OSError):
            store.save({"n": 2})
    finally:
        WalStateStore._write_snapshot = original
    assert _store(tmp_path).load() == {"n": 2}


# --- 7. filesystem permissions (D8b-D) ----------------------------------------

@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_blocked_wal_file_mode_is_owner_only_regardless_of_umask(tmp_path):
    old = os.umask(0o022)
    try:
        store = _store(tmp_path)
        store.save({"secret_like": "governed state contents"})
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(store.wal_path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(store.snapshot_path).st_mode) == 0o600
