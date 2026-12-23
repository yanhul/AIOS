# AIOS-CONTRACT: WAL-backed state persistence and recovery boundary
# AIOS-REGRESSION: Prevent stale or missing snapshots from losing durable state
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: Covers WAL-authoritative recovery and UNKNOWN preservation
# AIOS-BASELINE: Tests target the existing durable state-store baseline

from pathlib import Path

import pytest

from core.durable_wal import DurableWalIntegrityError
from core.wal_state_store import StateWriteRequiresCAS, WalStateStore


def _save_state(store, state):
    _current, version = store.load_versioned()
    return store.save_if(state, version)


def test_unconditional_state_writes_refused_only_for_governed_state(tmp_path):
    store = WalStateStore(str(tmp_path / "state.json"))
    governed = {"status": "RUNNING", "execution_id": "EX-x", "identity_version": 1}
    with pytest.raises(StateWriteRequiresCAS, match="governed"):
        store.save(governed)
    with pytest.raises(StateWriteRequiresCAS, match="governed"):
        store.commit_namespace("state", governed)
    store.commit_namespace("memory", [{"ok": True}])
    assert store.load_versioned() == (None, 0)
    store.save({"status": "RUNNING"})  # ungoverned callers keep the unconditional path
    assert store.load_versioned() == ({"status": "RUNNING"}, 1)
    assert store.load_namespace("memory") == [{"ok": True}]


def test_wal_state_store_recovers_state_when_snapshot_is_missing(tmp_path):
    snapshot = tmp_path / ".aios" / "state.json"
    wal_path = tmp_path / ".aios" / "durable" / "wal.jsonl"
    store = WalStateStore(str(snapshot), str(wal_path))
    state = {"step": 2, "status": "RUNNING", "history": [{"step": 2}]}

    _save_state(store, state)
    snapshot.unlink()

    assert store.load() == state


def test_wal_state_store_uses_latest_wal_commit_over_stale_snapshot(tmp_path):
    snapshot = tmp_path / "state.json"
    wal_path = tmp_path / "wal.jsonl"
    store = WalStateStore(str(snapshot), str(wal_path))

    first = {"step": 1, "status": "RUNNING", "history": []}
    second = {"step": 2, "status": "RUNNING", "history": [{"step": 2}]}
    _save_state(store, first)
    _save_state(store, second)
    snapshot.write_text('{"step":1,"status":"RUNNING","history":[]}\n', encoding="utf-8")

    assert store.load() == second


def test_wal_state_store_fails_closed_on_non_tail_corruption(tmp_path):
    snapshot = tmp_path / "state.json"
    wal_path = tmp_path / "wal.jsonl"
    store = WalStateStore(str(snapshot), str(wal_path))
    _save_state(store, {"step": 1, "status": "RUNNING", "history": []})
    _save_state(store, {"step": 2, "status": "RUNNING", "history": []})

    lines = wal_path.read_bytes().splitlines(keepends=True)
    lines[0] = b'{"corrupt":true}\n'
    wal_path.write_bytes(b"".join(lines))

    with pytest.raises(DurableWalIntegrityError):
        store.load()


def test_wal_state_store_does_not_turn_wal_into_execution_receipt(tmp_path):
    store = WalStateStore(str(tmp_path / "state.json"), str(tmp_path / "wal.jsonl"))
    _save_state(store, {
        "step": 1,
        "status": "RUNNING",
        "receipt": {
            "effect_id": "e1",
            "attempt_id": "A1",
            "status": "UNKNOWN",
            "evidence": {"source": "test"},
        },
    })

    recovered = store.load()
    assert recovered["receipt"]["status"] == "UNKNOWN"

def test_wal_state_store_recovers_after_process_death_between_wal_and_snapshot(tmp_path):
    import os
    import subprocess
    import sys

    snapshot = tmp_path / "state.json"
    wal_path = tmp_path / "wal.jsonl"
    store = WalStateStore(str(snapshot), str(wal_path))
    first = {"step": 1, "status": "RUNNING", "history": []}
    second = {"step": 2, "status": "RUNNING", "history": [{"step": 2}]}
    _save_state(store, first)

    child_code = (
        "import os; "
        "from core.wal_state_store import WalStateStore; "
        f"s=WalStateStore({str(snapshot)!r}, {str(wal_path)!r}); "
        "s._write_snapshot=lambda state: os._exit(77); "
        f"state, version = s.load_versioned(); s.save_if({second!r}, version)"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = os.getcwd()
    child = subprocess.run([sys.executable, "-c", child_code], env=env)

    assert child.returncode == 77
    assert snapshot.exists()
    assert store.load() == second


def test_snapshot_replace_fsyncs_parent_directory(tmp_path, monkeypatch):
    import core.wal_state_store as state_store

    snapshot = tmp_path / "state.json"
    store = WalStateStore(str(snapshot), str(tmp_path / "wal.jsonl"))
    calls = []
    original = state_store._fsync_parent_dir

    def checked_fsync_parent(path):
        assert snapshot.exists()
        assert snapshot.read_text(encoding="utf-8").strip() == '{"status":"RUNNING"}'
        calls.append(path)
        original(path)

    monkeypatch.setattr(state_store, "_fsync_parent_dir", checked_fsync_parent)
    store._write_snapshot({"status": "RUNNING"})
    assert calls == [snapshot]


# F-15: a snapshot that no WAL record vouches for must not be trusted.
def test_load_refuses_snapshot_without_wal_record(tmp_path):
    import json
    snapshot = tmp_path / "state.json"
    snapshot.write_text(json.dumps({"step": 99, "status": "COMPLETED"}), encoding="utf-8")
    store = WalStateStore(str(snapshot), str(tmp_path / "wal.jsonl"))
    with pytest.raises(DurableWalIntegrityError):
        store.load()


def test_load_namespace_refuses_memory_snapshot_without_wal_record(tmp_path):
    import json
    store = WalStateStore(str(tmp_path / "state.json"), str(tmp_path / "wal.jsonl"))
    (tmp_path / "state.memory.json").write_text(json.dumps([{"forged": True}]), encoding="utf-8")
    with pytest.raises(DurableWalIntegrityError):
        store.load_namespace("memory", default=[])


def test_load_with_neither_snapshot_nor_wal_is_empty(tmp_path):
    store = WalStateStore(str(tmp_path / "state.json"), str(tmp_path / "wal.jsonl"))
    assert store.load() is None
    assert store.load_namespace("memory", default=[]) == []

def test_wal_append_repairs_complete_record_missing_final_newline(tmp_path):
    snapshot = tmp_path / "state.json"
    wal_path = tmp_path / "wal.jsonl"
    store = WalStateStore(str(snapshot), str(wal_path))
    first = {"step": 1, "status": "RUNNING", "history": []}
    second = {"step": 2, "status": "RUNNING", "history": [{"step": 2}]}

    _save_state(store, first)
    raw = wal_path.read_bytes()
    assert raw.endswith(b"\n")
    wal_path.write_bytes(raw[:-1])

    # The final record is checksum-valid, but its JSONL delimiter was torn.
    assert store.wal.replay().records[-1]["payload"]["state"] == first
    _save_state(store, second)

    replay = store.wal.replay()
    assert len(replay.records) == 2
    assert replay.records[0]["payload"]["state"] == first
    assert replay.records[1]["payload"]["state"] == second
    assert store.load() == second

