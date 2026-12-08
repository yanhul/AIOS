# AIOS-CONTRACT: durable append-only WAL sequencing, integrity, and tail recovery
# AIOS-REGRESSION: Prevent durable transition corruption from being silently accepted
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: Covers WAL replay, truncation, corruption, and receipt boundary
# AIOS-BASELINE: Tests target the existing durable WAL contract baseline

from pathlib import Path
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.durable_wal import DurableTransitionLog, DurableWalIntegrityError


def test_wal_append_is_replayable_and_sequenced(tmp_path):
    wal = DurableTransitionLog(str(tmp_path / ".aios" / "durable" / "wal.jsonl"))
    first = wal.append(transition="ENQUEUED", payload={"workload_id": "w1"})
    second = wal.append(transition="STARTED", payload={"workload_id": "w1", "attempt_id": "A1"})

    replay = wal.replay()
    assert [r["sequence"] for r in replay.records] == [1, 2]
    assert [r["transition"] for r in replay.records] == ["ENQUEUED", "STARTED"]
    assert replay.dropped_tail_records == 0
    assert first["checksum"] != second["checksum"]


def test_wal_discards_only_a_truncated_final_record(tmp_path):
    path = Path(tmp_path / "wal.jsonl")
    wal = DurableTransitionLog(str(path))
    wal.append(transition="ENQUEUED", payload={"id": "w1"})
    committed_prefix = path.read_bytes()
    with path.open("ab") as fh:
        fh.write(b'{"version":1,"sequence":2,"transition":"STARTED"')
        fh.flush()

    replay = wal.replay()
    assert len(replay.records) == 1
    assert replay.dropped_tail_records == 1

    wal.append(transition="STARTED", payload={"id": "w1"})
    replay = wal.replay()
    assert len(replay.records) == 2
    assert replay.records[-1]["sequence"] == 2
    assert replay.dropped_tail_records == 0
    repaired = path.read_bytes()
    assert repaired.startswith(committed_prefix)
    assert repaired.splitlines(keepends=True)[0] == committed_prefix


def test_wal_rejects_malformed_newline_terminated_final_record(tmp_path):
    path = Path(tmp_path / "wal.jsonl")
    wal = DurableTransitionLog(str(path))
    wal.append(transition="ENQUEUED", payload={"id": "w1"})
    with path.open("ab") as fh:
        fh.write(b'{"version":1,"sequence":2,broken}\n')
        fh.flush()

    with pytest.raises(DurableWalIntegrityError, match="invalid committed WAL record"):
        wal.replay()


def test_wal_rejects_corruption_before_final_tail(tmp_path):
    path = Path(tmp_path / "wal.jsonl")
    wal = DurableTransitionLog(str(path))
    wal.append(transition="ENQUEUED", payload={"id": "w1"})
    wal.append(transition="STARTED", payload={"id": "w1"})
    lines = path.read_bytes().splitlines(keepends=True)
    lines[0] = b'{"corrupt":true}\n'
    path.write_bytes(b"".join(lines))

    with pytest.raises(DurableWalIntegrityError, match="checksum"):
        wal.replay()


def test_wal_append_once_serializes_duplicate_idempotency_keys(tmp_path):
    wal = DurableTransitionLog(str(tmp_path / "wal.jsonl"))
    first, appended = wal.append_once(
        transition="NAMESPACE_APPENDED",
        payload={"namespace": "memory", "item": {"mutation_id": "M-1", "value": 1}},
        unique_path=("item", "mutation_id"),
        unique_value="M-1",
        scope_path=("namespace",),
        scope_value="memory",
    )
    assert appended is True
    replay, appended = wal.append_once(
        transition="NAMESPACE_APPENDED",
        payload={"namespace": "memory", "item": {"mutation_id": "M-1", "value": 2}},
        unique_path=("item", "mutation_id"),
        unique_value="M-1",
        scope_path=("namespace",),
        scope_value="memory",
    )
    assert appended is False
    assert replay == first
    assert len(wal.replay().records) == 1


def test_wal_is_not_an_execution_receipt(tmp_path):
    wal = DurableTransitionLog(str(tmp_path / "wal.jsonl"))
    record = wal.append(
        transition="STARTED",
        payload={"effect_id": "e1", "attempt_id": "A1"},
    )
    assert record["transition"] == "STARTED"
    assert record["payload"]["effect_id"] == "e1"
    assert "status" not in record


def test_wal_append_fsyncs_parent_directory_after_file_fsync(tmp_path, monkeypatch):
    import core.durable_wal as durable_wal

    path = tmp_path / "nested" / "wal.jsonl"
    calls = []
    original = durable_wal._fsync_parent_dir

    def checked_fsync_parent(target):
        assert path.exists()
        assert path.read_bytes().endswith(b"\n")
        calls.append(target)
        original(target)

    monkeypatch.setattr(durable_wal, "_fsync_parent_dir", checked_fsync_parent)
    wal = DurableTransitionLog(str(path))
    wal.append(transition="ENQUEUED", payload={"id": "w1"})
    assert calls == [str(path)]


def test_wal_truncation_fsyncs_parent_directory(tmp_path, monkeypatch):
    import core.durable_wal as durable_wal

    path = tmp_path / "wal.jsonl"
    wal = DurableTransitionLog(str(path))
    wal.append(transition="ENQUEUED", payload={"id": "w1"})
    with path.open("ab") as fh:
        fh.write(b'{"partial":')

    calls = []
    original = durable_wal._fsync_parent_dir

    def checked_fsync_parent(target):
        calls.append(target)
        original(target)

    monkeypatch.setattr(durable_wal, "_fsync_parent_dir", checked_fsync_parent)
    wal.append(transition="STARTED", payload={"id": "w1"})
    assert calls == [str(path), str(path)]
    assert [r["sequence"] for r in wal.replay().records] == [1, 2]



def test_wal_append_if_serializes_competing_claims(tmp_path):
    path = str(tmp_path / "claims.wal.jsonl")

    def claim(worker_id):
        wal = DurableTransitionLog(path)

        def no_existing_claim(records):
            return not any(
                record.get("transition") == "CLAIMED"
                and record.get("payload", {}).get("task_id") == "task-1"
                for record in records
            )

        return wal.append_if(
            transition="CLAIMED",
            payload={"task_id": "task-1", "worker_id": worker_id},
            predicate=no_existing_claim,
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(claim, [f"worker-{i}" for i in range(24)]))

    appended = [record for record, did_append in outcomes if did_append]
    rejected = [record for record, did_append in outcomes if not did_append]

    assert len(appended) == 1
    assert len(rejected) == 23
    assert rejected == [None] * 23
    replay = DurableTransitionLog(path).replay()
    assert len(replay.records) == 1
    assert replay.records[0]["transition"] == "CLAIMED"


def test_wal_append_if_false_predicate_does_not_write(tmp_path):
    wal = DurableTransitionLog(str(tmp_path / "wal.jsonl"))

    record, appended = wal.append_if(
        transition="CLAIMED",
        payload={"task_id": "task-1"},
        predicate=lambda records: False,
    )

    assert record is None
    assert appended is False
    assert wal.replay().records == ()


def test_wal_append_if_predicate_cannot_mutate_committed_history(tmp_path):
    wal = DurableTransitionLog(str(tmp_path / "wal.jsonl"))
    wal.append(transition="ENQUEUED", payload={"task_id": "task-1"})

    def mutate_snapshot(records):
        records[0]["payload"]["task_id"] = "tampered"
        return True

    wal.append_if(
        transition="CLAIMED",
        payload={"task_id": "task-1"},
        predicate=mutate_snapshot,
    )

    replay = wal.replay()
    assert replay.records[0]["payload"]["task_id"] == "task-1"



def test_wal_append_if_rejects_non_boolean_predicate_result(tmp_path):
    wal = DurableTransitionLog(str(tmp_path / "wal.jsonl"))

    with pytest.raises(ValueError, match="predicate must return bool"):
        wal.append_if(
            transition="CLAIMED",
            payload={"task_id": "task-1"},
            predicate=lambda records: 1,
        )

    assert wal.replay().records == ()
