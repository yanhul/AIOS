from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from core.durable_timers import DurableTimerError, DurableTimerQueue


def _queue(tmp_path):
    return DurableTimerQueue(str(tmp_path / "timers.wal.jsonl"))


def _schedule(queue, **overrides):
    values = {
        "timer_id": "timer-1",
        "task_ref": "task:repair-17",
        "contract_id": "contract-17",
        "due_at": 100.0,
        "created_at": 90.0,
    }
    values.update(overrides)
    return queue.schedule(**values)


def test_timer_is_durable_and_not_due_before_deadline(tmp_path):
    queue = _queue(tmp_path)
    scheduled = _schedule(queue)

    assert scheduled.status == "SCHEDULED"
    assert queue.get("timer-1") == scheduled
    assert queue.due(now=99.9) == ()
    assert [item.timer_id for item in queue.due(now=100.0)] == ["timer-1"]


def test_timer_schedule_is_idempotent_but_rejects_identity_conflict(tmp_path):
    queue = _queue(tmp_path)
    first = _schedule(queue)
    second = _schedule(queue)

    assert first == second
    with pytest.raises(DurableTimerError, match="different schedule data"):
        _schedule(queue, due_at=101.0)


def test_only_one_worker_can_claim_a_due_timer(tmp_path):
    _schedule(_queue(tmp_path))

    def claim(worker):
        return _queue(tmp_path).claim_due(
            timer_id="timer-1", worker_id=worker, now=100.0, lease_seconds=30.0
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(claim, [f"worker-{i}" for i in range(24)]))

    claims = [claim for claim in results if claim is not None]
    assert len(claims) == 1
    assert len({claim.claim_id for claim in claims}) == 1
    assert _queue(tmp_path).due(now=110.0) == ()


def test_expired_lease_reclaims_with_new_generation_and_fences_old_worker(tmp_path):
    queue = _queue(tmp_path)
    _schedule(queue)
    first = queue.claim_due(
        timer_id="timer-1", worker_id="worker-a", now=100.0, lease_seconds=10.0
    )
    assert first is not None
    assert queue.claim_due(
        timer_id="timer-1", worker_id="worker-b", now=109.9, lease_seconds=10.0
    ) is None

    second = queue.claim_due(
        timer_id="timer-1", worker_id="worker-b", now=110.0, lease_seconds=10.0
    )
    assert second is not None
    assert second.generation == 2
    assert second.claim_id != first.claim_id

    assert not queue.complete(
        timer_id="timer-1", worker_id="worker-a", claim_id=first.claim_id,
        now=111.0, completion_ref="receipt:old",
    )
    assert queue.complete(
        timer_id="timer-1", worker_id="worker-b", claim_id=second.claim_id,
        now=111.0, completion_ref="checkpoint:17",
    )
    assert queue.get("timer-1").status == "COMPLETED"
    assert queue.due(now=200.0) == ()


def test_completion_requires_live_claim_and_is_not_pass_evidence(tmp_path):
    queue = _queue(tmp_path)
    _schedule(queue)
    claim = queue.claim_due(
        timer_id="timer-1", worker_id="worker-a", now=100.0, lease_seconds=5.0
    )
    assert claim is not None

    assert not queue.complete(
        timer_id="timer-1", worker_id="worker-a", claim_id=claim.claim_id,
        now=105.0, completion_ref="receipt:expired",
    )
    assert queue.get("timer-1").status == "CLAIMED"
    assert queue.complete(
        timer_id="timer-1", worker_id="worker-a", claim_id=claim.claim_id,
        now=104.9, completion_ref="checkpoint:verified-by-aios",
    )
    assert queue.get("timer-1").completion_ref == "checkpoint:verified-by-aios"


def test_cancel_is_blocked_while_claim_live_and_allowed_after_expiry(tmp_path):
    queue = _queue(tmp_path)
    _schedule(queue)
    claim = queue.claim_due(
        timer_id="timer-1", worker_id="worker-a", now=100.0, lease_seconds=10.0
    )
    assert claim is not None

    assert not queue.cancel(timer_id="timer-1", now=109.9, reason="obsolete")
    assert queue.cancel(timer_id="timer-1", now=110.0, reason="obsolete")
    assert queue.get("timer-1").status == "CANCELLED"
    assert queue.claim_due(
        timer_id="timer-1", worker_id="worker-b", now=111.0, lease_seconds=10.0
    ) is None


def test_timer_cannot_be_claimed_or_cancelled_before_creation(tmp_path):
    queue = _queue(tmp_path)
    _schedule(queue, due_at=80.0, created_at=90.0)

    assert queue.claim_due(
        timer_id="timer-1", worker_id="worker-a", now=89.0, lease_seconds=10.0
    ) is None
    assert not queue.cancel(timer_id="timer-1", now=89.0, reason="too early")
    assert queue.get("timer-1").status == "SCHEDULED"


def test_invalid_lease_duration_fails_closed(tmp_path):
    queue = _queue(tmp_path)
    _schedule(queue)

    with pytest.raises(DurableTimerError, match="lease_seconds"):
        queue.claim_due(
            timer_id="timer-1", worker_id="worker-a", now=100.0, lease_seconds=0
        )


def test_timer_replays_after_new_queue_instance(tmp_path):
    first_queue = _queue(tmp_path)
    _schedule(first_queue)
    first = first_queue.claim_due(
        timer_id="timer-1", worker_id="worker-a", now=100.0, lease_seconds=30.0
    )

    restarted = _queue(tmp_path)
    assert restarted.get("timer-1").claim == first


# AIOS-REGRESSION: bool is an int subclass; a WAL completion record carrying
# generation=True must not satisfy lineage for generation 1 on replay.
def test_replay_rejects_boolean_completion_generation(tmp_path):
    queue = _queue(tmp_path)
    _schedule(queue)
    claim = queue.claim_due(timer_id="timer-1", worker_id="worker-a", now=100.0, lease_seconds=5.0)
    assert claim is not None and claim.generation == 1
    queue.wal.append(transition="TIMER_COMPLETED", payload={
        "timer_id": "timer-1", "generation": True, "worker_id": "worker-a",
        "claim_id": claim.claim_id, "completed_at": 101.0, "completion_ref": "forged",
    })
    with pytest.raises(DurableTimerError, match="completion claim lineage mismatch"):
        DurableTimerQueue(str(tmp_path / "timers.wal.jsonl")).get("timer-1")
