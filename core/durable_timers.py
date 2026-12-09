"""One-shot durable timers with WAL-serialized worker leases.

Timers wake workers; they never grant AIOS authority or authorize provider
effects. A reclaimed lease must reconcile any prior AIOS effect before retry.
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass
from typing import Any, Mapping

from .durable_wal import DurableTransitionLog


class DurableTimerError(ValueError):
    pass


@dataclass(frozen=True)
class TimerClaim:
    timer_id: str
    generation: int
    worker_id: str
    claim_id: str
    claimed_at: float
    lease_until: float


@dataclass(frozen=True)
class TimerState:
    timer_id: str
    task_ref: str
    contract_id: str
    due_at: float
    created_at: float
    status: str
    generation: int = 0
    claim: TimerClaim | None = None
    completion_ref: str | None = None
    reason: str | None = None


def _text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise DurableTimerError(f"{field} must be a non-empty string")
    return value


def _time(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise DurableTimerError(f"{field} must be a finite number")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise DurableTimerError(f"{field} must be a finite non-negative number")
    return result


def _timer_records(records, timer_id: str):
    selected = []
    for record in records:
        payload = record.get("payload")
        if isinstance(payload, Mapping) and payload.get("timer_id") == timer_id:
            selected.append(record)
    return selected


def _project_timer(records, timer_id: str) -> TimerState | None:
    selected = _timer_records(records, timer_id)
    if not selected:
        return None
    if selected[0].get("transition") != "TIMER_SCHEDULED":
        raise DurableTimerError("timer history does not begin with TIMER_SCHEDULED")
    if sum(1 for item in selected if item.get("transition") == "TIMER_SCHEDULED") != 1:
        raise DurableTimerError("timer must have exactly one schedule record")
    first = selected[0]["payload"]
    required = ("timer_id", "task_ref", "contract_id", "due_at", "created_at")
    if any(key not in first for key in required) or first.get("timer_id") != timer_id:
        raise DurableTimerError("timer schedule record is incomplete or mismatched")
    _time(first["created_at"], "created_at")
    state = TimerState(
        timer_id=timer_id,
        task_ref=_text(first["task_ref"], "task_ref"),
        contract_id=_text(first["contract_id"], "contract_id"),
        due_at=_time(first["due_at"], "due_at"),
        created_at=_time(first["created_at"], "created_at"),
        status="SCHEDULED",
    )
    generation = 0
    claim = None
    completion_ref = None
    reason = None
    for record in selected[1:]:
        transition = record.get("transition")
        payload = record.get("payload")
        if not isinstance(payload, Mapping):
            raise DurableTimerError("timer WAL payload is malformed")
        if transition == "TIMER_CLAIMED":
            next_generation = payload.get("generation")
            if (isinstance(next_generation, bool) or not isinstance(next_generation, int)
                    or next_generation != generation + 1 or state.status in {"COMPLETED", "CANCELLED"}):
                raise DurableTimerError("timer claim generation or state transition is invalid")
            claim = TimerClaim(
                timer_id=timer_id,
                generation=next_generation,
                worker_id=_text(payload.get("worker_id"), "worker_id"),
                claim_id=_text(payload.get("claim_id"), "claim_id"),
                claimed_at=_time(payload.get("claimed_at"), "claimed_at"),
                lease_until=_time(payload.get("lease_until"), "lease_until"),
            )
            expected_claim_id = hashlib.sha256(
                "|".join(str(value) for value in (
                    claim.timer_id, claim.generation, claim.worker_id,
                    claim.claimed_at, claim.lease_until,
                )).encode("utf-8")
            ).hexdigest()
            if claim.claim_id != expected_claim_id:
                raise DurableTimerError("timer claim identity digest mismatch")
            if claim.lease_until <= claim.claimed_at:
                raise DurableTimerError("timer lease deadline must follow claim time")
            if claim.claimed_at < max(state.due_at, state.created_at):
                raise DurableTimerError("timer cannot be claimed before its due/creation time")
            if state.claim is not None and claim.claimed_at < state.claim.lease_until:
                raise DurableTimerError("timer lease generations overlap")
            generation = next_generation
            state = TimerState(timer_id, state.task_ref, state.contract_id, state.due_at,
                               state.created_at, "CLAIMED", generation, claim)
        elif transition == "TIMER_COMPLETED":
            if state.status != "CLAIMED" or claim is None:
                raise DurableTimerError("timer completion has no active claim")
            completion_generation = payload.get("generation")
            if (type(completion_generation) is not int or completion_generation != generation
                    or payload.get("claim_id") != claim.claim_id
                    or payload.get("worker_id") != claim.worker_id):
                raise DurableTimerError("timer completion claim lineage mismatch")
            completed_at = _time(payload.get("completed_at"), "completed_at")
            if completed_at < claim.claimed_at or completed_at >= claim.lease_until:
                raise DurableTimerError("timer completion is outside its claim lease")
            completion_ref = _text(payload.get("completion_ref"), "completion_ref")
            state = TimerState(timer_id, state.task_ref, state.contract_id, state.due_at,
                               state.created_at, "COMPLETED", generation, claim, completion_ref)
        elif transition == "TIMER_CANCELLED":
            if state.status in {"COMPLETED", "CANCELLED"}:
                raise DurableTimerError("timer cancellation follows a terminal state")
            cancelled_at = _time(payload.get("cancelled_at"), "cancelled_at")
            if cancelled_at < state.created_at:
                raise DurableTimerError("timer cannot be cancelled before creation")
            if state.status == "CLAIMED" and state.claim and cancelled_at < state.claim.lease_until:
                raise DurableTimerError("timer cannot be cancelled while a live lease exists")
            reason = _text(payload.get("reason"), "reason")
            state = TimerState(timer_id, state.task_ref, state.contract_id, state.due_at,
                               state.created_at, "CANCELLED", generation, claim, None, reason)
        else:
            raise DurableTimerError(f"unsupported timer transition: {transition}")
    return state


class DurableTimerQueue:
    """WAL-backed one-shot timer queue with atomic claim arbitration."""

    def __init__(self, wal_path: str):
        self.wal = DurableTransitionLog(wal_path)

    def schedule(self, *, timer_id: str, task_ref: str, contract_id: str,
                 due_at: float, created_at: float) -> TimerState:
        timer_id = _text(timer_id, "timer_id")
        task_ref = _text(task_ref, "task_ref")
        contract_id = _text(contract_id, "contract_id")
        due_at = _time(due_at, "due_at")
        created_at = _time(created_at, "created_at")
        payload = {
            "timer_id": timer_id, "task_ref": task_ref, "contract_id": contract_id,
            "due_at": due_at, "created_at": created_at,
        }
        record, _ = self.wal.append_once(
            transition="TIMER_SCHEDULED", payload=payload,
            unique_path=("timer_id",), unique_value=timer_id,
        )
        committed = record.get("payload")
        expected = payload
        if not isinstance(committed, Mapping) or any(committed.get(k) != v for k, v in expected.items()):
            raise DurableTimerError("timer identity already exists with different schedule data")
        state = self.get(timer_id)
        if state is None:
            raise DurableTimerError("timer schedule was not durably recorded")
        return state

    def get(self, timer_id: str) -> TimerState | None:
        timer_id = _text(timer_id, "timer_id")
        return _project_timer(self.wal.replay().records, timer_id)

    def due(self, *, now: float) -> tuple[TimerState, ...]:
        now = _time(now, "now")
        records = self.wal.replay().records
        timer_ids = []
        for record in records:
            if record.get("transition") == "TIMER_SCHEDULED":
                payload = record.get("payload")
                if isinstance(payload, Mapping) and isinstance(payload.get("timer_id"), str):
                    timer_ids.append(payload["timer_id"])
        due_items = []
        for timer_id in sorted(set(timer_ids)):
            state = _project_timer(records, timer_id)
            if (state is None or state.status in {"COMPLETED", "CANCELLED"}
                    or max(state.due_at, state.created_at) > now):
                continue
            if state.status == "CLAIMED" and state.claim and state.claim.lease_until > now:
                continue
            due_items.append(state)
        return tuple(due_items)

    def claim_due(self, *, timer_id: str, worker_id: str, now: float,
                  lease_seconds: float) -> TimerClaim | None:
        timer_id = _text(timer_id, "timer_id")
        worker_id = _text(worker_id, "worker_id")
        now = _time(now, "now")
        lease_seconds = _time(lease_seconds, "lease_seconds")
        if lease_seconds <= 0:
            raise DurableTimerError("lease_seconds must be positive")
        candidate: dict[str, Any] = {}

        def can_claim(records) -> bool:
            state = _project_timer(records, timer_id)
            if (state is None or state.status in {"COMPLETED", "CANCELLED"}
                    or max(state.due_at, state.created_at) > now):
                return False
            if state.status == "CLAIMED" and state.claim and state.claim.lease_until > now:
                return False
            generation = state.generation + 1
            lease_until = now + lease_seconds
            if not math.isfinite(lease_until):
                raise DurableTimerError("lease deadline overflowed")
            claim_body = {
                "timer_id": timer_id, "generation": generation, "worker_id": worker_id,
                "claimed_at": now, "lease_until": lease_until,
            }
            claim_id = hashlib.sha256(
                "|".join(str(claim_body[key]) for key in (
                    "timer_id", "generation", "worker_id", "claimed_at", "lease_until"
                )).encode("utf-8")
            ).hexdigest()
            candidate.update({**claim_body, "claim_id": claim_id})
            return True

        record, appended = self.wal.append_if(
            transition="TIMER_CLAIMED",
            payload=candidate,
            predicate=can_claim,
        )
        if not appended or record is None:
            return None
        payload = record["payload"]
        return TimerClaim(
            timer_id=timer_id, generation=payload["generation"], worker_id=payload["worker_id"],
            claim_id=payload["claim_id"], claimed_at=payload["claimed_at"],
            lease_until=payload["lease_until"],
        )

    def complete(self, *, timer_id: str, worker_id: str, claim_id: str,
                 now: float, completion_ref: str) -> bool:
        timer_id = _text(timer_id, "timer_id")
        worker_id = _text(worker_id, "worker_id")
        claim_id = _text(claim_id, "claim_id")
        now = _time(now, "now")
        completion_ref = _text(completion_ref, "completion_ref")
        candidate: dict[str, Any] = {}

        def owns_live_claim(records) -> bool:
            state = _project_timer(records, timer_id)
            if state is None or state.status != "CLAIMED" or state.claim is None:
                return False
            claim = state.claim
            if (claim.worker_id != worker_id or claim.claim_id != claim_id
                    or now < claim.claimed_at or claim.lease_until <= now):
                return False
            candidate.update({
                "timer_id": timer_id, "generation": claim.generation,
                "worker_id": worker_id, "claim_id": claim_id,
                "completed_at": now, "completion_ref": completion_ref,
            })
            return True

        _, appended = self.wal.append_if(
            transition="TIMER_COMPLETED", payload=candidate, predicate=owns_live_claim,
        )
        return appended

    def cancel(self, *, timer_id: str, now: float, reason: str) -> bool:
        timer_id = _text(timer_id, "timer_id")
        now = _time(now, "now")
        reason = _text(reason, "reason")
        candidate = {"timer_id": timer_id, "cancelled_at": now, "reason": reason}

        def cancellable(records) -> bool:
            state = _project_timer(records, timer_id)
            if state is None or state.status in {"COMPLETED", "CANCELLED"} or now < state.created_at:
                return False
            if state.status == "CLAIMED" and state.claim and state.claim.lease_until > now:
                return False
            return True

        _, appended = self.wal.append_if(
            transition="TIMER_CANCELLED", payload=candidate, predicate=cancellable,
        )
        return appended


__all__ = ["DurableTimerError", "TimerClaim", "TimerState", "DurableTimerQueue"]
