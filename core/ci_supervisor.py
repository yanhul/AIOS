"""Event-driven CI wake boundary for AIOS.

GitHub Actions is an event source only. This module validates and durably
records CI completion events; it does not grant authority, mutate receipts,
or declare PASS. Repair/execution remains behind injected AIOS providers.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import asdict, dataclass
from typing import Any, Mapping

from .durable_wal import DurableTransitionLog


class CIEventError(ValueError):
    pass


@dataclass(frozen=True)
class CIEvent:
    repository: str
    workflow: str
    run_id: int
    sha: str
    conclusion: str
    ref: str = ""
    pr_number: int | None = None
    run_attempt: int = 1

    @property
    def event_id(self) -> str:
        # Preserve the v1 identifier for the first attempt so existing inbox
        # projections remain addressable. GitHub reruns get a distinct key.
        raw = f"{self.repository}|{self.run_id}|{self.sha}"
        if self.run_attempt > 1:
            raw += f"|attempt:{self.run_attempt}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


@dataclass(frozen=True)
class SupervisorState:
    event_id: str
    status: str
    next_action: str
    reason: str


ALLOWED_CONCLUSIONS = frozenset(
    {"success", "failure", "cancelled", "timed_out", "action_required", "neutral", "skipped"}
)


def validate_event(event: CIEvent, expected_repository: str) -> None:
    if (not isinstance(event.repository, str) or not event.repository.strip()
            or not isinstance(expected_repository, str) or not expected_repository.strip()
            or event.repository != expected_repository):
        raise CIEventError("repository mismatch")
    if not isinstance(event.workflow, str) or not event.workflow.strip():
        raise CIEventError("workflow is required")
    if isinstance(event.run_id, bool) or not isinstance(event.run_id, int) or event.run_id <= 0:
        raise CIEventError("run_id must be positive")
    if isinstance(event.run_attempt, bool) or not isinstance(event.run_attempt, int) or event.run_attempt <= 0:
        raise CIEventError("run_attempt must be positive")
    if (not isinstance(event.sha, str) or len(event.sha) != 40
            or any(c not in "0123456789abcdef" for c in event.sha)):
        raise CIEventError("sha must be a 40-character hexadecimal commit")
    if not isinstance(event.conclusion, str) or event.conclusion not in ALLOWED_CONCLUSIONS:
        raise CIEventError("unsupported conclusion")
    if not isinstance(event.ref, str):
        raise CIEventError("ref must be a string")
    if event.pr_number is not None and (
        isinstance(event.pr_number, bool) or not isinstance(event.pr_number, int) or event.pr_number <= 0
    ):
        raise CIEventError("invalid pr_number")


def _normalize_event_record(value: Mapping[str, Any]) -> dict[str, Any]:
    normalized = dict(value)
    # Read legacy v1 projections created before run_attempt/event_id were recorded.
    normalized.setdefault("run_attempt", 1)
    if "event_id" not in normalized:
        raw = f"{normalized.get('repository')}|{normalized.get('run_id')}|{normalized.get('sha')}"
        if normalized["run_attempt"] > 1:
            raw += f"|attempt:{normalized['run_attempt']}"
        normalized["event_id"] = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]
    return normalized


def _state_for_event(event: CIEvent) -> SupervisorState:
    if event.conclusion == "success":
        return SupervisorState(event.event_id, "RECEIVED", "VERIFY", "CI completed successfully")
    if event.conclusion in {"failure", "cancelled", "timed_out", "action_required"}:
        return SupervisorState(
            event.event_id, "RECEIVED", "REPAIR_OR_DIAGNOSE",
            "CI did not produce a successful result",
        )
    return SupervisorState(event.event_id, "RECEIVED", "REVIEW", f"CI conclusion={event.conclusion}")


class DurableCIInbox:
    """Append-only, crash-safe inbox keyed by a unique workflow-run attempt.

    The WAL append is the atomic idempotency boundary. Per-event JSON files are
    rebuildable projections retained for compatibility with existing readers.
    """

    WAL_NAME = ".ci-events.wal.jsonl"
    WAL_TRANSITION = "CI_EVENT_RECEIVED"

    def __init__(self, root: str):
        self.root = root
        self.wal = DurableTransitionLog(os.path.join(root, self.WAL_NAME))

    def _path(self, event_id: str) -> str:
        return os.path.join(self.root, f"{event_id}.json")

    def _write_projection(self, path: str, payload: Mapping[str, Any]) -> None:
        fd, tmp = tempfile.mkstemp(prefix=".ci-event-", dir=self.root)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, sort_keys=True, indent=2)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            if os.name != "nt":
                directory_fd = os.open(self.root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def receive(self, event: CIEvent, expected_repository: str) -> SupervisorState:
        validate_event(event, expected_repository)
        os.makedirs(self.root, exist_ok=True)
        event_record = {**asdict(event), "event_id": event.event_id}
        path = self._path(event.event_id)

        # The WAL is authoritative. If a process crashed after WAL fsync but
        # before projection replacement, replay repairs the missing/stale file.
        existing_records = [
            record for record in self.wal.replay().records
            if record.get("transition") == self.WAL_TRANSITION
            and isinstance(record.get("payload"), Mapping)
            and isinstance(record["payload"].get("event"), Mapping)
            and record["payload"]["event"].get("event_id") == event.event_id
        ]
        if len(existing_records) > 1:
            raise CIEventError("duplicate event identity in durable CI inbox WAL")
        if existing_records:
            committed = existing_records[0].get("payload")
            if _normalize_event_record(committed["event"]) != event_record:
                raise CIEventError("event identity collision in durable CI inbox WAL")
            state = committed.get("state")
            expected_state = asdict(_state_for_event(event))
            if not isinstance(state, Mapping) or dict(state) != expected_state:
                raise CIEventError("durable CI inbox state does not match its event")
            self._write_projection(path, committed)
            return SupervisorState(**expected_state)

        # Migrate a valid pre-WAL projection into the WAL. A malformed legacy
        # projection is not silently overwritten because its history is unknown.
        legacy_payload = None
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    legacy_payload = json.load(fh)
            except (OSError, json.JSONDecodeError) as exc:
                raise CIEventError("legacy inbox projection is corrupt and no WAL record can recover it") from exc
            if not isinstance(legacy_payload, Mapping) or not isinstance(legacy_payload.get("event"), Mapping):
                raise CIEventError("legacy inbox projection is malformed")
            if _normalize_event_record(legacy_payload["event"]) != event_record:
                raise CIEventError("event identity collision: persisted event differs from received event")
            expected_state = asdict(_state_for_event(event))
            if not isinstance(legacy_payload.get("state"), Mapping) or dict(legacy_payload["state"]) != expected_state:
                raise CIEventError("legacy inbox state does not match its event")
            payload: Mapping[str, Any] = {"event": event_record, "state": expected_state}
        else:
            payload = {"event": event_record, "state": asdict(_state_for_event(event))}
        record, _ = self.wal.append_once(
            transition=self.WAL_TRANSITION,
            payload=payload,
            unique_path=("event", "event_id"),
            unique_value=event.event_id,
        )
        committed = record.get("payload")
        if not isinstance(committed, Mapping) or not isinstance(committed.get("event"), Mapping):
            raise CIEventError("durable CI inbox WAL payload is malformed")
        if _normalize_event_record(committed["event"]) != event_record:
            raise CIEventError("event identity collision in durable CI inbox WAL")
        committed_state = committed.get("state")
        expected_state = asdict(_state_for_event(event))
        if not isinstance(committed_state, Mapping) or dict(committed_state) != expected_state:
            raise CIEventError("durable CI inbox state does not match its event")
        result = SupervisorState(**expected_state)

        # A crash after WAL fsync but before projection replacement is repaired
        # on redelivery: append_once returns the committed event and projection
        # is recreated from that durable record.
        self._write_projection(path, committed)
        return result


def _event_integer(value: Any, field: str) -> int:
    if isinstance(value, bool):
        raise CIEventError(f"invalid event field: {field} must not be boolean")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    raise CIEventError(f"invalid event field: {field} must be an integer")


def event_from_mapping(payload: Mapping[str, Any]) -> CIEvent:
    if not isinstance(payload, Mapping):
        raise CIEventError("event payload must be a mapping")
    required = ("repository", "workflow", "run_id", "sha", "conclusion")
    missing = [key for key in required if key not in payload]
    if missing:
        raise CIEventError(f"missing event fields: {','.join(missing)}")
    try:
        return CIEvent(
            repository=str(payload["repository"]),
            workflow=str(payload["workflow"]),
            run_id=_event_integer(payload["run_id"], "run_id"),
            sha=str(payload["sha"]),
            conclusion=str(payload["conclusion"]),
            ref=str(payload.get("ref", "")),
            pr_number=(_event_integer(payload["pr_number"], "pr_number")
                       if payload.get("pr_number") is not None else None),
            run_attempt=_event_integer(payload.get("run_attempt", 1), "run_attempt"),
        )
    except (TypeError, ValueError) as exc:
        if isinstance(exc, CIEventError):
            raise
        raise CIEventError(f"invalid event field: {exc}") from exc


__all__ = ["CIEvent", "CIEventError", "DurableCIInbox", "SupervisorState",
           "event_from_mapping", "validate_event"]
