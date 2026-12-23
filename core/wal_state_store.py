"""WAL-backed durable namespace store shared by AIOS state and memory.

The WAL is the recovery source. A WAL record is a persisted mutation, never
an execution receipt and never proof that an external effect occurred.
"""
from __future__ import annotations

import json
import os
import stat
import tempfile
import threading
from copy import deepcopy
from pathlib import Path
from typing import Any, Mapping

from .durable_wal import DurableTransitionLog, DurableWalIntegrityError, DurableWalUnsafeFile, open_checked_dir


def _fsync_parent_dir(path: Path) -> None:
    """Persist atomic snapshot replacement on POSIX filesystems."""
    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(str(path.parent), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class StateVersionConflict(RuntimeError):
    """A compare-and-swap state write lost against a concurrent writer."""


class StateWriteRequiresCAS(RuntimeError):
    """An unconditional write of governed state was refused; use load_versioned/save_if."""


# B2 execution identity fields: their presence marks governed execution state.
GOVERNED_IDENTITY_FIELDS = ("execution_id", "identity_version")


class WalStateStore:
    """Shared durable WAL boundary with isolated logical namespaces."""

    WAL_TRANSITION = "STATE_COMMITTED"
    NAMESPACE_TRANSITION = "NAMESPACE_COMMITTED"

    def __init__(self, snapshot_path: str, wal_path: str | None = None) -> None:
        self.snapshot_path = Path(snapshot_path)
        self.wal_path = Path(wal_path) if wal_path else self.snapshot_path.with_suffix(
            self.snapshot_path.suffix + ".wal.jsonl"
        )
        # D8b-D: a new state directory is owner-only (existing ones are left
        # as they are). The snapshot is a projection of the WAL, never an
        # authority: load() and load_versioned() rebuild state from the WAL and
        # refuse a snapshot that has no WAL record behind it.
        self.snapshot_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.wal = DurableTransitionLog(str(self.wal_path))

    @property
    def _memory_snapshot_path(self) -> Path:
        return self.snapshot_path.with_name(self.snapshot_path.stem + ".memory.json")

    @staticmethod
    def _validate_state(value: Any) -> dict[str, Any]:
        if not isinstance(value, Mapping):
            raise ValueError("durable state must be a mapping")
        return deepcopy(dict(value))

    @staticmethod
    def _validate_namespace(namespace: str) -> str:
        if not isinstance(namespace, str) or not namespace.strip():
            raise ValueError("namespace must be a non-empty string")
        if namespace not in {"state", "memory"}:
            raise ValueError("unauthorized durable namespace")
        return namespace

    # --- WS-A (H-02): state version CAS ------------------------------------
    #
    # The state version is the number of committed ``state`` namespace records
    # in the WAL. It is derived from the fsynced journal, never stored as a
    # caller-writable field, and it is recomputed inside the WAL process lock.
    # Every state write consumes exactly one version, so versions never repeat.

    @classmethod
    def _state_version(cls, replay) -> int:
        version = 0
        for record in replay.records:
            payload = record.get("payload")
            if not isinstance(payload, Mapping) or payload.get("namespace") != "state":
                continue
            if record.get("transition") in (cls.WAL_TRANSITION, cls.NAMESPACE_TRANSITION):
                version += 1
        return version

    @staticmethod
    def _guard_terminal(candidate: Mapping[str, Any]) -> None:
        """Accident guard (D8 settled 19/12): a PASS without its immutable
        terminal evidence projection is never persisted through this store.

        This is NOT writer-side integrity (D8b): code running as the store UID
        can still write the WAL file directly. Reader-side verification of a
        governed PASS against L6 is enforced by ``core.orchestrator``.
        """
        if candidate.get("status") != "PASS":
            return
        evidence = candidate.get("terminal_evidence")
        if (not isinstance(evidence, Mapping) or evidence.get("status") != "PASS"
                or not isinstance(evidence.get("verification"), Mapping) or not evidence["verification"]
                or set(evidence["verification"]) == {"reason"}):
            raise ValueError("PASS cannot be persisted without immutable non-synthesized terminal evidence")

    def load_versioned(self) -> tuple[Mapping[str, Any] | None, int]:
        """Return (state, version) from one replay under the WAL process lock."""
        replay = self.wal.replay()
        version = self._state_version(replay)
        latest = None
        for record in replay.records:
            payload = record.get("payload")
            if not isinstance(payload, Mapping):
                raise ValueError("durable WAL payload is invalid")
            if payload.get("namespace") != "state":
                continue
            if record.get("transition") == self.WAL_TRANSITION:
                latest = payload.get("state")
            elif record.get("transition") == self.NAMESPACE_TRANSITION:
                latest = payload.get("value")
        if latest is not None:
            return self._validate_state(latest), version
        if self.snapshot_path.exists():
            raise DurableWalIntegrityError(
                "snapshot exists but the WAL has no state record; refusing unauthenticated snapshot"
            )
        return None, version

    def save_if(self, state: Mapping[str, Any], expected_version: int) -> int:
        """Persist ``state`` only if the committed state version is still
        ``expected_version``; returns the new version. Raises
        ``StateVersionConflict`` (no write) otherwise."""
        if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version < 0:
            raise ValueError("expected_version must be a non-negative integer")
        candidate = self._validate_state(state)
        self._guard_terminal(candidate)

        def _cas(replay) -> None:
            actual = self._state_version(replay)
            if actual != expected_version:
                raise StateVersionConflict(
                    f"durable state version conflict: expected {expected_version}, found {actual}")

        self.wal.append_if(
            transition=self.WAL_TRANSITION,
            payload={"namespace": "state", "state": candidate},
            check=_cas,
        )
        self._write_snapshot(candidate)
        return expected_version + 1

    # --- R-A1: governed boundary for unconditional writes ---------------------
    #
    # Governed execution state (B2 identity present) is written only through
    # ``save_if`` (CAS). ``save`` and ``commit_namespace("state")`` remain for
    # ungoverned callers (run_durable_loop without governance, PCB runners) and
    # are refused when either the new state or the currently committed state is
    # governed. The committed-state check runs inside the WAL process lock, so a
    # governed state cannot be overwritten (or have its identity dropped) by an
    # unconditional write racing a governed writer.

    @staticmethod
    def _is_governed(state: Any) -> bool:
        return isinstance(state, Mapping) and any(field in state for field in GOVERNED_IDENTITY_FIELDS)

    @classmethod
    def _latest_state(cls, replay) -> Any:
        latest = None
        for record in replay.records:
            payload = record.get("payload")
            if not isinstance(payload, Mapping) or payload.get("namespace") != "state":
                continue
            if record.get("transition") == cls.WAL_TRANSITION:
                latest = payload.get("state")
            elif record.get("transition") == cls.NAMESPACE_TRANSITION:
                latest = payload.get("value")
        return latest

    def _append_ungoverned_state(self, transition: str, payload: Mapping[str, Any], candidate: Any, label: str) -> None:
        if self._is_governed(candidate):
            raise StateWriteRequiresCAS(
                f"{label} cannot persist governed execution state; use load_versioned() and save_if()")

        def _not_governed(replay) -> None:
            if self._is_governed(self._latest_state(replay)):
                raise StateWriteRequiresCAS(
                    f"{label} cannot overwrite committed governed execution state; use load_versioned() and save_if()")

        self.wal.append_if(transition=transition, payload=payload, check=_not_governed)

    def prepare_save_if(self, state: Mapping[str, Any], expected_version: int) -> dict:
        """D8b v4.2 (P0-B): the exact WAL record ``save_if`` would append, so the
        anchor can bind its head before the write. Nothing is written."""
        if not isinstance(expected_version, int) or isinstance(expected_version, bool) or expected_version < 0:
            raise ValueError("expected_version must be a non-negative integer")
        candidate = self._validate_state(state)
        self._guard_terminal(candidate)
        return self.wal.prepare_append(transition=self.WAL_TRANSITION,
                                       payload={"namespace": "state", "state": candidate})

    def commit_prepared(self, record: Mapping[str, Any], expected_version: int) -> int:
        """Append exactly the prepared ``record`` under the same CAS as ``save_if``.
        Idempotent when the WAL already ends with that record (recovery)."""
        payload = record.get("payload") if isinstance(record, Mapping) else None
        if (not isinstance(payload, Mapping) or set(payload) != {"namespace", "state"}
                or payload["namespace"] != "state" or record.get("transition") != self.WAL_TRANSITION):
            raise ValueError("prepared record is not a governed state record")
        candidate = self._validate_state(payload["state"])
        self._guard_terminal(candidate)

        def _cas(replay) -> None:
            actual = self._state_version(replay)
            if actual != expected_version:
                raise StateVersionConflict(
                    f"durable state version conflict: expected {expected_version}, found {actual}")

        self.wal.append_prepared(record, _cas)
        self._write_snapshot(candidate)
        return expected_version + 1

    def save(self, state: Mapping[str, Any]) -> None:
        """Unconditional write for ungoverned state only (see R-A1 above)."""
        candidate = self._validate_state(state)
        self._guard_terminal(candidate)
        self._append_ungoverned_state(self.WAL_TRANSITION, {"namespace": "state", "state": candidate},
                                      candidate, "unconditional state save")
        self._write_snapshot(candidate)

    def commit_namespace(self, namespace: str, value: Any) -> None:
        namespace = self._validate_namespace(namespace)
        candidate = deepcopy(value)
        payload = {"namespace": namespace, "value": candidate}
        if namespace == "state":
            if not isinstance(candidate, Mapping):
                raise ValueError("state namespace must be a mapping")
            self._guard_terminal(candidate)
            self._append_ungoverned_state(self.NAMESPACE_TRANSITION, payload, candidate,
                                          "unconditional commit_namespace('state')")
        else:
            def _not_governed(replay) -> None:
                if self._is_governed(self._latest_state(replay)):
                    raise StateWriteRequiresCAS(
                        f"commit_namespace({namespace!r}) is refused on a governed execution WAL")
            self.wal.append_if(transition=self.NAMESPACE_TRANSITION, payload=payload, check=_not_governed)
        self._write_namespace_snapshot(namespace, candidate)

    def append_namespace(self, namespace: str, item: Any) -> None:
        """Append one namespace item as its own fsynced WAL record.

        Unlike read/modify/commit, this operation does not lose concurrent
        appends: the WAL's process lock serializes each append and replay folds
        the append records into the latest namespace projection.
        """
        namespace = self._validate_namespace(namespace)
        if namespace == "state":
            raise ValueError("append is not authorized for state namespace")
        def _not_governed(replay) -> None:
            if self._is_governed(self._latest_state(replay)):
                raise StateWriteRequiresCAS(
                    f"append_namespace({namespace!r}) is refused on a governed execution WAL")

        self.wal.append_if(
            transition="NAMESPACE_APPENDED",
            payload={"namespace": namespace, "item": deepcopy(item)},
            check=_not_governed,
        )
        latest = self._latest(namespace)
        if latest is None:
            latest = []
        if not isinstance(latest, list):
            raise ValueError("append namespace projection must be a list")
        self._write_namespace_snapshot(namespace, latest)

    def append_namespace_once(
        self, namespace: str, item: Any, *, item_key: str, key_value: str
    ) -> tuple[Any, bool]:
        """Atomically append one item under a unique namespace key.

        Returns (committed_item, appended); an existing key is returned
        without writing a second WAL record.
        """
        namespace = self._validate_namespace(namespace)
        if namespace == "state":
            raise ValueError("append is not authorized for state namespace")
        if not isinstance(item, Mapping):
            raise ValueError("idempotent namespace item must be a mapping")
        if not isinstance(item_key, str) or not item_key.strip():
            raise ValueError("item_key must be a non-empty string")
        if not isinstance(key_value, str) or not key_value.strip():
            raise ValueError("key_value must be a non-empty string")
        if item.get(item_key) != key_value:
            raise ValueError("item does not contain the requested idempotency key")
        record, appended = self.wal.append_once(
            transition="NAMESPACE_APPENDED",
            payload={"namespace": namespace, "item": deepcopy(dict(item))},
            unique_path=("item", item_key),
            unique_value=key_value,
            scope_path=("namespace",),
            scope_value=namespace,
        )
        committed_payload = record.get("payload")
        if not isinstance(committed_payload, Mapping):
            raise ValueError("durable WAL payload is invalid")
        committed_item = committed_payload.get("item")
        if not isinstance(committed_item, Mapping):
            raise ValueError("durable WAL item is invalid")
        if appended:
            latest = self._latest(namespace)
            if latest is None:
                latest = []
            if not isinstance(latest, list):
                raise ValueError("append namespace projection must be a list")
            self._write_namespace_snapshot(namespace, latest)
        return deepcopy(dict(committed_item)), appended

    def _write_json_atomic(self, path: Path, value: Any) -> None:
        """D8b r3: descriptor-relative atomic replace. The parent directory is
        opened and validated once (owner, no group/other write without the
        sticky bit); the temp file is created O_EXCL|O_NOFOLLOW 0600 relative
        to it and renamed over the target relative to it, so swapping the
        directory path cannot redirect the write. The target must be absent or
        a regular file we own; a symlink is replaced, never followed."""
        data = (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                           allow_nan=False) + "\n").encode("utf-8")
        dir_fd = open_checked_dir(str(path.parent))
        name = path.name
        tmp = f".{name}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            try:
                existing = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                existing = None
            if existing is not None and not stat.S_ISREG(existing.st_mode):
                raise DurableWalUnsafeFile(f"snapshot path is not a regular file: {path}")
            if existing is not None and existing.st_uid != os.geteuid():
                raise DurableWalUnsafeFile(f"snapshot file is owned by another user: {path}")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=dir_fd)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
                raise
            os.fsync(dir_fd)  # the directory we actually renamed in
            _fsync_parent_dir(path)
        finally:
            os.close(dir_fd)

    def _write_snapshot(self, state: Mapping[str, Any]) -> None:
        self._write_json_atomic(self.snapshot_path, state)

    def _write_namespace_snapshot(self, namespace: str, value: Any) -> None:
        if namespace == "state":
            self._write_snapshot(value)
        elif namespace == "memory":
            self._write_json_atomic(self._memory_snapshot_path, value)

    def _latest(self, namespace: str):
        replay = self.wal.replay()
        latest = None
        for record in replay.records:
            payload = record.get("payload")
            if not isinstance(payload, Mapping):
                raise ValueError("durable WAL payload is invalid")
            if payload.get("namespace") != namespace:
                continue
            if record.get("transition") == self.WAL_TRANSITION and namespace == "state":
                latest = payload.get("state")
            elif record.get("transition") == self.NAMESPACE_TRANSITION:
                latest = payload.get("value")
            elif record.get("transition") == "NAMESPACE_APPENDED":
                if latest is None:
                    latest = []
                if not isinstance(latest, list):
                    raise ValueError("appended namespace WAL state is not a list")
                latest = [*latest, deepcopy(payload.get("item"))]
        return latest

    def load(self) -> Mapping[str, Any] | None:
        latest = self._latest("state")
        if latest is not None:
            return self._validate_state(latest)
        if not self.snapshot_path.exists():
            return None
        # Every snapshot is written only after its WAL record is fsynced, so a
        # snapshot without any WAL record was not produced by this store (or
        # the WAL was lost).  It is unauthenticated: fail closed (F-15).
        raise DurableWalIntegrityError(
            "snapshot exists but the WAL has no state record; refusing unauthenticated snapshot"
        )

    def load_namespace(self, namespace: str, default: Any = None) -> Any:
        namespace = self._validate_namespace(namespace)
        latest = self._latest(namespace)
        if latest is not None:
            return deepcopy(latest)
        snapshot = self._memory_snapshot_path if namespace == "memory" else self.snapshot_path
        if snapshot.exists():
            raise DurableWalIntegrityError(
                f"{namespace} snapshot exists but the WAL has no {namespace} record; "
                "refusing unauthenticated snapshot"
            )
        return deepcopy(default)


__all__ = ["GOVERNED_IDENTITY_FIELDS", "StateVersionConflict", "StateWriteRequiresCAS", "WalStateStore"]
