"""Crash-safe append-only transition WAL for AIOS.

Adapted from the verified OmniGet WAL pattern. This module provides durable
transition logging and replay only; a WAL record is never an execution receipt.

D8b-B record format (version 2): every record carries ``wal_id`` (the log's
identity, fixed by its first v2 record), ``generation``, ``prev`` (the checksum
of the previous record, or 64 zeros) and a checksum computed over a
domain-separated encoding. Replay refuses sequence gaps, a broken ``prev``
chain, records spliced from another log, an unknown generation, a checksum
computed without the domain tag, and a v1 record after the v2 chain started.
Version-1 records are accepted only as a legacy prefix.

What this is NOT: the checksum is unkeyed, so it gives integrity against
accidental or partial corruption, not authenticity. Anyone who can write the
file can recompute a whole valid chain, and can truncate or roll back the tail.
Writer authentication is BLOCKED: there is no deployment signer that the
runtime cannot ask to sign arbitrary records, and a key held in this process
would be readable by every same-UID writer, so no key is used here. The
advisory ``flock`` serialises cooperating writers only; it is not a security
boundary. Rollback detection needs an external monotonic anchor (D8b-C).
"""

from __future__ import annotations

import hashlib
import json
from copy import deepcopy
import os
import re
import secrets
import stat
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Callable, Mapping


def _fsync_parent_dir(path: str) -> None:
    """Persist directory-entry changes on POSIX after durable file writes.

    Windows does not expose a portable directory-fsync equivalent through
    Python's standard library; file contents are still flushed there.
    """
    if os.name == "nt":
        return
    directory = os.path.dirname(os.path.abspath(path)) or "."
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(directory, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


# D8b-D: WAL and lock files are created owner-only, and new WAL directories
# owner-only. This is hardening against other local users and accidental
# disclosure; it is not a security boundary against a same-UID writer.
WAL_FILE_MODE = 0o600
WAL_DIR_MODE = 0o700


_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


def _make_private_dir(directory: str) -> None:
    # ``mode`` applies only to directories created now; existing ones keep theirs.
    os.makedirs(directory, mode=WAL_DIR_MODE, exist_ok=True)
    os.close(open_checked_dir(directory))


def _check_dir_info(info: os.stat_result, directory: str) -> None:
    if not stat.S_ISDIR(info.st_mode):
        raise DurableWalUnsafeFile(f"WAL parent is not a directory: {directory}")
    if info.st_uid not in (os.geteuid(), 0):
        raise DurableWalUnsafeFile(f"WAL directory is owned by another user: {directory}")
    # D8b r3: group- or world-writable directories let another principal
    # rename or replace our files; only the sticky bit (which restricts
    # rename/unlink to the file owner) makes them acceptable.
    if info.st_mode & (stat.S_IWOTH | stat.S_IWGRP) and not info.st_mode & stat.S_ISVTX:
        raise DurableWalUnsafeFile(f"WAL directory is writable by group or others: {directory}")


def open_checked_dir(directory: str) -> int:
    """Open a directory and validate the descriptor itself (owner, mode).
    Later file operations are relative to this descriptor, so a swap of the
    directory path after the check cannot redirect them."""
    if os.name == "nt":
        raise DurableWalUnsafeFile("descriptor-relative WAL access is not supported on Windows")
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | _CLOEXEC)
    try:
        _check_dir_info(os.fstat(fd), directory)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _check_directory(directory: str) -> None:
    os.close(open_checked_dir(directory))


def _check_opened(fd: int, path: str) -> os.stat_result:
    """fstat the descriptor actually opened: regular file owned by us."""
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise DurableWalUnsafeFile(f"WAL path is not a regular file: {path}")
    if os.name != "nt" and info.st_uid != os.geteuid():
        raise DurableWalUnsafeFile(f"WAL file is owned by another user: {path}")
    return info


def _open_checked(path: str, flags: int, *, create: bool = False) -> int:
    """Open ``path`` relative to its validated parent directory descriptor,
    without following a final symlink, then validate the opened file's type
    and owner. On create the file is 0600; an owned file keeps owner bits only."""
    # O_NONBLOCK: opening a planted FIFO must fail the type check, not hang.
    flags |= _NOFOLLOW | _CLOEXEC | getattr(os, "O_NONBLOCK", 0)
    parent_fd = open_checked_dir(os.path.dirname(os.path.abspath(path)) or ".")
    name = os.path.basename(path)
    try:
        try:
            fd = os.open(name, flags | (os.O_CREAT if create else 0), WAL_FILE_MODE, dir_fd=parent_fd)
        except OSError as exc:
            try:
                is_link = stat.S_ISLNK(os.stat(name, dir_fd=parent_fd, follow_symlinks=False).st_mode)
            except OSError:
                is_link = False
            if is_link:
                raise DurableWalUnsafeFile(f"WAL path is a symlink: {path}") from exc
            raise
    finally:
        os.close(parent_fd)
    try:
        info = _check_opened(fd, path)
        if stat.S_IMODE(info.st_mode) & 0o077:
            os.fchmod(fd, stat.S_IMODE(info.st_mode) & 0o700)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_private(path: str, flags: int) -> int:
    return _open_checked(path, flags, create=True)


class _ProcessFileLock:
    """Cross-process lock for one WAL file.

    Advisory only: it serialises cooperating writers and is not a security
    boundary. A replaced lock file (unlinked and recreated by someone else)
    is detected after acquisition and before each WAL write (``verify``)."""

    _RETRIES = 8

    def __init__(self, path: str):
        self.path = path + ".lock"
        self.fh = None
        self._identity = None

    def __enter__(self):
        _make_private_dir(os.path.dirname(self.path))
        for _ in range(self._RETRIES):
            self.fh = os.fdopen(_open_private(self.path, os.O_RDWR | os.O_APPEND), "a+b")
            try:
                self._acquire()
            except BaseException:
                self.fh.close()  # D8b r3: no descriptor leak when acquisition fails
                self.fh = None
                raise
            try:
                info = os.fstat(self.fh.fileno())
                self._identity = (info.st_dev, info.st_ino)
                ours = self._still_ours()
            except BaseException:
                self._release()
                raise
            if ours:
                return self
            self._release()  # lock file was replaced while we waited: retry on the new one
        raise DurableWalUnsafeFile(f"WAL lock file keeps being replaced: {self.path}")

    def _still_ours(self) -> bool:
        try:
            info = os.stat(self.path, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return stat.S_ISREG(info.st_mode) and (info.st_dev, info.st_ino) == self._identity

    def verify(self) -> None:
        if not self._still_ours():
            raise DurableWalUnsafeFile(f"WAL lock file was replaced while held: {self.path}")

    def _acquire(self):
        if os.name == "nt":
            import msvcrt
            self.fh.seek(0)
            while True:
                try:
                    msvcrt.locking(self.fh.fileno(), msvcrt.LK_LOCK, 1)
                    break
                except OSError:
                    continue
        else:
            import fcntl
            fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX)

    def _release(self):
        try:
            if os.name == "nt":
                import msvcrt
                self.fh.seek(0)
                msvcrt.locking(self.fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
        finally:
            self.fh.close()

    def __exit__(self, exc_type, exc, tb):
        self._release()
        return False


class DurableWalError(RuntimeError):
    """Base error for durable WAL failures."""


class DurableWalIntegrityError(DurableWalError):
    """Raised when committed WAL data fails integrity validation."""


class DurableWalUnsafeFile(DurableWalError):
    """A WAL, lock or directory path is a symlink, not a regular file, owned by
    another user, or was replaced. Hardening only: a same-UID writer passes."""


WAL_DOMAIN = b"AIOS-DURABLE-WAL\x00v2\x00"
WAL_GENESIS = "0" * 64
WAL_GENERATION = 1
_WAL_ID = re.compile(r"[0-9a-f]{32}")
_V2_FIELDS = frozenset({"version", "sequence", "transition", "payload",
                        "wal_id", "generation", "prev", "checksum"})


class _StrictJsonError(ValueError):
    """A syntactically complete record uses a forbidden encoding."""


def _no_duplicate_keys(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise _StrictJsonError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _no_constant(name):
    raise _StrictJsonError(f"non-finite number {name}")


def _strict_loads(raw: bytes):
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys, parse_constant=_no_constant)


@dataclass(frozen=True)
class WalReplay:
    records: tuple[Mapping[str, Any], ...]
    dropped_tail_records: int
    wal_id: str | None = None
    head: str = WAL_GENESIS
    generation: int | None = None  # read from the v2 records, never synthesized


class DurableTransitionLog:
    """Append-only, fsynced JSONL journal with deterministic replay."""

    VERSION = 2
    LEGACY_VERSION = 1

    def __init__(self, path: str, *, expected_wal_id: str | None = None):
        if expected_wal_id is not None and (
                not isinstance(expected_wal_id, str) or not _WAL_ID.fullmatch(expected_wal_id)):
            raise ValueError("expected_wal_id must be 32 lowercase hex characters")
        self.path = os.path.abspath(path)
        self.expected_wal_id = expected_wal_id
        self._lock = threading.RLock()
        self._plock = None

    @staticmethod
    def _canonical(record: Mapping[str, Any]) -> bytes:
        return (
            json.dumps(
                dict(record),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            )
            + "\n"
        ).encode("utf-8")

    @classmethod
    def _checksum(cls, record: Mapping[str, Any]) -> str:
        """Legacy (v1) checksum: unkeyed SHA-256 of the canonical body."""
        return hashlib.sha256(cls._canonical(record)).hexdigest()

    @classmethod
    def _checksum_v2(cls, record: Mapping[str, Any]) -> str:
        return hashlib.sha256(WAL_DOMAIN + cls._canonical(record)).hexdigest()

    @contextmanager
    def _locked(self):
        with self._lock, _ProcessFileLock(self.path) as plock:
            self._plock = plock
            try:
                yield plock
            finally:
                self._plock = None

    def _build_record(self, replay: WalReplay, transition: str,
                      payload: Mapping[str, Any]) -> dict:
        """The next chained record for ``replay`` (not written)."""
        wal_id = replay.wal_id or self.expected_wal_id or secrets.token_hex(16)
        body = {
            "version": self.VERSION,
            "sequence": len(replay.records) + 1,
            "transition": transition,
            "payload": dict(payload),
            "wal_id": wal_id,
            "generation": WAL_GENERATION,
            "prev": replay.head,
        }
        return {**body, "checksum": self._checksum_v2(body)}

    @classmethod
    def record_checksum(cls, record: Mapping[str, Any]) -> str:
        """v2 checksum of a record body (all fields except ``checksum``)."""
        return cls._checksum_v2({k: v for k, v in record.items() if k != "checksum"})

    def prepare_append(self, *, transition: str, payload: Mapping[str, Any]) -> dict:
        """D8b v4.2 (P0-B): the exact next record, so its head can be anchored
        before the append. Nothing is written; ``append_prepared`` writes it."""
        if not isinstance(transition, str) or not transition.strip():
            raise ValueError("transition must be a non-empty string")
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        _make_private_dir(os.path.dirname(self.path))
        with self._locked():
            return dict(self._build_record(self._replay_unlocked(), transition, deepcopy(dict(payload))))

    def append_prepared(self, record: Mapping[str, Any], check: Callable[[WalReplay], None]) -> Mapping[str, Any]:
        """Append exactly ``record`` (from ``prepare_append``) if it still is the
        successor of the current head and ``check(replay)`` passes. Idempotent:
        if the log already ends with this exact record, nothing is written."""
        record = dict(record)
        if set(record) != _V2_FIELDS or record.get("checksum") != self.record_checksum(record):
            raise DurableWalIntegrityError("prepared WAL record is malformed or its checksum is wrong")
        # F-02 (v4.2): exact supported version and generation, typed strictly.
        if type(record["version"]) is not int or record["version"] != 2 \
                or type(record["generation"]) is not int or record["generation"] != WAL_GENERATION \
                or type(record["sequence"]) is not int or record["sequence"] < 1:
            raise DurableWalIntegrityError("prepared WAL record version, generation or sequence is unsupported")
        _make_private_dir(os.path.dirname(self.path))
        with self._locked():
            replay = self._replay_unlocked()
            if replay.dropped_tail_records:
                self._truncate_incomplete_tail()
                replay = self._replay_unlocked()
            if replay.records and dict(replay.records[-1]) == record:
                return dict(record)  # already appended (recovery retry)
            self._ensure_terminated_tail()
            check(replay)
            expected = self._build_record(replay, record["transition"], record["payload"])
            if (record["sequence"] != expected["sequence"] or record["prev"] != expected["prev"]
                    or record["generation"] != expected["generation"]
                    or (replay.wal_id is not None and record["wal_id"] != replay.wal_id)):
                raise DurableWalIntegrityError("prepared WAL record is not the successor of the current head")
            self._write_bytes(record)
            return dict(record)

    def _write_record(self, replay: WalReplay, transition: str,
                      payload: Mapping[str, Any]) -> dict:
        """Build and fsync the next chained record. Caller holds both locks."""
        record = self._build_record(replay, transition, payload)
        self._write_bytes(record)
        return record

    def _write_bytes(self, record: Mapping[str, Any]) -> None:
        if self._plock is not None:
            self._plock.verify()
        with os.fdopen(_open_private(self.path, os.O_WRONLY | os.O_APPEND), "ab") as fh:
            fh.write(self._canonical(record))
            fh.flush()
            os.fsync(fh.fileno())
        _fsync_parent_dir(self.path)

    def append(
        self, *, transition: str, payload: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        if not isinstance(transition, str) or not transition.strip():
            raise ValueError("transition must be a non-empty string")
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")

        _make_private_dir(os.path.dirname(self.path))
        with self._locked():
            replay = self._replay_unlocked()
            if replay.dropped_tail_records:
                self._truncate_incomplete_tail()
                replay = self._replay_unlocked()
            self._ensure_terminated_tail()

            record = self._write_record(replay, transition, payload)
            return dict(record)

    def append_once(
        self, *, transition: str, payload: Mapping[str, Any],
        unique_path: tuple[str, ...], unique_value: Any,
        scope_path: tuple[str, ...] = (), scope_value: Any = None,
    ) -> tuple[Mapping[str, Any], bool]:
        """Atomically append only if no committed record has the same key.

        The key is resolved inside the WAL process lock, so concurrent writers
        cannot both commit the same idempotency key.
        """
        if not isinstance(transition, str) or not transition.strip():
            raise ValueError("transition must be a non-empty string")
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        if not unique_path or not all(isinstance(part, str) and part for part in unique_path):
            raise ValueError("unique_path must contain non-empty strings")
        if not all(isinstance(part, str) and part for part in scope_path):
            raise ValueError("scope_path must contain strings")

        def resolve(value, path):
            current = value
            for part in path:
                if not isinstance(current, Mapping) or part not in current:
                    return None
                current = current[part]
            return current

        _make_private_dir(os.path.dirname(self.path))
        with self._locked():
            replay = self._replay_unlocked()
            if replay.dropped_tail_records:
                self._truncate_incomplete_tail()
                replay = self._replay_unlocked()
            self._ensure_terminated_tail()
            for existing in replay.records:
                if existing.get("transition") != transition:
                    continue
                existing_payload = existing.get("payload")
                if scope_path and resolve(existing_payload, scope_path) != scope_value:
                    continue
                if resolve(existing_payload, unique_path) == unique_value:
                    return dict(existing), False
            record = self._write_record(replay, transition, payload)
            return dict(record), True

    def append_if(
        self, *, transition: str, payload: Mapping[str, Any],
        check: Callable[[WalReplay], None],
    ) -> Mapping[str, Any]:
        """Append only if ``check(replay)`` returns without raising.

        WS-A (H-02): ``check`` runs inside the same process lock as the append,
        so a compare-and-swap decided by ``check`` cannot be overtaken by a
        concurrent writer between the comparison and the fsynced append.
        """
        if not isinstance(transition, str) or not transition.strip():
            raise ValueError("transition must be a non-empty string")
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        if not callable(check):
            raise ValueError("check must be callable")
        _make_private_dir(os.path.dirname(self.path))
        with self._locked():
            replay = self._replay_unlocked()
            if replay.dropped_tail_records:
                self._truncate_incomplete_tail()
                replay = self._replay_unlocked()
            self._ensure_terminated_tail()
            check(replay)
            record = self._write_record(replay, transition, payload)
            return dict(record)

    def replay(self) -> WalReplay:
        """Replay only while holding the cross-process WAL lock."""
        with self._locked():
            return self._replay_unlocked()

    def _ensure_terminated_tail(self) -> None:
        """Terminate a complete final JSON record before a subsequent append.

        A process can stop after the complete record bytes (including checksum)
        reach the file but before the final newline is written. Replay can
        validate that record, but appending directly would concatenate the next
        record onto the same JSONL line. Under the caller's WAL lock, repair only
        the missing delimiter; never discard a checksum-valid record.
        """
        try:
            with os.fdopen(_open_checked(self.path, os.O_RDONLY), "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                if size == 0:
                    return
                fh.seek(-1, os.SEEK_END)
                terminated = fh.read(1) == b"\n"
        except FileNotFoundError:
            return
        if not terminated:
            with os.fdopen(_open_private(self.path, os.O_WRONLY | os.O_APPEND), "ab") as fh:
                fh.write(b"\n")
                fh.flush()
                os.fsync(fh.fileno())

    def _truncate_incomplete_tail(self) -> None:
        # Preserve the committed prefix in place. Rewriting the whole WAL with
        # mode "wb" would destroy every committed record if the process died
        # between truncation and rewriting the prefix.
        with os.fdopen(_open_checked(self.path, os.O_RDONLY), "rb") as fh:
            lines = fh.readlines()
        if not lines:
            return
        valid_length = sum(len(line) for line in lines[:-1])
        fd = _open_checked(self.path, os.O_WRONLY)
        try:
            os.ftruncate(fd, valid_length)
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_parent_dir(self.path)

    def _replay_unlocked(self) -> WalReplay:
        if not os.path.lexists(self.path):
            return WalReplay((), 0)

        records = []
        dropped = 0
        head = WAL_GENESIS
        wal_id = None
        generation = None
        with os.fdopen(_open_checked(self.path, os.O_RDONLY), "rb") as fh:
            lines = fh.readlines()

        for index, raw in enumerate(lines):
            if not raw.strip():
                if index == len(lines) - 1 and not raw.endswith(b"\n"):
                    dropped += 1
                    break
                raise DurableWalIntegrityError(
                    f"blank committed WAL record at line {index + 1}"
                )

            try:
                record = _strict_loads(raw)
            except _StrictJsonError as exc:
                raise DurableWalIntegrityError(f"WAL record encoding refused at line {index + 1}: {exc}")
            except (UnicodeDecodeError, json.JSONDecodeError):
                if index == len(lines) - 1 and not raw.endswith(b"\n"):
                    dropped += 1
                    break
                raise DurableWalIntegrityError(
                    f"invalid committed WAL record at line {index + 1}"
                )

            if not isinstance(record, dict):
                raise DurableWalIntegrityError(
                    f"WAL record {index + 1} is not an object"
                )

            checksum = record.get("checksum")
            body = {k: v for k, v in record.items() if k != "checksum"}
            line = index + 1
            version = body.get("version")
            if version == self.VERSION and type(version) is int:
                if set(record) != _V2_FIELDS:
                    raise DurableWalIntegrityError(f"WAL v2 record fields invalid at line {line}")
                if checksum != self._checksum_v2(body):
                    raise DurableWalIntegrityError(f"WAL checksum mismatch at line {line}")
                if body["prev"] != head:
                    raise DurableWalIntegrityError(f"WAL chain broken at line {line}")
                if not isinstance(body["wal_id"], str) or not _WAL_ID.fullmatch(body["wal_id"]):
                    raise DurableWalIntegrityError(f"WAL identity invalid at line {line}")
                if wal_id is None:
                    if self.expected_wal_id is not None and body["wal_id"] != self.expected_wal_id:
                        raise DurableWalIntegrityError(f"WAL identity mismatch at line {line}")
                    wal_id = body["wal_id"]
                elif body["wal_id"] != wal_id:
                    raise DurableWalIntegrityError(f"WAL identity changed at line {line}")
                if type(body["generation"]) is not int or body["generation"] != WAL_GENERATION:
                    raise DurableWalIntegrityError(f"WAL generation invalid at line {line}")
                if generation is None:
                    generation = body["generation"]
                elif body["generation"] != generation:
                    raise DurableWalIntegrityError(f"WAL generation changed at line {line}")
            elif version == self.LEGACY_VERSION and type(version) is int:
                if wal_id is not None:
                    raise DurableWalIntegrityError(f"legacy WAL record after v2 chain at line {line}")
                if checksum != self._checksum(body):
                    raise DurableWalIntegrityError(f"WAL checksum mismatch at line {line}")
            elif checksum not in (self._checksum(body), self._checksum_v2(body)):
                raise DurableWalIntegrityError(f"WAL checksum mismatch at line {line}")
            else:
                raise DurableWalIntegrityError(f"unsupported WAL version at line {line}")
            if raw.rstrip(b"\n") + b"\n" != self._canonical(record):
                raise DurableWalIntegrityError(f"WAL record is not canonically encoded at line {line}")
            if type(body.get("sequence")) is not int or body["sequence"] != len(records) + 1:
                raise DurableWalIntegrityError(f"WAL sequence mismatch at line {line}")
            if (
                not isinstance(body.get("transition"), str)
                or not body["transition"].strip()
            ):
                raise DurableWalIntegrityError(f"WAL transition missing at line {line}")
            if not isinstance(body.get("payload"), dict):
                raise DurableWalIntegrityError(f"WAL payload invalid at line {line}")
            head = checksum
            records.append(record)

        if self.expected_wal_id is not None and records and wal_id is None:
            raise DurableWalIntegrityError("WAL has no v2 identity but one is expected")
        return WalReplay(tuple(records), dropped, wal_id, head, generation)


__all__ = [
    "WAL_DIR_MODE",
    "WAL_DOMAIN",
    "WAL_FILE_MODE",
    "WAL_GENERATION",
    "WAL_GENESIS",
    "DurableWalError",
    "DurableWalIntegrityError",
    "DurableWalUnsafeFile",
    "open_checked_dir",
    "WalReplay",
    "DurableTransitionLog",
]
