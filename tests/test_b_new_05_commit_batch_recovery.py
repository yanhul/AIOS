"""Regression tests for B-NEW-05: commit_batch pending journal recovery under lock."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from core import mutation


def _is_lock_held(aios_dir: Path) -> bool:
    import fcntl

    lock_path = Path(mutation._mutation_lock_path(str(aios_dir)))
    if not lock_path.exists():
        return False
    fd = os.open(lock_path, os.O_RDWR)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def _stage_pending_batch(aios_dir: Path, batch_id: str, rel_dest: str, obj: dict) -> tuple[Path, Path]:
    batch_dir = aios_dir / ".staging" / f"batch-{batch_id}"
    batch_dir.mkdir(parents=True, exist_ok=True)
    payload = (mutation.canonical_json(obj) + "\n").encode("utf-8")
    tmp_file = batch_dir / "staged.tmp"
    tmp_file.write_bytes(payload)
    dest_file = aios_dir / rel_dest
    journal = {
        "batch_id": batch_id,
        "ops": [
            {
                "tmp": str(tmp_file),
                "dest": str(dest_file),
                "rel_dest": rel_dest,
                "digest": mutation._digest_bytes(payload),
            }
        ],
    }
    (batch_dir / "journal.json").write_text(mutation.canonical_json(journal), encoding="utf-8")
    return batch_dir, dest_file


def test_b_new_05_commit_batch_recovers_pending_journal_under_lock_before_precondition(
    tmp_path: Path, monkeypatch
):
    if os.name == "nt":
        pytest.skip("POSIX dir_fd and fcntl lock tests require POSIX")

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))

    pending_obj = {"entity_id": "DEC-PENDING", "status": "recovered"}
    batch_dir, pending_dest = _stage_pending_batch(
        aios_dir, "pending01", "decisions/DEC-PENDING.json", pending_obj
    )
    assert not pending_dest.exists()

    events: list[tuple[str, bool, bool]] = []
    captured_locks: list[mutation._MutationLock] = []
    real_enter = mutation._MutationLock.__enter__
    real_recover = mutation._recover_pending_unlocked

    def spy_enter(self):
        lock = real_enter(self)
        captured_locks.append(lock)
        return lock

    def spy_recover(target_dir, *, root_fd=None, root_real=None):
        events.append(("recover", _is_lock_held(aios_dir), root_fd is not None and root_real is not None))
        return real_recover(target_dir, root_fd=root_fd, root_real=root_real)

    monkeypatch.setattr(mutation._MutationLock, "__enter__", spy_enter)
    monkeypatch.setattr(mutation, "_recover_pending_unlocked", spy_recover)

    def precondition(root: str) -> None:
        assert _is_lock_held(aios_dir) is True
        recovered = Path(root) / "decisions" / "DEC-PENDING.json"
        assert recovered.is_file()
        assert json.loads(recovered.read_text(encoding="utf-8")) == pending_obj
        assert not batch_dir.exists()
        events.append(("precondition", True, True))

    new_obj = {"entity_id": "DEC-NEW", "status": "committed"}
    committed = mutation.commit_batch(
        str(aios_dir),
        [("decisions/DEC-NEW.json", new_obj)],
        precondition=precondition,
    )

    assert events == [("recover", True, True), ("precondition", True, True)]
    assert len(committed) == 1
    assert json.loads((aios_dir / "decisions" / "DEC-PENDING.json").read_text(encoding="utf-8")) == pending_obj
    assert json.loads((aios_dir / "decisions" / "DEC-NEW.json").read_text(encoding="utf-8")) == new_obj
    assert not _is_lock_held(aios_dir)
    assert len(captured_locks) == 1
    assert captured_locks[0].fh is None
    assert captured_locks[0].root_fd is None


def test_b_new_05_commit_batch_blocks_mutation_and_cleans_up_lock_on_recovery_failure(
    tmp_path: Path, monkeypatch
):
    if os.name == "nt":
        pytest.skip("POSIX dir_fd and fcntl lock tests require POSIX")

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))

    batch_dir, pending_dest = _stage_pending_batch(
        aios_dir, "broken01", "decisions/DEC-BROKEN.json", {"entity_id": "DEC-BROKEN"}
    )
    # Remove staged temp while leaving journal.json and no dest -> StateConflictError
    (batch_dir / "staged.tmp").unlink()
    assert not pending_dest.exists()

    captured_locks: list[mutation._MutationLock] = []
    real_enter = mutation._MutationLock.__enter__

    def spy_enter(self):
        lock = real_enter(self)
        captured_locks.append(lock)
        return lock

    monkeypatch.setattr(mutation._MutationLock, "__enter__", spy_enter)

    precondition_called = False

    def precondition(_root: str) -> None:
        nonlocal precondition_called
        precondition_called = True

    with pytest.raises(mutation.StateConflictError, match="unrecoverable"):
        mutation.commit_batch(
            str(aios_dir),
            [("decisions/DEC-BLOCKED.json", {"entity_id": "DEC-BLOCKED"})],
            precondition=precondition,
        )

    assert precondition_called is False
    assert not (aios_dir / "decisions" / "DEC-BLOCKED.json").exists()
    assert not _is_lock_held(aios_dir)
    assert len(captured_locks) == 1
    assert captured_locks[0].fh is None
    assert captured_locks[0].root_fd is None


def test_b_new_05_commit_batch_blocks_on_diverging_committed_file_during_recovery(
    tmp_path: Path, monkeypatch
):
    if os.name == "nt":
        pytest.skip("POSIX dir_fd and fcntl lock tests require POSIX")

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))

    _batch_dir, pending_dest = _stage_pending_batch(
        aios_dir, "diverge01", "decisions/DEC-DIVERGE.json", {"entity_id": "DEC-DIVERGE", "v": 1}
    )
    pending_dest.write_text('{"entity_id":"DEC-DIVERGE","v":999}\n', encoding="utf-8")

    captured_locks: list[mutation._MutationLock] = []
    real_enter = mutation._MutationLock.__enter__

    def spy_enter(self):
        lock = real_enter(self)
        captured_locks.append(lock)
        return lock

    monkeypatch.setattr(mutation._MutationLock, "__enter__", spy_enter)

    precondition_called = False

    def precondition(_root: str) -> None:
        nonlocal precondition_called
        precondition_called = True

    with pytest.raises(mutation.StateConflictError, match="diverges from journal"):
        mutation.commit_batch(
            str(aios_dir),
            [("decisions/DEC-AFTER-DIVERGE.json", {"entity_id": "DEC-AFTER-DIVERGE"})],
            precondition=precondition,
        )

    assert precondition_called is False
    assert not (aios_dir / "decisions" / "DEC-AFTER-DIVERGE.json").exists()
    assert not _is_lock_held(aios_dir)
    assert len(captured_locks) == 1
    assert captured_locks[0].fh is None
    assert captured_locks[0].root_fd is None


def test_b_new_05_commit_batch_cleans_up_lock_when_precondition_rejects_after_recovery(
    tmp_path: Path, monkeypatch
):
    if os.name == "nt":
        pytest.skip("POSIX dir_fd and fcntl lock tests require POSIX")

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))

    pending_obj = {"entity_id": "DEC-PRE-ABORT", "status": "recovered"}
    batch_dir, pending_dest = _stage_pending_batch(
        aios_dir, "preabort01", "decisions/DEC-PRE-ABORT.json", pending_obj
    )

    captured_locks: list[mutation._MutationLock] = []
    real_enter = mutation._MutationLock.__enter__

    def spy_enter(self):
        lock = real_enter(self)
        captured_locks.append(lock)
        return lock

    monkeypatch.setattr(mutation._MutationLock, "__enter__", spy_enter)

    def rejecting_precondition(root: str) -> None:
        assert Path(root, "decisions", "DEC-PRE-ABORT.json").is_file()
        assert not batch_dir.exists()
        raise mutation.StateConflictError("precondition rejected after recovery")

    with pytest.raises(mutation.StateConflictError, match="precondition rejected"):
        mutation.commit_batch(
            str(aios_dir),
            [("decisions/DEC-ABORTED.json", {"entity_id": "DEC-ABORTED"})],
            precondition=rejecting_precondition,
        )

    assert json.loads(pending_dest.read_text(encoding="utf-8")) == pending_obj
    assert not (aios_dir / "decisions" / "DEC-ABORTED.json").exists()
    assert not _is_lock_held(aios_dir)
    assert len(captured_locks) == 1
    assert captured_locks[0].fh is None
    assert captured_locks[0].root_fd is None


def test_directory_fsync_failure_aborts_with_durability_error(monkeypatch):
    def fail_fsync(_fd):
        raise OSError("injected directory fsync failure")

    monkeypatch.setattr(mutation.os, "fsync", fail_fsync)
    with pytest.raises(mutation.DurabilityError, match="directory fsync failed"):
        mutation._fsync_dir_fd(123)


def test_file_fsync_failure_aborts_with_durability_error(tmp_path, monkeypatch):
    staged = tmp_path / "staged.tmp"
    staged.write_text("payload", encoding="utf-8")

    def fail_fsync(_fd):
        raise OSError("injected file fsync failure")

    monkeypatch.setattr(mutation.os, "fsync", fail_fsync)
    with staged.open("rb") as handle:
        with pytest.raises(mutation.DurabilityError, match="file fsync failed"):
            mutation._fsync_file(handle)


def test_batch_cleanup_does_not_hide_rmdir_failure(tmp_path, monkeypatch):
    staging = tmp_path / ".staging"
    batch = staging / "batch-test"
    batch.mkdir(parents=True)
    staging_fd = os.open(staging, os.O_RDONLY | os.O_DIRECTORY)
    batch_fd = os.open(batch, os.O_RDONLY | os.O_DIRECTORY)

    def fail_rmdir(_name, *, dir_fd=None):
        raise PermissionError("injected rmdir failure")

    monkeypatch.setattr(mutation.os, "rmdir", fail_rmdir)
    try:
        with pytest.raises(
            mutation.StateConflictError,
            match="cannot remove completed staging batch",
        ):
            mutation._cleanup_batch_dir(staging_fd, "batch-test", batch_fd)
    finally:
        os.close(staging_fd)


def test_commit_batch_preserves_journal_and_blocks_when_directory_fsync_fails(
    tmp_path, monkeypatch
):
    if os.name == "nt":
        pytest.skip("POSIX dir_fd and fcntl lock tests require POSIX")

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))
    real_fsync_dir = mutation._fsync_dir_fd

    def fail_directory_fsync(_dir_fd):
        raise mutation.DurabilityError("injected directory fsync failure")

    monkeypatch.setattr(mutation, "_fsync_dir_fd", fail_directory_fsync)
    with pytest.raises(mutation.DurabilityError, match="injected directory fsync failure"):
        mutation.commit_batch(
            str(aios_dir),
            [("decisions/DEC-FSYNC.json", {"entity_id": "DEC-FSYNC"})],
        )

    assert not (aios_dir / "decisions" / "DEC-FSYNC.json").exists()
    batches = list((aios_dir / ".staging").glob("batch-*"))
    assert len(batches) == 1
    assert (batches[0] / "journal.json").is_file()
    assert list(batches[0].glob("*.tmp"))

    monkeypatch.setattr(mutation, "_fsync_dir_fd", real_fsync_dir)
    mutation.recover_pending(str(aios_dir))
    assert json.loads(
        (aios_dir / "decisions" / "DEC-FSYNC.json").read_text(encoding="utf-8")
    ) == {"entity_id": "DEC-FSYNC"}
    assert not list((aios_dir / ".staging").glob("batch-*"))
