import hashlib
import json
import os
import uuid

import pytest

from core.mutation import StateConflictError, canonical_json, commit_batch, recover_pending


def _batch(root):
    staging = root / ".staging"
    staging.mkdir(parents=True, exist_ok=True)
    batch_id = uuid.uuid4().hex
    batch = staging / f"batch-{batch_id}"
    batch.mkdir(mode=0o700)
    return batch_id, batch


def test_l5_recovery_preserves_orphan_batch_and_fails_closed(tmp_path):
    root = tmp_path / ".aios"
    batch_id, batch = _batch(root)

    with pytest.raises(StateConflictError, match="no journal"):
        recover_pending(str(root))

    assert batch.exists()
    assert list(batch.iterdir()) == []


def test_l5_recovery_rejects_journal_destination_escape(tmp_path):
    root = tmp_path / ".aios"
    batch_id, batch = _batch(root)
    tmp_name = f"{uuid.uuid4().hex}.tmp"
    journal = {
        "version": 2,
        "batch_id": batch_id,
        "ops": [{
            "tmp": str(batch / tmp_name),
            "dest": str(tmp_path / "outside.json"),
            "digest": "a" * 64,
            "prior": None,
        }],
    }
    journal_path = batch / "journal.json"
    journal_path.write_text(canonical_json(journal), encoding="utf-8")
    os.chmod(journal_path, 0o600)

    with pytest.raises(StateConflictError, match="escapes the store"):
        recover_pending(str(root))

    assert journal_path.exists()
    assert not (tmp_path / "outside.json").exists()


def test_l5_recovery_rejects_batch_id_mismatch(tmp_path):
    root = tmp_path / ".aios"
    _, batch = _batch(root)
    journal_path = batch / "journal.json"
    journal_path.write_text(canonical_json({"version": 2, "batch_id": "0" * 32, "ops": [{"bad": 1}]}), encoding="utf-8")
    os.chmod(journal_path, 0o600)

    with pytest.raises(StateConflictError, match="batch identity"):
        recover_pending(str(root))

    assert journal_path.exists()


def test_l5_mutation_lock_rejects_symlinked_store_root(tmp_path):
    root = tmp_path / ".aios"
    root.mkdir()
    alias = tmp_path / "aios-alias"
    alias.symlink_to(root, target_is_directory=True)

    with pytest.raises(StateConflictError, match="root must not be a symlink"):
        recover_pending(str(alias))

    assert root.is_dir()


def test_l5_commit_rejects_destination_path_escape(tmp_path):
    root = tmp_path / ".aios"

    with pytest.raises(StateConflictError, match="escapes the authority store"):
        commit_batch(str(root), [("../outside.json", {"state": "UNKNOWN"})])

    assert not (tmp_path / "outside.json").exists()


def test_v2_absolute_journal_remains_recoverable(tmp_path):
    root = tmp_path / ".aios"
    staging = root / ".staging"
    batch_id = uuid.uuid4().hex
    batch = staging / f"batch-{batch_id}"
    (root / "effects").mkdir(parents=True)
    batch.mkdir(parents=True, mode=0o700)
    payload = b'{"v":1}\n'
    tmp_name = f"{uuid.uuid4().hex}.tmp"
    staged = batch / tmp_name
    staged.write_bytes(payload)
    os.chmod(staged, 0o600)
    dest = root / "effects" / "legacy.json"
    journal = {
        "version": 2,
        "batch_id": batch_id,
        "ops": [{
            "tmp": str(staged),
            "dest": str(dest),
            "digest": hashlib.sha256(payload).hexdigest(),
            "prior": None,
        }],
    }
    journal_path = batch / "journal.json"
    journal_path.write_text(canonical_json(journal), encoding="utf-8")
    os.chmod(journal_path, 0o600)

    recover_pending(str(root))

    assert dest.read_bytes() == payload
    assert not batch.exists()

