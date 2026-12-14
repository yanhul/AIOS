"""Additional P1.1 regression checks for entity replay descriptor reuse."""
from __future__ import annotations

import shutil

import pytest

from core import mutation


def _entity():
    return {
        "entity_type": "DECISION",
        "entity_id": "D-991",
        "statement": "descriptor-bound replay",
        "status": "LOCKED",
        "source_file": "decisions/DECISION_REGISTER.md",
        "source_line": 13,
        "source_text": "| D-991 | descriptor-bound replay | LOCKED |",
        "classification": "DECISION",
        "imported_at": "2026-08-23T00:00:00Z",
        "snapshot_id": "SNAP-TEST0001",
    }


def test_apply_mutations_replay_reads_entity_and_event_from_one_root(tmp_path, monkeypatch):
    root = tmp_path / ".aios"
    entity = _entity()
    mutation.apply_mutations(str(root), [entity], "test:p1.1")

    real_open = mutation._open_parent_and_root_fds
    calls = []

    def counted_open(*args, **kwargs):
        calls.append(args[0])
        return real_open(*args, **kwargs)

    monkeypatch.setattr(mutation, "_open_parent_and_root_fds", counted_open)
    result = mutation.apply_mutations(str(root), [entity], "test:p1.1-replay")

    assert result["replayed"] == [["DECISION", "D-991"]]
    # One open belongs to recover_pending's lock; one is the replay's
    # descriptor retained across stat, JSON read, and paired-event validation.
    assert calls == [str(root), str(root)]


def test_apply_mutations_replay_fails_closed_if_root_path_is_replaced_mid_read(
    tmp_path, monkeypatch
):
    root = tmp_path / ".aios"
    backup = tmp_path / ".aios-original"
    entity = _entity()
    mutation.apply_mutations(str(root), [entity], "test:p1.1")

    real_read = mutation._open_and_read_verified
    swapped = False

    def read_then_replace(parent_fd, name, root_real):
        nonlocal swapped
        raw = real_read(parent_fd, name, root_real)
        if name == "D-991.json" and not swapped:
            swapped = True
            root.rename(backup)
            shutil.copytree(backup, root)
        return raw

    monkeypatch.setattr(mutation, "_open_and_read_verified", read_then_replace)
    with pytest.raises(ValueError, match="containment|escapes trusted root"):
        mutation.apply_mutations(str(root), [entity], "test:p1.1-replay")

    assert swapped is True


def test_apply_mutations_reuses_one_root_descriptor_for_multiple_replays(tmp_path, monkeypatch):
    root = tmp_path / ".aios"
    first = _entity()
    second = _entity()
    second["entity_id"] = "D-992"
    second["statement"] = "second descriptor-bound replay"
    second["source_text"] = "| D-992 | second descriptor-bound replay | LOCKED |"
    mutation.apply_mutations(str(root), [first, second], "test:p1.1")

    real_open = mutation._open_parent_and_root_fds
    calls = []

    def counted_open(*args, **kwargs):
        calls.append(args[0])
        return real_open(*args, **kwargs)

    monkeypatch.setattr(mutation, "_open_parent_and_root_fds", counted_open)
    result = mutation.apply_mutations(str(root), [first, second], "test:p1.1-replay-batch")

    assert result["replayed"] == [["DECISION", "D-991"], ["DECISION", "D-992"]]
    # One open is the recovery lock root; one is shared by both replay reads.
    assert calls == [str(root), str(root)]
