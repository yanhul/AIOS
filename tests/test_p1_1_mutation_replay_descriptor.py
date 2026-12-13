"""Additional P1.1 regression checks for entity replay descriptor reuse."""
from __future__ import annotations

from core import mutation


def _entity():
    return {
        "entity_type": "DECISION",
        "entity_id": "D-TOCTOU-1",
        "statement": "descriptor-bound replay",
        "status": "LOCKED",
        "source_file": "decisions/DECISION_REGISTER.md",
        "source_line": 13,
        "source_text": "| D-TOCTOU-1 | descriptor-bound replay | LOCKED |",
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

    assert result["replayed"] == [["DECISION", "D-TOCTOU-1"]]
    # One open belongs to recover_pending's lock; one is the replay's
    # descriptor retained across stat, JSON read, and paired-event validation.
    assert calls == [str(root), str(root)]
