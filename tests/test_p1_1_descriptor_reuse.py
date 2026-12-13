"""Regression coverage for descriptor reuse across P1.1 verification reads."""
from __future__ import annotations

import os

import pytest

from core import mutation, verification


pytestmark = pytest.mark.skipif(
    os.name == "nt", reason="POSIX descriptor-relative containment is required"
)


def _state(tmp_path):
    root = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(root))
    verification.apply_verification(str(root), "DECISION", "D-1", [], "tester")
    return root


def test_load_verifications_checks_record_and_event_on_one_root_descriptor(tmp_path, monkeypatch):
    root = _state(tmp_path)
    real_open = mutation._open_parent_and_root_fds
    calls = []

    def counted_open(*args, **kwargs):
        calls.append(args[0])
        return real_open(*args, **kwargs)

    monkeypatch.setattr(mutation, "_open_parent_and_root_fds", counted_open)
    monkeypatch.setattr(verification, "_open_parent_and_root_fds", counted_open)
    loaded = verification.load_verifications(str(root))

    assert len(loaded) == 1
    assert calls == [str(root)]


def test_verification_replay_uses_one_root_descriptor_for_exists_record_and_event(
    tmp_path, monkeypatch
):
    root = _state(tmp_path)
    real_open = mutation._open_parent_and_root_fds
    calls = []

    def counted_open(*args, **kwargs):
        calls.append(args[0])
        return real_open(*args, **kwargs)

    monkeypatch.setattr(mutation, "_open_parent_and_root_fds", counted_open)
    monkeypatch.setattr(verification, "_open_parent_and_root_fds", counted_open)
    replay = verification.apply_verification(
        str(root), "DECISION", "D-1", [], "tester"
    )

    assert replay["replayed"] is True
    # resolve_evidence opens once, then replay checks existence, record, and
    # event against its own single descriptor (without further pathname opens).
    assert calls == [str(root), str(root)]


def test_apply_verification_revalidates_evidence_on_commit_root_descriptor(
    tmp_path, monkeypatch
):
    root = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(root))
    real_resolve = verification.resolve_evidence
    descriptor_args = []

    def tracked_resolve(aios_dir, refs, *, root_fd=None, root_real=None):
        descriptor_args.append(root_fd)
        return real_resolve(
            aios_dir, refs, root_fd=root_fd, root_real=root_real
        )

    monkeypatch.setattr(verification, "resolve_evidence", tracked_resolve)
    result = verification.apply_verification(
        str(root), "DECISION", "D-commit-root", [], "tester"
    )

    assert result["outcome"] == verification.OUTCOME_UNSUPPORTED
    assert len(descriptor_args) == 2
    assert descriptor_args[0] is None
    assert isinstance(descriptor_args[1], int)
    assert descriptor_args[1] >= 0


def test_apply_verification_blocks_if_evidence_root_changes_before_commit(tmp_path, monkeypatch):
    root = tmp_path / ".aios"
    backup = tmp_path / ".aios-original"
    mutation._ensure_aios_root_and_dirs(str(root))
    evidence = {
        "entity_type": "EVIDENCE",
        "entity_id": "EV-991",
        "statement": "persisted evidence for root binding",
        "status": "OBSERVED",
        "source_file": "evidence/EVIDENCE_REGISTER.md",
        "source_line": 9,
        "source_text": "| EV-991 | persisted evidence | OBSERVED |",
        "classification": "EVIDENCE",
        "imported_at": "2026-08-23T00:00:00Z",
        "snapshot_id": "SNAP-TEST0001",
    }
    mutation.apply_mutations(str(root), [evidence], "test:p1.1")
    real_resolve = verification.resolve_evidence
    calls = 0

    def resolve_then_replace(aios_dir, refs, *, root_fd=None, root_real=None):
        nonlocal calls
        result = real_resolve(
            aios_dir, refs, root_fd=root_fd, root_real=root_real
        )
        calls += 1
        if calls == 1:
            root.rename(backup)
            mutation._ensure_aios_root_and_dirs(str(root))
        return result

    monkeypatch.setattr(verification, "resolve_evidence", resolve_then_replace)
    with pytest.raises(verification.TransitionError, match="evidence store changed"):
        verification.apply_verification(
            str(root), "DECISION", "D-991",
            [["EVIDENCE", "EV-991"]], "tester"
        )
    assert calls == 2
    assert not (root / "verifications").exists() or not list((root / "verifications").glob("*.json"))
