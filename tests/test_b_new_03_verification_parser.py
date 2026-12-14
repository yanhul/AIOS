"""Regression tests for B-NEW-03: verification event filename parsing."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from core import mutation, verification


def test_b_new_03_skips_malformed_event_filenames_and_accepts_valid_event(tmp_path: Path):
    if os.name == "nt":
        pytest.skip("POSIX dir_fd verification containment requires POSIX")

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))

    res = verification.apply_verification(str(aios_dir), "DECISION", "D-1", [], "tester")
    verif_id = res["verification_id"]
    record = json.loads((aios_dir / "verifications" / f"{verif_id}.json").read_text(encoding="utf-8"))

    events_dir = aios_dir / "events"
    event_files = list(events_dir.glob("EVT-*.json"))
    assert len(event_files) == 1
    valid_event_text = event_files[0].read_text(encoding="utf-8")

    # Include malformed filenames that sort before and after EVT-... as well as
    # unrelated, non-dict, or corrupt JSON files. Matching payloads in malformed
    # filenames force the parser to reach filename validation (where
    # split("-", 2)[1] previously raised IndexError on orphan.json).
    (events_dir / "00orphan.json").write_text(valid_event_text, encoding="utf-8")
    (events_dir / "00-onehyphen.json").write_text(valid_event_text, encoding="utf-8")
    (events_dir / "00-badprefix-123.json").write_text(valid_event_text, encoding="utf-8")
    (events_dir / "00_corrupt.json").write_text("{not valid json", encoding="utf-8")
    (events_dir / "00_list.json").write_text("[]", encoding="utf-8")
    (events_dir / "00_null.json").write_text("null", encoding="utf-8")
    (events_dir / "00_unrelated.json").write_text('{"kind": "other"}', encoding="utf-8")
    (events_dir / "orphan.json").write_text(valid_event_text, encoding="utf-8")

    verification._require_committed_event(str(aios_dir), record)

    loaded = verification.load_verifications(str(aios_dir))
    assert loaded == {verif_id: record}

    replay = verification.apply_verification(str(aios_dir), "DECISION", "D-1", [], "tester")
    assert replay["replayed"] is True
    assert replay["verification_id"] == verif_id


def test_b_new_03_malformed_event_filenames_alone_fail_closed(tmp_path: Path):
    if os.name == "nt":
        pytest.skip("POSIX dir_fd verification containment requires POSIX")

    aios_dir = tmp_path / ".aios"
    mutation._ensure_aios_root_and_dirs(str(aios_dir))

    res = verification.apply_verification(str(aios_dir), "DECISION", "D-2", [], "tester")
    verif_id = res["verification_id"]
    record = json.loads((aios_dir / "verifications" / f"{verif_id}.json").read_text(encoding="utf-8"))

    events_dir = aios_dir / "events"
    event_files = list(events_dir.glob("EVT-*.json"))
    assert len(event_files) == 1
    valid_event_text = event_files[0].read_text(encoding="utf-8")
    event_files[0].unlink()

    # Only malformed/unrelated filenames remain; even with a matching event
    # payload, verification must fail closed and never treat them as valid.
    valid_event = json.loads(valid_event_text)
    event_id = valid_event["event_id"]
    (events_dir / f"EVT-not-a-timestamp-{event_id}.json").write_text(
        valid_event_text, encoding="utf-8"
    )
    (events_dir / f"EVT-20261399T999999Z-{event_id}.json").write_text(
        valid_event_text, encoding="utf-8"
    )
    (events_dir / f"EVT-20000101T000000Z-{event_id}.json").write_text(
        valid_event_text, encoding="utf-8"
    )
    (events_dir / "orphan.json").write_text(valid_event_text, encoding="utf-8")
    (events_dir / "single-hyphen.json").write_text(valid_event_text, encoding="utf-8")
    (events_dir / "NOTEVT-20260101T000000Z-abc.json").write_text(valid_event_text, encoding="utf-8")
    (events_dir / "EVT-20260101T000000Z-wrongid.json").write_text(valid_event_text, encoding="utf-8")
    (events_dir / "corrupt.json").write_text("{broken", encoding="utf-8")
    (events_dir / "list.json").write_text("[1, 2, 3]", encoding="utf-8")
    (events_dir / "unrelated.json").write_text('{"unrelated": true}', encoding="utf-8")

    with pytest.raises(verification.TransitionError):
        verification._require_committed_event(str(aios_dir), record)

    with pytest.raises(verification.TransitionError):
        verification.load_verifications(str(aios_dir))

    with pytest.raises(verification.TransitionError):
        verification.apply_verification(str(aios_dir), "DECISION", "D-2", [], "tester")
