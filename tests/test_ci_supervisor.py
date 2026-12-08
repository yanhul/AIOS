from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor

import pytest

from core.ci_supervisor import CIEvent, CIEventError, DurableCIInbox, event_from_mapping


def event(**overrides):
    data = dict(
        repository="yanhul/AIOS",
        workflow="CI",
        run_id=12345,
        sha="a" * 40,
        conclusion="failure",
        ref="refs/heads/feat/x",
        pr_number=22,
    )
    data.update(overrides)
    return CIEvent(**data)


def test_event_id_matches_durable_filename_contract():
    assert len(event().event_id) == 32


def test_receive_is_durable_and_deduplicated(tmp_path):
    inbox = DurableCIInbox(str(tmp_path))
    first = inbox.receive(event(), "yanhul/AIOS")
    second = inbox.receive(event(), "yanhul/AIOS")
    assert first == second
    files = list(tmp_path.glob("*.json"))
    assert len(files) == 1
    payload = json.loads(files[0].read_text())
    assert payload["event"]["run_id"] == 12345


def test_rejects_wrong_repository(tmp_path):
    with pytest.raises(CIEventError, match="repository mismatch"):
        DurableCIInbox(str(tmp_path)).receive(event(), "attacker/AIOS")


def test_rejects_invalid_sha(tmp_path):
    with pytest.raises(CIEventError, match="sha"):
        DurableCIInbox(str(tmp_path)).receive(event(sha="bad"), "yanhul/AIOS")


def test_failure_wakes_repair_path(tmp_path):
    state = DurableCIInbox(str(tmp_path)).receive(event(), "yanhul/AIOS")
    assert state.status == "RECEIVED"
    assert state.next_action == "REPAIR_OR_DIAGNOSE"


def test_success_wakes_verification(tmp_path):
    state = DurableCIInbox(str(tmp_path)).receive(
        event(conclusion="success"), "yanhul/AIOS"
    )
    assert state.next_action == "VERIFY"


def test_malformed_conclusion_fails_closed(tmp_path):
    with pytest.raises(CIEventError, match="conclusion"):
        DurableCIInbox(str(tmp_path)).receive(
            event(conclusion="PASS"), "yanhul/AIOS"
        )


def test_rerun_attempt_has_distinct_event_identity(tmp_path):
    first = event(run_attempt=1)
    second = event(run_attempt=2)
    assert first.event_id != second.event_id

    inbox = DurableCIInbox(str(tmp_path))
    first_state = inbox.receive(first, "yanhul/AIOS")
    second_state = inbox.receive(second, "yanhul/AIOS")

    assert first_state.event_id != second_state.event_id
    assert len(list(tmp_path.glob("*.json"))) == 2


def test_same_event_id_with_conflicting_conclusion_is_rejected(tmp_path):
    inbox = DurableCIInbox(str(tmp_path))
    inbox.receive(event(conclusion="failure"), "yanhul/AIOS")

    with pytest.raises(CIEventError, match="identity collision"):
        inbox.receive(event(conclusion="success"), "yanhul/AIOS")


def test_wal_recovers_missing_event_projection(tmp_path):
    inbox = DurableCIInbox(str(tmp_path))
    expected = inbox.receive(event(), "yanhul/AIOS")
    (tmp_path / f"{event().event_id}.json").unlink()

    recovered = DurableCIInbox(str(tmp_path)).receive(event(), "yanhul/AIOS")

    assert recovered == expected
    assert (tmp_path / f"{event().event_id}.json").exists()


def test_concurrent_duplicate_delivery_commits_one_wal_event(tmp_path):
    def deliver(_):
        return DurableCIInbox(str(tmp_path)).receive(event(), "yanhul/AIOS")

    with ThreadPoolExecutor(max_workers=8) as pool:
        states = list(pool.map(deliver, range(32)))

    assert all(state == states[0] for state in states)
    wal = tmp_path / DurableCIInbox.WAL_NAME
    lines = [line for line in wal.read_text(encoding="utf-8").splitlines() if line]
    assert len(lines) == 1


def test_event_from_mapping_rejects_boolean_run_attempt():
    with pytest.raises(CIEventError, match="must not be boolean"):
        event_from_mapping({
            "repository": "yanhul/AIOS", "workflow": "CI", "run_id": 12345,
            "sha": "a" * 40, "conclusion": "failure", "run_attempt": True,
        })


def test_event_from_mapping_rejects_lossy_numeric_coercion():
    payload = {
        "repository": "yanhul/AIOS", "workflow": "CI", "run_id": 12345,
        "sha": "a" * 40, "conclusion": "failure", "run_attempt": 1.5,
    }
    with pytest.raises(CIEventError, match="must be an integer"):
        event_from_mapping(payload)


def test_validate_event_rejects_non_string_sha(tmp_path):
    with pytest.raises(CIEventError, match="sha"):
        DurableCIInbox(str(tmp_path)).receive(event(sha=None), "yanhul/AIOS")


def test_legacy_projection_is_migrated_into_wal(tmp_path):
    original = event()
    state = DurableCIInbox(str(tmp_path)).receive(original, "yanhul/AIOS")
    path = tmp_path / f"{original.event_id}.json"
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["event"].pop("run_attempt", None)
    payload["event"].pop("event_id", None)
    path.write_text(json.dumps(payload), encoding="utf-8")
    (tmp_path / DurableCIInbox.WAL_NAME).unlink()
    (tmp_path / (DurableCIInbox.WAL_NAME + ".lock")).unlink()

    migrated = DurableCIInbox(str(tmp_path)).receive(original, "yanhul/AIOS")

    assert migrated == state
    assert len((tmp_path / DurableCIInbox.WAL_NAME).read_text(encoding="utf-8").splitlines()) == 1
    rewritten = json.loads(path.read_text(encoding="utf-8"))
    assert rewritten["event"]["run_attempt"] == 1
    assert rewritten["event"]["event_id"] == original.event_id


def test_corrupt_projection_is_rebuilt_from_wal(tmp_path):
    inbox = DurableCIInbox(str(tmp_path))
    expected = inbox.receive(event(), "yanhul/AIOS")
    projection = tmp_path / f"{event().event_id}.json"
    projection.write_text("{corrupt", encoding="utf-8")

    recovered = DurableCIInbox(str(tmp_path)).receive(event(), "yanhul/AIOS")

    assert recovered == expected
    assert json.loads(projection.read_text(encoding="utf-8"))["state"]["event_id"] == event().event_id
