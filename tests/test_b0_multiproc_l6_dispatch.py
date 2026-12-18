"""B0: the existing L6 dispatch CAS keeps exactly one winner across real OS processes."""
import glob
import json
import os
import time
from pathlib import Path

import pytest

from tests.helpers.multiproc import race
from tests.test_m6_effect_authority import _effect

PROCESSES = 4
ROUNDS = 3
SYNC_TIMEOUT = 60.0
CAS_REJECTION = "concurrent modification detected"


def _dispatch_events(aios_dir, effect_id):
    return sorted(glob.glob(os.path.join(aios_dir, "**", f"effect-{effect_id}-DISPATCHED-attempt-*.json"),
                            recursive=True))


def _assert_single_attempt_1_dispatch(aios_dir, effect_id):
    events = _dispatch_events(aios_dir, effect_id)
    assert len(events) == 1, events
    assert events[0].endswith(f"effect-{effect_id}-DISPATCHED-attempt-1.json")
    event = json.loads(Path(events[0]).read_text(encoding="utf-8"))
    assert event["effect_id"] == effect_id
    assert event["to_state"] == "DISPATCHED" and event["from_state"] == "PLANNED"
    assert event["attempt"] == 1 and event["attempt_id"] == f"{effect_id}:attempt:1"
    record = json.loads(Path(aios_dir, "effects", effect_id + ".json").read_text(encoding="utf-8"))
    assert record["state"] == "DISPATCHED"
    assert record["attempt"] == 1 and record["attempt_id"] == f"{effect_id}:attempt:1"


def dispatch_after_all_hold_planned_snapshot(aios_dir, effect_id, actor, attempt_id, provider,
                                             sync_dir, parties):
    """Worker target (runs in a spawned child): every racer loads the PLANNED snapshot and
    passes the PLANNED pre-check input before any racer may commit, so every loser can only
    be rejected by the commit-time CAS precondition. Synchronisation is explicit (a file
    rendezvous counted to ``parties``); the timeout only guards against a hung worker."""
    import core.effect_authority as ea

    original = ea._load_owned_effect

    def load_then_rendezvous(*args, **kwargs):
        loaded = original(*args, **kwargs)
        Path(sync_dir, f"ready-{os.getpid()}").touch()
        deadline = time.monotonic() + SYNC_TIMEOUT
        while len(list(Path(sync_dir).glob("ready-*"))) < parties:
            if time.monotonic() > deadline:
                raise TimeoutError("rendezvous not reached by all racers")
            time.sleep(0.005)
        return loaded

    ea._load_owned_effect = load_then_rendezvous  # test-only hook inside this child process
    try:
        return ea.dispatch(aios_dir, effect_id, actor, attempt_id, provider)["state"]
    finally:
        ea._load_owned_effect = original


@pytest.mark.skipif(os.name != "posix", reason="cross-process proof recorded for POSIX only")
@pytest.mark.parametrize("round_no", range(ROUNDS))
def test_exactly_one_l6_dispatch_winner_across_processes(tmp_path, round_no):
    effect = _effect(tmp_path)
    attempt_id = f"{effect['effect_id']}:attempt:1"
    args = (str(tmp_path), effect["effect_id"], "agent-1", attempt_id, "provider-1")
    results = race("tests.helpers.multiproc:l6_dispatch", [args] * PROCESSES)

    assert len({r.pid for r in results}) == PROCESSES          # real, distinct processes
    assert os.getpid() not in {r.pid for r in results}
    winners = [r for r in results if r.outcome == "ok"]
    losers = [r for r in results if r.outcome != "ok"]
    assert len(winners) == 1, results
    assert winners[0].detail == "DISPATCHED"
    assert all(r.outcome == "TransitionError" for r in losers), results
    assert all(r.exitcode == 0 for r in results)
    _assert_single_attempt_1_dispatch(str(tmp_path), effect["effect_id"])


@pytest.mark.skipif(os.name != "posix", reason="cross-process proof recorded for POSIX only")
@pytest.mark.parametrize("round_no", range(ROUNDS))
def test_cas_rejects_every_loser_that_passed_the_planned_precheck(tmp_path, round_no):
    effect = _effect(tmp_path / "aios")
    aios_dir = str(tmp_path / "aios")
    sync_dir = tmp_path / "sync"
    sync_dir.mkdir()
    attempt_id = f"{effect['effect_id']}:attempt:1"
    args = (aios_dir, effect["effect_id"], "agent-1", attempt_id, "provider-1", str(sync_dir), PROCESSES)
    results = race("tests.test_b0_multiproc_l6_dispatch:dispatch_after_all_hold_planned_snapshot",
                   [args] * PROCESSES)

    assert len({r.pid for r in results}) == PROCESSES
    assert os.getpid() not in {r.pid for r in results}
    assert len(list(sync_dir.glob("ready-*"))) == PROCESSES   # all held PLANNED before any commit
    winners = [r for r in results if r.outcome == "ok"]
    losers = [r for r in results if r.outcome != "ok"]
    assert len(winners) == 1, results
    assert winners[0].detail == "DISPATCHED"
    assert len(losers) == PROCESSES - 1
    for loser in losers:  # rejected by the commit-time CAS, not by the PLANNED pre-check
        assert loser.outcome == "TransitionError", results
        assert CAS_REJECTION in str(loser.detail), results
        assert "requires PLANNED" not in str(loser.detail), results
    assert all(r.exitcode == 0 for r in results)
    _assert_single_attempt_1_dispatch(aios_dir, effect["effect_id"])
