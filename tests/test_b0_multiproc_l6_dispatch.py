"""B0: the existing L6 dispatch CAS keeps exactly one winner across real OS processes."""
import os

import pytest

from tests.helpers.multiproc import race
from tests.test_m6_effect_authority import _effect

PROCESSES = 4
ROUNDS = 3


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
