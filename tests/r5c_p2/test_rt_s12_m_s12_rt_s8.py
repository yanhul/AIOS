"""P2 artifacts: RT-S12 (crash consistency), M-S12 (mutation), RT-S8 (positive control).

BLOCKED in this environment: these require a crash-consistency harness that replays every prefix of a
block-level write log (e.g. dm-log-writes + replay, CrashMonkey, ALICE) on a Q8b target filesystem.
Process kill, mocked fsync, restart or syscall traces are NOT substitutes and are not used here.

Oracle (spec v9 SR-5.2(4a) SV-6b, RT-S12):
  1. Workload: provision; commit seq 1; crash after S6a, before S6b (write-log mark between them).
  2. For every replayed prefix image: run startup_recover(); assert either fail-closed
     (CLOCK_STATE_UNAVAILABLE, zero served) or SV-9 reached with segment s verified (LR-1 or LR-4).
  3. On the recovered run: fsync(committed) then fsync(pending) observed before SV-7 and the first serve.
  4. Second power loss immediately after SV-9 (new write-log mark): replay → segment s still present
     in committed/ (or recoverable via LR-4), chain verifies.
  5. Fault variants: first / second SV-6b fsync fails → CLOCK_STATE_UNAVAILABLE, zero served.
M-S12: tests/r5c_p2/M_S12_a.diff (SV-6b removed), M_S12_b.diff (SV-6b only in LR-4 branch).
  Kill condition: step 4 finds the segment missing / not recoverable on some replayed prefix.
RT-S8: same workload, crash between S6 and S6a, restart reaches SV-9 via LR-4 (positive control).
"""
import pytest

BLOCKED = "BLOCKED: no dm-log-writes/CrashMonkey/ALICE harness in this environment (P2, independent tester)"


@pytest.mark.skip(reason=BLOCKED)
def test_rt_s12_crash_consistency():
    raise AssertionError("not implemented: requires block-level write-log replay")


@pytest.mark.skip(reason=BLOCKED)
def test_m_s12_killed_by_rt_s12():
    raise AssertionError("not implemented: requires RT-S12")


@pytest.mark.skip(reason=BLOCKED)
def test_rt_s8_positive_control():
    raise AssertionError("not implemented: requires block-level write-log replay")
