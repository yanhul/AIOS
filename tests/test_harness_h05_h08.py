"""B1 regression tests for audit findings H-05 and H-08 (durable loop).

H-05: a failing ``blocked_continuation`` must persist the failure state
(BLOCKED by default) with an explicit reason and a ``repair_obligation``,
and a later run must never call ``act`` again for that step.

H-08: in receipt-governed mode a validated OBSERVED receipt must be bound to
the in-flight attempt (RECEIPT_VALIDATED) even when the verifier supplies no
``state_patch``, so a crash/restart never needs the provider again and never
repeats the external effect.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from core.durable_loop import LoopPolicy, MemoryStateStore, reconcile_in_flight_attempt, run_durable_loop
from core.wal_state_store import WalStateStore

REPO = Path(__file__).resolve().parents[1]


class _Executor:
    """Counts external-effect calls; optionally emits an execution receipt."""

    def __init__(self, receipt_mode: bool, *, with_patch: bool = False, marker: Path | None = None):
        self.receipt_mode = receipt_mode
        self.with_patch = with_patch
        self.marker = marker
        self.act_calls = 0

    def observe(self, state):
        return {"step": state["step"]}

    def decide(self, observation, state):
        return {"operation": "effect", "step": observation["step"]}

    def act(self, decision, state):
        self.act_calls += 1
        if self.marker is not None:
            with self.marker.open("a", encoding="utf-8") as fh:
                fh.write(f"act-step-{state['step']}\n")
                fh.flush()
                os.fsync(fh.fileno())
        if self.receipt_mode:
            intent = state["in_flight_attempt"]
            return {"effect_id": intent["effect_id"], "attempt_id": intent["attempt_id"]}
        return {"done": True}

    def verify(self, action_result, state):
        out = {"status": "BLOCKED"}
        if self.receipt_mode:
            out["receipt"] = {
                "effect_id": action_result["effect_id"],
                "attempt_id": action_result["attempt_id"],
                "status": "OBSERVED",
                "evidence": {"provider_ref": "provider://receipt/1"},
            }
        if self.with_patch:
            out["state_patch"] = {"note": "patched"}
        return out


def _policy(receipt_mode: bool, *, continuation=None, terminal=lambda v, s: "BLOCKED"):
    kwargs = {}
    if receipt_mode:
        kwargs = dict(
            require_execution_receipt=True,
            execution_receipt_validator=lambda receipt, state: None,
            state_patch_validator=lambda patch, receipt, state: None,
        )
    return LoopPolicy(
        max_steps=3,
        terminal_evaluator=terminal,
        action_authorizer=lambda decision, state: None,
        blocked_continuation=continuation,
        **kwargs,
    )


def _raising_continuation(verification, state):
    raise RuntimeError("continuation source unavailable")


def _invalid_continuation(verification, state):
    return {"authority": "AIOS_CONTROL_PLANE"}  # missing required fields -> ValueError


# ---------------------------------------------------------------- H-05

@pytest.mark.parametrize("receipt_mode", [False, True], ids=["non_receipt", "receipt"])
@pytest.mark.parametrize("continuation", [_raising_continuation, _invalid_continuation],
                         ids=["raises", "invalid_mapping"])
def test_h05_failed_continuation_persists_blocked_with_repair_obligation(tmp_path, receipt_mode, continuation):
    store = WalStateStore(str(tmp_path / "state.json"))
    executor = _Executor(receipt_mode)
    policy = _policy(receipt_mode, continuation=continuation)

    result = run_durable_loop(executor, store, policy)  # must not raise

    assert executor.act_calls == 1
    persisted = store.load()
    for state in (result, persisted):
        assert state["status"] == "BLOCKED"
        assert state["block_reason"].startswith("blocked continuation failed: ")
        obligation = state["repair_obligation"]
        assert obligation["kind"] == "BLOCKED_CONTINUATION_FAILED"
        assert obligation["step"] == 1
        assert obligation["error"]
        assert state["step"] == 1 and len(state["history"]) == 1
        assert state["terminal_evidence"]["status"] == "BLOCKED"
    if receipt_mode:
        assert "in_flight_attempt" not in persisted  # OBSERVED receipt closed the intent
        assert obligation["effect_id"] == persisted["history"][0]["verification"]["receipt"]["effect_id"]
        assert obligation["attempt_id"] == persisted["history"][0]["verification"]["receipt"]["attempt_id"]


@pytest.mark.parametrize("receipt_mode", [False, True], ids=["non_receipt", "receipt"])
def test_h05_rerun_after_failed_continuation_never_acts_again(tmp_path, receipt_mode):
    path = str(tmp_path / "state.json")
    executor = _Executor(receipt_mode)
    policy = _policy(receipt_mode, continuation=_raising_continuation)

    run_durable_loop(executor, WalStateStore(path), policy)
    second = run_durable_loop(executor, WalStateStore(path), policy)  # fresh store = restart

    assert executor.act_calls == 1
    assert second["status"] == "BLOCKED"
    assert second["repair_obligation"]["kind"] == "BLOCKED_CONTINUATION_FAILED"


def test_h05_repair_obligation_cannot_be_forged_or_cleared_by_state_patch(tmp_path):
    class _PatchExecutor(_Executor):
        def verify(self, action_result, state):
            return {"status": "OBSERVED", "state_patch": {"repair_obligation": None}}

    store = MemoryStateStore()
    result = run_durable_loop(_PatchExecutor(False), store, _policy(False, terminal=lambda v, s: "PASS"))
    assert result["status"] == "BLOCKED"
    assert "protected fields" in result["block_reason"]


# ---------------------------------------------------------------- H-08

class _Crash(BaseException):
    """Models abrupt process death: escapes the loop's ``except Exception``."""


def _crash_in_terminal_evaluator(verification, state):
    raise _Crash("process died after receipt validation, before step commit")


def test_h08_receipt_bound_without_state_patch_before_step_commit(tmp_path):
    store = WalStateStore(str(tmp_path / "state.json"))
    executor = _Executor(True, with_patch=False)
    with pytest.raises(_Crash):
        run_durable_loop(executor, store, _policy(True, terminal=_crash_in_terminal_evaluator))

    persisted = store.load()
    intent = persisted["in_flight_attempt"]
    assert intent["status"] == "RECEIPT_VALIDATED"
    assert intent["validated_receipt"]["status"] == "OBSERVED"
    assert intent["validated_receipt"]["effect_id"] == intent["effect_id"]
    assert intent["validated_state_patch"] == {}
    assert executor.act_calls == 1


def test_h08_crash_restart_recovers_from_durable_receipt_without_repeating_effect(tmp_path):
    path = str(tmp_path / "state.json")
    executor = _Executor(True, with_patch=False)
    with pytest.raises(_Crash):
        run_durable_loop(executor, WalStateStore(path), _policy(True, terminal=_crash_in_terminal_evaluator))

    policy = _policy(True, terminal=lambda v, s: "PASS")
    restarted = run_durable_loop(executor, WalStateStore(path), policy)
    assert restarted["status"] == "BLOCKED"          # unresolved in-flight: never replay
    assert executor.act_calls == 1

    durable_receipt = WalStateStore(path).load()["in_flight_attempt"]["validated_receipt"]
    reconciled = reconcile_in_flight_attempt(
        WalStateStore(path), policy, durable_receipt, authorizer=lambda intent, receipt: None)
    assert reconciled["status"] == "PASS"
    assert reconciled["step"] == 1 and len(reconciled["history"]) == 1
    assert "in_flight_attempt" not in reconciled
    assert executor.act_calls == 1


def test_h08_patch_path_unchanged_still_binds_and_applies_patch(tmp_path):
    store = WalStateStore(str(tmp_path / "state.json"))
    executor = _Executor(True, with_patch=True)
    result = run_durable_loop(executor, store, _policy(True, terminal=lambda v, s: "PASS"))
    assert result["status"] == "PASS"
    assert result["note"] == "patched"
    assert "in_flight_attempt" not in result
    assert executor.act_calls == 1


def _child_crash_main(state_path: str, marker: str) -> None:
    """Child process: run one receipt step, then die hard (os._exit) before the step commit."""
    def die(verification, state):
        os._exit(137)

    run_durable_loop(_Executor(True, marker=Path(marker)), WalStateStore(state_path), _policy(True, terminal=die))
    os._exit(3)  # unreachable when the crash point is hit


def test_h08_real_process_kill_after_receipt_never_repeats_effect(tmp_path):
    state_path, marker = tmp_path / "state.json", tmp_path / "effects.log"
    code = ("import sys; from tests.test_harness_h05_h08 import _child_crash_main; "
            "_child_crash_main(sys.argv[1], sys.argv[2])")
    proc = subprocess.run([sys.executable, "-c", code, str(state_path), str(marker)],
                          cwd=REPO, capture_output=True, text=True, timeout=120)
    assert proc.returncode == 137, proc.stderr[-2000:]
    assert marker.read_text(encoding="utf-8").splitlines() == ["act-step-0"]

    store = WalStateStore(str(state_path))
    intent = store.load()["in_flight_attempt"]
    assert intent["status"] == "RECEIPT_VALIDATED"

    executor = _Executor(True, marker=marker)
    policy = _policy(True, terminal=lambda v, s: "PASS")
    assert run_durable_loop(executor, store, policy)["status"] == "BLOCKED"
    reconciled = reconcile_in_flight_attempt(
        WalStateStore(str(state_path)), policy, intent["validated_receipt"],
        authorizer=lambda i, r: None)
    assert reconciled["status"] == "PASS"
    assert executor.act_calls == 0
    assert marker.read_text(encoding="utf-8").splitlines() == ["act-step-0"]
