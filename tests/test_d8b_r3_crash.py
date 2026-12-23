# AIOS-CONTRACT: D8b round 3 P1: real process death (SIGKILL) at each persistence boundary, then restart
# AIOS-REGRESSION: a crash between L6, anchor, WAL and snapshot writes must never yield a false PASS or lose a decision
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: SIGKILL at an instrumented point; the page cache survives, so this is NOT power-loss evidence
# AIOS-BASELINE: D8b round-2 review (crash tests were monkeypatched exceptions)
"""Each test runs the governed execution in a child process that SIGKILLs
itself at one persistence boundary (the kill is real; its position is chosen
by a wrapper), then restarts in a fresh process and checks the outcome.

What this proves: process death at that boundary. What it does not prove:
power loss or lost writes (fsync'd data and the page cache survive SIGKILL)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

CHILD = """
import json, os, signal, sys
from tests.helpers.multiproc import install_trust_anchors
install_trust_anchors()
os.environ["AIOS_ANCHOR_NAMESPACE"] = os.environ["FIXED_ANCHOR_NAMESPACE"]  # one deployment across restarts
mode, world_file, store_path, boundary, nth, verdict = sys.argv[1:7]
nth = int(nth)
import core.orchestrator as orch
import core.wal_state_store as wss
from core.anchor import GovernedAnchor
from core.wal_state_store import WalStateStore
from tests.test_ws_a_authority_state import Adapter, governed, make_world

def die():
    os.kill(os.getpid(), signal.SIGKILL)

counts = {}
def at(name):
    counts[name] = counts.get(name, 0) + 1
    return boundary == name and counts[name] == nth

def wrap(owner, attr, name, after=True):
    real = getattr(owner, attr)
    def wrapper(*a, **k):
        if not after and at(name):
            die()
        result = real(*a, **k)
        if after and at(name):
            die()
        return result
    setattr(owner, attr, wrapper)

wrap(orch, "record_terminal_decision", "l6_decision")
wrap(GovernedAnchor, "prepare", "anchor_prepare")
wrap(GovernedAnchor, "confirm", "anchor_confirm")
wrap(GovernedAnchor, "confirm", "anchor_confirm_before", after=False)
wrap(WalStateStore, "_write_snapshot", "wal_append", after=False)  # WAL record fsynced, snapshot not yet
real_replace = os.replace
def replace(src, dst, *a, **k):
    kind = "q" if "/recovery/" in str(dst) else "snapshot"  # os is shared by all modules
    if at(kind + "_before_replace"):
        die()
    result = real_replace(src, dst, *a, **k)
    if at(kind + "_after_replace"):
        die()
    return result
wss.os.replace = replace

if mode == "run":
    world = make_world(os.path.dirname(world_file) + "/aios")
    json.dump(world, open(world_file, "w"))
else:
    world = json.load(open(world_file))
adapter = Adapter()
verifier = None if verdict == "accept" else (lambda r, s: {"verified": False, "evidence": "veto"})
result = governed(world, adapter, WalStateStore(store_path), verifier=verifier)
print(json.dumps({"status": result["status"], "reason": result.get("block_reason"), "calls": adapter.calls}))
"""


def _child(tmp_path, mode, boundary="none", nth=1, verdict="accept"):
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1",
           "FIXED_ANCHOR_NAMESPACE": os.environ["AIOS_ANCHOR_NAMESPACE"]}
    proc = subprocess.run([sys.executable, "-c", textwrap.dedent(CHILD), mode, str(tmp_path / "world.json"),
                           str(tmp_path / "s.json"), boundary, str(nth), verdict],
                          cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=120)
    if proc.returncode == -9:
        return None
    assert proc.returncode == 0, proc.stderr[-3000:]
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _anchor_record(tmp_path):
    from core.anchor import AnchorClient
    import core.effect_authority as ea
    from core.orchestrator import derive_execution_id
    world = json.loads((tmp_path / "world.json").read_text())
    return AnchorClient.from_environment().call(
        "read", store_id=ea.load_store_identity(world["aios"]),
        execution_id=derive_execution_id(world["contract_id"], world["actor"]))["record"], world


def _decision(world):
    import core.effect_authority as ea
    from core.orchestrator import derive_execution_id
    return ea.read_terminal_decision(world["aios"], derive_execution_id(world["contract_id"], world["actor"]))


# boundary, which occurrence, expected status after restart
CASES = [
    ("l6_decision", 1, "BLOCKED"),             # L6 decided PASS, L3 never terminal: no false PASS
    ("q_before_replace", 1, "BLOCKED"),        # Q temp written, not renamed, nothing anchored: L6-only, BLOCKED
    ("q_after_replace", 1, "BLOCKED"),         # Q durable, prepare never sent: stale Q is inert, BLOCKED
    ("anchor_prepare", 2, "PASS"),             # K2: terminal prepare anchored, WAL not written: rolled forward from Q
    ("wal_append", 2, "PASS"),                 # terminal WAL record durable, snapshot not: confirm on restart
    ("snapshot_before_replace", 2, "PASS"),    # temp snapshot written, not renamed
    ("snapshot_after_replace", 2, "PASS"),     # snapshot renamed, anchor not confirmed
    ("anchor_confirm_before", 2, "PASS"),      # everything local done, confirm never sent
    ("anchor_confirm", 2, "PASS"),             # confirmed, process dies before returning
]


@pytest.mark.parametrize("boundary,nth,expected", CASES)
def test_sigkill_at_each_persistence_boundary_then_restart(tmp_path, boundary, nth, expected):
    assert _child(tmp_path, "run", boundary, nth) is None  # really killed (-9)
    resumed = _child(tmp_path, "resume")
    record, world = _anchor_record(tmp_path)
    decision = _decision(world)
    assert decision is not None and decision["status"] == "PASS"  # the L6 decision is never discarded
    if expected == "STUCK":
        # The terminal pending point cannot be aborted and the local state does
        # not hold it: fail closed (BLOCKED, anchor layer), pending kept for the
        # operator path. No false PASS, no replacement decision.
        assert resumed["status"] == "BLOCKED" and resumed["calls"] == 0, resumed
        assert resumed["reason"].startswith("GOVERNED_STATE_NOT_CONTINUOUS_WITH_ANCHOR"), resumed
        assert "terminal pending" in resumed["reason"], resumed
        assert record["pending"]["terminal_status"] == "PASS"
        assert record["committed"]["terminal_status"] is None
        again = _child(tmp_path, "resume")
        assert again["status"] == "BLOCKED" and again["calls"] == 0
        return
    assert resumed["status"] == expected, resumed
    assert resumed["calls"] == 0  # no re-dispatch after restart
    assert record["pending"] is None  # restart resolved the anchor transaction
    if expected == "BLOCKED":
        assert resumed["reason"].startswith("GOVERNED_STATE_NOT_BACKED_BY_L6"), resumed
        assert record["committed"]["terminal_status"] is None
    else:
        assert record["committed"]["terminal_status"] == "PASS"
    again = _child(tmp_path, "resume")
    assert again["status"] == expected and again["calls"] == 0  # stable across restarts


@pytest.mark.parametrize("boundary", ["wal_append", "anchor_confirm_before"])
def test_sigkill_never_promotes_an_inconclusive_execution(tmp_path, boundary):
    assert _child(tmp_path, "run", boundary, 2, verdict="veto") is None
    resumed = _child(tmp_path, "resume", verdict="accept")  # even if the verifier would now accept
    assert resumed["status"] == "INCONCLUSIVE" and resumed["calls"] == 0, resumed
    _record, world = _anchor_record(tmp_path)
    assert _decision(world)["status"] == "INCONCLUSIVE"


def test_sigkill_during_recovery_is_itself_recoverable(tmp_path):
    assert _child(tmp_path, "run", "wal_append", 2) is None
    assert _child(tmp_path, "resume", "anchor_confirm_before", 1) is None  # die while resolving the pending point
    resumed = _child(tmp_path, "resume")
    assert resumed["status"] == "PASS" and resumed["calls"] == 0
    record, _ = _anchor_record(tmp_path)
    assert record["pending"] is None and record["committed"]["terminal_status"] == "PASS"


RACE = """
import json, os, sys, time
from tests.helpers.multiproc import install_trust_anchors
install_trust_anchors()
os.environ["AIOS_ANCHOR_NAMESPACE"] = os.environ["FIXED_ANCHOR_NAMESPACE"]
world_file, store_path, go = sys.argv[1:4]
from core.wal_state_store import WalStateStore
from tests.test_ws_a_authority_state import Adapter, governed
world = json.load(open(world_file))
while not os.path.exists(go):
    time.sleep(0.002)
adapter = Adapter()
try:
    result = governed(world, adapter, WalStateStore(store_path))
    print(json.dumps({"status": result["status"], "calls": adapter.calls}))
except Exception as exc:
    print(json.dumps({"status": "EXC", "error": f"{type(exc).__name__}: {exc}"[:300], "calls": adapter.calls}))
"""


def test_two_runtime_processes_racing_one_execution_never_double_dispatch(tmp_path):
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1",
           "FIXED_ANCHOR_NAMESPACE": os.environ["AIOS_ANCHOR_NAMESPACE"]}
    from tests.test_ws_a_authority_state import make_world
    world = make_world(tmp_path / "aios")
    (tmp_path / "world.json").write_text(json.dumps(world))
    go = tmp_path / "go"
    procs = [subprocess.Popen([sys.executable, "-c", textwrap.dedent(RACE), str(tmp_path / "world.json"),
                               str(tmp_path / "s.json"), str(go)], cwd=str(ROOT), env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(2)]
    time.sleep(0.5)
    go.touch()
    outs = []
    for p in procs:
        out, err = p.communicate(timeout=120)
        assert p.returncode == 0, err[-2000:]
        outs.append(json.loads(out.strip().splitlines()[-1]))
    assert sum(o["calls"] for o in outs) <= 1, outs  # one provider dispatch at most
    final = _child(tmp_path, "resume")
    assert final["calls"] == 0 and final["status"] in ("PASS", "BLOCKED"), final
    record, _ = _anchor_record(tmp_path)
    assert record["pending"] is None


# --- D8b v4.2 (A): recovery bundle Q at K2 -------------------------------------

def _q_path(world):
    from core.orchestrator import derive_execution_id
    from core.recovery_bundle import bundle_path
    return Path(bundle_path(world["aios"], derive_execution_id(world["contract_id"], world["actor"])))


def _k2(tmp_path):
    assert _child(tmp_path, "run", "anchor_prepare", 2) is None
    record, world = _anchor_record(tmp_path)
    assert record["pending"]["terminal_status"] == "PASS"
    q = _q_path(world)
    assert q.exists()
    return world, q


def _assert_stuck(tmp_path, why):
    resumed = _child(tmp_path, "resume")
    assert resumed["status"] == "BLOCKED" and resumed["calls"] == 0, resumed
    assert resumed["reason"].startswith("GOVERNED_STATE_NOT_CONTINUOUS_WITH_ANCHOR"), resumed
    assert "cannot be recovered" in resumed["reason"] and why in resumed["reason"], resumed
    assert "operator path" in resumed["reason"]
    record, world = _anchor_record(tmp_path)
    assert record["pending"]["terminal_status"] == "PASS"       # never aborted
    assert record["committed"]["terminal_status"] is None       # never confirmed without the exact record
    assert _decision(world)["status"] == "PASS"                 # L6 untouched, no replacement decision


def _tamper(q, change):
    data = json.loads(q.read_text())
    change(data)
    from core.recovery_bundle import bundle_digest
    data["bundle_digest"] = bundle_digest(data)  # attacker recomputes Q's own digest
    q.write_text(json.dumps(data))
    os.chmod(q, 0o600)


def test_k2_missing_q_is_stuck_until_the_exact_bundle_is_restored(tmp_path):
    world, q = _k2(tmp_path)
    saved = q.read_bytes()
    q.unlink()
    _assert_stuck(tmp_path, "missing")
    q.write_bytes(saved)  # operator path: restore the exact bundle
    os.chmod(q, 0o600)
    resumed = _child(tmp_path, "resume")
    assert resumed["status"] == "PASS" and resumed["calls"] == 0, resumed
    assert not q.exists()


def test_k2_corrupt_q_is_stuck(tmp_path):
    _world, q = _k2(tmp_path)
    q.write_bytes(q.read_bytes()[:-7])
    _assert_stuck(tmp_path, "corrupt")


def test_k2_q_with_a_stale_digest_is_stuck(tmp_path):
    _world, q = _k2(tmp_path)
    data = json.loads(q.read_text())
    data["wal_head"] = "0" * 64
    q.write_text(json.dumps(data))
    _assert_stuck(tmp_path, "digest")


@pytest.mark.parametrize("change,why", [
    (lambda d: d["source_point"].update(version=0), "another anchored point"),
    (lambda d: d.update(execution_id="EX-" + "e" * 64), "another store or execution"),
    (lambda d: d["wal_record"]["payload"]["state"].update(note="swapped"), "WAL target"),
    (lambda d: d["decision"].update(status="BLOCKED"), "decision"),
    (lambda d: d.update(evidence_bundle_digest="f" * 64), "evidence"),
])
def test_k2_replayed_or_forged_q_is_stuck(tmp_path, change, why):
    _world, q = _k2(tmp_path)
    _tamper(q, change)
    _assert_stuck(tmp_path, why)


def test_k2_q_cannot_recreate_a_missing_l6_decision(tmp_path):
    import core.effect_authority as ea
    from core.orchestrator import derive_execution_id
    world, _q = _k2(tmp_path)
    (Path(world["aios"]) / ea.TERMINAL_DECISION_DIR
     / (derive_execution_id(world["contract_id"], world["actor"]) + ".json")).unlink()
    resumed = _child(tmp_path, "resume")
    assert resumed["status"] == "BLOCKED" and resumed["calls"] == 0, resumed
    record, world = _anchor_record(tmp_path)
    assert record["pending"]["terminal_status"] == "PASS" and _decision(world) is None


def test_sigkill_during_q_recovery_is_itself_recoverable(tmp_path):
    world, q = _k2(tmp_path)
    assert _child(tmp_path, "resume", "wal_append", 1) is None  # die after the recovered WAL record
    resumed = _child(tmp_path, "resume")
    assert resumed["status"] == "PASS" and resumed["calls"] == 0, resumed
    record, _ = _anchor_record(tmp_path)
    assert record["pending"] is None and record["committed"]["terminal_status"] == "PASS"
    assert not q.exists()


def test_q_is_removed_after_a_normal_terminal_confirm(tmp_path):
    assert _child(tmp_path, "run")["status"] == "PASS"
    _record, world = _anchor_record(tmp_path)
    assert not _q_path(world).exists()
