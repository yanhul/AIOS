# AIOS-CONTRACT: D8b-E WAL chain survives real process death and concurrent writer processes
# AIOS-REGRESSION: A crash or a second writer process could leave a broken or forked WAL chain
# AIOS-OWNER: AIOS control-plane durable execution
# AIOS-COVERAGE-GAP: Process death only (os._exit); power loss / lost page cache is not exercised
# AIOS-BASELINE: D8b-B v2 chained WAL
"""Real child processes: crash inside append, torn writes, concurrent API writers.

A crash is simulated with ``os._exit`` at a chosen point inside the child; the
kernel page cache survives, so this models process death, not power loss.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from core.durable_wal import WAL_GENESIS, DurableTransitionLog
from core.wal_state_store import WalStateStore

ROOT = Path(__file__).resolve().parents[1]


def _run(code, *args, wait=True):
    env = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONDONTWRITEBYTECODE": "1"}
    proc = subprocess.Popen([sys.executable, "-c", textwrap.dedent(code), *map(str, args)],
                            cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if not wait:
        return proc
    out, err = proc.communicate(timeout=120)
    return proc.returncode, out.decode(), err.decode()


def _assert_valid_chain(path, expected):
    replay = DurableTransitionLog(str(path)).replay()
    rows = [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]
    assert [r["sequence"] for r in replay.records] == list(range(1, expected + 1))
    assert rows[0]["prev"] == WAL_GENESIS
    assert all(b["prev"] == a["checksum"] for a, b in zip(rows, rows[1:]))
    assert len({r["wal_id"] for r in rows}) == 1
    return replay


CRASH_AT_FSYNC = """
import os, sys
from core.durable_wal import DurableTransitionLog
path, target = sys.argv[1], int(sys.argv[2])
wal = DurableTransitionLog(path)
for i in range(3):
    wal.append(transition="T", payload={"i": i})
real, count = os.fsync, [0]
def crashing(fd):
    count[0] += 1
    if count[0] == target:
        os._exit(9)
    real(fd)
os.fsync = crashing
wal.append(transition="T", payload={"i": 3})
os._exit(0)
"""


@pytest.mark.parametrize("target", [1, 2])
def test_process_death_at_each_fsync_of_an_append_keeps_a_valid_chain(tmp_path, target):
    path = tmp_path / "journal.wal"
    code, _, err = _run(CRASH_AT_FSYNC, path, target)
    assert code == 9, err
    _assert_valid_chain(path, 4)  # bytes reached the page cache before the fsync
    DurableTransitionLog(str(path)).append(transition="T", payload={"after": True})
    _assert_valid_chain(path, 5)


TORN_WRITE = """
import os, sys
from core.durable_wal import DurableTransitionLog
path, cut = sys.argv[1], int(sys.argv[2])
wal = DurableTransitionLog(path)
for i in range(3):
    wal.append(transition="T", payload={"i": i})
real_fdopen = os.fdopen
class Torn:
    def __init__(self, fh): self.fh = fh
    def __enter__(self): return self
    def __exit__(self, *a): return False
    def write(self, data):
        self.fh.write(data[:cut] if cut >= 0 else data[:-1])
        self.fh.flush()
        os._exit(9)
def torn_fdopen(fd, mode="r", *a, **k):
    fh = real_fdopen(fd, mode, *a, **k)
    return Torn(fh) if "a" in mode and "+" not in mode else fh
os.fdopen = torn_fdopen
wal.append(transition="T", payload={"i": 3})
os._exit(0)
"""


@pytest.mark.parametrize("cut,kept,dropped", [(1, 3, 1), (40, 3, 1), (-1, 4, 0)])
def test_torn_append_by_a_dying_process_is_dropped_and_the_chain_continues(tmp_path, cut, kept, dropped):
    """A partial record is dropped; a complete record missing only its newline is kept."""
    path = tmp_path / "journal.wal"
    code, _, err = _run(TORN_WRITE, path, cut)
    assert code == 9, err
    replay = DurableTransitionLog(str(path)).replay()
    assert (len(replay.records), replay.dropped_tail_records) == (kept, dropped)
    DurableTransitionLog(str(path)).append(transition="T", payload={"recovered": True})
    replay = _assert_valid_chain(path, kept + 1)
    assert replay.records[-1]["payload"] == {"recovered": True}


CONCURRENT_APPENDS = """
import os, sys, time
from core.durable_wal import DurableTransitionLog
path, go, who, n = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
while not os.path.exists(go):
    time.sleep(0.005)
wal = DurableTransitionLog(path)
for i in range(n):
    wal.append(transition="T", payload={"who": who, "i": i})
"""


def test_concurrent_writer_processes_produce_one_valid_chain(tmp_path):
    path, go = tmp_path / "journal.wal", tmp_path / "go"
    procs = [_run(CONCURRENT_APPENDS, path, go, w, 25, wait=False) for w in range(4)]
    time.sleep(0.3)
    go.touch()
    for proc in procs:
        _, err = proc.communicate(timeout=120)
        assert proc.returncode == 0, err.decode()
    replay = _assert_valid_chain(path, 100)
    per = {}
    for r in replay.records:
        per.setdefault(r["payload"]["who"], []).append(r["payload"]["i"])
    assert per == {str(w): list(range(25)) for w in range(4)}


CAS_INCREMENTS = """
import os, sys, time
from core.wal_state_store import StateVersionConflict, WalStateStore
path, go, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
while not os.path.exists(go):
    time.sleep(0.005)
store = WalStateStore(path)
done = 0
while done < n:
    state, version = store.load_versioned()
    try:
        store.save_if({"n": (state or {"n": 0})["n"] + 1}, version)
        done += 1
    except StateVersionConflict:
        pass
"""


def test_cross_process_cas_loses_no_update(tmp_path):
    path, go = tmp_path / "state.json", tmp_path / "go"
    procs = [_run(CAS_INCREMENTS, path, go, 10, wait=False) for _ in range(4)]
    time.sleep(0.3)
    go.touch()
    for proc in procs:
        _, err = proc.communicate(timeout=120)
        assert proc.returncode == 0, err.decode()
    store = WalStateStore(str(path))
    assert store.load() == {"n": 40}
    _assert_valid_chain(store.wal_path, 40)


KILL_DURING_LOOP = """
import sys
from core.durable_wal import DurableTransitionLog
wal = DurableTransitionLog(sys.argv[1])
i = 0
while True:
    wal.append(transition="T", payload={"i": i})
    i += 1
"""


def test_sigkill_during_continuous_appends_leaves_a_recoverable_chain(tmp_path):
    path = tmp_path / "journal.wal"
    proc = _run(KILL_DURING_LOOP, path, wait=False)
    deadline = time.time() + 30
    while time.time() < deadline and (not path.exists() or path.stat().st_size < 5000):
        time.sleep(0.02)
    proc.kill()
    proc.communicate(timeout=30)
    replay = DurableTransitionLog(str(path)).replay()
    count = len(replay.records)
    assert count > 0
    DurableTransitionLog(str(path)).append(transition="T", payload={"after": True})
    _assert_valid_chain(path, count + 1)


HOLD_LOCK_AND_DIE = """
import os, sys, time
from core.durable_wal import DurableTransitionLog, _ProcessFileLock
path, ready = sys.argv[1], sys.argv[2]
wal = DurableTransitionLog(path)
wal.append(transition="T", payload={"i": 0})
lock = _ProcessFileLock(path)
lock.__enter__()
open(ready, "w").close()
time.sleep(60)
"""


def test_process_killed_while_holding_the_lock_does_not_wedge_the_wal(tmp_path):
    path, ready = tmp_path / "journal.wal", tmp_path / "ready"
    proc = _run(HOLD_LOCK_AND_DIE, path, ready, wait=False)
    deadline = time.time() + 30
    while not ready.exists() and time.time() < deadline:
        time.sleep(0.02)
    assert ready.exists()
    proc.kill()  # SIGKILL with the flock held: the kernel releases it
    proc.communicate(timeout=30)
    DurableTransitionLog(str(path)).append(transition="T", payload={"after": True})
    _assert_valid_chain(path, 2)
