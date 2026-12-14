"""R1: exclusive execution lock per delegated cgroup domain. Real flock, real processes."""
import multiprocessing
import os
import signal
import time

import pytest

from core.eea import UNKNOWN, runlock


def _dirs(tmp_path):
    lk = tmp_path / "locks"
    lk.mkdir(mode=0o700)
    units = tmp_path / "units"
    units.mkdir()
    return str(lk), str(units)


def _hold(lock_dir, units, ready, stop):
    lock = runlock.RunLock(lock_dir, "/sys/fs/cgroup/eea-delegated", run_id="holder", units_dir=units,
                           populated=lambda leaf: False)
    lock.acquire()
    ready.set()
    stop.wait(30)


def test_second_run_on_same_domain_refused_before_execution(tmp_path):
    lock_dir, units = _dirs(tmp_path)
    ctx = multiprocessing.get_context("fork")
    ready, stop = ctx.Event(), ctx.Event()
    p = ctx.Process(target=_hold, args=(lock_dir, units, ready, stop))
    p.start()
    try:
        assert ready.wait(10)
        other = runlock.RunLock(lock_dir, "/sys/fs/cgroup/eea-delegated", run_id="second", units_dir=units,
                                populated=lambda leaf: False)
        with pytest.raises(runlock.RunLockError) as ei:
            other.acquire()
        assert ei.value.status == UNKNOWN and "in use by another run" in str(ei.value) and '"holder"' in str(ei.value)
        # a different domain is independent
        runlock.RunLock(lock_dir, "/sys/fs/cgroup/other", run_id="x", units_dir=units,
                        populated=lambda leaf: False).acquire()
    finally:
        stop.set()
        p.join(10)


def test_crashed_holder_releases_lock_and_leftovers_are_drained(tmp_path):
    lock_dir, units = _dirs(tmp_path)
    ctx = multiprocessing.get_context("fork")
    ready, stop = ctx.Event(), ctx.Event()
    p = ctx.Process(target=_hold, args=(lock_dir, units, ready, stop))
    p.start()
    assert ready.wait(10)
    os.kill(p.pid, signal.SIGKILL)  # crash: no release() runs
    p.join(10)
    leaf = os.path.join(units, "u0000")
    os.mkdir(leaf)
    state = {"populated": True, "killed": []}

    def kill(lf):
        state["killed"].append(lf)
        state["populated"] = False  # cgroup.kill emptied it
    lock = runlock.RunLock(lock_dir, "/sys/fs/cgroup/eea-delegated", run_id="next", units_dir=units,
                           populated=lambda lf: state["populated"], kill=kill)
    info = lock.acquire()
    assert state["killed"] == [leaf] and not os.path.exists(leaf) and info["domain"].endswith("eea-delegated")
    lock.release()


def test_leftover_that_cannot_be_killed_refuses_run_and_lock_is_not_kept(tmp_path):
    lock_dir, units = _dirs(tmp_path)
    os.mkdir(os.path.join(units, "u0000"))
    lock = runlock.RunLock(lock_dir, "/d", run_id="r", units_dir=units, drain_timeout_s=0.2,
                           populated=lambda lf: True, kill=lambda lf: None)
    with pytest.raises(runlock.RunLockError, match="leftover units still populated"):
        lock.acquire()
    # refused acquisition did not keep the lock: a later run can try again once the domain is clean
    ok = runlock.RunLock(lock_dir, "/d", run_id="r2", units_dir=units, populated=lambda lf: False)
    ok.acquire()
    ok.release()


def test_release_refused_while_descendants_remain(tmp_path):
    lock_dir, units = _dirs(tmp_path)
    state = {"populated": False}
    lock = runlock.RunLock(lock_dir, "/d", run_id="r", units_dir=units, drain_timeout_s=0.2,
                           populated=lambda lf: state["populated"], kill=lambda lf: None)
    lock.acquire()
    os.mkdir(os.path.join(units, "u0001"))
    state["populated"] = True
    with pytest.raises(runlock.RunLockError, match="lock kept"):
        lock.release()
    other = runlock.RunLock(lock_dir, "/d", run_id="r2", units_dir=units, populated=lambda lf: False)
    with pytest.raises(runlock.RunLockError, match="in use by another run"):
        other.acquire()  # still held: descendants remain
    state["populated"] = False
    lock.release()
    other.acquire()
    other.release()


def test_lock_directory_and_file_checks(tmp_path):
    bad = tmp_path / "open"
    bad.mkdir(mode=0o755)
    bad.chmod(0o755)
    with pytest.raises(runlock.RunLockError, match="0700"):
        runlock.RunLock(str(bad), "/d", run_id="r")
    lock_dir, units = _dirs(tmp_path)
    target = tmp_path / "elsewhere"
    target.write_text("")
    os.symlink(target, os.path.join(lock_dir, runlock.lock_name("/d")))  # planted symlink
    with pytest.raises(OSError):
        runlock.RunLock(lock_dir, "/d", run_id="r", units_dir=units, populated=lambda lf: False).acquire()


def test_real_cgroup_leftover_killed_before_acquire(tmp_path):
    """Root CI job: a real process left in a real leaf (simulated crash) is killed by cgroup.kill."""
    from core.eea import selftest
    from core.eea.cgroup import Delegation
    root = os.environ.get(selftest.CGROUP_ENV)
    if os.geteuid() != 0 or not root:
        (pytest.fail if os.environ.get("AIOS_REQUIRE_OS_SANDBOX") == "1" else pytest.skip)(
            "needs root and a delegated cgroup v2 subtree")
    d = Delegation(root)
    d.setup()
    leaf, _ = d.create_leaf(f"stale-{os.getpid()}", {"pids_max": 8, "memory_max": 64 << 20, "memory_swap_max": 0,
                                                     "memory_oom_group": 0, "cpu_max": "10000 100000"})
    pid = os.fork()
    if pid == 0:
        time.sleep(60)
        os._exit(0)
    with open(os.path.join(leaf, "cgroup.procs"), "w") as fh:
        fh.write(str(pid))
    lock_dir, _ = _dirs(tmp_path)
    lock = runlock.RunLock(lock_dir, root, run_id="after-crash")
    lock.acquire()
    _, status = os.waitpid(pid, 0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
    assert not os.path.exists(leaf)
    lock.release()
