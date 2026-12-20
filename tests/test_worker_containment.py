"""PROC-TREE-01: adversarial containment tests for AgentRepairWorker.test (Linux).

Liveness is checked from the host by a unique marker in each hostile process's argv, never by a
pid the sandbox reports (sandbox pids belong to a different PID namespace).
"""
import json
import os
import signal
import subprocess
import sys
import textwrap
import threading
import time
import uuid
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux namespaces")

from core.agent_repair_worker import AgentRepairWorker, WorkerCancelled, WorkerContainmentError  # noqa: E402
from core.worker_containment import ContainmentLimits  # noqa: E402

PY = sys.executable


def _marker() -> str:
    return f"aios-proctree-{uuid.uuid4().hex}"


def _m(marker: str) -> str:
    """Python expression for the marker that does not contain it literally (so only the
    process that receives it in argv matches, not the parent whose -c code builds it)."""
    return f"({marker[:12]!r} + {marker[12:]!r})"


def _host_pids_with(marker: str) -> list[int]:
    found = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        try:
            raw = Path(f"/proc/{entry}/cmdline").read_bytes()
        except OSError:
            continue
        if marker.encode() in raw:
            found.append(int(entry))
    return found


def _wait_for(marker: str, present: bool, timeout: float = 5.0) -> list[int]:
    end = time.monotonic() + timeout
    while True:
        pids = _host_pids_with(marker)
        if bool(pids) == present or time.monotonic() > end:
            return pids
        time.sleep(0.05)


def _kill_marker(marker: str) -> None:
    for pid in _host_pids_with(marker):
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _worker(tmp_path, code: str, timeout: int = 2, **limits) -> AgentRepairWorker:
    cmd = (PY, "-c", textwrap.dedent(code))
    return AgentRepairWorker(str(tmp_path), object(), allowed_test_commands=(cmd,), timeout_seconds=timeout,
                             containment_limits=ContainmentLimits(**limits) if limits else None)


SLEEPER = "import sys, time; time.sleep(60)"  # argv[1:] carries the marker


def _spawn_line(marker: str, how: str) -> str:
    """Code that leaves a marked sleeper behind using a given escape technique."""
    return {
        "setsid": f"subprocess.Popen([sys.executable, '-c', {SLEEPER!r}, {_m(marker)}], start_new_session=True)",
        "double_fork": textwrap.dedent(f"""
            if os.fork() == 0:
                os.setsid()
                if os.fork() == 0:
                    os.execv(sys.executable, [sys.executable, '-c', {SLEEPER!r}, {_m(marker)}])
                os._exit(0)
            os.wait()"""),
        "ignore_signals": f"subprocess.Popen([sys.executable, '-c', 'import signal, time\\n"
                          f"for s in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT): signal.signal(s, signal.SIG_IGN)\\n"
                          f"time.sleep(60)', {_m(marker)}], start_new_session=True)",
    }[how]


# ---------------------------------------------------------------------------- tree termination

@pytest.mark.parametrize("how", ["setsid", "double_fork", "ignore_signals"])
def test_descendant_is_killed_at_timeout(tmp_path, how):
    marker = _marker()
    code = f"import os, subprocess, sys, time\n{_spawn_line(marker, how)}\nprint('spawned', flush=True)\ntime.sleep(60)\n"
    try:
        started = time.monotonic()
        result = _worker(tmp_path, code, timeout=2).test()
        assert time.monotonic() - started < 15
        assert result.status == "FAIL"
        r = result.details["results"][0]
        assert r["outcome"] == "timeout" and r["returncode"] is None
        assert r["containment"]["cleanup"]["verified"] is True
        assert r["containment"]["terminated_by"] == "wall_clock_timeout"
        assert _host_pids_with(marker) == [], f"{how} descendant survived the worker timeout"
    finally:
        _kill_marker(marker)


@pytest.mark.parametrize("how", ["setsid", "double_fork"])
def test_background_descendant_is_killed_when_command_exits(tmp_path, how):
    marker = _marker()
    code = (f"import os, subprocess, sys, time\n{_spawn_line(marker, how)}\n"
            "time.sleep(0.5)\nprint('leaving a daemon behind')\n")
    try:
        result = _worker(tmp_path, code, timeout=30).test()
        assert result.status == "PASS"
        assert result.details["results"][0]["containment"]["cleanup"]["verified"] is True
        assert _host_pids_with(marker) == []
    finally:
        _kill_marker(marker)


def test_cancellation_kills_the_tree(tmp_path):
    marker = _marker()
    code = f"import os, subprocess, sys, time\n{_spawn_line(marker, 'double_fork')}\ntime.sleep(60)\n"
    worker = _worker(tmp_path, code, timeout=60)
    errors = []

    def run():
        try:
            worker.test()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    t = threading.Thread(target=run)
    try:
        t.start()
        assert _wait_for(marker, True), "hostile descendant never started"
        worker.cancel()
        t.join(20)
        assert not t.is_alive()
        assert len(errors) == 1 and isinstance(errors[0], WorkerCancelled)
        assert _host_pids_with(marker) == []
    finally:
        _kill_marker(marker)


def test_tree_dies_when_the_worker_process_itself_is_killed(tmp_path):
    """Crash of the AIOS process: PDEATHSIG chain (supervisor -> init) tears down the namespace."""
    marker = _marker()
    inner = f"import os, subprocess, sys, time\n{_spawn_line(marker, 'setsid')}\ntime.sleep(60)\n"
    driver = textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(Path(__file__).resolve().parents[1])!r})
        from core.agent_repair_worker import AgentRepairWorker
        cmd = (sys.executable, '-c', {inner!r})
        AgentRepairWorker({str(tmp_path)!r}, object(), allowed_test_commands=(cmd,), timeout_seconds=60).test()
    """)
    proc = subprocess.Popen([PY, "-c", driver], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert _wait_for(marker, True, 15), "hostile descendant never started"
        proc.kill()
        proc.wait()
        assert _wait_for(marker, False, 10) == [], "descendant survived the death of the worker process"
    finally:
        proc.kill()
        _kill_marker(marker)


def test_sandbox_cannot_see_or_signal_host_processes(tmp_path):
    code = f"""
        import os
        procs = sorted(int(p) for p in os.listdir('/proc') if p.isdigit())
        assert procs[0] == 1 and max(procs) < 64, procs
        try:
            os.kill({os.getpid()}, 0)
        except ProcessLookupError:
            pass
        else:
            raise SystemExit('host parent is signalable')
        assert not os.path.exists('/proc/{os.getpid()}/environ')
    """
    assert _worker(tmp_path, code, timeout=30).test().status == "PASS"


# ---------------------------------------------------------------------------- resource limits

def test_process_exhaustion_is_bounded(tmp_path):
    marker = _marker()
    code = f"""
        import os, sys, time
        n = 0
        for _ in range(400):
            try:
                pid = os.fork()
            except OSError:
                break
            if pid == 0:
                os.execv(sys.executable, [sys.executable, '-c', {SLEEPER!r}, {_m(marker)}])
            n += 1
        print('forked', n, flush=True)
        time.sleep(60)
    """
    try:
        result = _worker(tmp_path, code, timeout=6, max_processes=32).test()
        r = result.details["results"][0]
        forked = int(r["stdout_tail"].split()[-1])
        assert 0 < forked <= 32, forked
        assert r["containment"]["enforcement"]["process_count"].startswith("cgroup_")
        assert _host_pids_with(marker) == []
    finally:
        _kill_marker(marker)


def test_memory_exhaustion_is_bounded(tmp_path):
    code = """
        try:
            blob = bytearray(1 << 30)
        except MemoryError:
            print('MemoryError')
        else:
            raise SystemExit('allocated 1 GiB under a 256 MiB limit')
    """
    result = _worker(tmp_path, code, timeout=30, address_space_bytes=256 << 20).test()
    assert result.status == "PASS", result.details
    assert "MemoryError" in result.details["results"][0]["stdout_tail"]


def test_cpu_exhaustion_is_bounded(tmp_path):
    started = time.monotonic()
    result = _worker(tmp_path, "while True:\n    pass\n", timeout=30, cpu_seconds=1).test()
    r = result.details["results"][0]
    assert result.status == "FAIL"
    assert r["returncode"] in (-signal.SIGXCPU, -signal.SIGKILL), r
    assert time.monotonic() - started < 15


@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_unbounded_output_is_capped_and_terminates_the_tree(tmp_path, stream):
    marker = _marker()
    code = f"""
        import os, subprocess, sys
        {_spawn_line(marker, 'setsid')}
        chunk = b'x' * 65536
        while True:
            sys.{stream}.buffer.write(chunk)
    """
    try:
        started = time.monotonic()
        result = _worker(tmp_path, code, timeout=60, **{f"max_{stream}_bytes": 1 << 20}).test()
        r = result.details["results"][0]
        assert result.status == "FAIL" and r["outcome"] == f"{stream}_limit"
        assert r["output_truncated"] is True
        assert time.monotonic() - started < 20
        assert r["containment"]["cleanup"]["verified"] is True
        assert _host_pids_with(marker) == []
    finally:
        _kill_marker(marker)


def test_scratch_disk_and_file_size_are_bounded(tmp_path):
    code = """
        import errno, os
        try:
            for i in range(64):  # many 1 MiB files: below the per-file limit, above the tmpfs size
                with open(os.path.join(os.environ['HOME'], f'fill{i}'), 'wb') as fh:
                    fh.write(b'x' * (1 << 20))
        except OSError as exc:
            assert exc.errno == errno.ENOSPC, exc
        else:
            raise SystemExit('scratch tmpfs not bounded')
        try:
            with open('big.bin', 'wb') as fh:
                fh.write(b'y' * (8 << 20))
        except OSError as exc:
            assert exc.errno == errno.EFBIG, exc
        else:
            raise SystemExit('file size not bounded')
        print('bounded')
    """
    result = _worker(tmp_path, code, timeout=30, scratch_bytes=4 << 20, file_size_bytes=2 << 20).test()
    assert result.status == "PASS", result.details["results"][0]["stderr_tail"]
    assert not (tmp_path / "big.bin").exists(), "worktree write reached the host"


# ---------------------------------------------------------------------------- residue

def test_no_workspace_residue_after_termination(tmp_path):
    marker = _marker()
    residue = tmp_path / "residue.log"
    writer = (f"import os, time\nfh = open({str(residue)!r}, 'a')\n"
              "while True:\n    fh.write(str(time.time()) + chr(10)); fh.flush(); time.sleep(0.02)")
    code = f"""
        import os, subprocess, sys, time
        open(os.path.join(os.environ['HOME'], 'scratch-file'), 'w').write('x')
        print(os.environ['HOME'], flush=True)
        subprocess.Popen([sys.executable, '-c', {writer!r}, {_m(marker)}], start_new_session=True)
        time.sleep(60)
    """
    try:
        result = _worker(tmp_path, code, timeout=2).test()
        r = result.details["results"][0]
        scratch = r["stdout_tail"].strip().splitlines()[0]
        assert not os.path.exists(scratch), "scratch HOME left behind"
        assert r["containment"]["cleanup"]["scratch_removed"] is True
        # the writer appended to the worktree overlay only: nothing reaches the host worktree,
        # during or after the run, and nothing keeps running
        time.sleep(1.0)
        assert not residue.exists(), "a sandboxed write reached the host worktree"
        assert _host_pids_with(marker) == []
    finally:
        _kill_marker(marker)


# ---------------------------------------------------------------------------- controls

def test_positive_control_normal_command_completes(tmp_path):
    code = """
        import os, subprocess, sys
        out = subprocess.run([sys.executable, '-c', 'print(6 * 7)'], capture_output=True, text=True).stdout
        assert out.strip() == '42'
        assert os.path.isdir(os.environ['HOME'])
        print('ok')
    """
    result = _worker(tmp_path, code, timeout=30).test()
    assert result.status == "PASS"
    r = result.details["results"][0]
    assert r["returncode"] == 0 and r["stdout_tail"].strip() == "ok"
    assert r["containment"]["cleanup"]["verified"] is True


def test_exit_code_is_reported(tmp_path):
    result = _worker(tmp_path, "raise SystemExit(3)", timeout=30).test()
    assert result.status == "FAIL" and result.details["results"][0]["returncode"] == 3


def test_fail_closed_when_the_sandbox_is_unavailable(tmp_path, monkeypatch):
    marker = tmp_path / "ran"
    worker = _worker(tmp_path, f"open({str(marker)!r}, 'w').write('ran')", timeout=30)
    monkeypatch.setenv("AIOS_WORKER_CGROUP_V2_PARENT", str(tmp_path / "no-such-cgroup"))
    with pytest.raises(WorkerContainmentError, match="sandbox unavailable"):
        worker.test()
    assert not marker.exists(), "command ran without containment"


def test_fail_closed_on_non_linux(tmp_path, monkeypatch):
    marker = tmp_path / "ran"
    worker = _worker(tmp_path, f"open({str(marker)!r}, 'w').write('ran')", timeout=30)
    monkeypatch.setattr(sys, "platform", "darwin")
    with pytest.raises(WorkerContainmentError, match="sandbox unavailable"):
        worker.test()
    assert not marker.exists()


# ---------------------------------------------------------------------------- F1/F4/F5: cgroup

def _cg(result):
    return result.details["results"][0]["containment"]


def test_mandatory_cgroup_limits_are_read_back(tmp_path):
    result = _worker(tmp_path, "print('ok')", timeout=30, memory_bytes=256 << 20, max_processes=40,
                     cpu_quota_cores=0.5).test()
    assert result.status == "PASS"
    c = _cg(result)
    assert c["cgroup"] in ("v1", "v2")
    assert c["enforcement"]["aggregate_cpu"].startswith("cgroup_"), "aggregate CPU quota NOT enforced"
    rb = c["cgroup_limits_readback"]
    if c["cgroup"] == "v2":
        assert rb["pids.max"] == "42" and rb["memory.max"] == str(256 << 20)
        assert rb["cpu.max"] == "50000 100000" and rb["memory.oom.group"] == "1"
    else:
        assert rb["pids.max"] == "42" and rb["memory.limit_in_bytes"] == str(256 << 20)
        assert rb["cpu.cfs_quota_us"] == "50000" and rb["cpu.cfs_period_us"] == "100000"
    assert set(c["enforcement"]) >= {"aggregate_memory", "aggregate_cpu", "process_count", "filesystem",
                                     "aggregate_disk", "network"}


def test_aggregate_memory_is_bounded_across_processes(tmp_path):
    """Each child stays far below its own RLIMIT_AS; together they exceed the cgroup limit.

    v2 (memory.oom.group=1): the kernel must kill the whole worker cgroup as one unit ->
    outcome memory_limit_oom_kill. v1 (no group OOM): the kernel kills individual children,
    the command observes it and exits 0, and nothing survives. A timeout is never accepted.
    """
    marker = _marker()
    code = f"""
        import os, sys, time
        kids = []
        for _ in range(6):
            pid = os.fork()
            if pid == 0:
                os.execv(sys.executable, [sys.executable, '-c',
                         'import time\\nb = bytearray(48 << 20)\\nfor i in range(0, len(b), 4096): b[i] = 1\\ntime.sleep(2)',
                         {_m(marker)}])
            kids.append(pid)
        killed = 0
        for pid in kids:
            _, st = os.waitpid(pid, 0)
            killed += os.WIFSIGNALED(st) and os.WTERMSIG(st) == 9
        print('oom_killed_children', killed, flush=True)
    """
    try:
        result = _worker(tmp_path, code, timeout=40, memory_bytes=128 << 20,
                         address_space_bytes=1 << 30).test()
        r = result.details["results"][0]
        c = _cg(result)
        stats = c["cgroup_stats"]
        assert c["cleanup"]["verified"] is True
        assert _host_pids_with(marker) == []
        assert r["outcome"] != "timeout"
        if c["cgroup"] == "v2":
            events = dict(ln.split() for ln in stats["memory.events"].splitlines())
            assert int(events.get("oom_group_kill", 0)) >= 1, stats
            assert r["outcome"] == "memory_limit_oom_kill" and result.status == "FAIL", r
            assert int(stats["memory.peak"]) <= 128 << 20, stats
        else:
            assert int(stats["memory.oom_kill"] or 0) >= 1, stats
            assert r["outcome"] == "0", r
            assert int(r["stdout_tail"].split()[-1]) >= 1, r["stdout_tail"]
            assert int(stats["memory.max_usage_in_bytes"]) <= 128 << 20, stats
    finally:
        _kill_marker(marker)


def test_aggregate_cpu_is_bounded_across_processes(tmp_path):
    code = """
        import os
        for _ in range(3):
            if os.fork() == 0:
                break
        while True:
            pass
    """
    result = _worker(tmp_path, code, timeout=3, cpu_quota_cores=0.5).test()
    c = _cg(result)
    assert c["enforcement"]["aggregate_cpu"].startswith("cgroup_"), "aggregate CPU quota NOT enforced"
    stats = c["cgroup_stats"]
    if c["cgroup"] == "v2":
        used = int(dict(ln.split() for ln in stats["cpu.stat"].splitlines())["usage_usec"]) / 1e6
        throttled = int(dict(ln.split() for ln in stats["cpu.stat"].splitlines()).get("nr_throttled", 0))
    else:
        used = int(stats["cpuacct.usage_ns"]) / 1e9
        throttled = int(dict(ln.split() for ln in stats["cpu.stat"].splitlines())["nr_throttled"])
    elapsed = c["elapsed_seconds"]
    assert throttled > 0, stats
    # 4 spinning processes under a 0.5-core quota: total CPU ~0.5 * wall, never ~4 * wall
    assert used <= 0.5 * elapsed * 1.5 + 0.2, (used, elapsed, stats)


@pytest.mark.parametrize("listed", ["memory cpu", "pids cpu", "memory pids"])
def test_refuses_when_a_mandatory_controller_is_missing(tmp_path, monkeypatch, listed):
    fake = tmp_path / "cg"
    fake.mkdir()
    (fake / "cgroup.subtree_control").write_text(listed + "\n")
    marker = tmp_path / "ran"
    worker = _worker(tmp_path, f"open({str(marker)!r}, 'w').write('ran')", timeout=30)
    monkeypatch.setenv("AIOS_WORKER_CGROUP_V2_PARENT", str(fake))
    with pytest.raises(WorkerContainmentError, match="mandatory controllers"):
        worker.test()
    assert not marker.exists()


@pytest.mark.parametrize("name, value", [
    ("AIOS_WORKER_ALLOW_MISSING_CPU_QUOTA", "1"), ("AIOS_WORKER_ALLOW_MISSING_CPU_QUOTA", "true"),
    ("AIOS_WORKER_CPU_QUOTA", "optional"), ("AIOS_WORKER_CONTAINMENT", "off"),
    ("AIOS_WORKER_REQUIRED_CONTROLLERS", "memory,pids"), ("AIOS_CONTAINMENT_WAIVE", "cpu"),
])
def test_no_environment_value_can_waive_the_cpu_controller(tmp_path, monkeypatch, name, value):
    fake = tmp_path / "cg"
    fake.mkdir()
    (fake / "cgroup.subtree_control").write_text("memory pids\n")
    marker = tmp_path / "ran"
    worker = _worker(tmp_path, f"open({str(marker)!r}, 'w').write('ran')", timeout=30)
    monkeypatch.setenv("AIOS_WORKER_CGROUP_V2_PARENT", str(fake))
    monkeypatch.setenv(name, value)
    with pytest.raises(WorkerContainmentError, match=r"mandatory controllers \['cpu'\]"):
        worker.test()
    assert not marker.exists()


def test_containment_reads_no_policy_from_the_environment():
    """Static guard: the only environment input is the delegated cgroup location (and PATH)."""
    import ast
    src = (Path(__file__).resolve().parents[1] / "core" / "worker_containment.py").read_text()
    keys = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and ast.unparse(node.func) in ("os.environ.get", "os.getenv"):
            keys.add(ast.unparse(node.args[0]))
        if isinstance(node, ast.Subscript) and ast.unparse(node.value) == "os.environ":
            keys.add(ast.unparse(node.slice))
    assert keys <= {"'AIOS_WORKER_CGROUP_V2_PARENT'", "'PATH'"}, keys
    assert "ALLOW_MISSING" not in src


@pytest.mark.parametrize("target", ["cpu", "cpu_period", "memory", "pids", "oom_group"])
def test_cgroup_readback_must_match_exactly(tmp_path, monkeypatch, target):
    """A finite but wrong value (e.g. 2 cores instead of 0.5) must refuse, not pass."""
    from core import worker_containment as wc
    knobs = {"cpu": {"cpu.max": "200000 100000", "cpu.cfs_quota_us": "200000"},
             # quota right (0.5 core = 50000), period wrong
             "cpu_period": {"cpu.max": "50000 200000", "cpu.cfs_period_us": "200000"},
             "memory": {"memory.max": str(1 << 30), "memory.limit_in_bytes": str(1 << 30)},
             "pids": {"pids.max": "4096"}, "oom_group": {"memory.oom.group": "0"}}[target]
    real = wc._Cgroup._read

    def tampered(d, knob):
        return knobs.get(knob, real(d, knob))
    monkeypatch.setattr(wc._Cgroup, "_read", staticmethod(tampered))
    marker = tmp_path / "ran"
    worker = _worker(tmp_path, f"open({str(marker)!r}, 'w').write('ran')", timeout=30,
                     cpu_quota_cores=0.5, memory_bytes=256 << 20, max_processes=40)
    if target == "oom_group" and not os.environ.get("AIOS_WORKER_CGROUP_V2_PARENT"):
        pytest.skip("memory.oom.group exists only on cgroup v2 (v1 OOM semantics documented)")
    with pytest.raises(WorkerContainmentError, match="did not take effect exactly"):
        worker.test()
    assert not marker.exists()


# ---------------------------------------------------------------------------- F2: filesystem

def test_host_filesystem_outside_the_toolchain_is_unreachable(tmp_path):
    secret = tmp_path / "host-secret.txt"
    secret.write_text("synthetic-secret")
    outside = tmp_path / "outside"
    outside.mkdir()
    work = tmp_path / "wt"
    work.mkdir()
    (work / "tracked.txt").write_text("base")
    aios_home = os.path.expanduser("~")
    code = f"""
        import errno, os
        assert open('tracked.txt').read() == 'base'          # worktree readable
        for path in ({str(secret)!r}, {str(outside)!r}):
            assert not os.path.exists(path), path              # host paths not in the sandbox
        try:
            open({str(outside / 'x')!r}, 'w')
        except OSError:
            pass
        else:
            raise SystemExit('wrote outside the sandbox')
        for path in ('/usr/aios-probe', '/etc/aios-probe', '/aios-probe'):
            try:
                open(path, 'w')
            except OSError as exc:
                assert exc.errno in (errno.EROFS, errno.EACCES, errno.ENOENT), (path, exc)
            else:
                raise SystemExit('wrote to ' + path)
        assert not os.path.exists({aios_home + '/.aios'!r})
        assert not os.path.exists('/sys') and not os.path.exists('/run')
        open('tracked.txt', 'w').write('changed in sandbox')
        open('new-file.txt', 'w').write('x')
        print('isolated')
    """
    result = _worker(work, code, timeout=30).test()
    assert result.status == "PASS", result.details["results"][0]["stderr_tail"]
    assert (work / "tracked.txt").read_text() == "base", "sandbox write reached the host worktree"
    assert not (work / "new-file.txt").exists()
    assert not (outside / "x").exists()


def test_aggregate_worktree_writes_are_bounded(tmp_path):
    code = """
        import errno
        try:
            for i in range(64):  # 1 MiB files: under the per-file limit, over the overlay quota
                with open(f'f{i}.bin', 'wb') as fh:
                    fh.write(b'z' * (1 << 20))
        except OSError as exc:
            assert exc.errno in (errno.ENOSPC, errno.EDQUOT), exc
            print('bounded at', i)
        else:
            raise SystemExit('worktree writes not bounded')
    """
    result = _worker(tmp_path, code, timeout=30, workspace_write_bytes=8 << 20).test()
    assert result.status == "PASS", result.details["results"][0]["stderr_tail"]
    assert not list(tmp_path.glob("f*.bin"))


# ---------------------------------------------------------------------------- F3: network

def _listener():
    import socket
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    return srv, srv.getsockname()[1]


def test_network_is_denied_by_default(tmp_path):
    srv, port = _listener()
    try:
        code = f"""
            import socket
            names = sorted(n for _, n in socket.if_nameindex())
            assert names == ['lo'], names
            s = socket.socket()
            s.settimeout(3)
            try:
                s.connect(('127.0.0.1', {port}))
            except OSError:
                print('host loopback unreachable')
            else:
                raise SystemExit('reached a host listener')
        """
        result = _worker(tmp_path, code, timeout=30).test()
        assert result.status == "PASS", result.details["results"][0]["stderr_tail"]
        assert result.details["results"][0]["containment"]["enforcement"]["network"] == "netns_loopback_only"
    finally:
        srv.close()


def test_network_positive_control_when_explicitly_allowed(tmp_path):
    srv, port = _listener()
    try:
        code = f"import socket\ns = socket.create_connection(('127.0.0.1', {port}), timeout=5)\nprint('connected')\n"
        worker = AgentRepairWorker(str(tmp_path), object(), allowed_test_commands=((PY, "-c", code),),
                                   timeout_seconds=30, allow_test_network=True)
        result = worker.test()
        assert result.status == "PASS", result.details["results"][0]["stderr_tail"]
    finally:
        srv.close()


def test_refuses_a_fake_cgroup_directory(tmp_path, monkeypatch):
    """A plain directory that merely lists the controllers is not a cgroup: writes to its knobs
    would 'read back' fine while enforcing nothing."""
    fake = tmp_path / "cg"
    fake.mkdir()
    (fake / "cgroup.subtree_control").write_text("memory pids cpu\n")
    marker = tmp_path / "ran"
    worker = _worker(tmp_path, f"open({str(marker)!r}, 'w').write('ran')", timeout=30)
    monkeypatch.setenv("AIOS_WORKER_CGROUP_V2_PARENT", str(fake))
    with pytest.raises(WorkerContainmentError, match="not on a cgroup v2 filesystem"):
        worker.test()
    assert not marker.exists()


# ---------------------------------------------------------------------------- /etc and secrets

def _fake_home(tmp_path, marker):
    home = tmp_path / "aios-home"
    for rel in (".ssh/id_ed25519", ".aws/credentials", ".git-credentials", ".config/gh/hosts.yml"):
        f = home / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(f"synthetic {marker}\n")
        f.chmod(0o600)
    (home / ".local" / "bin").mkdir(parents=True)
    return home


def test_etc_is_an_allowlist_and_secrets_stay_unreadable(tmp_path, monkeypatch):
    """Runs as the host UID it finds (root or unprivileged); host-root adds /etc secrets."""
    marker = "aios-secret-" + uuid.uuid4().hex
    home = _fake_home(tmp_path, marker)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", f"{home}/.local/bin{os.pathsep}{os.environ['PATH']}")
    planted = []
    if os.geteuid() == 0:
        for d in ("/etc", "/etc/ssl/private", "/etc/ssh"):
            if os.path.isdir(d):
                f = Path(d) / f"aios-proctree-{uuid.uuid4().hex}.key"
                f.write_text(f"synthetic {marker}\n")
                f.chmod(0o600)
                planted.append(str(f))
    probes = planted + [str(home / ".ssh/id_ed25519"), str(home / ".aws/credentials"), "/etc/shadow",
                        "/etc/gshadow", "/etc/machine-id", "/etc/ssh", "/etc/ssl/private", "/etc/sudoers"]
    code = f"""
        import os
        needle = {marker[:13]!r} + {marker[13:]!r}
        for path in {probes!r}:
            try:
                open(path, 'rb').read()
            except OSError:
                pass
            else:
                raise SystemExit('read ' + path)
        hits, scanned = [], 0
        for top, dirs, files in os.walk('/'):
            if top in ('/proc', '/dev', '/sys', '/usr'):
                dirs[:] = []
                continue
            for name in files:
                p = os.path.join(top, name)
                try:
                    with open(p, 'rb') as fh:
                        data = fh.read(1 << 20)
                except OSError:
                    continue
                scanned += 1
                if needle.encode() in data:
                    hits.append(p)
        assert not hits, hits
        etc = sorted(os.listdir('/etc'))
        lines = open('/etc/passwd').read().splitlines()
        assert len(lines) == 1 and lines[0].startswith('aios-worker:'), lines
        for name in ('shadow', 'gshadow', 'ssh', 'sudoers', 'machine-id', 'hostname'):
            assert name not in etc, etc
        print('scanned', scanned, 'etc', etc)
    """
    work = tmp_path / "wt"  # the worktree is visible in the sandbox; the fake home is not in it
    work.mkdir()
    try:
        result = _worker(work, code, timeout=60).test()
        assert result.status == "PASS", result.details["results"][0]["stderr_tail"]
        assert int(result.details["results"][0]["stdout_tail"].split()[1]) > 0
    finally:
        for f in planted:
            os.unlink(f)


def test_refuses_a_path_that_would_expose_secrets(tmp_path, monkeypatch):
    marker = "aios-secret-" + uuid.uuid4().hex
    home = _fake_home(tmp_path, marker)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PATH", f"{home}{os.pathsep}{os.environ['PATH']}")  # PATH entry contains .ssh
    ran = tmp_path / "ran"
    worker = _worker(tmp_path, f"open({str(ran)!r}, 'w').write('ran')", timeout=30)
    with pytest.raises(WorkerContainmentError, match="would expose protected paths"):
        worker.test()
    assert not ran.exists()


def test_private_files_in_toolchain_paths_are_masked(tmp_path, monkeypatch):
    """Synthetic 0600/0640 files and a 0700 directory planted in every kind of read-only path:
    a PATH directory, an extra read-only path, the Python prefix (when writable) and, as host
    root, /usr. The sandbox runs with the host UID, so owner/group permission would let it read
    them; they must be masked. Runs as host root and as an unprivileged UID."""
    from core.worker_containment import ContainmentLimits, run_contained
    marker = "aios-secret-" + uuid.uuid4().hex
    tool_bin = tmp_path / "toolbin"
    extra = tmp_path / "extra-ro"
    tool_bin.mkdir()
    extra.mkdir()
    (tool_bin / "public-tool").write_text("#!/bin/sh\necho public\n")
    (tool_bin / "public-tool").chmod(0o755)
    places = [tool_bin, extra]
    for candidate in (Path(sys.prefix) / "lib", Path("/usr/lib")):
        if os.access(candidate, os.W_OK) and candidate.resolve() not in [p.resolve() for p in places]:
            places.append(candidate)
    planted, cleanup = [], []
    try:
        for place in places:
            tag = uuid.uuid4().hex[:8]
            for mode in (0o600, 0o640):
                f = place / f"aios-secret-{tag}-{mode:o}"
                f.write_text(f"synthetic {marker}\n")
                f.chmod(mode)
                planted.append(str(f))
                cleanup.append(f)
            d = place / f"aios-secret-dir-{tag}"
            d.mkdir(mode=0o700)
            (d / "key").write_text(f"synthetic {marker}\n")
            (d / "key").chmod(0o644)  # readable inside, but the directory is private
            planted.append(str(d / "key"))
            cleanup.extend([d / "key", d])
        code = f"""
            import os
            needle = {marker[:13]!r} + {marker[13:]!r}
            leaked = []
            for path in {planted!r}:
                try:
                    data = open(path, 'rb').read()
                except OSError:
                    continue
                if needle.encode() in data:
                    leaked.append(path)
            for top, dirs, files in os.walk('/'):
                if top in ('/proc', '/dev', '/sys'):
                    dirs[:] = []
                    continue
                for name in files:
                    p = os.path.join(top, name)
                    if p.startswith('/usr/') and 'aios-secret' not in p:
                        continue
                    try:
                        with open(p, 'rb') as fh:
                            if needle.encode() in fh.read(1 << 20):
                                leaked.append(p)
                    except OSError:
                        pass
            assert not leaked, leaked
            print(open({str(tool_bin / "public-tool")!r}).read().strip())
        """
        env = {"PATH": f"{tool_bin}{os.pathsep}/usr/bin{os.pathsep}/bin"}
        work = tmp_path / "wt"
        work.mkdir()
        res = run_contained([sys.executable, "-c", textwrap.dedent(code)], cwd=work, env=env,
                            limits=ContainmentLimits(wall_seconds=60), extra_readonly_paths=[str(extra)])
        assert res.returncode == 0, res.stderr.decode()[-2000:]
        assert b"#!/bin/sh" in res.stdout, "public files must stay readable"
        assert res.report["private_entries_masked"] >= 3 * len(places), res.report["private_entries_masked"]
        print("host uid", os.geteuid(), "places", [str(p) for p in places])
    finally:
        for f in cleanup:
            try:
                f.rmdir() if f.is_dir() else f.unlink()
            except OSError:
                pass


# ------------------------------------------------------- round 5: scan-to-mount (TOCTOU) boundary
#
# The scan (_private_entries) runs in the parent; the read-only binds are made later by the
# sandbox init and stay live views of the host tree for the whole run. These tests mutate the
# tree *after* the scan has returned (by wrapping _private_entries, i.e. exactly between scan
# and mount) or while the command runs, and then try to read the planted secret from inside.
# The secret is owned by the caller (host root, or the unprivileged test UID), so the caller's
# own owner permission would expose it if the command still ran as the caller.

def _ro_tree(tmp_path):
    ro = tmp_path / "ro-tree"
    (ro / "sub").mkdir(parents=True)
    ro.chmod(0o755)
    (ro / "sub").chmod(0o755)
    (ro / "pub.txt").write_text("public-content\n")
    (ro / "pub.txt").chmod(0o644)
    (ro / "sub" / "pub2.txt").write_text("public-content-2\n")
    (ro / "sub" / "pub2.txt").chmod(0o644)
    return ro


def _write_secret(path: Path, marker: str, mode: int = 0o600) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w") as fh:
        fh.write(f"synthetic {marker}\n")
    os.chmod(path, mode)


_PROBE = """
import json, os, sys
needle = sys.argv[1]
targets = json.loads(sys.argv[2])
wait_for = sys.argv[3] if len(sys.argv) > 3 else ""
if wait_for:
    import time
    end = time.time() + 30
    while not os.path.lexists(wait_for) and time.time() < end:
        time.sleep(0.05)
out = {}
for path in targets:
    try:
        data = open(path, "rb").read()
        out[path] = "LEAK" if needle.encode() in data else ("empty" if not data else "other")
    except OSError as exc:
        out[path] = type(exc).__name__
with open("/proc/self/status") as fh:
    caps = {ln.split(":")[0]: ln.split()[1] for ln in fh if ln.startswith("Cap")}
ident = {"uid": os.getresuid(), "gid": os.getresgid(), "groups": os.getgroups(), "caps": caps,
         "uid_map": open("/proc/self/uid_map").read().split()}
print(json.dumps({"reads": out, "ident": ident}))
"""


def _probe(ro, marker, targets, public, wait_for="", **kw):
    from core.worker_containment import ContainmentLimits, run_contained
    work = ro.parent / "wt"
    work.mkdir(exist_ok=True)
    argv = [PY, "-c", _PROBE, marker[:13] + marker[13:], json.dumps(targets + [public])]
    if wait_for:
        argv.append(wait_for)
    res = run_contained(argv, cwd=work, env={"PATH": "/usr/bin:/bin"},
                        limits=ContainmentLimits(wall_seconds=60), extra_readonly_paths=[str(ro)], **kw)
    assert res.returncode == 0, res.stderr.decode()[-2000:]
    assert marker.encode() not in res.stdout + res.stderr
    data = json.loads(res.stdout.decode().strip().splitlines()[-1])
    assert data["reads"][public] == "other", f"positive control: {public} must be readable: {data}"
    leaks = {p: r for p, r in data["reads"].items() if r == "LEAK"}
    assert not leaks, leaks
    for path in targets:
        assert data["reads"][path] in ("PermissionError", "FileNotFoundError", "empty"), data["reads"]
    return res, data


TOCTOU_CASES = ["create_after_scan", "replace_after_scan", "dir_insertion", "symlink_to_private_file",
                "symlink_to_private_dir", "hardlink_to_private_inode", "group_readable_after_scan"]


@pytest.mark.parametrize("case", TOCTOU_CASES)
def test_mutation_between_scan_and_mount_cannot_expose_a_secret(tmp_path, monkeypatch, case):
    import core.worker_containment as wc
    ro = _ro_tree(tmp_path)
    marker = "aios-secret-" + uuid.uuid4().hex
    cleanup: list[Path] = []
    scanned: dict = {}

    usr_lib = Path("/usr/lib")
    usr_secret = usr_lib / f"aios-late-{uuid.uuid4().hex[:8]}"
    groups = list(dict.fromkeys(os.getgroups() + [os.getgid()]))
    targets = {
        "create_after_scan": [ro / "late-secret"] + ([usr_secret] if os.access(usr_lib, os.W_OK) else []),
        "replace_after_scan": [ro / "pub.txt"],
        "dir_insertion": [ro / "sub" / "private" / "key"],
        "symlink_to_private_file": [ro / "link-f"],
        "symlink_to_private_dir": [ro / "link-d" / "key"],
        "hardlink_to_private_inode": [ro / "hard"],
        "group_readable_after_scan": [ro / f"grp-{g}" for g in groups],
    }[case]
    targets = [str(t) for t in targets]

    def mutate():
        if case == "create_after_scan":
            _write_secret(ro / "late-secret", marker)
            if str(usr_secret) in targets:  # host root: a root-owned 0600 file in /usr
                _write_secret(usr_secret, marker)
                cleanup.append(usr_secret)
        elif case == "replace_after_scan":
            _write_secret(ro / ".swap", marker)
            os.replace(ro / ".swap", ro / "pub.txt")  # pub.txt was public when scanned
        elif case == "dir_insertion":
            d = ro / "sub" / "private"
            d.mkdir(mode=0o700)
            _write_secret(d / "key", marker, 0o644)  # readable file, private directory
        elif case == "symlink_to_private_file":
            _write_secret(ro / "hidden-f", marker)
            os.symlink(str(ro / "hidden-f"), ro / "link-f")
        elif case == "symlink_to_private_dir":
            d = ro / "hidden-d"
            d.mkdir(mode=0o700)
            _write_secret(d / "key", marker, 0o644)
            os.symlink(str(d), ro / "link-d")
        elif case == "hardlink_to_private_inode":
            outside = tmp_path / "outside-secret"
            _write_secret(outside, marker)
            os.link(outside, ro / "hard")
        elif case == "group_readable_after_scan":
            for gid in groups:
                p = ro / f"grp-{gid}"
                _write_secret(p, marker, 0o640)
                os.chown(p, -1, gid)
        for t in targets:
            assert os.path.lexists(t), t

    orig = wc._private_entries

    def scan_then_mutate(roots):
        masks = orig(roots)
        scanned["masks"] = [m["path"] for m in masks]
        mutate()
        return masks

    monkeypatch.setattr(wc, "_private_entries", scan_then_mutate)
    try:
        public = str(ro / "sub" / "pub2.txt")
        res, data = _probe(ro, marker, targets, public)
    finally:
        for p in cleanup:
            p.unlink(missing_ok=True)
    assert targets, case
    # the scan did not see the planted entries: only the kernel stood between them and the worker
    assert not any(t in scanned["masks"] for t in targets), scanned["masks"]
    print(case, "host uid", os.geteuid(), data["reads"], res.report["worker_identity"])


def test_secret_created_while_the_command_runs_is_unreadable(tmp_path):
    """After the mounts exist: the binds are live views, so a file created during the run is
    visible inside. Only the worker identity keeps it unreadable."""
    ro = _ro_tree(tmp_path)
    marker = "aios-secret-" + uuid.uuid4().hex
    late = ro / "during-run"
    stop = threading.Event()

    def plant():
        end = time.time() + 30
        while not stop.is_set() and time.time() < end:
            if _host_pids_with(marker[:13] + marker[13:]):
                _write_secret(late, marker)
                return
            time.sleep(0.05)

    t = threading.Thread(target=plant)
    t.start()
    try:
        _, data = _probe(ro, marker, [str(late)], str(ro / "pub.txt"), wait_for=str(late))
    finally:
        stop.set()
        t.join()
    assert late.exists(), "the secret was never planted during the run"
    assert data["reads"][str(late)] == "PermissionError", data


def test_worker_runs_as_an_identity_that_owns_nothing(tmp_path):
    ro = _ro_tree(tmp_path)
    res, data = _probe(ro, "aios-secret-" + uuid.uuid4().hex, [], str(ro / "pub.txt"))
    ident, rep = data["ident"], res.report["worker_identity"]
    assert ident["uid"] == [1000, 1000, 1000] and ident["gid"] == [1000, 1000, 1000], ident
    assert ident["groups"] == [], ident
    assert all(int(v, 16) == 0 for v in ident["caps"].values()), ident
    host_id = int(ident["uid_map"][ident["uid_map"].index("1000") + 1])
    assert host_id == rep["worker_uid"] and host_id not in (0, os.geteuid()), (ident, rep)
    assert rep["uid_map"] == [[0, os.geteuid(), 1], [1000, rep["worker_uid"], 1]], rep
    assert rep["mode"] == ("host_root_dedicated_id" if os.geteuid() == 0 else "subordinate_id"), rep
    assert rep["setgroups"] == "allow"
    assert res.report["cleanup"]["verified"] and res.report["cleanup"]["worker_uid_processes"] == []


def test_scan_error_refuses_to_start(tmp_path, monkeypatch):
    import core.worker_containment as wc
    ro = _ro_tree(tmp_path)
    orig = wc._list_dir

    def failing(path):
        if path == str(ro / "sub"):
            raise PermissionError(13, "injected traversal failure", path)
        return orig(path)

    monkeypatch.setattr(wc, "_list_dir", failing)
    with pytest.raises(wc.ContainmentUnavailable, match="scan failed at .*sub"):
        _probe(ro, "aios-secret-x", [], str(ro / "pub.txt"))


@pytest.mark.skipif(os.geteuid() == 0, reason="host root bypasses directory permission: the "
                    "injected-failure test covers root; this one needs an unprivileged caller")
def test_real_traversal_error_refuses_to_start(tmp_path):
    from core.worker_containment import ContainmentUnavailable
    ro = _ro_tree(tmp_path)
    (ro / "sub").chmod(0o005)  # world r-x, owner none: the owner's scan gets EACCES
    try:
        with pytest.raises(ContainmentUnavailable, match="scan failed"):
            _probe(ro, "aios-secret-x", [], str(ro / "pub.txt"))
    finally:
        (ro / "sub").chmod(0o755)


def test_mask_limit_still_fails_closed(tmp_path, monkeypatch):
    import core.worker_containment as wc
    ro = _ro_tree(tmp_path)
    for i in range(5):
        _write_secret(ro / f"p{i}", "x")
    monkeypatch.setattr(wc, "MAX_MASKS", 3)
    with pytest.raises(wc.ContainmentUnavailable, match="more than 3 private entries"):
        _probe(ro, "aios-secret-x", [], str(ro / "pub.txt"))


def test_no_owner_free_identity_refuses_to_start(tmp_path, monkeypatch):
    """An unprivileged caller without subordinate ids (or helpers) cannot run the worker."""
    import core.worker_containment as wc
    ro = _ro_tree(tmp_path)
    monkeypatch.setattr(wc.os, "geteuid", lambda: 4242)
    monkeypatch.setattr(wc, "_subordinate_range", lambda table, uid: None)
    with pytest.raises(wc.ContainmentUnavailable, match="no worker identity that owns nothing"):
        _probe(ro, "aios-secret-x", [], str(ro / "pub.txt"))


def test_worktree_symlinks_are_copied_as_links_not_followed(tmp_path):
    """A repository may hold symlinks. The worktree snapshot copies them as links (resolved later
    inside the sandbox), so a link to a private host file never copies its content."""
    from core.worker_containment import ContainmentLimits, run_contained
    ro = _ro_tree(tmp_path)
    marker = "aios-secret-" + uuid.uuid4().hex
    outside = tmp_path / "outside-secret"  # not bound at all
    _write_secret(outside, marker)
    inside = ro / "bound-secret"  # bound read-only, private
    _write_secret(inside, marker)
    work = tmp_path / "wt"
    work.mkdir()
    (work / "to-outside").symlink_to(outside)
    (work / "to-bound").symlink_to(inside)
    (work / "nested").mkdir()
    (work / "nested" / "up").symlink_to("../to-bound")
    targets = [str(work / "to-outside"), str(work / "to-bound"), str(work / "nested" / "up")]
    argv = [PY, "-c", _PROBE, marker[:13] + marker[13:], json.dumps(targets + [str(ro / "pub.txt")])]
    res = run_contained(argv, cwd=work, env={"PATH": "/usr/bin:/bin"},
                        limits=ContainmentLimits(wall_seconds=60), extra_readonly_paths=[str(ro)])
    assert res.returncode == 0, res.stderr.decode()[-2000:]
    assert marker.encode() not in res.stdout + res.stderr
    reads = json.loads(res.stdout.decode().strip().splitlines()[-1])["reads"]
    assert reads[targets[0]] == "FileNotFoundError", reads
    # the bound secret existed at scan time, so it is masked (empty) as well as unreadable
    assert reads[targets[1]] in ("PermissionError", "empty") and reads[targets[2]] == reads[targets[1]], reads


def test_worktree_with_a_special_file_refuses_to_start(tmp_path):
    from core.worker_containment import ContainmentLimits, ContainmentUnavailable, run_contained
    work = tmp_path / "wt"
    work.mkdir()
    os.mkfifo(work / "fifo")
    with pytest.raises(ContainmentUnavailable, match="special file in worktree"):
        run_contained([PY, "-c", "print(1)"], cwd=work, env={"PATH": "/usr/bin:/bin"},
                      limits=ContainmentLimits(wall_seconds=30))
