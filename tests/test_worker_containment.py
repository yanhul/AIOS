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


def test_private_files_in_toolchain_paths_are_masked(tmp_path, monkeypatch, open_base):
    """Synthetic 0600/0640 files and a 0700 directory planted in every kind of read-only path:
    a PATH directory, an extra read-only path, the Python prefix (when writable) and, as host
    root, /usr. The sandbox runs with the host UID, so owner/group permission would let it read
    them; they must be masked. Runs as host root and as an unprivileged UID."""
    from core.worker_containment import ContainmentLimits, run_contained
    marker = "aios-secret-" + uuid.uuid4().hex
    tool_bin = open_base / "toolbin"  # read-only paths must be reachable on the host (R5-1)
    extra = open_base / "extra-ro"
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


# ------------------------------------------------ rounds 5-6: filesystem exposure boundary
#
# Read-only paths are pinned, checked, scanned and bound by the sandbox init (see
# core/_worker_containment_init.py: _pin_readonly / _bind_pinned). Tests that need to act
# between pinning and binding run a copy of the init script whose no-op seam _after_pin
# pauses: it writes the mask list and a "pinned" flag, then waits for "release". Nothing else
# in the copy differs from the production script.
#
# Read-only fixtures live in a world-traversable directory: a path below a directory the
# worker could not search on the host is not bound at all (R5-1).

import shutil  # noqa: E402
import struct  # noqa: E402


@pytest.fixture
def open_base():
    base = Path(f"/tmp/aios-ro-{uuid.uuid4().hex[:12]}")
    base.mkdir(mode=0o755)
    base.chmod(0o755)
    yield base
    for dirpath, dirnames, _ in os.walk(base):
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if not os.path.islink(p):
                os.chmod(p, 0o700)
    shutil.rmtree(base, ignore_errors=True)


def _ro_tree(base):
    ro = base / "ro-tree"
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


def _mkdir(path: Path, mode: int) -> Path:
    path.mkdir()
    path.chmod(mode)
    return path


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
        out[path] = "LEAK" if needle.encode() in data else ("empty" if not data else "other:" + data[:40].decode("latin-1"))
    except OSError as exc:
        out[path] = type(exc).__name__
with open("/proc/self/status") as fh:
    caps = {ln.split(":")[0]: ln.split()[1] for ln in fh if ln.startswith("Cap")}
ident = {"uid": os.getresuid(), "gid": os.getresgid(), "groups": os.getgroups(), "caps": caps,
         "uid_map": open("/proc/self/uid_map").read().split()}
print(json.dumps({"reads": out, "ident": ident}))
"""


def _run_probe(base, marker, targets, extra, wait_for=""):
    from core.worker_containment import ContainmentLimits, run_contained
    work = base / "wt"
    work.mkdir(exist_ok=True)
    argv = [PY, "-c", _PROBE, marker[:13] + marker[13:], json.dumps([str(t) for t in targets])]
    if wait_for:
        argv.append(str(wait_for))
    res = run_contained(argv, cwd=work, env={"PATH": "/usr/bin:/bin"},
                        limits=ContainmentLimits(wall_seconds=60), extra_readonly_paths=[str(e) for e in extra])
    assert res.returncode == 0, res.stderr.decode()[-2000:]
    assert marker.encode() not in res.stdout + res.stderr
    return res, json.loads(res.stdout.decode().strip().splitlines()[-1])


def _probe(ro, marker, targets, public, wait_for=""):
    """Reads ``targets`` (must stay unreadable) and ``public`` (positive control) inside."""
    res, data = _run_probe(ro.parent, marker, targets + [public], [ro], wait_for)
    assert data["reads"][str(public)].startswith("other"), f"positive control {public}: {data}"
    leaks = {p: r for p, r in data["reads"].items() if r == "LEAK"}
    assert not leaks, leaks
    for path in targets:
        assert data["reads"][str(path)] in ("PermissionError", "FileNotFoundError", "empty"), data["reads"]
    return res, data


def _paused_init(tmp_path, monkeypatch, fault: str = "", pin_fault: str = "", copy_pause: str = ""):
    """Run a copy of the init script whose _after_pin seam pauses (and optionally a scan that
    fails at path ``fault``). Returns the hook directory."""
    import core.worker_containment as wc
    hook = tmp_path / "hook"
    hook.mkdir()
    src = Path(wc._INIT_SCRIPT).read_text()
    seam = 'def _after_pin(cfg, plan, masks):\n    """Seam between pinning and binding (tests substitute a pause here). Does nothing."""\n'
    assert src.count(seam) == 1
    pause = (seam + f"    import time\n    hook = {str(hook)!r}\n"
             "    with open(hook + '/masks.json', 'w') as fh:\n"
             "        json.dump([m['path'] for m in masks], fh)\n"
             "    open(hook + '/pinned', 'w').close()\n"
             "    end = time.time() + 60\n"
             "    while not os.path.exists(hook + '/release') and time.time() < end:\n"
             "        time.sleep(0.02)\n")
    src = src.replace(seam, pause)
    if fault:
        scan = '    dfd = os.open(".", _O_DIRFD, dir_fd=fd)\n'
        assert src.count(scan) == 1
        src = src.replace(scan, f"    if base == {fault!r}:\n        raise PermissionError(13, 'injected scan failure', base)\n" + scan)
    if pin_fault:
        pin = '                nfd = os.open(comp, _O_PIN, dir_fd=fd)\n'
        assert src.count(pin) == 1
        src = src.replace(pin, f"                if comp == {pin_fault!r}:\n"
                               "                    raise PermissionError(13, 'injected pin failure', comp)\n" + pin)
    if copy_pause:  # pause after the first chunk of worktree file ``copy_pause`` was read
        read = '                        chunk = os.read(fd, 1 << 20)\n'
        assert src.count(read) == 1
        src = src.replace(read, read + (
            f"                        if name == {copy_pause!r} and not os.path.exists({str(hook)!r} + '/copying'):\n"
            f"                            open({str(hook)!r} + '/copying', 'w').close()\n"
            "                            import time\n"
            "                            _end = time.time() + 60\n"
            f"                            while not os.path.exists({str(hook)!r} + '/copy-release') and time.time() < _end:\n"
            "                                time.sleep(0.02)\n"))
    copy = tmp_path / "init_copy.py"
    copy.write_text(src)
    monkeypatch.setattr(wc, "_INIT_SCRIPT", copy)
    return hook


def _between_pin_and_bind(hook, run, mutate):
    """Start ``run`` in a thread, apply ``mutate`` while the init is paused, return run()'s value."""
    box = {}

    def target():
        try:
            box["value"] = run()
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    t = threading.Thread(target=target)
    t.start()
    try:
        end = time.time() + 60
        while not (hook / "pinned").exists() and t.is_alive() and time.time() < end:
            time.sleep(0.02)
        if not (hook / "pinned").exists() and "error" in box:
            raise box["error"]  # refused before the seam: nothing to mutate
        assert (hook / "pinned").exists(), f"init never paused: {box}"
        mutate()
    finally:
        (hook / "release").touch()
        t.join(120)
    if "error" in box:
        raise box["error"]
    return box["value"], json.loads((hook / "masks.json").read_text())


# --- round 5: mutation between scan and bind (the worker identity keeps new private data out)

TOCTOU_CASES = ["create_after_scan", "replace_after_scan", "dir_insertion", "symlink_to_private_file",
                "symlink_to_private_dir", "hardlink_to_private_inode", "group_readable_after_scan"]


@pytest.mark.parametrize("case", TOCTOU_CASES)
def test_mutation_between_scan_and_mount_cannot_expose_a_secret(tmp_path, monkeypatch, open_base, case):
    ro = _ro_tree(open_base)
    marker = "aios-secret-" + uuid.uuid4().hex
    cleanup: list[Path] = []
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
            os.replace(ro / ".swap", ro / "pub.txt")  # same directory inode, new file inode
        elif case == "dir_insertion":
            d = _mkdir(ro / "sub" / "private", 0o700)
            _write_secret(d / "key", marker, 0o644)
        elif case == "symlink_to_private_file":
            _write_secret(ro / "hidden-f", marker)
            os.symlink(str(ro / "hidden-f"), ro / "link-f")
        elif case == "symlink_to_private_dir":
            d = _mkdir(ro / "hidden-d", 0o700)
            _write_secret(d / "key", marker, 0o644)
            os.symlink(str(d), ro / "link-d")
        elif case == "hardlink_to_private_inode":
            outside = open_base / "outside-secret"
            _write_secret(outside, marker)
            os.link(outside, ro / "hard")
        elif case == "group_readable_after_scan":
            for gid in groups:
                p = ro / f"grp-{gid}"
                _write_secret(p, marker, 0o640)
                os.chown(p, -1, gid)
        for t in targets:
            assert os.path.lexists(t), t

    hook = _paused_init(tmp_path, monkeypatch)
    try:
        (res, data), masks = _between_pin_and_bind(
            hook, lambda: _probe(ro, marker, targets, ro / "sub" / "pub2.txt"), mutate)
    finally:
        for p in cleanup:
            p.unlink(missing_ok=True)
    assert not any(t in masks for t in targets), masks  # the scan never saw them
    print(case, "host uid", os.geteuid(), data["reads"], res.report["worker_identity"])


def test_secret_created_while_the_command_runs_is_unreadable(open_base):
    ro = _ro_tree(open_base)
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
        _, data = _probe(ro, marker, [late], ro / "pub.txt", wait_for=late)
    finally:
        stop.set()
        t.join()
    assert late.exists(), "the secret was never planted during the run"
    assert data["reads"][str(late)] == "PermissionError", data


def test_worker_runs_as_an_identity_that_owns_nothing(open_base):
    ro = _ro_tree(open_base)
    res, data = _probe(ro, "aios-secret-" + uuid.uuid4().hex, [], ro / "pub.txt")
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
    assert str(ro) in res.report["readonly"]["bound"], res.report["readonly"]


def test_mask_limit_still_fails_closed(open_base, monkeypatch):
    import core.worker_containment as wc
    ro = _ro_tree(open_base)
    for i in range(5):
        _write_secret(ro / f"p{i}", "x")
    monkeypatch.setattr(wc, "MAX_MASKS", 3)
    with pytest.raises(wc.ContainmentUnavailable, match="more than 3 private entries"):
        _probe(ro, "aios-secret-x", [], ro / "pub.txt")


def test_no_owner_free_identity_refuses_to_start(open_base, monkeypatch):
    import core.worker_containment as wc
    ro = _ro_tree(open_base)
    monkeypatch.setattr(wc.os, "geteuid", lambda: 4242)
    monkeypatch.setattr(wc, "_subordinate_range", lambda table, uid: None)
    with pytest.raises(wc.ContainmentUnavailable, match="no worker identity that owns nothing"):
        _probe(ro, "aios-secret-x", [], ro / "pub.txt")


def test_worktree_symlinks_are_copied_as_links_not_followed(tmp_path, open_base):
    from core.worker_containment import ContainmentLimits, run_contained
    ro = _ro_tree(open_base)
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
    # the bound secret existed when pinned, so it is masked (empty) as well as unreadable
    assert reads[targets[1]] in ("PermissionError", "empty") and reads[targets[2]] == reads[targets[1]], reads


def test_worktree_with_a_special_file_refuses_to_start(tmp_path):
    from core.worker_containment import ContainmentLimits, ContainmentUnavailable, run_contained
    work = tmp_path / "wt"
    work.mkdir()
    os.mkfifo(work / "fifo")
    with pytest.raises(ContainmentUnavailable, match="special file in worktree"):
        run_contained([PY, "-c", "print(1)"], cwd=work, env={"PATH": "/usr/bin:/bin"},
                      limits=ContainmentLimits(wall_seconds=30))


# --- R5-1: the host ancestor chain decides whether a read-only path is reachable

R51_CASES = {
    # name: (ancestor modes from the open base down, expected reachable)
    "file_under_non_traversable_parent": ([0o700], False),
    "multiple_restricted_ancestors": ([0o750, 0o700], False),
    "restricted_above_traversable": ([0o700, 0o755], False),
    "traversable_chain": ([0o711, 0o755], True),
}


@pytest.mark.parametrize("case", list(R51_CASES))
def test_ancestor_permissions_are_preserved(open_base, case):
    modes, reachable = R51_CASES[case]
    marker = "aios-secret-" + uuid.uuid4().hex
    d = open_base
    for i, mode in enumerate(modes):
        d = _mkdir(d / f"anc{i}", 0o755)
    tool = _mkdir(d / "tool", 0o755)
    _write_secret(tool / "key", marker, 0o644)  # readable file, protected only by ancestors
    pub = _mkdir(open_base / "pubtool", 0o755)
    (pub / "pub.txt").write_text("public\n")
    pub.joinpath("pub.txt").chmod(0o644)
    d = open_base
    for i, mode in enumerate(modes):
        d = d / f"anc{i}"
        d.chmod(mode)
    if reachable:
        res, data = _run_probe(open_base, "unused-marker-" + uuid.uuid4().hex, [tool / "key", pub / "pub.txt"],
                               [tool, pub])
        assert data["reads"][str(tool / "key")].startswith("other:synthetic"), data
        assert str(tool) in res.report["readonly"]["bound"]
        return
    res, data = _run_probe(open_base, marker, [tool / "key", pub / "pub.txt"], [tool, pub])
    assert data["reads"][str(tool / "key")] == "FileNotFoundError", data
    assert data["reads"][str(pub / "pub.txt")].startswith("other"), data
    assert str(tool) in res.report["readonly"]["unreachable"], res.report["readonly"]


def _set_acl(path: Path, user_id: int | None = None, group_id: int | None = None, default: bool = False) -> None:
    """Access ACL: owner rwx, named user/group r-x, group ---, mask r-x, other ---."""
    entries = [(0x01, 7, 0xFFFFFFFF)]
    if user_id is not None:
        entries.append((0x02, 5, user_id))
    entries.append((0x04, 0, 0xFFFFFFFF))
    if group_id is not None:
        entries.append((0x08, 5, group_id))
    entries += [(0x10, 5, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF)]
    raw = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
    try:
        os.setxattr(path, "system.posix_acl_default" if default else "system.posix_acl_access", raw)
    except OSError as exc:
        pytest.skip(f"BLOCKED: POSIX ACLs unavailable here ({exc})")


def test_acl_for_another_user_does_not_open_a_restricted_ancestor(open_base):
    marker = "aios-secret-" + uuid.uuid4().hex
    anc = _mkdir(open_base / "acl-anc", 0o700)
    tool = _mkdir(anc / "tool", 0o755)
    _write_secret(tool / "key", marker, 0o644)
    _set_acl(anc, user_id=12345, group_id=12346)  # other::--- stays
    res, data = _run_probe(open_base, marker, [tool / "key"], [tool])
    assert data["reads"][str(tool / "key")] == "FileNotFoundError", data
    assert str(tool) in res.report["readonly"]["unreachable"]


@pytest.mark.parametrize("how", ["acl_user", "acl_group", "owner"])
def test_ancestor_naming_the_worker_identity_refuses(open_base, monkeypatch, how):
    """An ancestor that grants the worker id by name is not judged: the run refuses."""
    import core.worker_containment as wc
    if how == "owner" and os.geteuid() != 0:
        pytest.skip("BLOCKED: only host root can chown a directory to the worker id")
    anc = _mkdir(open_base / "named-anc", 0o700)
    tool = _mkdir(anc / "tool", 0o755)
    (tool / "x").write_text("x\n")
    orig = wc._worker_identity

    def identity_then_grant():
        ident = orig()
        if how == "acl_user":
            _set_acl(anc, user_id=ident["worker_uid"])
        elif how == "acl_group":
            _set_acl(anc, group_id=ident["worker_gid"])
        else:
            os.chown(anc, ident["worker_uid"], -1)
        return ident

    monkeypatch.setattr(wc, "_worker_identity", identity_then_grant)
    with pytest.raises(wc.ContainmentUnavailable, match="names the worker identity"):
        _run_probe(open_base, "aios-secret-x", [tool / "x"], [tool])


# --- R5-2: the bound object is the pinned object (no pathname re-resolution)

def _public(path: Path, text: str = "public-v1\n") -> None:
    path.write_text(text)
    path.chmod(0o644)


R52_CASES = ["replace_scanned_file", "replace_scanned_dir", "ancestor_to_symlink", "redirect_to_unscanned_tree",
             "hardlink_private_inode", "mount_over_scanned_dir"]


@pytest.mark.parametrize("case", R52_CASES)
def test_pinned_object_is_what_gets_bound(tmp_path, monkeypatch, open_base, case):
    """Mutations between pinning and binding. The planted data is world-readable (0644) unless
    noted, so the worker identity cannot be what protects it: only binding the pinned object
    does. A hidden 0700 directory also covers R5-1 for the redirected tree."""
    if case == "mount_over_scanned_dir" and os.geteuid() != 0:
        pytest.skip("BLOCKED: an unprivileged caller cannot mount on the host")
    marker = "aios-secret-" + uuid.uuid4().hex
    hidden = _mkdir(open_base / "hidden", 0o700)
    tgt = _mkdir(hidden / "tgt", 0o755)
    _mkdir(tgt / "bin", 0o755)
    _write_secret(tgt / "bin" / "token", marker, 0o644)
    unscanned = _mkdir(open_base / "unscanned", 0o755)
    _write_secret(unscanned / "token", marker, 0o644)
    a = _mkdir(open_base / "a", 0o755)
    abin = _mkdir(a / "bin", 0o755)
    _public(abin / "pub")
    _mkdir(abin / "sub", 0o755)
    cfg_file = open_base / "cfg.txt"
    _public(cfg_file)
    mounted: list[Path] = []
    extra = {"replace_scanned_file": [cfg_file], "replace_scanned_dir": [abin], "ancestor_to_symlink": [abin],
             "redirect_to_unscanned_tree": [abin], "hardlink_private_inode": [abin],
             "mount_over_scanned_dir": [abin]}[case]
    reads = {"replace_scanned_file": [cfg_file], "replace_scanned_dir": [abin / "token", abin / "pub"],
             "ancestor_to_symlink": [abin / "token", abin / "pub"],
             "redirect_to_unscanned_tree": [abin / "token", abin / "pub"],
             "hardlink_private_inode": [abin / "hard", abin / "pub"],
             "mount_over_scanned_dir": [abin / "sub" / "token", abin / "pub"]}[case]

    def mutate():
        if case == "replace_scanned_file":
            _write_secret(open_base / ".swap", marker, 0o644)
            os.replace(open_base / ".swap", cfg_file)
        elif case == "replace_scanned_dir":
            os.rename(abin, a / "bin.old")
            _mkdir(abin, 0o755)
            _write_secret(abin / "token", marker, 0o644)
        elif case == "ancestor_to_symlink":
            os.rename(a, open_base / "a.old")
            os.symlink(tgt, a)  # a/bin/token now names the hidden tree on the host
        elif case == "redirect_to_unscanned_tree":
            os.rename(abin, a / "bin.old")
            os.symlink(unscanned, abin)
        elif case == "hardlink_private_inode":
            priv = open_base / "priv"
            _write_secret(priv, marker, 0o600)
            os.link(priv, abin / "hard")
        elif case == "mount_over_scanned_dir":
            subprocess.run(["mount", "-t", "tmpfs", "-o", "size=64k", "tmpfs", str(abin / "sub")], check=True)
            mounted.append(abin / "sub")
            _write_secret(abin / "sub" / "token", marker, 0o644)

    hook = _paused_init(tmp_path, monkeypatch)
    try:
        if case == "replace_scanned_file":
            # The pinned file was unlinked by the replacement: the kernel refuses to bind a deleted
            # file, so the run refuses (fail closed) and the new file is never bound.
            import core.worker_containment as wc
            with pytest.raises(wc.ContainmentUnavailable, match="mount /proc/self/fd/"):
                _between_pin_and_bind(hook, lambda: _run_probe(open_base, marker, reads, extra), mutate)
            return
        (res, data), _ = _between_pin_and_bind(
            hook, lambda: _run_probe(open_base, marker, reads, extra), mutate)
    finally:
        for m in mounted:
            subprocess.run(["umount", "-l", str(m)], check=False)
    r = data["reads"]
    assert "LEAK" not in r.values(), r
    if case == "hardlink_private_inode":
        assert r[str(abin / "hard")] == "PermissionError", r
        assert r[str(abin / "pub")] == "other:public-v1\n", r
    else:
        assert r[str(reads[0])] == "FileNotFoundError", r
        assert r[str(abin / "pub")] == "other:public-v1\n", r  # the pinned directory is what is bound
    print(case, "host uid", os.geteuid(), r)


def test_redirection_race_during_repeated_runs_never_binds_the_other_tree(open_base):
    """A writer flips a read-only path between a real directory and a symlink to a tree below a
    0700 directory while runs start. Whatever the parent resolved and the init pinned, the
    hidden tree is never readable: a link is reproduced (not followed), and a resolved target
    is itself pinned and checked, ancestors included (R5-1)."""
    marker = "aios-secret-" + uuid.uuid4().hex
    unscanned = _mkdir(_mkdir(open_base / "hidden", 0o755) / "unscanned", 0o755)
    _write_secret(unscanned / "token", marker, 0o644)
    _write_secret(unscanned / "priv", marker, 0o600)
    (open_base / "hidden").chmod(0o700)
    real = _mkdir(open_base / "real", 0o755)
    _public(real / "pub")
    flip = open_base / "flip"
    os.symlink(real, flip)
    stop = threading.Event()
    flips = [0]

    def flipper():
        tmp = open_base / "flip.tmp"
        while not stop.is_set():
            for target in (unscanned, real):
                os.symlink(target, tmp)
                os.replace(tmp, flip)
                flips[0] += 1

    t = threading.Thread(target=flipper)
    t.start()
    try:
        for _ in range(6):
            res, data = _run_probe(open_base, marker, [flip / "token", flip / "priv", unscanned / "token"],
                                   [flip, real])
            assert "LEAK" not in data["reads"].values(), data
    finally:
        stop.set()
        t.join()
    assert flips[0] > 10


def test_replacement_after_binding_while_the_worker_runs(open_base):
    marker = "aios-secret-" + uuid.uuid4().hex
    unscanned = _mkdir(open_base / "unscanned", 0o755)
    _write_secret(unscanned / "token", marker, 0o644)
    live = _mkdir(open_base / "live", 0o755)
    _public(live / "pub")
    stop = threading.Event()
    done = []

    def swap():
        end = time.time() + 30
        while not stop.is_set() and time.time() < end:
            if _host_pids_with(marker[:13] + marker[13:]):
                os.rename(live, open_base / "live.old")
                os.symlink(unscanned, live)
                (open_base / "live.old" / "ready").write_text("go\n")  # visible inside: same inode
                done.append(True)
                return
            time.sleep(0.05)

    t = threading.Thread(target=swap)
    t.start()
    try:
        _, data = _run_probe(open_base, marker, [live / "token", live / "pub"], [live], wait_for=live / "ready")
    finally:
        stop.set()
        t.join()
    assert done, "the swap never happened during the run"
    assert data["reads"][str(live / "token")] == "FileNotFoundError", data
    assert data["reads"][str(live / "pub")] == "other:public-v1\n", data


# --- traversal and resolution errors refuse

def test_scan_error_refuses_to_start(tmp_path, monkeypatch, open_base):
    import core.worker_containment as wc
    ro = _ro_tree(open_base)
    _paused_init(tmp_path, monkeypatch, fault=str(ro / "sub"))
    (tmp_path / "hook" / "release").touch()  # no pause needed
    with pytest.raises(wc.ContainmentUnavailable, match="injected scan failure"):
        _probe(ro, "aios-secret-x", [], ro / "pub.txt")


def test_resolution_error_refuses_to_start(tmp_path, monkeypatch, open_base):
    """Pinning a read-only path fails part-way (injected EACCES on one component): refuse.

    Real EACCES cannot be produced here for either caller: the init resolves and scans as the
    namespace root, whose capabilities cover the caller's own inodes, and it never enters a
    directory without the "other" x (unreachable) or r+x (masked) bits."""
    import core.worker_containment as wc
    anc = _mkdir(open_base / "odd", 0o755)
    tool = _mkdir(anc / "tool", 0o755)
    _paused_init(tmp_path, monkeypatch, pin_fault="tool")
    (tmp_path / "hook" / "release").touch()
    with pytest.raises(wc.ContainmentUnavailable, match="injected pin failure"):
        _run_probe(open_base, "aios-secret-x", [], [tool])


def test_protected_path_appearing_after_the_parent_check_refuses(open_base, monkeypatch):
    """The parent's denylist check is by pathname; a protected path created inside a read-only
    path after it (and before pinning) is caught again by the init, from the pinned fd."""
    import core.worker_containment as wc
    home = _mkdir(open_base / "home", 0o755)
    tool = _mkdir(home / "tool", 0o755)
    monkeypatch.setenv("HOME", str(home))
    orig = wc._readonly_paths

    def check_then_plant(*args, **kwargs):
        out = orig(*args, **kwargs)
        assert str(home) in out
        _mkdir(home / ".ssh", 0o755)
        _write_secret(home / ".ssh" / "id_ed25519", "aios-secret-x", 0o644)
        return out

    monkeypatch.setattr(wc, "_readonly_paths", check_then_plant)
    with pytest.raises(wc.ContainmentUnavailable, match="would expose protected paths"):
        _run_probe(open_base, "aios-secret-x", [], [home, tool])


def test_recreated_ancestors_keep_the_host_other_bits(open_base):
    """A searchable but unlistable (0711) host ancestor stays unlistable inside the sandbox."""
    from core.worker_containment import ContainmentLimits, run_contained
    anc = _mkdir(open_base / "anc", 0o755)
    tool = _mkdir(anc / "tool", 0o755)
    _public(tool / "pub")
    anc.chmod(0o711)
    code = textwrap.dedent(f"""
        import os
        print(open({str(tool / "pub")!r}).read().strip())
        try:
            print(os.listdir({str(anc)!r}))
        except PermissionError:
            print("listing-denied")
    """)
    work = _mkdir(open_base / "wt", 0o755)
    res = run_contained([PY, "-c", code], cwd=work, env={"PATH": "/usr/bin:/bin"},
                        limits=ContainmentLimits(wall_seconds=60), extra_readonly_paths=[str(tool)])
    assert res.returncode == 0, res.stderr.decode()[-2000:]
    assert res.stdout.decode().split() == ["public-v1", "listing-denied"], res.stdout


# ------------------------------------------------------------------------------- round 7
#
# R6-1: sockets, FIFOs and device nodes in read-only trees. R6-2: masks land on the scanned
# object. R6-3: no "." / ".." components. R5-3: identity named inside a tree. R5-4: torn
# worktree copy. R5-5: hardlinked or foreign-owned worktree files (setup identity reads them).

import socket as _socket  # noqa: E402

_SPECIAL_PROBE = """
import json, os, socket, stat, sys
out = {}
for kind, path in json.loads(sys.argv[1]):
    r = {}
    try:
        st = os.lstat(path)
        r["type"] = {stat.S_IFREG: "reg", stat.S_IFSOCK: "sock", stat.S_IFIFO: "fifo", stat.S_IFCHR: "chr",
                     stat.S_IFBLK: "blk", stat.S_IFDIR: "dir"}.get(stat.S_IFMT(st.st_mode), "other")
        r["size"] = st.st_size
    except OSError as exc:
        r["type"] = type(exc).__name__
    if kind == "sock":
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(2)
        try:
            s.connect(path)
            s.sendall(b"PING-FROM-WORKER")
            r["io"] = "CONNECTED"
        except OSError as exc:
            r["io"] = type(exc).__name__
    elif kind == "fifo":
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            os.write(fd, b"PING-FROM-WORKER")
            r["io"] = "WROTE"
        except OSError as exc:
            r["io"] = type(exc).__name__
    elif kind in ("dev", "file"):
        try:
            with open(path, "rb") as fh:
                r["io"] = fh.read(32).hex()
        except OSError as exc:
            r["io"] = type(exc).__name__
    out[path] = r
print(json.dumps(out))
"""


class _HostListener:
    """A host-side AF_UNIX server (and FIFO reader) recording anything the worker sends."""

    def __init__(self):
        self.received = bytearray()
        self.stop = threading.Event()
        self.socks: list = []
        self.fifos: list[int] = []
        self.thread = threading.Thread(target=self._loop)

    def unix(self, path: Path, mode: int = 0o777) -> Path:
        srv = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        srv.bind(str(path))
        os.chmod(path, mode)
        srv.listen(8)
        srv.settimeout(0.05)
        self.socks.append(srv)
        return path

    def fifo(self, path: Path, mode: int = 0o666) -> Path:
        os.mkfifo(path)
        os.chmod(path, mode)
        self.fifos.append(os.open(path, os.O_RDONLY | os.O_NONBLOCK))
        return path

    def _loop(self):
        while not self.stop.is_set():
            for srv in self.socks:
                try:
                    conn, _ = srv.accept()
                except (TimeoutError, OSError):
                    continue
                conn.settimeout(1)
                try:
                    self.received += conn.recv(64)
                except OSError:
                    pass
                conn.close()
            for fd in self.fifos:
                try:
                    self.received += os.read(fd, 64)
                except BlockingIOError:
                    pass
            time.sleep(0.02)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        time.sleep(0.3)
        self.stop.set()
        self.thread.join()
        for srv in self.socks:
            srv.close()
        for fd in self.fifos:
            os.close(fd)


def _special_probe(base, items, extra):
    from core.worker_containment import ContainmentLimits, run_contained
    work = base / "wt"
    work.mkdir(exist_ok=True)
    res = run_contained([PY, "-c", _SPECIAL_PROBE, json.dumps([[k, str(p)] for k, p in items])], cwd=work,
                        env={"PATH": "/usr/bin:/bin"}, limits=ContainmentLimits(wall_seconds=60),
                        extra_readonly_paths=[str(e) for e in extra])
    assert res.returncode == 0, res.stderr.decode()[-2000:]
    return res, json.loads(res.stdout.decode().strip().splitlines()[-1])


def test_device_nodes_in_a_readonly_tree_are_masked(open_base):
    """R6-1: a device node in a bound tree is masked (and the read-only remount is nodev); the
    public file next to it stays readable. Sockets and FIFOs refuse instead (R8-1, below)."""
    if os.geteuid() != 0:
        pytest.skip("BLOCKED: an unprivileged caller cannot create device nodes")
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    os.mknod(tree / "zero", 0o666 | 0o020000, os.makedev(1, 5))  # like /dev/zero
    res, out = _special_probe(open_base, [("file", tree / "pub"), ("dev", tree / "zero")], [tree])
    assert out[str(tree / "pub")]["io"] == b"public-v1\n".hex(), out
    r = out[str(tree / "zero")]
    assert r["type"] == "reg" and r["size"] == 0 and not str(r["io"]).startswith("0000"), r


@pytest.mark.parametrize("kind", ["sock", "fifo"])
def test_special_file_appearing_between_scan_and_bind_refuses(tmp_path, monkeypatch, open_base, kind):
    """R6-1 + live view: a socket or FIFO created after the scan is not masked, so the init
    refuses after a validation pass over the bound trees."""
    import core.worker_containment as wc
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    hook = _paused_init(tmp_path, monkeypatch)
    with _HostListener() as host:
        def mutate():
            (host.unix if kind == "sock" else host.fifo)(tree / f"late-{kind}")
        try:
            (_, out), _ = _between_pin_and_bind(
                hook, lambda: _special_probe(open_base, [(kind, tree / f"late-{kind}")], [tree]), mutate)
        except wc.ContainmentUnavailable as exc:
            assert "unvalidated special file" in str(exc), exc
        else:
            pytest.fail(f"no refusal: {out}")
    assert bytes(host.received) == b""


def test_special_file_as_a_readonly_path_refuses(open_base):
    import core.worker_containment as wc
    with _HostListener() as host:
        sock = host.unix(open_base / "s.sock")
        with pytest.raises(wc.ContainmentUnavailable, match="is a special file"):
            _special_probe(open_base, [("sock", sock)], [sock])
    assert bytes(host.received) == b""


def test_socket_created_during_the_run_needs_world_write(open_base):
    """After the validation pass the trees stay live: a socket created during the run is
    reachable only through the "other" bits, like for any local user. Here it is 0770."""
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    marker = "aios-run-" + uuid.uuid4().hex
    late = tree / "late.sock"
    with _HostListener() as host:
        def plant():
            end = time.time() + 30
            while time.time() < end:
                if _host_pids_with(marker[:9] + marker[9:]):
                    host.unix(late, 0o770)
                    return
                time.sleep(0.05)
        t = threading.Thread(target=plant)
        t.start()
        code = ("import os, socket, sys, time\n"
                f"p = {str(late)!r}\n"
                "end = time.time() + 30\n"
                "while not os.path.lexists(p) and time.time() < end:\n    time.sleep(0.05)\n"
                "try:\n    s = socket.socket(socket.AF_UNIX); s.connect(p); s.sendall(b'PING'); print('CONNECTED')\n"
                "except OSError as e:\n    print(type(e).__name__)\n")
        from core.worker_containment import ContainmentLimits, run_contained
        work = _mkdir(open_base / "wt", 0o755)
        res = run_contained([PY, "-c", code, marker], cwd=work, env={"PATH": "/usr/bin:/bin"},
                            limits=ContainmentLimits(wall_seconds=60), extra_readonly_paths=[str(tree)])
        t.join()
    assert res.returncode == 0, res.stderr.decode()[-2000:]
    assert res.stdout.decode().strip() == "PermissionError", res.stdout
    assert bytes(host.received) == b""


def test_mask_target_replaced_after_the_scan_refuses(tmp_path, monkeypatch, open_base):
    """R6-2: masks are mounted on the scanned object (dev/inode checked), not on whatever the
    path names later. A private file swapped for a symlink after the scan refuses the run."""
    import core.worker_containment as wc
    ro = _ro_tree(open_base)
    _write_secret(ro / "priv", "aios-secret-x", 0o600)  # masked at scan time
    hook = _paused_init(tmp_path, monkeypatch)

    def mutate():
        os.rename(ro / "priv", ro / "priv.old")
        os.symlink(str(ro / "sub"), ro / "priv")

    with pytest.raises(wc.ContainmentUnavailable, match="masked entry changed after the scan"):
        _between_pin_and_bind(hook, lambda: _probe(ro, "aios-secret-x", [], ro / "pub.txt"), mutate)


def test_dot_components_refuse_in_the_init(open_base, monkeypatch):
    """R6-3: the parent normalizes paths; the init refuses "." and ".." on its own as well."""
    import core.worker_containment as wc
    ro = _ro_tree(open_base)
    orig = wc._readonly_paths
    monkeypatch.setattr(wc, "_readonly_paths",
                        lambda *a, **k: orig(*a, **k) + [str(ro / "sub" / ".." / "sub")])
    with pytest.raises(wc.ContainmentUnavailable, match="not absolute and normalized"):
        _probe(ro, "aios-secret-x", [], ro / "pub.txt")


@pytest.mark.parametrize("who", ["user", "group"])
def test_default_acl_naming_the_worker_inside_a_tree_refuses(tmp_path, monkeypatch, open_base, who):
    """R5-3: a default ACL naming the worker id on a bound directory would hand files created
    later (here a 0640 file, after the scan) to the worker. The init refuses instead."""
    import core.worker_containment as wc
    ro = _ro_tree(open_base)
    shared = _mkdir(ro / "shared", 0o755)
    marker = "aios-secret-" + uuid.uuid4().hex
    orig = wc._worker_identity

    def identity_then_grant():
        ident = orig()
        if who == "user":
            _set_acl(shared, user_id=ident["worker_uid"], default=True)
        else:
            _set_acl(shared, group_id=ident["worker_gid"], default=True)
        return ident

    monkeypatch.setattr(wc, "_worker_identity", identity_then_grant)
    hook = _paused_init(tmp_path, monkeypatch)
    try:
        (_, data), _ = _between_pin_and_bind(
            hook, lambda: _run_probe(open_base, marker, [shared / "late"], [ro]),
            lambda: _write_secret(shared / "late", marker, 0o640))
    except wc.ContainmentUnavailable as exc:
        assert "names the worker identity (ACL)" in str(exc), exc
        return
    pytest.fail(f"no refusal: {data['reads']}")


def test_entry_owned_by_the_worker_inside_a_tree_refuses(open_base, monkeypatch):
    import core.worker_containment as wc
    if os.geteuid() != 0:
        pytest.skip("BLOCKED: only host root can chown a file to the worker id")
    ro = _ro_tree(open_base)
    orig = wc._worker_identity

    def identity_then_chown():
        ident = orig()
        os.chown(ro / "sub" / "pub2.txt", ident["worker_uid"], -1)
        return ident

    monkeypatch.setattr(wc, "_worker_identity", identity_then_chown)
    with pytest.raises(wc.ContainmentUnavailable, match="names the worker identity"):
        _probe(ro, "aios-secret-x", [], ro / "pub.txt")


def test_worktree_file_changed_during_the_copy_refuses(tmp_path, monkeypatch):
    """R5-4: the source is rewritten after the first 1 MiB was copied; a torn copy must never
    reach the worker."""
    import core.worker_containment as wc
    from core.worker_containment import ContainmentLimits, run_contained
    work = tmp_path / "wt"
    work.mkdir()
    big = work / "big.bin"
    big.write_bytes(b"A" * (4 << 20))
    hook = _paused_init(tmp_path, monkeypatch, copy_pause="big.bin")
    (hook / "release").touch()
    code = ("d = open('big.bin', 'rb').read()\n"
            "print(d.count(b'A'), d.count(b'B'))\n")
    box = {}

    def run():
        try:
            box["res"] = run_contained([PY, "-c", code], cwd=work, env={"PATH": "/usr/bin:/bin"},
                                       limits=ContainmentLimits(wall_seconds=60))
        except BaseException as exc:  # noqa: BLE001
            box["err"] = exc

    t = threading.Thread(target=run)
    t.start()
    end = time.time() + 60
    while not (hook / "copying").exists() and t.is_alive() and time.time() < end:
        time.sleep(0.02)
    assert (hook / "copying").exists(), box
    fd = os.open(big, os.O_WRONLY)
    os.pwrite(fd, b"B" * (4 << 20), 0)  # same inode, new content
    os.close(fd)
    (hook / "copy-release").touch()
    t.join(120)
    if "err" in box:
        assert isinstance(box["err"], wc.ContainmentUnavailable), box["err"]
        assert "changed while copying" in str(box["err"]), box["err"]
        return
    counts = box["res"].stdout.decode().split()
    pytest.fail(f"no refusal; the worker saw A/B byte counts {counts}")


@pytest.mark.parametrize("how", ["hardlink", "foreign_owner"])
def test_worktree_entries_the_setup_identity_should_not_hand_over_refuse(tmp_path, how):
    """R5-5: the copy runs with the setup identity (host root in root mode). A hardlink to a
    file outside the worktree, or a file owned by someone else, must not be copied."""
    from core.worker_containment import ContainmentLimits, ContainmentUnavailable, run_contained
    if how == "foreign_owner" and os.geteuid() != 0:
        pytest.skip("BLOCKED: an unprivileged caller cannot create a file owned by someone else")
    marker = "aios-secret-" + uuid.uuid4().hex
    work = tmp_path / "wt"
    work.mkdir()
    (work / "ok.txt").write_text("fine\n")
    if how == "hardlink":
        outside = tmp_path / "outside-secret"
        _write_secret(outside, marker, 0o600)
        os.link(outside, work / "linked")
    else:
        _write_secret(work / "linked", marker, 0o600)
        os.chown(work / "linked", 12345, 12345)
    code = ("try:\n    print(open('linked').read())\nexcept OSError as e:\n    print(type(e).__name__)\n")
    try:
        res = run_contained([PY, "-c", code], cwd=work, env={"PATH": "/usr/bin:/bin"},
                            limits=ContainmentLimits(wall_seconds=60))
    except ContainmentUnavailable as exc:
        expect = ("hardlink",) if how == "hardlink" else ("not owned by the worktree owner", "not mapped into the sandbox")
        assert any(e in str(exc) for e in expect), exc
        return
    pytest.fail(f"no refusal; worker read: {res.stdout.decode()!r} (secret {'LEAKED' if marker.encode() in res.stdout else 'not seen'})")


# ------------------------------------------------------------------------------- round 8
import importlib.util  # noqa: E402
#
# R8-1: a mask over a socket does not survive the host recreating it (the kernel drops a mount
# whose dentry is unlinked), and any writer of a bound directory can add a socket during the
# run. Sockets and FIFOs in a read-only tree now refuse, and every directory the worker can see
# into must be writable only by host root or the caller (checked in the host namespace).
# R8-2: unmapped host ids show as the overflow id inside the sandbox, so ownership equality in
# the worktree copy could match two different host owners.

R81_ENDPOINTS = [("sock", 0o777), ("sock", 0o770), ("fifo", 0o666)]


@pytest.mark.parametrize("kind,mode", R81_ENDPOINTS)
def test_existing_socket_or_fifo_in_a_readonly_tree_refuses(open_base, kind, mode):
    """The reviewer's E2: a socket present at scan time used to be masked, and the host could
    unlink and recreate it during the run. Now it refuses before the worker exists."""
    import core.worker_containment as wc
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    with _HostListener() as host:
        (host.unix if kind == "sock" else host.fifo)(_mkdir(tree / "run", 0o755) / f"svc.{kind}", mode)
        with pytest.raises(wc.ContainmentUnavailable, match="socket or FIFO in a read-only tree"):
            _special_probe(open_base, [(kind, tree / "run" / f"svc.{kind}")], [tree])
    assert bytes(host.received) == b""


def _untrusted_dir(open_base, how):
    """A read-only tree with one nested directory another principal could write."""
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    bad = _mkdir(_mkdir(tree / "a", 0o755) / "b", 0o755)
    if how == "other_writable":
        bad.chmod(0o777)
    elif how == "other_writable_sticky":
        bad.chmod(0o1777)
    elif how == "group_writable_unknown_group":
        os.chown(bad, -1, 31006)  # no group entry: membership cannot be established
        bad.chmod(0o775)
    elif how == "untrusted_owner":
        os.chown(bad, 31005, -1)
    elif how == "acl_named_user":
        _set_acl_entries(bad, [(0x02, 7, 31005)])
    elif how == "acl_named_group":
        _set_acl_entries(bad, [(0x08, 7, 31006)])
    return tree, bad


def _set_acl_entries(path: Path, named) -> None:
    entries = [(0x01, 7, 0xFFFFFFFF), *[e for e in named if e[0] == 0x02], (0x04, 5, 0xFFFFFFFF),
               *[e for e in named if e[0] == 0x08], (0x10, 7, 0xFFFFFFFF), (0x20, 5, 0xFFFFFFFF)]
    raw = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
    try:
        os.setxattr(path, "system.posix_acl_access", raw)
    except OSError as exc:
        pytest.skip(f"BLOCKED: POSIX ACLs unavailable here ({exc})")


R81_UNTRUSTED = ["other_writable", "other_writable_sticky", "group_writable_unknown_group", "untrusted_owner",
                 "acl_named_user", "acl_named_group"]


@pytest.mark.parametrize("how", R81_UNTRUSTED)
def test_directory_writable_by_another_principal_refuses(open_base, how):
    import core.worker_containment as wc
    if how in ("group_writable_unknown_group", "untrusted_owner") and os.geteuid() != 0:
        pytest.skip("BLOCKED: an unprivileged caller cannot hand a directory to another user or group")
    tree, bad = _untrusted_dir(open_base, how)
    with pytest.raises(wc.ContainmentUnavailable, match="another principal could change it"):
        _run_probe(open_base, "aios-secret-x", [tree / "pub"], [tree])


@pytest.mark.parametrize("how", ["group_writable_caller_gid", "acl_write_for_caller_only", "acl_group_write_for_caller_gid"])
def test_directory_writable_only_by_trusted_principals_is_bound(open_base, how):
    """Positive control: write access that only host root or the caller can exercise is fine.
    Since R8-3 the caller's own gid is trusted as such, without consulting group membership."""
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    sub = _mkdir(tree / "sub", 0o755)
    if how == "group_writable_caller_gid":
        os.chown(sub, -1, os.getegid())
        sub.chmod(0o2775)
    elif how == "acl_write_for_caller_only":
        _set_acl_entries(sub, [(0x02, 7, os.geteuid())])
    else:
        _set_acl_entries(sub, [(0x08, 7, os.getegid())])
    res, data = _run_probe(open_base, "unused-" + uuid.uuid4().hex, [tree / "pub"], [tree])
    assert data["reads"][str(tree / "pub")] == "other:public-v1\n", data
    assert str(tree) in res.report["readonly"]["bound"] and "/usr" in res.report["readonly"]["bound"]


@pytest.mark.parametrize("mode", [0o777, 0o770])
def test_untrusted_principal_cannot_plant_a_socket_after_ready(open_base, mode):
    """The run-time half of R8-1: after the worker is running, another principal tries to
    create (or recreate) a socket in a bound directory. It cannot: the directory passed the
    mutability check, so only root or the caller can write it. The worker then tries to
    connect and send."""
    if os.geteuid() != 0:
        pytest.skip("BLOCKED: acting as another principal needs host root")
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    target = tree / "late.sock"
    marker = "aios-run-" + uuid.uuid4().hex
    outcome = {}

    def other_principal():
        end = time.time() + 30
        while time.time() < end and not _host_pids_with(marker[:9] + marker[9:]):
            time.sleep(0.05)
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                os.setgroups([])
                os.setgid(31006)
                os.setuid(31005)
                s = _socket.socket(_socket.AF_UNIX)
                s.bind(str(target))
                os.chmod(target, mode)
                s.listen(1)
                os.write(w, b"BOUND")
                s.settimeout(10)
                try:
                    conn, _ = s.accept()
                    os.write(w, b" GOT:" + conn.recv(64))
                except OSError:
                    pass
            except OSError as exc:
                os.write(w, type(exc).__name__.encode())
            os._exit(0)
        os.close(w)
        data = b""
        while chunk := os.read(r, 256):
            data += chunk
        os.waitpid(pid, 0)
        outcome["other"] = data.decode()

    t = threading.Thread(target=other_principal)
    t.start()
    code = ("import os, socket, time\n"
            f"p = {str(target)!r}\n"
            "time.sleep(1.5)\n"
            "try:\n    s = socket.socket(socket.AF_UNIX); s.settimeout(2)\n"
            "    s.connect(p); s.sendall(b'PING-FROM-WORKER'); print('CONNECTED')\n"
            "except OSError as e:\n    print(type(e).__name__)\n")
    from core.worker_containment import ContainmentLimits, run_contained
    work = _mkdir(open_base / "wt", 0o755)
    res = run_contained([PY, "-c", code, marker], cwd=work, env={"PATH": "/usr/bin:/bin"},
                        limits=ContainmentLimits(wall_seconds=60), extra_readonly_paths=[str(tree)])
    t.join()
    assert res.returncode == 0, res.stderr.decode()[-2000:]
    assert outcome.get("other") == "PermissionError", outcome
    assert res.stdout.decode().strip() in ("FileNotFoundError", "PermissionError"), res.stdout


# --- R8-2: overflow ids in the worktree snapshot

def _r82_worktree(tmp_path, case):
    """Worktrees whose ownership the sandbox can only see through the overflow id."""
    marker = "aios-secret-" + uuid.uuid4().hex
    work = tmp_path / "wt"
    work.mkdir()
    (work / "ok.txt").write_text("fine\n")
    secret = work / "secret"
    if case == "alice_worktree_bob_root_0640":  # the reviewer's PoC
        _write_secret(secret, marker, 0o640)
        os.chown(secret, 31002, 0)
        os.chown(work / "ok.txt", 31001, 31001)
        os.chown(work, 31001, 31001)
    elif case == "unmapped_uid_on_file":
        _write_secret(secret, marker, 0o644)
        os.chown(secret, 31002, 0)
    elif case == "unmapped_gid_on_file":
        _write_secret(secret, marker, 0o640)
        os.chown(secret, 0, 31003)
    elif case == "overflow_owner_on_worktree_root":  # entries stay mapped (root); only the top is not
        _write_secret(secret, marker, 0o600)
        os.chown(work, 31001, 31001)
    elif case == "overflow_owner_on_nested_dir":
        nested = work / "nested"
        nested.mkdir()
        _write_secret(nested / "secret", marker, 0o644)
        os.chown(nested, 31002, 0)
        secret = nested / "secret"
    return work, secret, marker


R82_CASES = ["alice_worktree_bob_root_0640", "unmapped_uid_on_file", "unmapped_gid_on_file",
             "overflow_owner_on_worktree_root", "overflow_owner_on_nested_dir"]


@pytest.mark.parametrize("case", R82_CASES)
def test_overflow_ids_in_the_worktree_refuse_before_anything_runs(tmp_path, case):
    """Host root calling, ids 31001-31003 unmapped in the sandbox. The snapshot must refuse
    before copying content; the worker command never starts; no snapshot remains."""
    import glob
    from core.worker_containment import ContainmentError, ContainmentLimits, ContainmentUnavailable, run_contained
    if os.geteuid() != 0:
        pytest.skip("BLOCKED: an unprivileged caller cannot create files owned by unmapped ids")
    work, secret, marker = _r82_worktree(tmp_path, case)
    rel = os.path.relpath(secret, work)
    run_marker = "aios-r82-" + uuid.uuid4().hex
    seen = []
    stop = threading.Event()

    def watch():
        while not stop.is_set():
            if _host_pids_with(run_marker[:9] + run_marker[9:]):
                seen.append(True)
            time.sleep(0.02)

    before = set(glob.glob("/tmp/aios-worker-test-home-*"))
    t = threading.Thread(target=watch)
    t.start()
    code = (f"import time\ntry:\n    print(open({rel!r}).read())\nexcept OSError as e:\n    print(type(e).__name__)\n"
            "time.sleep(1)\n")
    try:
        with pytest.raises(ContainmentUnavailable) as info:
            run_contained([PY, "-c", code, run_marker], cwd=work, env={"PATH": "/usr/bin:/bin"},
                          limits=ContainmentLimits(wall_seconds=60))
    finally:
        stop.set()
        t.join()
    assert not isinstance(info.value, ContainmentError)
    assert "not mapped into the sandbox" in str(info.value), info.value
    assert not seen, "the worker command started"
    assert set(glob.glob("/tmp/aios-worker-test-home-*")) == before, "a snapshot root was left behind"


def test_same_owner_worktree_copies_and_stays_readable(tmp_path):
    """Positive control for R8-2 with the namespace maps in the report: every entry is owned by
    the caller (mapped to the setup id), so the snapshot is made and readable."""
    from core.worker_containment import ContainmentLimits, run_contained
    work = tmp_path / "wt"
    (work / "nested").mkdir(parents=True)
    (work / "nested" / "data.txt").write_text("same-owner\n")
    (work / "nested" / "data.txt").chmod(0o600)
    res = run_contained([PY, "-c", "print(open('nested/data.txt').read().strip())"], cwd=work,
                        env={"PATH": "/usr/bin:/bin"}, limits=ContainmentLimits(wall_seconds=60))
    assert res.returncode == 0 and res.stdout.decode().strip() == "same-owner", res.stderr.decode()[-1500:]
    ident = res.report["worker_identity"]
    assert ident["uid_map"][0] == [0, os.geteuid(), 1] and ident["gid_map"][0] == [0, os.getegid(), 1], ident


_R81_WORKER = r"""
import json, os, socket, stat, sys, time
path, pub = sys.argv[1], sys.argv[2]
for _ in range(200):
    try:
        if stat.S_ISSOCK(os.stat(path).st_mode):
            break
    except OSError:
        pass
    time.sleep(0.05)
out = {"seen_socket": stat.S_ISSOCK(os.stat(path).st_mode) if os.path.exists(path) else False}
def attempt(name, fn):
    try:
        out[name] = fn()
    except OSError as e:
        out[name] = type(e).__name__
def stream():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(2); s.connect(path)
    s.sendall(b"STREAM-FROM-WORKER"); return "CONNECTED:" + s.recv(16).decode()
def dgram():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); s.sendto(b"DGRAM-FROM-WORKER", path); return "SENT"
def pair_dgram():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM); a.sendto(b"PAIRD-FROM-WORKER", path); return "SENT"
def pair_stream_sendto():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM); a.sendto(b"PAIRS-FROM-WORKER", path); return "SENT"
def pair_stream_connect():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM); a.connect(path); return "CONNECTED"
def pair_ok():
    a, b = socket.socketpair(); a.sendall(b"x"); return b.recv(1).decode()
for name, fn in [("stream", stream), ("dgram", dgram), ("pair_dgram", pair_dgram),
                 ("pair_stream_sendto", pair_stream_sendto), ("pair_stream_connect", pair_stream_connect),
                 ("pair_stream_local", pair_ok)]:
    attempt(name, fn)
out["pub"] = open(pub).read()
print(json.dumps(out))
"""


@pytest.mark.parametrize("mode", [0o777, 0o770])
@pytest.mark.parametrize("start", ["regular_file_replaced", "absent"])
def test_socket_created_or_recreated_by_the_host_after_ready_is_unreachable(open_base, mode, start):
    """R8-1, the part a scan cannot cover: the host (a trusted principal, so the mutability
    check allows it) unlinks a public file and binds a socket at the same path, or binds a new
    one, after the worker is running. The worker tries stream connect, datagram sendto and
    socketpair tricks; the host listener must receive nothing. socketpair(STREAM) still works."""
    from core.worker_containment import ContainmentLimits, run_contained
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    target = tree / "svc.sock"
    if start == "regular_file_replaced":
        _public(target)
    marker = "aios-r81-" + uuid.uuid4().hex
    got = []
    ready = threading.Event()
    stop = threading.Event()

    def host():
        end = time.time() + 30
        while time.time() < end and not _host_pids_with(marker[:9] + marker[9:]):
            time.sleep(0.02)
        if target.exists():
            target.unlink()
        srv = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        srv.bind(str(target))
        os.chmod(target, mode)
        srv.listen(4)
        srv.settimeout(0.1)
        ready.set()
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
                conn.settimeout(1)
                got.append(conn.recv(64))
                conn.sendall(b"HOST")
            except (TimeoutError, _socket.timeout, OSError):
                pass
        srv.close()

    t = threading.Thread(target=host)
    t.start()
    try:
        work = _mkdir(open_base / "wt", 0o755)
        res = run_contained([PY, "-c", _R81_WORKER, str(target), str(tree / "pub"), marker], cwd=work,
                            env={"PATH": "/usr/bin:/bin"}, limits=ContainmentLimits(wall_seconds=60),
                            extra_readonly_paths=[str(tree)])
    finally:
        stop.set()
        t.join()
    assert ready.is_set(), "host never saw the worker running"
    assert res.returncode == 0, res.stderr.decode()[-2000:]
    out = json.loads(res.stdout.decode().strip().splitlines()[-1])
    assert out["seen_socket"] is True, out  # the worker does see the new socket through the bind
    for name in ("stream", "dgram", "pair_dgram"):
        assert out[name] == "PermissionError", out
    assert out["pair_stream_sendto"] != "SENT" and out["pair_stream_connect"] != "CONNECTED", out
    assert out["pair_stream_local"] == "x", out
    assert out["pub"] == "public-v1\n", out
    assert got == [], got


def test_worker_runs_under_the_af_unix_seccomp_filter(tmp_path):
    """The filter is in force in the worker (Seccomp: 2), refuses socket(AF_UNIX) and io_uring,
    and leaves AF_INET (loopback in the private net namespace) alone."""
    from core.worker_containment import ContainmentLimits, run_contained
    code = ("import ctypes, json, socket\nout = {}\n"
            "out['status'] = [l.split()[1] for l in open('/proc/self/status') if l.startswith('Seccomp:')]\n"
            "try:\n    socket.socket(socket.AF_UNIX); out['unix'] = 'ok'\nexcept OSError as e:\n    out['unix'] = type(e).__name__\n"
            "socket.socket(socket.AF_INET).close(); out['inet'] = 'ok'\n"
            "libc = ctypes.CDLL(None, use_errno=True); p = ctypes.create_string_buffer(120)\n"
            "out['io_uring'] = [libc.syscall(425, 4, p), ctypes.get_errno()]\n"
            "print(json.dumps(out))\n")
    res = run_contained([PY, "-c", code], cwd=tmp_path, env={"PATH": "/usr/bin:/bin"},
                        limits=ContainmentLimits(wall_seconds=60))
    assert res.returncode == 0, res.stderr.decode()[-1500:]
    out = json.loads(res.stdout.decode().strip())
    assert out == {"status": ["2"], "unix": "PermissionError", "inet": "ok", "io_uring": [-1, 1]}, out


def test_seccomp_filter_program_refuses_unknown_architectures():
    """Fail closed: no filter for an architecture we have not encoded means no worker."""
    spec = importlib.util.spec_from_file_location("_wci_r8", Path(__file__).resolve().parents[1] / "core" / "_worker_containment_init.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with pytest.raises(RuntimeError, match="refusing to run the worker"):
        mod._unix_socket_filter("mips")
    raw, n = mod._unix_socket_filter("x86_64")
    assert len(raw) == 8 * n and n > 10


def test_directory_appearing_between_the_host_check_and_the_init_scan_refuses(open_base, monkeypatch):
    """The mutability check runs in the host namespace before the sandbox exists; the init then
    walks the same trees. A directory that appears in between (here world-writable) was never
    checked, so the init refuses it by device/inode instead of binding it."""
    import core.worker_containment as wc
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    real = wc._Mutability.scan

    def scan_then_add(self, readonly):
        checked = real(self, readonly)
        _mkdir(tree / "late", 0o777)
        return checked

    monkeypatch.setattr(wc._Mutability, "scan", scan_then_add)
    with pytest.raises(wc.ContainmentUnavailable, match="was not checked for mutability"):
        _run_probe(open_base, "aios-secret-x", [tree / "pub"], [tree])


# ------------------------------------------------------------------------------- R8-3
#
# A group with no listed members is not a group nobody holds: a setgid binary (or newgrp/sg
# with a group password) hands its gid to anyone, and NSS may not list members at all. Group
# write is trusted only for gid 0 and the caller's own gid; no group database lookup is made.

def _empty_group():
    import grp
    import pwd
    primary = {p.pw_gid for p in pwd.getpwall()}
    for g in grp.getgrall():
        if not g.gr_mem and g.gr_gid not in primary | {0, os.getegid()} and g.gr_gid < 60000:
            return g.gr_gid
    pytest.skip("BLOCKED: no group without members exists here")


def _r83_setgid_setup(open_base):
    """Directory root:<empty group> 2775 inside a bound tree, plus a setgid-<group> copy of
    mkfifo that uid 31005 (untrusted, not in the group) can run."""
    import shutil as _sh
    if os.geteuid() != 0:
        pytest.skip("BLOCKED: a setgid binary of another group and a second user need host root")
    gid = _empty_group()
    mkfifo = _sh.which("mkfifo")
    if not mkfifo:
        pytest.skip("BLOCKED: mkfifo not installed")
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    tools = _mkdir(tree / "tools", 0o755)
    os.chown(tools, 0, gid)
    tools.chmod(0o2775)
    helper = _mkdir(open_base / "bin", 0o755) / "r8-mkfifo"
    _sh.copy(mkfifo, helper)
    os.chown(helper, 0, gid)
    helper.chmod(0o2755)

    def as_untrusted(target):
        pid = os.fork()
        if pid == 0:
            try:
                os.setgroups([])
                os.setgid(31006)
                os.setuid(31005)
                os.execv(str(helper), [str(helper), "-m", "0666", str(target)])
            finally:
                os._exit(127)
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])

    # precondition, outside any sandbox: the vector is real on this host
    pre = tools / "precondition.fifo"
    assert as_untrusted(pre) == 0, "setgid mkfifo as uid 31005 failed (nosuid mount?)"
    st = os.stat(pre)
    assert (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (31005, gid, 0o666), st
    pre.unlink()
    return gid, tree, tools, as_untrusted


def _r83_run_with_planter(open_base, tree, tools, as_untrusted):
    """Run a worker that writes into tools/late.fifo while uid 31005 plants that FIFO after the
    worker is visible on the host. Returns (result or exception, planter state, bytes received)."""
    from core.worker_containment import ContainmentLimits, run_contained
    late = tools / "late.fifo"
    marker = "aios-r83-" + uuid.uuid4().hex
    state = {"worker_seen": False, "planted": False, "plant_rc": None, "finished": False}
    got = []
    stop = threading.Event()

    def planter():
        try:
            while not stop.is_set():
                if _host_pids_with(marker[:9] + marker[9:]):
                    state["worker_seen"] = True
                    break
                time.sleep(0.02)
            if not state["worker_seen"]:
                return
            state["plant_rc"] = as_untrusted(late)
            state["planted"] = state["plant_rc"] == 0 and late.exists()
            if not state["planted"]:
                return
            fd = os.open(late, os.O_RDONLY | os.O_NONBLOCK)
            while not stop.is_set():
                try:
                    if data := os.read(fd, 64):
                        got.append(data)
                except BlockingIOError:
                    pass
                time.sleep(0.05)
            os.close(fd)
        finally:
            state["finished"] = True

    code = (f"import os, time\np = {str(late)!r}\n"
            "for _ in range(200):\n    if os.path.exists(p): break\n    time.sleep(0.05)\n"
            "try:\n    fd = os.open(p, os.O_WRONLY | os.O_NONBLOCK); os.write(fd, b'FIFO-FROM-WORKER'); print('WROTE')\n"
            "except OSError as e:\n    print(type(e).__name__)\n"
            "time.sleep(0.5)\n")
    t = threading.Thread(target=planter)
    t.start()
    try:
        outcome = run_contained([PY, "-c", code, marker], cwd=_mkdir(open_base / "wt", 0o755),
                                env={"PATH": "/usr/bin:/bin"}, limits=ContainmentLimits(wall_seconds=60),
                                extra_readonly_paths=[str(tree)])
    except Exception as exc:  # noqa: BLE001 - returned to the caller, which asserts on it
        outcome = exc
    finally:
        time.sleep(0.3)
        stop.set()
        t.join(10)
    return outcome, state, got, late


def test_empty_group_setgid_harness_control_shows_the_attack_when_the_check_is_disabled(open_base, monkeypatch):
    """Control for the R8-3 regression test below: with the group check forced to "trusted" (the
    89a25b3 behaviour, patched in the test only), the same harness really completes the chain:
    the worker starts, uid 31005 plants the FIFO through the setgid helper during the run, the
    worker writes and the host reads it. So the refusal asserted below is what stops it."""
    import core.worker_containment as wc
    gid, tree, tools, as_untrusted = _r83_setgid_setup(open_base)
    monkeypatch.setattr(wc._Mutability, "gid_trusted", lambda self, g: True)
    outcome, state, got, late = _r83_run_with_planter(open_base, tree, tools, as_untrusted)
    assert not isinstance(outcome, Exception), outcome
    assert state == {"worker_seen": True, "planted": True, "plant_rc": 0, "finished": True}, state
    st = os.stat(late)
    assert (st.st_uid, st.st_gid, st.st_mode & 0o7777) == (31005, gid, 0o666), st
    assert outcome.stdout.decode().strip() == "WROTE" and got == [b"FIFO-FROM-WORKER"], (outcome.stdout, got)


def test_empty_group_with_a_setgid_binary_lets_an_untrusted_user_plant_a_fifo_and_refuses(open_base):
    """The reviewer's R8-3 PoC as a regression test, with the real policy: the run refuses on the
    root:<empty group> 2775 directory. The planter's state shows why nothing was written: the
    worker never became visible, so no FIFO was planted (on 89a25b3 the worker started and wrote)."""
    from core.worker_containment import ContainmentUnavailable
    gid, tree, tools, as_untrusted = _r83_setgid_setup(open_base)
    outcome, state, got, late = _r83_run_with_planter(open_base, tree, tools, as_untrusted)
    assert isinstance(outcome, ContainmentUnavailable), (outcome, state, got)
    assert f"read-only directory {tools} is group-writable for gid {gid}" in str(outcome), outcome
    assert state == {"worker_seen": False, "planted": False, "plant_rc": None, "finished": True}, state
    assert got == [] and not late.exists()


@pytest.mark.parametrize("how", ["mode_empty_group", "acl_empty_group"])
def test_group_refusal_happens_before_anything_is_created(open_base, monkeypatch, how):
    """The R8-3 refusal is a host-side filesystem decision taken before the sandbox exists: no
    cgroup, no scratch root, no process. Each of those is made to fail loudly if reached."""
    import core.worker_containment as wc
    gid = _empty_group()
    tree = _mkdir(open_base / "tree", 0o755)
    _public(tree / "pub")
    sub = _mkdir(tree / "sub", 0o755)
    if how == "mode_empty_group":
        if os.geteuid() != 0:
            pytest.skip("BLOCKED: an unprivileged caller cannot chgrp a directory to a group it is not in")
        os.chown(sub, 0, gid)
        sub.chmod(0o2775)
    else:
        _set_acl_entries(sub, [(0x08, 7, gid)])

    def reached(what):
        def fail(*_a, **_k):
            raise AssertionError(f"{what} reached before the group refusal")
        return fail

    monkeypatch.setattr(wc, "_Cgroup", reached("cgroup setup"))
    monkeypatch.setattr(wc.tempfile, "mkdtemp", reached("scratch root"))
    monkeypatch.setattr(wc.os, "fork", reached("fork"))
    monkeypatch.setattr(wc.subprocess, "Popen", reached("subprocess"), raising=False)
    with pytest.raises(wc.ContainmentUnavailable, match=f"read-only directory {sub} "):
        wc.run_contained([PY, "-c", "pass"], cwd=_mkdir(open_base / "wt", 0o755), env={"PATH": "/usr/bin:/bin"},
                         limits=ContainmentLimits(wall_seconds=30), extra_readonly_paths=[str(tree)])


def _fake_dir_stat(gid, mode=0o42775):
    return os.stat_result((mode, 1, 1, 2, os.geteuid(), gid, 4096, 0, 0, 0))


def test_group_trust_does_not_depend_on_the_group_database(tmp_path, monkeypatch):
    """NSS that cannot enumerate (sssd without enumeration, LDAP down) must not change the
    answer: the policy makes no group or passwd lookup at all. Every lookup raises here."""
    import grp
    import pwd
    import core.worker_containment as wc

    def boom(*_a, **_k):
        raise AssertionError("group/passwd database consulted")

    for mod, names in ((grp, ("getgrgid", "getgrnam", "getgrall")), (pwd, ("getpwuid", "getpwnam", "getpwall"))):
        for name in names:
            monkeypatch.setattr(mod, name, boom)
    m = wc._Mutability()
    assert m.gid_trusted(0) and m.gid_trusted(os.getegid())
    for gid in (31006, 50, 65534):
        if gid not in (0, os.getegid()):
            assert not m.gid_trusted(gid), gid
    d = tmp_path / "d"
    d.mkdir()
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        m.check_dir(fd, _fake_dir_stat(os.getegid()), str(d))  # caller's gid: allowed
        with pytest.raises(wc.ContainmentUnavailable, match="group-writable for gid 31006"):
            m.check_dir(fd, _fake_dir_stat(31006), str(d))
    finally:
        os.close(fd)


def test_group_without_members_is_not_trusted(tmp_path):
    """An empty group (members per the group database: none) is untrusted, for mode bits and for
    ACL entries. Runs unprivileged: the mode case uses the real directory with a fake stat."""
    import core.worker_containment as wc
    gid = _empty_group()
    m = wc._Mutability()
    assert not m.gid_trusted(gid)
    d = tmp_path / "d"
    d.mkdir()
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(wc.ContainmentUnavailable, match=f"group-writable for gid {gid}"):
            m.check_dir(fd, _fake_dir_stat(gid), str(d))
    finally:
        os.close(fd)
    _set_acl_entries(d, [(0x08, 7, gid)])
    fd = os.open(d, os.O_RDONLY | os.O_DIRECTORY)
    try:
        with pytest.raises(wc.ContainmentUnavailable, match=f"grants write to gid {gid} by ACL"):
            m.check_dir(fd, os.fstat(fd), str(d))
    finally:
        os.close(fd)
