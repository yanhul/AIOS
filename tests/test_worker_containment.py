"""PROC-TREE-01: adversarial containment tests for AgentRepairWorker.test (Linux).

Liveness is checked from the host by a unique marker in each hostile process's argv, never by a
pid the sandbox reports (sandbox pids belong to a different PID namespace).
"""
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
        assert r["containment"]["process_limit_via"]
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
    assert (tmp_path / "big.bin").stat().st_size <= 2 << 20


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
        assert residue.exists()
        before = residue.stat().st_size
        time.sleep(1.0)
        assert residue.stat().st_size == before, "a process kept writing to the workspace after test()"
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
