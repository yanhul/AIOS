"""B09 remediation regressions: F1 (parent /proc environ), F3 (grant scope), F5 (Git)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SECRET = "SYNTHETIC-B09-SECRET-0123456789"
LINUX = sys.platform.startswith("linux")


def _accept_unprotected_parent_if_needed(monkeypatch):
    """Non-Linux has no F1 boundary: spawning with credential-named parent vars
    requires an explicit, recorded risk acceptance (never a security pass)."""
    if not LINUX:
        monkeypatch.setenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", "1")


def _drop_to_nobody():  # pragma: no cover - runs in the forked child
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)


def _run_as_unprivileged(code: str, env: dict) -> subprocess.CompletedProcess:
    """Run ``code`` as a same-UID, capability-free parent (root would bypass F1)."""
    preexec = _drop_to_nobody if hasattr(os, "geteuid") and os.geteuid() == 0 else None
    return subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=env, text=True,
                          capture_output=True, timeout=60, preexec_fn=preexec)


# ---------------------------------------------------------------- F1 (R2)

_F1_PARENT = textwrap.dedent('''
    import json, sys
    from adapters.bounded_process import run_bounded
    probe = ("import json,os\\n"
             "try:\\n"
             "    data = open('/proc/%d/environ' % os.getppid(), 'rb').read()\\n"
             "    print(json.dumps({'readable': True, 'leak': b'__SECRET__' in data}))\\n"
             "except OSError as e:\\n"
             "    print(json.dumps({'readable': False, 'errno': e.errno}))\\n")
    p = run_bounded([sys.executable, "-c", probe], timeout=20,
                    max_stdout_bytes=4096, max_stderr_bytes=4096)
    print(p.stdout.decode().strip())
''').replace("__SECRET__", SECRET)


@pytest.mark.skipif(not LINUX, reason="F1 boundary is Linux-only; no Windows/macOS claim")
def test_r2_f1_same_uid_child_cannot_read_parent_proc_environ():
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(ROOT),
           "PYTHONDONTWRITEBYTECODE": "1", "HOME": "/tmp",
           "AIOS_PROVIDER_SIGNING_KEYS": json.dumps({"provider-a": SECRET})}
    proc = _run_as_unprivileged(_F1_PARENT, env)
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    assert result.get("leak") is not True, result
    assert result == {"readable": False, "errno": 13}, result


@pytest.mark.skipif(not LINUX, reason="Linux-only")
def test_f1_spawn_fails_closed_when_nondumpable_cannot_be_established(monkeypatch):
    from core import parent_hardening
    from core.process_env import child_process_environment
    from adapters.bounded_process import run_bounded

    monkeypatch.setattr(parent_hardening, "_prctl", lambda *a: -1)
    with pytest.raises(parent_hardening.ParentEnvironExposureError):
        child_process_environment({"PATH": "/usr/bin"})
    with pytest.raises(parent_hardening.ParentEnvironExposureError):
        run_bounded([sys.executable, "-c", "print(1)"], timeout=5,
                    max_stdout_bytes=64, max_stderr_bytes=64)


@pytest.mark.skipif(not LINUX, reason="Linux-only")
def test_f1_parent_is_nondumpable_after_preparing_child_env():
    from core.parent_hardening import PR_GET_DUMPABLE, _prctl, LINUX_NONDUMPABLE
    from core.parent_hardening import ensure_parent_environ_confidential

    assert ensure_parent_environ_confidential() == LINUX_NONDUMPABLE
    assert _prctl(PR_GET_DUMPABLE) == 0


@pytest.mark.parametrize("platform", ["win32", "darwin", "freebsd14"])
def test_f1_contract_non_linux_fails_closed_with_credentials_present(platform):
    from core import parent_hardening as ph

    with pytest.raises(ph.ParentEnvironExposureError, match="no parent-environment confidentiality boundary"):
        ph.ensure_parent_environ_confidential(
            environ={"PATH": "x", "GITHUB_TOKEN": "t"}, platform=platform)


@pytest.mark.parametrize("platform", ["win32", "darwin"])
def test_f1_contract_non_linux_requires_explicit_risk_acceptance(platform):
    from core import parent_hardening as ph

    # Even a PATH-only snapshot is not proof that no opaque secret exists.
    for source in ({"PATH": "x"}, {"PATH": "x", "PRIVATE_BLOB": "opaque-secret"}):
        with pytest.raises(ph.ParentEnvironExposureError):
            ph.ensure_parent_environ_confidential(environ=source, platform=platform)

    accepted = ph.ensure_parent_environ_confidential(
        environ={"PATH": "x", "PRIVATE_BLOB": "opaque-secret",
                 ph.RISK_ACCEPT_ENV: "1"}, platform=platform)
    assert accepted == ph.UNPROTECTED_RISK_ACCEPTED
    assert not ph.is_security_pass(accepted)
    assert ph.is_security_pass(ph.LINUX_NONDUMPABLE)
    # Risk acceptance must be exactly "1"; anything else still fails closed.
    with pytest.raises(ph.ParentEnvironExposureError):
        ph.ensure_parent_environ_confidential(
            environ={"PRIVATE_BLOB": "opaque-secret", ph.RISK_ACCEPT_ENV: "yes"},
            platform=platform)


def test_f1_risk_acceptance_flag_is_not_forwarded_to_children():
    from core.process_env import child_process_environment

    assert "AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON" not in child_process_environment(
        {"PATH": "x", "AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON": "1"})


@pytest.mark.skipif(LINUX, reason="runtime check of the non-Linux contract")
def test_f1_native_non_linux_spawn_refused_without_risk_acceptance(monkeypatch):
    from core.parent_hardening import ParentEnvironExposureError
    from adapters.bounded_process import run_bounded

    monkeypatch.delenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-token")
    with pytest.raises(ParentEnvironExposureError):
        run_bounded([sys.executable, "-c", "print(1)"], timeout=10,
                    max_stdout_bytes=64, max_stderr_bytes=64)


# ---------------------------------------------------------------- F3

def _grant(monkeypatch):
    from core.provider_authority import grant_provider_signing_key

    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", json.dumps({"provider-a": SECRET}))
    _accept_unprotected_parent_if_needed(monkeypatch)
    return grant_provider_signing_key("provider-a", authorized_providers=frozenset({"provider-a"}))


_GRANDCHILD = (
    "import json,os,sys\n"
    "spec = sys.argv[1] if len(sys.argv) > 1 else ''\n"
    "fd_read = None\n"
    "if spec:\n"
    "    try:\n"
    "        if spec.startswith('handle:'):\n"
    "            import msvcrt\n"
    "            fd = msvcrt.open_osfhandle(int(spec[7:]), os.O_RDONLY)\n"
    "        else:\n"
    "            fd = int(spec)\n"
    "        fd_read = os.read(fd, 4096).decode('utf-8', 'replace')\n"
    "    except (OSError, ValueError):\n"
    "        fd_read = 'EBADF'\n"
    "print(json.dumps({'env_leak': %r in json.dumps(dict(os.environ)), 'fd_read': fd_read}))\n"
    % SECRET
)


def _child(consume_first: bool, inherit_fds: bool) -> str:
    return textwrap.dedent(f'''
        import json, os, subprocess, sys
        spec = os.environ.get("AIOS_PROVIDER_SIGNING_GRANT_FD", "")
        consumed = None
        if {consume_first!r}:
            from core.provider_authority import consume_inherited_provider_signing_keys
            consumed = consume_inherited_provider_signing_keys()
        args = [sys.executable, "-c", {_GRANDCHILD!r}, spec]
        gc = subprocess.run(args, env=dict(os.environ), capture_output=True, text=True,
                            close_fds={not inherit_fds!r})
        print(json.dumps({{"spec": spec, "consumed": consumed,
                          "grandchild": json.loads(gc.stdout)}}))
    ''')


def _run_child(monkeypatch, code):
    from adapters.bounded_process import run_bounded

    proc = run_bounded([sys.executable, "-c", code], timeout=30, max_stdout_bytes=8192,
                       max_stderr_bytes=8192, cwd=str(ROOT), provider_signing_grant=_grant(monkeypatch))
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.decode().strip().splitlines()[-1])


def test_f3_grant_is_not_in_child_environment_and_names_only_a_pipe(monkeypatch):
    out = _run_child(monkeypatch, _child(consume_first=False, inherit_fds=False))
    assert out["spec"] and SECRET not in out["spec"]
    assert out["grandchild"]["env_leak"] is False


def test_f3_grandchild_without_inherited_handles_gets_nothing(monkeypatch):
    out = _run_child(monkeypatch, _child(consume_first=False, inherit_fds=False))
    assert out["grandchild"]["env_leak"] is False
    assert SECRET not in (out["grandchild"]["fd_read"] or "")


def test_f3_child_consumes_then_inheriting_grandchild_gets_nothing(monkeypatch):
    out = _run_child(monkeypatch, _child(consume_first=True, inherit_fds=True))
    assert out["consumed"] == {"provider-a": SECRET}
    assert out["grandchild"]["env_leak"] is False
    assert SECRET not in (out["grandchild"]["fd_read"] or "")


def test_f3_boundary_non_consuming_child_leaks_grant_to_inheriting_grandchild(monkeypatch):
    """Characterises the proven scope: the grant goes to the FIRST READER in the
    child's tree. A child that spawns a descendant with inherited fds/handles
    before consuming hands it the key. This is why the claim is "first reader",
    not "one process". If this ever fails, re-evaluate the documented scope."""
    out = _run_child(monkeypatch, _child(consume_first=False, inherit_fds=True))
    assert out["grandchild"]["env_leak"] is False
    assert SECRET in (out["grandchild"]["fd_read"] or ""), out


@pytest.mark.skipif(not LINUX, reason="Linux-only")
def test_f3_consuming_child_becomes_nondumpable(monkeypatch):
    code = ("import json\n"
            "from core.provider_authority import consume_inherited_provider_signing_keys as c\n"
            "from core.parent_hardening import _prctl, PR_GET_DUMPABLE\n"
            "before = _prctl(PR_GET_DUMPABLE); c()\n"
            "print(json.dumps({'before': before, 'after': _prctl(PR_GET_DUMPABLE)}))")
    from adapters.bounded_process import run_bounded

    proc = run_bounded([sys.executable, "-c", code], timeout=30, max_stdout_bytes=4096,
                       max_stderr_bytes=4096, cwd=str(ROOT), provider_signing_grant=_grant(monkeypatch))
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout.decode()) == {"before": 1, "after": 0}


@pytest.mark.parametrize(
    "stage",
    ["get_osfhandle", "set_handle_inheritable", "startupinfo", "lp_attribute_list", "popen_extra"],
)
def test_f3_windows_pipe_setup_fault_injection_closes_fds_without_double_close_or_masking(
    monkeypatch, stage
):
    import types
    from adapters import bounded_process

    class InjectedFault(RuntimeError):
        pass

    opened_pipes = []
    closed_fds = []
    real_pipe = os.pipe
    real_close = os.close

    def tracking_pipe():
        r, w = real_pipe()
        opened_pipes.append((r, w))
        return r, w

    def tracking_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    class FakeStartupInfo:
        def __init__(self):
            if stage == "startupinfo":
                raise InjectedFault("startupinfo failed")
            self._attrs = None

        @property
        def lpAttributeList(self):
            return self._attrs

        @lpAttributeList.setter
        def lpAttributeList(self, value):
            if stage == "lp_attribute_list":
                raise InjectedFault("lpAttributeList failed")
            self._attrs = value

    class FailingDict(dict):
        def __setitem__(self, key, value):
            if stage == "popen_extra":
                raise InjectedFault("popen_extra failed")
            return super().__setitem__(key, value)

    def fake_get_osfhandle(fd):
        if stage == "get_osfhandle":
            raise InjectedFault("get_osfhandle failed")
        return 2000 + fd

    def fake_set_handle_inheritable(handle, inheritable):
        if stage == "set_handle_inheritable":
            raise InjectedFault("set_handle_inheritable failed")

    fake_msvcrt = types.SimpleNamespace(get_osfhandle=fake_get_osfhandle)
    monkeypatch.setitem(sys.modules, "msvcrt", fake_msvcrt)
    monkeypatch.setattr(bounded_process.os, "name", "nt")
    monkeypatch.setattr(bounded_process.os, "pipe", tracking_pipe)
    monkeypatch.setattr(bounded_process.os, "close", tracking_close)
    monkeypatch.setattr(
        bounded_process.os, "set_handle_inheritable", fake_set_handle_inheritable, raising=False
    )
    monkeypatch.setattr(bounded_process.subprocess, "STARTUPINFO", FakeStartupInfo, raising=False)

    popen_extra = FailingDict() if stage == "popen_extra" else {}
    with pytest.raises(InjectedFault, match=f"{stage.replace('lp_attribute_list', 'lpAttributeList')} failed"):
        bounded_process._prepare_grant_pipe(b'{"provider-a":"secret"}', popen_extra)

    assert len(opened_pipes) == 1
    read_fd, write_fd = opened_pipes[0]
    assert closed_fds.count(write_fd) == 1
    assert closed_fds.count(read_fd) == 1
    with pytest.raises(OSError):
        os.fstat(read_fd)
    with pytest.raises(OSError):
        os.fstat(write_fd)


def test_f3_windows_pipe_failure_regression_no_fd_leak_in_run_bounded(monkeypatch):
    import types
    from adapters import bounded_process

    class InjectedFault(OSError):
        pass

    opened_pipes = []
    closed_fds = []
    real_pipe = os.pipe
    real_close = os.close

    def tracking_pipe():
        r, w = real_pipe()
        opened_pipes.append((r, w))
        return r, w

    def tracking_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    job_closed = []

    class FakeJob:
        def assign_and_resume(self, proc):
            pass

        def close(self):
            job_closed.append(True)

    popen_called = []
    monkeypatch.setitem(
        sys.modules, "msvcrt", types.SimpleNamespace(get_osfhandle=lambda fd: 4000 + fd)
    )
    monkeypatch.setattr(bounded_process.os, "name", "nt")
    monkeypatch.setattr(bounded_process.os, "pipe", tracking_pipe)
    monkeypatch.setattr(bounded_process.os, "close", tracking_close)
    monkeypatch.setattr(
        bounded_process.os,
        "set_handle_inheritable",
        lambda h, inheritable: (_ for _ in ()).throw(InjectedFault("set_handle_inheritable boom")),
        raising=False,
    )
    monkeypatch.setattr(bounded_process, "child_process_environment", lambda *a, **kw: {})
    monkeypatch.setattr(bounded_process, "_WindowsJob", FakeJob)
    monkeypatch.setattr(
        bounded_process.subprocess, "Popen", lambda *a, **kw: popen_called.append((a, kw))
    )


    baseline_fds = set(os.listdir("/proc/self/fd")) if LINUX else None
    for idx in range(5):
        closed_before = len(closed_fds)
        with pytest.raises(InjectedFault, match="set_handle_inheritable boom"):
            bounded_process.run_bounded(
                [sys.executable, "-c", "print(1)"],
                timeout=5,
                max_stdout_bytes=64,
                max_stderr_bytes=64,
                provider_signing_grant=_grant(monkeypatch),
            )
        iter_closed = closed_fds[closed_before:]
        read_fd, write_fd = opened_pipes[idx]
        assert iter_closed.count(read_fd) == 1
        assert iter_closed.count(write_fd) == 1
        with pytest.raises(OSError):
            os.fstat(read_fd)

    assert not popen_called
    assert len(job_closed) == 5
    assert len(opened_pipes) == 5
    if LINUX:
        assert set(os.listdir("/proc/self/fd")) == baseline_fds
    assert bounded_process.SPAWN_LOCK.acquire(blocking=False)
    bounded_process.SPAWN_LOCK.release()


def test_f3_pipe_setup_preserves_windows_handle_list_and_posix_pass_fds_semantics(monkeypatch):
    import types
    from adapters import bounded_process

    class FakeStartupInfo:
        def __init__(self):
            self.lpAttributeList = None

    monkeypatch.setitem(
        sys.modules, "msvcrt", types.SimpleNamespace(get_osfhandle=lambda fd: 5000 + fd)
    )
    monkeypatch.setattr(bounded_process.os, "name", "nt")
    monkeypatch.setattr(
        bounded_process.os, "set_handle_inheritable", lambda handle, inheritable: None, raising=False
    )
    monkeypatch.setattr(bounded_process.subprocess, "STARTUPINFO", FakeStartupInfo, raising=False)

    win_extra = {}
    win_fd, win_spec = bounded_process._prepare_grant_pipe(b'{"k":"v"}', win_extra)
    try:
        assert win_spec == f"handle:{5000 + win_fd}"
        assert win_extra["close_fds"] is True
        assert win_extra["startupinfo"].lpAttributeList == {"handle_list": [5000 + win_fd]}
    finally:
        os.close(win_fd)

    monkeypatch.setattr(bounded_process.os, "name", "posix")
    posix_extra = {}
    posix_fd, posix_spec = bounded_process._prepare_grant_pipe(b'{"k":"v"}', posix_extra)
    try:
        assert posix_spec == str(posix_fd)
        assert posix_extra["pass_fds"] == (posix_fd,)
    finally:
        os.close(posix_fd)


def test_f3_windows_pipe_cleanup_requires_base_exception_for_keyboard_interrupt(monkeypatch):
    import types
    from adapters import bounded_process

    opened_pipes = []
    closed_fds = []
    real_pipe = os.pipe
    real_close = os.close

    def tracking_pipe():
        r, w = real_pipe()
        opened_pipes.append((r, w))
        return r, w

    def tracking_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    def raise_keyboard_interrupt():
        raise KeyboardInterrupt("simulated interrupt after set_handle_inheritable")

    monkeypatch.setitem(
        sys.modules, "msvcrt", types.SimpleNamespace(get_osfhandle=lambda fd: 6000 + fd)
    )
    monkeypatch.setattr(bounded_process.os, "name", "nt")
    monkeypatch.setattr(bounded_process.os, "pipe", tracking_pipe)
    monkeypatch.setattr(bounded_process.os, "close", tracking_close)
    monkeypatch.setattr(
        bounded_process.os, "set_handle_inheritable", lambda handle, inheritable: None, raising=False
    )
    monkeypatch.setattr(
        bounded_process.subprocess, "STARTUPINFO", raise_keyboard_interrupt, raising=False
    )

    with pytest.raises(KeyboardInterrupt, match="simulated interrupt"):
        bounded_process._prepare_grant_pipe(b'{"provider-a":"secret"}', {})

    assert len(opened_pipes) == 1
    read_fd, write_fd = opened_pipes[0]
    assert closed_fds.count(write_fd) == 1
    assert closed_fds.count(read_fd) == 1
    with pytest.raises(OSError):
        os.fstat(read_fd)
    with pytest.raises(OSError):
        os.fstat(write_fd)


def test_f3_windows_pipe_cleanup_when_close_write_fd_raises(monkeypatch):
    import types
    from adapters import bounded_process

    opened_pipes = []
    closed_fds = []
    real_pipe = os.pipe
    real_close = os.close

    def tracking_pipe():
        r, w = real_pipe()
        opened_pipes.append((r, w))
        return r, w

    def failing_write_close(fd):
        closed_fds.append(fd)
        real_close(fd)
        if opened_pipes and fd == opened_pipes[0][1]:
            raise OSError("close write_fd failed")

    monkeypatch.setitem(
        sys.modules, "msvcrt", types.SimpleNamespace(get_osfhandle=lambda fd: 7000 + fd)
    )
    monkeypatch.setattr(bounded_process.os, "name", "nt")
    monkeypatch.setattr(bounded_process.os, "pipe", tracking_pipe)
    monkeypatch.setattr(bounded_process.os, "close", failing_write_close)
    monkeypatch.setattr(
        bounded_process.os, "set_handle_inheritable", lambda handle, inheritable: None, raising=False
    )

    with pytest.raises(OSError, match="close write_fd failed"):
        bounded_process._prepare_grant_pipe(b'{"provider-a":"secret"}', {})

    assert len(opened_pipes) == 1
    read_fd, write_fd = opened_pipes[0]
    assert closed_fds.count(write_fd) == 1
    assert closed_fds.count(read_fd) == 1
    with pytest.raises(OSError):
        os.fstat(read_fd)
    with pytest.raises(OSError):
        os.fstat(write_fd)


@pytest.mark.skipif(os.name != "nt", reason="Windows-native handle verification requires Windows")
def test_f3_windows_native_handle_invalidated_on_startupinfo_failure(monkeypatch):
    import ctypes
    import msvcrt
    from adapters import bounded_process

    captured_handles = []
    real_get_osfhandle = msvcrt.get_osfhandle

    def spy_get_osfhandle(fd):
        h = real_get_osfhandle(fd)
        captured_handles.append(h)
        return h

    class FailingStartupInfo:
        def __init__(self):
            raise OSError("injected STARTUPINFO failure")

    monkeypatch.setattr(msvcrt, "get_osfhandle", spy_get_osfhandle)
    monkeypatch.setattr(bounded_process.subprocess, "STARTUPINFO", FailingStartupInfo)

    with pytest.raises(OSError, match="injected STARTUPINFO failure"):
        bounded_process._prepare_grant_pipe(b'{"provider-a":"secret"}', {})

    assert len(captured_handles) == 2
    assert captured_handles[0] == captured_handles[1]
    handle = captured_handles[0]
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetHandleInformation.argtypes = (ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong))
    kernel32.GetHandleInformation.restype = ctypes.c_int
    flags = ctypes.c_ulong()
    ok = kernel32.GetHandleInformation(ctypes.c_void_p(handle), ctypes.byref(flags))
    err = ctypes.get_last_error()
    assert ok == 0
    assert err == 6  # ERROR_INVALID_HANDLE


@pytest.mark.parametrize("os_name", ["nt", "posix"])
def test_f3_pipe_cleanup_when_os_write_raises(monkeypatch, os_name):
    from adapters import bounded_process

    opened_pipes = []
    closed_fds = []
    real_pipe = os.pipe
    real_close = os.close

    def tracking_pipe():
        r, w = real_pipe()
        opened_pipes.append((r, w))
        return r, w

    def tracking_close(fd):
        closed_fds.append(fd)
        return real_close(fd)

    def failing_write(fd, data):
        raise OSError("injected os.write failure")

    monkeypatch.setattr(bounded_process.os, "name", os_name)
    monkeypatch.setattr(bounded_process.os, "pipe", tracking_pipe)
    monkeypatch.setattr(bounded_process.os, "write", failing_write)
    monkeypatch.setattr(bounded_process.os, "close", tracking_close)

    baseline_fds = set(os.listdir("/proc/self/fd")) if LINUX else None
    with pytest.raises(OSError, match="injected os.write failure"):
        bounded_process._prepare_grant_pipe(b'{"provider-a":"secret"}', {})

    assert len(opened_pipes) == 1
    read_fd, write_fd = opened_pipes[0]
    assert closed_fds.count(read_fd) == 1
    assert closed_fds.count(write_fd) == 1
    with pytest.raises(OSError):
        os.fstat(read_fd)
    with pytest.raises(OSError):
        os.fstat(write_fd)
    if LINUX:
        assert set(os.listdir("/proc/self/fd")) == baseline_fds


# ---------------------------------------------------------------- F3-2 child lifecycle

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX signals and process groups")


class _F32:
    """Runs run_bounded on a real child and reports whether that child is still alive."""

    def __init__(self, monkeypatch):
        from adapters import bounded_process

        self.bp, self.mp, self.procs = bounded_process, monkeypatch, []
        real = subprocess.Popen

        def spy(command, *args, **kwargs):
            proc = real(command, *args, **kwargs)
            if kwargs.get("start_new_session") or kwargs.get("creationflags"):
                self.procs.append(proc)
                self.after_spawn()
            return proc

        self.after_spawn = lambda: None
        monkeypatch.setattr(bounded_process.subprocess, "Popen", spy)

    def run(self, code="import time; time.sleep(60)", timeout=20.0, **kw):
        return self.bp.run_bounded([sys.executable, "-c", code], timeout=timeout, max_stdout_bytes=4096,
                                   max_stderr_bytes=4096, cleanup_grace_seconds=1.0, **kw)

    def assert_reaped(self, count=1):
        assert len(self.procs) == count
        for proc in self.procs:
            assert proc.returncode is not None, "child was not reaped"


@pytest.fixture
def f32(monkeypatch):
    import signal

    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    helper = _F32(monkeypatch)
    yield helper
    signal.signal(signal.SIGINT, previous)
    for proc in helper.procs:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def _interrupt():
    """A real SIGINT; its handler runs in the main thread whichever thread calls this."""
    import signal

    signal.raise_signal(signal.SIGINT)


def test_f3_2_grant_close_failure_after_spawn_kills_child(f32, monkeypatch):
    real_close, armed = os.close, []
    f32.after_spawn = lambda: armed.append(True)

    def close(fd):
        real_close(fd)
        if armed:
            armed.clear()
            raise OSError(5, "injected close failure")

    grant = _grant(monkeypatch)
    monkeypatch.setattr(f32.bp.os, "close", close)
    with pytest.raises(OSError, match="injected close failure") as info:
        f32.run(provider_signing_grant=grant)
    f32.assert_reaped()
    assert info.value.cleanup["direct_child_exited"] is True


def test_f3_2_spawn_error_is_not_masked_by_grant_close_error(f32, monkeypatch):
    real_close, armed = os.close, []

    def popen(*args, **kwargs):
        armed.append(True)
        raise RuntimeError("injected spawn failure")

    def close(fd):
        real_close(fd)
        if armed:
            armed.clear()
            raise OSError(5, "injected close failure")

    grant = _grant(monkeypatch)
    f32.bp.child_process_environment({})  # hardening may itself spawn: do it before patching
    monkeypatch.setattr(f32.bp, "child_process_environment", lambda *a, **k: dict(os.environ))
    monkeypatch.setattr(f32.bp.subprocess, "Popen", popen)
    monkeypatch.setattr(f32.bp.os, "close", close)
    with pytest.raises(RuntimeError, match="injected spawn failure"):
        f32.run(provider_signing_grant=grant)


def test_f3_2_spawn_close_failure_before_release_is_reported_without_retry(f32, monkeypatch):
    """The real close helper runs once; the injected OS close failure stays observable."""
    real_close, pipes, attempts = os.close, [], []
    real_helper = f32.bp._close_grant_fd_once
    helper_calls = []

    def helper(fd, **kwargs):
        helper_calls.append(fd)
        return real_helper(fd, **kwargs)

    def pipe():
        pair = real_pipe()
        pipes.append(pair)
        return pair

    real_pipe = os.pipe

    def close(fd):
        if pipes and fd == pipes[0][0]:
            attempts.append(fd)
            raise OSError(5, "injected close failure before release")
        return real_close(fd)

    grant = _grant(monkeypatch)
    f32.bp.child_process_environment({})
    monkeypatch.setattr(f32.bp, "child_process_environment", lambda *a, **k: dict(os.environ))
    monkeypatch.setattr(f32.bp, "_close_grant_fd_once", helper)
    monkeypatch.setattr(f32.bp.os, "pipe", pipe)
    monkeypatch.setattr(f32.bp.os, "close", close)
    monkeypatch.setattr(f32.bp.subprocess, "Popen",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("injected spawn failure")))
    try:
        with pytest.raises(RuntimeError, match="injected spawn failure") as info:
            f32.run(provider_signing_grant=grant)
        read_fd, write_fd = pipes[0]
        assert attempts == [read_fd], "real grant close path must attempt exactly once"
        assert helper_calls == [write_fd, read_fd], "setup write-FD and spawn-failure read-FD closes must traverse the audited helper"
        assert info.value.grant_fd_close_status == "UNKNOWN"
        assert "injected close failure before release" in info.value.grant_fd_close_error
        assert any("descriptor state UNKNOWN" in note for note in info.value.__notes__)
        os.fstat(read_fd)  # failed close happened before release; test owns cleanup
    finally:
        for pair in pipes:
            for fd in pair:
                try:
                    real_close(fd)
                except OSError:
                    pass


def test_f3_2_successful_spawn_close_failure_is_annotated_and_child_reaped(f32, monkeypatch):
    real_close, real_prepare = os.close, f32.bp._prepare_grant_pipe
    real_helper = f32.bp._close_grant_fd_once
    read_fds, attempts, helper_calls = [], [], []

    def helper(fd, **kwargs):
        helper_calls.append(fd)
        return real_helper(fd, **kwargs)

    def prepare(*args, **kwargs):
        result = real_prepare(*args, **kwargs)
        read_fds.append(result[0])
        return result

    def close(fd):
        if read_fds and fd == read_fds[0]:
            attempts.append(fd)
            raise OSError(5, "injected post-spawn close failure")
        return real_close(fd)

    monkeypatch.setattr(f32.bp, "_prepare_grant_pipe", prepare)
    monkeypatch.setattr(f32.bp, "_close_grant_fd_once", helper)
    monkeypatch.setattr(f32.bp.os, "close", close)
    with pytest.raises(OSError, match="injected post-spawn close failure") as info:
        f32.run(provider_signing_grant=_grant(monkeypatch))
    f32.assert_reaped()
    assert attempts == read_fds
    assert len(read_fds) == 1 and helper_calls.count(read_fds[0]) == 1
    assert len(helper_calls) == 2 and helper_calls[0] != read_fds[0], "setup write-FD and grant read-FD must each traverse the audited helper"
    assert info.value.grant_fd_close_status == "UNKNOWN"
    assert "injected post-spawn close failure" in info.value.grant_fd_close_error
    assert any("descriptor state UNKNOWN" in note for note in info.value.__notes__)
    try:
        os.fstat(read_fds[0])
    finally:
        for fd in read_fds:
            try:
                real_close(fd)
            except OSError:
                pass


def test_f3_2_interrupt_transfers_grant_close_evidence_to_keyboard_interrupt(f32, monkeypatch):
    real_close, real_prepare = os.close, f32.bp._prepare_grant_pipe
    real_helper = f32.bp._close_grant_fd_once
    read_fds, attempts, helper_calls = [], [], []

    def helper(fd, **kwargs):
        helper_calls.append(fd)
        return real_helper(fd, **kwargs)

    def prepare(*args, **kwargs):
        result = real_prepare(*args, **kwargs)
        read_fds.append(result[0])
        return result

    def close(fd):
        if read_fds and fd == read_fds[0]:
            attempts.append(fd)
            raise OSError(5, "injected close failure during interrupt")
        return real_close(fd)

    f32.after_spawn = _interrupt
    monkeypatch.setattr(f32.bp, "_prepare_grant_pipe", prepare)
    monkeypatch.setattr(f32.bp, "_close_grant_fd_once", helper)
    monkeypatch.setattr(f32.bp.os, "close", close)
    with pytest.raises(KeyboardInterrupt) as info:
        f32.run(provider_signing_grant=_grant(monkeypatch))
    f32.assert_reaped()
    assert attempts == read_fds
    assert len(read_fds) == 1 and helper_calls.count(read_fds[0]) == 1
    assert len(helper_calls) == 2 and helper_calls[0] != read_fds[0], "setup write-FD and interrupt read-FD must each traverse the audited helper"
    assert info.value.grant_fd_close_status == "UNKNOWN"
    assert "injected close failure during interrupt" in info.value.grant_fd_close_error
    assert any("worker" in note and "UNKNOWN" in note for note in info.value.__notes__)
    try:
        os.fstat(read_fds[0])
    finally:
        for fd in read_fds:
            try:
                real_close(fd)
            except OSError:
                pass


def test_f3_2_interrupt_transfers_setup_spawn_close_evidence(f32, monkeypatch):
    real_close, real_pipe = os.close, os.pipe
    real_helper = f32.bp._close_grant_fd_once
    pipes, attempts, helper_calls = [], [], []

    def helper(fd, **kwargs):
        helper_calls.append(fd)
        return real_helper(fd, **kwargs)

    def pipe():
        pair = real_pipe()
        pipes.append(pair)
        return pair

    def close(fd):
        if pipes and fd == pipes[0][0]:
            attempts.append(fd)
            raise OSError(5, "injected close failure after spawn exception")
        return real_close(fd)

    def popen(*args, **kwargs):
        _interrupt()
        raise RuntimeError("injected Popen failure")

    monkeypatch.setattr(f32.bp, "child_process_environment", lambda *a, **k: dict(os.environ))
    monkeypatch.setattr(f32.bp, "_close_grant_fd_once", helper)
    monkeypatch.setattr(f32.bp.os, "pipe", pipe)
    monkeypatch.setattr(f32.bp.os, "close", close)
    monkeypatch.setattr(f32.bp.subprocess, "Popen", popen)
    with pytest.raises(KeyboardInterrupt) as info:
        f32.run(provider_signing_grant=_grant(monkeypatch))
    f32.assert_reaped(0)
    assert attempts == [pipes[0][0]]
    assert helper_calls == [pipes[0][1], pipes[0][0]], "setup write-FD and interrupt spawn-failure read-FD must traverse the helper"
    assert info.value.grant_fd_close_status == "UNKNOWN"
    assert "injected close failure after spawn exception" in info.value.grant_fd_close_error
    assert isinstance(info.value.__cause__, RuntimeError)
    assert str(info.value.__cause__) == "injected Popen failure"
    assert any("worker operation also failed" in note and "injected Popen failure" in note
               for note in info.value.__notes__)
    assert any("worker" in note for note in info.value.__notes__)
    try:
        assert os.fstat(pipes[0][0])
    finally:
        for pair in pipes:
            for fd in pair:
                try:
                    real_close(fd)
                except OSError:
                    pass


def test_f3_2_prepare_pipe_setup_error_keeps_primary_and_reports_read_close(monkeypatch):
    from adapters import bounded_process

    real_close, real_pipe, real_write = os.close, os.pipe, os.write
    pipes, attempts, helper_calls = [], [], []
    real_helper = bounded_process._close_grant_fd_once

    def helper(fd, **kwargs):
        helper_calls.append(fd)
        return real_helper(fd, **kwargs)

    def pipe():
        pair = real_pipe()
        pipes.append(pair)
        return pair

    def write(fd, data):
        raise RuntimeError("injected pipe write failure")

    def close(fd):
        if pipes and fd == pipes[0][0]:
            attempts.append(fd)
            raise OSError(5, "injected read close failure")
        return real_close(fd)

    monkeypatch.setattr(bounded_process, "_close_grant_fd_once", helper)
    monkeypatch.setattr(bounded_process.os, "pipe", pipe)
    monkeypatch.setattr(bounded_process.os, "write", write)
    monkeypatch.setattr(bounded_process.os, "close", close)
    try:
        with pytest.raises(RuntimeError, match="injected pipe write failure") as info:
            bounded_process._prepare_grant_pipe(b"synthetic-secret", {})
        read_fd, write_fd = pipes[0]
        assert attempts == [read_fd]
        assert helper_calls == [write_fd, read_fd], "every owned setup FD must use the close helper"
        assert info.value.grant_fd_close_status == "UNKNOWN"
        assert "injected read close failure" in info.value.grant_fd_close_error
        assert any("descriptor state UNKNOWN" in note for note in info.value.__notes__)
        os.fstat(read_fd)
    finally:
        for pair in pipes:
            for fd in pair:
                try:
                    real_close(fd)
                except OSError:
                    pass


def test_f3_2_prepare_pipe_preserves_write_and_both_close_failures(monkeypatch):
    from adapters import bounded_process

    real_close, real_pipe = os.close, os.pipe
    pipes, attempts, helper_calls = [], [], []
    real_helper = bounded_process._close_grant_fd_once

    def pipe():
        pair = real_pipe()
        pipes.append(pair)
        return pair

    def helper(fd, **kwargs):
        helper_calls.append(fd)
        return real_helper(fd, **kwargs)

    def fail_write(fd, data):
        raise RuntimeError("primary write failure")

    def fail_both_closes(fd):
        attempts.append(fd)
        raise OSError(5, "close failure fd " + str(fd))

    monkeypatch.setattr(bounded_process.os, "pipe", pipe)
    monkeypatch.setattr(bounded_process.os, "write", fail_write)
    monkeypatch.setattr(bounded_process, "_close_grant_fd_once", helper)
    monkeypatch.setattr(bounded_process.os, "close", fail_both_closes)
    try:
        with pytest.raises(RuntimeError, match="primary write failure") as info:
            bounded_process._prepare_grant_pipe(b"synthetic-secret", {})
        read_fd, write_fd = pipes[0]
        assert attempts == [write_fd, read_fd]
        assert helper_calls == [write_fd, read_fd]
        assert info.value.grant_fd_close_status == "UNKNOWN"
        detail = info.value.grant_fd_close_error
        assert f"close failure fd {write_fd}" in detail
        assert f"close failure fd {read_fd}" in detail
    finally:
        # Both injected failures occur before the underlying close; this test
        # still owns both descriptors and may retire them with the saved real close.
        for pair in pipes:
            for fd in pair:
                try:
                    real_close(fd)
                except OSError:
                    pass


def test_f3_2_prepare_pipe_write_close_error_is_unknown_without_retry(monkeypatch):
    from adapters import bounded_process

    real_close, real_pipe = os.close, os.pipe
    pipes, attempts, helper_calls = [], [], []
    real_helper = bounded_process._close_grant_fd_once

    def helper(fd, **kwargs):
        helper_calls.append(fd)
        return real_helper(fd, **kwargs)

    def pipe():
        pair = real_pipe()
        pipes.append(pair)
        return pair

    def close(fd):
        if pipes and fd == pipes[0][1]:
            attempts.append(fd)
            raise OSError(5, "injected write close failure")
        return real_close(fd)

    monkeypatch.setattr(bounded_process, "_close_grant_fd_once", helper)
    monkeypatch.setattr(bounded_process.os, "pipe", pipe)
    monkeypatch.setattr(bounded_process.os, "close", close)
    try:
        with pytest.raises(OSError, match="injected write close failure") as info:
            bounded_process._prepare_grant_pipe(b"synthetic-secret", {})
        read_fd, write_fd = pipes[0]
        assert attempts == [write_fd]
        assert helper_calls == [write_fd, read_fd], "both cleanup closes must traverse the helper"
        assert info.value.grant_fd_close_status == "UNKNOWN"
        assert "injected write close failure" in info.value.grant_fd_close_error
        with pytest.raises(OSError):
            os.fstat(read_fd)
        os.fstat(write_fd)
    finally:
        for pair in pipes:
            for fd in pair:
                try:
                    real_close(fd)
                except OSError:
                    pass


def test_f3_2_prepare_pipe_late_setup_error_keeps_primary_and_reports_read_close(monkeypatch):
    import types
    from adapters import bounded_process

    real_close, real_pipe = os.close, os.pipe
    pipes, attempts = [], []

    class InjectedFault(RuntimeError):
        pass

    def pipe():
        pair = real_pipe()
        pipes.append(pair)
        return pair

    def close(fd):
        if pipes and fd == pipes[0][0]:
            attempts.append(fd)
            raise OSError(5, "injected late read close failure")
        return real_close(fd)

    monkeypatch.setitem(sys.modules, "msvcrt", types.SimpleNamespace(get_osfhandle=lambda fd: 9000 + fd))
    monkeypatch.setattr(bounded_process.os, "name", "nt")
    monkeypatch.setattr(bounded_process.os, "pipe", pipe)
    monkeypatch.setattr(bounded_process.os, "close", close)
    monkeypatch.setattr(bounded_process.os, "set_handle_inheritable",
                        lambda *a: (_ for _ in ()).throw(InjectedFault("injected handle setup failure")),
                        raising=False)
    try:
        with pytest.raises(InjectedFault, match="injected handle setup failure") as info:
            bounded_process._prepare_grant_pipe(b"synthetic-secret", {})
        read_fd, write_fd = pipes[0]
        assert attempts == [read_fd]
        assert info.value.grant_fd_close_status == "UNKNOWN"
        assert "injected late read close failure" in info.value.grant_fd_close_error
        assert os.fstat(read_fd)
    finally:
        for pair in pipes:
            for fd in pair:
                try:
                    real_close(fd)
                except OSError:
                    pass


@pytest.mark.parametrize("fail_at", [1, 2, 3, 4])  # owner, stdout, stderr, stdin
def test_f3_2_thread_start_failure_kills_child(f32, monkeypatch, fail_at):
    import threading

    real_start, calls = threading.Thread.start, []

    def start(self):
        calls.append(self)
        if len(calls) == fail_at:
            raise RuntimeError("can't start new thread")
        real_start(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    with pytest.raises(RuntimeError, match="can't start new thread") as info:
        f32.run(input=b"x")
    f32.assert_reaped(0 if fail_at == 1 else 1)
    if fail_at > 1:
        assert info.value.cleanup["direct_child_exited"] is True


def test_f3_2_worker_start_failure_spawns_nothing(f32, monkeypatch):
    def refuse(*args):
        raise RuntimeError("can't start new thread")

    monkeypatch.setattr(f32.bp._thread, "start_new_thread", refuse)
    with pytest.raises(RuntimeError, match="can't start new thread"):
        f32.run()
    f32.assert_reaped(0)


def test_f3_2_interrupt_inside_popen_kills_child(f32):
    f32.after_spawn = _interrupt  # child exists, Popen() has not returned to its caller
    with pytest.raises(KeyboardInterrupt) as info:
        f32.run()
    f32.assert_reaped()
    assert info.value.cleanup["status"] in f32.bp.CLEANUP_STATUSES


def test_f3_2_interrupt_while_supervising_kills_child(f32):
    import threading

    timer = threading.Timer(0.5, _interrupt)
    timer.start()
    began = time.monotonic()
    with pytest.raises(KeyboardInterrupt) as info:
        f32.run()
    timer.join()
    f32.assert_reaped()
    assert time.monotonic() - began < 10
    assert info.value.cleanup["direct_child_exited"] is True


@posix_only
@pytest.mark.parametrize("interrupts", [1, 2, 3, 4])
def test_f3_2_interrupts_during_cleanup_neither_hang_nor_abandon(f32, monkeypatch, tmp_path, interrupts):
    """An escaped descendant holds stdout while SIGINT lands inside the cleanup."""
    import threading

    real_cleanup = f32.bp._posix_cleanup

    def cleanup(proc, grace):
        for _ in range(interrupts):
            _interrupt()
            time.sleep(0.12)  # longer than the caller's wait slice: each one is delivered
        return real_cleanup(proc, grace)

    monkeypatch.setattr(f32.bp, "_posix_cleanup", cleanup)
    escaped = tmp_path / "escaped"
    code = ("import subprocess, sys, time\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'], start_new_session=True)\n"
            f"open({str(escaped)!r}, 'w').write(str(p.pid))\n"
            "time.sleep(0.3)\n")
    began = time.monotonic()
    with pytest.raises(KeyboardInterrupt) as info:
        f32.run(code)
    elapsed = time.monotonic() - began
    # Release the pipe now: otherwise its fds close later, under another test's fd count.
    os.kill(int(escaped.read_text()), 9)
    for thread in threading.enumerate():
        if "_reader" in thread.name:
            thread.join(10)
    assert elapsed < 8, "cleanup blocked on a pipe held by a foreign process"
    f32.assert_reaped()
    assert info.value.cleanup["pipes_closed"] is False


def test_f3_2_interrupt_before_worker_claims_spawns_nothing(f32, monkeypatch):
    import threading

    real_start, late = f32.bp._thread.start_new_thread, []

    def start(function, args):
        late.append(function)
        _interrupt()
        return real_start(function, args)

    monkeypatch.setattr(f32.bp._thread, "start_new_thread", start)
    with pytest.raises(KeyboardInterrupt):
        f32.run()
    worker = threading.Thread(target=late[0])  # the worker is scheduled only now
    worker.start()
    worker.join(10)
    for thread in threading.enumerate():
        if thread.name == "bounded-process-owner":
            thread.join(10)
    f32.assert_reaped(0)


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows HANDLE_FLAG_PROTECT_FROM_CLOSE")
def test_f3_2_windows_protected_grant_handle_is_noninheritable_before_close(f32, monkeypatch):
    import ctypes
    import msvcrt
    from ctypes import wintypes

    real_close, real_prepare = os.close, f32.bp._prepare_grant_pipe
    read_fds, handles = [], []
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    kernel32.SetHandleInformation.restype = wintypes.BOOL
    kernel32.GetHandleInformation.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetHandleInformation.restype = wintypes.BOOL
    protect_from_close = 0x00000002

    def prepare(*args, **kwargs):
        result = real_prepare(*args, **kwargs)
        read_fds.append(result[0])
        return result

    def close(fd):
        if read_fds and fd == read_fds[0]:
            handle = msvcrt.get_osfhandle(fd)
            handles.append(handle)
            assert os.get_handle_inheritable(handle) is False, (
                "grant handle inheritance must be disabled before the close attempt"
            )
            if not kernel32.SetHandleInformation(handle, protect_from_close, protect_from_close):
                raise OSError(ctypes.get_last_error(), "SetHandleInformation(PROTECT_FROM_CLOSE) failed")
        return real_close(fd)

    monkeypatch.setattr(f32.bp, "_prepare_grant_pipe", prepare)
    monkeypatch.setattr(f32.bp.os, "close", close)
    try:
        with pytest.raises(OSError) as info:
            f32.run(provider_signing_grant=_grant(monkeypatch))
        f32.assert_reaped()
        assert len(handles) == 1
        assert info.value.grant_fd_close_status == "UNKNOWN"
        assert "descriptor state UNKNOWN" in info.value.grant_fd_close_error
        flags = wintypes.DWORD()
        assert kernel32.GetHandleInformation(handles[0], ctypes.byref(flags)), (
            "protected handle should remain valid after CloseHandle failure"
        )
        assert flags.value & protect_from_close
    finally:
        # The CRT fd number is ambiguous after _close reports failure. Never
        # call os.close/real_close on it again; retire only the captured HANDLE.
        if handles:
            kernel32.SetHandleInformation(handles[0], protect_from_close, 0)
            assert kernel32.CloseHandle(handles[0]), "test-owned HANDLE cleanup failed"


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows HANDLE semantics")
def test_f3_2_windows_spawn_failure_clears_inheritance_before_single_close(monkeypatch):
    import ctypes
    import msvcrt
    from ctypes import wintypes
    from adapters import bounded_process as bp

    real_close = os.close
    handles, fds, attempts = [], [], []
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    k32.SetHandleInformation.restype = wintypes.BOOL
    k32.GetHandleInformation.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetHandleInformation.restype = wintypes.BOOL
    protect = 0x2

    def close(fd):
        if fds and fd == fds[0]:
            attempts.append(fd)
            h = msvcrt.get_osfhandle(fd)
            handles.append(h)
            assert os.get_handle_inheritable(h) is False, "spawn-failure path must clear inheritance"
            assert k32.SetHandleInformation(h, protect, protect)
        return real_close(fd)

    def fail_spawn(*args, **kwargs):
        raise RuntimeError("native spawn failure")

    real_pipe = os.pipe
    def track_pipe():
        pair = real_pipe()
        fds.append(pair[0])
        return pair

    grant = _grant(monkeypatch)
    monkeypatch.setattr(bp.os, "pipe", track_pipe)
    monkeypatch.setattr(bp.os, "close", close)
    monkeypatch.setattr(bp.subprocess, "Popen", fail_spawn)
    try:
        with pytest.raises(RuntimeError, match="native spawn failure") as info:
            bp.run_bounded([sys.executable, "-c", "pass"], provider_signing_grant=grant,
                           timeout=5, max_stdout_bytes=64, max_stderr_bytes=64,
                           cleanup_grace_seconds=1)
        assert attempts == [fds[0]]
        assert info.value.grant_fd_close_status == "UNKNOWN"
        flags = wintypes.DWORD()
        assert k32.GetHandleInformation(handles[0], ctypes.byref(flags))
        assert flags.value & protect
    finally:
        if handles:
            k32.SetHandleInformation(handles[0], protect, 0)
            assert k32.CloseHandle(handles[0]), "test-owned HANDLE cleanup failed"


@pytest.mark.skipif(os.name != "nt", reason="requires native Windows HANDLE semantics")
def test_f3_2_windows_inheritability_clear_error_is_reported(monkeypatch):
    import ctypes
    import msvcrt
    from ctypes import wintypes
    from adapters import bounded_process as bp

    real_close, real_set = os.close, os.set_handle_inheritable
    handles, fds, attempts = [], [], []
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    k32.SetHandleInformation.restype = wintypes.BOOL
    k32.GetHandleInformation.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetHandleInformation.restype = wintypes.BOOL
    protect = 0x2

    def set_inheritable(handle, inheritable):
        if not inheritable:
            raise OSError(5, "injected inheritance clear failure")
        return real_set(handle, inheritable)

    def close(fd):
        if fds and fd == fds[0]:
            attempts.append(fd)
            h = msvcrt.get_osfhandle(fd)
            handles.append(h)
            assert k32.SetHandleInformation(h, protect, protect)
        return real_close(fd)

    def fail_spawn(*args, **kwargs):
        raise RuntimeError("spawn failed for inheritability test")

    real_pipe = os.pipe
    def track_pipe():
        pair = real_pipe()
        fds.append(pair[0])
        return pair

    grant = _grant(monkeypatch)
    monkeypatch.setattr(bp.os, "pipe", track_pipe)
    monkeypatch.setattr(bp.os, "set_handle_inheritable", set_inheritable)
    monkeypatch.setattr(bp.os, "close", close)
    monkeypatch.setattr(bp.subprocess, "Popen", fail_spawn)
    try:
        with pytest.raises(RuntimeError, match="spawn failed for inheritability test") as info:
            bp.run_bounded([sys.executable, "-c", "pass"], provider_signing_grant=grant,
                           timeout=5, max_stdout_bytes=64, max_stderr_bytes=64,
                           cleanup_grace_seconds=1)
        assert attempts == [fds[0]]
        assert info.value.grant_fd_close_status == "UNKNOWN"
        assert "injected inheritance clear failure" in info.value.grant_fd_close_error
        flags = wintypes.DWORD()
        assert k32.GetHandleInformation(handles[0], ctypes.byref(flags))
        assert flags.value & protect
    finally:
        if handles:
            k32.SetHandleInformation(handles[0], protect, 0)
            assert k32.CloseHandle(handles[0]), "test-owned HANDLE cleanup failed"


def test_f3_2_cleanup_description_keeps_process_and_fd_status_separate():
    from adapters import bounded_process as bp

    error = RuntimeError("synthetic cleanup failure")
    error.grant_fd_close_status = "UNKNOWN"
    error.grant_fd_close_error = "synthetic descriptor close error"
    cleanup = {"status": bp.CLEANUP_CONFIRMED, "survivors": [], "error": None}

    bp._attach_cleanup(error, cleanup)
    rendered = bp.describe_cleanup(error.cleanup)
    assert "cleanup_status=CLEANUP_CONFIRMED" in rendered
    assert "grant_fd_close_status=UNKNOWN" in rendered
    assert "synthetic descriptor close error" in rendered


def test_f3_2_failed_grant_close_never_closes_a_reused_number(f32, monkeypatch):
    """close() releases the fd, then reports an error; another thread takes the number at once."""
    real_close, real_prepare, grant_fd, stranger = os.close, f32.bp._prepare_grant_pipe, [], []

    def prepare(*args):
        result = real_prepare(*args)
        grant_fd.append(result[0])
        return result

    def close(fd):
        real_close(fd)
        if grant_fd and fd == grant_fd[0] and not stranger:
            stranger.append(os.dup2(keep[0], fd))
            raise OSError(5, "injected failure after close")

    keep = os.pipe()
    grant = _grant(monkeypatch)
    monkeypatch.setattr(f32.bp, "_prepare_grant_pipe", prepare)
    monkeypatch.setattr(f32.bp.os, "close", close)
    try:
        with pytest.raises(OSError, match="injected failure after close"):
            f32.run(provider_signing_grant=grant)
        assert stranger == grant_fd, "the test needs the number to be reused"
        os.fstat(stranger[0])  # still open: it belongs to someone else
        f32.assert_reaped()
    finally:
        for fd in (*stranger, *keep):
            real_close(fd)


_SIGNALLED = """
import os, signal, subprocess, sys, time
sys.path.insert(0, {root!r})
from adapters import bounded_process as bp
signal.signal(signal.SIGBREAK if os.name == "nt" else signal.SIGINT, signal.default_int_handler)
phase, ready, procs = {phase!r}, {ready!r}, []
def mark():
    with open(ready, "w") as f:
        f.write("1")
    time.sleep(1.5)  # the signals arrive while the owner thread is inside this phase
real_popen, real_kill = subprocess.Popen, bp.kill_process_tree
def popen(command, *a, **k):
    proc = real_popen(command, *a, **k)
    if command[0] == sys.executable:
        procs.append(proc)
        if phase == "popen":
            mark()
    return proc
def kill(*a):
    if phase == "cleanup":
        mark()
    return real_kill(*a)
real_supervise = bp._supervise
def supervise(*a):
    if phase == "supervise":
        with open(ready, "w") as f:
            f.write("1")
    return real_supervise(*a)
subprocess.Popen, bp.kill_process_tree, bp._supervise = popen, kill, supervise
try:
    bp.run_bounded([sys.executable, "-c", "import time; time.sleep({sleep})"], timeout=30,
                   max_stdout_bytes=64, max_stderr_bytes=64)
    outcome = "returned"
except BaseException as exc:
    outcome = type(exc).__name__ + " " + str((getattr(exc, "cleanup", None) or {{}}).get("status"))
print(outcome, len(procs), procs[0].returncode is not None, bp.SPAWN_LOCK.locked())
"""


@pytest.mark.parametrize("phase,count", [("popen", 1), ("popen", 4), ("supervise", 1), ("cleanup", 1), ("cleanup", 4)])
def test_f3_2_real_os_interrupt_from_another_process(tmp_path, phase, count):
    """A real SIGINT (POSIX) or console CTRL_BREAK event (Windows), sent by this process."""
    import signal

    ready = tmp_path / "ready"
    script = _SIGNALLED.format(root=str(ROOT), phase=phase, ready=str(ready), sleep=0.2 if phase == "cleanup" else 60)
    nt = os.name == "nt"
    proc = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if nt else 0)
    try:
        deadline = time.monotonic() + 30
        while not (ready.exists() and ready.stat().st_size) and time.monotonic() < deadline:
            assert proc.poll() is None, proc.communicate()
            time.sleep(0.02)
        for _ in range(count):
            time.sleep(0.15)
            proc.send_signal(signal.CTRL_BREAK_EVENT if nt else signal.SIGINT)
        out, err = proc.communicate(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    expected = "CLEANUP_CONFIRMED" if nt or LINUX else "CLEANUP_"
    assert proc.returncode == 0, err
    assert out.startswith(f"KeyboardInterrupt {expected}"), out
    assert out.split()[2:] == ["1", "True", "False"], out  # one child, reaped, lock free


@pytest.mark.parametrize("count", [1, 2, 3, 4])
def test_f3_2_interrupts_in_the_callers_wait_keep_the_first_one(f32, monkeypatch, count):
    import _thread

    real_allocate, raised = _thread.allocate_lock, []

    class Gate:
        def __init__(self):
            self.real, self.waits = real_allocate(), 0

        def acquire(self, *args, **kwargs):
            if kwargs.get("timeout") is not None:
                self.waits += 1
                if f32.procs and len(raised) < count:
                    raised.append(KeyboardInterrupt(f"wait interrupt {len(raised) + 1}"))
                    raise raised[-1]
            return self.real.acquire(*args, **kwargs)

        def release(self):
            self.real.release()

    monkeypatch.setattr(f32.bp, "_thread", type("T", (), {
        "allocate_lock": staticmethod(Gate), "start_new_thread": staticmethod(_thread.start_new_thread)}))
    with pytest.raises(KeyboardInterrupt) as info:
        f32.run()
    assert len(raised) == count and info.value is raised[0]
    f32.assert_reaped()
    assert info.value.cleanup["direct_child_exited"] is True
    assert not f32.bp.SPAWN_LOCK.locked()


def _pid_gone(pid):
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        return False
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not handle:
        return ctypes.get_last_error() == 87  # ERROR_INVALID_PARAMETER: no such process
    try:
        return kernel32.WaitForSingleObject(handle, 0) == 0
    finally:
        kernel32.CloseHandle(handle)


@pytest.mark.parametrize("daemon", [True, False])
def test_f3_2_interpreter_exit_does_not_abandon_the_child(tmp_path, daemon):
    """The main thread returns while another thread is still inside run_bounded()."""
    pid_file, cleaned = tmp_path / "pid", tmp_path / "cleaned"
    child = f"import os, time; open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(40)"
    script = textwrap.dedent(f"""
        import os, sys, threading, time
        sys.path.insert(0, {str(ROOT)!r})
        from adapters import bounded_process
        real = bounded_process.kill_process_tree
        def recording(*args):
            record = real(*args)
            # On Windows the Job Object alone would also kill the child at exit: prove that
            # the owner thread itself finished the cleanup.
            with open({str(cleaned)!r}, "a") as f:
                f.write(record["status"] + " main_alive=" + str(threading.main_thread().is_alive()))
            return record
        bounded_process.kill_process_tree = recording
        def call():
            try:
                bounded_process.run_bounded([sys.executable, "-c", {child!r}], timeout={20 if daemon else 4},
                                            max_stdout_bytes=64, max_stderr_bytes=64)
            except Exception as exc:
                print(type(exc).__name__)
        threading.Thread(target=call, daemon={daemon}).start()
        while not (os.path.exists({str(pid_file)!r}) and os.path.getsize({str(pid_file)!r})):
            time.sleep(0.02)
    """)
    began = time.monotonic()
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60)
    elapsed = time.monotonic() - began
    assert proc.returncode == 0, proc.stderr
    assert _pid_gone(int(pid_file.read_text()))
    assert cleaned.read_text() == "CLEANUP_CONFIRMED main_alive=False"
    if daemon:
        assert elapsed < 15, "exit must cancel the run, not wait for its timeout"
    else:
        assert proc.stdout.strip() == "TimeoutExpired"  # a live caller keeps its full timeout


def _open_descriptors():
    """Open fds (POSIX) or kernel handles (Windows) of this process."""
    import gc

    gc.collect()
    if os.name != "nt":
        return len(os.listdir("/dev/fd"))
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.GetProcessHandleCount.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    count = wintypes.DWORD()
    assert kernel32.GetProcessHandleCount(kernel32.GetCurrentProcess(), ctypes.byref(count))
    return count.value


def _settled_growth(before):
    """Growth once asynchronous releases (exiting threads, processes) are done. A leak never settles."""
    deadline = time.monotonic() + 10
    while (growth := _open_descriptors() - before) > 0 and time.monotonic() < deadline:
        time.sleep(0.1)
    return growth


def test_f3_2_descriptor_count_sees_a_single_leak():
    """Positive control for the leak tests: one leaked pipe must be visible."""
    before = _open_descriptors()
    r, w = os.pipe()
    try:
        assert _open_descriptors() - before == 2
    finally:
        os.close(r)
        os.close(w)
    assert _settled_growth(before) <= 0


@pytest.mark.parametrize("outcome", ["success", "timeout", "stdout_cap", "stderr_cap", "spawn_failure",
                                     "cleanup_failure", "supervise_failure", "interrupt"])
def test_f3_2_no_descriptor_leak(f32, monkeypatch, outcome):
    """fd count on Linux/macOS, GetProcessHandleCount on Windows; every run carries a grant."""
    bp = f32.bp

    def once():
        grant = _grant(monkeypatch)
        with monkeypatch.context() as patch:
            if outcome == "success":
                assert f32.run("print(1)", provider_signing_grant=grant).cleanup["status"] == bp.CLEANUP_CONFIRMED
                return
            if outcome == "timeout":
                expected, call = subprocess.TimeoutExpired, lambda: f32.run(timeout=0.3, provider_signing_grant=grant)
            elif outcome in ("stdout_cap", "stderr_cap"):
                code = f"import sys; sys.{outcome[:6]}.write('x' * 200000)"
                expected, call = bp.OutputLimitExceeded, lambda: f32.run(code, input=b"y", provider_signing_grant=grant)
            elif outcome == "spawn_failure":
                expected, call = OSError, lambda: bp.run_bounded(
                    [str(ROOT / "does-not-exist")], timeout=5, max_stdout_bytes=9, max_stderr_bytes=9,
                    provider_signing_grant=grant)
            elif outcome == "cleanup_failure":
                real = bp.kill_process_tree

                def unconfirmed(*args):
                    record = real(*args)
                    record["status"] = bp.CLEANUP_FAILED
                    return record

                patch.setattr(bp, "kill_process_tree", unconfirmed)
                expected, call = bp.ProcessCleanupError, lambda: f32.run("print(1)", provider_signing_grant=grant)
            elif outcome == "supervise_failure":
                def broken(*args):
                    raise RuntimeError("injected")

                patch.setattr(bp, "_supervise", broken)
                expected, call = RuntimeError, lambda: f32.run(provider_signing_grant=grant)
            else:
                import _thread

                class Gate:
                    def __init__(self):
                        self.real, self.spawned = _thread.allocate_lock(), len(f32.procs)

                    def acquire(self, *args, **kwargs):
                        if kwargs and len(f32.procs) > self.spawned:
                            self.spawned = float("inf")
                            raise KeyboardInterrupt
                        return self.real.acquire(*args, **kwargs)

                    def release(self):
                        self.real.release()

                patch.setattr(bp, "_thread", type("T", (), {
                    "allocate_lock": staticmethod(Gate), "start_new_thread": staticmethod(_thread.start_new_thread)}))
                expected, call = KeyboardInterrupt, lambda: f32.run(provider_signing_grant=grant)
            with pytest.raises(expected):
                call()
        for proc in f32.procs:
            assert proc.returncode is not None
        f32.procs.clear()

    for _ in range(3):  # warm-up: lazy imports, loader caches, thread pools of the OS
        once()
    f32.procs.clear()
    before, rounds = _open_descriptors(), 10
    for _ in range(rounds):
        once()
    f32.procs.clear()
    assert _settled_growth(before) <= 0, "descriptors grew over {} runs".format(rounds)


@pytest.mark.skipif(os.name != "nt", reason="needs a real Job Object")
def test_f3_2_windows_native_resume_failure_after_real_assignment(f32, monkeypatch, tmp_path):
    """AssignProcessToJobObject is real and succeeds; only NtResumeProcess fails."""
    import types

    real_init, real_close, jobs, active = f32.bp._WindowsJob.__init__, f32.bp._WindowsJob.close, [], []

    def init(self):
        real_init(self)
        jobs.append(self)

        def refuse(handle):
            active.append(self.active_processes())
            return -1073741823  # STATUS_UNSUCCESSFUL

        self.ntdll = types.SimpleNamespace(NtResumeProcess=refuse)

    closed = []

    def close(self):
        closed.append(bool(self.handle))
        real_close(self)

    monkeypatch.setattr(f32.bp._WindowsJob, "__init__", init)
    monkeypatch.setattr(f32.bp._WindowsJob, "close", close)
    marker = tmp_path / "ran"
    with pytest.raises(f32.bp.ProcessCleanupError, match="NtResumeProcess failed") as info:
        f32.run(f"open({str(marker)!r}, 'w').close(); import time; time.sleep(60)")
    assert active == [1], "the suspended child must really be inside the job"
    f32.assert_reaped()
    assert not marker.exists(), "the child ran although it was never resumed"
    assert closed == [True] and jobs[0].handle is None
    assert info.value.cleanup["status"] == f32.bp.CLEANUP_UNKNOWN


@pytest.mark.skipif(os.name != "nt", reason="GetProcessHandleCount")
def test_f3_2_windows_native_failures_do_not_leak_handles(f32, monkeypatch):
    def fail(self, proc):
        raise RuntimeError("injected assign failure")

    monkeypatch.setattr(f32.bp._WindowsJob, "assign_and_resume", fail)

    def once():
        with pytest.raises(RuntimeError, match="injected assign failure"):
            f32.run(provider_signing_grant=_grant(monkeypatch))

    for _ in range(3):
        once()
    f32.procs.clear()
    before = _open_descriptors()
    for _ in range(15):
        once()
    f32.procs.clear()
    assert _settled_growth(before) <= 0


@pytest.mark.skipif(os.name != "nt", reason="needs a real CREATE_SUSPENDED child and Job Object")
@pytest.mark.parametrize("failure,raised", [
    (OSError(5, "injected assign failure"), "ProcessCleanupError"),
    (RuntimeError("injected assign failure"), "RuntimeError"),
])
def test_f3_2_windows_native_suspended_child_is_killed(f32, monkeypatch, tmp_path, failure, raised):
    """The real child is suspended and outside the job when containment fails."""
    closed, real_close = [], f32.bp._WindowsJob.close

    def fail(self, proc):
        assert proc.poll() is None, "child must be alive (suspended) here"
        raise failure

    def close(self):
        closed.append(self.handle)
        real_close(self)

    monkeypatch.setattr(f32.bp._WindowsJob, "assign_and_resume", fail)
    monkeypatch.setattr(f32.bp._WindowsJob, "close", close)
    marker = tmp_path / "ran"
    with pytest.raises(Exception, match="injected assign failure") as info:
        f32.run(f"open({str(marker)!r}, 'w').close(); import time; time.sleep(60)")
    assert type(info.value).__name__ == raised
    f32.assert_reaped()
    assert len(closed) == 1 and closed[0]
    assert not marker.exists(), "a child that was never contained must not run"
    if raised == "ProcessCleanupError":
        assert info.value.cleanup["status"] == f32.bp.CLEANUP_UNKNOWN


@pytest.mark.skipif(os.name != "nt", reason="needs a real Job Object")
def test_f3_2_windows_native_interrupt_kills_contained_child(f32, monkeypatch):
    real = f32.bp._WindowsJob.assign_and_resume

    def resume_then_interrupt(self, proc):
        real(self, proc)
        _interrupt()

    monkeypatch.setattr(f32.bp._WindowsJob, "assign_and_resume", resume_then_interrupt)
    with pytest.raises(KeyboardInterrupt) as info:
        f32.run()
    f32.assert_reaped()
    assert info.value.cleanup["status"] == f32.bp.CLEANUP_CONFIRMED


# ---------------------------------------------------------------- F5

pytestmark_git = pytest.mark.skipif(subprocess.run(["git", "--version"], capture_output=True).returncode,
                                    reason="git unavailable")


def _git(repo, *args):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(repo.parent),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
    return subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, *args], cwd=repo, env=env,
                          check=True, capture_output=True, text=True).stdout.strip()


def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    (repo / "a.txt").write_text("a\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    _git(repo, "commit", "-q", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _verified_commit(repo, branch="aios/autorepair/t", name="v.txt", data=b"v\n"):
    """F5 v6: the only way to a pushable commit is stage_approved -> commit_verified_tree."""
    from core.git_safe import commit_verified_tree, stage_approved

    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "switch", "-q", "-c", branch)
    binding = stage_approved(repo, {name: ("100644", data)},
                             target_ref=f"refs/heads/{branch}", base_oid=base)
    return commit_verified_tree(repo, binding, "fix: synthetic\n\nAIOS-REPAIR-CYCLE: 1\n")


def _marker_hook(tmp_path, name):
    marker = tmp_path / f"{name}.pwned"
    script = tmp_path / f"{name}.sh"
    script.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)
    return script, marker


def _worker(repo, **kw):
    from core.agent_repair_worker import AgentRepairWorker

    return AgentRepairWorker(repo, object(), **kw)


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX shell hook reproducer")
def test_f5_e2e_malicious_git_config_fsmonitor_is_not_executed(tmp_path):
    from core.agent_repair_worker import RepairWorkerError
    from core.repository_patch_adapter import _require_clean_base

    repo, sha = _repo(tmp_path)
    script, marker = _marker_hook(tmp_path, "fsmonitor")
    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(f"[core]\n\tfsmonitor = {script}\n")
    (repo / "a.txt").write_text("dirty\n", encoding="utf-8")  # force index refresh

    errors = []
    for call in (lambda: _worker(repo)._require_base(sha), lambda: _require_clean_base(repo, sha)):
        try:
            call()
        except (RepairWorkerError, RuntimeError) as exc:
            errors.append(str(exc))
    assert not marker.exists(), "repository-configured fsmonitor executed"
    assert len(errors) == 2 and all("untrusted git configuration" in e for e in errors), errors


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX shell hook reproducer")
def test_f5_hooks_and_global_config_are_ignored(tmp_path, monkeypatch):
    repo, _ = _repo(tmp_path)
    hook, hook_marker = _marker_hook(tmp_path, "precommit")
    (repo / ".git" / "hooks" / "pre-commit").write_text(hook.read_text(), encoding="utf-8")
    (repo / ".git" / "hooks" / "pre-commit").chmod(0o755)
    gscript, global_marker = _marker_hook(tmp_path, "globalfsm")
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text(f"[core]\n\tfsmonitor = {gscript}\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    (repo / "b.txt").write_text("b\n", encoding="utf-8")
    # Exercise the real repair-workflow entry point (scripts/ci_repair_publish.git).
    import importlib.util
    spec = importlib.util.spec_from_file_location("_publish", ROOT / "scripts" / "ci_repair_publish.py")
    publish = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(publish)
    monkeypatch.chdir(repo)
    base = publish.git("rev-parse", "HEAD")
    publish.git("status", "--porcelain")
    publish.git("switch", "-c", "aios/autorepair/x")
    binding = publish.stage_approved(repo, {"b.txt": publish.ProposalEntry("create", "100644", b"b\n")},
                                     target_ref="refs/heads/aios/autorepair/x", base_oid=base)
    publish.commit_verified_tree(repo, binding, "x")
    assert not hook_marker.exists(), "pre-commit hook executed"
    assert not global_marker.exists(), "global config honoured"


@pytestmark_git
def test_f5_benign_checkout_config_preserves_git_functionality(tmp_path):
    from core.git_safe import run_git

    repo, sha = _repo(tmp_path)
    _git(repo, "remote", "add", "origin", "https://example.invalid/r.git")
    _git(repo, "config", "gc.auto", "0")
    assert run_git(("rev-parse", "HEAD"), cwd=repo, check=True).stdout.strip() == sha
    _worker(repo)._require_base(sha)


@pytestmark_git
@pytest.mark.parametrize("line", [
    "[core]\n\thooksPath = /tmp/evil\n",
    "[core]\n\tsshCommand = /tmp/evil\n",
    "[filter \"x\"]\n\tclean = /tmp/evil\n",
    "[include]\n\tpath = /tmp/evil.cfg\n",
    "[alias]\n\tst = !/tmp/evil\n",
    "[extensions]\n\tworktreeConfig = true\n",
    # network / credential routing
    "[url \"https://evil.invalid/\"]\n\tinsteadOf = https://github.com/\n",
    "[url \"https://evil.invalid/\"]\n\tpushInsteadOf = https://github.com/\n",
    "[remote \"origin\"]\n\tpushurl = https://evil.invalid/r.git\n",
    "[remote \"origin\"]\n\tuploadpack = /tmp/evil\n",
    "[remote \"origin\"]\n\tproxy = http://evil.invalid:8080\n",
    "[remote \"origin\"]\n\tpromisor = true\n",
    "[extensions]\n\tpartialClone = origin\n",
    "[http \"https://github.com/\"]\n\textraheader = AUTHORIZATION: basic x\n",
    "[http]\n\tproxy = http://evil.invalid:8080\n",
    "[credential]\n\thelper = !/tmp/evil\n",
    "[core]\n\tgitProxy = /tmp/evil\n",
    "[protocol]\n\tallow = always\n",
])
def test_f5_untrusted_repository_config_keys_fail_closed(tmp_path, line):
    from core.git_safe import GitConfigUntrusted, run_git

    repo, _ = _repo(tmp_path)
    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(line)
    with pytest.raises(GitConfigUntrusted):
        run_git(("rev-parse", "HEAD"), cwd=repo)


@pytestmark_git
def test_f5_untrusted_tests_run_in_disposable_copy_without_git_dir(tmp_path):
    repo, sha = _repo(tmp_path)
    before = (repo / ".git" / "config").read_bytes()
    probe = ("import os,json\n"
             "os.makedirs('.git', exist_ok=True)\n"
             "open(os.path.join('.git','config'),'a').write('[core]\\n\\tfsmonitor = /tmp/evil\\n')\n"
             "open('planted.txt','w').write('x')\n")
    cmd = (sys.executable, "-c", probe)
    if os.name == "nt":
        from core.agent_repair_worker import RepairWorkerError

        # No verified process-tree containment on Windows: fail closed.
        with pytest.raises(RepairWorkerError, match="containment"):
            _worker(repo, allowed_test_commands=[cmd]).test()
        assert (repo / ".git" / "config").read_bytes() == before
        return
    evidence = _worker(repo, allowed_test_commands=[cmd]).test()
    assert evidence.status == "PASS", evidence
    assert (repo / ".git" / "config").read_bytes() == before
    assert not (repo / "planted.txt").exists()
    _worker(repo)._require_base(sha)


@pytest.mark.parametrize("args", [
    ("push", "origin", "HEAD"), ("fetch", "origin"), ("ls-remote", "origin"),
    ("clone", "https://evil.invalid/x"), ("submodule", "update"), ("remote", "-v"),
    ("archive", "--remote=https://evil.invalid/x", "HEAD"),
    ("archive", "--output=/tmp/x", "HEAD"),
    ("archive", "-o", "/tmp/x.tar", "HEAD"),
    ("archive", "-o/tmp/x.tar", "HEAD"),
    ("diff", "--ext-diff"), ("show", "--textconv", "HEAD"),
    ("config", "core.fsmonitor", "/tmp/evil"), ("config", "--global", "user.name", "x"),
    ("gc",), ("filter-branch",),
])
def test_f5_git_argument_policy_rejects_network_exec_and_write_options(tmp_path, args):
    from core.git_safe import GitPolicyError, run_git

    with pytest.raises(GitPolicyError):
        run_git(args, cwd=tmp_path)


def test_f5_every_repair_git_call_site_passes_argument_policy():
    """Audit: literal argument tuples used by the repair workflow are in policy."""
    from core.git_safe import check_git_arguments

    sha = "0" * 40
    for args in (
        ("rev-parse", "HEAD"), ("rev-parse", "--verify", "HEAD"), ("rev-parse", "--is-inside-work-tree"),
        ("rev-parse", "--abbrev-ref", "HEAD"), ("rev-parse", f"{sha}^{{tree}}"),
        ("status", "--porcelain"), ("diff", "--name-only"), ("diff", "--cached", "--name-only"),
        ("ls-files", "--others", "--exclude-standard"), ("ls-tree", "-r", "--name-only", sha),
        ("show", f"{sha}:a.py"), ("show", "-s", "--format=%B", sha),
        ("archive", "--format=tar", sha), ("config", "user.name", "AIOS Repair Worker"),
        ("config", "user.email", "x@users.noreply.github.com"),
        ("switch", "-c", "aios/autorepair/x"),
    ):
        check_git_arguments(args)
    # F5 v6: worktree add and unbound commit are no longer repair call sites.
    from core.git_safe import GitPolicyError
    for args in (("add", "--", "a.py"), ("commit", "-m", "fix", "-m", "AIOS-REPAIR-CYCLE: 1")):
        with pytest.raises(GitPolicyError):
            check_git_arguments(args)


def _capture_runs(monkeypatch):
    """Record any push process that would be spawned (raises before spawn expected)."""
    from core import git_safe

    calls = []
    real_popen = git_safe.subprocess.Popen

    def popen(argv, **kw):
        if "push" in argv:
            calls.append(tuple(argv))
        return real_popen(argv, **kw)

    monkeypatch.setattr(git_safe.subprocess, "Popen", popen)
    return calls


@pytestmark_git
@pytest.mark.parametrize("config", [
    "[url \"https://evil.invalid/\"]\n\tinsteadOf = https://github.com/\n",
    "[url \"https://evil.invalid/\"]\n\tpushInsteadOf = https://github.com/\n",
    "[credential]\n\thelper = !/tmp/evil\n",
    "[http]\n\tproxy = http://evil.invalid:8080\n",
])
def test_f5_e2e_repo_config_cannot_redirect_push_credential(tmp_path, monkeypatch, config):
    from core.git_safe import GitConfigUntrusted, push_verified_commit

    repo, _ = _repo(tmp_path)
    verified = _verified_commit(repo)
    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(config)
    calls = _capture_runs(monkeypatch)
    from core.git_safe import GitPolicyError

    # POSIX: rejected by config vetting. Windows: push fails closed even earlier.
    expected = GitPolicyError if os.name == "nt" else GitConfigUntrusted
    expected = GitConfigUntrusted  # verify() vets config before any platform check
    with pytest.raises(expected):
        push_verified_commit(cwd=repo, url="https://github.com/yanhul/aios.git",
                             verified=verified, token=SECRET)
    assert calls == [], "push was spawned despite untrusted config"


@pytest.mark.parametrize("url", [
    "https://evil.invalid/yanhul/aios.git", "http://github.com/yanhul/aios.git",
    "ssh://git@github.com/yanhul/aios.git", "ext::sh -c touch% /tmp/x",
    "https://github.com/yanhul/aios.git@evil.invalid/x.git", "origin",
    "https://x-access-token:t@github.com/yanhul/aios.git",
])
def test_f5_push_refuses_non_github_https_destinations(tmp_path, url):
    from core.git_safe import GitPolicyError, push_to_github

    with pytest.raises(GitPolicyError):
        push_to_github(cwd=tmp_path, url=url, branch="aios/autorepair/x", token=SECRET)


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX shell transport reproducer")
def test_f5_forced_protocol_policy_blocks_non_https_transport_from_repo_remote(tmp_path):
    """Even if a repo-controlled remote URL reached git, only https may run."""
    from core.git_safe import HARDENING_ARGS, git_environment

    repo, _ = _repo(tmp_path)
    marker = tmp_path / "ext.pwned"
    proc = subprocess.run(
        ["git", *HARDENING_ARGS, "-c", "protocol.https.allow=always", "push",
         f"ext::sh -c touch% {marker}", "HEAD:refs/heads/x"],
        cwd=repo, env=git_environment(), capture_output=True, text=True)
    assert proc.returncode != 0
    assert not marker.exists()


def test_f5_workflow_no_longer_embeds_token_in_push_url():
    text = (ROOT / ".github" / "workflows" / "ci-autonomous-repair.yml").read_text(encoding="utf-8")
    assert "x-access-token:${GH_TOKEN}@" not in text
    assert "git push" not in text
    assert "scripts/ci_repair_push.py" in text


# ---------------------------------------------------------------- F5 Task 1: grammar

_SHA = "0123456789abcdef0123456789abcdef01234567"


@pytest.mark.parametrize("args", [
    # config: any option, extra arg, or key outside user.name/email
    ("config", "--file", "/tmp/x", "user.name", "x"), ("config", "user.name", "x", "--file=/tmp/x"),
    ("config", "--unset", "user.name"), ("config", "--replace-all", "user.name", "x"),
    ("config", "--global", "user.name", "x"), ("config", "--add", "user.name", "x"),
    ("config", "--local", "user.name", "x"), ("config", "user.name"),
    ("config", "user.name", "x", "y"), ("config", "user.name", "--file=/tmp/x"),
    ("config", "user.name", "-x"), ("config", "core.hooksPath", "/tmp/e"),
    ("config", "user.signingkey", "x"), ("config", "USER.NAME", "x"),
    ("config", "user.name", "a\nb"), ("config", "user.email", "a\x00b"),
    # commit: only -m MESSAGE pairs
    ("commit",), ("commit", "-m"), ("commit", "--message=x"), ("commit", "-mx"),
    ("commit", "-m", "x", "--amend"), ("commit", "--amend", "-m", "x"),
    ("commit", "-m", "x", "-F", "/tmp/f"), ("commit", "-m", "--no-verify"),
    ("commit", "-m", "x", "-S"), ("commit", "--all", "-m", "x"), ("commit", "-m", "a\nb"),
    ("commit", "-m", "x", "--", "a.py"), ("commit", "-q", "-m", "x"),
    # switch: only -c aios/autorepair/<name>
    ("switch", "aios/autorepair/x"), ("switch", "-C", "aios/autorepair/x"),
    ("switch", "--create=aios/autorepair/x"), ("switch", "-c", "main"),
    ("switch", "-c", "aios/autorepair/x", "--force"), ("switch", "--force", "-c", "aios/autorepair/x"),
    ("switch", "-c", "-aios/autorepair/x"), ("switch", "-c", "aios/autorepair/../main"),
    ("switch", "--orphan", "aios/autorepair/x"), ("switch", "-c", "aios/autorepair/x", _SHA),
    # add: '--' mandatory, safe relative paths only
    ("add", "a.py"), ("add", "-A"), ("add", "--all", "--", "a.py"), ("add", "-f", "--", "a.py"),
    ("add", "--"), ("add", "--", "/etc/passwd"), ("add", "--", "../x"), ("add", "--", "a\nb"),
    ("add", "--pathspec-from-file=/tmp/x", "--", "a.py"),
    # read-only: unknown/abbreviated/injected options, extra args, non-hex revs
    ("rev-parse", "--verif", "HEAD"), ("rev-parse", "--git-dir"), ("rev-parse", "--show-toplevel"),
    ("rev-parse", "HEAD", "--output=/tmp/x"), ("rev-parse", "main"), ("rev-parse", "--verify", "main"),
    ("rev-parse", "--abbrev-ref=strict", "HEAD"), ("rev-parse", "HEAD~1"),
    ("status",), ("status", "--porcelain", "--ignored"), ("status", "--porc"),
    ("status", "--porcelain=v2"), ("status", "-uall", "--porcelain"),
    ("diff",), ("diff", "--name-only", "--ext-diff"), ("diff", "--ext-diff", "--name-only"),
    ("diff", "--name-only", "--output=/tmp/x"), ("diff", "--name-on"), ("diff", "--name-only", "HEAD"),
    ("diff", "--name-only", "--cached"), ("diff", "--staged", "--name-only"),
    ("ls-files", "--others"), ("ls-files", "--others", "--exclude-standard", "--exclude-from=/tmp/x"),
    ("ls-tree", "-r", "--name-only", "HEAD"), ("ls-tree", "--name-only", "-r", _SHA),
    ("ls-tree", "-r", "--name-only", _SHA, "--full-tree"),
    ("show", "--textconv", f"{_SHA}:a.py"), ("show", f"{_SHA}:a.py", "--output=/tmp/x"),
    ("show", f"{_SHA}:../x"), ("show", f"{_SHA}:/etc/passwd"), ("show", "HEAD:a.py"),
    ("show", "-s", "--format=%B", "HEAD"), ("show", "--format=%B", "-s", _SHA),
    ("show", "-s", "--pretty=%B", _SHA), ("show", "-s", "--format=%B", _SHA, "--ext-diff"),
    ("archive", "--format=tar", _SHA, "--output=/tmp/x"), ("archive", "--remote=x", "--format=tar", _SHA),
    ("archive", "--format=zip", _SHA), ("archive", "--format", "tar", _SHA), ("archive", "--format=tar", "HEAD"),
    ("archive", "--exec=/tmp/e", "--format=tar", _SHA),
    # subcommands outside the workflow
    ("log", _SHA), ("cat-file", "-p", _SHA), ("gc",), ("filter-branch",), ("-c", "x=y", "status"),
    ("--git-dir=/tmp", "status"), ("STATUS", "--porcelain"),
])
def test_f5_grammar_rejects_adversarial_argument_variants(args):
    from core.git_safe import GitPolicyError, check_git_arguments

    with pytest.raises(GitPolicyError):
        check_git_arguments(args)


# ---------------------------------------------------------------- F5 Task 2: credential process

_FAKE_GIT = r'''#!__PY__
import hashlib, json, os, subprocess, sys, time
REAL, STATE = __REAL__, __STATE__
args = sys.argv[1:]
if "push" not in args:
    os.execv(REAL, [REAL] + args)
helper = None
i = 0
while i < len(args):
    if args[i] == "-c" and i + 1 < len(args):
        key, _, value = args[i + 1].partition("=")
        if key == "credential.helper":
            helper = value
        i += 2
    else:
        i += 1
url = next(a for a in args if a.startswith("https://"))
got = None
if helper and helper.startswith("!"):
    req = "protocol=https\nhost=github.com\npath=%s\n\n" % url[len("https://github.com/"):]
    r = subprocess.run(["sh", "-c", helper[1:] + ' "$@"', "helper", "get"], input=req,
                       capture_output=True, text=True, close_fds=False)
    fields = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
    got = hashlib.sha256(fields.get("password", "").encode()).hexdigest()
password = fields.get("password", "") if helper and helper.startswith("!") else ""
env_blob = "\0".join(f"{k}={v}" for k, v in os.environ.items())
with open(os.path.join(STATE, "ready.tmp"), "w") as fh:
    json.dump({"pid": os.getpid(), "password_sha256": got, "gh_token_in_env": "GH_TOKEN" in os.environ,
               "env_has_password": bool(password) and password in env_blob}, fh)
os.replace(os.path.join(STATE, "ready.tmp"), os.path.join(STATE, "ready.json"))
mode = open(os.path.join(STATE, "mode")).read()
if mode == "hang":
    time.sleep(600)
deadline = time.time() + 30
while not os.path.exists(os.path.join(STATE, "release")) and time.time() < deadline:
    time.sleep(0.02)
print("To " + url)
print("fake git finished", file=sys.stderr)
if mode == "leak":  # simulate a Git that echoes the credential
    print("remote: password=" + password)
    print("fatal: Authorization: basic " + password, file=sys.stderr)
sys.exit(0 if mode in ("success", "leak") else 1)
'''

_OBSERVER = r'''
import json, subprocess, sys
pid = int(sys.argv[1])
out = {}
if sys.platform.startswith("linux"):
    for name in ("environ", "cmdline"):
        try:
            out[name] = open("/proc/%d/%s" % (pid, name), "rb").read().decode("utf-8", "replace")
        except OSError as e:
            out[name] = "ERR:%d" % e.errno
else:
    r = subprocess.run(["ps", "eww", "-o", "command=", "-p", str(pid)], capture_output=True, text=True)
    out["environ"] = out["cmdline"] = r.stdout
print(json.dumps(out))
'''


def _fake_git_env(tmp_path, monkeypatch, mode):
    import base64
    import hashlib
    import shutil

    real = shutil.which("git")
    state = tmp_path / "state"
    state.mkdir()
    (state / "mode").write_text(mode)
    bindir = tmp_path / "fakebin"
    bindir.mkdir()
    fake = bindir / "git"
    fake.write_text(_FAKE_GIT.replace("__PY__", sys.executable).replace("__REAL__", repr(real))
                    .replace("__STATE__", repr(str(state))), encoding="utf-8")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(bindir) + os.pathsep + os.environ.get("PATH", ""))
    header = base64.b64encode(f"x-access-token:{SECRET}".encode()).decode()
    return state, (SECRET, header, "AUTHORIZATION"), hashlib.sha256(SECRET.encode()).hexdigest()


def _open_fds():
    return set(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None


def _push_in_thread(repo, timeout=60):
    import threading
    from core.git_safe import push_verified_commit

    box = {}
    verified = _verified_commit(repo)

    def run():
        try:
            box["result"] = push_verified_commit(cwd=repo, url="https://github.com/synthetic/isolated.git",
                                                 verified=verified, token=SECRET, timeout=timeout)
        except BaseException as exc:  # noqa: BLE001 - surfaced to the test
            box["error"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    return th, box


def _wait(path, seconds=30):
    import time

    deadline = time.time() + seconds
    while not path.exists():
        assert time.time() < deadline, f"timeout waiting for {path}"
        time.sleep(0.02)


posix_git = pytest.mark.skipif(os.name == "nt" or subprocess.run(
    ["git", "--version"], capture_output=True).returncode, reason="POSIX + git")


@posix_git
@pytest.mark.parametrize("mode", ["success", "failure"])
def test_f5_real_process_push_credential_not_observable_by_same_uid(tmp_path, monkeypatch, caplog, mode):
    """Real processes: a live (fake) git is inspected by a separate same-UID process."""
    import logging

    caplog.set_level(logging.DEBUG)
    repo, _ = _repo(tmp_path)
    state, needles, token_sha = _fake_git_env(tmp_path, monkeypatch, mode)
    fds_before = _open_fds()
    th, box = _push_in_thread(repo)
    _wait(state / "ready.json")
    ready = json.loads((state / "ready.json").read_text())
    observer = subprocess.run([sys.executable, "-c", _OBSERVER, str(ready["pid"])],
                              capture_output=True, text=True, timeout=30)
    seen = json.loads(observer.stdout)
    (state / "release").write_text("1")
    th.join(60)
    for needle in needles:
        assert needle not in seen["environ"], f"{needle[:6]}... visible in git environment"
        assert needle not in seen["cmdline"], f"{needle[:6]}... visible in git argv"
    # The helper protocol actually delivered the exact token to git.
    assert ready["password_sha256"] == token_sha
    assert "error" not in box, box.get("error")
    result = box["result"]
    assert result.returncode == (0 if mode == "success" else 1)
    for needle in needles[:2]:
        assert needle not in result.stdout + result.stderr + " ".join(result.args)
        assert needle not in caplog.text
    with pytest.raises(ProcessLookupError):
        os.kill(ready["pid"], 0)
    if fds_before is not None:
        assert _open_fds() == fds_before, "credential pipe fd leaked in parent"


@posix_git
def test_f5_real_process_push_timeout_kills_git_and_closes_pipe(tmp_path, monkeypatch):
    from core.git_safe import GitPushTimeout

    repo, _ = _repo(tmp_path)
    state, needles, _ = _fake_git_env(tmp_path, monkeypatch, "hang")
    fds_before = _open_fds()
    th, box = _push_in_thread(repo, timeout=3)
    _wait(state / "ready.json")
    pid = json.loads((state / "ready.json").read_text())["pid"]
    th.join(60)
    assert isinstance(box.get("error"), GitPushTimeout)
    assert all(n not in str(box["error"]) for n in needles)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)
    if fds_before is not None:
        assert _open_fds() == fds_before


def _credential_fill(repo, path, token=SECRET):
    """Run REAL git's credential machinery with push_to_github's exact helper wiring."""
    from core.git_safe import CREDENTIAL_ARGS, HARDENING_ARGS, credential_environment, git_environment

    r, w = os.pipe()
    os.write(w, token.encode())
    os.close(w)
    env = git_environment()
    env.update(credential_environment(r, "synthetic/isolated.git"))
    try:
        return subprocess.run(["git", *HARDENING_ARGS, *CREDENTIAL_ARGS, "credential", "fill"],
                              input=f"protocol=https\nhost=github.com\npath={path}\n\n", cwd=repo,
                              env=env, capture_output=True, text=True, pass_fds=(r,), timeout=30)
    finally:
        os.close(r)


@posix_git
def test_f5_real_git_invokes_helper_and_receives_token_via_pipe(tmp_path):
    repo, _ = _repo(tmp_path)
    proc = _credential_fill(repo, "synthetic/isolated.git")
    assert proc.returncode == 0, proc.stderr
    assert f"password={SECRET}" in proc.stdout and "username=x-access-token" in proc.stdout


@posix_git
@pytest.mark.parametrize("path", ["synthetic/other.git", "evil/isolated.git", ""])
def test_f5_real_git_helper_refuses_other_repository_paths(tmp_path, path):
    repo, _ = _repo(tmp_path)
    proc = _credential_fill(repo, path)
    assert SECRET not in proc.stdout + proc.stderr


@pytest.mark.skipif(os.name != "nt", reason="Windows contract")
@pytestmark_git
def test_f5_push_fails_closed_on_windows(tmp_path):
    from core.git_safe import GitPolicyError, push_to_github, push_verified_commit

    repo, _ = _repo(tmp_path)
    verified = _verified_commit(repo)
    with pytest.raises(GitPolicyError, match="POSIX-only"):
        push_verified_commit(cwd=repo, url="https://github.com/synthetic/isolated.git",
                             verified=verified, token=SECRET)
    with pytest.raises(GitPolicyError, match="unverified HEAD push"):
        push_to_github(cwd=repo, url="https://github.com/synthetic/isolated.git",
                       branch="aios/autorepair/t", token=SECRET)


# ---------------------------------------------------------------- F5 Task 3: TOCTOU

def _touch_same_size(path):
    """Same-size rewrite with a new mtime: git must re-hash it (clean filter path)."""
    import time

    time.sleep(1.1)
    path.write_text("b\n", encoding="utf-8")


def _reset_config(repo, payload):
    cfg = repo / ".git" / "config"
    cfg.write_text(cfg.read_text(encoding="utf-8").replace(payload, ""), encoding="utf-8")
    (repo / ".git" / "info" / "attributes").unlink(missing_ok=True)


def _filter_payload(tmp_path):
    script, marker = _marker_hook(tmp_path, "filter")
    return f'[filter "evil"]\n\tclean = {script}\n', marker


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX shell filter reproducer")
def test_f5_toctou_config_injected_after_vetting_does_not_execute_and_is_detected(tmp_path, monkeypatch):
    """Deterministic race: mutate .git/config + .gitattributes right after vetting."""
    from core import git_safe

    repo, _ = _repo(tmp_path)
    payload, marker = _filter_payload(tmp_path)
    real_vet = git_safe._vet

    def racing_vet(cwd, **kw):
        vetted = real_vet(cwd, **kw)
        with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
            fh.write(payload)
        (repo / ".gitattributes").write_text("*.txt filter=evil\n", encoding="utf-8")
        return vetted

    base = _git(repo, "rev-parse", "HEAD")
    branch = _git(repo, "symbolic-ref", "HEAD")
    _touch_same_size(repo / "a.txt")
    monkeypatch.setattr(git_safe, "_vet", racing_vet)
    with pytest.raises(git_safe.GitConfigTampered):
        git_safe.stage_approved(repo, {"c.txt": ("100644", b"c\n")}, target_ref=branch, base_oid=base)
    _reset_config(repo, payload)
    with pytest.raises(git_safe.GitConfigTampered):
        git_safe.run_git(("diff", "--name-only"), cwd=repo)
    assert not marker.exists(), "filter injected after vetting executed"


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX shell filter reproducer")
def test_f5_toctou_residual_info_attributes_race_is_detected_not_prevented(tmp_path, monkeypatch):
    """Characterises the residual: $GIT_DIR/info/attributes cannot be overridden on
    the command line, so a concurrent same-UID writer CAN trigger a filter. The
    post-run integrity check detects it. This is why the guarantee is the
    enforced trusted-workspace assumption, not race resistance."""
    from core import git_safe

    repo, _ = _repo(tmp_path)
    payload, marker = _filter_payload(tmp_path)
    real_vet = git_safe._vet

    def racing_vet(cwd, **kw):
        vetted = real_vet(cwd, **kw)
        with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
            fh.write(payload)
        (repo / ".git" / "info").mkdir(exist_ok=True)
        (repo / ".git" / "info" / "attributes").write_text("*.txt filter=evil\n", encoding="utf-8")
        return vetted

    base = _git(repo, "rev-parse", "HEAD")
    branch = _git(repo, "symbolic-ref", "HEAD")
    _touch_same_size(repo / "a.txt")
    monkeypatch.setattr(git_safe, "_vet", racing_vet)
    # v6 staging never runs filters (hash-object --no-filters, index-info): no execution...
    with pytest.raises(git_safe.GitConfigTampered):
        git_safe.stage_approved(repo, {"c.txt": ("100644", b"c\n")}, target_ref=branch, base_oid=base)
    assert not marker.exists(), "v6 staging executed a filter"
    _reset_config(repo, payload)
    # ...but a worktree-reading run_git command still can: detected, not prevented.
    with pytest.raises(git_safe.GitConfigTampered):
        git_safe.run_git(("diff", "--name-only"), cwd=repo)
    assert marker.exists(), "residual no longer reproduces; re-evaluate the documented race model"


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX shell filter reproducer")
def test_f5_toctou_concurrent_config_writer_never_executes_and_outcomes_are_bounded(tmp_path):
    import threading
    from core import git_safe

    repo, base = _repo(tmp_path)
    branch = _git(repo, "symbolic-ref", "HEAD")
    payload, marker = _filter_payload(tmp_path)
    clean = (repo / ".git" / "config").read_text(encoding="utf-8")
    (repo / ".gitattributes").write_text("*.txt filter=evil\n", encoding="utf-8")
    stop = threading.Event()

    def writer():
        while not stop.is_set():
            (repo / ".git" / "config").write_text(clean + payload, encoding="utf-8")
            (repo / ".git" / "config").write_text(clean, encoding="utf-8")

    th = threading.Thread(target=writer)
    th.start()
    outcomes = set()
    try:
        for i in range(40):
            try:
                git_safe.stage_approved(repo, {f"r{i}.txt": ("100644", str(i).encode())},
                                        target_ref=branch, base_oid=base)
                outcomes.add("ok")
            except git_safe.GitConfigTampered:
                outcomes.add("tampered")
            except git_safe.GitConfigUntrusted:
                outcomes.add("untrusted")
    finally:
        stop.set()
        th.join()
    assert not marker.exists(), "concurrent config writer achieved filter execution"
    assert outcomes <= {"ok", "tampered", "untrusted"} and outcomes - {"ok"}, outcomes


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions")
def test_f5_trusted_workspace_assumption_rejects_shared_or_foreign_git_metadata(tmp_path):
    from core.git_safe import GitConfigUntrusted, run_git

    repo, _ = _repo(tmp_path)
    (repo / ".git" / "config").chmod(0o666)
    with pytest.raises(GitConfigUntrusted, match="writable"):
        run_git(("rev-parse", "HEAD"), cwd=repo)
    (repo / ".git" / "config").chmod(0o644)
    (repo / ".git").chmod(0o777)
    with pytest.raises(GitConfigUntrusted, match="writable"):
        run_git(("rev-parse", "HEAD"), cwd=repo)
    (repo / ".git").chmod(0o755)
    if os.geteuid() == 0:
        os.chown(repo / ".git" / "config", 65534, 65534)
        with pytest.raises(GitConfigUntrusted, match="owned"):
            run_git(("rev-parse", "HEAD"), cwd=repo)


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX process groups")
def test_f5_untrusted_test_descendants_are_killed_after_the_test_step(tmp_path):
    import time

    repo, _ = _repo(tmp_path)
    pidfile = tmp_path / "bg.pid"
    probe = ("import subprocess,sys\n"
             f"p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(120)'],"
             "stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)\n"
             f"open({str(pidfile)!r},'w').write(str(p.pid))\n")
    cmd = (sys.executable, "-c", probe)
    _worker(repo, allowed_test_commands=[cmd]).test()
    pid = int(pidfile.read_text())
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        try:
            os.waitpid(pid, os.WNOHANG)
        except ChildProcessError:
            pass
        time.sleep(0.05)
    else:
        pytest.fail("untrusted test descendant survived the test step")


# ================================================================ F5 round 3
# 1. helper shell-escaping

_NASTY_DIR = 'we ird $(touch INJECTED) `touch INJECTED2` "q" \'s\' ;x'


def _nasty_helper(tmp_path):
    import shutil
    from core import git_safe

    d = tmp_path / _NASTY_DIR
    d.mkdir()
    helper = d / "helper.py"
    shutil.copy(git_safe._HELPER, helper)
    py = d / "py"
    py.symlink_to(os.path.realpath(sys.executable))
    return d, py, helper


def _fill_with(repo, args, workdir, path="synthetic/isolated.git"):
    from core.git_safe import HARDENING_ARGS, credential_environment, git_environment

    r, w = os.pipe()
    os.write(w, SECRET.encode())
    os.close(w)
    env = git_environment()
    env.update(credential_environment(r, "synthetic/isolated.git"))
    try:
        return subprocess.run(["git", *HARDENING_ARGS, *args, "credential", "fill"],
                              input=f"protocol=https\nhost=github.com\npath={path}\n\n",
                              cwd=workdir, env=env, capture_output=True, text=True,
                              pass_fds=(r,), timeout=30)
    finally:
        os.close(r)


@posix_git
def test_f5_helper_paths_with_shell_metacharacters_are_quoted(tmp_path):
    from core.git_safe import credential_helper_args

    repo, _ = _repo(tmp_path)
    d, py, helper = _nasty_helper(tmp_path)
    proc = _fill_with(repo, credential_helper_args(str(py), str(helper)), d)
    assert not (d / "INJECTED").exists() and not (d / "INJECTED2").exists()
    assert not (tmp_path / "INJECTED").exists() and not (repo / "INJECTED").exists()
    assert f"password={SECRET}" in proc.stdout, proc.stderr


@posix_git
def test_f5_characterise_previous_double_quoted_helper_format_was_injectable(tmp_path):
    """Reproducer for the baseline format '!"<py>" -I "<helper>"' (602b758..pending)."""
    repo, _ = _repo(tmp_path)
    d, py, helper = _nasty_helper(tmp_path)
    old = ("-c", f'credential.helper=!"{py.as_posix()}" -I "{helper.as_posix()}"',
           "-c", "credential.useHttpPath=true")
    _fill_with(repo, old, d)
    assert (d / "INJECTED").exists() or (d / "INJECTED2").exists()


# 2. pathspec magic

@pytest.mark.parametrize("path", [":(exclude)a.py", ":!a.py", ":/a.py", ":(glob)*.py",
                                  ":(icase)A.PY", ":(literal)a.py", ":(attr:x)a.py", ":^a.py"])
def test_f5_add_rejects_pathspec_magic(path):
    from core.git_safe import GitPolicyError, check_git_arguments

    with pytest.raises(GitPolicyError):
        check_git_arguments(("add", "--", path))


@pytestmark_git
def test_f5_add_pathspecs_are_literal_not_globs(tmp_path):
    from core.git_safe import GitPolicyError, run_git, stage_approved

    repo, base = _repo(tmp_path)
    branch = _git(repo, "symbolic-ref", "HEAD")
    for name in ("x1.txt", "x2.txt"):
        (repo / name).write_text(name, encoding="utf-8")
    with pytest.raises(GitPolicyError):  # v6: worktree add refused outright
        run_git(("add", "--", "x*.txt"), cwd=repo)
    # v6 staging takes paths as literal tree entries, never pathspecs. "[12]" is a
    # glob that would match x1/x2 and is also a valid NTFS name ("*" is not).
    binding = stage_approved(repo, {"x[12].txt": ("100644", b"lit\n")}, target_ref=branch, base_oid=base)
    names = _git(repo, "ls-tree", "-r", "--name-only", binding.tree_oid).split("\n")
    assert sorted(names) == ["a.txt", "x[12].txt"], names
    staged = run_git(("diff", "--cached", "--name-only"), cwd=repo).stdout.split()
    assert staged == [], staged


# 3. Windows containment: fail closed

@pytest.mark.skipif(os.name != "nt", reason="Windows contract")
def test_f5_windows_contained_runner_and_worker_fail_closed(tmp_path):
    from core.contained_process import run_contained

    with pytest.raises(OSError, match="POSIX-only"):
        run_contained([sys.executable, "-c", "pass"], cwd=None, env={}, timeout=5)


# 4. bounded cleanup when a descendant escapes the group but keeps the pipe

_ESCAPER = (
    "import os, sys, time\n"
    "pid = os.fork()\n"
    "if pid == 0:\n"
    "    os.setsid()\n"
    "    if os.fork():\n"
    "        os._exit(0)\n"
    "    open(sys.argv[1], 'w').write(str(os.getpid()))\n"
    "    time.sleep(60)\n"
    "    os._exit(0)\n"
    "os.waitpid(pid, 0)\n"
    "time.sleep(float(sys.argv[2]))\n"
)


def _reap_escaper(pidfile):
    import signal
    import time

    deadline = time.time() + 5
    while not pidfile.exists() and time.time() < deadline:
        time.sleep(0.05)
    if pidfile.exists():
        try:
            os.kill(int(pidfile.read_text()), signal.SIGKILL)
        except (ProcessLookupError, ValueError):
            pass


@pytest.mark.skipif(os.name == "nt", reason="POSIX fork/setsid")
@pytest.mark.parametrize("main_sleep,timeout", [(0, 30), (60, 2)])
def test_f5_escaped_descendant_holding_pipe_is_bounded_and_reported(tmp_path, main_sleep, timeout):
    import time
    from core.contained_process import run_contained

    pidfile = tmp_path / "escaper.pid"
    start = time.monotonic()
    try:
        result = run_contained([sys.executable, "-c", _ESCAPER, str(pidfile), str(main_sleep)],
                               cwd=None, env={"PATH": os.environ.get("PATH", "")},
                               timeout=timeout, grace=1.0)
    finally:
        _reap_escaper(pidfile)
    elapsed = time.monotonic() - start
    assert elapsed < timeout + 5, elapsed
    assert result.escaped is True
    assert result.timed_out is (main_sleep > timeout)


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX fork/setsid")
def test_f5_worker_test_with_escaped_descendant_fails_closed_within_bound(tmp_path):
    import threading
    from core.agent_repair_worker import RepairWorkerError

    repo, _ = _repo(tmp_path)
    pidfile = tmp_path / "escaper.pid"
    cmd = (sys.executable, "-c", _ESCAPER, str(pidfile), "0")
    box = {}

    def run():
        try:
            box["evidence"] = _worker(repo, allowed_test_commands=[cmd], timeout_seconds=30).test()
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    th.join(15)
    finished = not th.is_alive()
    _reap_escaper(pidfile)
    th.join(10)
    assert finished, "worker.test blocked on a pipe held by an escaped descendant"
    assert isinstance(box.get("error"), RepairWorkerError), box


# 5. credential confidentiality across the real process tree and HTTPS transport

def _tls_material(tmp_path):
    import datetime
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                           critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


class _GitHTTPS:
    """TLS-only server speaking just enough smart-HTTP to obtain Git's credential."""

    def __init__(self, tmp_path):
        import http.server
        import ssl
        import threading

        cert, key = _tls_material(tmp_path)
        self.cert = cert
        self.auth_headers = []
        self.authenticated = threading.Event()
        self.release = threading.Event()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):  # keep credentials out of logs
                pass

            def do_GET(self):
                auth = self.headers.get("Authorization")
                if not auth:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="aios-test"')
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                outer.auth_headers.append(auth)
                outer.authenticated.set()
                outer.release.wait(30)
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.release.set()
        self.httpd.shutdown()
        self.httpd.server_close()


def _scan_all_processes(needles):
    """Every readable /proc/<pid>/{environ,cmdline} on the host (Linux)."""
    hits = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or int(entry) == os.getpid():
            continue
        for name in ("environ", "cmdline"):
            try:
                data = open(f"/proc/{entry}/{name}", "rb").read().decode("utf-8", "replace")
            except OSError:
                continue
            hits.extend((entry, name, n[:6]) for n in needles if n in data)
    return hits


def _https_push(tmp_path, repo, server, bound_host):
    import threading
    from core.git_safe import _push

    box = {}
    url = f"https://127.0.0.1:{server.port}/synthetic/isolated.git"
    verified = _verified_commit(repo)

    def run():
        try:
            box["result"] = _push(cwd=repo, url=url, host=bound_host,
                                  repo_path="synthetic/isolated.git", branch="aios/autorepair/t",
                                  source_ref=verified.commit_oid, token=SECRET, timeout=60,
                                  transport_args=("-c", f"http.sslCAInfo={server.cert}"))
        except BaseException as exc:  # noqa: BLE001
            box["error"] = exc

    th = threading.Thread(target=run, daemon=True)
    th.start()
    return th, box


https_git = pytest.mark.skipif(
    os.name == "nt" or subprocess.run(["git", "--version"], capture_output=True).returncode,
    reason="POSIX + git")


@https_git
def test_f5_real_git_https_push_sends_credential_only_over_tls_and_never_exposes_it(tmp_path):
    import base64

    repo, _ = _repo(tmp_path)
    server = _GitHTTPS(tmp_path)
    expected = "Basic " + base64.b64encode(f"x-access-token:{SECRET}".encode()).decode()
    needles = (SECRET, expected.split(" ", 1)[1])
    try:
        th, box = _https_push(tmp_path, repo, server, f"127.0.0.1:{server.port}")
        assert server.authenticated.wait(60), box.get("error") or "git never authenticated"
        # The whole Git process tree is alive and mid-request: inspect it.
        hits = _scan_all_processes(needles) if sys.platform.startswith("linux") else []
        server.release.set()
        th.join(60)
    finally:
        server.close()
    assert hits == [], hits
    assert server.auth_headers == [expected]
    assert "error" not in box, box.get("error")
    result = box["result"]
    assert result.returncode != 0  # server refused after capturing the credential
    for needle in needles:
        assert needle not in result.stdout + result.stderr + " ".join(result.args)


@https_git
def test_f5_real_git_https_helper_withholds_credential_for_unbound_host(tmp_path):
    repo, _ = _repo(tmp_path)
    server = _GitHTTPS(tmp_path)
    try:
        th, box = _https_push(tmp_path, repo, server, "github.com")
        th.join(60)
    finally:
        server.close()
    assert server.auth_headers == []
    assert "error" not in box, box.get("error")
    assert box["result"].returncode != 0


# Publisher (scripts/ci_repair_push.py): masking, exceptions, GH_TOKEN lifetime

def _run_publisher(repo, env_extra, tmp_path, monkeypatch, mode="leak"):
    state, needles, _ = _fake_git_env(tmp_path, monkeypatch, mode)
    (state / "release").write_text("1")
    handoff = tmp_path / "aios-verified-commit.json"
    if not handoff.exists():
        handoff.write_text(json.dumps(_verified_commit(repo).to_handoff()), encoding="utf-8")
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": str(ROOT), "HOME": str(tmp_path),
           "GH_TOKEN": SECRET, "GITHUB_REPOSITORY": "synthetic/isolated",
           "AIOS_REPAIR_COMMIT_FILE": str(handoff)}
    if not LINUX:
        # F1 contract off Linux: GH_TOKEN in the publisher's env requires an
        # explicit risk acceptance (see test_f5_publisher_fails_closed_off_linux...).
        env["AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON"] = "1"
    env.update(env_extra)
    proc = subprocess.run([sys.executable, str(ROOT / "scripts" / "ci_repair_push.py")], cwd=repo,
                          env=env, capture_output=True, text=True, timeout=120)
    ready = json.loads((state / "ready.json").read_text()) if (state / "ready.json").exists() else None
    return proc, needles, ready


@posix_git
def test_f5_publisher_masks_credential_echoed_by_git_and_drops_gh_token(tmp_path, monkeypatch):
    repo, _ = _repo(tmp_path)
    proc, needles, ready = _run_publisher(repo, {}, tmp_path, monkeypatch, mode="leak")
    assert proc.returncode == 0, proc.stderr
    for needle in needles[:2]:
        assert needle not in proc.stdout + proc.stderr
    assert "***" in proc.stdout and "***" in proc.stderr
    assert ready["gh_token_in_env"] is False and ready["env_has_password"] is False


@posix_git
@pytest.mark.parametrize("env_extra,config,code", [
    ({"GITHUB_REPOSITORY": "evil.invalid/x/y"}, None, 2),
    ({"GH_TOKEN": ""}, None, 2),
    ({}, "[url \"https://evil.invalid/\"]\n\tinsteadOf = https://github.com/\n", 2),
])
def test_f5_publisher_refusals_are_masked_and_without_traceback(tmp_path, monkeypatch, env_extra,
                                                                 config, code):
    repo, _ = _repo(tmp_path)
    if config:
        (tmp_path / "aios-verified-commit.json").write_text(
            json.dumps(_verified_commit(repo).to_handoff()), encoding="utf-8")
        with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
            fh.write(config)
    proc, needles, ready = _run_publisher(repo, env_extra, tmp_path, monkeypatch)
    assert proc.returncode == code, (proc.stdout, proc.stderr)
    assert "Traceback" not in proc.stderr
    for needle in needles[:2]:
        assert needle not in proc.stdout + proc.stderr
    assert ready is None  # git push never started


@posix_git
def test_f5_publisher_failed_push_exits_1_masked(tmp_path, monkeypatch):
    repo, _ = _repo(tmp_path)
    proc, needles, ready = _run_publisher(repo, {}, tmp_path, monkeypatch, mode="failure")
    assert proc.returncode == 1
    assert all(n not in proc.stdout + proc.stderr for n in needles[:2])


@posix_git
@pytest.mark.skipif(LINUX, reason="non-Linux F1 contract")
def test_f5_publisher_fails_closed_off_linux_without_risk_acceptance(tmp_path, monkeypatch):
    repo, _ = _repo(tmp_path)
    proc, needles, ready = _run_publisher(
        repo, {"AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON": ""}, tmp_path, monkeypatch)
    assert proc.returncode == 2 and "BLOCKED" in proc.stderr
    assert all(n not in proc.stdout + proc.stderr for n in needles[:2])
    assert ready is None


# F5 v6 migration: publisher -> push handoff and base-mode replace

@pytestmark_git
def test_f5_v6_handoff_round_trip_and_tampering_refused(tmp_path):
    from core.git_safe import GitPolicyError, GitStagingMismatch, VerifiedCommitResult

    repo, _ = _repo(tmp_path)
    verified = _verified_commit(repo)
    data = json.loads(json.dumps(verified.to_handoff()))
    again = VerifiedCommitResult.from_handoff(repo, data)
    assert again.commit_oid == verified.commit_oid and again.target_ref == verified.target_ref
    with pytest.raises(GitStagingMismatch):  # pointing the handoff at the base commit
        VerifiedCommitResult.from_handoff(repo, {**data, "commit_oid": data["base_oid"]})
    with pytest.raises(GitPolicyError):
        VerifiedCommitResult.from_handoff(repo, {**data, "extra": "x"})
    # Branch moved after the publisher verified it: the push process refuses.
    _git(repo, "update-ref", verified.target_ref, verified.base_oid)
    with pytest.raises(GitStagingMismatch):
        VerifiedCommitResult.from_handoff(repo, data)


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX exec bit")
def test_f5_v6_replace_with_base_mode_keeps_executable_bit(tmp_path):
    from core.git_safe import GitPolicyError, ProposalEntry, stage_approved

    repo, _ = _repo(tmp_path)
    (repo / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    (repo / "run.sh").chmod(0o755)
    _git(repo, "add", "run.sh")
    _git(repo, "commit", "-q", "-m", "exec")
    base = _git(repo, "rev-parse", "HEAD")
    branch = _git(repo, "symbolic-ref", "HEAD")
    binding = stage_approved(
        repo, {"run.sh": ProposalEntry("replace", None, b"#!/bin/sh\nexit 0\n", mode_source="base")},
        target_ref=branch, base_oid=base)
    assert _git(repo, "ls-tree", binding.tree_oid, "run.sh").startswith("100755 ")
    with pytest.raises(GitPolicyError):  # base mode only makes sense for an existing path
        stage_approved(repo, {"new.sh": ProposalEntry("create", None, b"x", mode_source="base")},
                       target_ref=branch, base_oid=base)


@pytestmark_git
def test_f5_v6_shared_subtree_oid_at_two_paths_is_not_a_cycle(tmp_path):
    """Git dedups identical directories into one subtree OID: a DAG, not a cycle."""
    from core.git_safe import VerifiedCommitResult

    repo, _ = _repo(tmp_path)
    for side in ("left", "right"):
        (repo / side).mkdir()
        (repo / side / "x.txt").write_text("same\n", encoding="utf-8")
    _git(repo, "add", "left", "right")
    _git(repo, "commit", "-q", "-m", "dup dirs")
    assert _git(repo, "rev-parse", "HEAD:left") == _git(repo, "rev-parse", "HEAD:right")
    verified = _verified_commit(repo)  # stage_approved + commit_verified_tree walk the DAG
    names = _git(repo, "ls-tree", "-r", "--name-only", verified.commit_oid).split("\n")
    assert sorted(names) == ["a.txt", "left/x.txt", "right/x.txt", "v.txt"], names
    again = VerifiedCommitResult.from_handoff(repo, json.loads(json.dumps(verified.to_handoff())))
    assert again.commit_oid == verified.commit_oid
    # Separate process (as ci_repair_push.py): rebuild from the handoff and verify().
    code = ("import json,sys; from core.git_safe import VerifiedCommitResult as V; "
            "r = V.from_handoff(sys.argv[1], json.loads(sys.argv[2])); r.verify(); print(r.commit_oid)")
    proc = subprocess.run([sys.executable, "-c", code, str(repo), json.dumps(verified.to_handoff())],
                          cwd=ROOT, capture_output=True, text=True, timeout=120,
                          env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == verified.commit_oid


@pytestmark_git
def test_f5_v6_real_tree_cycle_still_refused(tmp_path, monkeypatch):
    """A real cycle needs a SHA collision, so simulate one: the root tree lists itself."""
    from core import git_safe

    repo, _ = _repo(tmp_path)
    base = _git(repo, "rev-parse", "HEAD")
    root_tree = _git(repo, "rev-parse", "HEAD^{tree}")
    real_parse = git_safe._parse_raw_tree_object

    def cyclic(raw, object_format):
        return [*real_parse(raw, object_format), (b"040000", b"loop", root_tree)]

    monkeypatch.setattr(git_safe, "_parse_raw_tree_object", cyclic)
    env = git_safe.git_environment("sha1")
    with pytest.raises(git_safe.GitConfigUntrusted, match="cycle detected"):
        git_safe._verify_tree_recursive(repo, env, base, "sha1", 30)


@pytestmark_git
def test_f5_v6_poisoned_shared_subtree_refused_under_every_prefix(tmp_path):
    """The verified-tree cache must not let a poisoned shared subtree through."""
    import zlib
    from core import git_safe

    repo, _ = _repo(tmp_path)
    for side in ("left", "right"):
        (repo / side).mkdir()
        (repo / side / "x.txt").write_text("same\n", encoding="utf-8")
    _git(repo, "add", "left", "right")
    _git(repo, "commit", "-q", "-m", "dup dirs")
    base = _git(repo, "rev-parse", "HEAD")
    sub = _git(repo, "rev-parse", "HEAD:left")
    # Overwrite the loose subtree object with different (validly zlib'd) contents.
    obj = repo / ".git" / "objects" / sub[:2] / sub[2:]
    other = _git(repo, "rev-parse", "HEAD:a.txt")
    fake = b"100644 y.txt\0" + bytes.fromhex(other)
    obj.chmod(0o644)
    obj.write_bytes(zlib.compress(b"tree %d\0" % len(fake) + fake))
    env = git_safe.git_environment("sha1")
    with pytest.raises(git_safe.GitConfigUntrusted, match="poisoned|invalid|unable"):
        git_safe._verify_tree_recursive(repo, env, base, "sha1", 30)
