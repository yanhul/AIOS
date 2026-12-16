"""Bounded subprocess execution shared by AIOS provider adapters.

Unlike ``subprocess.run(capture_output=True)``, output limits are enforced
*while* the child runs: each stream is read in chunks and the whole process
tree is killed as soon as stdout or stderr exceeds its cap, so a runaway
provider cannot exhaust adapter memory. Timeouts also kill the process tree,
not just the direct child, and every wait during cleanup is bounded.

Process-tree containment and verification (audit F-05):

* POSIX: the child is started in a new session/process group. Cleanup sends
  SIGKILL to the group and to every descendant found by walking the parent
  chain (Linux ``/proc``), then *verifies* that no live (non-zombie) member of
  the group or the snapshotted descendant set remains. Without ``/proc`` the
  group probe cannot tell zombies from live processes, so success is reported
  as ``CLEANUP_UNKNOWN``. A descendant that both left the process group
  (``setsid``) and was orphaned before cleanup cannot be observed; this is a
  documented limitation of the POSIX strategy.
* Windows: the child is created suspended, assigned to a Job Object with
  ``KILL_ON_JOB_CLOSE`` and only then resumed, so every descendant is born
  inside the job. Cleanup calls ``TerminateJobObject`` and verifies that the
  job's ``ActiveProcesses`` count reaches zero. If containment cannot be
  established the run is refused (fail closed). ``taskkill`` is not used:
  its exit status cannot prove descendants exited.

Cleanup status is one of ``CLEANUP_CONFIRMED``, ``CLEANUP_UNKNOWN`` or
``CLEANUP_FAILED`` and is attached to the raised exception (``.cleanup``) or
to the returned ``CompletedProcess`` (``.cleanup``). The original execution
error (timeout / output overflow) is always the exception raised; cleanup
status never replaces it. A normal exit whose cleanup is not confirmed raises
``ProcessCleanupError`` (fail closed).

Grant descriptor close contract (F3-2): each parent-side grant descriptor is
closed at most once. A close error is reported as ``grant_fd_close_status=UNKNOWN``;
the OS may or may not have released the descriptor, so its numeric value is never
retried or probed. This applies during pipe setup, spawn failure, and successful
spawn. If another exception is already primary, close failure metadata and a note
are attached without replacing that exception. A caller interrupt also receives
the worker's grant-close evidence and the worker's original exception as its
``__cause__`` before it is re-raised, including when ``Popen`` and descriptor
cleanup both fail. ``UNKNOWN`` is not a claim that the
descriptor was released. The process-tree ``cleanup.status`` is a separate
dimension: ``CLEANUP_CONFIRMED`` confirms only the process-tree scope recorded
there and never confirms grant-FD release. On Windows, the grant read handle is
made inheritable only for the explicit child handle list and is made
non-inheritable before the parent's single close attempt; if close fails, the
underlying HANDLE may remain open and its state is UNKNOWN.

Ownership (audit F3-2): one worker thread owns the child from before ``Popen``
until it is killed and reaped. ``KeyboardInterrupt`` and other signal-handler
exceptions are only ever raised in the main thread, so they cannot separate the
child from its owner. The caller only requests cancellation, waits for the
worker, then re-raises the first interrupt with ``.cleanup`` attached. An
interrupt therefore waits for a blocked ``Popen`` (or ``SPAWN_LOCK``) to return.
If a second interrupt escapes that wait, the worker still finishes the cleanup.

The worker is a non-daemon thread even for a daemon caller, so a normal
interpreter exit waits for it; a run whose daemon caller is gone is cancelled
instead of being kept until its timeout. Hard termination of this process
(SIGKILL, default SIGTERM, ``os._exit``) runs no cleanup: on Windows the Job
Object still kills the tree, on POSIX the child survives.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import _thread
import threading
import time
from typing import Callable, Mapping, Sequence

_CHUNK = 64 * 1024

from core.process_env import child_process_environment
from core.provider_authority import (
    PROVIDER_SIGNING_GRANT_FD_ENV, PROVIDER_SIGNING_KEYS_ENV, ProviderSigningKeyGrant,
)

CLEANUP_CONFIRMED = "CLEANUP_CONFIRMED"
CLEANUP_UNKNOWN = "CLEANUP_UNKNOWN"
CLEANUP_FAILED = "CLEANUP_FAILED"
CLEANUP_STATUSES = (CLEANUP_CONFIRMED, CLEANUP_UNKNOWN, CLEANUP_FAILED)

DEFAULT_GRACE_SECONDS = 2.0
_READER_JOIN_SECONDS = 2.0


class OutputLimitExceeded(ValueError):
    """A provider stream exceeded its byte cap; the process tree was killed."""

    def __init__(self, stream: str, limit: int, cleanup: dict):
        super().__init__(f"provider {stream} exceeds output limit ({limit} bytes); "
                         f"process tree kill {describe_cleanup(cleanup)}")
        self.stream = stream
        self.limit = limit
        self.cleanup = cleanup


class ProcessCleanupError(RuntimeError):
    """The process exited but descendant cleanup could not be confirmed."""

    def __init__(self, cleanup: dict, result: subprocess.CompletedProcess | None = None):
        super().__init__(f"provider process tree cleanup not confirmed: {describe_cleanup(cleanup)}")
        self.cleanup = cleanup
        self.result = result


class _RunCancelled(Exception):
    """Internal: the caller was interrupted (it raises its own exception instead),
    or the interpreter is exiting under a daemon caller."""


def describe_cleanup(cleanup: dict | None) -> str:
    if not cleanup:
        return f"cleanup_status={CLEANUP_UNKNOWN} (no cleanup record)"
    text = f"cleanup_status={cleanup.get('status', CLEANUP_UNKNOWN)}"
    if cleanup.get("survivors"):
        text += f" survivors={cleanup['survivors']}"
    if cleanup.get("error"):
        text += f" error={cleanup['error']}"
    if cleanup.get("grant_fd_close_status"):
        text += f" grant_fd_close_status={cleanup['grant_fd_close_status']}"
    if cleanup.get("grant_fd_close_error"):
        text += f" grant_fd_close_error={cleanup['grant_fd_close_error']}"
    return text


def _new_record(proc: subprocess.Popen, method: str) -> dict:
    return {"pid": proc.pid, "method": method, "status": CLEANUP_UNKNOWN, "direct_child_exited": False,
            "returncode": None, "verified_scope": None, "survivors": [], "error": None}


def _append_error(record: dict, message: str) -> None:
    record["error"] = message if not record["error"] else f"{record['error']}; {message}"


# --- POSIX -----------------------------------------------------------------

def _ps_table() -> dict[int, tuple[str, int, int]] | None:
    """Portable fallback (macOS/BSD): ``ps`` with a bounded timeout."""
    try:
        out = subprocess.run(["ps", "-axo", "pid=,ppid=,pgid=,stat="], stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, timeout=5, check=True,
                             env=child_process_environment()).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    table: dict[int, tuple[str, int, int]] = {}
    for line in out.decode("ascii", "replace").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        try:
            table[int(parts[0])] = (parts[3][:1], int(parts[1]), int(parts[2]))
        except ValueError:
            continue
    return table or None


def _proc_table() -> dict[int, tuple[str, int, int]] | None:
    """pid -> (state, ppid, pgrp) from Linux /proc (or ``ps``), or None if unavailable."""
    if not os.path.isdir("/proc/self"):
        return _ps_table()
    table: dict[int, tuple[str, int, int]] = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return None
    for name in entries:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat", "rb") as fh:
                data = fh.read().decode("utf-8", "replace")
        except OSError:
            continue  # exited while scanning
        head, sep, rest = data.rpartition(")")
        if not sep:
            continue
        fields = rest.split()
        if len(fields) < 3:
            continue
        try:
            table[int(name)] = (fields[0], int(fields[1]), int(fields[2]))
        except ValueError:
            continue
    return table


def _descendants(table: dict[int, tuple[str, int, int]], root: int) -> set[int]:
    children: dict[int, list[int]] = {}
    for pid, (_state, ppid, _pgrp) in table.items():
        children.setdefault(ppid, []).append(pid)
    found: set[int] = set()
    stack = [root]
    while stack:
        for child in children.get(stack.pop(), []):
            if child not in found:
                found.add(child)
                stack.append(child)
    return found


def _live_members(table, pgid: int, tracked: set[int]) -> list[int]:
    return sorted(pid for pid, (state, _ppid, pgrp) in table.items()
                  if state not in ("Z", "X") and (pgrp == pgid or pid in tracked))


def _posix_cleanup(proc: subprocess.Popen, grace: float) -> dict:
    record = _new_record(proc, "killpg+descendant-scan SIGKILL")
    pgid = proc.pid  # start_new_session=True makes the child its own group leader
    table = _proc_table()
    tracked = _descendants(table, proc.pid) if table is not None else set()
    for target in sorted(tracked):
        try:
            os.kill(target, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as exc:
            _append_error(record, f"kill({target}): {type(exc).__name__}: {exc}")
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as exc:
        _append_error(record, f"killpg: {type(exc).__name__}: {exc}")
    try:
        proc.kill()
    except OSError:
        pass
    deadline = time.monotonic() + grace
    try:
        record["returncode"] = proc.wait(timeout=max(grace, 0.01))
        record["direct_child_exited"] = True
    except subprocess.TimeoutExpired:
        _append_error(record, "direct child did not exit after SIGKILL")
    while True:
        table = _proc_table()
        if table is not None:
            survivors = _live_members(table, pgid, tracked)
            record["survivors"] = survivors
            if not survivors and record["direct_child_exited"]:
                record["status"] = CLEANUP_CONFIRMED
                record["verified_scope"] = "process_group+ppid_tree(zombies excluded)"
                return record
        else:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                if record["direct_child_exited"]:
                    # Group fully reaped: confirmed for the group; no /proc means
                    # descendants that left the group cannot be enumerated.
                    record["status"] = CLEANUP_UNKNOWN
                    record["verified_scope"] = "process_group(killpg probe); descendants outside group unverifiable"
                    return record
            except OSError as exc:
                _append_error(record, f"group probe: {type(exc).__name__}: {exc}")
                return record
        if time.monotonic() >= deadline:
            record["status"] = CLEANUP_FAILED if record["survivors"] or not record["direct_child_exited"] \
                else CLEANUP_UNKNOWN
            _append_error(record, "process tree still present after cleanup deadline")
            return record
        try:
            os.killpg(pgid, signal.SIGKILL)
        except OSError:
            pass
        time.sleep(0.02)


# --- Windows ---------------------------------------------------------------

class _WindowsJob:
    """Job Object containment (KILL_ON_JOB_CLOSE). Windows only."""

    JobObjectBasicAccountingInformation = 1
    JobObjectExtendedLimitInformation = 9
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000

    def __init__(self):
        import ctypes
        from ctypes import wintypes

        self.ctypes = ctypes
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.ntdll = ctypes.WinDLL("ntdll")

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [(n, ctypes.c_ulonglong) for n in (
                "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class BASIC_LIMIT(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class EXTENDED_LIMIT(ctypes.Structure):
            _fields_ = [("BasicLimitInformation", BASIC_LIMIT), ("IoInfo", IO_COUNTERS),
                        ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

        class ACCOUNTING(ctypes.Structure):
            _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64),
                        ("ThisPeriodTotalUserTime", ctypes.c_int64), ("ThisPeriodTotalKernelTime", ctypes.c_int64),
                        ("TotalPageFaultCount", wintypes.DWORD), ("TotalProcesses", wintypes.DWORD),
                        ("ActiveProcesses", wintypes.DWORD), ("TotalTerminatedProcesses", wintypes.DWORD)]

        self.ACCOUNTING = ACCOUNTING
        self.k32.CreateJobObjectW.restype = wintypes.HANDLE
        self.k32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        self.k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD]
        self.k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        self.k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        self.k32.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
                                                       wintypes.DWORD, wintypes.LPDWORD]
        self.k32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
        self.ntdll.NtResumeProcess.restype = ctypes.c_long

        self.handle = self.k32.CreateJobObjectW(None, None)
        if not self.handle:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW failed")
        info = EXTENDED_LIMIT()
        info.BasicLimitInformation.LimitFlags = self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not self.k32.SetInformationJobObject(self.handle, self.JobObjectExtendedLimitInformation,
                                                ctypes.byref(info), ctypes.sizeof(info)):
            err = ctypes.get_last_error()
            self.close()
            raise OSError(err, "SetInformationJobObject failed")

    def assign_and_resume(self, proc: subprocess.Popen) -> None:
        handle = int(proc._handle)  # type: ignore[attr-defined]
        if not self.k32.AssignProcessToJobObject(self.handle, handle):
            raise OSError(self.ctypes.get_last_error(), "AssignProcessToJobObject failed")
        status = self.ntdll.NtResumeProcess(handle)
        if status != 0:
            raise OSError(status, "NtResumeProcess failed")

    def active_processes(self) -> int:
        info = self.ACCOUNTING()
        if not self.k32.QueryInformationJobObject(self.handle, self.JobObjectBasicAccountingInformation,
                                                  self.ctypes.byref(info), self.ctypes.sizeof(info), None):
            raise OSError(self.ctypes.get_last_error(), "QueryInformationJobObject failed")
        return int(info.ActiveProcesses)

    def terminate(self) -> None:
        if not self.k32.TerminateJobObject(self.handle, 1):
            raise OSError(self.ctypes.get_last_error(), "TerminateJobObject failed")

    def close(self) -> None:
        if self.handle:
            self.k32.CloseHandle(self.handle)
            self.handle = None


def _windows_cleanup(proc: subprocess.Popen, job: _WindowsJob, grace: float) -> dict:
    record = _new_record(proc, "TerminateJobObject+ActiveProcesses")
    try:
        job.terminate()
    except OSError as exc:
        _append_error(record, f"{type(exc).__name__}: {exc}")
    try:
        record["returncode"] = proc.wait(timeout=max(grace, 0.01))
        record["direct_child_exited"] = True
    except subprocess.TimeoutExpired:
        _append_error(record, "direct child did not exit after job termination")
    deadline = time.monotonic() + grace
    while True:
        try:
            active = job.active_processes()
        except OSError as exc:
            _append_error(record, f"{type(exc).__name__}: {exc}")
            return record
        if active == 0 and record["direct_child_exited"]:
            record["status"] = CLEANUP_CONFIRMED
            record["verified_scope"] = "job_object(ActiveProcesses==0)"
            return record
        if time.monotonic() >= deadline:
            record["status"] = CLEANUP_FAILED
            record["survivors"] = [f"job_active_processes={active}"]
            _append_error(record, "job still has active processes after cleanup deadline")
            return record
        time.sleep(0.02)


# --- Public API ------------------------------------------------------------

_MAX_GRANT_BYTES = 4096
# Windows: the grant handle must be inheritable for STARTUPINFO's handle_list.
# Hold this lock from making it inheritable until it is closed, so another
# run_bounded spawn in this process cannot inherit it in that window. Spawns
# that bypass run_bounded with close_fds=False are not covered (see docstring).
SPAWN_LOCK = threading.Lock()


def _grant_fd_close_detail(close_error: OSError) -> str:
    return (f"{type(close_error).__name__}: {close_error}; "
            "descriptor state UNKNOWN; close not retried")


def _close_grant_fd_once(fd: int, *, clear_inheritability: bool = False) -> None:
    """Optionally clear Windows inheritance, then make exactly one close attempt."""
    inheritance_error = None
    if clear_inheritability and os.name == "nt":
        try:
            import msvcrt

            os.set_handle_inheritable(msvcrt.get_osfhandle(fd), False)
        except Exception as exc:
            # Still make the one close attempt. A successful close retires the
            # resource; if close also fails, preserve both errors as UNKNOWN.
            inheritance_error = exc
    try:
        os.close(fd)
    except OSError as exc:
        detail = _grant_fd_close_detail(exc)
        if inheritance_error is not None:
            detail += (f"; could not clear handle inheritance: "
                       f"{type(inheritance_error).__name__}: {inheritance_error}")
        try:
            exc.grant_fd_close_status = "UNKNOWN"  # type: ignore[attr-defined]
            exc.grant_fd_close_error = detail  # type: ignore[attr-defined]
            exc.add_note(f"grant FD cleanup failed: {detail}")
        except (AttributeError, TypeError):
            pass
        raise


def _record_grant_fd_close_failure(primary: BaseException, close_error: OSError) -> None:
    """Preserve an existing failure while attaching grant-FD close evidence."""
    detail = getattr(close_error, "grant_fd_close_error", _grant_fd_close_detail(close_error))
    try:
        primary.grant_fd_close_status = "UNKNOWN"  # type: ignore[attr-defined]
        previous = getattr(primary, "grant_fd_close_error", None)
        primary.grant_fd_close_error = (f"{previous}; {detail}" if previous else detail)  # type: ignore[attr-defined]
        primary.add_note(f"grant FD cleanup failed: {detail}")
    except (AttributeError, TypeError):
        pass


def _attach_worker_error(target: BaseException, source: BaseException | None) -> None:
    """Keep the worker's original failure diagnosable when the caller was interrupted."""
    if source is None or source is target or isinstance(source, _RunCancelled):
        return
    if target.__cause__ is None:
        target.__cause__ = source
        target.__suppress_context__ = True
    try:
        target.add_note(
            f"worker operation also failed: {type(source).__name__}: {source}"
        )
    except (AttributeError, TypeError):
        pass


def _attach_grant_fd_failure(target: BaseException, source: BaseException | None) -> None:
    """Copy worker-side grant close evidence to the exception raised to the caller."""
    if source is None or getattr(source, "grant_fd_close_status", None) != "UNKNOWN":
        return
    try:
        target.grant_fd_close_status = "UNKNOWN"  # type: ignore[attr-defined]
        detail = getattr(source, "grant_fd_close_error", "grant descriptor state UNKNOWN")
        target.grant_fd_close_error = detail  # type: ignore[attr-defined]
        target.add_note(f"grant FD cleanup failed in worker: {detail}")
    except (AttributeError, TypeError):
        pass


def _prepare_grant_pipe(payload: bytes, popen_extra: dict) -> tuple[int, str]:
    """Fill the grant pipe; preserve setup errors and report every close failure."""
    if len(payload) > _MAX_GRANT_BYTES:
        raise ValueError("provider signing grant too large for one-shot pipe delivery")
    read_fd, write_fd = os.pipe()
    read_inheritable = False

    try:
        written = 0
        while written < len(payload):
            written += os.write(write_fd, payload[written:])
    except BaseException as primary:
        try:
            _close_grant_fd_once(write_fd)
        except OSError as close_error:
            _record_grant_fd_close_failure(primary, close_error)
        try:
            _close_grant_fd_once(read_fd)
        except OSError as close_error:
            _record_grant_fd_close_failure(primary, close_error)
        raise
    else:
        try:
            _close_grant_fd_once(write_fd)
        except OSError as primary:
            # The write end also contains the grant. Retire the read end once,
            # but do not let its close error replace the first close failure.
            try:
                _close_grant_fd_once(read_fd)
            except OSError as close_error:
                _record_grant_fd_close_failure(primary, close_error)
            raise

    try:
        if os.name == "nt":
            import msvcrt

            handle = msvcrt.get_osfhandle(read_fd)
            os.set_handle_inheritable(handle, True)
            read_inheritable = True
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.lpAttributeList = {"handle_list": [handle]}
            popen_extra["startupinfo"] = startupinfo
            popen_extra["close_fds"] = True
            return read_fd, f"handle:{handle}"
        popen_extra["pass_fds"] = (read_fd,)
        return read_fd, str(read_fd)
    except BaseException as primary:
        try:
            _close_grant_fd_once(read_fd, clear_inheritability=read_inheritable)
        except OSError as close_error:
            _record_grant_fd_close_failure(primary, close_error)
        raise


def _popen_kwargs() -> dict:
    if os.name == "nt":
        flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | 0x00000004  # CREATE_SUSPENDED
        return {"creationflags": flags}
    return {"start_new_session": True}


def kill_process_tree(proc: subprocess.Popen, grace_seconds: float = DEFAULT_GRACE_SECONDS,
                      job: _WindowsJob | None = None) -> dict:
    """Kill ``proc`` and its descendants and verify. Never raises; returns a cleanup record."""
    try:
        if os.name == "nt":
            if job is None:
                record = _new_record(proc, "unavailable")
                record["error"] = "no job object: descendant termination cannot be verified"
                try:
                    proc.kill()
                    record["returncode"] = proc.wait(timeout=grace_seconds)
                    record["direct_child_exited"] = True
                except (OSError, subprocess.TimeoutExpired) as exc:
                    _append_error(record, f"{type(exc).__name__}: {exc}")
                return record
            return _windows_cleanup(proc, job, grace_seconds)
        return _posix_cleanup(proc, grace_seconds)
    except Exception as exc:  # cleanup must never mask the primary failure
        record = _new_record(proc, "error")
        record["status"] = CLEANUP_UNKNOWN
        record["error"] = f"{type(exc).__name__}: {exc}"
        return record


def run_bounded(
    command: Sequence[str],
    *,
    input: bytes | None = None,
    timeout: float,
    max_stdout_bytes: int,
    max_stderr_bytes: int,
    cwd: str | None = None,
    env: Mapping[str, str] | None = None,
    env_profile: str = "untrusted",
    provider_signing_grant: ProviderSigningKeyGrant | None = None,
    cleanup_grace_seconds: float = DEFAULT_GRACE_SECONDS,
) -> subprocess.CompletedProcess:
    if not command or any(not isinstance(part, str) or not part for part in command):
        raise ValueError("command must contain non-empty strings")
    if timeout is None or timeout <= 0:
        raise ValueError("timeout must be positive")
    if max_stdout_bytes <= 0 or max_stderr_bytes <= 0:
        raise ValueError("output limits must be positive")
    if not cleanup_grace_seconds or cleanup_grace_seconds <= 0:
        raise ValueError("cleanup_grace_seconds must be positive")

    child_env = child_process_environment(env, profile=env_profile)
    if provider_signing_grant is not None:
        if not isinstance(provider_signing_grant, ProviderSigningKeyGrant):
            raise TypeError("provider_signing_grant must be a ProviderSigningKeyGrant")
        # F3: never put the secret in the child's environment (inherited by every
        # descendant). Deliver exactly the granted provider over a one-shot pipe;
        # the child consumes it with consume_inherited_provider_signing_keys().
        # Single use: the grant is retired here, before the spawn (fail closed).
        grant_payload = provider_signing_grant.take_payload()
    else:
        grant_payload = None
    child_env.pop(PROVIDER_SIGNING_KEYS_ENV, None)
    child_env.pop(PROVIDER_SIGNING_GRANT_FD_ENV, None)

    # Shared with the worker. Plain flags and a raw lock on purpose: an interrupt
    # inside threading.Event/Thread.start can leave their internal lock held.
    state: dict = {"claimed": False, "cancelled": False, "done": False,
                   "result": None, "error": None, "cleanup": None}
    gate = _thread.allocate_lock()
    gate.acquire()
    daemon_caller = threading.current_thread().daemon

    def _cancelled() -> bool:
        # At interpreter exit a daemon caller is frozen and nobody reads the result.
        return state["cancelled"] or (daemon_caller and not threading.main_thread().is_alive())

    def _launch() -> None:
        # Runs on a bare thread, which no interrupt can reach, so Thread.start() is safe here.
        state["claimed"] = True  # before reading "cancelled": see the wait loop
        try:
            threading.Thread(target=_lifecycle, name="bounded-process-owner", daemon=False).start()
        except BaseException as exc:
            state["error"] = exc
            state["done"] = True
            gate.release()

    def _lifecycle() -> None:
        try:
            if not _cancelled():
                result = _run_owned(
                    command, input=input, timeout=timeout, max_stdout_bytes=max_stdout_bytes,
                    max_stderr_bytes=max_stderr_bytes, cwd=cwd, child_env=child_env,
                    grant_payload=grant_payload, grace=cleanup_grace_seconds,
                    cancelled=_cancelled)
                state["cleanup"] = getattr(result, "cleanup", None)
                state["result"] = result
        except BaseException as exc:
            state["cleanup"] = getattr(exc, "cleanup", None)
            state["error"] = exc
        finally:
            state["done"] = True
            gate.release()

    started = False
    interrupt: BaseException | None = None
    try:
        while True:
            try:
                if not started:
                    started = True
                    _thread.start_new_thread(_launch, ())
                while not state["done"]:
                    gate.acquire(timeout=0.05)  # bounded: Windows cannot interrupt a lock wait
                break
            except BaseException as exc:
                state["cancelled"] = True  # first: nothing can interrupt before this store
                if interrupt is None:
                    interrupt = exc
                if not state["claimed"]:
                    break  # no child exists, and a late launch sees "cancelled" and spawns none
    finally:
        state["cancelled"] = True

    error = state["error"]
    state["error"] = None
    try:
        if interrupt is not None:
            _attach_cleanup(interrupt, state["cleanup"])
            _attach_worker_error(interrupt, error)
            _attach_grant_fd_failure(interrupt, error)
            _attach_cleanup(interrupt, state["cleanup"])
            raise interrupt
        if error is not None:
            raise error
        return state["result"]
    finally:
        interrupt = error = None  # break the exception <-> frame cycle


def _attach_cleanup(exc: BaseException, cleanup: dict | None) -> None:
    if cleanup is not None:
        # Process-tree status and grant-FD status are independent dimensions:
        # CLEANUP_CONFIRMED never implies that an ambiguously closed FD was released.
        if getattr(exc, "cleanup", None) is None:
            try:
                exc.cleanup = cleanup  # type: ignore[attr-defined]
            except AttributeError:
                pass
        record = getattr(exc, "cleanup", None)
        if isinstance(record, dict) and getattr(exc, "grant_fd_close_status", None) == "UNKNOWN":
            record["grant_fd_close_status"] = "UNKNOWN"
            detail = getattr(exc, "grant_fd_close_error", None)
            if detail:
                record["grant_fd_close_error"] = detail


def _kill_spawned(proc: subprocess.Popen, job: _WindowsJob | None, grace: float) -> dict:
    """Kill a child that may still be suspended and outside the job (Windows)."""
    if os.name == "nt":
        try:
            proc.kill()
        except OSError:
            pass
    return kill_process_tree(proc, grace, job)


def _run_owned(command, *, input, timeout, max_stdout_bytes, max_stderr_bytes, cwd, child_env,
               grant_payload, grace, cancelled: Callable[[], bool]) -> subprocess.CompletedProcess:
    """Spawn, supervise and clean up one child. Runs only on the worker thread."""
    popen_extra = _popen_kwargs()
    job = _WindowsJob() if os.name == "nt" else None
    proc = None
    supervised = False
    try:
        with SPAWN_LOCK:
            if cancelled():
                raise _RunCancelled()
            grant_read_fd = None
            try:
                if grant_payload is not None:
                    grant_read_fd, child_env[PROVIDER_SIGNING_GRANT_FD_ENV] = _prepare_grant_pipe(
                        grant_payload, popen_extra)
                proc = subprocess.Popen(
                    list(command),
                    stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=cwd,
                    env=child_env,
                    shell=False,
                    **popen_extra,
                )
            except BaseException as spawn_error:
                if grant_read_fd is not None:
                    try:
                        _close_grant_fd_once(grant_read_fd, clear_inheritability=(os.name == "nt"))
                    except OSError as close_error:
                        # Keep the spawn failure primary, but never silently discard
                        # evidence that the parent-side grant descriptor may remain open.
                        _record_grant_fd_close_failure(spawn_error, close_error)
                raise
            if grant_read_fd is not None:
                # One attempt only. On error the outer handler kills/reaps the child;
                # the descriptor state is UNKNOWN and must never be retried by number.
                _close_grant_fd_once(grant_read_fd, clear_inheritability=(os.name == "nt"))
        if cancelled():
            raise _RunCancelled()  # Windows: the child is never resumed
        if job is not None:
            try:
                job.assign_and_resume(proc)
            except OSError as exc:
                # Fail closed: without containment, descendants cannot be verified.
                cleanup = _kill_spawned(proc, job, grace)
                if cleanup["status"] == CLEANUP_CONFIRMED:
                    cleanup["status"] = CLEANUP_UNKNOWN
                _append_error(cleanup, f"process containment failed: {exc}")
                raise ProcessCleanupError(cleanup) from exc
        supervised = True
        return _supervise(proc, job, command, input, timeout, max_stdout_bytes, max_stderr_bytes,
                          grace, cancelled)
    except BaseException as exc:
        if proc is not None:
            if getattr(exc, "cleanup", None) is None:
                _attach_cleanup(exc, _kill_spawned(proc, job, grace))
            if not supervised:  # no reader threads exist, so close() cannot block
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            pass
        raise
    finally:
        if job is not None:
            job.close()  # KILL_ON_JOB_CLOSE: last-resort kill of anything left in the job


def _supervise(proc, job, command, input, timeout, max_stdout_bytes, max_stderr_bytes, grace,
               cancelled: Callable[[], bool] = lambda: False):
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    limits = {"stdout": max_stdout_bytes, "stderr": max_stderr_bytes}
    overflow: list[str] = []
    overflow_event = threading.Event()

    def _reader(name: str, stream) -> None:
        try:
            while True:
                chunk = stream.read1(_CHUNK) if hasattr(stream, "read1") else stream.read(_CHUNK)
                if not chunk:
                    return
                buf = buffers[name]
                room = limits[name] - len(buf)
                if len(chunk) > room:
                    buf.extend(chunk[:max(room, 0)])
                    overflow.append(name)
                    overflow_event.set()
                    return
                buf.extend(chunk)
        except (OSError, ValueError):
            return

    def _writer() -> None:
        try:
            proc.stdin.write(input)
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except OSError:
                pass

    readers = [threading.Thread(target=_reader, args=(n, getattr(proc, n)), daemon=True)
               for n in ("stdout", "stderr")]
    pending = list(readers)
    if input is not None:
        pending.append(threading.Thread(target=_writer, daemon=True))
    threads = []
    start_error: Exception | None = None
    try:
        for t in pending:
            t.start()
            threads.append(t)
    except Exception as exc:  # e.g. "can't start new thread": still clean up below
        start_error = exc

    deadline = time.monotonic() + timeout
    timed_out = was_cancelled = False
    while start_error is None:
        if overflow_event.is_set():
            break
        if cancelled():
            was_cancelled = True
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            break
        try:
            proc.wait(timeout=min(remaining, 0.05))
            break
        except subprocess.TimeoutExpired:
            continue

    # Always clean up the whole tree, also after a normal exit: descendants
    # must not keep running or hold the output pipes open.
    cleanup = kill_process_tree(proc, grace, job)
    join_deadline = time.monotonic() + _READER_JOIN_SECONDS
    for t in threads:
        t.join(timeout=max(join_deadline - time.monotonic(), 0.0))
    held = [name for name, t in zip(("stdout", "stderr"), readers) if t.is_alive()]
    if held:
        # Some process outside the verified scope still holds an output pipe.
        cleanup["status"] = CLEANUP_FAILED if cleanup["status"] != CLEANUP_UNKNOWN else CLEANUP_UNKNOWN
        _append_error(cleanup, "output pipe still held open after cleanup")
    cleanup["pipes_closed"] = not held
    for name in ("stdout", "stderr"):
        if name in held:
            # close() would block on the reader's buffer lock until the foreign
            # holder releases the pipe (unbounded); leave it to the daemon reader.
            continue
        try:
            getattr(proc, name).close()
        except OSError:
            pass

    if start_error is not None:
        if proc.stdin is not None:  # the writer is started last, so it never ran
            try:
                proc.stdin.close()
            except OSError:
                pass
        _attach_cleanup(start_error, cleanup)
        raise start_error
    if was_cancelled:
        stop = _RunCancelled()
        _attach_cleanup(stop, cleanup)
        raise stop
    if overflow:
        name = overflow[0]
        raise OutputLimitExceeded(name, limits[name], cleanup)
    if timed_out:
        exc = subprocess.TimeoutExpired(list(command), timeout,
                                        output=bytes(buffers["stdout"]), stderr=bytes(buffers["stderr"]))
        exc.cleanup = cleanup  # type: ignore[attr-defined]
        raise exc
    result = subprocess.CompletedProcess(list(command), proc.returncode,
                                         bytes(buffers["stdout"]), bytes(buffers["stderr"]))
    result.cleanup = cleanup  # type: ignore[attr-defined]
    if cleanup["status"] != CLEANUP_CONFIRMED:
        raise ProcessCleanupError(cleanup, result)
    return result


def timeout_error(message: str, exc: BaseException) -> TimeoutError:
    """Adapter-facing TimeoutError that keeps the cleanup record and status."""
    cleanup = getattr(exc, "cleanup", None)
    err = TimeoutError(f"{message}; process tree kill {describe_cleanup(cleanup)}")
    err.cleanup = cleanup  # type: ignore[attr-defined]
    return err


def output_limit_error(message: str, exc: BaseException) -> ValueError:
    """Adapter-facing ValueError that keeps the cleanup record and status."""
    cleanup = getattr(exc, "cleanup", None)
    err = ValueError(f"{message}; process tree kill {describe_cleanup(cleanup)}")
    err.cleanup = cleanup  # type: ignore[attr-defined]
    return err


__all__ = ["OutputLimitExceeded", "timeout_error", "output_limit_error", "ProcessCleanupError", "kill_process_tree", "run_bounded",
           "describe_cleanup", "CLEANUP_CONFIRMED", "CLEANUP_UNKNOWN", "CLEANUP_FAILED", "CLEANUP_STATUSES"]
