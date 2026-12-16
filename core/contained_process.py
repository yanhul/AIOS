"""Bounded execution of a POSIX child in its own session, with bounded cleanup.

``subprocess.communicate()`` waits for EOF on stdout/stderr. A descendant that
leaves the child's session (``setsid``/double fork) but keeps those pipes open
makes it block until that descendant exits, i.e. unbounded, even after the
process group was killed. ``run_contained`` instead:

* drains both pipes with ``select`` against one deadline (``timeout``);
* on deadline kills the session's process group;
* after the child exits, waits at most ``grace`` seconds for the pipes to close;
* if a pipe is still held open after that, closes its read end and reports
  ``escaped=True``: a process outside the killed group still holds it, so the
  caller must treat the containment boundary as violated (fail closed).

Residual (documented, not detected): an escaped descendant that closed or
redirected its inherited stdout/stderr leaves no pipe to observe.
POSIX only; callers fail closed on Windows.
"""
from __future__ import annotations

import os
import selectors
import signal
import subprocess
import time
from dataclasses import dataclass
from typing import Mapping, Sequence


@dataclass(frozen=True)
class ContainedResult:
    args: tuple[str, ...]
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    escaped: bool
    truncated: bool


def _kill_group(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def run_contained(
    argv: Sequence[str],
    *,
    cwd: str | os.PathLike[str] | None,
    env: Mapping[str, str],
    timeout: float,
    grace: float = 2.0,
    max_output_bytes: int = 8 * 1024 * 1024,
    pass_fds: Sequence[int] = (),
) -> ContainedResult:
    if os.name == "nt":
        raise OSError("run_contained is POSIX-only")
    if timeout <= 0 or grace <= 0:
        raise ValueError("timeout and grace must be positive")
    # F1: enforce the platform gate here too, so a direct caller cannot skip it.
    from .parent_hardening import ensure_parent_environ_confidential

    ensure_parent_environ_confidential()
    proc = subprocess.Popen(
        list(argv), cwd=None if cwd is None else str(cwd), env=dict(env),
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True, pass_fds=tuple(pass_fds), close_fds=True,
    )
    out_fd, err_fd = proc.stdout.fileno(), proc.stderr.fileno()
    buffers = {out_fd: bytearray(), err_fd: bytearray()}
    files = {proc.stdout.fileno(): proc.stdout, proc.stderr.fileno(): proc.stderr}
    sel = selectors.DefaultSelector()
    for fd in buffers:
        os.set_blocking(fd, False)
        sel.register(fd, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout
    timed_out = truncated = False
    exited_at: float | None = None
    try:
        while sel.get_map():
            now = time.monotonic()
            if exited_at is None and proc.poll() is not None:
                exited_at = now
                _kill_group(proc.pid)  # descendants still in the group
            if exited_at is None and now >= deadline:
                timed_out = True
                _kill_group(proc.pid)
                proc.wait()
                exited_at = time.monotonic()
                continue
            limit = deadline if exited_at is None else exited_at + grace
            if now >= limit:
                break  # pipes still held after grace: escaped descendant
            for key, _ in sel.select(min(0.1, max(0.0, limit - now))):
                fd = key.fd
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(fd)
                    continue
                room = max_output_bytes - len(buffers[fd])
                if room <= 0 or len(chunk) > room:
                    truncated = True
                buffers[fd].extend(chunk[: max(room, 0)])
        escaped = bool(sel.get_map())
    finally:
        sel.close()
        _kill_group(proc.pid)
        for f in files.values():
            f.close()
        if proc.poll() is None:
            proc.kill()
        proc.wait()
    return ContainedResult(tuple(argv), proc.returncode, bytes(buffers[out_fd]),
                           bytes(buffers[err_fd]), timed_out, escaped, truncated)

__all__ = ["ContainedResult", "run_contained"]
