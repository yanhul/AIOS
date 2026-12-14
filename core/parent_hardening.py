"""F1: keep the AIOS parent's environment unreadable by same-UID children.

On Linux, ``/proc/<pid>/environ`` (and ``/proc/<pid>/mem``) of a process is
readable by any process with the same UID while the target is *dumpable*. An
untrusted child spawned by AIOS can therefore read credentials that were in the
parent's initial environment via ``/proc/<ppid>/environ`` even though the
child's own environment was filtered.

``prctl(PR_SET_DUMPABLE, 0)`` makes those files require ``CAP_SYS_PTRACE``.
Side effects (accepted, documented):

* no core dumps of the AIOS parent (desired: dumps would contain secrets);
* same-UID debuggers/profilers (gdb attach, py-spy, strace -p) need root;
* ``/proc/<pid>/`` entries become root-owned; same-UID tools such as psutil
  ``open_files()``/``environ()`` fail for this process;
* forked-but-not-exec'd children inherit the flag; ``execve`` restores the
  default, so spawned workloads are unaffected. Signals/lifecycle unchanged.

Not a defence against root or ``CAP_SYS_PTRACE`` holders. Windows and macOS have
no equivalent applied here; they are reported ``UNPROTECTED_PLATFORM`` and must
not be described as covered.
"""
from __future__ import annotations

import sys

PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4

LINUX_NONDUMPABLE = "LINUX_NONDUMPABLE"
UNPROTECTED_PLATFORM = "UNPROTECTED_PLATFORM"


class ParentEnvironExposureError(RuntimeError):
    """The parent-environment confidentiality boundary could not be established."""


def _prctl(option: int, arg: int = 0) -> int:
    import ctypes
    import ctypes.util

    libc = ctypes.CDLL(ctypes.util.find_library("c") or None, use_errno=True)
    fn = libc.prctl
    fn.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    fn.restype = ctypes.c_int
    return fn(option, arg, 0, 0, 0)


def ensure_parent_environ_confidential() -> str:
    """Establish the boundary before spawning; raise instead of spawning unprotected.

    Re-checked on every call because credential changes (setuid etc.) can reset
    the dumpable flag.
    """
    if not sys.platform.startswith("linux"):
        return UNPROTECTED_PLATFORM
    try:
        if _prctl(PR_SET_DUMPABLE, 0) != 0:
            raise ParentEnvironExposureError("prctl(PR_SET_DUMPABLE, 0) failed")
        state = _prctl(PR_GET_DUMPABLE)
    except ParentEnvironExposureError:
        raise
    except Exception as exc:  # ctypes/libc unavailable: fail closed
        raise ParentEnvironExposureError(f"cannot set non-dumpable: {exc}") from exc
    if state != 0:
        raise ParentEnvironExposureError(f"process still dumpable (state={state})")
    return LINUX_NONDUMPABLE


__all__ = [
    "LINUX_NONDUMPABLE",
    "ParentEnvironExposureError",
    "UNPROTECTED_PLATFORM",
    "ensure_parent_environ_confidential",
]
