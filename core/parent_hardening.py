"""F1: keep the AIOS parent's environment unreadable by same-UID children.

Platform contract (``ensure_parent_environ_confidential`` result):

=====================================  =========================================
Status                                 Meaning / security pass?
=====================================  =========================================
``LINUX_NONDUMPABLE``                  ``prctl(PR_SET_DUMPABLE, 0)`` set and
                                       verified. Same-UID, capability-free
                                       children cannot read
                                       ``/proc/<ppid>/environ`` or ``mem``.
                                       **Only status that is a security pass.**
``UNPROTECTED_RISK_ACCEPTED``          Windows/macOS/other: no boundary exists;
                                       operator explicitly accepts the risk.
                                       NOT a security pass.
(raises ParentEnvironExposureError)    Linux boundary could not be established,
                                       or non-Linux without explicit risk
                                       acceptance, regardless of variable names.
=====================================  =========================================

Why non-Linux is unprotected: on Windows a same-user process can open the
parent with ``PROCESS_VM_READ`` and read its PEB environment block; on macOS
``sysctl(KERN_PROCARGS2)`` returns another same-user process's environment.
Neither is mitigated here.

Linux side effects (accepted): no core dumps of the parent; same-UID
debuggers/profilers need root; ``/proc/<pid>/`` entries become root-owned;
forked-but-not-exec'd children inherit the flag, ``execve`` restores it.
Not a defence against root or ``CAP_SYS_PTRACE`` holders.
"""
from __future__ import annotations

import os
import sys
from collections.abc import Mapping

PR_GET_DUMPABLE = 3
PR_SET_DUMPABLE = 4

LINUX_NONDUMPABLE = "LINUX_NONDUMPABLE"
UNPROTECTED_NO_SENSITIVE_ENV = "UNPROTECTED_NO_SENSITIVE_ENV"
UNPROTECTED_RISK_ACCEPTED = "UNPROTECTED_RISK_ACCEPTED"
RISK_ACCEPT_ENV = "AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON"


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


def make_process_nondumpable() -> None:
    """Linux only: set and verify non-dumpable; raise on any failure."""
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


def is_linux(platform: str | None = None) -> bool:
    return (sys.platform if platform is None else platform).startswith("linux")


def ensure_parent_environ_confidential(
    *, environ: Mapping[str, str] | None = None, platform: str | None = None,
) -> str:
    """Establish the boundary before spawning, or refuse per the platform contract.

    Re-checked on every call because credential changes (setuid etc.) can reset
    the dumpable flag.
    """
    if is_linux(platform):
        make_process_nondumpable()
        return LINUX_NONDUMPABLE
    source = os.environ if environ is None else environ
    # A name-based scan cannot establish that the parent environment contains
    # no secrets: opaque application-specific names are equally readable by a
    # same-user child on Windows/macOS. Require an explicit opt-in for every
    # spawn on platforms without an OS-enforced confidentiality boundary.
    if source.get(RISK_ACCEPT_ENV) == "1":
        return UNPROTECTED_RISK_ACCEPTED
    raise ParentEnvironExposureError(
        "this platform has no parent-environment confidentiality boundary; "
        f"set {RISK_ACCEPT_ENV}=1 to explicitly accept the risk"
    )


def is_security_pass(status: str) -> bool:
    """Only an established Linux boundary counts; UNPROTECTED_* never pass."""
    return status == LINUX_NONDUMPABLE


__all__ = [
    "LINUX_NONDUMPABLE",
    "ParentEnvironExposureError",
    "RISK_ACCEPT_ENV",
    "UNPROTECTED_NO_SENSITIVE_ENV",
    "UNPROTECTED_RISK_ACCEPTED",
    "ensure_parent_environ_confidential",
    "is_security_pass",
    "make_process_nondumpable",
]
