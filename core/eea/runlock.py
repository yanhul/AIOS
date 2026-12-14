"""Exclusive execution lock per delegated cgroup domain (R1).

One Supervisor run at a time per delegated cgroup root. The lock is an ``flock(LOCK_EX | LOCK_NB)``
on a file in a root-or-runner-owned 0700 lock directory, keyed by the realpath of the delegated root.
It is atomic, it is owned by the open file description of the running Supervisor, and the kernel
drops it when that process dies. A crash therefore never leaves the lock held. Leftover units are
handled on the next acquisition:

* acquire: after the lock is held, every leaf under ``<root>/eea/units`` must be empty. A populated
  leaf (a crash left descendants) is killed with ``cgroup.kill`` and waited for. A leaf that stays
  populated means the run is refused (UNKNOWN) before any candidate code runs.
* release: refused while any leaf is populated (the caller keeps the lock and reports UNKNOWN). The
  descriptor is closed only once the domain is empty.

The lock file records the holder (pid, run id, start time) for diagnosis only. Ownership is the
flock, never the file content.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import stat
import time

from . import UNKNOWN


class RunLockError(RuntimeError):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def _check_dir(path):
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & 0o077:
        raise RunLockError(UNKNOWN, f"lock directory {path} must be a root/runner-owned 0700 directory")


def lock_name(domain: str) -> str:
    return "cgroup-" + hashlib.sha256(os.path.realpath(domain).encode()).hexdigest()[:32] + ".lock"


def _leaves(units_dir):
    try:
        return [os.path.join(units_dir, n) for n in sorted(os.listdir(units_dir))
                if os.path.isdir(os.path.join(units_dir, n))]
    except FileNotFoundError:
        return []


def _populated(leaf):
    try:
        with open(os.path.join(leaf, "cgroup.events"), encoding="ascii") as fh:
            for line in fh:
                k, _, v = line.partition(" ")
                if k == "populated":
                    return v.strip() != "0"
    except OSError:
        pass
    return True  # unreadable: assume populated (fail closed)


def _cgroup_kill(leaf):
    with open(os.path.join(leaf, "cgroup.kill"), "w") as fh:
        fh.write("1")


class RunLock:
    def __init__(self, lock_dir: str, domain: str, *, run_id: str, units_dir: str | None = None,
                 drain_timeout_s: float = 10.0, populated=_populated, kill=None):
        _check_dir(lock_dir)
        self.path = os.path.join(lock_dir, lock_name(domain))
        self.domain, self.run_id = os.path.realpath(domain), run_id
        self.units_dir = units_dir if units_dir is not None else os.path.join(self.domain, "eea", "units")
        self.timeout, self._populated = drain_timeout_s, populated
        self._kill = kill or _cgroup_kill
        self.fd = None

    def _busy(self):
        return [leaf for leaf in _leaves(self.units_dir) if self._populated(leaf)]

    def _drain(self) -> list:
        busy = self._busy()
        for leaf in busy:
            try:
                self._kill(leaf)
            except OSError:
                pass
        deadline = time.monotonic() + self.timeout
        while busy and time.monotonic() < deadline:
            time.sleep(0.05)
            busy = self._busy()
        for leaf in _leaves(self.units_dir):
            if leaf not in busy:
                try:
                    os.rmdir(leaf)
                except OSError:
                    pass
        return busy

    def acquire(self) -> dict:
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_nlink != 1:
                raise RunLockError(UNKNOWN, "lock file is not a private regular file")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                holder = os.pread(fd, 4096, 0).decode("utf-8", "replace")
                raise RunLockError(UNKNOWN, f"cgroup domain {self.domain} is in use by another run: {holder}") \
                    from None
            leftover = self._drain()
            if leftover:
                raise RunLockError(UNKNOWN, f"leftover units still populated after cgroup.kill: {leftover}")
            os.ftruncate(fd, 0)
            os.pwrite(fd, json.dumps({"pid": os.getpid(), "run_id": self.run_id, "since_ns": time.time_ns()})
                      .encode(), 0)
            self.fd = fd
            return {"lock": os.path.basename(self.path), "domain": self.domain}
        except BaseException:
            os.close(fd)  # releases the flock if it was taken
            raise

    def release(self) -> None:
        if self.fd is None:
            return
        leftover = self._drain()
        if leftover:
            # keep the descriptor (and the lock) for the life of this process: descendants remain
            raise RunLockError(UNKNOWN, f"lock kept: units still populated {leftover}")
        os.ftruncate(self.fd, 0)
        os.close(self.fd)
        self.fd = None
