"""Run-specific temporary workspace with verified cleanup (F7-AUDIT-06).

Design
------
* Ownership by construction: everything the orchestrator puts on the host disk
  for a run lives under ONE run root it creates itself (mode 0700). Worker and
  oracle never write to the host disk: their only writable space is a tmpfs
  inside their own mount namespace, which the kernel discards with the
  namespace. So the orchestrator owns every host-side path it must delete and
  never needs to chmod a directory owned by another UID.
* Defensive removal: deletion is fd-based (``openat``/``unlinkat`` with
  ``O_NOFOLLOW``), never follows a symlink, never crosses a device (mount)
  boundary and never leaves the run root, whose identity (device, inode) is
  pinned at creation. A path that is not owned by the orchestrator is not
  chmod'ed: it is handed to the delegated privileged cleanup helper
  (``core/cleanup_helper.py`` via ``sudo -n``), which applies the same rules.
* Verification: after removal the run root must be gone. Any residue, any
  refusal and any helper failure is reported; the run is UNKNOWN and a
  persistent blocker record is written. While any blocker exists, no further
  run starts (BLOCKED) until an operator inspects and clears it.
"""
from __future__ import annotations

import fcntl
import json
import os
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HELPER_PATH = str(Path(__file__).resolve().with_name("cleanup_helper.py"))
BLOCKER_PREFIX = "cleanup-blocked-"
INFLIGHT_PREFIX = "inflight-"
RUN_PREFIX = "aios-oracle-run-"


class CleanupBlocked(RuntimeError):
    """Earlier cleanup failed; further execution is blocked until cleared."""


def default_blocker_dir() -> str:
    return os.environ.get("AIOS_ORACLE_BLOCKER_DIR") or os.path.join(
        tempfile.gettempdir(), f"aios-oracle-blockers-{os.geteuid()}")


def _private_dir(path: str) -> None:
    try:
        if not os.path.lexists(path):  # mkdir reports EACCES before EEXIST in a read-only parent
            os.mkdir(path, 0o700)
    except FileExistsError:
        pass
    except OSError as exc:
        raise CleanupBlocked(f"blocker directory {path} cannot be created: {exc.strerror}") from exc
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise CleanupBlocked(f"blocker directory {path} is not a private directory of this runner")


def check_not_blocked(blocker_dir: str) -> None:
    """BLOCKED if a previous run failed cleanup, or crashed before verifying it.

    Every run holds an exclusive flock on its in-flight marker for its whole lifetime. A
    marker whose lock can be taken belongs to a run that died (crash during initialisation,
    execution or cleanup): its residue was never verified, so it becomes a blocker."""
    _private_dir(blocker_dir)
    for name in sorted(os.listdir(blocker_dir)):
        if not name.startswith(INFLIGHT_PREFIX):
            continue
        path = os.path.join(blocker_dir, name)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            continue
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(fd)
            continue  # a live concurrent run
        try:
            stale = os.path.join(blocker_dir, BLOCKER_PREFIX + name[len(INFLIGHT_PREFIX):])
            if os.path.exists(path):
                os.rename(path, stale)
        finally:
            os.close(fd)
    blockers = sorted(n for n in os.listdir(blocker_dir) if n.startswith(BLOCKER_PREFIX))
    if blockers:
        raise CleanupBlocked(f"previous run left unverified residue or crashed before verified cleanup; "
                             f"execution blocked until an operator clears: {blockers}")


def remove_tree(root: str, *, dev: int, ino: int, uid: int | None) -> dict:
    """fd-based removal confined to (dev, ino) root. ``uid``: only remove entries owned by it
    (None = any owner, used by the privileged helper). Returns report with ``foreign`` entries."""
    report = {"removed": 0, "foreign": [], "errors": [], "crossed_mount": []}
    try:
        rfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return report
    except OSError as exc:
        report["errors"].append(f"open run root: {exc}")
        return report
    st = os.fstat(rfd)
    if (st.st_dev, st.st_ino) != (dev, ino):
        os.close(rfd)
        report["errors"].append("run root identity changed (replaced or symlinked); refusing to delete")
        return report

    def _walk(dfd, rel):
        try:
            names = os.listdir(dfd)
        except OSError as exc:
            report["errors"].append(f"list {rel or '.'}: {exc}")
            return
        for name in names:
            path = f"{rel}/{name}" if rel else name
            try:
                est = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if uid is not None and est.st_uid != uid:
                report["foreign"].append(path)
                continue
            if stat.S_ISDIR(est.st_mode):
                if est.st_dev != dev:
                    report["crossed_mount"].append(path)
                    continue
                if uid is not None and not est.st_mode & stat.S_IRWXU == stat.S_IRWXU:
                    os.chmod(name, stat.S_IRWXU, dir_fd=dfd, follow_symlinks=False)
                try:
                    cfd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=dfd)
                except OSError as exc:
                    report["errors"].append(f"open {path}: {exc}")
                    continue
                try:
                    cst = os.fstat(cfd)
                    if (cst.st_dev, cst.st_ino) != (est.st_dev, est.st_ino):
                        report["errors"].append(f"{path} changed during cleanup")
                        continue
                    _walk(cfd, path)
                finally:
                    os.close(cfd)
                try:
                    os.rmdir(name, dir_fd=dfd)
                    report["removed"] += 1
                except OSError as exc:
                    report["errors"].append(f"rmdir {path}: {exc}")
            else:
                try:
                    os.unlink(name, dir_fd=dfd)  # a symlink is unlinked, never followed
                    report["removed"] += 1
                except OSError as exc:
                    report["errors"].append(f"unlink {path}: {exc}")
    try:
        if uid is not None and st.st_uid == uid and st.st_mode & stat.S_IRWXU != stat.S_IRWXU:
            os.chmod(rfd, stat.S_IRWXU)
        _walk(rfd, "")
    finally:
        os.close(rfd)
    return report


_ACTIVE: dict[str, "RunWorkspace"] = {}


def record_residue(path_inside_run: str, item: dict) -> bool:
    """F7-RT-06: attach residue found outside the run root (e.g. a leaked sandbox cgroup) to the
    workspace that owns ``path_inside_run``; its cleanup is then not clean and blocks further runs.
    Returns False if no live workspace owns the path (the caller's run is UNKNOWN anyway)."""
    real = os.path.realpath(path_inside_run) if path_inside_run else ""
    for root, ws in list(_ACTIVE.items()):
        if real == root or real.startswith(root + os.sep):
            ws.external_residue.append(item)
            return True
    return False


class RunWorkspace:
    """One run root per run. ``cleanup()`` is idempotent and verified."""

    def __init__(self, *, parent: str | None = None, blocker_dir: str | None = None, helper_cmd=None):
        self.blocker_dir = blocker_dir or default_blocker_dir()
        check_not_blocked(self.blocker_dir)
        self.path = tempfile.mkdtemp(prefix=RUN_PREFIX, dir=parent)
        os.chmod(self.path, 0o700)
        st = os.lstat(self.path)
        self.dev, self.ino, self.uid = st.st_dev, st.st_ino, os.geteuid()
        self.parent = os.path.dirname(self.path)
        self.helper_cmd = helper_cmd
        self.result = None
        self.external_residue: list[dict] = []
        _ACTIVE[os.path.realpath(self.path)] = self
        # In-flight marker, locked for this run's lifetime (see check_not_blocked).
        self.marker = os.path.join(self.blocker_dir, INFLIGHT_PREFIX + os.path.basename(self.path) + ".json")
        self._marker_fd = os.open(self.marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        fcntl.flock(self._marker_fd, fcntl.LOCK_EX)
        os.write(self._marker_fd, json.dumps({"path": self.path, "dev": self.dev, "ino": self.ino,
                                              "pid": os.getpid(), "time": time.time()}).encode())
        os.fsync(self._marker_fd)

    def _delegate(self, report) -> None:
        cmd = self.helper_cmd if self.helper_cmd is not None else (
            ([] if os.geteuid() == 0 else ["sudo", "-n"]) + [sys.executable, "-I", "-B", HELPER_PATH])
        proc = subprocess.run([*cmd, self.path, str(self.dev), str(self.ino)], capture_output=True, text=True,
                              check=False, timeout=120)
        report["delegated"] = {"returncode": proc.returncode, "output": proc.stdout[-2000:] + proc.stderr[-2000:]}

    def cleanup(self) -> dict:
        if self.result is not None and self.result["clean"]:
            return self.result
        report = remove_tree(self.path, dev=self.dev, ino=self.ino, uid=self.uid)
        replaced = any("identity changed" in e for e in report["errors"])
        if not replaced and (report["foreign"] or report["errors"]) and os.path.lexists(self.path):
            self._delegate(report)
        if os.path.lexists(self.path) and not replaced:
            try:
                os.rmdir(self.path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                report["errors"].append(f"rmdir run root: {exc}")
        report["residual"] = os.path.lexists(self.path)
        report["external_residue"] = list(self.external_residue)
        report["clean"] = (not report["residual"] and not report["crossed_mount"] and not replaced
                           and not self.external_residue)
        report["path"] = self.path
        if not report["residual"]:
            _ACTIVE.pop(os.path.realpath(self.path), None)
        if not report["clean"]:
            self._block(report)
        elif self._marker_fd is not None:
            os.unlink(self.marker)
            os.close(self._marker_fd)
            self._marker_fd = None
        self.result = report
        return report

    def _block(self, report) -> None:
        _private_dir(self.blocker_dir)
        name = os.path.join(self.blocker_dir, BLOCKER_PREFIX + os.path.basename(self.path) + ".json")
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"time": time.time(), "report": report}, fh, sort_keys=True, default=str)
            fh.flush()
            os.fsync(fh.fileno())
        if self._marker_fd is not None:  # superseded by the blocker record
            os.unlink(self.marker)
            os.close(self._marker_fd)
            self._marker_fd = None


__all__ = ["record_residue", "INFLIGHT_PREFIX", "BLOCKER_PREFIX", "CleanupBlocked", "HELPER_PATH", "RunWorkspace", "check_not_blocked",
           "default_blocker_dir", "remove_tree"]
