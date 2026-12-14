"""UID/GID lease allocator for sandbox units (design 5.3 step 1, 13.1 item 3).

Pool: a delegated, unprivileged range (e.g. the runner's /etc/subuid entry). Slot k leases two
host id pairs: init = start + 2k, candidate = start + 2k + 1. A lease is a create-exclusive file in
a runner-owned 0700 directory. It is released only after no host process uses either id; a lease
whose holder died is reclaimed only under the same condition.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass


class LeaseError(RuntimeError):
    pass


@dataclass(frozen=True)
class Lease:
    slot: int
    uid_init: int
    gid_init: int
    uid_cand: int
    gid_cand: int
    path: str


def ids_in_use(ids, proc="/proc") -> list[int]:
    """Host PIDs whose real/effective/saved/fs uid or gid is one of ``ids``."""
    want, hits = {str(i) for i in ids}, []
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(proc, name, "status"), encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith(("Uid:", "Gid:")) and want & set(line.split()[1:]):
                        hits.append(int(name))
                        break
        except OSError:
            continue
    return hits


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class IdPool:
    def __init__(self, lease_dir: str, uid_start: int, gid_start: int, count: int):
        st = os.lstat(lease_dir)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise LeaseError("lease directory must be runner-owned 0700")
        if uid_start <= 0 or gid_start <= 0 or count < 2:
            raise LeaseError("id pool must be a non-root delegated range")
        forbidden = {0, os.getuid(), os.geteuid()}
        forbidden_g = {0, os.getgid(), os.getegid()}
        if any(u in forbidden for u in range(uid_start, uid_start + count)) or \
                any(g in forbidden_g for g in range(gid_start, gid_start + count)):
            raise LeaseError("id pool overlaps root or the runner identity")
        self.dir, self.uid0, self.gid0, self.slots = lease_dir, uid_start, gid_start, count // 2

    @classmethod
    def from_subid(cls, lease_dir: str, user: str, subuid="/etc/subuid", subgid="/etc/subgid"):
        def rng(path):
            with open(path, encoding="utf-8") as fh:
                for line in fh:
                    p = line.strip().split(":")
                    if len(p) == 3 and p[0] == user:
                        return int(p[1]), int(p[2])
            raise LeaseError(f"no delegated range for {user} in {path}")
        (u, uc), (g, gc) = rng(subuid), rng(subgid)
        return cls(lease_dir, u, g, min(uc, gc, 2 * 4096))

    def _ids(self, k):
        return self.uid0 + 2 * k, self.gid0 + 2 * k, self.uid0 + 2 * k + 1, self.gid0 + 2 * k + 1

    def acquire(self, unit_id: str) -> Lease:
        for k in range(self.slots):
            path = os.path.join(self.dir, f"slot-{k:05d}")
            ui, gi, uc, gc = self._ids(k)
            for _attempt in range(2):
                try:
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    if self._reclaimable(path, (ui, gi, uc, gc)):
                        os.unlink(path)
                        continue
                    break
                with os.fdopen(fd, "w") as fh:
                    json.dump({"pid": os.getpid(), "unit": unit_id}, fh)
                    fh.flush()
                    os.fsync(fh.fileno())
                if ids_in_use((ui, gi, uc, gc)):  # someone outside the pool uses these ids: never hand out
                    os.unlink(path)
                    break
                return Lease(k, ui, gi, uc, gc, path)
        raise LeaseError("id pool exhausted")

    def _reclaimable(self, path, ids) -> bool:
        try:
            with open(path, encoding="utf-8") as fh:
                holder = int(json.load(fh)["pid"])
        except (OSError, ValueError, KeyError, TypeError):
            return False  # unreadable lease: keep it (fail closed)
        return not _alive(holder) and not ids_in_use(ids)

    def release(self, lease: Lease) -> None:
        busy = ids_in_use((lease.uid_init, lease.gid_init, lease.uid_cand, lease.gid_cand))
        if busy:
            raise LeaseError(f"lease {lease.slot} still in use by host pids {busy}; not released")
        os.unlink(lease.path)
