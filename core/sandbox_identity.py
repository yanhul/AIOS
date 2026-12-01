"""Enforced process identity separation (F7-AUDIT-01 / F7-AUDIT-05).

Three distinct, dedicated, non-root identities:

* worker UID: executes candidate code inside the worker sandbox;
* oracle UID: parses worker output and evaluates contracts inside its own
  sandbox (no host filesystem, no network); holds no key and no secret;
* signer UID: holds the Ed25519 key and its create-once ledger.

Every configuration is validated BEFORE any process is launched and before any
candidate code runs; every launched oracle/signer process is checked from the
outside (``/proc/<pid>/status``) after startup. An invalid configuration is a
``IdentityRefusal``: the run is BLOCKED, never downgraded.
"""
from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

DEFAULT_WORKER_UID = 65534
DEFAULT_ORACLE_UID = 61001
DEFAULT_SIGNER_UID = 61002
_MAX_ID = 2 ** 31 - 2


class IdentityRefusal(RuntimeError):
    """A mandatory identity prerequisite is not met: BLOCKED, nothing is executed."""


@dataclass(frozen=True)
class Identities:
    oracle_uid: int
    signer_uid: int
    worker_uid: int

    def as_dict(self) -> dict:
        return {"oracle_uid": self.oracle_uid, "signer_uid": self.signer_uid, "worker_uid": self.worker_uid}


def _valid_id(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= _MAX_ID


SANDBOX_CGROUP_MARK = "/aios-sandbox-"


def _in_aios_sandbox(pid: str) -> bool:
    """True if the process lives in an AIOS run cgroup (only root can place it there)."""
    try:
        with open(f"/proc/{pid}/cgroup") as fh:
            return any(SANDBOX_CGROUP_MARK in line for line in fh)
    except OSError:
        return False


PF_EXITING = 0x00000004


def _dead(pid: str) -> bool:
    """Zombie/dead or exiting task: it can no longer execute code, and the kernel has already
    detached it from its cgroups (so it would otherwise look like a process outside AIOS runs)."""
    try:
        with open(f"/proc/{pid}/stat") as fh:
            rest = fh.read().rsplit(")", 1)[1].split()
        return rest[0] in ("Z", "X", "x") or bool(int(rest[6]) & PF_EXITING)
    except (OSError, IndexError, ValueError):
        return False


def _process_ids() -> dict[int, set[int]]:
    """pid -> every uid AND gid (real, effective, saved, filesystem) of each visible process
    OUTSIDE AIOS run cgroups.

    Processes of concurrent AIOS runs are excluded; anything else holding an oracle/signer/worker
    id in ANY credential slot means the identity is not dedicated (F7-RT-05: a process with real
    uid X but effective/saved uid == signer UID can read the signer key and signal its processes;
    a process whose gid equals an identity's gid shares its group)."""
    out = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit() or _in_aios_sandbox(entry) or _dead(entry):
            continue
        ids: set[int] = set()
        try:
            with open(f"/proc/{entry}/status") as fh:
                for line in fh:
                    if line.startswith(("Uid:", "Gid:")):
                        ids.update(int(x) for x in line.split()[1:5])
        except (OSError, ValueError):
            continue
        if ids:
            out[int(entry)] = ids
    return out


def validate_identities(ids: Identities, *, orchestrator_uid: int | None = None,
                        require_dedicated: bool = True) -> Identities:
    """Reject equal, root, malformed, orchestrator-shared or in-use identities."""
    if not isinstance(ids, Identities):
        raise IdentityRefusal("identities must be an Identities value")
    for name, value in ids.as_dict().items():
        if not _valid_id(value):
            raise IdentityRefusal(f"{name} must be a non-root id in 1..{_MAX_ID} (got {value!r})")
    if len({ids.oracle_uid, ids.signer_uid, ids.worker_uid}) != 3:
        raise IdentityRefusal("oracle, signer and worker UIDs must be pairwise distinct")
    orch = os.geteuid() if orchestrator_uid is None else orchestrator_uid
    if orch in ids.as_dict().values():
        raise IdentityRefusal("orchestrator UID must differ from oracle, signer and worker UIDs")
    if require_dedicated:
        # Each identity runs with gid == uid (worker_sandbox.build_config), so one set covers both.
        busy = set().union(set(), *_process_ids().values()) & set(ids.as_dict().values())
        if busy:
            raise IdentityRefusal(f"identities already in use by running processes: {sorted(busy)}")
    return ids


def _ancestors(path: str) -> list[str]:
    p = Path(os.path.abspath(path))
    return [str(x) for x in [p, *p.parents]]


def check_not_writable_by(paths: Iterable[str], uids: Iterable[int], *, what: str) -> None:
    """Every path and ancestor: not a symlink-to-elsewhere owned by, nor writable by, ``uids``.

    The checked identities run with no supplementary groups and gid == uid."""
    bad = set(uids)
    for path in paths:
        for anc in _ancestors(path):
            try:
                st = os.lstat(anc)
            except OSError as exc:
                raise IdentityRefusal(f"{what}: cannot inspect {anc}: {exc.strerror}") from exc
            sticky = bool(st.st_mode & stat.S_ISVTX)
            if st.st_uid in bad:
                raise IdentityRefusal(f"{what}: {anc} is owned by a separated identity")
            if (st.st_mode & 0o002) and not (sticky and anc != path):
                raise IdentityRefusal(f"{what}: {anc} is world-writable")
            if (st.st_mode & 0o020) and st.st_gid in bad and not (sticky and anc != path):
                raise IdentityRefusal(f"{what}: {anc} is group-writable by a separated identity")


def check_signer_material(key_path: str, state_dir: str, signer_uid: int) -> None:
    """In the signer process (as signer_uid): key and ledger are private, regular, unaliased.

    Uses lstat + O_NOFOLLOW open + fstat identity comparison, so a symlink or a
    swap between check and use is refused."""
    if os.geteuid() != signer_uid:
        raise IdentityRefusal(f"signer runs as {os.geteuid()}, expected {signer_uid}")
    for path, is_dir in ((state_dir, True), (key_path, False)):
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise IdentityRefusal(f"signer {'ledger' if is_dir else 'key'} unavailable: {exc.strerror}") from exc
        kind = stat.S_ISDIR if is_dir else stat.S_ISREG
        if stat.S_ISLNK(st.st_mode) or not kind(st.st_mode):
            raise IdentityRefusal(f"signer {'ledger' if is_dir else 'key'} is not a {'directory' if is_dir else 'regular file'}")
        if st.st_uid != signer_uid:
            raise IdentityRefusal(f"signer {'ledger' if is_dir else 'key'} is not owned by the signer UID")
        if st.st_mode & 0o077:
            raise IdentityRefusal(f"signer {'ledger' if is_dir else 'key'} is group/other accessible")
        if not is_dir and st.st_nlink != 1:
            raise IdentityRefusal("signer key has additional hard links")
        flags = os.O_RDONLY | os.O_NOFOLLOW | (os.O_DIRECTORY if is_dir else 0)
        fd = os.open(path, flags)
        try:
            fst = os.fstat(fd)
        finally:
            os.close(fd)
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise IdentityRefusal("signer material changed between check and use")


def read_proc_identity(pid: int) -> dict:
    fields = {}
    with open(f"/proc/{pid}/status") as fh:
        for line in fh:
            key, _, value = line.partition(":")
            fields[key] = value.split()
    return fields


def verify_running_identity(pid: int, uid: int, *, parent_pid: int | None = None) -> None:
    """Outside check of a launched process: all uids/gids == uid, no groups, no caps, no_new_privs."""
    try:
        st = read_proc_identity(pid)
    except OSError as exc:
        raise IdentityRefusal(f"launched process {pid} cannot be inspected: {exc}") from exc
    if parent_pid is not None and pid != parent_pid and st.get("PPid") != [str(parent_pid)]:
        raise IdentityRefusal("reported process is not the one this orchestrator launched")
    if st.get("Uid") != [str(uid)] * 4 or st.get("Gid") != [str(uid)] * 4:
        raise IdentityRefusal(f"launched process runs as uid {st.get('Uid')} gid {st.get('Gid')}, expected {uid}")
    if st.get("Groups", []) != []:
        raise IdentityRefusal("launched process has supplementary groups")
    if any(int(st.get(c, ["1"])[0], 16) for c in ("CapPrm", "CapEff", "CapAmb")):
        raise IdentityRefusal("launched process holds capabilities")
    if st.get("NoNewPrivs") != ["1"]:
        raise IdentityRefusal("launched process does not have no_new_privs")


__all__ = ["DEFAULT_ORACLE_UID", "DEFAULT_SIGNER_UID", "DEFAULT_WORKER_UID", "Identities", "IdentityRefusal",
           "check_not_writable_by", "check_signer_material", "validate_identities", "verify_running_identity",
           "read_proc_identity"]
