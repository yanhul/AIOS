"""Process-tree and resource containment for repository-controlled worker commands (PROC-TREE-01).

Threat: a repository test command (trusted argv, attacker-influenced repository content) runs as
the worker's UID. It may fork, ``setsid``, double-fork, fork-bomb, allocate memory across many
processes, spin on every CPU, write unbounded output or files, read files the UID can read, use
the network, ignore signals, or try to keep running after the worker returns.

Boundary (Linux only): every command runs as the init-owned subtree of fresh user + PID + mount +
IPC + network namespaces, inside a dedicated cgroup, in a private filesystem root (see
``core/_worker_containment_init.py``). Each property is kernel-enforced; anything that cannot be
established raises :class:`ContainmentUnavailable` *before* the command runs. There is no
unconfined or partially confined fallback.

==========================  =================================================================
property                    kernel mechanism (all REQUIRED)
==========================  =================================================================
whole-tree termination      PID namespace: when its PID 1 dies every member is killed
                            (``zap_pid_ns_processes``); the parent SIGKILLs the supervisor and
                            PR_SET_PDEATHSIG kills init. Natural exit: init SIGKILLs all members.
host processes              separate PID namespace + private /proc: not visible, not signalable
aggregate memory            cgroup ``memory.max`` (v2) / ``memory.limit_in_bytes`` (v1), swap
                            limited to 0 when swap exists; ``memory.oom.group=1`` mandatory on
                            v2 (whole cgroup killed as one unit); v1 kills tasks individually
process count               cgroup ``pids.max`` + RLIMIT_NPROC of the dedicated worker UID
aggregate CPU               cgroup ``cpu.max`` (v2) / CFS quota (v1); RLIMIT_CPU per process and
                            a wall-clock deadline in addition
worker identity             the command runs as a dedicated host UID/GID that owns no file
                            and has no supplementary group and no capability: a fresh random
                            id from a reserved block when the caller is host root, else an id
                            from the caller's /etc/subuid + /etc/subgid range (mapped by the
                            setuid helpers newuidmap/newgidmap). The kernel therefore grants it
                            only the "other" permission bits of every host inode, checked at
                            each open(): files created, replaced, linked or chmod-ed at any
                            time (before or after the mounts) are covered. No helper or range
                            -> ContainmentUnavailable.
filesystem                  private root: read-only binds of system/toolchain/PATH directories
                            and an /etc allowlist. The sandbox init pins each path in its own
                            mount namespace (O_PATH|O_NOFOLLOW per component; no symlink is
                            followed, a symlink is reproduced as a link), skips it unless the
                            worker could search every host ancestor ("other" x bit; an
                            ancestor naming the worker id by owner/group/ACL refuses), scans
                            it through that fd and bind-mounts that same object
                            (/proc/self/fd/N), so replacing or redirecting a path component
                            after pinning has no effect. Defence in depth: every entry not
                            world-readable when pinned is masked; any scan error refuses;
                            synthetic passwd/group/hosts; a denylist (shadow, ssh, private
                            keys, machine-id, cloud/SCM credentials) is never bound and
                            refuses any path that would contain it
aggregate disk              all writable places are size/inode-bounded tmpfs: /tmp (HOME,
                            TMPDIR), /dev/shm, and the worktree: a snapshot copy (fd-based, no
                            symlink following) in a bounded tmpfs owned by the worker identity,
                            discarded at the end (the host worktree is never written);
                            RLIMIT_FSIZE per file
network                     fresh network namespace with only loopback (default deny)
captured output             parent reads with hard byte caps; exceeding a cap ends the tree
cleanup verification        parent-side, independent of sandbox claims: pipes at EOF, supervisor
                            reaped, no host process in the sandbox PID namespace or descended
                            from init, no host process running as the worker UID, cgroup empty
                            and removed, root mountpoint removed
==========================  =================================================================

Cgroup source: ``AIOS_WORKER_CGROUP_V2_PARENT`` (an operator-delegated cgroup v2 directory with
memory, pids and cpu in ``cgroup.subtree_control``), else cgroup v1 controllers under the
process's own cgroups when writable (host root). The module never changes host cgroup policy.
"""
from __future__ import annotations

import hashlib
import errno
import json
import os
import secrets
import stat as st_mod
import struct
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Mapping, Sequence

from core.process_env import child_process_environment

_INIT_SCRIPT = Path(__file__).with_name("_worker_containment_init.py")
CLEANUP_GRACE_SECONDS = 10.0
# All three are mandatory; nothing (argument, environment, configuration) can waive one.
REQUIRED_CGROUP_CONTROLLERS = ("memory", "pids", "cpu")
CPU_PERIOD_US = 100_000
# Host directories exposed read-only. /etc is NOT bound as a whole: only the files below, and
# the sandbox gets its own synthetic passwd/group/hosts/nsswitch.conf.
_SYSTEM_READONLY = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")
ETC_ALLOWLIST = ("/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/localtime",
                 "/etc/alternatives", "/etc/ssl/certs", "/etc/ca-certificates", "/etc/locale.alias")
# Never exposed, whichever list would bring them in (exact path or anything below it). A
# candidate that would *contain* one of these refuses the run instead of hiding it silently.
_DENY_ABSOLUTE = ("/etc/shadow", "/etc/gshadow", "/etc/ssh", "/etc/ssl/private", "/etc/sudoers",
                  "/etc/sudoers.d", "/etc/machine-id", "/etc/krb5.keytab", "/etc/security",
                  "/etc/pki/tls/private", "/var/lib/dbus/machine-id", "/root/.ssh", "/root/.gnupg")
_DENY_IN_HOME = (".ssh", ".gnupg", ".aws", ".azure", ".config/gcloud", ".config/gh", ".docker",
                 ".kube", ".netrc", ".git-credentials", ".pypirc", ".npmrc", ".aios")
_UNSAFE_PATH_CHARS = (",", ":", "\\", "\n", "\x00")
# Worker identity. Inside the user namespace the setup side (supervisor, init) is ns uid/gid 0,
# mapped to the caller; the command is ns uid/gid WORKER_NS_ID, mapped to a host id that owns
# nothing. Host root draws a fresh id per run from this block (refused if passwd/group name it).
WORKER_NS_ID = 1000
ROOT_WORKER_ID_BASE = 0x7A00_0000
ROOT_WORKER_ID_SPAN = 0x00F0_0000
_IDMAP_HELPER_DIRS = ("/usr/bin", "/bin", "/usr/sbin", "/sbin")
_SUBID_MIN_COUNT = 64
SYNC_TIMEOUT_SECONDS = 15.0


class ContainmentUnavailable(RuntimeError):
    """The sandbox could not be established with every mandatory limit; the command did not run."""


class ContainmentError(RuntimeError):
    """The command ran but its termination/cleanup could not be verified (fail closed)."""

    def __init__(self, message: str, report: Mapping[str, object] | None = None):
        super().__init__(message)
        self.report = dict(report or {})


@dataclass(frozen=True)
class ContainmentLimits:
    wall_seconds: float = 900.0
    memory_bytes: int = 4 << 30             # aggregate, cgroup
    cpu_quota_cores: float = 2.0            # aggregate, cgroup
    max_processes: int = 256                # aggregate, cgroup pids.max
    cpu_seconds: int | None = None          # per process; default ceil(wall_seconds)
    address_space_bytes: int = 8 << 30      # per process (RLIMIT_AS)
    file_size_bytes: int = 1 << 30          # per file (RLIMIT_FSIZE)
    open_files: int = 4096
    scratch_bytes: int = 1 << 30            # /tmp tmpfs (HOME, TMPDIR)
    scratch_inodes: int = 65536
    workspace_write_bytes: int = 1 << 30    # worktree overlay upper tmpfs
    workspace_write_inodes: int = 65536
    shm_bytes: int = 64 << 20
    rootfs_bytes: int = 16 << 20
    max_stdout_bytes: int = 16 << 20
    max_stderr_bytes: int = 16 << 20

    def validate(self) -> None:
        for name, value in asdict(self).items():
            if value is None:
                continue
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"containment limit {name} must be a positive number")
        page = os.sysconf("SC_PAGE_SIZE") if hasattr(os, "sysconf") else 4096
        if self.memory_bytes % page:
            raise ValueError(f"memory_bytes must be a multiple of the page size ({page}) for exact readback")
        if cpu_quota_us(self) < 1000:
            raise ValueError("cpu_quota_cores is below the 1 ms CFS minimum")


def cpu_quota_us(limits: "ContainmentLimits") -> int:
    return int(round(limits.cpu_quota_cores * CPU_PERIOD_US))


@dataclass
class ContainedResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    cancelled: bool = False
    output_limit: str | None = None
    report: dict = field(default_factory=dict)
    oom_killed: bool = False

    @property
    def terminated_early(self) -> bool:
        return self.timed_out or self.cancelled or self.output_limit is not None or self.oom_killed


# --------------------------------------------------------------------------- cgroups

def _swap_total() -> int:
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("SwapTotal:"):
                return int(line.split()[1]) * 1024
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _fs_type(path: str) -> str | None:
    """Filesystem type of the mount containing ``path`` (longest mount-point prefix)."""
    path = os.path.realpath(path)
    best, kind = "", None
    try:
        with open("/proc/self/mountinfo") as fh:
            for line in fh:
                left, _, right = line.partition(" - ")
                mp = left.split()[4].encode().decode("unicode_escape")
                if (path == mp or path.startswith(mp.rstrip("/") + "/")) and len(mp) >= len(best):
                    best, kind = mp, right.split()[0]
    except OSError:
        return None
    return kind


class _Cgroup:
    """Mandatory memory/pids/cpu cgroup for one run (v2 delegated parent, or v1 as host root).

    OOM semantics: on v2 ``memory.oom.group=1`` is mandatory, so the kernel kills the whole
    worker cgroup as one unit when the aggregate limit is hit (reported as
    ``memory_limit_oom_kill``). cgroup v1 has no group OOM: the kernel kills individual tasks
    inside the cgroup, the aggregate limit still holds, and the tree ends through the normal
    path (command exit -> init kills the rest, or the wall-clock deadline).
    """

    def __init__(self) -> None:
        self.dirs: dict[str, Path] = {}
        self.version: str | None = None

    @staticmethod
    def _self_paths() -> dict[str, str]:
        out: dict[str, str] = {}
        try:
            for line in Path("/proc/self/cgroup").read_text().splitlines():
                _, controllers, path = line.split(":", 2)
                for c in (controllers.split(",") if controllers else [""]):
                    out[c] = path
        except OSError:
            pass
        return out

    @staticmethod
    def _read(d: Path, knob: str) -> str:
        return (d / knob).read_text().strip()

    @staticmethod
    def expected(limits: ContainmentLimits, version: str) -> dict[str, str]:
        quota = str(cpu_quota_us(limits))
        common = {"pids.max": str(limits.max_processes + 2)}  # + supervisor and init
        if version == "v2":
            return {**common, "memory.max": str(limits.memory_bytes), "memory.oom.group": "1",
                    "cpu.max": f"{quota} {CPU_PERIOD_US}"}
        return {**common, "memory.limit_in_bytes": str(limits.memory_bytes),
                "cpu.cfs_period_us": str(CPU_PERIOD_US), "cpu.cfs_quota_us": quota}

    def _knob_dir(self, knob: str) -> Path:
        if self.version == "v2":
            return self.dirs["unified"]
        return self.dirs[knob.split(".", 1)[0] if not knob.startswith("cpu.") else "cpu"]

    def create(self, tag: str, limits: ContainmentLimits) -> None:
        swap = _swap_total()
        delegated = os.environ.get("AIOS_WORKER_CGROUP_V2_PARENT")
        if delegated:
            base = Path(delegated)
            try:
                enabled = (base / "cgroup.subtree_control").read_text().split()
            except OSError as exc:
                raise ContainmentUnavailable(f"delegated cgroup v2 parent unusable: {exc}") from exc
            missing = [c for c in REQUIRED_CGROUP_CONTROLLERS if c not in enabled]
            if missing:
                raise ContainmentUnavailable(f"delegated cgroup {base} lacks mandatory controllers {missing}")
            if _fs_type(str(base)) != "cgroup2":
                raise ContainmentUnavailable(f"delegated cgroup parent {base} is not on a cgroup v2 filesystem")
            d = base / tag
            d.mkdir(mode=0o700)
            self.dirs["unified"] = d
            self.version = "v2"
            for knob in ("memory.oom.group", "cpu.max", "pids.max", "memory.max"):
                if not (d / knob).exists():
                    raise ContainmentUnavailable(f"mandatory cgroup v2 knob {knob} is missing")
            if (d / "memory.swap.max").exists():
                (d / "memory.swap.max").write_text("0")
            elif swap:
                raise ContainmentUnavailable("swap is enabled but memory.swap.max is unavailable")
        else:
            paths = self._self_paths()
            self.version = "v1"
            for controller in REQUIRED_CGROUP_CONTROLLERS + ("cpuacct",):
                root = Path("/sys/fs/cgroup") / controller
                if controller not in paths or not (root / "cgroup.procs").exists():
                    if controller == "cpuacct":
                        continue
                    raise ContainmentUnavailable(
                        f"mandatory cgroup controller {controller!r} unavailable (no delegated cgroup v2 "
                        "parent in AIOS_WORKER_CGROUP_V2_PARENT and no writable cgroup v1 hierarchy)")
                d = root / paths[controller].lstrip("/") / tag
                try:
                    d.mkdir(mode=0o700)
                except OSError as exc:
                    if controller == "cpuacct":
                        continue
                    raise ContainmentUnavailable(f"cannot create {controller} cgroup: {exc}") from exc
                self.dirs[controller] = d
            mem = self.dirs["memory"]
            if not (mem / "memory.memsw.limit_in_bytes").exists() and swap:
                raise ContainmentUnavailable("swap is enabled but memory.memsw.limit_in_bytes is unavailable")
        try:
            for knob, value in self.expected(limits, self.version).items():
                (self._knob_dir(knob) / knob).write_text(value)
            if self.version == "v1" and (self.dirs["memory"] / "memory.memsw.limit_in_bytes").exists():
                (self.dirs["memory"] / "memory.memsw.limit_in_bytes").write_text(str(limits.memory_bytes))
        except OSError as exc:
            raise ContainmentUnavailable(f"cannot set mandatory cgroup limits: {exc}") from exc

    def verify_limits(self, limits: ContainmentLimits) -> dict:
        """Read back every mandatory limit; anything but the exact requested value refuses."""
        want = self.expected(limits, self.version)
        got = {knob: self._read(self._knob_dir(knob), knob) for knob in want}
        if self.version == "v1" and (self.dirs["memory"] / "memory.memsw.limit_in_bytes").exists():
            want["memory.memsw.limit_in_bytes"] = str(limits.memory_bytes)
            got["memory.memsw.limit_in_bytes"] = self._read(self.dirs["memory"], "memory.memsw.limit_in_bytes")
        if self.version == "v2" and (self.dirs["unified"] / "memory.swap.max").exists():
            want["memory.swap.max"] = "0"
            got["memory.swap.max"] = self._read(self.dirs["unified"], "memory.swap.max")
        mismatched = {k: {"want": want[k], "got": got[k]} for k in want if got[k] != want[k]}
        if mismatched:
            raise ContainmentUnavailable(f"cgroup limits did not take effect exactly: {mismatched}")
        return got

    def attach(self, pid: int) -> None:
        for d in self.dirs.values():
            (d / "cgroup.procs").write_text(str(pid))
        for d in self.dirs.values():
            if str(pid) not in (d / "cgroup.procs").read_text().split():
                raise ContainmentUnavailable(f"supervisor not attached to {d}")

    def members(self) -> list[int]:
        found: set[int] = set()
        for d in self.dirs.values():
            try:
                found.update(int(x) for x in (d / "cgroup.procs").read_text().split())
            except OSError:
                pass
        return sorted(found)

    def stats(self) -> dict:
        out: dict[str, object] = {}

        def read(path: Path) -> str | None:
            try:
                return path.read_text().strip()
            except OSError:
                return None
        if self.version == "v2":
            d = self.dirs.get("unified")
            if d is not None:
                out["memory.peak"] = read(d / "memory.peak")
                out["memory.events"] = read(d / "memory.events")
                out["pids.peak"] = read(d / "pids.peak")
                out["pids.events"] = read(d / "pids.events")
                out["cpu.stat"] = read(d / "cpu.stat")
        else:
            if "memory" in self.dirs:
                out["memory.max_usage_in_bytes"] = read(self.dirs["memory"] / "memory.max_usage_in_bytes")
                out["memory.failcnt"] = read(self.dirs["memory"] / "memory.failcnt")
                oom = read(self.dirs["memory"] / "memory.oom_control") or ""
                out["memory.oom_kill"] = next((ln.split()[1] for ln in oom.splitlines()
                                               if ln.startswith("oom_kill ")), None)
            if "pids" in self.dirs:
                out["pids.events"] = read(self.dirs["pids"] / "pids.events")
            if "cpu" in self.dirs:
                out["cpu.stat"] = read(self.dirs["cpu"] / "cpu.stat")
            if "cpuacct" in self.dirs:
                out["cpuacct.usage_ns"] = read(self.dirs["cpuacct"] / "cpuacct.usage")
        return out

    def remove(self) -> list[str]:
        errors = []
        for name, d in self.dirs.items():
            err: Exception | None = None
            for _ in range(50):
                try:
                    d.rmdir()
                    err = None
                    break
                except FileNotFoundError:
                    err = None
                    break
                except OSError as exc:
                    err = exc
                    time.sleep(0.02)
            if err is not None:
                errors.append(f"{name}: {err}")
        return errors


# --------------------------------------------------------------------------- host-side scans

def _stat_fields(pid: int) -> list[str] | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    return raw[raw.rindex(")") + 2:].split()


def _proc_uids(pid: int) -> list[int] | None:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("Uid:"):
                return [int(x) for x in line.split()[1:]]
    except (OSError, ValueError):
        return None
    return None


def _host_scan(pidns: str | None, init_pid: int | None, worker_uid: int | None = None) -> dict:
    """Independent host-side check that no process of the sandbox remains."""
    as_worker: list[int] = []
    in_ns: list[int] = []
    descendants: list[int] = []
    parents: dict[int, int] = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        fields = _stat_fields(pid)
        if fields is None:
            continue
        parents[pid] = int(fields[1])
        if worker_uid is not None and worker_uid in (_proc_uids(pid) or ()):
            as_worker.append(pid)
        if pidns:
            try:
                if os.readlink(f"/proc/{pid}/ns/pid") == pidns:
                    in_ns.append(pid)
            except OSError:
                pass
    init_alive = init_pid is not None and _stat_fields(init_pid) is not None
    if init_alive:
        for pid in parents:
            p, hops = pid, 0
            while p > 1 and hops < 4096:
                p = parents.get(p, 0)
                hops += 1
                if p == init_pid:
                    descendants.append(pid)
                    break
    return {"pidns_members": sorted(in_ns), "init_alive": init_alive,
            "init_descendants": sorted(descendants), "worker_uid_processes": sorted(as_worker)}


MAX_MASKS = 4096


def _id_is_named(uid: int, gid: int) -> bool:
    import grp
    import pwd
    for lookup, value in ((pwd.getpwuid, uid), (grp.getgrgid, gid)):
        try:
            lookup(value)
            return True
        except KeyError:
            pass
    return False


def _subordinate_range(table: str, uid: int) -> tuple[int, int] | None:
    import pwd
    keys = {str(uid)}
    try:
        keys.add(pwd.getpwuid(uid).pw_name)
    except KeyError:
        pass
    try:
        lines = Path(table).read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        parts = line.strip().split(":")
        if len(parts) == 3 and parts[0] in keys and parts[1].isdigit() and parts[2].isdigit():
            start, count = int(parts[1]), int(parts[2])
            if count >= _SUBID_MIN_COUNT and start > 0:
                return start, count
    return None


def _idmap_helper(name: str) -> str | None:
    for d in _IDMAP_HELPER_DIRS:
        path = os.path.join(d, name)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _worker_identity() -> dict:
    """Choose the host UID/GID the command runs as: one that owns nothing (see module doc)."""
    rng = secrets.SystemRandom()
    if os.geteuid() == 0:
        for _ in range(32):
            k = ROOT_WORKER_ID_BASE + rng.randrange(ROOT_WORKER_ID_SPAN)
            if not _id_is_named(k, k):
                return {"mode": "host_root_dedicated_id", "setup_uid": 0, "setup_gid": 0,
                        "worker_uid": k, "worker_gid": k}
        raise ContainmentUnavailable("no unnamed id left in the reserved worker id block")
    uid, gid = os.getuid(), os.getgid()
    sub_u = _subordinate_range("/etc/subuid", uid)
    sub_g = _subordinate_range("/etc/subgid", uid)
    helpers = {n: _idmap_helper(n) for n in ("newuidmap", "newgidmap")}
    missing = [n for n, v in (("/etc/subuid range", sub_u), ("/etc/subgid range", sub_g),
                              *helpers.items()) if not v]
    if missing:
        raise ContainmentUnavailable(
            "no worker identity that owns nothing is available for an unprivileged caller "
            f"(missing: {', '.join(missing)}); the command did not run")

    def pick(r: tuple[int, int]) -> int:
        start, count = r  # upper half, away from ids rootless containers usually map first
        return start + count // 2 + rng.randrange(max(1, count - count // 2 - 2))

    for _ in range(32):
        k, g = pick(sub_u), pick(sub_g)
        if k != uid and g != gid and not _id_is_named(k, g):
            return {"mode": "subordinate_id", "setup_uid": uid, "setup_gid": gid,
                    "worker_uid": k, "worker_gid": g, "helpers": helpers}
    raise ContainmentUnavailable("no unnamed id found in the caller's subordinate ranges")


def _id_lines(ident: dict, kind: str) -> list[list[int]]:
    return [[0, ident[f"setup_{kind}"], 1], [WORKER_NS_ID, ident[f"worker_{kind}"], 1]]


def _read_id_map(path: str) -> list[list[int]]:
    return [[int(x) for x in ln.split()] for ln in Path(path).read_text().splitlines() if ln.strip()]


def _install_id_maps(pid: int, ident: dict) -> dict:
    """Write the supervisor's uid/gid maps from outside the namespace; read them back exactly."""
    for kind in ("gid", "uid"):
        lines = _id_lines(ident, kind)
        if ident["mode"] == "host_root_dedicated_id":
            with open(f"/proc/{pid}/{kind}_map", "w") as fh:
                fh.write("".join(f"{a} {b} {c}\n" for a, b, c in lines))
        else:
            helper = ident["helpers"][f"new{kind}map"]
            argv = [helper, str(pid)] + [str(x) for line in lines for x in line]
            res = subprocess.run(argv, capture_output=True, text=True, timeout=SYNC_TIMEOUT_SECONDS,
                                 env=child_process_environment({"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                                                               caller="core.worker_containment.idmap"))
            if res.returncode != 0:
                raise ContainmentUnavailable(f"{os.path.basename(helper)} failed: {res.stderr.strip()[:300]}")
    got = {k: _read_id_map(f"/proc/{pid}/{k}_map") for k in ("uid", "gid")}
    want = {k: _id_lines(ident, k) for k in ("uid", "gid")}
    if got != want:
        raise ContainmentUnavailable(f"id map readback mismatch: want {want} got {got}")
    setgroups = Path(f"/proc/{pid}/setgroups").read_text().strip()
    if setgroups != "allow":
        raise ContainmentUnavailable(f"setgroups is {setgroups!r}: supplementary groups could not be dropped")
    return {"mode": ident["mode"], "worker_uid": ident["worker_uid"], "worker_gid": ident["worker_gid"],
            "worker_ns_id": WORKER_NS_ID, "uid_map": got["uid"], "gid_map": got["gid"],
            "setgroups": setgroups}


def _await_byte(fd: int, timeout: float) -> bytes:
    sel = selectors.DefaultSelector()
    try:
        sel.register(fd, selectors.EVENT_READ)
        if not sel.select(timeout=timeout):
            return b""
        return os.read(fd, 1)
    finally:
        sel.close()


def _denied_paths() -> list[str]:
    homes = {os.path.expanduser("~"), "/root"}
    try:
        import pwd
        homes.add(pwd.getpwuid(os.getuid()).pw_dir)
    except (ImportError, KeyError):
        pass
    denied = list(_DENY_ABSOLUTE) + [os.path.join(h, x) for h in homes if h for x in _DENY_IN_HOME]
    out: list[str] = []
    for d in denied:
        for form in (os.path.normpath(d), os.path.realpath(d)):
            if form not in out:
                out.append(form)
    return out


def _within(path: str, base: str) -> bool:
    return path == base or path.startswith(base.rstrip("/") + "/")


def _readonly_paths(command: Sequence[str], env: Mapping[str, str], extra: Sequence[str],
                    skipped: list[str] | None = None) -> list[str]:
    candidates: list[str] = list(_SYSTEM_READONLY) + list(ETC_ALLOWLIST)
    for p in {sys.prefix, sys.exec_prefix, sys.base_prefix, sys.base_exec_prefix,
              os.path.dirname(os.path.realpath(sys.executable))}:
        candidates.append(p)
    for p in env.get("PATH", "").split(os.pathsep):
        if p:
            candidates.append(p)
    exe = command[0]
    resolved = exe if os.sep in exe else shutil.which(exe, path=env.get("PATH"))
    if resolved:
        candidates.append(os.path.dirname(os.path.realpath(resolved)))
    candidates.extend(extra)
    forms: list[str] = []
    for p in candidates:
        if not os.path.isabs(p):
            continue
        p = os.path.normpath(p)
        for form in (p, os.path.realpath(p)):
            if form != "/" and form not in forms and not any(c in form for c in _UNSAFE_PATH_CHARS[3:]):
                forms.append(form)
    # Secrets policy: a candidate at/below a denied path is skipped; a candidate that would
    # contain an existing denied path refuses the run (binding it would expose the secret).
    denied = _denied_paths()
    allowed: list[str] = []
    for form in forms:
        if any(_within(form, d) for d in denied):
            if skipped is not None:
                skipped.append(form)
            continue
        exposed = [d for d in denied if _within(d, form) and os.path.lexists(d)]
        if exposed:
            raise ContainmentUnavailable(f"read-only path {form} would expose protected paths {exposed}")
        allowed.append(form)
    forms = allowed
    # Parents first; drop paths already inside a bound (non-symlink) ancestor: the ancestor's
    # recursive bind contains them, and binding them again would leave a shadowed mount entry.
    out: list[str] = []
    for form in sorted(forms, key=lambda x: (x.count("/"), x)):
        if not any(form.startswith(kept + "/") and not os.path.islink(kept) for kept in out):
            out.append(form)
    return out


_ACL_USER_OBJ, _ACL_USER, _ACL_GROUP_OBJ, _ACL_GROUP, _ACL_MASK, _ACL_OTHER = 1, 2, 4, 8, 16, 32
MAX_CHECKED_DIRS = 200_000


class _Mutability:
    """R8-1: who could change a read-only tree while the worker runs.

    A bound tree is a live view, so whoever can create, remove or rename entries in a directory
    the worker can see into can, during the run, put a socket there or remove a mask (the
    kernel drops a mount whose dentry is unlinked). This check runs in the host namespace, where
    owners and ACL ids are real host ids (inside the sandbox an unmapped id collapses to the
    overflow id). Trusted writers: host root and the calling UID, who start the worker anyway.
    Every directory the worker can list+search (o+rx) in every reachable read-only tree must be:
    owned by a trusted UID (an owner can always chmod); not writable by "other"; group-writable
    (mode or ACL group-obj, under the ACL mask) only for a group whose members are all trusted;
    and carry no named ACL entry granting write to an untrusted user or group. Anything that
    cannot be established refuses. The init only descends into directories listed here (by
    dev/inode), so the object it binds is the object checked here."""

    def __init__(self) -> None:
        import pwd
        self.trusted_uids = {0, os.geteuid()}
        self.trusted_names = set()
        for uid in self.trusted_uids:
            try:
                self.trusted_names.add(pwd.getpwuid(uid).pw_name)
            except KeyError:
                pass
        self._gids: dict[int, bool] = {}
        self._primary: dict[int, set[str]] | None = None
        self.checked: list[list[int]] = []

    def gid_trusted(self, gid: int) -> bool:
        if gid not in self._gids:
            import grp
            import pwd
            try:
                members = set(grp.getgrgid(gid).gr_mem)
            except KeyError:
                self._gids[gid] = False  # membership unknown: not trusted
                return False
            if self._primary is None:
                self._primary = {}
                for entry in pwd.getpwall():
                    self._primary.setdefault(entry.pw_gid, set()).add(entry.pw_name)
            members |= self._primary.get(gid, set())
            self._gids[gid] = members <= self.trusted_names
        return self._gids[gid]

    def check_dir(self, fd: int, st: os.stat_result, path: str) -> None:
        def refuse(why: str) -> None:
            raise ContainmentUnavailable(f"read-only directory {path} {why}; another principal could "
                                         "change it while the worker runs")
        if st.st_uid not in self.trusted_uids:
            refuse(f"is owned by uid {st.st_uid}")
        if st.st_mode & 0o002:
            refuse("is writable by others")
        try:
            raw = os.getxattr(f"/proc/self/fd/{fd}", "system.posix_acl_access")
        except OSError as exc:
            if exc.errno not in (errno.ENODATA, errno.EOPNOTSUPP, errno.ENOTSUP):
                raise ContainmentUnavailable(f"cannot read the ACL of {path}: {exc}") from exc
            raw = b""
        if not raw:
            if st.st_mode & 0o020 and not self.gid_trusted(st.st_gid):
                refuse(f"is group-writable for gid {st.st_gid}, whose members are not all trusted")
            return
        if len(raw) < 4 or (len(raw) - 4) % 8:
            raise ContainmentUnavailable(f"malformed ACL on {path}")
        entries = [struct.unpack_from("<HHI", raw, off) for off in range(4, len(raw), 8)]
        mask = next((perm for tag, perm, _ in entries if tag == _ACL_MASK), 7)
        for tag, perm, ident in entries:
            if tag == _ACL_OTHER and perm & 2:
                refuse("is writable by others (ACL)")
            if not perm & mask & 2:
                continue
            if tag == _ACL_USER and ident not in self.trusted_uids:
                refuse(f"grants write to uid {ident} by ACL")
            if tag == _ACL_GROUP and not self.gid_trusted(ident):
                refuse(f"grants write to gid {ident} by ACL")
            if tag == _ACL_GROUP_OBJ and not self.gid_trusted(st.st_gid):
                refuse(f"is group-writable (ACL) for gid {st.st_gid}, whose members are not all trusted")

    def scan(self, readonly: Sequence[str]) -> list[list[int]]:
        o_pin = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
        for path in readonly:
            comps = [c for c in path.split("/") if c]
            fd = os.open("/", o_pin | os.O_DIRECTORY)
            try:
                st = os.fstat(fd)
                reachable = True
                for comp in comps:  # same walk as the init: no symlink, ancestors o+x
                    if not st_mod.S_ISDIR(st.st_mode) or not st.st_mode & 0o001:
                        reachable = False
                        break
                    try:
                        nfd = os.open(comp, o_pin, dir_fd=fd)
                    except (FileNotFoundError, NotADirectoryError):
                        reachable = False
                        break
                    os.close(fd)
                    fd, st = nfd, os.fstat(nfd)
                    if st_mod.S_ISLNK(st.st_mode):
                        reachable = False
                        break
                if reachable and st_mod.S_ISDIR(st.st_mode) and (st.st_mode & 0o005) == 0o005:
                    self._walk(fd, st, "/" + "/".join(comps), 0)
            except OSError as exc:
                raise ContainmentUnavailable(f"mutability check failed at {path}: {exc}") from exc
            finally:
                os.close(fd)
        return self.checked

    def _walk(self, fd: int, st: os.stat_result, path: str, depth: int) -> None:
        if depth > 256:
            raise ContainmentUnavailable(f"read-only tree nested too deeply at {path}")
        self.check_dir(fd, st, path)
        self.checked.append([st.st_dev, st.st_ino])
        if len(self.checked) > MAX_CHECKED_DIRS:
            raise ContainmentUnavailable(f"more than {MAX_CHECKED_DIRS} directories under the read-only paths")
        dfd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        try:
            if (os.fstat(dfd).st_dev, os.fstat(dfd).st_ino) != (st.st_dev, st.st_ino):
                raise ContainmentUnavailable(f"read-only directory changed while checking: {path}")
            with os.scandir(dfd) as it:
                names = [e.name for e in it]
            for name in names:
                est = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                if st_mod.S_ISDIR(est.st_mode) and (est.st_mode & 0o005) == 0o005:
                    cfd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=dfd)
                    try:
                        cst = os.fstat(cfd)
                        if (cst.st_dev, cst.st_ino) != (est.st_dev, est.st_ino):
                            raise ContainmentUnavailable(f"read-only directory changed while checking: {path}/{name}")
                        self._walk(cfd, cst, f"{path}/{name}", depth + 1)
                    finally:
                        os.close(cfd)
        finally:
            os.close(dfd)


def probe() -> dict:
    """Report whether the containment can be established here (runs a trivial command)."""
    try:
        res = run_contained([sys.executable, "-I", "-c", "print('ok')"], cwd=tempfile.gettempdir(),
                            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                            limits=ContainmentLimits(wall_seconds=20))
    except ContainmentUnavailable as exc:
        return {"available": False, "reason": str(exc)}
    return {"available": res.returncode == 0, "report": res.report}


# --------------------------------------------------------------------------- main entry

def run_contained(
    command: Sequence[str],
    *,
    cwd: str | os.PathLike[str],
    env: Mapping[str, str],
    limits: ContainmentLimits = ContainmentLimits(),
    cancel_event: threading.Event | None = None,
    scratch_prefix: str = "aios-worker-test-home-",
    allow_network: bool = False,
    extra_readonly_paths: Sequence[str] = (),
) -> ContainedResult:
    """Run ``command`` inside the sandbox and return only after verified cleanup.

    ``env`` must already be policy-scrubbed; HOME/TMPDIR/TMP/TEMP are replaced by a directory in
    the bounded /tmp of the sandbox. ``cwd`` is copied into a bounded tmpfs owned by the worker
    identity; writes go there and are discarded.
    """
    if not sys.platform.startswith("linux"):
        raise ContainmentUnavailable(f"worker containment requires Linux namespaces (platform {sys.platform})")
    if not hasattr(os, "unshare"):
        raise ContainmentUnavailable("os.unshare is unavailable (Python >= 3.12 required)")
    limits.validate()
    command = [str(c) for c in command]
    if not command:
        raise ValueError("empty command")
    workdir = os.path.realpath(os.fspath(cwd))
    if not os.path.isdir(workdir) or workdir == "/" or any(c in workdir for c in _UNSAFE_PATH_CHARS):
        raise ContainmentUnavailable(f"worktree path cannot be overlaid safely: {workdir!r}")
    cpu = limits.cpu_seconds or max(1, int(limits.wall_seconds + 0.999))
    # Filesystem policy first: it needs no kernel state and refuses before anything is created.
    skipped: list[str] = []
    readonly = _readonly_paths(command, env, extra_readonly_paths, skipped)
    ident = _worker_identity()  # no owner-free identity: refuse before scanning anything
    checked_dirs = _Mutability().scan(readonly)
    tag = f"aios-worker-{os.getpid()}-{os.urandom(6).hex()}"
    cgroup = _Cgroup()
    try:
        cgroup.create(tag, limits)
        readback = cgroup.verify_limits(limits)
    except ContainmentUnavailable:
        cgroup.remove()
        raise
    except OSError as exc:
        cgroup.remove()
        raise ContainmentUnavailable(f"cgroup setup failed: {exc}") from exc
    root = tempfile.mkdtemp(prefix=scratch_prefix)
    home = root if root.startswith("/tmp/") else "/tmp/" + os.path.basename(root)
    run_env = dict(env)
    for key in ("HOME", "TMPDIR", "TMP", "TEMP"):
        run_env[key] = home
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    st_r, st_w = os.pipe()
    sync_r, sync_w = os.pipe()
    cfg = {
        "command": command, "cwd": workdir, "env": run_env, "root": root, "home": home,
        "readonly_paths": readonly, "denied": _denied_paths(), "max_masks": MAX_MASKS,
        "checked_dirs": checked_dirs,
        "allow_network": bool(allow_network),
        "identity": {"uid": WORKER_NS_ID, "gid": WORKER_NS_ID},
        "idmap": {k: _id_lines(ident, k) for k in ("uid", "gid")},
        "stdout_fd": out_w, "stderr_fd": err_w, "status_fd": st_w, "sync_fd": sync_w,
        "parent_pid": os.getpid(),
        "limits": {
            "cpu_seconds": cpu, "address_space_bytes": limits.address_space_bytes,
            "nproc": limits.max_processes,
            "file_size_bytes": limits.file_size_bytes, "open_files": limits.open_files,
            "scratch_bytes": limits.scratch_bytes, "scratch_inodes": limits.scratch_inodes,
            "workspace_write_bytes": limits.workspace_write_bytes,
            "workspace_write_inodes": limits.workspace_write_inodes,
            "shm_bytes": limits.shm_bytes, "rootfs_bytes": limits.rootfs_bytes,
        },
    }
    report: dict = {
        "mechanism": "userns+pidns+mntns(pivot_root)+ipcns" + ("" if allow_network else "+netns"),
        "cgroup": cgroup.version, "cgroup_controllers": sorted(cgroup.dirs),
        "cgroup_limits_readback": readback,
        "enforcement": {
            "process_tree": "pid_namespace", "aggregate_memory": f"cgroup_{cgroup.version}",
            "process_count": f"cgroup_{cgroup.version}+rlimit_nproc(worker_uid)",
            "aggregate_cpu": f"cgroup_{cgroup.version}",
            "filesystem": "private_root_readonly_binds+worker_identity_owns_nothing+masks",
            "aggregate_disk": "tmpfs_only_writable(worktree_copy_discarded)+rlimit_fsize",
            "network": "allowed_by_caller" if allow_network else "netns_loopback_only",
            "output": "parent_byte_caps",
        },
        "readonly_paths": readonly,
        "denied_paths_skipped": skipped,
        "etc": "allowlist+synthetic(passwd,group,hosts,nsswitch.conf)",
        "workspace": "tmpfs_snapshot_copy_discarded",
        "worker_identity": {"mode": ident["mode"], "worker_uid": ident["worker_uid"],
                            "worker_gid": ident["worker_gid"], "worker_ns_id": WORKER_NS_ID},
        "limits": {**asdict(limits), "cpu_seconds": cpu},
    }
    try:
        sup = subprocess.Popen(
            [sys.executable, "-I", "-S", str(_INIT_SCRIPT)],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            pass_fds=(out_w, err_w, st_w, sync_w), close_fds=True, cwd="/",
            env=child_process_environment({"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                           "LANG": "C.UTF-8"}, caller="core.worker_containment.supervisor"),
        )
    except BaseException:
        for fd in (out_r, out_w, err_r, err_w, st_r, st_w, sync_r, sync_w):
            os.close(fd)
        cgroup.remove()
        shutil.rmtree(root, ignore_errors=True)
        raise
    os.close(out_w)
    os.close(err_w)
    os.close(st_w)
    os.close(sync_w)
    try:
        cgroup.attach(sup.pid)  # before the config is sent: the supervisor blocks on stdin
        sup.stdin.write(json.dumps(cfg).encode() + b"\n")
        sup.stdin.flush()
        # The supervisor creates its user namespace and waits; the maps are written from here
        # (outside), read back exactly, and only then is it told to continue. A supervisor that
        # failed to unshare reports "unavailable" on the status pipe and exits instead.
        if _await_byte(sync_r, SYNC_TIMEOUT_SECONDS) == b"U":
            report["worker_identity"] = _install_id_maps(sup.pid, ident)
            sup.stdin.write(b"go\n")
        sup.stdin.close()
    except (OSError, ValueError, subprocess.SubprocessError, ContainmentUnavailable) as exc:
        sup.kill()
        sup.wait()
        for fd in (out_r, err_r, st_r):
            os.close(fd)
        cgroup.remove()
        shutil.rmtree(root, ignore_errors=True)
        if isinstance(exc, ContainmentUnavailable):
            raise
        raise ContainmentUnavailable(f"supervisor start failed: {exc}") from exc
    finally:
        os.close(sync_r)
    return _supervise(sup, out_r, err_r, st_r, limits, cancel_event, cgroup, root, report)


def _supervise(sup, out_r, err_r, st_r, limits, cancel_event, cgroup, root, report) -> ContainedResult:
    sel = selectors.DefaultSelector()
    bufs = {"stdout": bytearray(), "stderr": bytearray(), "status": bytearray(), "supervisor": bytearray()}
    caps = {"stdout": limits.max_stdout_bytes, "stderr": limits.max_stderr_bytes,
            "status": 1 << 20, "supervisor": 1 << 16}
    for name, fd in (("stdout", out_r), ("stderr", err_r), ("status", st_r)):
        os.set_blocking(fd, False)
        sel.register(fd, selectors.EVENT_READ, name)
    sup_err = sup.stderr.fileno()
    os.set_blocking(sup_err, False)
    sel.register(sup_err, selectors.EVENT_READ, "supervisor")
    open_streams = 4
    start = time.monotonic()
    deadline = start + limits.wall_seconds
    kill_at: float | None = None
    timed_out = cancelled = False
    output_limit = None

    def terminate(reason: str) -> None:
        nonlocal kill_at
        if kill_at is None:
            kill_at = time.monotonic()
            report["terminated_by"] = reason
            try:
                sup.send_signal(signal.SIGKILL)  # PDEATHSIG chain -> init -> whole PID namespace
            except ProcessLookupError:
                pass

    try:
        while open_streams:
            now = time.monotonic()
            if kill_at is None:
                if now >= deadline:
                    timed_out = True
                    terminate("wall_clock_timeout")
                elif cancel_event is not None and cancel_event.is_set():
                    cancelled = True
                    terminate("cancelled")
            elif now - kill_at > CLEANUP_GRACE_SECONDS:
                raise ContainmentError("sandbox output pipes still open after termination grace", report)
            wait = 0.1 if kill_at is not None else min(0.1, max(0.0, deadline - now))
            for key, _ in sel.select(timeout=wait):
                name = key.data
                try:
                    chunk = os.read(key.fd, 65536)
                except BlockingIOError:
                    continue
                if not chunk:
                    sel.unregister(key.fd)
                    open_streams -= 1
                    continue
                room = caps[name] - len(bufs[name])
                if len(chunk) > room:
                    bufs[name] += chunk[:max(room, 0)]
                    if name in ("stdout", "stderr") and output_limit is None:
                        output_limit = name
                        terminate(f"{name}_limit")
                else:
                    bufs[name] += chunk
        try:
            sup.wait(timeout=CLEANUP_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            terminate("supervisor_hang")
            sup.wait(timeout=CLEANUP_GRACE_SECONDS)
    except BaseException:
        terminate("parent_exception")
        try:
            sup.wait(timeout=CLEANUP_GRACE_SECONDS)
        except subprocess.TimeoutExpired:
            pass
        raise
    finally:
        sel.close()
        for fd in (out_r, err_r, st_r):
            try:
                os.close(fd)
            except OSError:
                pass
        sup.stderr.close()
        events = []
        for line in bytes(bufs["status"]).splitlines():
            try:
                events.append(json.loads(line))
            except ValueError:
                events.append({"event": "malformed"})
        report["events"] = events
        ro = next((e for e in events if e.get("event") == "readonly"), None)
        if ro is not None:
            report["readonly"] = {k: ro.get(k, []) for k in ("bound", "links", "unreachable", "missing",
                                                             "denied_skipped")}
            report["private_entries_masked"] = ro.get("masks")
        report["supervisor_stderr"] = bytes(bufs["supervisor"]).decode("utf-8", "replace")[-2000:]
        report["elapsed_seconds"] = round(time.monotonic() - start, 3)
        _verify_cleanup(report, cgroup, root)

    events = report["events"]
    unavailable = next((e for e in events if e.get("event") == "unavailable"), None)
    if unavailable is not None:
        raise ContainmentUnavailable(f"sandbox setup failed in {unavailable.get('phase')}: "
                                     f"{unavailable.get('error')}")
    exit_event = next((e for e in events if e.get("event") == "exit"), None)
    if exit_event is not None and exit_event.get("remaining"):
        raise ContainmentError("sandbox init reported surviving members", report)
    oom_killed = False
    if exit_event is None and kill_at is None:
        # memory.oom.group: the kernel killed the whole cgroup (supervisor and init included)
        # when the aggregate limit was hit. Cleanup was verified above; anything else is an error.
        if _oom_kills(report.get("cgroup_stats", {})) > 0:
            oom_killed = True
            report["terminated_by"] = "cgroup_oom_group_kill"
        else:
            raise ContainmentError("sandbox ended without an exit report", report)
    returncode = None if (exit_event is None or kill_at is not None) else int(exit_event["returncode"])
    return ContainedResult(returncode, bytes(bufs["stdout"]), bytes(bufs["stderr"]), timed_out,
                           cancelled, output_limit, report, oom_killed)


def _oom_kills(stats: Mapping[str, object]) -> int:
    events = stats.get("memory.events")
    if isinstance(events, str):
        table = dict(ln.split() for ln in events.splitlines() if len(ln.split()) == 2)
        return int(table.get("oom_kill", 0)) + int(table.get("oom_group_kill", 0))
    try:
        return int(stats.get("memory.oom_kill") or 0)
    except (TypeError, ValueError):
        return 0


def _verify_cleanup(report: dict, cgroup: _Cgroup, root: str) -> None:
    started = next((e for e in report.get("events", []) if e.get("event") == "started"), {})
    pidns = started.get("pidns") if str(started.get("pidns", "")).startswith("pid:[") else None
    init_pid = started.get("init_host_pid")
    worker_uid = (report.get("worker_identity") or {}).get("worker_uid")
    problems: list[str] = []
    scan: dict = {}
    for _ in range(100):  # the kernel finishes zapping the namespace asynchronously
        scan = _host_scan(pidns, init_pid, worker_uid)
        cg = cgroup.members()
        if not scan["pidns_members"] and not scan["init_alive"] and not cg and not scan["worker_uid_processes"]:
            break
        time.sleep(0.05)
    else:
        problems.append(f"sandbox processes remain: {scan} cgroup={cgroup.members()}")
    scan["cgroup_members"] = cgroup.members()
    report["cgroup_stats"] = cgroup.stats()
    cg_errors = cgroup.remove()
    if cg_errors:
        problems.append(f"cgroup not removed: {cg_errors}")
    try:
        os.rmdir(root)  # the private root tmpfs lived only in the dead mount namespace
    except FileNotFoundError:
        pass
    except OSError as exc:
        problems.append(f"sandbox root mountpoint not empty/removable: {exc}")
    scan["scratch_removed"] = not os.path.exists(root)
    scan["pidns"] = pidns
    report["cleanup"] = {"verified": not problems, "problems": problems, **scan}
    if problems:
        raise ContainmentError("; ".join(problems), report)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


__all__ = ["ContainedResult", "ContainmentError", "ContainmentLimits", "ContainmentUnavailable",
           "REQUIRED_CGROUP_CONTROLLERS", "probe", "run_contained"]
