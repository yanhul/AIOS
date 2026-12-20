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
process count               cgroup ``pids.max`` (+ RLIMIT_NPROC per user namespace, non-root)
aggregate CPU               cgroup ``cpu.max`` (v2) / CFS quota (v1); RLIMIT_CPU per process and
                            a wall-clock deadline in addition
filesystem                  private root: read-only binds of system/toolchain/PATH directories
                            and an /etc allowlist; every entry in them that is not
                            world-readable is masked (empty read-only file/dir mounted over it),
                            so owner/group permission of the host UID (root included) reads
                            nothing private; synthetic passwd/group/hosts; a denylist
                            (shadow, ssh, private keys, machine-id, cloud/SCM credentials) is
                            never bound and refuses any path that would contain it
aggregate disk              all writable places are size/inode-bounded tmpfs: /tmp (HOME,
                            TMPDIR), /dev/shm, and the worktree overlay's upper layer, which is
                            discarded (the host worktree is never written); RLIMIT_FSIZE per file
network                     fresh network namespace with only loopback (default deny)
captured output             parent reads with hard byte caps; exceeding a cap ends the tree
cleanup verification        parent-side, independent of sandbox claims: pipes at EOF, supervisor
                            reaped, no host process in the sandbox PID namespace or descended
                            from init, cgroup empty and removed, root mountpoint removed
==========================  =================================================================

Cgroup source: ``AIOS_WORKER_CGROUP_V2_PARENT`` (an operator-delegated cgroup v2 directory with
memory, pids and cpu in ``cgroup.subtree_control``), else cgroup v1 controllers under the
process's own cgroups when writable (host root). The module never changes host cgroup policy.
"""
from __future__ import annotations

import hashlib
import json
import os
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


def _host_scan(pidns: str | None, init_pid: int | None) -> dict:
    """Independent host-side check that no process of the sandbox remains."""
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
            "init_descendants": sorted(descendants)}


MAX_MASKS = 4096


def _private_entries(roots: Sequence[str]) -> list[dict]:
    """Entries under the read-only roots that are not world-readable.

    The sandbox runs with the host UID (and its groups); file capabilities are gone, so it can
    read exactly what that UID can read by owner/group permission. Anything not readable by
    "others" is private to some owner or group, possibly the worker's own (host root included),
    and is masked: an empty read-only file or directory is mounted over it inside the sandbox.
    """
    import stat as st_mod
    masks: list[dict] = []
    for top in roots:
        if os.path.islink(top) or not os.path.exists(top):
            continue
        try:
            st = os.lstat(top)
        except OSError:
            continue
        if st_mod.S_ISDIR(st.st_mode) and (st.st_mode & 0o005) != 0o005:
            masks.append({"path": top, "kind": "dir"})
            continue
        if not st_mod.S_ISDIR(st.st_mode):
            if not st.st_mode & 0o004:
                masks.append({"path": top, "kind": "file"})
            continue
        for base, dirs, files in os.walk(top, followlinks=False):
            for name in list(dirs):
                path = os.path.join(base, name)
                try:
                    mode = os.lstat(path).st_mode
                except OSError:
                    continue
                if not st_mod.S_ISLNK(mode) and (mode & 0o005) != 0o005:
                    masks.append({"path": path, "kind": "dir"})
                    dirs.remove(name)
            for name in files:
                path = os.path.join(base, name)
                try:
                    mode = os.lstat(path).st_mode
                except OSError:
                    continue
                if not st_mod.S_ISLNK(mode) and not mode & 0o004:
                    masks.append({"path": path, "kind": "file"})
            if len(masks) > MAX_MASKS:
                raise ContainmentUnavailable(f"more than {MAX_MASKS} private entries under the read-only paths")
    for m in masks:
        if any(c in m["path"] for c in ("\n", "\x00")):
            raise ContainmentUnavailable(f"cannot mask a path with control characters: {m['path']!r}")
    return masks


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
    the bounded /tmp of the sandbox. Writes to ``cwd`` go to a discarded overlay layer.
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
    masks = _private_entries(readonly)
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
    host_root = os.geteuid() == 0

    root = tempfile.mkdtemp(prefix=scratch_prefix)
    home = root if root.startswith("/tmp/") else "/tmp/" + os.path.basename(root)
    run_env = dict(env)
    for key in ("HOME", "TMPDIR", "TMP", "TEMP"):
        run_env[key] = home
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    st_r, st_w = os.pipe()
    cfg = {
        "command": command, "cwd": workdir, "env": run_env, "root": root, "home": home,
        "readonly_paths": readonly, "masks": masks, "allow_network": bool(allow_network),
        "identity": {"uid": os.getuid(), "gid": os.getgid()},
        "stdout_fd": out_w, "stderr_fd": err_w, "status_fd": st_w, "parent_pid": os.getpid(),
        "limits": {
            "cpu_seconds": cpu, "address_space_bytes": limits.address_space_bytes,
            "nproc": None if host_root else limits.max_processes + 2,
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
            "process_count": f"cgroup_{cgroup.version}" + ("" if host_root else "+rlimit_nproc"),
            "aggregate_cpu": f"cgroup_{cgroup.version}",
            "filesystem": "private_root_readonly_binds",
            "aggregate_disk": "tmpfs_only_writable(overlay_discarded)+rlimit_fsize",
            "network": "allowed_by_caller" if allow_network else "netns_loopback_only",
            "output": "parent_byte_caps",
        },
        "readonly_paths": readonly,
        "denied_paths_skipped": skipped,
        "private_entries_masked": len(masks),
        "etc": "allowlist+synthetic(passwd,group,hosts,nsswitch.conf)",
        "workspace": "overlay_discarded",
        "limits": {**asdict(limits), "cpu_seconds": cpu},
    }
    try:
        sup = subprocess.Popen(
            [sys.executable, "-I", "-S", str(_INIT_SCRIPT)],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            pass_fds=(out_w, err_w, st_w), close_fds=True, cwd="/",
            env=child_process_environment({"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                           "LANG": "C.UTF-8"}, caller="core.worker_containment.supervisor"),
        )
    except BaseException:
        for fd in (out_r, out_w, err_r, err_w, st_r, st_w):
            os.close(fd)
        cgroup.remove()
        shutil.rmtree(root, ignore_errors=True)
        raise
    os.close(out_w)
    os.close(err_w)
    os.close(st_w)
    try:
        cgroup.attach(sup.pid)  # before the config is sent: the supervisor blocks on stdin
        sup.stdin.write(json.dumps(cfg).encode())
        sup.stdin.close()
    except (OSError, ContainmentUnavailable) as exc:
        sup.kill()
        sup.wait()
        for fd in (out_r, err_r, st_r):
            os.close(fd)
        cgroup.remove()
        shutil.rmtree(root, ignore_errors=True)
        raise ContainmentUnavailable(f"supervisor start failed: {exc}") from exc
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
    problems: list[str] = []
    scan: dict = {}
    for _ in range(100):  # the kernel finishes zapping the namespace asynchronously
        scan = _host_scan(pidns, init_pid)
        cg = cgroup.members()
        if not scan["pidns_members"] and not scan["init_alive"] and not cg:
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
