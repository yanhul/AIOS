"""Process-tree containment for repository-controlled worker commands (PROC-TREE-01).

Threat: a repository test command (trusted argv, attacker-influenced repository content) runs as
the worker's UID. It may fork, ``setsid``, double-fork, ``CLONE_PARENT``, fork-bomb, allocate
memory, write unbounded output or files, ignore signals, or try to keep running after the worker
returns. ``subprocess.run(timeout=...)`` kills only the direct child.

Boundary (Linux): every command runs as the init-owned subtree of a fresh user + PID + mount + IPC
namespace (see ``core/_worker_containment_init.py``). Properties and how each is enforced:

==========================  =================================================================
whole-tree termination      kernel: when PID 1 of a PID namespace dies every member is killed
                            (``zap_pid_ns_processes``); the parent SIGKILLs the supervisor and
                            PR_SET_PDEATHSIG kills init. ``setsid``/double fork cannot leave a
                            PID namespace. Natural exit: init SIGKILLs all members.
no addressing of host       fresh /proc; separate PID namespace (host pids are not nameable)
processes
process count               RLIMIT_NPROC (per user namespace since Linux 5.14; ignored for host
                            root) and/or cgroup ``pids.max``. One of them must be effective.
memory                      RLIMIT_AS per process (+ cgroup memory limit when available)
CPU                         RLIMIT_CPU per process + wall-clock deadline over the whole tree
disk                        RLIMIT_FSIZE per file; HOME/TMPDIR and /dev/shm are size- and
                            inode-bounded tmpfs that vanish with the mount namespace
captured output             parent reads with hard byte caps; exceeding a cap terminates the tree
cleanup verification        parent-side, independent of sandbox claims: pipes at EOF, supervisor
                            reaped, init gone, no host process in the sandbox PID namespace or
                            descended from init, cgroup empty and removed, scratch dir removed
==========================  =================================================================

Anything not established raises :class:`ContainmentUnavailable` (before the command runs) or
:class:`ContainmentError` (cleanup not verified). There is no unconfined fallback.

Not covered (see the PROC-TREE-01 report): filesystem writes outside the scratch tmpfs as the same
UID (worktree and any path the UID can write), aggregate disk use outside tmpfs, network access
unless ``isolate_network=True``, IPC with host daemons over filesystem sockets.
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
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Mapping, Sequence

from core.process_env import child_process_environment

_INIT_SCRIPT = Path(__file__).with_name("_worker_containment_init.py")
CLEANUP_GRACE_SECONDS = 10.0


class ContainmentUnavailable(RuntimeError):
    """The sandbox could not be established; the command did not run."""


class ContainmentError(RuntimeError):
    """The command ran but its termination/cleanup could not be verified (fail closed)."""

    def __init__(self, message: str, report: Mapping[str, object] | None = None):
        super().__init__(message)
        self.report = dict(report or {})


@dataclass(frozen=True)
class ContainmentLimits:
    wall_seconds: float = 900.0
    cpu_seconds: int | None = None          # default: ceil(wall_seconds)
    address_space_bytes: int = 8 << 30
    max_processes: int = 256
    file_size_bytes: int = 1 << 30
    open_files: int = 4096
    scratch_bytes: int = 1 << 30
    scratch_inodes: int = 65536
    shm_bytes: int = 64 << 20
    max_stdout_bytes: int = 16 << 20
    max_stderr_bytes: int = 16 << 20

    def validate(self) -> None:
        for name, value in asdict(self).items():
            if value is None:
                continue
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                raise ValueError(f"containment limit {name} must be a positive number")


@dataclass
class ContainedResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool = False
    cancelled: bool = False
    output_limit: str | None = None
    report: dict = field(default_factory=dict)

    @property
    def terminated_early(self) -> bool:
        return self.timed_out or self.cancelled or self.output_limit is not None


# --------------------------------------------------------------------------- cgroups

class _Cgroup:
    """Optional kernel-enforced pids/memory limit (cgroup v1 controllers or a delegated v2 dir)."""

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

    def create(self, tag: str, limits: ContainmentLimits, pids_max: int) -> None:
        delegated = os.environ.get("AIOS_WORKER_CGROUP_V2_PARENT")
        if delegated:
            base = Path(delegated)
            ctl = (base / "cgroup.subtree_control").read_text().split()
            if "pids" not in ctl:
                raise ContainmentUnavailable(f"delegated cgroup {base} lacks the pids controller")
            d = base / tag
            d.mkdir(mode=0o700)
            self.dirs["unified"] = d
            self.version = "v2"
            (d / "pids.max").write_text(str(pids_max))
            if "memory" in ctl:
                (d / "memory.max").write_text(str(limits.address_space_bytes))
                (d / "memory.swap.max").write_text("0") if (d / "memory.swap.max").exists() else None
            return
        paths = self._self_paths()
        for controller, knob, value in (("pids", "pids.max", pids_max),
                                        ("memory", "memory.limit_in_bytes", limits.address_space_bytes)):
            root = Path("/sys/fs/cgroup") / controller
            if controller not in paths or not (root / "cgroup.procs").exists():
                continue
            d = root / paths[controller].lstrip("/") / tag
            try:
                d.mkdir(mode=0o700)
                (d / knob).write_text(str(value))
            except OSError:
                try:
                    d.rmdir()
                except OSError:
                    pass
                continue
            self.dirs[controller] = d
            self.version = "v1"

    @property
    def enforces_pids(self) -> bool:
        return "pids" in self.dirs or "unified" in self.dirs

    def attach(self, pid: int) -> None:
        for d in self.dirs.values():
            (d / "cgroup.procs").write_text(str(pid))

    def members(self) -> list[int]:
        found: set[int] = set()
        for d in self.dirs.values():
            try:
                found.update(int(x) for x in (d / "cgroup.procs").read_text().split())
            except OSError:
                pass
        return sorted(found)

    def remove(self) -> list[str]:
        errors = []
        for name, d in self.dirs.items():
            for _ in range(50):
                try:
                    d.rmdir()
                    break
                except FileNotFoundError:
                    break
                except OSError as exc:
                    err = exc
                    time.sleep(0.02)
            else:
                errors.append(f"{name}: {err}")
        return errors


# --------------------------------------------------------------------------- host-side scans

def _stat_fields(pid: int) -> list[str] | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    return raw[raw.rindex(")") + 2:].split()


def _host_scan(pidns: str | None, init_pid: int | None, init_start: str | None) -> dict:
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
    init_alive = False
    if init_pid is not None:
        fields = _stat_fields(init_pid)
        init_alive = fields is not None and (init_start is None or fields[19] == init_start)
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
    isolate_network: bool = False,
) -> ContainedResult:
    """Run ``command`` inside the sandbox and return only after verified cleanup.

    ``env`` must already be policy-scrubbed; HOME/TMPDIR/TMP/TEMP are replaced by the bounded
    scratch mount.
    """
    if not sys.platform.startswith("linux"):
        raise ContainmentUnavailable(f"worker containment requires Linux namespaces (platform {sys.platform})")
    if not hasattr(os, "unshare"):
        raise ContainmentUnavailable("os.unshare is unavailable (Python >= 3.12 required)")
    limits.validate()
    command = [str(c) for c in command]
    if not command:
        raise ValueError("empty command")
    cpu = limits.cpu_seconds or max(1, int(limits.wall_seconds + 0.999))
    tag = f"aios-worker-{os.getpid()}-{os.urandom(6).hex()}"
    cgroup = _Cgroup()
    pids_budget = limits.max_processes + 2  # + supervisor and init
    try:
        cgroup.create(tag, limits, pids_budget)
    except ContainmentUnavailable:
        cgroup.remove()
        raise
    except OSError as exc:
        cgroup.remove()
        raise ContainmentUnavailable(f"cgroup setup failed: {exc}") from exc
    host_root = os.geteuid() == 0
    if host_root and not cgroup.enforces_pids:
        cgroup.remove()
        raise ContainmentUnavailable(
            "process-count limit not enforceable: RLIMIT_NPROC is ignored for host root and no "
            "writable pids cgroup is available")

    scratch = tempfile.mkdtemp(prefix=scratch_prefix)
    run_env = dict(env)
    for key in ("HOME", "TMPDIR", "TMP", "TEMP"):
        run_env[key] = scratch
    out_r, out_w = os.pipe()
    err_r, err_w = os.pipe()
    st_r, st_w = os.pipe()
    cfg = {
        "command": command, "cwd": str(cwd), "env": run_env, "scratch": scratch,
        "stdout_fd": out_w, "stderr_fd": err_w, "status_fd": st_w, "parent_pid": os.getpid(),
        "isolate_network": bool(isolate_network),
        "limits": {
            "cpu_seconds": cpu, "address_space_bytes": limits.address_space_bytes,
            "nproc": None if host_root else pids_budget, "file_size_bytes": limits.file_size_bytes,
            "open_files": limits.open_files, "scratch_bytes": limits.scratch_bytes,
            "scratch_inodes": limits.scratch_inodes, "shm_bytes": limits.shm_bytes,
        },
    }
    report: dict = {
        "mechanism": "userns+pidns+mntns+ipcns" + ("+netns" if isolate_network else ""),
        "cgroup": cgroup.version, "cgroup_controllers": sorted(cgroup.dirs),
        "process_limit_via": sorted(x for x in (("rlimit_nproc" if not host_root else None),
                                                ("cgroup_pids" if cgroup.enforces_pids else None)) if x),
        "limits": {**asdict(limits), "cpu_seconds": cpu},
    }
    sup = None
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
        shutil.rmtree(scratch, ignore_errors=True)
        raise
    os.close(out_w)
    os.close(err_w)
    os.close(st_w)
    try:
        if cgroup.dirs:
            cgroup.attach(sup.pid)  # before the config is sent: the supervisor blocks on stdin
        sup.stdin.write(json.dumps(cfg).encode())
        sup.stdin.close()
    except OSError as exc:
        sup.kill()
        sup.wait()
        for fd in (out_r, err_r, st_r):
            os.close(fd)
        cgroup.remove()
        shutil.rmtree(scratch, ignore_errors=True)
        raise ContainmentUnavailable(f"supervisor start failed: {exc}") from exc
    return _supervise(sup, out_r, err_r, st_r, limits, cancel_event, cgroup, scratch, report)


def _supervise(sup, out_r, err_r, st_r, limits, cancel_event, cgroup, scratch, report) -> ContainedResult:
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
                raise ContainmentError("sandbox output pipes still open after termination grace",
                                       report)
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
        _verify_cleanup(report, cgroup, scratch)

    events = report["events"]
    unavailable = next((e for e in events if e.get("event") == "unavailable"), None)
    if unavailable is not None:
        raise ContainmentUnavailable(f"sandbox setup failed in {unavailable.get('phase')}: "
                                     f"{unavailable.get('error')}")
    exit_event = next((e for e in events if e.get("event") == "exit"), None)
    if exit_event is not None and exit_event.get("remaining"):
        raise ContainmentError("sandbox init reported surviving members", report)
    if exit_event is None and kill_at is None:
        raise ContainmentError("sandbox ended without an exit report", report)
    returncode = None if (exit_event is None or kill_at is not None) else int(exit_event["returncode"])
    return ContainedResult(returncode, bytes(bufs["stdout"]), bytes(bufs["stderr"]), timed_out,
                           cancelled, output_limit, report)


def _verify_cleanup(report: dict, cgroup: _Cgroup, scratch: str) -> None:
    started = next((e for e in report.get("events", []) if e.get("event") == "started"), {})
    pidns = started.get("pidns") if str(started.get("pidns", "")).startswith("pid:[") else None
    init_pid = started.get("init_host_pid")
    problems: list[str] = []
    scan: dict = {}
    for _ in range(100):  # the kernel finishes zapping the namespace asynchronously
        scan = _host_scan(pidns, init_pid, None)
        cg = cgroup.members()
        if not scan["pidns_members"] and not scan["init_alive"] and not cg:
            break
        time.sleep(0.05)
    else:
        problems.append(f"sandbox processes remain: {scan} cgroup={cgroup.members()}")
    scan["cgroup_members"] = cgroup.members()
    cg_errors = cgroup.remove()
    if cg_errors:
        problems.append(f"cgroup not removed: {cg_errors}")
    try:
        os.rmdir(scratch)  # the tmpfs lived only in the dead mount namespace
    except FileNotFoundError:
        pass
    except OSError as exc:
        problems.append(f"scratch directory not empty/removable: {exc}")
    scan["scratch_removed"] = not os.path.exists(scratch)
    scan["pidns"] = pidns
    report["cleanup"] = {"verified": not problems, "problems": problems, **scan}
    if problems:
        raise ContainmentError("; ".join(problems), report)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


__all__ = ["ContainedResult", "ContainmentError", "ContainmentLimits", "ContainmentUnavailable",
           "probe", "run_contained"]
