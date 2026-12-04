"""Orchestrator side of the worker sandbox (F7-AUDIT-02).

Builds the configuration for ``core/sandbox_supervisor.py`` and runs one worker
through it with hard output bounds. The supervisor (trusted, root) establishes
and verifies the isolation; this module only interprets its status. Anything
the supervisor could not establish or verify makes the run UNKNOWN: the result
has ``isolated = False`` and the caller must not accept the worker's output.

What the sandbox is (and is not) is documented in docs/SECURITY_L5_F3_F4_F6_F7.md
("F7-AUDIT-02 worker sandbox"). It is a namespace + pivot_root + cgroup +
rlimit sandbox. It is not a VM and does not defend against kernel exploits.
"""
from __future__ import annotations

import json
import os
import secrets
import selectors
import signal
import subprocess
import sys
import sysconfig
import threading
import time
from pathlib import Path
from typing import Mapping, Sequence

SUPERVISOR_PATH = str(Path(__file__).resolve().with_name("sandbox_supervisor.py"))
STATUS_SCHEMA = "aios.sandbox-status/v1"
MAX_STATUS_BYTES = 64 * 1024
DEFAULT_LIMITS = {
    "memory_bytes": 256 * 1024 * 1024,
    "address_space_bytes": 1024 * 1024 * 1024,
    "pids": 64,
    "nofile": 64,
    "fsize_bytes": 4 * 1024 * 1024,
    "cpu_seconds": 60,
    "cpu_quota_percent": 100,
    "scratch_bytes": 16 * 1024 * 1024,
    "scratch_inodes": 1024,
}
SANDBOX_POLICY = {
    "root": "PIVOT_ROOT_TMPFS_READ_ONLY",
    "host_filesystem": "NOT_MOUNTED",
    "proc": "NOT_MOUNTED", "sys": "NOT_MOUNTED", "dev": ["null", "zero", "urandom"],
    "scratch": "TMPFS_NOEXEC_SIZE_LIMITED",
    "namespaces": ["mnt", "pid", "net", "ipc", "uts"],
    "cgroup": ["memory", "pids", "cpu"],
    "rlimits": ["NOFILE", "FSIZE", "CORE", "NPROC", "AS", "CPU"],
    "no_new_privs": True, "pid1_kill_on_exit": True, "credentials_verified_by_supervisor": True,
    "kernel_keyrings": "SECCOMP_DENIED",
}
CANDIDATE_MOUNT = "/candidate"
STUB_MOUNT = "/aios"


class SandboxUnavailable(RuntimeError):
    """Isolation could not be established: the affected run is UNKNOWN."""


def priv_prefix() -> list[str]:
    return [] if os.geteuid() == 0 else ["sudo", "-n"]


def _ldd_paths(binary: str) -> tuple[list[str], list[str]]:
    """(library directories, literal paths) the dynamic loader needs, e.g. /lib64/ld-linux-x86-64.so.2."""
    out = subprocess.run(["ldd", binary], capture_output=True, text=True, check=False).stdout
    dirs, literal = set(), set()
    for line in out.splitlines():
        for token in line.split():
            if token.startswith("/") and os.path.exists(token):
                dirs.add(os.path.dirname(os.path.realpath(token)))
                literal.add(token)
    return sorted(dirs), sorted(literal)


def runtime_binds(python: str | None = None) -> list[list[str]]:
    """Read-only runtime files for the selected, already-running Python environment.

    Never execute the requested interpreter to discover its paths. The caller may select
    only the current interpreter (or another executable in the same prefix); otherwise
    the runtime is UNKNOWN and launch is refused.
    """
    exe = os.path.realpath(python or sys.executable)
    prefix = os.path.realpath(sys.prefix)
    current = os.path.realpath(sys.executable)
    if exe != current:
        raise SandboxUnavailable("worker interpreter must be the exact current trusted interpreter")
    paths = sysconfig.get_paths()
    stdlib = os.path.realpath(paths["stdlib"])
    binds = [[exe, exe], [stdlib, stdlib]]
    # Python -I ignores PYTHONPATH but still loads the environment's site directory.
    # Bind it explicitly; the root supervisor independently verifies its ownership/tree.
    purelib = os.path.realpath(paths.get("purelib", ""))
    if purelib and os.path.isdir(purelib):
        binds.append([purelib, purelib])
    pyvenv = os.path.join(prefix, "pyvenv.cfg")
    if os.path.isfile(pyvenv):
        binds.append([os.path.realpath(pyvenv), pyvenv])
    # Resolve the selected interpreter's dynamic loader dependencies without
    # executing it; the root supervisor independently authenticates each bind.
    dirs, literal = _ldd_paths(exe)
    for d in dirs:
        if not any(d == b or d.startswith(b + "/") for b, _ in binds):
            binds.append([d, d])
    for path in literal:  # the ELF interpreter is looked up by its literal path
        real = os.path.realpath(path)
        if not any(path == dst or path.startswith(dst + "/") for _, dst in binds):
            binds.append([real, path])
    if os.path.exists("/etc/ld.so.cache"):
        binds.append(["/etc/ld.so.cache", "/etc/ld.so.cache"])
    return binds


def build_config(*, run_token: str, uid: int, stage_dir: str, binds: Sequence[Sequence[str]],
                 argv_tail: Sequence[str], timeout: float, python: str | None = None,
                 limits: Mapping[str, int] | None = None, stderr_max: int = 1024 * 1024,
                 rootfs: str = "sandbox", cwd: str = "/", env: Mapping[str, str] | None = None,
                 lease_token: str | None = None) -> dict:
    """Supervisor configuration. ``binds``: extra read-only [host_path, sandbox_path] pairs."""
    exe = os.path.realpath(python or sys.executable)
    lim = dict(DEFAULT_LIMITS)
    lim.update(limits or {})
    lim["cpu_seconds"] = max(lim["cpu_seconds"], int(timeout) + 1)
    if rootfs != "sandbox":
        # Round 4: host mode is not a generic launcher; only build_signer_config() builds a host-mode config.
        raise SandboxUnavailable("host mode is reserved for the policy signer (use build_signer_config)")
    ro = runtime_binds(exe) + [[os.path.realpath(src), dst] for src, dst in binds]
    base_env = {"PATH": "/usr/bin", "HOME": "/scratch", "TMPDIR": "/scratch", "TMP": "/scratch",
                "TEMP": "/scratch"}
    return {
        "run_token": run_token, "worker_uid": uid, "worker_gid": uid, "stage_dir": stage_dir,
        "ro_binds": ro, "argv": [exe, "-I", "-B", *argv_tail],
        "env": {**base_env, "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1",
                "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1", **(env or {})},
        "timeout": float(timeout), "limits": lim, "stderr_max": int(stderr_max), "rootfs": rootfs, "cwd": cwd,
        "lease_token": lease_token,
    }


def _supervisor_module():
    """The supervisor's own policy code (stdlib-only), loaded by path: one implementation, no copy."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("aios_sandbox_supervisor_policy", SUPERVISOR_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_signer_config(*, run_token: str, stage_dir: str, timeout: float,
                        limits: Mapping[str, int] | None = None, stderr_max: int = 1024 * 1024) -> dict:
    """Host-mode configuration for the attestation signer, taken verbatim from the root-owned signer policy.

    Callers choose nothing about what runs or as whom. SandboxUnavailable if the policy is absent/untrusted
    (host mode disabled). The supervisor re-checks the policy itself; this is only the caller-side mirror."""
    sup = _supervisor_module()
    try:
        expected = sup.expected_signer_config(sup.load_signer_policy())
    except sup.SandboxError as exc:
        raise SandboxUnavailable(f"host signer policy unavailable: {exc}") from exc
    lim = dict(DEFAULT_LIMITS)
    lim.update(limits or {})
    lim["cpu_seconds"] = max(lim["cpu_seconds"], int(timeout) + 1)
    return {"run_token": run_token, "stage_dir": stage_dir, "timeout": float(timeout), "limits": lim,
            "stderr_max": int(stderr_max), "rootfs": "host", **expected}


def supervisor_command(config: Mapping) -> list[str]:
    return priv_prefix() + [sys.executable, "-I", "-B", SUPERVISOR_PATH, json.dumps(dict(config), sort_keys=True)]


CGROUP_ROOT = "/sys/fs/cgroup"
CGROUP_V1_CONTROLLERS = ("memory", "pids", "cpu")


def leaked_cgroups(run_token: str, root: str = CGROUP_ROOT) -> list[dict]:
    """F7-RT-06: run cgroups of ``run_token`` that still exist after the supervisor exited.

    The supervisor removes its cgroup only if it reaches its ``finally`` block; if it is killed
    (SIGKILL, OOM, host crash) the cgroup -- and any process that escaped PID-1 teardown -- is
    left behind. The orchestrator checks this itself instead of trusting the (missing) status."""
    out = []
    name = f"aios-sandbox-{run_token}"
    candidates = [os.path.join(root, name)] + [os.path.join(root, c, name) for c in CGROUP_V1_CONTROLLERS]
    for path in candidates:
        if os.path.isdir(path):
            try:
                with open(os.path.join(path, "cgroup.procs")) as fh:
                    members = [int(x) for x in fh.read().split()]
            except (OSError, ValueError):
                members = None
            out.append({"path": path, "members": members})
    return out


def run_sandboxed(config: Mapping, *, stdin_bytes: bytes, max_stdout: int, backstop: float = 60.0,
                  command: Sequence[str] | None = None) -> dict:
    """Run one worker through the supervisor. Returns channel bytes and the verified sandbox status.

    ``isolated`` is True only if the supervisor reports a verified, cleaned-up sandbox."""
    cmd = list(command) if command is not None else supervisor_command(config)
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            close_fds=True, start_new_session=True)

    def _feed():
        try:
            proc.stdin.write(stdin_bytes)
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                proc.stdin.close()
            except (BrokenPipeError, OSError):
                pass
    feeder = threading.Thread(target=_feed, daemon=True)
    feeder.start()
    bufs = {proc.stdout: bytearray(), proc.stderr: bytearray()}
    limits = {proc.stdout: max_stdout, proc.stderr: MAX_STATUS_BYTES}
    sel = selectors.DefaultSelector()
    for pipe in bufs:
        os.set_blocking(pipe.fileno(), False)
        sel.register(pipe, selectors.EVENT_READ)
    oversized = backstop_hit = False
    deadline = time.monotonic() + float(config["timeout"]) + backstop
    while sel.get_map():
        left = deadline - time.monotonic()
        if left <= 0:
            backstop_hit = True
            break
        for key, _ in sel.select(timeout=min(left, 0.5)):
            try:
                chunk = os.read(key.fileobj.fileno(), 65536)
            except BlockingIOError:
                continue
            if not chunk:
                sel.unregister(key.fileobj)
                continue
            buf = bufs[key.fileobj]
            room = limits[key.fileobj] + 1 - len(buf)
            if room > 0:
                buf.extend(chunk[:room])
            if key.fileobj is proc.stdout and len(buf) > max_stdout and not oversized:
                # Stop reading: the worker's next write fails (EPIPE) and the supervisor's
                # deadline bounds it. Its output is not accepted.
                oversized = True
                sel.unregister(proc.stdout)
                proc.stdout.close()
    sel.close()
    if backstop_hit:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    try:
        rc = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        rc = None
    for pipe in bufs:
        try:
            pipe.close()
        except OSError:
            pass
    status, reasons = None, []
    raw = bytes(bufs[proc.stderr])
    try:
        lines = raw.decode("utf-8").splitlines()
        status = json.loads(lines[-1]) if lines else None
    except (UnicodeDecodeError, ValueError):
        status = None
    if backstop_hit:
        reasons.append("sandbox supervisor exceeded its backstop deadline")
    if rc != 0:
        reasons.append(f"sandbox supervisor exited abnormally ({rc})")
    if not isinstance(status, dict) or status.get("schema") != STATUS_SCHEMA \
            or status.get("run_token") != config["run_token"]:
        reasons.append("sandbox supervisor status is missing or for another run")
        status = status if isinstance(status, dict) else {}
    else:
        reasons.extend(status.get("reasons") or [])
        if not status.get("ok") or not status.get("verified"):
            reasons.append("sandbox isolation was not established and verified")
        if status.get("descendants_survived") is not False:
            reasons.append("sandbox descendants were not proven terminated")
        if status.get("cgroup_removed") is not True:
            reasons.append("sandbox cgroup was not removed")
    residue = leaked_cgroups(config["run_token"])
    if residue:
        reasons.append("sandbox cgroup leaked after the supervisor exited: "
                       + ", ".join(f"{r['path']} members={r['members']}" for r in residue))
        try:  # persist: the run workspace turns this into a cleanup blocker (no further runs)
            from . import run_cleanup
            run_cleanup.record_residue(config.get("stage_dir", ""), {"kind": "sandbox_cgroup",
                                                                      "run_token": config["run_token"],
                                                                      "cgroups": residue})
        except ImportError:  # pragma: no cover
            pass
    timed_out = bool(status.get("timed_out"))
    oversized = oversized or bool(status.get("stderr_truncated"))
    return {"channel": bytes(bufs[proc.stdout]), "status": status, "isolated": not reasons,
            "isolation_reasons": reasons, "oversized": oversized, "timed_out": timed_out,
            "returncode": None if (timed_out or oversized or status.get("exit_signal") is not None)
            else status.get("exit_code"),
            "exit_signal": status.get("exit_signal"), "limits_hit": status.get("limits_hit") or {},
            "stderr_sha256": status.get("stderr_sha256") or "0" * 64,
            "writers_survived": status.get("descendants_survived") is not False or
            any(r["members"] != [] for r in residue), "residue": residue}


def new_run_token() -> str:
    return secrets.token_hex(12)


__all__ = ["leaked_cgroups", "DEFAULT_LIMITS", "SANDBOX_POLICY", "SUPERVISOR_PATH", "SandboxUnavailable", "build_config",
           "new_run_token", "priv_prefix", "run_sandboxed", "runtime_binds", "supervisor_command",
           "CANDIDATE_MOUNT", "STUB_MOUNT"]
