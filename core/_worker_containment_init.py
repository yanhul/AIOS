"""Supervisor + PID-namespace init for core.worker_containment (Linux only, stdlib only).

Run by the trusted parent as ``python -I -S <this file>``; never imported by repository code.
Protocol: one JSON config object on stdin; JSON lines on the inherited status fd.

Process layout (host view)::

    AIOS parent ──▶ supervisor (new user namespace, host PID namespace)
                       └──▶ init (PID 1 of a new PID + mount + IPC namespace)
                              └──▶ command (session leader) ──▶ descendants ...

* supervisor dies (any reason)  ──▶ PR_SET_PDEATHSIG kills init ──▶ the kernel kills every
  member of the PID namespace (zap_pid_ns_processes). The parent SIGKILLs the supervisor to
  terminate, so termination never depends on code running inside the sandbox.
* command exits ──▶ init SIGKILLs every remaining member and reaps until ECHILD.
* members cannot address the supervisor or any host process (separate PID namespace, fresh
  /proc), cannot raise rlimits or remount (capability bounding set dropped, no_new_privs).
"""
import ctypes
import json
import os
import resource
import signal
import sys

PR_SET_PDEATHSIG = 1
PR_SET_DUMPABLE = 4
PR_CAPBSET_DROP = 24
PR_SET_NO_NEW_PRIVS = 38
MS_NOSUID, MS_NODEV, MS_NOEXEC = 2, 4, 8
MS_REC, MS_PRIVATE = 0x4000, 1 << 18

_libc = ctypes.CDLL(None, use_errno=True)


def _prctl(option, arg2=0):
    if _libc.prctl(ctypes.c_int(option), ctypes.c_ulong(arg2), ctypes.c_ulong(0),
                   ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"prctl({option}): {os.strerror(err)}")


def _mount(source, target, fstype, flags, data):
    if _libc.mount(source.encode(), target.encode(), fstype.encode() if fstype else None,
                   ctypes.c_ulong(flags), data.encode() if data else None) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"mount {fstype or source} on {target}: {os.strerror(err)}")


class _Status:
    def __init__(self, fd):
        self.fd = fd

    def emit(self, **event):
        data = (json.dumps(event, sort_keys=True) + "\n").encode()
        try:
            os.write(self.fd, data)
        except OSError:
            pass


def _die_with_parent(expected_ppid):
    _prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
    # Parent already gone before the prctl took effect? (PID 1 of a new namespace sees ppid 0.)
    if os.getppid() != expected_ppid:
        os._exit(125)


def _write_id_maps(uid, gid):
    with open("/proc/self/setgroups", "w") as fh:
        fh.write("deny")
    with open("/proc/self/uid_map", "w") as fh:
        fh.write(f"{uid} {uid} 1\n")
    with open("/proc/self/gid_map", "w") as fh:
        fh.write(f"{gid} {gid} 1\n")


def _drop_capabilities():
    try:
        with open("/proc/sys/kernel/cap_last_cap") as fh:
            last = int(fh.read().strip())
    except OSError:
        last = 63
    for cap in range(last + 1):
        _prctl(PR_CAPBSET_DROP, cap)
    _prctl(PR_SET_NO_NEW_PRIVS, 1)


def _apply_rlimits(limits):
    table = {
        "cpu_seconds": resource.RLIMIT_CPU,
        "address_space_bytes": resource.RLIMIT_AS,
        "nproc": resource.RLIMIT_NPROC,
        "file_size_bytes": resource.RLIMIT_FSIZE,
        "open_files": resource.RLIMIT_NOFILE,
    }
    for key, rl in table.items():
        value = limits.get(key)
        if value is None:
            continue
        soft = hard = int(value)
        if key == "cpu_seconds":  # SIGXCPU at soft, SIGKILL at hard
            hard = soft + 1
        resource.setrlimit(rl, (soft, hard))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _init_main(cfg, status):
    """PID 1 of the sandbox namespace."""
    os.unshare(os.CLONE_NEWNS | os.CLONE_NEWIPC | (os.CLONE_NEWNET if cfg.get("isolate_network") else 0))
    _mount("none", "/", None, MS_REC | MS_PRIVATE, None)
    _mount("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, None)
    lim = cfg["limits"]
    _mount("tmpfs", cfg["scratch"], "tmpfs", MS_NOSUID | MS_NODEV,
           f"size={int(lim['scratch_bytes'])},nr_inodes={int(lim['scratch_inodes'])},mode=0700")
    if os.path.isdir("/dev/shm") and not os.path.islink("/dev/shm"):
        _mount("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
               f"size={int(lim['shm_bytes'])},nr_inodes=4096,mode=1777")
    visible = sorted(int(d) for d in os.listdir("/proc") if d.isdigit())
    if visible != [1]:
        raise RuntimeError(f"fresh /proc shows foreign processes: {visible[:8]}")
    status.emit(event="ready", proc_visible=visible)

    out_fd, err_fd, status_fd = cfg["stdout_fd"], cfg["stderr_fd"], cfg["status_fd"]
    pid = os.fork()
    if pid == 0:
        try:
            os.setsid()
            devnull = os.open(os.devnull, os.O_RDONLY)
            os.dup2(devnull, 0)
            os.dup2(out_fd, 1)
            os.dup2(err_fd, 2)
            os.closerange(3, 65536)
            os.chdir(cfg["cwd"])
            _apply_rlimits(lim)
            _drop_capabilities()
            os.execvpe(cfg["command"][0], cfg["command"], cfg["env"])
        except BaseException as exc:  # noqa: BLE001 - report and exit, never return into init
            try:
                os.write(2, f"aios-containment: exec failed: {type(exc).__name__}: {exc}\n".encode())
            finally:
                os._exit(127)
    os.close(out_fd)
    os.close(err_fd)
    command_status = None
    reaped = 0
    while True:
        try:
            child, wstatus = os.waitpid(-1, 0)
        except ChildProcessError:
            break
        except InterruptedError:
            continue
        reaped += 1
        if child == pid:
            command_status = wstatus
            # The command is done: nothing it started may outlive it.
            try:
                os.kill(-1, signal.SIGKILL)
            except ProcessLookupError:
                pass
    remaining = sorted(int(d) for d in os.listdir("/proc") if d.isdigit() and int(d) != 1)
    if os.WIFEXITED(command_status):
        rc = os.WEXITSTATUS(command_status)
    else:
        rc = -os.WTERMSIG(command_status)
    status.emit(event="exit", returncode=rc, reaped=reaped, remaining=remaining)
    os.close(status_fd)
    os._exit(0)


def main():
    cfg = json.loads(sys.stdin.read())
    status = _Status(cfg["status_fd"])
    try:
        _die_with_parent(cfg["parent_pid"])
        uid, gid = os.getuid(), os.getgid()
        os.unshare(os.CLONE_NEWUSER)
        _write_id_maps(uid, gid)  # needs a dumpable process: /proc/self is root-owned otherwise
        _prctl(PR_SET_DUMPABLE, 0)
        os.unshare(os.CLONE_NEWPID)
    except Exception as exc:  # noqa: BLE001
        status.emit(event="unavailable", phase="namespace", error=f"{type(exc).__name__}: {exc}")
        os._exit(3)
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            _die_with_parent(0)
            _prctl(PR_SET_DUMPABLE, 0)
            os.close(w)
            _init_main(cfg, status)
        except Exception as exc:  # noqa: BLE001
            status.emit(event="unavailable", phase="init", error=f"{type(exc).__name__}: {exc}")
            os._exit(4)
        os._exit(0)
    os.close(w)
    try:  # readable only once the namespace has its first member
        pidns = os.readlink("/proc/self/ns/pid_for_children")
    except OSError as exc:
        pidns = f"unreadable:{exc.errno}"
    os.close(cfg["stdout_fd"])
    os.close(cfg["stderr_fd"])
    status.emit(event="started", init_host_pid=pid, pidns=pidns)
    os.close(cfg["status_fd"])
    while True:
        try:
            _, wstatus = os.waitpid(pid, 0)
            break
        except InterruptedError:
            continue
    os._exit(0 if os.WIFEXITED(wstatus) and os.WEXITSTATUS(wstatus) == 0 else 5)


if __name__ == "__main__":
    main()
