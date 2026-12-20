"""Supervisor + PID-namespace init for core.worker_containment (Linux only, stdlib only).

Run by the trusted parent as ``python -I -S <this file>``; never imported by repository code.
Protocol: one JSON config object on stdin; JSON lines on the inherited status fd.

Process layout (host view)::

    AIOS parent ──▶ supervisor (new user namespace, host PID namespace; in the AIOS cgroup leaf)
                       └──▶ init (PID 1 of new PID + mount + IPC + network namespaces)
                              └──▶ command (session leader) ──▶ descendants ...

* supervisor dies (any reason)  ──▶ PR_SET_PDEATHSIG kills init ──▶ the kernel kills every
  member of the PID namespace (zap_pid_ns_processes). The parent SIGKILLs the supervisor to
  terminate, so termination never depends on code running inside the sandbox.
* command exits ──▶ init SIGKILLs every remaining member and reaps until ECHILD.
* filesystem: init builds a new root (tmpfs) holding only read-only binds of the toolchain
  paths the parent lists, a private /proc, a minimal /dev, bounded tmpfs /tmp and /dev/shm, and
  the worktree as an overlay whose writable layer is a bounded tmpfs that is discarded; then
  pivot_root and detach the host root. Nothing else of the host filesystem is reachable.
* network: a fresh network namespace with only loopback, unless the caller allows network.
* members cannot raise rlimits, remount, or regain capabilities (bounding set dropped,
  no_new_privs) and cannot address the supervisor or any host process.
"""
import ctypes
import json
import os
import platform
import resource
import signal
import socket
import struct
import sys

PR_SET_PDEATHSIG = 1
PR_SET_DUMPABLE = 4
PR_CAPBSET_DROP = 24
PR_SET_NO_NEW_PRIVS = 38
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_SYNCHRONOUS, MS_MANDLOCK, MS_NOATIME, MS_NODIRATIME = 16, 64, 1024, 2048
MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 32, 4096, 0x4000, 1 << 18
MS_RELATIME = 1 << 21
MNT_DETACH = 2
# statvfs f_flag -> mount flag; keeps flags a less privileged namespace may not clear ("locked").
_ST_TO_MS = ((1, MS_RDONLY), (2, MS_NOSUID), (4, MS_NODEV), (8, MS_NOEXEC), (16, MS_SYNCHRONOUS),
             (64, MS_MANDLOCK), (1024, MS_NOATIME), (2048, MS_NODIRATIME), (4096, MS_RELATIME))
_PIVOT_ROOT_NR = {"x86_64": 155, "aarch64": 41, "arm64": 41, "riscv64": 41, "ppc64le": 203,
                  "s390x": 217, "armv7l": 218}
DEVICES = ("null", "zero", "full", "random", "urandom", "tty")

_libc = ctypes.CDLL(None, use_errno=True)


def _errcheck(rc, what):
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"{what}: {os.strerror(err)}")


def _prctl(option, arg2=0):
    _errcheck(_libc.prctl(ctypes.c_int(option), ctypes.c_ulong(arg2), ctypes.c_ulong(0),
                          ctypes.c_ulong(0), ctypes.c_ulong(0)), f"prctl({option})")


def _mount(source, target, fstype, flags, data=None):
    _errcheck(_libc.mount(source.encode() if source else None, target.encode(),
                          fstype.encode() if fstype else None, ctypes.c_ulong(flags),
                          data.encode() if data else None), f"mount {fstype or source} on {target}")


def _umount_detach(target):
    _errcheck(_libc.umount2(target.encode(), ctypes.c_int(MNT_DETACH)), f"umount {target}")


def _pivot_root(new_root, put_old):
    nr = _PIVOT_ROOT_NR.get(platform.machine())
    if nr is None:
        raise OSError(0, f"pivot_root syscall number unknown for {platform.machine()}")
    _errcheck(_libc.syscall(ctypes.c_long(nr), new_root.encode(), put_old.encode()), "pivot_root")


class _Status:
    def __init__(self, fd):
        self.fd = fd

    def emit(self, **event):
        try:
            os.write(self.fd, (json.dumps(event, sort_keys=True) + "\n").encode())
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


# ----------------------------------------------------------------------------- filesystem

def _unescape(field):
    return field.encode().decode("unicode_escape").encode("latin-1").decode("utf-8", "replace")


def _mounts_under(prefix):
    """Mount points at or below ``prefix`` (from /proc/self/mountinfo)."""
    prefix = prefix.rstrip("/") or "/"
    out = []
    with open("/proc/self/mountinfo") as fh:
        for line in fh:
            mp = _unescape(line.split()[4])
            if mp == prefix or mp.startswith(prefix + "/"):
                out.append(mp)
    return out


def _remount_readonly(target):
    """Make every mount at/below ``target`` read-only, nosuid, nodev, keeping locked flags."""
    for mp in _mounts_under(target):
        try:
            current = os.statvfs(mp).f_flag
        except OSError:
            continue
        flags = MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV
        for st, ms in _ST_TO_MS:
            if current & st:
                flags |= ms
        _mount(None, mp, None, flags)


def _mkdirs(path, mode=0o755):
    os.makedirs(path, mode=mode, exist_ok=True)


def _bind_readonly(root, host_path):
    dest = root + host_path
    if os.path.islink(host_path):
        _mkdirs(os.path.dirname(dest))
        if not os.path.lexists(dest):
            os.symlink(os.readlink(host_path), dest)
        return
    if os.path.isdir(host_path):
        _mkdirs(dest)
    else:
        _mkdirs(os.path.dirname(dest))
        if not os.path.exists(dest):
            open(dest, "w").close()
    # Mount at the resolved place inside the new root (a symlink in the new root, such as
    # /lib -> usr/lib, must neither escape it nor hide the mount from the read-only pass).
    real = os.path.realpath(dest)
    if real != root and not real.startswith(root + "/"):
        raise OSError(0, f"bind target escapes the sandbox root: {host_path} -> {real}")
    _mount(host_path, real, None, MS_BIND | MS_REC)
    _remount_readonly(real)


def _build_root(cfg):
    lim = cfg["limits"]
    root = cfg["root"]
    _mount("tmpfs", root, "tmpfs", MS_NOSUID | MS_NODEV, f"size={int(lim['rootfs_bytes'])},mode=0755")
    # bounded /tmp holding HOME/TMPDIR; mounted first so read-only binds below /tmp sit on it
    _mkdirs(root + "/tmp")
    _mount("tmpfs", root + "/tmp", "tmpfs", MS_NOSUID | MS_NODEV,
           f"size={int(lim['scratch_bytes'])},nr_inodes={int(lim['scratch_inodes'])},mode=1777")
    for path in cfg["readonly_paths"]:
        if os.path.lexists(path):
            _bind_readonly(root, path)
    # Mask every entry the parent found not world-readable (see _private_entries).
    empty = root + "/.aios-masked"
    with open(empty, "w"):
        pass
    os.chmod(empty, 0o444)
    for mask in cfg.get("masks", []):
        target = os.path.realpath(root + mask["path"])
        if target != root and not target.startswith(root + "/"):
            raise OSError(0, f"mask target escapes the sandbox root: {mask['path']}")
        if mask["kind"] == "dir":
            _mount("tmpfs", target, "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                   "size=4096,nr_inodes=2,mode=0555")
        else:
            _mount(empty, target, None, MS_BIND)
            _remount_readonly(target)
    # Synthetic identity files: the host's /etc is never bound as a whole.
    ident = cfg["identity"]
    _mkdirs(root + "/etc")
    for name, content in (
            ("passwd", f"aios-worker:x:{ident['uid']}:{ident['gid']}:AIOS worker sandbox:{cfg['home']}:/bin/sh\n"),
            ("group", f"aios-worker:x:{ident['gid']}:\n"),
            ("hosts", "127.0.0.1 localhost\n::1 localhost\n"),
            ("nsswitch.conf", "passwd: files\ngroup: files\nhosts: files\n")):
        with open(f"{root}/etc/{name}", "w") as fh:
            fh.write(content)
    # private /proc of the new PID namespace
    _mkdirs(root + "/proc")
    _mount("proc", root + "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC)
    # minimal /dev
    dev = root + "/dev"
    _mkdirs(dev)
    _mount("tmpfs", dev, "tmpfs", MS_NOSUID | MS_NOEXEC, "size=65536,nr_inodes=64,mode=0755")
    for name in DEVICES:
        if os.path.exists("/dev/" + name):
            open(f"{dev}/{name}", "w").close()
            _mount("/dev/" + name, f"{dev}/{name}", None, MS_BIND)
    for name, target in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"),
                         ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")):
        os.symlink(target, f"{dev}/{name}")
    _mkdirs(dev + "/shm")
    _mount("tmpfs", dev + "/shm", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
           f"size={int(lim['shm_bytes'])},nr_inodes=4096,mode=1777")
    _mkdirs(root + cfg["home"], 0o700)
    # worktree: overlay; writes land in a bounded tmpfs that dies with the mount namespace
    work = cfg["cwd"]
    upper_mnt = root + "/.aios-upper"
    _mkdirs(upper_mnt)
    _mount("tmpfs", upper_mnt, "tmpfs", MS_NOSUID | MS_NODEV,
           f"size={int(lim['workspace_write_bytes'])},nr_inodes={int(lim['workspace_write_inodes'])},mode=0755")
    _mkdirs(upper_mnt + "/upper")
    _mkdirs(upper_mnt + "/work")
    _mkdirs(root + work)
    base = f"lowerdir={work},upperdir={upper_mnt}/upper,workdir={upper_mnt}/work"
    errors = []
    for extra in (",userxattr", ""):
        try:
            _mount("overlay", root + work, "overlay", MS_NOSUID | MS_NODEV, base + extra)
            break
        except OSError as exc:
            errors.append(str(exc))
    else:
        raise OSError(0, f"worktree overlay unavailable: {errors}")
    _umount_detach(upper_mnt)  # the overlay keeps its upper layer; the path disappears
    os.rmdir(upper_mnt)
    # switch root and drop the host tree entirely
    os.chdir(root)
    _pivot_root(".", ".")
    _umount_detach(".")
    os.chdir("/")
    _mount(None, "/", None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV)
    # Defence in depth: every mount except the bounded writable set must now be read-only.
    writable = {"/tmp", "/dev", "/dev/shm", "/proc", work} | {"/dev/" + d for d in DEVICES}
    for mp in _mounts_under("/"):
        if mp in writable or mp.startswith("/proc/"):
            continue
        if not os.statvfs(mp).f_flag & 1:
            raise OSError(0, f"sandbox mount {mp} is writable")


def _loopback_up():
    import fcntl
    siocgifflags, siocsifflags, iff_up = 0x8913, 0x8914, 0x1
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        req = fcntl.ioctl(s.fileno(), siocgifflags, struct.pack("16sh14x", b"lo", 0))
        flags = struct.unpack("16sh14x", req)[1]
        fcntl.ioctl(s.fileno(), siocsifflags, struct.pack("16sh14x", b"lo", flags | iff_up))


def _init_main(cfg, status):
    """PID 1 of the sandbox namespace."""
    netns = not cfg.get("allow_network")
    os.unshare(os.CLONE_NEWNS | os.CLONE_NEWIPC | (os.CLONE_NEWNET if netns else 0))
    _mount(None, "/", None, MS_REC | MS_PRIVATE)
    if netns:
        _loopback_up()
    _build_root(cfg)
    visible = sorted(int(d) for d in os.listdir("/proc") if d.isdigit())
    if visible != [1]:
        raise RuntimeError(f"fresh /proc shows foreign processes: {visible[:8]}")
    interfaces = sorted(name for _, name in socket.if_nameindex())
    if netns and interfaces != ["lo"]:
        raise RuntimeError(f"network namespace has unexpected interfaces: {interfaces}")
    status.emit(event="ready", proc_visible=visible, interfaces=interfaces,
                root_entries=sorted(os.listdir("/")))

    out_fd, err_fd, status_fd = cfg["stdout_fd"], cfg["stderr_fd"], cfg["status_fd"]
    lim = cfg["limits"]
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
