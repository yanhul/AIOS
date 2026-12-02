"""Per-execution isolation for the host-rootfs trusted-test sandbox (F7-02). Stdlib only.

The trusted-test launcher (``scripts/ci_repair_run_trusted_tests.py``) runs pytest on the host root
filesystem (it needs the host Python, site-packages and toolchains). Before this module, every
execution ran as the shared UID 65534 with the host ``/tmp`` visible and writable, so one candidate
could read, modify and plant files in another run's tree, in ``/tmp``/``/var/tmp``/``/dev/shm``/
``/run/lock`` and in the per-UID kernel keyring, and read the runner's checkout.

This module is executed as ``python -I run_isolation.py <config-json> -- <argv...>`` by root INSIDE
``unshare --mount --net --pid --mount-proc --fork`` and, before dropping privileges:

1. makes every mount private (nothing propagates back to the host);
2. mounts fresh, size-limited tmpfs over ``/tmp``, ``/var/tmp``, ``/dev/shm`` and ``/run`` (host
   content there -- other runs, sockets, planted files -- becomes invisible) and binds back only this
   execution's own directories (read-write) and the oracle directory (read-only);
3. hides the configured runner paths (checkout, runner temp) under empty read-only tmpfs;
4. remounts EVERY other mount read-only and then verifies from ``/proc/self/mountinfo`` that the only
   writable mounts are the ones it created (fail closed otherwise);
5. joins a new anonymous session keyring and installs a seccomp filter denying ``add_key``,
   ``request_key`` and ``keyctl`` (the user keyring is per UID and survives across namespaces);
6. changes into the configured working directory and ``exec``s the given argv (``setpriv`` to the
   execution's dedicated UID/GID).

``allocate_ids`` picks a UID/GID that no passwd/group entry and no running process uses; the launcher
gives each execution its own. Any failure exits non-zero before the argv runs: the run is UNKNOWN.
"""
from __future__ import annotations

import ctypes
import json
import os
import secrets
import struct
import sys

MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 32, 4096, 16384, 1 << 18
ST_FLAGS = {"nosuid": MS_NOSUID, "nodev": MS_NODEV, "noexec": MS_NOEXEC}
SHARED_TMP = ("/tmp", "/var/tmp", "/dev/shm", "/run")
ID_RANGE = (1_100_000_000, 1_900_000_000)
EXIT_ISOLATION_FAILED = 125

# seccomp: deny the kernel keyring syscalls with EPERM, kill on an unexpected architecture.
_AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
_KEYRING_NR = {"x86_64": (248, 249, 250), "aarch64": (217, 218, 219)}
_X32_BIT = 0x40000000
SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS = 0x7FFF0000, 0x00050000, 0x80000000
PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 38, 22, 2
KEYCTL_JOIN_SESSION_KEYRING = 1


class IsolationError(RuntimeError):
    pass


def _libc():
    lib = ctypes.CDLL(None, use_errno=True)
    lib.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
    return lib


def _mount(lib, src, dst, fstype, flags, data=None):
    rc = lib.mount(src.encode() if src else None, dst.encode(), fstype.encode() if fstype else None, flags,
                   data.encode() if data else None)
    if rc != 0:
        e = ctypes.get_errno()
        raise IsolationError(f"mount {dst}: {os.strerror(e)}")


def _bpf(code, jt, jf, k):
    return struct.pack("HBBI", code, jt, jf, k)


def keyring_seccomp_program(machine: str) -> bytes:
    """BPF: on the native arch deny add_key/request_key/keyctl (and every x32 syscall) with EPERM."""
    if machine not in _AUDIT_ARCH:
        raise IsolationError(f"no seccomp policy for architecture {machine}")
    LD_W_ABS, JEQ_K, JGE_K, RET_K = 0x20, 0x15, 0x35, 0x06
    nrs = _KEYRING_NR[machine]
    deny = SECCOMP_RET_ERRNO | 1  # EPERM
    prog = [_bpf(LD_W_ABS, 0, 0, 4),                                   # seccomp_data.arch
            _bpf(JEQ_K, 1, 0, _AUDIT_ARCH[machine]),
            _bpf(RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
            _bpf(LD_W_ABS, 0, 0, 0)]                                   # seccomp_data.nr
    if machine == "x86_64":
        prog.append(_bpf(JGE_K, len(nrs) + 1, 0, _X32_BIT))          # any x32 syscall -> deny
    for i, nr in enumerate(nrs):
        prog.append(_bpf(JEQ_K, len(nrs) - i, 0, nr))
    prog += [_bpf(RET_K, 0, 0, SECCOMP_RET_ALLOW), _bpf(RET_K, 0, 0, deny)]
    return b"".join(prog)


def install_keyring_seccomp(lib=None) -> None:
    lib = lib or _libc()
    prog = keyring_seccomp_program(os.uname().machine)
    buf = ctypes.create_string_buffer(prog)

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    fprog = SockFprog(len(prog) // 8, ctypes.addressof(buf))
    if lib.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise IsolationError("PR_SET_NO_NEW_PRIVS failed")
    if lib.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0) != 0:
        raise IsolationError(f"seccomp filter: {os.strerror(ctypes.get_errno())}")


def _used_ids() -> set[int]:
    used = set()
    for name in ("/etc/passwd", "/etc/group"):
        try:
            with open(name) as fh:
                used.update(int(line.split(":")[2]) for line in fh if line.count(":") >= 3
                            and line.split(":")[2].isdigit())
        except OSError:
            pass
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                with open(f"/proc/{pid}/status") as fh:
                    for line in fh:
                        if line.startswith(("Uid:", "Gid:")):
                            used.update(int(x) for x in line.split()[1:])
            except OSError:
                pass
    return used


def allocate_ids(count: int = 1) -> list[int]:
    """Distinct UIDs (also used as GIDs) unused by any account, group or process."""
    used, out = _used_ids(), []
    while len(out) < count:
        candidate = ID_RANGE[0] + secrets.randbelow(ID_RANGE[1] - ID_RANGE[0])
        if candidate not in used and candidate not in out:
            out.append(candidate)
    return out


def _mountinfo():
    """[(mount point, per-mount options set)] for the TOPMOST mount of each point (a mount stacked over
    another hides it entirely); mount points are octal-escaped in mountinfo."""
    top = {}
    with open("/proc/self/mountinfo") as fh:
        for line in fh:
            parts = line.split()
            point = parts[4].encode().decode("unicode_escape")
            top.pop(point, None)
            top[point] = set(parts[5].split(","))
    return list(top.items())


def isolate(cfg: dict) -> None:
    lib = _libc()
    if os.geteuid() != 0:
        raise IsolationError("isolation helper must start as root inside the namespace")
    _mount(lib, None, "/", None, MS_REC | MS_PRIVATE)
    binds = [(b["path"], bool(b["writable"])) for b in cfg["binds"]]
    fds = [(path, writable, os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)) for path, writable in binds]
    rw_points = set()
    size = int(cfg.get("tmp_bytes", 256 * 1024 * 1024))
    covered = [p for p in SHARED_TMP if os.path.isdir(p) and not os.path.islink(p)] + \
        [p for p in cfg.get("hide", []) if os.path.isdir(p)]
    lib.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
    for point, _ in reversed(_mountinfo()):  # detach what is mounted below a path about to be covered
        if any(point.startswith(c.rstrip("/") + "/") for c in covered):
            if lib.umount2(point.encode(), 2) != 0:  # MNT_DETACH
                raise IsolationError(f"cannot detach {point}: {os.strerror(ctypes.get_errno())}")
    for point in SHARED_TMP:
        if os.path.isdir(point) and not os.path.islink(point):
            mode = "0755" if point == "/run" else "1777"
            _mount(lib, "aios-private", point, "tmpfs", MS_NOSUID | MS_NODEV, f"size={size},mode={mode}")
            rw_points.add(point)
    for point in cfg.get("hide", []):
        if os.path.isdir(point):
            _mount(lib, "aios-hidden", point, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY,
                   "size=4k,nr_inodes=4,mode=0555")
    for path, writable, fd in fds:
        os.makedirs(path, mode=0o711, exist_ok=True)
        _mount(lib, f"/proc/self/fd/{fd}", path, None, MS_BIND)
        if writable:
            rw_points.add(path)
        else:
            _mount(lib, None, path, None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV)
        os.close(fd)
    for point, opts in reversed(_mountinfo()):
        if point in rw_points or "ro" in opts:
            continue
        keep = sum(flag for name, flag in ST_FLAGS.items() if name in opts)
        try:
            _mount(lib, None, point, None, MS_REMOUNT | MS_BIND | MS_RDONLY | keep)
        except IsolationError:
            if point.startswith("/proc"):
                continue  # verified below: anything still writable outside /proc fails closed
            raise
    writable = sorted(p for p, opts in _mountinfo() if "rw" in opts and p not in rw_points
                      and not p.startswith("/proc"))
    if writable:
        raise IsolationError(f"mounts still writable inside the sandbox: {writable[:5]}")
    if lib.syscall(250 if os.uname().machine == "x86_64" else 219, KEYCTL_JOIN_SESSION_KEYRING, None) < 0:
        raise IsolationError("cannot join a fresh session keyring")
    install_keyring_seccomp(lib)
    os.chdir(cfg["cwd"])


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 3 or argv[1] != "--":
        print("usage: run_isolation.py <config-json> -- argv...", file=sys.stderr)
        return EXIT_ISOLATION_FAILED
    try:
        cfg = json.loads(argv[0])
        isolate(cfg)
    except (IsolationError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"AIOS-ISOLATION-FAILED: {exc}", file=sys.stderr)
        return EXIT_ISOLATION_FAILED
    os.execvp(argv[2], argv[2:])
    return EXIT_ISOLATION_FAILED  # not reached


if __name__ == "__main__":
    raise SystemExit(main())
