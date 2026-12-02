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
import fcntl
import json
import os
import secrets
import select
import signal
import stat
import struct
import sys
import time

MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 32, 4096, 16384, 1 << 18
ST_FLAGS = {"nosuid": MS_NOSUID, "nodev": MS_NODEV, "noexec": MS_NOEXEC}
SHARED_TMP = ("/tmp", "/var/tmp", "/dev/shm", "/run")
ID_RANGE = (1_100_000_000, 1_900_000_000)
EXIT_ISOLATION_FAILED = 125
LEASE_DIR = "/var/lib/aios/uid-leases"  # root-owned, 0700; a leased UID is never handed out again
LOCK_DIR = "/run/aios-cgroup-locks"     # root-owned, 0700; flock held by the live owner of a run cgroup
LEASE_TTL = 3600.0
_TOKEN_CHARS = set("0123456789abcdef")
NAMESPACES = ("ipc", "mnt", "net", "pid", "uts")  # each must differ from the host's (verified)
CGROUP_ROOT = "/sys/fs/cgroup"
# Ceilings: a caller may request smaller limits, never larger ones (and never none).
MAX_PIDS, MAX_MEMORY = 4096, 8 * 1024 ** 3
DEFAULT_LIMITS = {"pids": 1024, "memory_bytes": 4 * 1024 ** 3, "fsize_bytes": 256 * 1024 ** 2,
                  "nofile": 4096, "tmp_bytes": 256 * 1024 ** 2}
PR_SET_PDEATHSIG = 1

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
    """Every UID/GID that is taken: accounts, groups, subordinate ranges, every credential slot of every
    process. Only absence is tolerated (a missing optional file, a process that exited meanwhile); any
    other error makes the inventory unknown and allocation is refused (never assume 'unused')."""
    used = set()
    for name in ("/etc/passwd", "/etc/group", "/etc/subuid", "/etc/subgid"):
        try:
            fh = open(name)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise IsolationError(f"cannot read {name}: {exc}") from exc
        with fh:
            for line in fh:
                parts = line.strip().split(":")
                if name.endswith(("subuid", "subgid")) and len(parts) == 3 and parts[1].isdigit() \
                        and parts[2].isdigit():
                    start, count = int(parts[1]), int(parts[2])
                    used.update(range(max(start, ID_RANGE[0]), min(start + count, ID_RANGE[1])))
                elif len(parts) >= 3 and parts[2].isdigit():
                    used.add(int(parts[2]))
    try:
        pids = [x for x in os.listdir("/proc") if x.isdigit()]
    except OSError as exc:
        raise IsolationError(f"cannot enumerate processes: {exc}") from exc
    for pid in pids:
        try:
            with open(f"/proc/{pid}/status") as fh:
                lines = [ln for ln in fh if ln.startswith(("Uid:", "Gid:"))]
        except (FileNotFoundError, ProcessLookupError):
            continue  # exited between listing and reading
        except OSError as exc:
            raise IsolationError(f"cannot read credentials of process {pid}: {exc}") from exc
        if len(lines) != 2:
            raise IsolationError(f"process {pid} credentials are unreadable")
        for ln in lines:
            used.update(int(x) for x in ln.split()[1:])
    return used


def _lease_dir(path: str) -> str:
    """The lease registry must be a root-owned directory nobody else can write (or a caller could
    pre-create lease files and steer allocation)."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise IsolationError(f"UID lease registry {path} must be a root-owned, non-group/other-writable directory")
    return path


def _token(owner) -> str:
    if not isinstance(owner, str) or not 16 <= len(owner) <= 64 or not set(owner) <= _TOKEN_CHARS:
        raise IsolationError("lease owner must be a 16..64-hex-digit run token")
    return owner


def lease_ids(count: int = 1, lease_dir: str | None = None, *, owner: str, ttl: float = LEASE_TTL) -> list[int]:
    """Atomically lease ``count`` UIDs (also used as GIDs) to ``owner`` (a run token): unused by any
    account, group, subordinate ID range or running process, and never leased before (``O_CREAT|O_EXCL``
    in a root-owned registry, so concurrent allocators cannot obtain the same ID). Leases are never
    released or reissued; they expire if not consumed within ``ttl`` seconds."""
    if os.geteuid() != 0:
        raise IsolationError("UID leases require root")
    owner = _token(owner)
    d = _lease_dir(lease_dir or LEASE_DIR)
    used, out = _used_ids(), []
    for _ in range(10000):
        if len(out) == count:
            return out
        candidate = ID_RANGE[0] + secrets.randbelow(ID_RANGE[1] - ID_RANGE[0])
        if candidate in used or candidate in out:
            continue
        try:
            fd = os.open(os.path.join(d, str(candidate)), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "w") as fh:
            fh.write(json.dumps({"owner": owner, "expires": time.time() + float(ttl), "pid": os.getpid()}))
        out.append(candidate)
    raise IsolationError("could not lease fresh UIDs")


def _read_record(path: str) -> dict:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd) as fh:
        rec = json.loads(fh.read(4096))
    if not isinstance(rec, dict):
        raise ValueError("malformed lease record")
    return rec


def _check_uid(uid) -> int:
    if not isinstance(uid, int) or isinstance(uid, bool) or not ID_RANGE[0] <= uid < ID_RANGE[1]:
        raise IsolationError(f"UID {uid!r} is not from the dedicated allocation range")
    return uid


def consume_lease(uid: int, owner: str, lease_dir: str | None = None) -> None:
    """Single, atomic transition leased -> used, at the execution boundary. Refused unless ``uid`` is from
    the allocation range, was leased to exactly ``owner``, has not expired and was never used."""
    owner = _token(owner)
    d = _lease_dir(lease_dir or LEASE_DIR)
    _check_uid(uid)
    try:
        rec = _read_record(os.path.join(d, str(uid)))
    except FileNotFoundError as exc:
        raise IsolationError(f"UID {uid} was not leased by the allocator") from exc
    except (OSError, ValueError) as exc:
        raise IsolationError(f"UID {uid} lease record unreadable: {exc}") from exc
    if rec.get("owner") != owner:
        raise IsolationError(f"UID {uid} is leased to another run")
    if not isinstance(rec.get("expires"), (int, float)) or time.time() > rec["expires"]:
        raise IsolationError(f"UID {uid} lease has expired")
    try:
        fd = os.open(os.path.join(d, f"{uid}.used"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError as exc:
        raise IsolationError(f"UID {uid} was already used by another run") from exc
    with os.fdopen(fd, "w") as fh:
        fh.write(json.dumps({"owner": owner, "time": time.time(), "pid": os.getpid()}))
    if uid in _used_ids():
        raise IsolationError(f"UID {uid} is in use")


def assert_consumed(uid: int, owner: str, lease_dir: str | None = None) -> None:
    """For a boundary that launches several processes of one run (supervisor): the UID must have been
    consumed by exactly this run's token."""
    owner = _token(owner)
    d = _lease_dir(lease_dir or LEASE_DIR)
    _check_uid(uid)
    try:
        rec = _read_record(os.path.join(d, f"{uid}.used"))
    except (OSError, ValueError) as exc:
        raise IsolationError(f"UID {uid} was not consumed by this run: {exc}") from exc
    if rec.get("owner") != owner:
        raise IsolationError(f"UID {uid} was consumed by another run")


def _unescape(field: str) -> str:
    """mountinfo octal escapes (\\040 etc.) over the raw UTF-8 bytes of the path."""
    raw = field.encode("utf-8", "surrogateescape")
    out, i = bytearray(), 0
    while i < len(raw):
        if raw[i:i + 1] == b"\\" and raw[i + 1:i + 4].isdigit() and len(raw[i + 1:i + 4]) == 3:
            out.append(int(raw[i + 1:i + 4], 8))
            i += 4
        else:
            out.append(raw[i])
            i += 1
    return out.decode("utf-8", "surrogateescape")


def _mountinfo():
    """[(mount point, per-mount options set)] for the TOPMOST mount of each point (a mount stacked over
    another hides it entirely)."""
    top = {}
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as fh:
        for line in fh:
            parts = line.split()
            point = _unescape(parts[4])
            top.pop(point, None)
            top[point] = set(parts[5].split(","))
    return list(top.items())


def _is_proc(point: str) -> bool:
    return point == "/proc" or point.startswith("/proc/")


def _limits(cfg) -> dict:
    lim = dict(DEFAULT_LIMITS)
    for k, v in (cfg.get("limits") or {}).items():
        if k not in lim or not isinstance(v, int) or isinstance(v, bool) or v <= 0:
            raise IsolationError(f"invalid limit {k}={v!r}")
        lim[k] = min(v, lim[k])  # the defaults are ceilings: a caller can only tighten them
    return lim


def _write(path, value):
    with open(path, "w") as fh:
        fh.write(str(value))


_LOCK_FDS: list[int] = []


def _lock_dir() -> str:
    os.makedirs(LOCK_DIR, mode=0o700, exist_ok=True)
    st = os.lstat(LOCK_DIR)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o077:
        raise IsolationError(f"{LOCK_DIR} must be a root-owned 0700 directory")
    return LOCK_DIR


def make_cgroup(token: str, lim: dict) -> list[str]:
    """A run cgroup with pids and memory limits; the calling process joins it (descendants inherit).
    Ownership: an exclusive flock on LOCK_DIR/<token> is taken BEFORE the cgroup exists and held for the
    helper's lifetime (O_CLOEXEC: never inherited by the candidate). A sweeper may only touch a run
    cgroup whose lock it can take, i.e. whose owner is dead."""
    _token(token)
    # read-only fd: flock works on it, and no file stays open for writing on a mount we remount read-only
    fd = os.open(os.path.join(_lock_dir(), token), os.O_RDONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    _LOCK_FDS.append(fd)
    paths = []

    if os.path.exists(os.path.join(CGROUP_ROOT, "cgroup.controllers")):
        enabled = open(os.path.join(CGROUP_ROOT, "cgroup.subtree_control")).read().split()
        for ctrl in ("memory", "pids"):
            if ctrl not in enabled:
                _write(os.path.join(CGROUP_ROOT, "cgroup.subtree_control"), "+" + ctrl)
        path = os.path.join(CGROUP_ROOT, f"aios-run-{token}")
        os.mkdir(path, 0o700)
        paths.append(path)
        _write(os.path.join(path, "pids.max"), lim["pids"])
        _write(os.path.join(path, "memory.max"), lim["memory_bytes"])
        if os.path.exists(os.path.join(path, "memory.swap.max")):
            _write(os.path.join(path, "memory.swap.max"), 0)
    else:
        for ctrl in ("pids", "memory"):
            base = os.path.join(CGROUP_ROOT, ctrl)
            if not os.path.isdir(base):
                raise IsolationError(f"cgroup controller {ctrl} unavailable")
            path = os.path.join(base, f"aios-run-{token}")
            os.mkdir(path, 0o700)
            paths.append(path)
        _write(os.path.join(paths[0], "pids.max"), lim["pids"])
        _write(os.path.join(paths[1], "memory.limit_in_bytes"), lim["memory_bytes"])
        if os.path.exists(os.path.join(paths[1], "memory.memsw.limit_in_bytes")):
            try:
                _write(os.path.join(paths[1], "memory.memsw.limit_in_bytes"), lim["memory_bytes"])
            except OSError:
                pass
    for path in paths:
        _write(os.path.join(path, "cgroup.procs"), 0)  # this process; children inherit
    mine = open("/proc/self/cgroup").read()
    if any(os.path.basename(p) not in mine for p in paths):
        raise IsolationError("isolation helper did not enter its run cgroup")
    return paths


def _exists_dir(path: str) -> bool:
    """True/False for a directory; any error other than absence propagates (never read as 'absent')."""
    try:
        return stat.S_ISDIR(os.stat(path).st_mode)
    except FileNotFoundError:
        return False


def _cgroup_paths(token: str) -> list[str]:
    return [p for p in (os.path.join(CGROUP_ROOT, f"aios-run-{token}"),
                        os.path.join(CGROUP_ROOT, "pids", f"aios-run-{token}"),
                        os.path.join(CGROUP_ROOT, "memory", f"aios-run-{token}")) if _exists_dir(p)]


def _empty_and_remove(path: str, deadline: float) -> str:
    """Kill every member, wait (bounded) until the kernel reports the cgroup empty, rmdir it.
    'removed' (rmdir succeeded: the kernel only removes an EMPTY cgroup), 'gone' (already absent),
    'leaked' (members remain at the deadline or rmdir refused) or 'unreadable'."""
    try:
        if os.path.exists(os.path.join(path, "cgroup.kill")):
            _write(os.path.join(path, "cgroup.kill"), 1)
        while True:
            try:
                members = open(os.path.join(path, "cgroup.procs")).read().split()
            except FileNotFoundError:
                return "gone"
            for pid in members:
                try:
                    os.kill(int(pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
            if not members:
                try:
                    os.rmdir(path)
                    return "removed"
                except FileNotFoundError:
                    return "gone"
                except OSError:
                    if time.monotonic() > deadline:
                        return "leaked"
            elif time.monotonic() > deadline:
                return "leaked"
            select.select([], [], [], 0.02)  # killed tasks are torn down asynchronously; bounded by deadline
    except (OSError, ValueError):
        return "unreadable"


def _clean_token(token: str, *, blocking: bool) -> str:
    """Owner-verified cleanup of one run cgroup: 'clean' | 'in_use' | 'leaked' | 'unreadable' | 'unverified'."""
    lock = os.path.join(LOCK_DIR, token)
    try:
        fd = os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except FileNotFoundError:
        # No lock: fully cleaned already (no cgroup left), or a cgroup without a provable owner.
        try:
            return "clean" if not _cgroup_paths(token) else "unverified"
        except OSError:
            return "unreadable"
    except OSError:
        return "unreadable"
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        except BlockingIOError:
            return "in_use"  # a live helper holds it: never touched
        deadline = time.monotonic() + 10
        try:
            results = [_empty_and_remove(p, deadline) for p in _cgroup_paths(token)]
            if "leaked" in results:
                return "leaked"
            if "unreadable" in results:
                return "unreadable"
            if _cgroup_paths(token):
                return "unverified"
        except OSError:
            return "unreadable"
        os.unlink(lock)  # only after every controller directory is proven gone
        return "clean"
    finally:
        os.close(fd)


def remove_cgroups(token: str) -> list[str]:
    """Runner side, after its helper exited (lock released): returns [] only if cleanup is proven."""
    _token(token)
    state = _clean_token(token, blocking=True)
    return [] if state == "clean" else [f"aios-run-{token}: {state}"]


def sweep_stale_cgroups() -> dict:
    """Crash recovery. Every aios-run-* cgroup is classified: 'removed' (owner dead, emptied, rmdir proven),
    'in_use' (owner alive: untouched), 'leaked' (members survive), 'unreadable', 'unverified' (no provable
    owner). Only the first two are safe; anything else must stop new sandboxed runs (fail closed)."""
    out = {"removed": [], "in_use": [], "leaked": [], "unreadable": [], "unverified": []}
    tokens = set()
    # Discovery: a controller hierarchy that is absent is fine; one that exists but cannot be listed
    # means unknown residue, which is never reported as clean.
    for root in (CGROUP_ROOT, os.path.join(CGROUP_ROOT, "pids"), os.path.join(CGROUP_ROOT, "memory")):
        try:
            names = os.listdir(root)
        except FileNotFoundError:
            continue
        except OSError as exc:
            out["unreadable"].append(f"{root}: {exc.strerror}")
            continue
        tokens.update(n[len("aios-run-"):] for n in names if n.startswith("aios-run-"))
    try:
        tokens.update(os.listdir(LOCK_DIR))
    except FileNotFoundError:
        pass
    except OSError as exc:
        out["unreadable"].append(f"{LOCK_DIR}: {exc.strerror}")
    for token in sorted(tokens):
        if not (16 <= len(token) <= 64 and set(token) <= _TOKEN_CHARS):
            out["unverified"].append(token)
            continue
        state = _clean_token(token, blocking=False)
        out["removed" if state == "clean" else state].append(token)
    return out


def _status(pid) -> dict:
    out = {}
    with open(f"/proc/{pid}/status") as fh:
        for line in fh:
            k, _, v = line.partition(":")
            out[k] = v.split()
    return out


def verify_child(pid: int, uid: int) -> list[str]:
    """Checked from OUTSIDE the candidate before it may exec: credentials, capabilities, no_new_privs,
    seccomp filter."""
    st, problems = _status(pid), []
    if st.get("Uid") != [str(uid)] * 4 or st.get("Gid") != [str(uid)] * 4:
        problems.append(f"credentials {st.get('Uid')} {st.get('Gid')}")
    if st.get("Groups", []) != []:
        problems.append("supplementary groups present")
    for cap in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        if int(st.get(cap, ["1"])[0], 16) != 0:
            problems.append(f"{cap} not empty")
    if st.get("NoNewPrivs") != ["1"]:
        problems.append("no_new_privs not set")
    if st.get("Seccomp") != ["2"]:
        problems.append("keyring seccomp filter not installed")
    return problems


def isolate_mounts(cfg: dict) -> None:
    lib = _libc()
    if os.geteuid() != 0:
        raise IsolationError("isolation helper must start as root inside the namespace")
    _mount(lib, None, "/", None, MS_REC | MS_PRIVATE)
    binds = [(b["path"], bool(b["writable"])) for b in cfg["binds"]]
    fds = [(path, writable, os.open(path, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)) for path, writable in binds]
    rw_points = set()
    size = _limits(cfg)["tmp_bytes"]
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
            if _is_proc(point):
                continue  # procfs of this PID namespace; verified below: anything else fails closed
            raise
    writable = sorted(p for p, opts in _mountinfo() if "rw" in opts and p not in rw_points
                      and not _is_proc(p))
    if writable:
        raise IsolationError(f"mounts still writable inside the sandbox: {writable[:5]}")


def _check_namespaces(cfg) -> None:
    host = cfg.get("host_namespaces") or {}
    for ns in NAMESPACES:
        mine = os.readlink(f"/proc/self/ns/{ns}")
        if not host.get(ns) or mine == host[ns]:
            raise IsolationError(f"{ns} namespace is not private (host {host.get(ns)!r}, here {mine!r})")


def _child(cfg, lim, argv, ready_w, go_r) -> None:
    """Fork child: drop to the execution UID, lock it down, report, wait for release, exec."""
    import resource
    lib = _libc()
    try:
        lib.prctl(PR_SET_PDEATHSIG, signal.SIGKILL, 0, 0, 0)
        if os.getppid() != 1:
            os._exit(EXIT_ISOLATION_FAILED)  # the supervisor died before registration
        if lib.syscall(250 if os.uname().machine == "x86_64" else 219, KEYCTL_JOIN_SESSION_KEYRING, None) < 0:
            raise IsolationError("cannot join a fresh session keyring")
        for res, value in ((resource.RLIMIT_FSIZE, lim["fsize_bytes"]), (resource.RLIMIT_CORE, 0),
                           (resource.RLIMIT_NOFILE, lim["nofile"]), (resource.RLIMIT_NPROC, lim["pids"])):
            resource.setrlimit(res, (value, value))
        uid = int(cfg["uid"])
        os.setgroups([])
        os.setresgid(uid, uid, uid)
        os.setresuid(uid, uid, uid)
        install_keyring_seccomp(lib)  # also sets no_new_privs
        os.chdir(cfg["cwd"])
        os.write(ready_w, b"R")
        if os.read(go_r, 1) != b"G":
            os._exit(EXIT_ISOLATION_FAILED)
        os.execvp(argv[0], argv)
    except BaseException as exc:  # noqa: B902 - never run the candidate on any failure
        try:
            os.write(ready_w, b"F" + str(exc)[:300].encode("utf-8", "replace"))
        finally:
            os._exit(EXIT_ISOLATION_FAILED)


def supervise(cfg: dict, argv: list[str]) -> int:
    """PID 1 of the namespace. Returns the candidate's exit status. The candidate and every descendant
    die when this process exits (PID-namespace teardown), which happens when the candidate exits, on the
    deadline, or as soon as the runner is gone: the runner holds the only read ends of our stdout/stderr,
    so its death (even SIGKILL, even before we start) shows as POLLERR on those write ends."""
    if os.getpid() != 1:
        raise IsolationError("isolation helper must be PID 1 of a new PID namespace")
    _check_namespaces(cfg)
    lim = _limits(cfg)
    token = _token(cfg.get("cgroup_token"))
    # F7-02: the execution boundary consumes the UID lease (atomic, single use, owner = this execution).
    consume_lease(cfg["uid"], token)
    make_cgroup(token, lim)
    isolate_mounts(cfg)
    ready_r, ready_w = os.pipe()
    go_r, go_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(ready_r)
        os.close(go_w)
        _child(cfg, lim, argv, ready_w, go_r)
    os.close(ready_w)
    os.close(go_r)
    msg = os.read(ready_r, 512)
    if msg != b"R":
        raise IsolationError(f"candidate setup failed: {msg[1:].decode('utf-8', 'replace')}")
    problems = verify_child(pid, int(cfg["uid"]))
    if problems:
        os.kill(pid, signal.SIGKILL)
        raise IsolationError(f"candidate not confined: {problems}")
    os.write(go_w, b"G")
    os.close(go_w)
    watch = select.poll()
    for fd in (1, 2):
        watch.register(fd, select.POLLERR | select.POLLHUP)
    deadline = time.monotonic() + float(cfg.get("timeout", 3600)) + 30
    while True:
        try:
            done, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return EXIT_ISOLATION_FAILED
        if done == pid:
            return os.waitstatus_to_exitcode(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status)
        if any(ev & (select.POLLERR | select.POLLHUP) for _, ev in watch.poll(200)):
            print("AIOS-ISOLATION: runner is gone; terminating the candidate", file=sys.stderr)
            return 137
        if time.monotonic() > deadline:
            return 137


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["--remove-cgroup"] and len(argv) == 2:
        left = remove_cgroups(argv[1])
        print(json.dumps({"left": left}))
        return 0 if not left else EXIT_ISOLATION_FAILED
    if argv[:1] in (["--consume"], ["--assert-consumed"]) and len(argv) == 3 and argv[1].isdigit():
        try:
            (consume_lease if argv[0] == "--consume" else assert_consumed)(int(argv[1]), argv[2])
            return 0
        except (IsolationError, OSError) as exc:
            print(f"AIOS-ISOLATION-FAILED: {exc}", file=sys.stderr)
            return EXIT_ISOLATION_FAILED
    if argv[:1] == ["--sweep-cgroups"]:
        res = sweep_stale_cgroups()
        print(json.dumps(res, sort_keys=True))
        return 0 if not (res["leaked"] or res["unreadable"] or res["unverified"]) else EXIT_ISOLATION_FAILED
    if argv[:1] == ["--lease"]:
        try:
            print(json.dumps(lease_ids(int(argv[1]), owner=argv[2])))
            return 0
        except (IsolationError, OSError, ValueError, IndexError) as exc:
            print(f"AIOS-ISOLATION-FAILED: {exc}", file=sys.stderr)
            return EXIT_ISOLATION_FAILED
    if len(argv) < 3 or argv[1] != "--":
        print("usage: run_isolation.py <config-json> -- argv...", file=sys.stderr)
        return EXIT_ISOLATION_FAILED
    try:
        cfg = json.loads(argv[0])
        code = supervise(cfg, argv[2:])
    except (IsolationError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"AIOS-ISOLATION-FAILED: {exc}", file=sys.stderr)
        return EXIT_ISOLATION_FAILED
    sys.stdout.flush()
    os._exit(code & 0xFF)  # PID 1 exiting kills every remaining process of the namespace


if __name__ == "__main__":
    raise SystemExit(main())
