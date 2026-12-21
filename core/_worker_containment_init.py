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
* identity: the user namespace maps ns id 0 (supervisor, init: setup only) to the caller and
  ns id WORKER to a host id that owns nothing; the parent writes both maps from outside and
  reads them back. The command drops every supplementary group and capability and runs as
  WORKER, so the kernel grants it only the "other" bits of any host inode at each open().
* filesystem: init builds a new root (tmpfs) holding only read-only binds of the toolchain
  paths the parent lists (entries private at start additionally masked), a private /proc, a
  minimal /dev, bounded tmpfs /tmp and /dev/shm, and a snapshot copy of the worktree in a
  bounded tmpfs owned by WORKER (discarded); then pivot_root and detach the host root. Nothing
  else of the host filesystem is reachable.
* network: a fresh network namespace with only loopback, unless the caller allows network.
* members cannot raise rlimits, remount, or regain capabilities (bounding set dropped,
  no_new_privs) and cannot address the supervisor or any host process.
"""
import ctypes
import errno
import json
import os
import platform
import resource
import signal
import socket
import stat as st_mod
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


def _read_id_map(kind):
    with open(f"/proc/self/{kind}_map") as fh:
        return [[int(x) for x in ln.split()] for ln in fh.read().splitlines() if ln.strip()]


def _check_id_maps(cfg):
    """The parent wrote the maps from outside; confirm from inside before going on."""
    for kind in ("uid", "gid"):
        got = _read_id_map(kind)
        if got != cfg["idmap"][kind]:
            raise RuntimeError(f"{kind}_map is {got}, expected {cfg['idmap'][kind]}")
    with open("/proc/self/setgroups") as fh:
        if fh.read().strip() != "allow":
            raise RuntimeError("setgroups is not 'allow'")
    if (os.getuid(), os.getgid()) != (0, 0):
        raise RuntimeError(f"setup identity is {os.getuid()}:{os.getgid()}, expected 0:0")


def _become_worker(worker_id):
    """Command child, after rlimits and the bounding-set drop: no groups, no caps, WORKER id."""
    os.setgroups([])
    os.setresgid(worker_id, worker_id, worker_id)
    os.setresuid(worker_id, worker_id, worker_id)  # non-zero uid: permitted/effective caps cleared
    if os.getresuid() != (worker_id,) * 3 or os.getresgid() != (worker_id,) * 3 or os.getgroups():
        raise RuntimeError(f"identity not dropped: {os.getresuid()} {os.getresgid()} {os.getgroups()}")
    with open("/proc/self/status") as fh:
        caps = {ln.split(":")[0]: int(ln.split()[1], 16) for ln in fh if ln.startswith("Cap")}
    if any(caps.get(k) for k in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")):
        raise RuntimeError(f"capabilities remain: {caps}")
    mapped = [line for line in _read_id_map("uid") if line[0] == worker_id]
    if len(mapped) != 1 or mapped[0][1] in (0,):
        raise RuntimeError(f"worker id {worker_id} not mapped to an unprivileged host id: {mapped}")


def _drop_capabilities():
    try:
        with open("/proc/sys/kernel/cap_last_cap") as fh:
            last = int(fh.read().strip())
    except OSError:
        last = 63
    for cap in range(last + 1):
        _prctl(PR_CAPBSET_DROP, cap)
    _prctl(PR_SET_NO_NEW_PRIVS, 1)


# --- R8-1: the worker may not create an unconnected AF_UNIX socket
#
# A pathname socket that the host binds inside a bound read-only tree while the worker runs is
# visible through the bind mount, and nothing about the mount stops a connect(). The mutability
# check (host side) keeps other principals from planting one, but host root and the caller can
# still create sockets there at any time. So the worker gets a seccomp filter: socket(AF_UNIX)
# is refused, socketpair(AF_UNIX) is allowed only for SOCK_STREAM (already connected; connect()
# and sendto() with an address then fail with EISCONN), and io_uring (which can create and
# connect sockets without passing through these syscalls) is refused. Non-native syscall ABIs
# (32-bit compat, x32) are refused outright. An unknown architecture refuses the run.
PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 22, 2
_SECCOMP_ARCH = {  # machine -> (AUDIT_ARCH, socket, socketpair, io_uring_setup/enter/register, x32 bit)
    "x86_64": (0xC000003E, 41, 53, (425, 426, 427), 0x40000000),
    "aarch64": (0xC00000B7, 198, 199, (425, 426, 427), None),
    "arm64": (0xC00000B7, 198, 199, (425, 426, 427), None),
    "riscv64": (0xC00000F3, 198, 199, (425, 426, 427), None),
}
_RET_ALLOW, _RET_EPERM = 0x7FFF0000, 0x00050000 | errno.EPERM
_LD_ABS, _JEQ, _JGE, _AND, _RET = 0x20, 0x15, 0x35, 0x54, 0x06
AF_UNIX_NR, SOCK_STREAM_NR, SOCK_TYPE_MASK = 1, 1, 0xF


def _unix_socket_filter(machine):
    if machine not in _SECCOMP_ARCH or sys.byteorder != "little":
        raise RuntimeError(f"no AF_UNIX seccomp filter for {machine}/{sys.byteorder}: refusing to run the worker")
    arch, nr_socket, nr_pair, nr_uring, x32 = _SECCOMP_ARCH[machine]
    prog = []  # entries: (code, jt-label, jf-label, k) with labels resolved below

    def op(code, k=0, jt=None, jf=None, label=None):
        prog.append([label, code, jt, jf, k])

    op(_LD_ABS, 4)                                   # seccomp_data.arch
    op(_JEQ, arch, None, "deny")
    op(_LD_ABS, 0)                                   # seccomp_data.nr
    if x32 is not None:
        op(_JGE, x32, "deny", None)
    op(_JEQ, nr_socket, "sock", None)
    op(_JEQ, nr_pair, "pair", None)
    for nr in nr_uring:
        op(_JEQ, nr, "deny", None)
    op(_RET, _RET_ALLOW)
    op(_LD_ABS, 16, label="sock")                    # args[0] low word: domain
    op(_JEQ, AF_UNIX_NR, "deny", None)
    op(_RET, _RET_ALLOW)
    op(_LD_ABS, 16, label="pair")
    op(_JEQ, AF_UNIX_NR, None, "allow")
    op(_LD_ABS, 24)                                  # args[1] low word: type | flags
    op(_AND, SOCK_TYPE_MASK)
    op(_JEQ, SOCK_STREAM_NR, "allow", "deny")
    op(_RET, _RET_ALLOW, label="allow")
    op(_RET, _RET_EPERM, label="deny")
    where = {e[0]: i for i, e in enumerate(prog) if e[0]}
    out = b""
    for i, (_label, code, jt, jf, k) in enumerate(prog):
        rel = [0 if t is None else where[t] - i - 1 for t in (jt, jf)]
        if any(not 0 <= r <= 255 for r in rel):
            raise RuntimeError("seccomp jump out of range")
        out += struct.pack("<HBBI", code, rel[0], rel[1], k)
    return out, len(prog)


def _install_unix_socket_filter():
    raw, count = _unix_socket_filter(platform.machine())
    buf = ctypes.create_string_buffer(raw, len(raw))

    class _Prog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fprog = _Prog(count, ctypes.addressof(buf))
    _errcheck(_libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0), "seccomp filter")
    with open("/proc/self/status") as fh:
        mode = [line.split()[1] for line in fh if line.startswith("Seccomp:")]
    if mode != ["2"]:
        raise RuntimeError(f"seccomp filter not in force: {mode}")
    try:
        socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close()
    except PermissionError:
        pass
    else:
        raise RuntimeError("AF_UNIX socket still creatable after the seccomp filter")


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
        current = os.statvfs(mp).f_flag  # an unreadable mount refuses (never left writable)
        flags = MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV
        for st, ms in _ST_TO_MS:
            if current & st:
                flags |= ms
        _mount(None, mp, None, flags)


def _mkdirs(path, mode=0o755):
    os.makedirs(path, mode=mode, exist_ok=True)


# ------------------------------------------------- read-only paths: pin, check, scan, bind
#
# Every read-only path is resolved here, inside the sandbox's own (private) mount namespace,
# one component at a time with O_PATH|O_NOFOLLOW: no symlink is ever followed and nothing is
# resolved twice. The resulting descriptor is the only handle used afterwards: the ancestor
# check, the private-entry scan (openat from it) and the bind mount (source /proc/self/fd/N)
# all act on the same object, so renaming, replacing or symlinking any path component after
# it was pinned changes nothing in the sandbox. Mounts made on the host after the unshare do
# not propagate (rprivate), so the mount topology seen by the scan is the one bound.

_O_PIN = os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC
_O_DIRFD = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_ACL_USER, _ACL_GROUP = 0x02, 0x08


def _acl_names(fd, ns_id):
    """True if a POSIX ACL (access or default) of the object behind ``fd`` names ``ns_id``.

    Inside the user namespace the kernel reports ACL ids in this namespace's view, so the
    worker's host id appears as its namespace id."""
    for attr in ("system.posix_acl_access", "system.posix_acl_default"):
        try:
            raw = os.getxattr(f"/proc/self/fd/{fd}", attr)
        except OSError as exc:
            if exc.errno in (errno.ENODATA, errno.EOPNOTSUPP, errno.ENOTSUP):
                continue
            raise
        if len(raw) < 4 or (len(raw) - 4) % 8:
            raise OSError(0, f"malformed {attr}")
        for off in range(4, len(raw), 8):
            tag, _perm, ident = struct.unpack_from("<HHI", raw, off)
            if tag in (_ACL_USER, _ACL_GROUP) and ident == ns_id:
                return True
    return False


def _worker_may_search(fd, st, path, worker):
    """Search permission of a host directory for the worker: it owns nothing, has no group and
    no capability, so only the "other" class can apply. An object that names the worker id
    (owner, group or ACL entry) refuses the run instead of being judged."""
    if st.st_uid == worker or st.st_gid == worker or _acl_names(fd, worker):
        raise OSError(0, f"{path} names the worker identity (owner, group or ACL)")
    return bool(st.st_mode & 0o001)


def _pin(path, worker):
    """Resolve ``path`` without following symlinks, checking every ancestor for the worker.

    Returns (kind, walked, value, st, ancestors): kind "object" (value = O_PATH fd), "link"
    (value = link text; the link is reproduced, never followed), "unreachable" (an ancestor
    the worker cannot search on the host) or "missing". Any other error propagates (refuse).
    """
    comps = [c for c in path.split("/") if c]
    if any(c in (".", "..") for c in comps) or not path.startswith("/"):
        raise OSError(0, f"read-only path is not absolute and normalized: {path!r}")
    fd = os.open("/", _O_PIN | os.O_DIRECTORY)
    st = os.fstat(fd)
    walked = ""
    ancestors = []
    try:
        for i, comp in enumerate(comps):
            here = walked or "/"
            if not st_mod.S_ISDIR(st.st_mode):
                return ("missing", here, None, None, ancestors)
            if not _worker_may_search(fd, st, here, worker):
                return ("unreachable", here, None, None, ancestors)
            ancestors.append((walked, st.st_mode))
            try:
                nfd = os.open(comp, _O_PIN, dir_fd=fd)
            except (FileNotFoundError, NotADirectoryError):
                return ("missing", walked + "/" + comp, None, None, ancestors)
            nst = os.fstat(nfd)
            walked += "/" + comp
            if st_mod.S_ISLNK(nst.st_mode):
                os.close(nfd)
                return ("link", walked, os.readlink(comp, dir_fd=fd), nst, ancestors)
            os.close(fd)
            fd, st = nfd, nst
        if not (st_mod.S_ISDIR(st.st_mode) or st_mod.S_ISREG(st.st_mode)):
            raise OSError(0, f"read-only path {walked} is a special file (mode {st.st_mode:o})")
        result = ("object", walked, fd, st, ancestors)
        fd = -1
        return result
    finally:
        if fd >= 0:
            os.close(fd)


_SPECIAL = (st_mod.S_ISSOCK, st_mod.S_ISFIFO, st_mod.S_ISCHR, st_mod.S_ISBLK)
_ENDPOINT = (st_mod.S_ISSOCK, st_mod.S_ISFIFO)


def _is_endpoint(mode):
    """A socket or FIFO: a mask over one does not survive the host recreating it (the kernel
    drops a mount whose dentry is unlinked), so one in a read-only tree refuses (R8-1)."""
    return any(test(mode) for test in _ENDPOINT)


def _is_special(mode):
    return any(test(mode) for test in _SPECIAL)


def _scan_private(fd, st, root, rel, masks, limit, worker, depth=0):
    """Scan the pinned object ``fd`` (``root`` + ``rel``) for entries to mask. Masked: anything
    not world-readable, and every socket, FIFO and device node whatever its mode (a read-only
    bind blocks neither connect() on a socket nor I/O on a FIFO). An entry owned by the worker
    id, or a searchable directory whose ACLs name it, refuses the run. Every error refuses."""
    base = root + "".join("/" + c for c in rel)

    def add(kind, est, comps):
        masks.append({"path": root + "".join("/" + c for c in comps), "root": root, "rel": list(comps),
                      "kind": kind, "dev": est.st_dev, "ino": est.st_ino})
        if len(masks) > limit:
            raise OSError(0, f"more than {limit} private entries under the read-only paths")

    def check_owner(est, path):
        if est.st_uid == worker or est.st_gid == worker:
            raise OSError(0, f"{path} names the worker identity (owner or group)")

    if depth > _MAX_DEPTH:
        raise OSError(0, f"read-only tree nested too deeply at {base}")
    check_owner(st, base)
    if _is_endpoint(st.st_mode):
        raise OSError(0, f"socket or FIFO in a read-only tree: {base}")
    if not st_mod.S_ISDIR(st.st_mode):
        if _is_special(st.st_mode) or not st.st_mode & 0o004:
            add("file", st, rel)
        return
    if (st.st_mode & 0o005) != 0o005:
        add("dir", st, rel)
        return
    if _acl_names(fd, worker):  # a default ACL would hand future files to the worker
        raise OSError(0, f"{base} names the worker identity (ACL)")
    if (st.st_dev, st.st_ino) not in _CHECKED_DIRS:  # R8-1: the parent's mutability check
        raise OSError(0, f"read-only directory {base} was not checked for mutability")
    dfd = os.open(".", _O_DIRFD, dir_fd=fd)
    try:
        if (os.fstat(dfd).st_dev, os.fstat(dfd).st_ino) != (st.st_dev, st.st_ino):
            raise OSError(0, f"read-only directory changed while scanning: {base}")
        with os.scandir(dfd) as it:
            names = [e.name for e in it]
        for name in names:
            path = base + "/" + name if base != "/" else "/" + name
            est = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            check_owner(est, path)
            if st_mod.S_ISLNK(est.st_mode):
                continue
            if st_mod.S_ISDIR(est.st_mode) and (est.st_mode & 0o005) == 0o005:
                cfd = os.open(name, _O_PIN | os.O_DIRECTORY, dir_fd=dfd)
                try:
                    cst = os.fstat(cfd)
                    if (cst.st_dev, cst.st_ino) != (est.st_dev, est.st_ino):
                        raise OSError(0, f"read-only directory changed while scanning: {path}")
                    _scan_private(cfd, cst, root, rel + [name], masks, limit, worker, depth + 1)
                finally:
                    os.close(cfd)
            elif st_mod.S_ISDIR(est.st_mode):
                add("dir", est, rel + [name])
            elif _is_endpoint(est.st_mode):
                raise OSError(0, f"socket or FIFO in a read-only tree: {path}")
            elif _is_special(est.st_mode) or not est.st_mode & 0o004:
                add("file", est, rel + [name])
    finally:
        os.close(dfd)


def _validate_bound(dfd, path, depth=0):
    """After binding and masking: walk the sandbox view of a bound tree (the live host tree
    with the masks on top) and refuse if any socket, FIFO or device is reachable unmasked,
    i.e. one created after the scan. Directories the worker cannot list+search are skipped:
    it cannot reach their entries."""
    if depth > _MAX_DEPTH:
        raise OSError(0, f"read-only tree nested too deeply at {path}")
    rfd = os.open(".", _O_DIRFD, dir_fd=dfd)
    try:
        with os.scandir(rfd) as it:
            names = [e.name for e in it]
        for name in names:
            est = os.stat(name, dir_fd=rfd, follow_symlinks=False)  # a mask on top is what shows
            child = f"{path}/{name}"
            if _is_special(est.st_mode):
                raise OSError(0, f"unvalidated special file in a read-only tree: {child}")
            if st_mod.S_ISDIR(est.st_mode) and (est.st_mode & 0o005) == 0o005:
                cfd = os.open(name, _O_PIN | os.O_DIRECTORY, dir_fd=rfd)
                try:
                    _validate_bound(cfd, child, depth + 1)
                finally:
                    os.close(cfd)
    finally:
        os.close(rfd)


def _apply_mask(root, mask, template):
    """Mount the mask on the scanned object itself: walk from the sandbox bind root with
    O_PATH|O_NOFOLLOW, require the scanned dev/inode, mount through /proc/self/fd/N."""
    fd = os.open(root + mask["root"], _O_PIN)
    parent = None
    try:
        for comp in mask["rel"]:
            if parent is not None:
                os.close(parent)
            parent, fd = fd, os.open(comp, _O_PIN, dir_fd=fd)
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (mask["dev"], mask["ino"]):
            raise OSError(0, f"masked entry changed after the scan: {mask['path']}")
        if mask["kind"] == "dir":
            _mount("tmpfs", f"/proc/self/fd/{fd}", "tmpfs", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC,
                   "size=4096,nr_inodes=2,mode=0555")
            return
        _mount(template, f"/proc/self/fd/{fd}", None, MS_BIND)
        # reopen through the new mount and make that mount read-only
        top = (os.open(mask["rel"][-1], _O_PIN, dir_fd=parent) if mask["rel"]
               else os.open(root + mask["root"], _O_PIN))
        try:
            tst, est = os.fstat(top), os.stat(template)
            if (tst.st_dev, tst.st_ino) != (est.st_dev, est.st_ino):
                raise OSError(0, f"mask did not land on {mask['path']}")
            _mount(None, f"/proc/self/fd/{top}", None, MS_REMOUNT | MS_BIND | MS_RDONLY | MS_NOSUID | MS_NODEV)
        finally:
            os.close(top)
    finally:
        os.close(fd)
        if parent is not None:
            os.close(parent)


def _within(path, base):
    return path == base or path.startswith(base.rstrip("/") + "/")


def _denied_inside(fd, walked, denied):
    """Denied paths that exist inside the pinned object (looked up from its fd, no symlinks)."""
    found = []
    for d in denied:
        if d == walked or not _within(d, walked):
            continue
        cur = os.dup(fd)
        try:
            for comp in [c for c in d[len(walked):].split("/") if c]:
                try:
                    nxt = os.open(comp, _O_PIN, dir_fd=cur)
                except (FileNotFoundError, NotADirectoryError):
                    break
                os.close(cur)
                cur = nxt
            else:
                found.append(d)
        finally:
            os.close(cur)
    return found


_CHECKED_DIRS = set()


def _overflow_ids():
    """The kernel's overflow uid/gid: what an unmapped host id looks like in this namespace."""
    ids = []
    for kind in ("uid", "gid"):
        with open(f"/proc/sys/kernel/overflow{kind}") as fh:
            ids.append(int(fh.read().strip()))
    return tuple(ids)


def _pin_readonly(cfg):
    """Pin, check and scan every read-only path. Returns (plan, masks, summary)."""
    worker = int(cfg["identity"]["uid"])
    _CHECKED_DIRS.clear()
    _CHECKED_DIRS.update((int(d), int(i)) for d, i in cfg["checked_dirs"])
    denied = cfg["denied"]
    plan, masks = [], []
    summary = {"bound": [], "links": [], "unreachable": [], "missing": [], "denied_skipped": []}
    for path in cfg["readonly_paths"]:
        kind, walked, value, st, ancestors = _pin(path, worker)
        if kind in ("unreachable", "missing"):
            summary[kind].append(path)
            continue
        if any(_within(walked, d) for d in denied):
            summary["denied_skipped"].append(walked)
            if kind == "object":
                os.close(value)
            continue
        if kind == "link":
            plan.append(("link", walked, value, ancestors))
            summary["links"].append(walked)
            continue
        exposed = _denied_inside(value, walked, denied)
        if exposed:
            os.close(value)
            raise OSError(0, f"read-only path {walked} would expose protected paths {exposed}")
        _scan_private(value, st, walked, [], masks, int(cfg["max_masks"]), worker)
        plan.append(("object", walked, value, ancestors))
        summary["bound"].append(walked)
    for m in masks:
        if any(c in m["path"] for c in ("\n", "\x00")):
            raise OSError(0, f"cannot mask a path with control characters: {m['path']!r}")
    return plan, masks, summary


def _after_pin(cfg, plan, masks):
    """Seam between pinning and binding (tests substitute a pause here). Does nothing."""


def _make_ancestors(root, ancestors):
    """Recreate the host ancestors inside the sandbox root with the host's "other" bits."""
    for prefix, mode in ancestors:
        if not prefix:
            continue
        d = root + prefix
        if not os.path.lexists(d):
            os.mkdir(d, 0o700)
            os.chmod(d, 0o700 | (mode & 0o007))
        elif os.path.islink(d) or not os.path.isdir(d):
            raise OSError(0, f"sandbox path {prefix} is not a directory")


def _bind_pinned(root, entry):
    kind, walked, value, ancestors = entry
    _make_ancestors(root, ancestors)
    dest = root + walked
    if os.path.realpath(os.path.dirname(dest)) != os.path.dirname(dest):
        raise OSError(0, f"sandbox path for {walked} crosses a symlink")
    if kind == "link":
        if not os.path.lexists(dest):
            os.symlink(value, dest)
        return
    try:
        if st_mod.S_ISDIR(os.fstat(value).st_mode):
            os.makedirs(dest, mode=0o755, exist_ok=True)
        elif not os.path.exists(dest):
            open(dest, "w").close()
        if os.path.realpath(dest) != dest:
            raise OSError(0, f"sandbox path for {walked} crosses a symlink")
        _mount(f"/proc/self/fd/{value}", dest, None, MS_BIND | MS_REC)  # the pinned object
        _remount_readonly(dest)
    finally:
        os.close(value)


_O_SRC = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
_MAX_DEPTH = 256


def _copy_worktree(src, dst, owner, overflow):
    """Copy ``src`` to ``dst`` through directory fds only: no path is re-resolved, no symlink is
    followed (copied as a link, resolved later inside the sandbox), anything but a regular file,
    directory or symlink refuses. Modes keep their rwx bits (owner gets rw/rwx), setuid/setgid
    and sticky bits are dropped, and everything is owned by the worker id."""
    top = os.open(src, _O_SRC | os.O_DIRECTORY)
    try:
        st = os.fstat(top)
        if st.st_uid == overflow[0] or st.st_gid == overflow[1]:
            raise OSError(0, "the worktree's owner or group is not mapped into the sandbox (overflow id)")
        _copy_dir(top, dst, owner, 0, st.st_uid, overflow)
        os.chown(dst, owner, owner)
        os.chmod(dst, (st.st_mode & 0o777) | 0o700)
    finally:
        os.close(top)


def _same_state(a, b):
    return (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns) == \
        (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns)


def _copy_dir(dfd, dst, owner, depth, tree_uid, overflow):
    """R5-5: every entry must belong to the worktree's owner and no regular file may have a
    second name (a hardlink would pull in another file's content with the setup identity's
    access). R5-4: a file whose size or timestamps change while it is copied, or whose source
    no longer matches the copy afterwards, refuses (no torn copy). R8-2: ids are compared in this
    namespace, where every unmapped host id shows as the overflow id, so an entry (or the
    worktree) owned by an overflow uid or gid refuses before any content is read."""
    if depth > _MAX_DEPTH:
        raise OSError(0, "worktree nested too deeply")
    with os.scandir(dfd) as it:
        names = [e.name for e in it]
    for name in names:
        target = f"{dst}/{name}"
        st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
        if st.st_uid == overflow[0] or st.st_gid == overflow[1]:
            raise OSError(0, f"worktree entry {name!r} has an owner or group not mapped into the sandbox")
        if st.st_uid != tree_uid:
            raise OSError(0, f"worktree entry {name!r} is not owned by the worktree owner")
        if st_mod.S_ISLNK(st.st_mode):
            os.symlink(os.readlink(name, dir_fd=dfd), target)
            os.lchown(target, owner, owner)
            continue
        if not (st_mod.S_ISDIR(st.st_mode) or st_mod.S_ISREG(st.st_mode)):
            raise OSError(0, f"special file in worktree: {name!r}")
        fd = os.open(name, _O_SRC | (os.O_DIRECTORY if st_mod.S_ISDIR(st.st_mode) else 0), dir_fd=dfd)
        try:
            cur = os.fstat(fd)
            if (cur.st_dev, cur.st_ino) != (st.st_dev, st.st_ino):
                raise OSError(0, f"worktree entry changed while copying: {name!r}")
            if st_mod.S_ISREG(cur.st_mode) and cur.st_nlink != 1:
                raise OSError(0, f"worktree file {name!r} has {cur.st_nlink} names (hardlink)")
            if st_mod.S_ISDIR(cur.st_mode):
                os.mkdir(target, 0o700)
                _copy_dir(fd, target, owner, depth + 1, tree_uid, overflow)
                os.chown(target, owner, owner)
                os.chmod(target, (cur.st_mode & 0o777) | 0o700)
            else:
                out = os.open(target, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                try:
                    while True:
                        chunk = os.read(fd, 1 << 20)
                        if not chunk:
                            break
                        view = memoryview(chunk)
                        while view:
                            view = view[os.write(out, view):]
                    mid = os.fstat(fd)
                    # verify: the source, read again, must equal the copy, and must not have
                    # changed at all (size, mtime, ctime) from before the copy to after this
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.lseek(out, 0, os.SEEK_SET)
                    while True:
                        a, b = os.read(fd, 1 << 20), os.read(out, 1 << 20)
                        if a != b:
                            raise OSError(0, f"worktree file {name!r} changed while copying")
                        if not a:
                            break
                    if not (_same_state(cur, mid) and _same_state(cur, os.fstat(fd))):
                        raise OSError(0, f"worktree file {name!r} changed while copying")
                    os.fchown(out, owner, owner)
                    os.fchmod(out, (cur.st_mode & 0o777) | 0o600)
                finally:
                    os.close(out)
        finally:
            os.close(fd)


def _build_root(cfg, status):
    lim = cfg["limits"]
    root = cfg["root"]
    overflow = _overflow_ids()
    if set(overflow) & {0, int(cfg["identity"]["uid"]), int(cfg["identity"]["gid"])}:
        raise OSError(0, f"overflow ids {overflow} collide with mapped ids: mapped and unmapped "
                         "owners cannot be told apart")
    plan, masks, summary = _pin_readonly(cfg)
    status.emit(event="readonly", masks=len(masks), **summary)
    _after_pin(cfg, plan, masks)
    _mount("tmpfs", root, "tmpfs", MS_NOSUID | MS_NODEV, f"size={int(lim['rootfs_bytes'])},mode=0755")
    # bounded /tmp holding HOME/TMPDIR; mounted first so read-only binds below /tmp sit on it
    _mkdirs(root + "/tmp")
    _mount("tmpfs", root + "/tmp", "tmpfs", MS_NOSUID | MS_NODEV,
           f"size={int(lim['scratch_bytes'])},nr_inodes={int(lim['scratch_inodes'])},mode=1777")
    worker = int(cfg["identity"]["uid"])
    root = os.path.realpath(root)
    for entry in plan:
        _bind_pinned(root, entry)
    # Mask every entry found not world-readable when pinned (defence in depth).
    empty = root + "/.aios-masked"
    with open(empty, "w"):
        pass
    os.chmod(empty, 0o444)
    for mask in masks:
        _apply_mask(root, mask, empty)
    # Anything special that appeared between the scan and now is unvalidated: refuse.
    for kind, walked, _value, _anc in plan:
        if kind != "object":
            continue
        bfd = os.open(root + walked, _O_PIN)
        try:
            bst = os.fstat(bfd)
            if _is_special(bst.st_mode):
                raise OSError(0, f"unvalidated special file in a read-only tree: {walked}")
            if st_mod.S_ISDIR(bst.st_mode) and (bst.st_mode & 0o005) == 0o005:
                _validate_bound(bfd, walked)
        finally:
            os.close(bfd)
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
    os.chown(root + cfg["home"], worker, worker)
    # worktree: snapshot copy into a bounded tmpfs owned by the worker; dies with the namespace
    work = cfg["cwd"]
    _mkdirs(root + work)
    _mount("tmpfs", root + work, "tmpfs", MS_NOSUID | MS_NODEV,
           f"size={int(lim['workspace_write_bytes'])},nr_inodes={int(lim['workspace_write_inodes'])},mode=0700")
    try:
        _copy_worktree(work, root + work, worker, overflow)
    except OSError as exc:
        raise OSError(exc.errno or 0, f"worktree snapshot failed: {exc}") from None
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
    _build_root(cfg, status)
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
    ident_r, ident_w = os.pipe2(os.O_CLOEXEC)
    pid = os.fork()
    if pid == 0:
        os.close(ident_r)
        try:
            os.setsid()
            devnull = os.open(os.devnull, os.O_RDONLY)
            os.dup2(devnull, 0)
            os.dup2(out_fd, 1)
            os.dup2(err_fd, 2)
            os.closerange(3, ident_w)
            os.closerange(ident_w + 1, 65536)
            _apply_rlimits(lim)
            _drop_capabilities()
            _become_worker(int(cfg["identity"]["uid"]))
            os.chdir(cfg["cwd"])
            _install_unix_socket_filter()
        except BaseException as exc:  # noqa: BLE001 - identity/limits not established: never exec
            try:
                os.write(ident_w, f"{type(exc).__name__}: {exc}".encode()[:2000])
            finally:
                os._exit(126)
        try:
            os.execvpe(cfg["command"][0], cfg["command"], cfg["env"])
        except BaseException as exc:  # noqa: BLE001 - report and exit, never return into init
            try:
                os.write(2, f"aios-containment: exec failed: {type(exc).__name__}: {exc}\n".encode())
            finally:
                os._exit(127)
    os.close(ident_w)
    os.close(out_fd)
    os.close(err_fd)
    failure = b""
    while True:  # EOF at exec (O_CLOEXEC) or at exit; data only if the identity drop failed
        chunk = os.read(ident_r, 4096)
        if not chunk:
            break
        failure += chunk
    os.close(ident_r)
    if failure:
        status.emit(event="unavailable", phase="worker_identity", error=failure.decode("utf-8", "replace"))
        os.close(status_fd)
        os._exit(4)  # PID 1 exits: the kernel kills the namespace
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
    cfg = json.loads(sys.stdin.buffer.readline())
    status = _Status(cfg["status_fd"])
    sync_fd = cfg["sync_fd"]
    try:
        _die_with_parent(cfg["parent_pid"])
        os.unshare(os.CLONE_NEWUSER)
        # Stay dumpable until the parent has written the maps (newuidmap checks the owner of
        # /proc/<pid>, which becomes root for a non-dumpable process).
        os.write(sync_fd, b"U")
        os.close(sync_fd)
        if sys.stdin.buffer.readline() != b"go\n":
            raise RuntimeError("parent did not confirm the id maps")
        _check_id_maps(cfg)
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
