"""AIOS worker sandbox supervisor (F7-AUDIT-02). Trusted, stdlib-only, run as root.

Started as ``python -I <this file> <config-json>`` by the orchestrator (through
``sudo -n`` when the runner is not root). It never imports AIOS or candidate
code. One invocation runs exactly one worker:

1. creates a run-specific cgroup (memory, pids, cpu) and joins it;
2. unshares PID, network, IPC and UTS namespaces and forks the worker, which
   becomes PID 1 of the new PID namespace (when it exits, the kernel kills
   every remaining process of that namespace);
3. the worker, still root, unshares a private mount namespace, builds a fresh
   tmpfs root containing ONLY read-only bind mounts of the Python runtime, the
   candidate tree and the worker stub, a minimal ``/dev`` (null, zero,
   urandom) and a size/inode-limited ``noexec`` tmpfs scratch; pivots into it,
   detaches the host root and remounts the new root read-only. There is no
   ``/proc``, ``/sys``, ``/etc``, ``/tmp`` of the host, no other checkout and
   no runner command file inside the worker's view;
4. sets hard rlimits, drops to the worker UID/GID with no supplementary groups,
   sets ``no_new_privs`` and parent-death SIGKILL, self-checks that root can no
   longer be regained, and reports readiness;
5. the supervisor independently verifies the worker's credentials and
   namespaces from ``/proc/<pid>`` before releasing it to ``exec`` the worker
   program;
6. enforces the deadline, then proves the cgroup is empty (no detached
   descendant survives), records resource-limit hits and removes the cgroup.

Any step that cannot be established fails closed: the worker program is never
executed and the status says why. The status is a single JSON line on the
supervisor's stderr; the worker's stderr goes to a separate bounded pipe, and
the worker's stdout (fd 1) is the response channel to the orchestrator.
"""
import ctypes
import errno
import hashlib
import json
import os
import select
import signal
import stat
import sys
import time

STATUS_SCHEMA = "aios.sandbox-status/v1"
CLONE_NEWNS, CLONE_NEWUTS, CLONE_NEWIPC = 0x00020000, 0x04000000, 0x08000000
CLONE_NEWPID, CLONE_NEWNET = 0x20000000, 0x40000000
MS_RDONLY, MS_NOSUID, MS_NODEV, MS_NOEXEC = 1, 2, 4, 8
MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 32, 4096, 16384, 1 << 18
MNT_DETACH = 2
PR_SET_PDEATHSIG, PR_SET_DUMPABLE, PR_SET_NO_NEW_PRIVS = 1, 4, 38
SYS_PIVOT_ROOT = {"x86_64": 155, "aarch64": 41}
DEVICES = ("null", "zero", "urandom")
_LIBC = ctypes.CDLL(None, use_errno=True)
_LIBC.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p]
_LIBC.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]


class SandboxError(Exception):
    def __init__(self, message, err=None):
        super().__init__(message)
        self.errno = err  # the failing syscall's errno, when there was one


def _check(rc, what):
    if rc != 0:
        err = ctypes.get_errno()
        raise SandboxError(f"{what}: {os.strerror(err)}")


def _mount(src, dst, fstype, flags, data=None):
    _check(_LIBC.mount(src.encode() if src else None, dst.encode(), fstype.encode() if fstype else None,
                       flags, data.encode() if data else None), f"mount {dst}")


def _prctl(option, arg):
    _check(_LIBC.prctl(option, ctypes.c_ulong(arg), 0, 0, 0), f"prctl {option}")


def _pivot_root(new_root, put_old):
    import platform
    nr = SYS_PIVOT_ROOT.get(platform.machine())
    if nr is None:
        raise SandboxError("pivot_root syscall number unknown for this architecture")
    _check(_LIBC.syscall(nr, new_root.encode(), put_old.encode()), "pivot_root")


# --- configuration -------------------------------------------------------------

_LIMIT_KEYS = {"memory_bytes", "pids", "nofile", "fsize_bytes", "cpu_seconds", "scratch_bytes",
               "scratch_inodes", "address_space_bytes", "cpu_quota_percent"}


# F7-02: the supervisor is the execution boundary for worker/oracle processes. It verifies, itself, that the
# worker UID was consumed by this run's lease token in the root-owned registry of core/run_isolation.py
# (kept stdlib-only and import-free: the same rules are re-implemented here, not imported).
LEASE_DIR = "/var/lib/aios/uid-leases"
LEASE_ID_RANGE = (1_100_000_000, 1_900_000_000)


def check_lease(uid, gid, token, lease_dir=LEASE_DIR):
    if not isinstance(token, str) or not 16 <= len(token) <= 64 or set(token) - set("0123456789abcdef"):
        raise SandboxError("worker launch without a valid run lease token")
    if uid != gid or not LEASE_ID_RANGE[0] <= uid < LEASE_ID_RANGE[1]:
        raise SandboxError(f"worker UID {uid} is not a leased per-run identity")
    st = os.lstat(lease_dir)
    import stat as _stat
    if not _stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        raise SandboxError("UID lease registry is not a root-owned, non-writable directory")
    try:
        fd = os.open(os.path.join(lease_dir, f"{uid}.used"), os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError as exc:
        raise SandboxError(f"worker UID {uid} was not consumed by any run") from exc
    try:
        with os.fdopen(fd) as fh:
            rec = json.loads(fh.read(4096))
    except ValueError as exc:
        raise SandboxError(f"worker UID {uid} lease record is malformed") from exc
    if not isinstance(rec, dict) or rec.get("owner") != token:
        raise SandboxError(f"worker UID {uid} was consumed by another run")


def _has_ro_bind(cfg, path):
    return any(src == path and dst == path for src, dst in cfg["ro_binds"])


def _parse_venv_version(value):
    """Parse a CPython pyvenv.cfg version value."""
    parts = value.strip().split(".") if isinstance(value, str) else []
    if len(parts) not in (2, 3) or not all(part.isdigit() for part in parts):
        raise SandboxError("Python venv version is missing or malformed")
    return int(parts[0]), int(parts[1])


def _venv_version(values):
    """Read standard pyvenv.cfg 'version', with compatibility for old 'version_info' files."""
    value = values.get("version")
    if value is None:
        value = values.get("version_info", "")
    return _parse_venv_version(value)


def _validate_worker_runtime(cfg):
    """Root independently authenticates the interpreter and any Python site directory."""
    exe = cfg["argv"][0]
    if not isinstance(exe, str) or not os.path.isabs(exe) or os.path.realpath(exe) != exe:
        raise SandboxError("worker interpreter is not a canonical absolute path")
    st = _trusted_path(exe, "file")
    if not st.st_mode & 0o111:
        raise SandboxError("worker interpreter is not executable")
    if not _has_ro_bind(cfg, exe):
        raise SandboxError("worker interpreter is not mounted read-only at its canonical path")

    venv = _venv_site_packages(exe)
    if venv is not None:
        cfg_path, site = venv
        if not _has_ro_bind(cfg, cfg_path):
            raise SandboxError("Python venv configuration is not mounted read-only")
        if not _has_ro_bind(cfg, site):
            raise SandboxError("Python venv site-packages is not mounted read-only")


def _venv_site_packages(exe):
    """(pyvenv.cfg, site-packages) of the venv that ``exe`` belongs to, both root-trusted, or None if ``exe`` is
    not a venv interpreter. The site-packages path comes from the trusted pyvenv.cfg 'version', never from
    running the interpreter or importing ``site``."""
    prefix = os.path.dirname(os.path.dirname(exe))
    cfg_path = os.path.join(prefix, "pyvenv.cfg")
    if not os.path.lexists(cfg_path):
        return None
    _trusted_path(cfg_path, "file")
    try:
        fd = os.open(cfg_path, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            raw = os.read(fd, 4097)
            if len(raw) > 4096:
                raise SandboxError("Python venv configuration is oversized")
        finally:
            os.close(fd)
        values = {}
        for line in raw.decode("utf-8").splitlines():
            key, sep, value = line.partition("=")
            if sep:
                values[key.strip()] = value.strip()
        major, minor = _venv_version(values)
    except (OSError, UnicodeDecodeError) as exc:
        raise SandboxError(f"Python venv configuration cannot be read: {exc}") from exc
    site = os.path.join(prefix, "lib", f"python{major}.{minor}", "site-packages")
    _trusted_tree(site)
    return cfg_path, site


def validate_config(cfg):
    req = {"run_token", "worker_uid", "worker_gid", "stage_dir", "ro_binds", "argv", "env", "timeout",
           "limits", "stderr_max", "rootfs", "cwd", "lease_token"}
    if not isinstance(cfg, dict) or set(cfg) != req:
        raise SandboxError("supervisor config schema mismatch")
    if not isinstance(cfg["run_token"], str) or not cfg["run_token"].isalnum() or not 8 <= len(cfg["run_token"]) <= 64:
        raise SandboxError("run token is malformed")
    for key in ("worker_uid", "worker_gid"):
        v = cfg[key]
        if not isinstance(v, int) or isinstance(v, bool) or not 0 < v < 2 ** 31 - 1:
            raise SandboxError(f"{key} must be a non-root id")
    if not isinstance(cfg["limits"], dict) or set(cfg["limits"]) != _LIMIT_KEYS \
            or not all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in cfg["limits"].values()):
        raise SandboxError("limits are malformed")
    seen = set()
    for entry in cfg["ro_binds"]:
        if not (isinstance(entry, (list, tuple)) and len(entry) == 2):
            raise SandboxError("bind mount entry is malformed")
        src, dst = entry
        if not (isinstance(src, str) and os.path.isabs(src)) or "\0" in src:
            raise SandboxError("bind mount entry is malformed")
        _bind_dst_parts(dst)
        if dst in seen:
            raise SandboxError(f"duplicate bind mount destination {dst!r}")
        seen.add(dst)
    if not os.path.isabs(cfg["stage_dir"]) or not isinstance(cfg["argv"], list) or not cfg["argv"] \
            or not all(isinstance(a, str) for a in cfg["argv"]) or not isinstance(cfg["env"], dict):
        raise SandboxError("worker command is malformed")
    if cfg["rootfs"] not in ("sandbox", "host") or not isinstance(cfg["cwd"], str) or not os.path.isabs(cfg["cwd"]):
        raise SandboxError("rootfs mode or cwd is malformed")
    if cfg["rootfs"] == "host" and cfg["ro_binds"]:
        raise SandboxError("host mode takes no bind mounts")
    if cfg["rootfs"] == "sandbox":
        _validate_worker_runtime(cfg)
    if not isinstance(cfg["timeout"], (int, float)) or not 0 < cfg["timeout"] <= 3600:
        raise SandboxError("timeout is malformed")
    return cfg


# --- host mode: the attestation signer, and nothing else ----------------------
#
# Round 4 (host-mode finding): host mode keeps the host filesystem, so it must never be a general-purpose
# privileged launcher. The ONLY program it runs is the attestation signer, under the ONLY identity, with
# the ONLY argv/env/cwd that a root-owned operator policy file defines. The supervisor enforces this
# itself (callers are not trusted). No policy file, an untrusted one, or any mismatch: host mode is
# refused before a cgroup is created or anything is forked.

SIGNER_POLICY_PATH = "/etc/aios/signer-host-policy.json"
SIGNER_POLICY_SCHEMA = "aios.signer-host-policy/v1"
SIGNER_POLICY_KEYS = {"schema", "signer_uid", "signer_gid", "python", "code_root"}
# R4-H4: the policy may name only the tree this supervisor itself runs from. A policy pointing at another
# (e.g. older, still root-owned) checkout would let whoever can install a policy downgrade the signer.
SUPERVISOR_CODE_ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
# The signer runs with -I -S: no site initialization, so no .pth file and no user/system site directory can run
# code before it. Its only third-party dependencies (cryptography) come from ``site``: the site-packages of the
# policy interpreter's venv, verified root-owned/non-writable/no-symlink by load_signer_policy and appended
# after the stdlib, then code_root. R4-H3: ``core`` and every ``core.*`` module are resolved by a finder placed
# first on sys.meta_path that searches only <realpath(code_root)>/core and checks each spec's origin (canonical,
# no symlink component, inside that tree) BEFORE the module is loaded; anything else raises ImportError, so a
# shadow ``core`` (e.g. in site-packages) is never executed. The sys.modules check afterwards is defence in depth.
SIGNER_ENTRY = (
    "import os, sys\n"
    "_R = os.path.realpath({root!r}); _C = os.path.join(_R, 'core')\n"
    "if 'core' in sys.modules: sys.exit('signer refused: core was imported before the signer bootstrap')\n"
    "sys.path.extend([{site!r}, _R])\n"
    "from importlib.machinery import PathFinder as _PF\n"
    "def _inside(p): return isinstance(p, str) and os.path.realpath(p) == p and (p == _C or p.startswith(_C + os.sep))\n"
    "class _CoreOnlyFromCodeRoot:\n"
    "    @staticmethod\n"
    "    def find_spec(name, path=None, target=None):\n"
    "        if name != 'core' and not name.startswith('core.'): return None\n"
    "        spec = _PF.find_spec(name, [_R] if name == 'core' else path)\n"
    "        if spec is None or not _inside(spec.origin) or not all(_inside(p) for p in (spec.submodule_search_locations or [])):\n"
    "            raise ImportError('signer refused: ' + name + ' does not resolve inside code_root: ' + repr(spec and spec.origin))\n"
    "        return spec\n"
    "sys.meta_path.insert(0, _CoreOnlyFromCodeRoot)\n"
    "from core.attestation_signer import signer_main\n"
    "_bad = sorted(n for n, m in list(sys.modules.items()) if (n == 'core' or n.startswith('core.')) "
    "and not _inside(getattr(m, '__file__', None)))\n"
    "_bad and sys.exit('signer refused: core imported from outside code_root: ' + ','.join(_bad))\n"
    "raise SystemExit(signer_main())")
SIGNER_ENV = {"PATH": "/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
              "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
SIGNER_CWD = "/"
_MAX_TRUSTED_ENTRIES = 4096


def _trusted_path(path, kind):
    """``path`` and every ancestor: no symlink, root-owned, not group/other-writable; ``kind`` is 'file' or 'dir'."""
    import stat as _stat
    if not isinstance(path, str) or not os.path.isabs(path) or os.path.normpath(path) != path or "\0" in path:
        raise SandboxError(f"signer policy path {path!r} is not a canonical absolute path")
    prefixes, cur = ["/"], ""
    for comp in path.strip("/").split("/") if path != "/" else []:
        cur += "/" + comp
        prefixes.append(cur)
    st = None
    for p in prefixes:
        try:
            st = os.lstat(p)
        except OSError as exc:
            raise SandboxError(f"signer policy path {p} is inaccessible: {exc.strerror}") from exc
        if _stat.S_ISLNK(st.st_mode):
            raise SandboxError(f"signer policy path {p} is a symlink")
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise SandboxError(f"signer policy path {p} is not root-owned and non-writable by others")
    if kind == "file" and not _stat.S_ISREG(st.st_mode) or kind == "dir" and not _stat.S_ISDIR(st.st_mode):
        raise SandboxError(f"signer policy path {path} is not a {kind}")
    return st


def _trusted_tree(root):
    """Every entry below ``root`` (the signer's importable code) is root-owned, non-writable by others, no symlink."""
    import stat as _stat
    _trusted_path(root, "dir")
    stack, seen = [root], 0
    while stack:
        d = stack.pop()
        for name in sorted(os.listdir(d)):
            seen += 1
            if seen > _MAX_TRUSTED_ENTRIES:
                raise SandboxError("signer code tree is too large to verify")
            p = os.path.join(d, name)
            st = os.lstat(p)
            if _stat.S_ISLNK(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
                raise SandboxError(f"signer code {p} is not root-owned and non-writable by others")
            if _stat.S_ISDIR(st.st_mode):
                stack.append(p)
            elif not _stat.S_ISREG(st.st_mode):
                raise SandboxError(f"signer code {p} is not a regular file")


def _policy_id(v):
    return isinstance(v, int) and not isinstance(v, bool) and 0 < v < 2 ** 31 - 1 \
        and not LEASE_ID_RANGE[0] <= v < LEASE_ID_RANGE[1]


def load_signer_policy(path=SIGNER_POLICY_PATH):
    """The operator's signer policy, or SandboxError (host mode disabled). Never guesses a default."""
    st = _trusted_path(path, "file")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise SandboxError(f"signer policy cannot be opened: {exc.strerror}") from exc
    try:
        fst = os.fstat(fd)
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino) or fst.st_size > 4096:
            raise SandboxError("signer policy changed while being read or is oversized")
        raw = os.read(fd, 4097)
    finally:
        os.close(fd)
    try:
        pol = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SandboxError("signer policy is not valid JSON") from exc
    if not isinstance(pol, dict) or set(pol) != SIGNER_POLICY_KEYS or pol["schema"] != SIGNER_POLICY_SCHEMA:
        raise SandboxError("signer policy schema mismatch")
    if not _policy_id(pol["signer_uid"]) or not _policy_id(pol["signer_gid"]):
        raise SandboxError("signer policy identity is not a fixed non-root service id")
    if not isinstance(pol["python"], str) or os.path.realpath(pol["python"]) != pol["python"]:
        raise SandboxError("signer policy interpreter is not a canonical path")
    if not _trusted_path(pol["python"], "file").st_mode & 0o111:
        raise SandboxError("signer policy interpreter is not executable")
    if not isinstance(pol["code_root"], str) or os.path.realpath(pol["code_root"]) != pol["code_root"]:
        raise SandboxError("signer policy code root is not a canonical path")
    if pol["code_root"] != SUPERVISOR_CODE_ROOT:
        raise SandboxError("signer policy code root is not the supervisor's own tree (no signer downgrade)")
    _trusted_path(pol["code_root"], "dir")
    _trusted_tree(os.path.join(pol["code_root"], "core"))
    venv = _venv_site_packages(pol["python"])
    if venv is None:
        raise SandboxError("signer policy interpreter is not a venv; its dependency path cannot be established "
                           "without running site (-S is required)")
    return {**pol, "site_packages": venv[1]}


def expected_signer_config(pol):
    """The exact host-mode fields the policy allows (everything else about a host run is a refusal)."""
    return {"worker_uid": pol["signer_uid"], "worker_gid": pol["signer_gid"],
            "argv": [pol["python"], "-I", "-S", "-B", "-c",
                     SIGNER_ENTRY.format(root=pol["code_root"], site=pol["site_packages"])],
            "env": dict(SIGNER_ENV), "cwd": SIGNER_CWD, "ro_binds": [], "lease_token": None}


def enforce_host_policy(cfg, policy_path=SIGNER_POLICY_PATH):
    """Host mode runs the policy's signer exactly, or is refused (SandboxError). No-op for sandbox mode."""
    if cfg["rootfs"] != "host":
        return
    expected = expected_signer_config(load_signer_policy(policy_path))
    wrong = sorted(k for k, v in expected.items() if cfg[k] != v)
    if wrong:
        raise SandboxError("host mode is reserved for the policy signer; mismatched: " + ", ".join(wrong))


# --- cgroups -------------------------------------------------------------------

CGROUP_ROOT = "/sys/fs/cgroup"


def _write(path, value):
    with open(path, "w") as fh:
        fh.write(str(value))


class Cgroups:
    """Run-specific cgroup(s). v1 (memory, pids, cpu) or v2 unified. Fail closed if unavailable."""

    def __init__(self, token, limits):
        self.token, self.limits, self.paths = token, limits, []
        self.v2 = os.path.exists(os.path.join(CGROUP_ROOT, "cgroup.controllers"))

    def create(self):
        lim = self.limits
        if self.v2:
            root = CGROUP_ROOT
            enabled = open(os.path.join(root, "cgroup.subtree_control")).read().split()
            for ctrl in ("memory", "pids", "cpu"):
                if ctrl not in enabled:
                    _write(os.path.join(root, "cgroup.subtree_control"), "+" + ctrl)
            path = os.path.join(root, f"aios-sandbox-{self.token}")
            os.mkdir(path, 0o700)
            self.paths.append(path)
            _write(os.path.join(path, "memory.max"), lim["memory_bytes"])
            if os.path.exists(os.path.join(path, "memory.swap.max")):
                _write(os.path.join(path, "memory.swap.max"), 0)
            _write(os.path.join(path, "pids.max"), lim["pids"])
            _write(os.path.join(path, "cpu.max"), f"{lim['cpu_quota_percent'] * 1000} 100000")
            return
        for ctrl in ("memory", "pids", "cpu"):
            base = os.path.join(CGROUP_ROOT, ctrl)
            if not os.path.isdir(base):
                raise SandboxError(f"cgroup v1 controller {ctrl} is unavailable")
            path = os.path.join(base, f"aios-sandbox-{self.token}")
            os.mkdir(path, 0o700)
            self.paths.append(path)
        mem, pids, cpu = self.paths
        _write(os.path.join(mem, "memory.limit_in_bytes"), lim["memory_bytes"])
        if os.path.exists(os.path.join(mem, "memory.memsw.limit_in_bytes")):
            _write(os.path.join(mem, "memory.memsw.limit_in_bytes"), lim["memory_bytes"])
        try:
            _write(os.path.join(mem, "memory.swappiness"), 0)
        except OSError:
            pass
        _write(os.path.join(pids, "pids.max"), lim["pids"])
        _write(os.path.join(cpu, "cpu.cfs_period_us"), 100000)
        _write(os.path.join(cpu, "cpu.cfs_quota_us"), lim["cpu_quota_percent"] * 1000)

    def join(self, pid):
        for path in self.paths:
            _write(os.path.join(path, "cgroup.procs"), pid)
        for path in self.paths:
            if str(pid) not in open(os.path.join(path, "cgroup.procs")).read().split():
                raise SandboxError("process did not enter the sandbox cgroup")

    def members(self):
        out = set()
        for path in self.paths:
            try:
                out.update(int(x) for x in open(os.path.join(path, "cgroup.procs")).read().split())
            except OSError:
                pass
        return out

    def limits_hit(self):
        hit = {}
        try:
            if self.v2:
                ev = dict(line.split() for line in open(os.path.join(self.paths[0], "memory.events")))
                hit["memory"] = int(ev.get("max", 0)) + int(ev.get("oom_kill", 0)) > 0
                pe = dict(line.split() for line in open(os.path.join(self.paths[0], "pids.events")))
                hit["pids"] = int(pe.get("max", 0)) > 0
            else:
                mem = self.paths[0]
                counters = [int(open(os.path.join(mem, "memory.failcnt")).read())]
                if os.path.exists(os.path.join(mem, "memory.memsw.failcnt")):
                    counters.append(int(open(os.path.join(mem, "memory.memsw.failcnt")).read()))
                oom = dict(line.split() for line in open(os.path.join(mem, "memory.oom_control")))
                counters.append(int(oom.get("oom_kill", 0)))
                hit["memory"] = any(c > 0 for c in counters)
                pe = dict(line.split() for line in open(os.path.join(self.paths[1], "pids.events")))
                hit["pids"] = int(pe.get("max", 0)) > 0
        except (OSError, ValueError, IndexError):
            hit["unreadable"] = True
        return hit

    def remove(self):
        ok = True
        for path in reversed(self.paths):
            for _ in range(50):
                try:
                    os.rmdir(path)
                    break
                except FileNotFoundError:
                    break
                except OSError:
                    time.sleep(0.05)
            else:
                ok = False
        return ok


# --- worker (PID 1 of the new PID namespace) ------------------------------------

# --- sandbox root construction (Round 5, R4-H1) ----------------------------------
#
# R4-H1: _build_root ran as root and used pathnames (``stage_dir + dst``) for os.makedirs/open(...,"w")/
# mount. A destination nested under an earlier caller-chosen bind was resolved through a symlink inside
# that bind, so root created/truncated host files and created host directories before pivot_root.
#
# Every step below is now fd-relative and never follows a symlink:
#   * each tmpfs is created detached (fsopen/fsmount) and its fd is the only handle used afterwards;
#   * every bind source is opened ONCE with openat2(O_PATH|O_NOFOLLOW, RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)
#     and cloned from that fd (open_tree(fd, "", AT_EMPTY_PATH)): the pathname is never resolved again, so
#     swapping a source (or any parent) for a symlink after the caller's realpath() fails closed;
#   * all sources are cloned before the stage tmpfs is mounted, so a source under stage_dir (or under an
#     earlier bind destination) is resolved on the host, never through the half-built sandbox root;
#   * every bind source is cloned detached (open_tree) and made read-only (mount_setattr, recursive)
#     BEFORE it is attached, so there is never a writable window into host content;
#   * mount points are resolved component by component with openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|
#     RESOLVE_NO_MAGICLINKS) from the tmpfs root fd, created only with mkdirat / O_CREAT|O_EXCL|O_NOFOLLOW
#     (never opened for writing if they exist, so no truncation and no hardlink write-through), and
#     attached with move_mount onto that fd (no pathname re-resolution, no TOCTOU);
#   * a mount point that would have to be created inside an earlier bind hits a read-only mount (EROFS)
#     and the build fails closed;
#   * a kernel without these interfaces (ENOSYS) fails closed: the worker program is never executed.

_SYS_FDMOUNT = {"open_tree": 428, "move_mount": 429, "fsopen": 430, "fsconfig": 431, "fsmount": 432,
                "openat2": 437, "mount_setattr": 442}  # unified numbering on x86_64 and aarch64
_AT_FDCWD = -100
_O_PATH = 0o10000000
_RESOLVE_NO_MAGICLINKS, _RESOLVE_NO_SYMLINKS, _RESOLVE_BENEATH = 0x02, 0x04, 0x08
_RESOLVE_SAFE = _RESOLVE_BENEATH | _RESOLVE_NO_SYMLINKS | _RESOLVE_NO_MAGICLINKS
_AT_EMPTY_PATH, _AT_RECURSIVE = 0x1000, 0x8000
_OPEN_TREE_CLONE = 1
_MOVE_MOUNT_F_EMPTY_PATH, _MOVE_MOUNT_T_EMPTY_PATH = 0x04, 0x40
_FSOPEN_CLOEXEC, _FSMOUNT_CLOEXEC = 1, 1
_FSCONFIG_SET_STRING, _FSCONFIG_CMD_CREATE = 1, 6
_MOUNT_ATTR_RDONLY, _MOUNT_ATTR_NOSUID, _MOUNT_ATTR_NODEV, _MOUNT_ATTR_NOEXEC = 0x1, 0x2, 0x4, 0x8
_RESERVED_DST = ("/dev", "/scratch", "/tmp")  # built by the supervisor itself; never a bind destination


class _OpenHow(ctypes.Structure):
    _fields_ = [("flags", ctypes.c_uint64), ("mode", ctypes.c_uint64), ("resolve", ctypes.c_uint64)]


class _MountAttr(ctypes.Structure):
    _fields_ = [("attr_set", ctypes.c_uint64), ("attr_clr", ctypes.c_uint64),
                ("propagation", ctypes.c_uint64), ("userns_fd", ctypes.c_uint64)]


def _bind_dst_parts(dst):
    """Components of a bind destination; refuses anything that is not a plain absolute path."""
    if not isinstance(dst, str) or not dst.startswith("/") or "\0" in dst or len(dst) > 1024:
        raise SandboxError("bind mount entry is malformed")
    parts = dst.split("/")[1:]
    if not parts or any(p in ("", ".", "..") or len(p.encode()) > 255 for p in parts):
        raise SandboxError("bind mount entry is malformed")
    if any(dst == r or dst.startswith(r + "/") for r in _RESERVED_DST):
        raise SandboxError(f"bind mount destination {dst!r} is reserved")
    return parts


def _fdsys(name, *args):
    import platform
    if platform.machine() not in SYS_PIVOT_ROOT:
        raise SandboxError("fd-based mount syscalls unknown for this architecture (fail closed)")
    ctypes.set_errno(0)
    rc = _LIBC.syscall(ctypes.c_long(_SYS_FDMOUNT[name]), *args)
    if rc < 0:
        err = ctypes.get_errno()
        if err == errno.ENOSYS:
            raise SandboxError(f"{name}: kernel lacks the fd-based mount API; refusing to build the root")
        raise SandboxError(f"{name}: {os.strerror(err)}", err)
    return rc


def _openat2(dirfd, path, flags, resolve=_RESOLVE_SAFE):
    how = _OpenHow(flags | os.O_CLOEXEC, 0, resolve)
    return _fdsys("openat2", ctypes.c_long(dirfd), ctypes.c_char_p(path.encode()), ctypes.byref(how),
                  ctypes.c_size_t(ctypes.sizeof(how)))


def _tmpfs(options, attrs):
    fs = _fdsys("fsopen", ctypes.c_char_p(b"tmpfs"), ctypes.c_long(_FSOPEN_CLOEXEC))
    try:
        for key, value in options:
            _fdsys("fsconfig", ctypes.c_long(fs), ctypes.c_long(_FSCONFIG_SET_STRING),
                   ctypes.c_char_p(key.encode()), ctypes.c_char_p(value.encode()), ctypes.c_long(0))
        _fdsys("fsconfig", ctypes.c_long(fs), ctypes.c_long(_FSCONFIG_CMD_CREATE), None, None, ctypes.c_long(0))
        return _fdsys("fsmount", ctypes.c_long(fs), ctypes.c_long(_FSMOUNT_CLOEXEC), ctypes.c_long(attrs))
    finally:
        os.close(fs)


def _setattr(mfd, attrs, recursive):
    attr = _MountAttr(attrs, 0, 0, 0)
    _fdsys("mount_setattr", ctypes.c_long(mfd), ctypes.c_char_p(b""),
           ctypes.c_long(_AT_EMPTY_PATH | (_AT_RECURSIVE if recursive else 0)), ctypes.byref(attr),
           ctypes.c_size_t(ctypes.sizeof(attr)))


def caller_identity(environ=None, ppid=None):
    """(uid, gids) of whoever asked root to run this supervisor, or None when that caller is root.

    R4-H2: the supervisor (root) bind-mounts caller-chosen sources, so it must not expose a host file the
    caller itself could not read. When it was exec'd directly by sudo (parent executable is the root-owned
    sudo binary), sudo itself set SUDO_UID/SUDO_GID to the invoking user and those identify the caller.
    Any other parent means the caller already runs as root (e.g. a root test session that merely inherited
    SUDO_* variables), and root may read everything anyway.
    """
    environ = os.environ if environ is None else environ
    ppid = os.getppid() if ppid is None else ppid
    if os.getuid() != 0:
        return (os.getuid(), set(os.getgroups()) | {os.getgid()})
    try:
        parent = os.readlink(f"/proc/{ppid}/exe")
    except OSError:
        parent = ""
    if os.path.basename(parent) != "sudo":
        return None
    try:
        uid, gid = int(environ["SUDO_UID"]), int(environ["SUDO_GID"])
    except (KeyError, ValueError) as exc:
        raise SandboxError("supervisor run by sudo without a valid SUDO_UID/SUDO_GID") from exc
    gids = {gid}
    try:
        import pwd
        gids |= set(os.getgrouplist(pwd.getpwuid(uid).pw_name, gid))
    except (KeyError, OSError):
        pass
    if uid == 0:
        return None
    return (uid, gids)


def _dac_allows(st, uid, gids, bits):
    """POSIX permission check for a non-root identity (``bits`` from 0o4 read, 0o1 search/exec)."""
    if st.st_uid == uid:
        return (st.st_mode >> 6) & bits == bits
    if st.st_gid in gids:
        return (st.st_mode >> 3) & bits == bits
    return st.st_mode & bits == bits


def check_bind_sources_caller_dac(binds, caller):
    """Refuse any bind source the caller could not read itself (R4-H2: no DAC bypass through root's binds).

    Every ancestor must be searchable and the source readable (directories also searchable) by the caller.
    No component may be a symlink (the same rule _open_source enforces when it opens the source).
    """
    if caller is None:
        return
    uid, gids = caller
    for src, _dst in binds:
        if not isinstance(src, str) or not src.startswith("/") or os.path.normpath(src) != src:
            raise SandboxError(f"bind source {src!r} is not a canonical absolute path")
        parts = [p for p in src.split("/") if p]
        cur = "/"
        for i, name in enumerate([""] + parts):
            cur = os.path.join(cur, name) if name else "/"
            try:
                st = os.lstat(cur)
            except OSError as exc:
                raise SandboxError(f"bind source {src}: {exc.strerror}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise SandboxError(f"bind source {src}: Too many levels of symbolic links")
            last = i == len(parts)
            need = (0o4 | (0o1 if stat.S_ISDIR(st.st_mode) else 0)) if last else 0o1
            if not _dac_allows(st, uid, gids, need):
                raise SandboxError(f"bind source {src}: caller uid {uid} cannot "
                                   f"{'read' if last else 'search'} {cur} (no DAC bypass through binds)")


def _open_source(src):
    """O_PATH fd of bind source ``src``. No component may be a symlink or magic link.

    ``src`` arrives as a pathname (the caller's realpath() is only a string, not a trust boundary: a parent
    still writable by an attacker can be swapped for a symlink afterwards). This is the ONE place the
    pathname is resolved; everything after works on the returned fd.
    """
    if not isinstance(src, str) or not src.startswith("/") or os.path.normpath(src) != src or "\0" in src:
        raise SandboxError(f"bind source {src!r} is not a canonical absolute path")
    fd = _openat2(_AT_FDCWD, src, _O_PATH | os.O_NOFOLLOW, _RESOLVE_NO_SYMLINKS | _RESOLVE_NO_MAGICLINKS)
    if stat.S_ISLNK(os.fstat(fd).st_mode):  # O_PATH|O_NOFOLLOW yields the trailing symlink itself
        os.close(fd)
        raise SandboxError(f"bind source {src}: Too many levels of symbolic links")
    return fd


def _clone_fd(fd, recursive):
    """Detached clone of the mount tree at ``fd`` itself (AT_EMPTY_PATH): no pathname is resolved."""
    flags = _OPEN_TREE_CLONE | os.O_CLOEXEC | _AT_EMPTY_PATH | (_AT_RECURSIVE if recursive else 0)
    return _fdsys("open_tree", ctypes.c_long(fd), ctypes.c_char_p(b""), ctypes.c_long(flags))


def _clone_source(src, recursive):
    """Open ``src`` once (no symlinks), clone from that fd, and check the clone is that same object."""
    fd = _open_source(src)
    try:
        clone = _clone_fd(fd, recursive)
        a, b = os.fstat(fd), os.fstat(clone)
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino):
            os.close(clone)
            raise SandboxError(f"bind source {src}: clone is not the object that was opened")
        return clone
    finally:
        os.close(fd)


def _attach(mfd, dirfd, name=""):
    """Attach detached mount ``mfd`` onto ``dirfd`` itself (name="") or onto its single child ``name``."""
    if name and "/" in name:
        raise SandboxError("internal: attach takes a single path component")
    flags = _MOVE_MOUNT_F_EMPTY_PATH | (0 if name else _MOVE_MOUNT_T_EMPTY_PATH)
    _fdsys("move_mount", ctypes.c_long(mfd), ctypes.c_char_p(b""), ctypes.c_long(dirfd),
           ctypes.c_char_p(name.encode()), ctypes.c_long(flags))


def _child_dir(dirfd, name):
    """O_PATH fd of directory ``dirfd/name``, created (0755) on demand; symlinks and escapes are refused."""
    try:
        return _openat2(dirfd, name, _O_PATH | os.O_DIRECTORY)
    except SandboxError as exc:
        if exc.errno != errno.ENOENT:
            raise
    try:
        os.mkdir(name, 0o755, dir_fd=dirfd)  # mkdirat never follows a symlink
    except FileExistsError:
        pass
    return _openat2(dirfd, name, _O_PATH | os.O_DIRECTORY)


def _mountpoint(rootfd, parts, want_dir):
    """O_PATH fd of the mount point ``rootfd/parts``. Never writes to an existing object."""
    fds = []
    try:
        cur = rootfd
        for comp in parts[:-1]:
            cur = _child_dir(cur, comp)
            fds.append(cur)
        leaf = parts[-1]
        if want_dir:
            return _child_dir(cur, leaf)
        try:
            os.close(os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o644, dir_fd=cur))
        except FileExistsError:
            pass  # existing object: never opened for writing (no truncation, no hardlink write-through)
        fd = _openat2(cur, leaf, _O_PATH)
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            os.close(fd)
            raise SandboxError(f"bind mount point /{'/'.join(parts)} is a directory but the source is not")
        return fd
    finally:
        for fd in fds:
            os.close(fd)


def _build_root(cfg):
    lim = cfg["limits"]
    os.unshare(CLONE_NEWNS)
    _mount(None, "/", None, MS_REC | MS_PRIVATE)
    fds = []
    try:
        # Every source (binds and device nodes) is opened and cloned BEFORE anything is mounted in this
        # namespace, so the stage tmpfs (or an earlier bind) can never hide or re-route a source pathname.
        # The clone fds are held in ``fds`` until they have been attached (closed only in ``finally``).
        # Parents before children, whatever order the caller used: an inner bind is always attached on top.
        binds = sorted(((src, _bind_dst_parts(dst)) for src, dst in cfg["ro_binds"]), key=lambda b: len(b[1]))
        clones = []
        for src, parts in binds:
            clone = _clone_source(src, recursive=True)
            fds.append(clone)
            _setattr(clone, _MOUNT_ATTR_RDONLY | _MOUNT_ATTR_NOSUID | _MOUNT_ATTR_NODEV, recursive=True)
            clones.append((clone, parts))
        nodes = []
        for name in DEVICES:
            node = _clone_source("/dev/" + name, recursive=False)
            fds.append(node)
            nodes.append((node, name))
        rootfd = _tmpfs([("source", "aios-root"), ("size", "1m"), ("nr_inodes", "512"), ("mode", "0755")],
                        _MOUNT_ATTR_NOSUID | _MOUNT_ATTR_NODEV)
        fds.append(rootfd)
        # The tmpfs is attached at stage_dir only so that pivot_root has a mount point; afterwards the
        # pathname is never used again (rootfd is). Attaching over a host path in this private namespace
        # writes nothing to the host.
        _fdsys("move_mount", ctypes.c_long(rootfd), ctypes.c_char_p(b""), ctypes.c_long(_AT_FDCWD),
               ctypes.c_char_p(cfg["stage_dir"].encode()), ctypes.c_long(_MOVE_MOUNT_F_EMPTY_PATH))
        for clone, parts in clones:
            target = _mountpoint(rootfd, parts, stat.S_ISDIR(os.fstat(clone).st_mode))
            fds.append(target)
            _attach(clone, target)
        for link, target in (("lib", "usr/lib"), ("lib64", "usr/lib64"), ("bin", "usr/bin")):
            try:
                os.stat(link, dir_fd=rootfd, follow_symlinks=False)
                continue
            except FileNotFoundError:
                pass
            try:
                os.close(_openat2(rootfd, target, _O_PATH | os.O_DIRECTORY))
            except SandboxError:
                continue
            os.symlink(target, link, dir_fd=rootfd)
        os.mkdir("dev", 0o755, dir_fd=rootfd)
        devfd = _tmpfs([("source", "aios-dev"), ("size", "16k"), ("nr_inodes", "16"), ("mode", "0755")],
                       _MOUNT_ATTR_NOSUID | _MOUNT_ATTR_NOEXEC)
        fds.append(devfd)
        _attach(devfd, rootfd, "dev")
        for node, name in nodes:
            os.close(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644,
                             dir_fd=devfd))
            _attach(node, devfd, name)
        _setattr(devfd, _MOUNT_ATTR_RDONLY | _MOUNT_ATTR_NOSUID | _MOUNT_ATTR_NOEXEC, recursive=False)
        os.mkdir("scratch", 0o700, dir_fd=rootfd)
        scratchfd = _tmpfs([("source", "aios-scratch"), ("size", str(lim["scratch_bytes"])),
                            ("nr_inodes", str(lim["scratch_inodes"])), ("mode", "0700"),
                            ("uid", str(cfg["worker_uid"])), ("gid", str(cfg["worker_gid"]))],
                           _MOUNT_ATTR_NOSUID | _MOUNT_ATTR_NODEV | _MOUNT_ATTR_NOEXEC)
        fds.append(scratchfd)
        _attach(scratchfd, rootfd, "scratch")
        os.symlink("scratch", "tmp", dir_fd=rootfd)
        os.fchdir(rootfd)
    finally:
        for fd in fds:
            try:
                os.close(fd)
            except OSError:
                pass
    _pivot_root(".", ".")
    _check(_LIBC.umount2(b".", MNT_DETACH), "detach host root")
    os.chdir("/")
    _mount(None, "/", None, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV)
    if os.path.exists("/proc/self") or os.path.exists("/sys/kernel") or os.path.exists("/etc/passwd"):
        raise SandboxError("host pseudo-filesystems are visible inside the worker root")


# F7-02: the user keyring is per UID and survives namespaces; a worker could leave data in it for a
# later or concurrent worker with the same UID. add_key/request_key/keyctl are denied with EPERM.
_AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
_KEYRING_NR = {"x86_64": (248, 249, 250), "aarch64": (217, 218, 219)}
PR_SET_SECCOMP, SECCOMP_MODE_FILTER = 22, 2


def _keyring_seccomp_program(machine):
    import struct
    if machine not in _AUDIT_ARCH:
        raise SandboxError(f"no seccomp policy for architecture {machine}")
    ins = lambda code, jt, jf, k: struct.pack("HBBI", code, jt, jf, k)  # noqa: E731
    nrs = _KEYRING_NR[machine]
    prog = [ins(0x20, 0, 0, 4), ins(0x15, 1, 0, _AUDIT_ARCH[machine]), ins(0x06, 0, 0, 0x80000000),
            ins(0x20, 0, 0, 0)]
    if machine == "x86_64":
        prog.append(ins(0x35, len(nrs) + 1, 0, 0x40000000))  # every x32 syscall
    for i, nr in enumerate(nrs):
        prog.append(ins(0x15, len(nrs) - i, 0, nr))
    prog += [ins(0x06, 0, 0, 0x7FFF0000), ins(0x06, 0, 0, 0x00050001)]  # ALLOW / ERRNO(EPERM)
    return b"".join(prog)


def _install_keyring_seccomp():
    prog = _keyring_seccomp_program(os.uname().machine)
    buf = ctypes.create_string_buffer(prog)

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    fprog = SockFprog(len(prog) // 8, ctypes.addressof(buf))
    if _LIBC.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0) != 0:
        raise SandboxError(f"seccomp filter: {os.strerror(ctypes.get_errno())}")


def _drop(cfg):
    import resource
    lim = cfg["limits"]
    for res, value in ((resource.RLIMIT_NOFILE, lim["nofile"]), (resource.RLIMIT_FSIZE, lim["fsize_bytes"]),
                       (resource.RLIMIT_CORE, 0), (resource.RLIMIT_NPROC, lim["pids"]),
                       (resource.RLIMIT_AS, lim["address_space_bytes"]),
                       (resource.RLIMIT_CPU, lim["cpu_seconds"])):
        resource.setrlimit(res, (value, value))
    uid, gid = cfg["worker_uid"], cfg["worker_gid"]
    os.setgroups([])
    os.setresgid(gid, gid, gid)
    os.setresuid(uid, uid, uid)
    _prctl(PR_SET_NO_NEW_PRIVS, 1)
    _install_keyring_seccomp()
    _prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
    if os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid) or os.getgroups():
        raise SandboxError("worker credentials were not applied")
    for attempt in (lambda: os.setuid(0), lambda: os.chroot("/"), lambda: os.setgroups([0])):
        try:
            attempt()
        except PermissionError:
            continue
        raise SandboxError("worker can regain privileges")


def _worker(cfg, ready_w, go_r, err_w):
    try:
        os.dup2(err_w, 2)
        _check(_LIBC.sethostname(b"aios-worker", 11), "sethostname")
        if cfg["rootfs"] == "sandbox":
            _build_root(cfg)
        else:
            # Signer: private mount namespace, host filesystem (key, ledger, git objects), DAC-confined.
            os.unshare(CLONE_NEWNS)
            _mount(None, "/", None, MS_REC | MS_PRIVATE)
        os.chdir(cfg["cwd"])
        _drop(cfg)
        os.write(ready_w, b"R")
        if os.read(go_r, 1) != b"G":
            os._exit(98)
        os.execve(cfg["argv"][0], cfg["argv"], cfg["env"])
    except BaseException as exc:  # noqa: B902 - fail closed: never run the worker program
        try:
            os.write(ready_w, b"F" + f"{type(exc).__name__}: {exc}"[:500].encode("utf-8", "replace"))
        except OSError:
            pass
        os._exit(97)


# --- independent verification of the released worker -------------------------

def _status_fields(pid):
    out = {}
    with open(f"/proc/{pid}/status") as fh:
        for line in fh:
            key, _, value = line.partition(":")
            out[key] = value.split()
    return out


NAMESPACES = ("mnt", "net", "pid", "ipc", "uts")


def host_namespaces():
    return {ns: os.readlink(f"/proc/self/ns/{ns}") for ns in NAMESPACES}


def verify_worker(pid, cfg, host_ns):
    st = _status_fields(pid)
    uid, gid = str(cfg["worker_uid"]), str(cfg["worker_gid"])
    problems = []
    if st.get("Uid") != [uid] * 4:
        problems.append(f"uid {st.get('Uid')}")
    if st.get("Gid") != [gid] * 4:
        problems.append(f"gid {st.get('Gid')}")
    if st.get("Groups", []) != []:
        problems.append("supplementary groups present")
    for cap in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
        if int(st.get(cap, ["1"])[0], 16) != 0:
            problems.append(f"{cap} not empty")
    if st.get("NoNewPrivs") != ["1"]:
        problems.append("no_new_privs not set")
    if st.get("Seccomp") != ["2"]:
        problems.append("keyring seccomp filter not installed")
    for ns in NAMESPACES:
        if os.readlink(f"/proc/{pid}/ns/{ns}") == host_ns[ns]:
            problems.append(f"{ns} namespace is shared with the host")
    theirs, host = os.stat(f"/proc/{pid}/root/"), os.stat("/")
    if cfg["rootfs"] == "sandbox" and (theirs.st_dev, theirs.st_ino) == (host.st_dev, host.st_ino):
        problems.append("worker root is the host root")
    return problems


# --- supervisor -----------------------------------------------------------------

def supervise(cfg):
    status = {"schema": STATUS_SCHEMA, "run_token": cfg["run_token"], "ok": False, "phase": "init",
              "exit_code": None, "exit_signal": None, "timed_out": False, "verified": False,
              "limits_hit": {}, "descendants_survived": None, "cgroup_removed": None,
              "stderr_sha256": None, "stderr_bytes": 0, "stderr_truncated": False, "reasons": []}
    if os.geteuid() != 0:
        status["reasons"].append("supervisor is not privileged; isolation cannot be established")
        return status
    cg = Cgroups(cfg["run_token"], cfg["limits"])
    pid = None
    try:
        status["phase"] = "policy"
        enforce_host_policy(cfg)
        status["phase"] = "lease"
        if cfg["rootfs"] == "sandbox":
            check_lease(cfg["worker_uid"], cfg["worker_gid"], cfg["lease_token"])
        elif cfg["lease_token"] is not None:
            raise SandboxError("host mode (signer key-custody identity) takes no worker lease")
        status["phase"] = "binds"
        check_bind_sources_caller_dac(cfg["ro_binds"], caller_identity())
        status["phase"] = "cgroup"
        cg.create()
        cg.join(os.getpid())
        status["phase"] = "namespaces"
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        err_r, err_w = os.pipe()
        host_ns = host_namespaces()
        os.unshare(CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWIPC | CLONE_NEWUTS)
        pid = os.fork()
        if pid == 0:
            os.close(ready_r)
            os.close(go_w)
            os.close(err_r)
            _worker(cfg, ready_w, go_r, err_w)
            os._exit(99)
        for fd in (ready_w, go_r, err_w):
            os.close(fd)
        # F7-RT-06: the worker inherited the run cgroup at fork; the supervisor leaves it at once so
        # the run's memory/pids limits can never OOM-kill or starve the supervisor (which would leak
        # the cgroup and skip the survivor proof). Fail closed if it cannot leave.
        for path in cg.paths:
            _write(os.path.join(os.path.dirname(path), "cgroup.procs"), os.getpid())
        if os.getpid() in cg.members():
            raise SandboxError("supervisor could not leave the run cgroup")
        os.close(0)  # the worker owns the request pipe; the supervisor never reads it
        os.close(1)  # nor the response channel
        status["phase"] = "setup"
        deadline = time.monotonic() + cfg["timeout"]
        setup_deadline = time.monotonic() + 30
        ready = b""
        while not ready.endswith(b"R") and not ready.startswith(b"F"):
            left = setup_deadline - time.monotonic()
            if left <= 0 or not select.select([ready_r], [], [], left)[0]:
                raise SandboxError("worker setup did not complete in time")
            chunk = os.read(ready_r, 1024)
            if not chunk:
                break
            ready += chunk
        if ready != b"R":
            raise SandboxError("worker isolation failed: " + ready[1:].decode("utf-8", "replace") if ready
                               else "worker died during isolation setup")
        status["phase"] = "verify"
        problems = verify_worker(pid, cfg, host_ns)
        if problems:
            raise SandboxError("worker isolation not verified: " + "; ".join(problems))
        status["verified"] = True
        status["phase"] = "run"
        os.write(go_w, b"G")
        os.close(go_w)
        h, size = hashlib.sha256(), 0
        err_open, exited = True, None
        while exited is None:
            left = deadline - time.monotonic()
            if left <= 0:
                status["timed_out"] = True
                os.kill(pid, signal.SIGKILL)
                left = 5
            ready_fds = select.select([err_r] if err_open else [], [], [], min(max(left, 0), 0.1))[0]
            if ready_fds:
                chunk = os.read(err_r, 65536)
                if not chunk:
                    err_open = False
                else:
                    part = chunk[:cfg["stderr_max"] - size]
                    h.update(part)
                    size += len(part)
                    if len(part) < len(chunk) and not status["stderr_truncated"]:
                        # Output bound exceeded: the worker is killed; its run is not accepted.
                        status["stderr_truncated"] = True
                        os.kill(pid, signal.SIGKILL)
            wpid, wstatus = os.waitpid(pid, os.WNOHANG)
            if wpid == pid:
                exited = wstatus
        status["stderr_sha256"], status["stderr_bytes"] = h.hexdigest(), size
        late = b""
        while select.select([ready_r], [], [], 0)[0]:
            chunk = os.read(ready_r, 1024)
            if not chunk:
                break
            late += chunk
        if late.startswith(b"F"):
            status["reasons"].append("worker program could not be executed: "
                                     + late[1:].decode("utf-8", "replace"))
        if os.WIFEXITED(exited):
            status["exit_code"] = os.WEXITSTATUS(exited)
        elif os.WIFSIGNALED(exited):
            status["exit_signal"] = os.WTERMSIG(exited)
        status["phase"] = "reap"
    except (SandboxError, OSError) as exc:
        status["reasons"].append(f"{status['phase']}: {exc}")
        if pid:
            try:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            except OSError:
                pass
    finally:
        # Prove that no process of this run survives, then remove the cgroup.
        me = os.getpid()
        survivors = set()
        for _ in range(100):
            survivors = cg.members() - {me}
            if not survivors:
                break
            for p in survivors:
                try:
                    os.kill(p, signal.SIGKILL)
                except OSError:
                    pass
            time.sleep(0.05)
        status["descendants_survived"] = bool(survivors)
        status["limits_hit"] = cg.limits_hit() if cg.paths else {}
        # Leave the run cgroup before removing it.
        parents = []
        for path in cg.paths:
            parent = os.path.dirname(path)
            try:
                _write(os.path.join(parent, "cgroup.procs"), me)
            except OSError:
                parents.append(parent)
        status["cgroup_removed"] = cg.remove() if cg.paths else False
        if survivors:
            status["reasons"].append("processes of the sandbox survived the worker")
        if cg.paths and not status["cgroup_removed"]:
            status["reasons"].append("sandbox cgroup could not be removed")
    status["ok"] = not status["reasons"] and status["verified"]
    return status


def main():
    try:
        cfg = validate_config(json.loads(sys.argv[1]))
        status = supervise(cfg)
    except (SandboxError, ValueError, IndexError, KeyError, TypeError) as exc:
        status = {"schema": STATUS_SCHEMA, "ok": False, "reasons": [f"config: {exc}"]}
    os.write(2, (json.dumps(status, sort_keys=True) + "\n").encode("utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
