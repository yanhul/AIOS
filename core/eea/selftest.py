"""Executable capability probe (Phase A). Every PASS comes from running the trusted launcher.

Results per capability: PASS / FAIL / UNKNOWN. These are runner facts, not EEA statuses.
The payload is a trusted host binary (/usr/bin/true); no candidate code is involved.
"""
from __future__ import annotations

import hashlib
import os
import platform
import shutil
import tempfile

from . import sandbox
from .cgroup import CgroupError, Delegation
from .idlease import IdPool, LeaseError

PASS, FAIL, UNK = "PASS", "FAIL", "UNKNOWN"
POOL_ENV = "AIOS_EEA_ID_POOL"            # "uid_start:gid_start:count" explicitly delegated by the operator
POOL_USER_ENV = "AIOS_EEA_ID_POOL_USER"  # or: take the range of this user from /etc/subuid,/etc/subgid
CGROUP_ENV = "AIOS_EEA_CGROUP_DELEGATED_ROOT"
TOOLCHAIN_PIN = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                             "eea", "toolchain.json")  # byte-compared with the base commit by the Supervisor
MAP_HELPER_ENV = "AIOS_EEA_MAP_HELPER"   # "newuidmap": rootless feasibility only
SELFTEST_LIMITS = {"pids_max": 16, "memory_max": 64 * 2**20, "memory_swap_max": 0, "memory_oom_group": 0,
                   "cpu_max": "100000 100000"}


LOCK_DIR_ENV = "AIOS_EEA_LOCK_DIR"        # shared by every Supervisor on this host (R1)
DEFAULT_LOCK_DIR = "/run/aios-eea"


def lock_dir(env) -> str:
    """Host-wide directory for execution locks and the shared id lease state (0700, root/runner)."""
    d = env.get(LOCK_DIR_ENV) or DEFAULT_LOCK_DIR
    if not os.path.isabs(d):
        raise LeaseError("lock directory must be absolute")
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def shared_lease_dir(env) -> str:
    """Leases persist across runs (a crashed run's lease is reclaimed only when its ids are unused)."""
    spec = env.get(POOL_ENV) or ("user:" + env.get(POOL_USER_ENV, ""))
    d = os.path.join(lock_dir(env), "leases-" + hashlib.sha256(spec.encode()).hexdigest()[:16])
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def id_pool(env, lease_dir):
    if env.get(POOL_ENV):
        u, g, c = (int(x) for x in env[POOL_ENV].split(":"))
        return IdPool(lease_dir, u, g, c)
    if env.get(POOL_USER_ENV):
        return IdPool.from_subid(lease_dir, env[POOL_USER_ENV])
    raise LeaseError("no delegated id pool configured")


def base_binds():
    """Read-only host runtime: /usr, merged-usr symlinks, interpreter prefix outside /usr."""
    binds, links = [("/usr", "/usr", "ro")], []
    for p in ("/lib", "/lib64", "/bin", "/sbin"):
        if os.path.islink(p):
            links.append((os.readlink(p), p))
        elif os.path.isdir(p):
            binds.append((p, p, "ro"))
    return binds, links


def unit_spec(unit_id, newroot, cmd, lease, launcher_dir, **kw):
    binds, links = base_binds()
    return sandbox.UnitSpec(unit_id=unit_id, newroot=newroot, cmd=cmd,
                            ids=(lease.uid_init, lease.gid_init, lease.uid_cand, lease.gid_cand),
                            binds=binds + kw.pop("binds", []), symlinks=links,
                            tmpfs=kw.pop("tmpfs", [("/tmp", 1 << 20, "1777", "cand"), ("/home", 1 << 20, "0700", "cand")]),
                            env=kw.pop("env", {"PATH": "/usr/bin:/bin"}), **kw)


def run(work_root: str, env=None) -> dict:
    env = os.environ if env is None else env
    caps = {"kernel": platform.release(), "arch": platform.machine(), "euid": os.geteuid()}
    res = {k: UNK for k in ("launcher_build", "id_pool", "cgroup2_delegation", "clone3_into_cgroup",
                             "user_namespace_maps", "mount_pid_net_namespaces", "pivot_root_private_root",
                             "probe_isolation", "trusted_init_lifecycle")}
    ev = {}
    tmp = tempfile.mkdtemp(prefix="selftest-", dir=work_root)
    os.chmod(tmp, 0o711)
    try:
        try:
            with open(sandbox.LAUNCHER_SOURCE, "rb") as fh:
                src = fh.read()
            with open(TOOLCHAIN_PIN, "rb") as fh:
                tool = sandbox.trusted_toolchain(fh.read())
            info = sandbox.build_launcher(src, os.path.join(tmp, "bin"), tool)
            res["launcher_build"] = PASS
            ev["init_digest"] = info["init_digest"]
        except Exception as exc:  # noqa: BLE001 - any build failure is FAIL
            res["launcher_build"], ev["launcher_build"] = FAIL, str(exc)[:500]
            return {"capabilities": res, "facts": caps, "evidence": ev}
        try:
            pool = id_pool(env, shared_lease_dir(env))
            lease = pool.acquire("selftest")
            res["id_pool"] = PASS
        except (LeaseError, OSError, ValueError) as exc:
            res["id_pool"], ev["id_pool"] = FAIL, str(exc)
            return {"capabilities": res, "facts": caps, "evidence": ev}
        leaf = rel = None
        deleg = None
        if env.get(CGROUP_ENV):
            try:
                deleg = Delegation(env[CGROUP_ENV])
                ev["cgroup_setup"] = deleg.setup()
                leaf, ev["cgroup_readback"] = deleg.create_leaf("selftest", SELFTEST_LIMITS)
                rel = deleg.relative(leaf)
                res["cgroup2_delegation"] = PASS
            except (CgroupError, OSError) as exc:
                res["cgroup2_delegation"], ev["cgroup2_delegation"] = FAIL, str(exc)[:500]
        else:
            res["cgroup2_delegation"], ev["cgroup2_delegation"] = FAIL, f"{CGROUP_ENV} not set"
        spec = unit_spec("selftest", os.path.join(tmp, "root"), ["/usr/bin/true"], lease,
                         os.path.dirname(info["path"]), cgroup_leaf=leaf, cgroup_rel=rel, timeout_s=20,
                         forbid=["/root", work_root], map_helper=env.get(MAP_HELPER_ENV) or None)
        rec = sandbox.run_unit(spec, info["path"], events=Delegation.events if leaf else None,
                               host_id_paths=["/root", work_root])
        proto = rec.get("protocol", [])
        ev["selftest_record"] = {k: rec.get(k) for k in ("status", "reasons", "init_ns", "maps", "init_cgroup",
                                                        "setgroups", "protocol", "launcher_stderr",
                                                        "clone_into_cgroup", "probe", "init_report", "init_exit")}
        res["mount_pid_net_namespaces"] = PASS if rec.get("init_ns") and "CLONED" in proto and \
            not any("namespaces not distinct" in r for r in rec["reasons"]) else FAIL
        res["user_namespace_maps"] = PASS if "GATE" not in str(rec["reasons"]) and "ROOT_READY" in proto else FAIL
        res["pivot_root_private_root"] = PASS if "ROOT_READY" in proto else FAIL
        res["probe_isolation"] = PASS if rec.get("probe") and not rec["probe"].get("reasons") else FAIL
        res["trusted_init_lifecycle"] = PASS if rec["status"] is None and rec["init_report"]["exit_status"] == 0 \
            else FAIL
        if leaf:
            res["clone3_into_cgroup"] = PASS if rec.get("clone_into_cgroup") and rec.get("init_cgroup") == f"0::{rel}" \
                and rec["status"] is None else FAIL
            try:
                if Delegation.populated(leaf):
                    res["trusted_init_lifecycle"] = FAIL
            finally:
                Delegation.remove_leaf(leaf)
        else:
            res["clone3_into_cgroup"], ev["clone3_into_cgroup"] = UNK, "no delegated cgroup to clone into"
        try:
            pool.release(lease)
        except LeaseError as exc:
            res["id_pool"], ev["id_pool_release"] = FAIL, str(exc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"capabilities": res, "facts": caps, "evidence": ev}
