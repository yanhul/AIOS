#!/usr/bin/env python3
"""Rootless launcher feasibility probe (measurement only; never used to run candidates).

Run as an unprivileged user. Records, by execution, whether each step works without root:
newuidmap/newgidmap, subordinate ranges, two-entry maps, setgroups clearing, mount namespace,
pivot_root, PID 1 lifecycle, cgroup v2 delegation, clone3(CLONE_INTO_CGROUP).

--mode outside : Supervisor outside the delegated subtree (the design's topology).
--mode inside  : the workflow placed this process in D/supervisor beforehand (design deviation),
                 to measure whether CLONE_INTO_CGROUP then works without root.
"""
import argparse
import json
import os
import pwd
import shutil
import stat
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from core.eea import sandbox, selftest  # noqa: E402
from core.eea.cgroup import CgroupError, Delegation  # noqa: E402
from core.eea.idlease import IdPool, LeaseError  # noqa: E402


class _MeasureDelegation(Delegation):
    def __init__(self, root):  # skips only the "Supervisor inside D" rule, for measurement
        self.root = os.path.realpath(root)
        self.units = os.path.join(self.root, "eea", "units")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-root", required=True)
    ap.add_argument("--mode", choices=("outside", "inside"), default="outside")
    a = ap.parse_args()
    user = pwd.getpwuid(os.geteuid()).pw_name
    rep = {"euid": os.geteuid(), "user": user, "mode": a.mode, "steps": {}}
    st = rep["steps"]
    for tool in ("/usr/bin/newuidmap", "/usr/bin/newgidmap"):
        try:
            m = os.stat(tool).st_mode
            st[os.path.basename(tool)] = "PASS" if m & stat.S_ISUID or os.getxattr(tool, "security.capability") \
                else "FAIL"
        except OSError as exc:
            st[os.path.basename(tool)] = f"FAIL ({exc.strerror})"
    try:
        rep["apparmor_restrict_unprivileged_userns"] = open(
            "/proc/sys/kernel/apparmor_restrict_unprivileged_userns").read().strip()
    except OSError:
        rep["apparmor_restrict_unprivileged_userns"] = None
    tmp = tempfile.mkdtemp(prefix="rootless-", dir=a.work_root)
    os.chmod(tmp, 0o711)
    try:
        with open(sandbox.LAUNCHER_SOURCE, "rb") as fh:
            src = fh.read()
        with open(selftest.TOOLCHAIN_PIN, "rb") as fh:
            info = sandbox.build_launcher(src, os.path.join(tmp, "bin"), sandbox.trusted_toolchain(fh.read()))
        leases = os.path.join(tmp, "leases")
        os.mkdir(leases, 0o700)
        try:
            pool = IdPool.from_subid(leases, user)
            lease = pool.acquire("rootless")
            st["subordinate_id_range"] = "PASS"
        except (LeaseError, OSError) as exc:
            st["subordinate_id_range"] = f"FAIL ({exc})"
            print(json.dumps(rep, indent=2))
            return 3
        leaf = rel = None
        root = os.environ.get(selftest.CGROUP_ENV)
        if root:
            try:
                d = Delegation(root) if a.mode == "outside" else _MeasureDelegation(root)
                rep["cgroup_setup"] = d.setup()
                leaf, _ = d.create_leaf(f"rootless-{os.getpid()}", selftest.SELFTEST_LIMITS)
                rel = d.relative(leaf)
                st["cgroup2_delegation"] = "PASS"
            except (CgroupError, OSError) as exc:
                st["cgroup2_delegation"] = f"FAIL ({exc})"
        else:
            st["cgroup2_delegation"] = "FAIL (no delegated root)"
        spec = selftest.unit_spec("rootless", os.path.join(tmp, "root"), ["/usr/bin/true"], lease, None,
                                  cgroup_leaf=leaf, cgroup_rel=rel, timeout_s=20, forbid=["/root"],
                                  map_helper="newuidmap")
        rec = sandbox.run_unit(spec, info["path"], events=Delegation.events if leaf else None)
        proto = rec.get("protocol", [])
        st["clone3_namespaces"] = "PASS" if "CLONED" in proto else f"FAIL ({rec['reasons']})"
        st["two_entry_maps_via_newuidmap"] = "PASS" if "MAPS_WRITTEN" in proto else f"FAIL ({rec['reasons']})"
        st["setgroups_cleared"] = "PASS" if "ROOT_READY" in proto else \
            f"FAIL (setgroups={rec.get('setgroups')}; {rec['reasons']})"
        st["mount_ns_and_pivot_root"] = st["setgroups_cleared"]
        st["probe_isolation"] = "PASS" if rec.get("probe") and not rec["probe"].get("reasons") else \
            f"FAIL ({rec.get('probe', {}).get('reasons') or rec['reasons']})"
        st["pid1_lifecycle"] = "PASS" if rec["status"] is None else f"FAIL ({rec['reasons']})"
        st["clone3_into_cgroup"] = ("PASS" if rec.get("clone_into_cgroup") and rec.get("init_cgroup") == f"0::{rel}"
                                    and rec["status"] is None else f"FAIL ({rec['reasons']})") if leaf else \
            "FAIL (no leaf)"
        rep["record"] = {k: rec.get(k) for k in ("setgroups", "maps", "init_cgroup", "launcher_stderr", "init_exit")}
        if leaf:
            Delegation.remove_leaf(leaf)
        try:
            pool.release(lease)
        except LeaseError:
            pass
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    rep["rootless_feasible"] = all(v == "PASS" for v in st.values())
    print(json.dumps(rep, indent=2, default=str))
    return 0 if rep["rootless_feasible"] else 3


if __name__ == "__main__":
    sys.exit(main())
