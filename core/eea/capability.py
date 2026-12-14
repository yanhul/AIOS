"""Runner capability probe (design sections 5, 5.2, 5.3, 13.1 item 2).

Read-only: inspects the runner, never creates namespaces or cgroups and never runs candidate code.
A check that cannot be decided is ``False``. The candidate may run only if every check is True;
``sandbox_launcher_implemented`` is False in this code, so that never happens.
"""
from __future__ import annotations

import os
import platform
import pwd

from .canonical import digest

REQUIRED_CONTROLLERS = ("cpu", "memory", "pids")
CGROUP_ROOT_ENV = "AIOS_EEA_CGROUP_DELEGATED_ROOT"
SANDBOX_LAUNCHER_IMPLEMENTED = False  # pivot_root + userns + eea-init + clone3(CLONE_INTO_CGROUP): not built


def _read(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


def _cgroup2_mount(mountinfo: str | None):
    for line in (mountinfo or "").splitlines():
        left, _, right = line.partition(" - ")
        if right.split(" ", 1)[0] == "cgroup2":
            return left.split(" ")[4]
    return None


def _subid_range(path, user):
    for line in (_read(path) or "").splitlines():
        parts = line.strip().split(":")
        if len(parts) == 3 and parts[0] == user and parts[1].isdigit() and parts[2].isdigit():
            return int(parts[1]), int(parts[2])
    return None


def probe(environ=None, root="/") -> dict:
    env = os.environ if environ is None else environ
    j = lambda *p: os.path.join(root, *[x.lstrip("/") for x in p])  # noqa: E731
    uid = os.geteuid()
    try:
        user = pwd.getpwuid(uid).pw_name
    except KeyError:
        user = str(uid)
    checks, facts = {}, {"kernel": platform.release(), "uid": uid, "user": user}

    max_userns = (_read(j("/proc/sys/user/max_user_namespaces")) or "0").strip()
    checks["user_namespaces_enabled"] = max_userns.isdigit() and int(max_userns) > 0
    sub_uid, sub_gid = _subid_range(j("/etc/subuid"), user), _subid_range(j("/etc/subgid"), user)
    facts["subuid"], facts["subgid"] = sub_uid, sub_gid
    checks["delegated_id_pool"] = bool(sub_uid and sub_gid and sub_uid[1] >= 4 and sub_gid[1] >= 4
                                       and sub_uid[0] > 0 and sub_gid[0] > 0)

    mount = _cgroup2_mount(_read(j("/proc/self/mountinfo")))
    facts["cgroup2_mount"] = mount
    checks["cgroup2_mounted"] = mount is not None
    delegated = env.get(CGROUP_ROOT_ENV)
    facts["cgroup_delegated_root"] = delegated
    ok_deleg = False
    if delegated and mount and os.path.realpath(j(delegated)).startswith(os.path.realpath(j(mount))):
        d = j(delegated)
        ctrls = set((_read(os.path.join(d, "cgroup.controllers")) or "").split())
        procs = _read(os.path.join(d, "cgroup.procs"))
        facts["delegated_controllers"] = sorted(ctrls)
        ok_deleg = (set(REQUIRED_CONTROLLERS) <= ctrls and procs is not None and procs.strip() == ""
                    and os.access(d, os.W_OK)
                    and os.access(os.path.join(d, "cgroup.subtree_control"), os.W_OK))
    elif mount:
        facts["root_controllers"] = sorted((_read(os.path.join(j(mount), "cgroup.controllers")) or "").split())
    checks["cgroup2_delegation_pids_memory_cpu"] = ok_deleg
    # clone3(CLONE_INTO_CGROUP) needs a launcher to exercise; without one it is not verified.
    checks["clone3_into_cgroup_verified"] = False
    checks["sandbox_launcher_implemented"] = SANDBOX_LAUNCHER_IMPLEMENTED
    report = {"schema": "aios.eea.capability/v1", "checks": checks, "facts": facts,
              "ready": all(checks.values())}
    report["digest"] = digest({k: v for k, v in report.items()})
    return report


def missing(report: dict) -> list[str]:
    return sorted(k for k, v in report.get("checks", {}).items() if v is not True)
