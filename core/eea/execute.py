"""Candidate execution after a successful preflight (design section 8 steps 1-6).

Everything here runs on the Supervisor side. Candidate code runs only inside sandbox.run_unit,
only in a verified leaf cgroup, and only after the trusted probe was accepted.
"""
from __future__ import annotations

import io
import os
import secrets
import shutil
import sys
import tarfile
import tempfile
import time
from dataclasses import dataclass, field

from . import ATTESTED, BLOCKED, SCHEMA, UNKNOWN
from . import baseline, gitread, runner_attestation, runtime, sandbox, selftest, toolchain
from .canonical import digest, sha256_hex
from .cgroup import CONTROLLERS, CgroupError, Delegation
from .evidence import sign
from .idlease import LeaseError
from .protected import shadow_hits

LAUNCHER_PATH = "core/eea/native/eea_launch.c"
ENV_ALLOW = {"PATH": "/usr/bin:/bin", "HOME": "/home", "TMPDIR": "/tmp", "LANG": "C.UTF-8",
             "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
PYTEST_ARGS = ("-I", "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir=/work", "-c", "/dev/null")


@dataclass
class ExecConfig:
    work_root: str                       # runner-owned, mode 0711, outside every candidate root
    env: dict = field(default_factory=dict)  # AIOS_EEA_CGROUP_DELEGATED_ROOT, AIOS_EEA_ID_POOL[_USER]
    wheel_cache: str | None = None
    granularity: str = "test_node"       # F7 targeted suite; "file" for the full suite
    select: tuple = ()                   # Supervisor-chosen base test files; empty = whole base inventory
    evidence_ttl_ns: int = 3600 * 10**9
    forbid: tuple = ()                   # host paths whose identities must be unreachable


def _extract(git_dir, commit, dest, uid=None, gid=None):
    data = gitread.git(git_dir, "archive", "--format=tar", commit)
    os.makedirs(dest, mode=0o755)
    with tarfile.open(fileobj=io.BytesIO(data)) as tf:
        tf.extractall(dest, filter="data")
    for dirpath, dirs, files in os.walk(dest):
        for n in dirs + files:
            p = os.path.join(dirpath, n)
            if uid is not None:
                os.lchown(p, uid, gid)
            if not os.path.islink(p):
                os.chmod(p, 0o755 if os.path.isdir(p) or os.access(p, os.X_OK) else 0o644)
    if uid is not None:
        os.chown(dest, uid, gid)


def _copy_tree(src, dest, uid, gid):
    shutil.copytree(src, dest, symlinks=True)
    for dirpath, dirs, files in os.walk(dest):
        for n in dirs + files:
            os.lchown(os.path.join(dirpath, n), uid, gid)
    os.chown(dest, uid, gid)


class _Ctx:
    def __init__(self, cfg, run_dir, launcher, rt, deleg, pool, policy, bundle):
        self.cfg, self.run_dir, self.launcher, self.rt = cfg, run_dir, launcher, rt
        self.deleg, self.pool, self.policy, self.bundle = deleg, pool, policy, bundle


def _run_one(ctx, unit_id, granularity, work_src, cmd_tail):
    limits = ctx.policy["units"][granularity]
    lease = ctx.pool.acquire(unit_id)
    leaf = None
    try:
        leaf, readback = ctx.deleg.create_leaf(unit_id, limits)
        udir = os.path.join(ctx.run_dir, unit_id)
        os.mkdir(udir, 0o711)
        work = os.path.join(udir, "work")
        _copy_tree(work_src, work, lease.uid_cand, lease.gid_cand)
        binds = [(ctx.rt["venv"], ctx.rt["venv"], "ro")]
        prefix = os.path.dirname(os.path.dirname(ctx.rt["interpreter"]))
        if not prefix.startswith("/usr"):
            binds.append((prefix, prefix, "ro"))
        binds += [(work, "/work", "rw"), (ctx.bundle, "/work/tests", "ro")]
        tm = limits["tmpfs_bytes"]
        spec = selftest.unit_spec(
            unit_id, os.path.join(udir, "root"), [os.path.join(ctx.rt["venv"], "bin", "python"), *PYTEST_ARGS,
                                                 *cmd_tail],
            lease, None, binds=binds, tmpfs=[("/home", tm, "0700", "cand"), ("/tmp", tm, "1777", "cand")],
            env=dict(ENV_ALLOW), rlimits={"fsize": limits["rlimit_fsize"], "nofile": limits["rlimit_nofile"],
                                          "core": limits["rlimit_core"]},
            chdir="/work", forbid=list(ctx.cfg.forbid) + [ctx.cfg.work_root], cgroup_leaf=leaf,
            cgroup_rel=ctx.deleg.relative(leaf), timeout_s=limits["wall_timeout_s"],
            output_cap=limits["output_cap_bytes"])
        rec = sandbox.run_unit(spec, ctx.launcher["path"], events=Delegation.events,
                               host_id_paths=list(ctx.cfg.forbid) + [ctx.cfg.work_root])
        rec["cgroup_readback"] = readback
        shutil.rmtree(udir, ignore_errors=True)
        return rec
    finally:
        if leaf:
            if Delegation.populated(leaf):
                Delegation.emergency_kill(leaf)
            Delegation.remove_leaf(leaf)
        try:
            ctx.pool.release(lease)
        except LeaseError:
            pass  # lease stays held (fail closed); a later run cannot reuse these ids


def _unit_evidence(rec, granularity, nodes):
    o, e, ir = rec["stdout"], rec["stderr"], rec["init_report"]
    outcome = sandbox.termination_outcome(rec)
    if rec.get("stop_reason") == "timeout":
        end = "timeout"
    elif ir["signal"] is not None:
        end = f"signal:{ir['signal']}"
    else:
        end = f"exit:{ir['exit_status']}"
    return {"unit_id": rec["unit_id"], "granularity": granularity, "requested_nodes": nodes,
            "process_identity": rec["process_identity"], "observed_end": end, "exit_status": ir["exit_status"],
            "signal": ir["signal"], "timed_out": bool(rec.get("timed_out")), "wall_ns": rec.get("wall_ns", 0),
            "stdout_digest": o["digest"], "stderr_digest": e["digest"],
            "stdout_retained_digest": o["retained_digest"], "stderr_retained_digest": e["retained_digest"],
            "untrusted_claim_digest": sha256_hex(o["retained"] + b"\0" + e["retained"]),
            "termination_outcome": outcome, "output_truncated": o["truncated"] or e["truncated"],
            "stdout_bytes_total": o["bytes_total"], "stderr_bytes_total": e["bytes_total"],
            "cgroup_events": {k: rec["cgroup_events"][k] for k in ("pids_max", "memory_max", "oom_kill")},
            "init_report": ir}


def execute(*, request, git_dir, bind, policy, lock_bytes, anchors_digest, cap_digest, signer, ledger,
            cfg: ExecConfig, self_digest) -> dict:
    base, head = bind["base_commit"], bind["candidate_commit"]
    out = {"status": UNKNOWN, "reasons": [], "candidate_executed": False, "evidence": None, "units": []}
    run_dir = tempfile.mkdtemp(prefix="run-", dir=cfg.work_root)
    os.chmod(run_dir, 0o711)
    started = time.time_ns()
    try:
        try:
            tool = sandbox.trusted_toolchain(gitread.blob(git_dir, base, toolchain.PIN_PATH))
            launcher = sandbox.build_launcher(gitread.blob(git_dir, base, LAUNCHER_PATH) or b"",
                                              os.path.join(run_dir, "bin"), tool)
        except sandbox.LauncherBuildError as exc:
            out["reasons"].append(f"launcher build failed: {exc}")
            return out
        try:
            cache = cfg.wheel_cache
            if not cache:
                cache = os.path.join(run_dir, "cache")
                os.mkdir(cache, 0o700)
                lp = os.path.join(run_dir, "requirements.lock")
                with open(lp, "wb") as fh:
                    fh.write(lock_bytes)
                runtime.fetch_wheels(lp, cache)
            rt = runtime.build(lock_bytes, cache, os.path.join(run_dir, "runtime"))
        except (runtime.RuntimeLockError, runtime.RuntimeBuildError, OSError) as exc:
            out["reasons"].append(f"runtime not built/verified: {exc}")
            return out
        shadow = shadow_hits(gitread.changed_paths(git_dir, base, head),
                             runtime.top_level_names(rt["venv"]) | frozenset(sys.stdlib_module_names))
        if shadow:
            out["status"] = BLOCKED
            out["reasons"].append(f"patch shadows runtime or stdlib modules: {shadow}")
            return out
        try:
            deleg = Delegation(cfg.env[selftest.CGROUP_ENV])
            deleg.setup()
            pool = selftest.id_pool(cfg.env, selftest.shared_lease_dir(cfg.env))
        except (CgroupError, LeaseError, KeyError, OSError, ValueError) as exc:
            out["reasons"].append(f"containment unavailable: {exc}")
            return out
        _extract(git_dir, base, os.path.join(run_dir, "base"))
        bundle = os.path.join(run_dir, "base", "tests")
        if not os.path.isdir(bundle):
            out["reasons"].append("base commit has no tests/ bundle")
            return out
        _extract(git_dir, head, os.path.join(run_dir, "cand"))
        bundle_before = sandbox.tree_digest(bundle)
        ctx = _Ctx(cfg, run_dir, launcher, rt, deleg, pool, policy, bundle)

        # Inventory from the base tree only (trusted code), inside the sandbox.
        inv_rec = _run_one(ctx, "collect", "file", os.path.join(run_dir, "base"),
                           ["--collect-only", *cfg.select])
        out["units"].append({k: inv_rec.get(k) for k in ("unit_id", "status", "reasons")})
        if inv_rec["status"] is not None or inv_rec["init_report"]["exit_status"] != 0 or \
                inv_rec["stdout"]["truncated"]:
            out["status"] = inv_rec["status"] or UNKNOWN
            out["reasons"].append(f"base inventory collection failed: {inv_rec['reasons']}")
            return out
        nodes = sorted({ln.strip() for ln in inv_rec["stdout"]["retained"].decode("utf-8", "replace").splitlines()
                        if "::" in ln and not ln.startswith(" ")})
        if cfg.select and any(n.split("::", 1)[0] not in cfg.select for n in nodes):
            out["reasons"].append("collected nodes outside the selected files")
            return out
        if not nodes:
            out["reasons"].append("base inventory is empty")
            return out
        if cfg.granularity == "file":
            groups = {}
            for n in nodes:
                groups.setdefault(n.split("::", 1)[0], []).append(n)
            plan = [{"unit_id": f"u{i:04d}", "granularity": "file", "requested_nodes": ns}
                    for i, (_f, ns) in enumerate(sorted(groups.items()))]
        else:
            plan = [{"unit_id": f"u{i:04d}", "granularity": "test_node", "requested_nodes": [n]}
                    for i, n in enumerate(nodes)]

        units, statuses, mount_digests = [], [], []
        for p in plan:
            target = p["requested_nodes"] if p["granularity"] == "test_node" else [p["requested_nodes"][0].split("::")[0]]
            rec = _run_one(ctx, p["unit_id"], p["granularity"], os.path.join(run_dir, "cand"), target)
            out["candidate_executed"] = out["candidate_executed"] or rec["candidate_started"]
            out["units"].append({k: rec.get(k) for k in ("unit_id", "status", "reasons", "stop_reason")})
            statuses.append(rec["status"])
            if rec["status"] is None:
                units.append(_unit_evidence(rec, p["granularity"], p["requested_nodes"]))
                mount_digests.append(rec["probe"]["mount_table_digest"])
            else:
                out["reasons"] += [f"{p['unit_id']}: {r}" for r in rec["reasons"]]

        # Seal: no process is left (every unit's cgroup verified empty); re-hash bundle and runtime.
        reasons = []
        if sandbox.tree_digest(bundle) != bundle_before:
            reasons.append("test bundle changed during execution")
        if sandbox.tree_digest(rt["venv"]) != rt["runtime_tree_digest"]:
            reasons.append("runtime tree changed during execution")
        if reasons or BLOCKED in statuses:
            status = BLOCKED
        elif all(s is None for s in statuses):
            status = ATTESTED
        else:
            status = UNKNOWN
        out["reasons"] += reasons
        now = time.time_ns()
        fields = {
            "schema": SCHEMA, "attestation_id": secrets.token_hex(16), "nonce": secrets.token_hex(16),
            "run_id": request["run_id"], "repository": request["repository"], "base_commit": base,
            "base_ref_resolution": {k: request[k] for k in ("repository_id", "pr_number", "pr_base_sha",
                                                            "pr_head_sha", "merge_base_sha")} | {"resolved_at": started},
            "candidate_commit": head, "candidate_tree": bind["candidate_tree"], "patch_digest": bind["patch_digest"],
            "hash_seed": "random", "base_inventory": nodes, "base_inventory_digest": digest(sorted(nodes)),
            "inventory_count": len(nodes), "plan_digest": digest(plan),
            "test_bundle_digest": bind["test_bundle_digest"],
            "runtime_digest": baseline.runtime_digest(rt["lock_digest"], rt["interpreter_digest"]),
            "env_digest": digest(ENV_ALLOW), "config_digest": digest(list(PYTEST_ARGS)),
            "sandbox_policy_digest": baseline.sandbox_policy_digest(
                launcher_source_digest=launcher["source_digest"], resource_policy_digest=bind["resource_policy_digest"],
                controllers=CONTROLLERS, env=ENV_ALLOW, pytest_args=PYTEST_ARGS),
            "launcher_source_digest": launcher["source_digest"], "toolchain": launcher["toolchain"],
            "interpreter_sha256": rt["interpreter_digest"], "environment": bind.get("environment"),
            "resource_policy_digest": bind["resource_policy_digest"],
            "probe_result": "clean" if status == ATTESTED else "incomplete",
            "probe_mount_table_digest": digest(mount_digests), "init_digest": launcher["init_digest"],
            "runtime_inventory_digest": rt["runtime_inventory_digest"], "runtime_tree_digest": rt["runtime_tree_digest"],
            "trust_anchors_digest": anchors_digest, "trust_pin_digest": bind.get("trust_pin_digest"),
            "runner_attestation": runner_attestation.confirm_launcher(bind.get("runner_attestation"),
                                                                  launcher["init_digest"]),
            "capability_report_digest": cap_digest,
            "execution_units": units if status == ATTESTED else [], "started_at": started, "finished_at": now,
            "expires_at": now + cfg.evidence_ttl_ns, "status": status, "reasons": out["reasons"][:50],
            "supervisor_identity": {"key_id": signer.key_id, "code_digest": self_digest, "custody": signer.custody},
        }
        ev = sign(fields, signer)
        ledger.append(ev)
        out.update(status=status, evidence=ev)
        return out
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
