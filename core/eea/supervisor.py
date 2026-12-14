"""EEA Supervisor preflight and gate (design section 8).

Runs outside any candidate sandbox, reads only git objects of the locked ``base_commit`` in a
Supervisor-owned repository, and refuses to launch candidate code unless every precondition holds.
Candidate code runs only through execute.execute, after every precondition (trust-anchor pin, key
custody, ledger, resource policy, runtime lock, and an executable capability selftest with every
capability PASS) has held. Otherwise the result is UNKNOWN or BLOCKED and nothing is executed.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from . import BLOCKED, PRODUCTION_ENVIRONMENT, UNKNOWN
from . import capability, gitread, runlock, selftest
from .execute import ExecConfig, execute
from .ledger import EvidenceLedger, LedgerError, NonceLedger
from .signer import Signer
from .canonical import digest, sha256_hex
from .protected import locked_import_names, protected_hits
from .signer import CustodyError, check_key_custody
from . import trust_pin
from .trust_anchor import load_trust_anchors

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
SELF_PATHS = tuple(sorted(f"core/eea/{p.name}" for p in Path(__file__).parent.glob("*.py"))) + (
    "scripts/eea_supervisor.py", "core/eea/native/eea_launch.c", "eea/toolchain.json")
BUNDLE_PREFIXES = ("tests/",)
BUNDLE_FILES = ("pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini", "conftest.py")
RESOURCE_POLICY_PATH = "eea/resource_policy.json"
RUNTIME_LOCK_PATH = "eea/requirements.lock"
RESOURCE_POLICY_V1 = {
    "schema": "aios.eea.resource_policy/v1", "output_required_for_attestation": False,
    "units": {
        "file": {"pids_max": 256, "memory_max": 2147483648, "memory_swap_max": 0, "memory_oom_group": 0,
                 "cpu_max": "200000 100000", "wall_timeout_s": 600, "rlimit_fsize": 268435456,
                 "rlimit_nofile": 1024, "rlimit_core": 0, "tmpfs_bytes": 536870912, "output_cap_bytes": 16777216},
        "test_node": {"pids_max": 128, "memory_max": 1073741824, "memory_swap_max": 0, "memory_oom_group": 0,
                      "cpu_max": "100000 100000", "wall_timeout_s": 120, "rlimit_fsize": 268435456,
                      "rlimit_nofile": 1024, "rlimit_core": 0, "tmpfs_bytes": 268435456,
                      "output_cap_bytes": 16777216},
    },
}
REQUEST_FIELDS = ("run_id", "repository", "repository_id", "pr_number", "pr_base_sha", "pr_head_sha",
                  "merge_base_sha")


def launch_candidate(**kw):
    """The only path to candidate execution. Called after every precondition held."""
    return execute(**kw)


def _self_integrity(git_dir, base, root: Path):
    """Byte-compare every Supervisor file with its blob at base_commit (no hash shortcut)."""
    reasons, digests = [], {}
    for rel in SELF_PATHS:
        want = gitread.blob(git_dir, base, rel)
        digests[rel] = sha256_hex(want) if want is not None else None
        try:
            local = (root / rel).read_bytes()
        except OSError:
            reasons.append(f"supervisor file missing locally: {rel}")
            continue
        if want is None or local != want:
            reasons.append(f"supervisor code {rel} is not the locked base_commit version")
    return reasons, digest(digests)


def run(request: dict, *, git_dir: str, key_path: str | None, ledger_dir: str | None,
        candidate_roots=(), environ=None, supervisor_root: Path = PACKAGE_ROOT,
        exec_config: ExecConfig | None = None, signer=None) -> dict:
    """``signer``: an external signer client (signing.RemoteSigner). Without it the runner key file is
    used and custody is ``ci-runner-file`` (never production)."""
    env = os.environ if environ is None else environ
    unknown, blocked, bind = [], [], {}
    result = {"schema": "aios.eea.preflight/v1", "candidate_executed": False, "bindings": bind}

    def finish():
        result["status"] = BLOCKED if blocked else UNKNOWN
        result["reasons"] = blocked + unknown
        return result

    if not isinstance(request, dict) or any(f not in request for f in REQUEST_FIELDS):
        unknown.append("request incomplete")
        return finish()
    base_req, head = request["merge_base_sha"], request["pr_head_sha"]
    if not all(gitread.is_sha(request[f]) for f in ("pr_base_sha", "pr_head_sha", "merge_base_sha")):
        unknown.append("request SHAs must be full commit ids (branch names are never identities)")
        return finish()
    for root in candidate_roots:
        if os.path.realpath(git_dir).startswith(os.path.realpath(root).rstrip("/") + "/") or \
                os.path.realpath(git_dir) == os.path.realpath(root):
            blocked.append("Supervisor repository is inside a candidate-writable root")
            return finish()
    try:
        for c in (request["pr_base_sha"], head):
            gitread.resolve_commit(git_dir, c)
        mb = gitread.merge_base(git_dir, request["pr_base_sha"], head)
    except gitread.GitReadError as exc:
        unknown.append(f"cannot resolve commits: {exc}")
        return finish()
    if mb != base_req:
        unknown.append(f"merge base moved ({mb} != {base_req}): stale request, new run required")
        return finish()
    base = mb
    bind.update(base_commit=base, candidate_commit=head, candidate_tree=gitread.tree_id(git_dir, head),
                patch_digest=sha256_hex(gitread.binary_patch(git_dir, base, head)))

    self_reasons, bind["supervisor_code_digest"] = _self_integrity(git_dir, base, Path(supervisor_root))
    unknown += self_reasons

    lock = gitread.blob(git_dir, base, RUNTIME_LOCK_PATH)
    hits = protected_hits(gitread.changed_paths(git_dir, base, head),
                          locked_import_names(lock.decode("utf-8", "replace") if lock else ""))
    if hits:
        blocked.append(f"patch touches protected paths: {hits}")

    entries = gitread.tree_entries(git_dir, base)
    bundle = sorted((p, oid) for p, _m, oid in entries
                    if p.startswith(BUNDLE_PREFIXES) or p.rsplit("/", 1)[-1] in BUNDLE_FILES)
    bind["test_bundle_digest"] = digest(bundle)

    pres = trust_pin.load(env, repository_id=request["repository_id"], candidate_roots=candidate_roots)
    bind["trust_pin_digest"] = pres.pin.digest if pres.pin else None
    # R4: the environment comes only from the independent pin, never from an environment variable
    bind["environment"] = pres.pin.environment if pres.pin else None
    # R2: a production environment pin without v2 verification (authority keys, independent mark, signed
    # revocation list) cannot be trusted here: refuse execution instead of producing unverifiable evidence.
    if pres.pin is not None and pres.pin.environment == PRODUCTION_ENVIRONMENT \
            and not trust_pin.production_pin_ok(pres.pin):
        unknown.append("eea-production requires a v2 trust pin verified against an independent high-water mark "
                       "and a signed revocation list: execution refused")
    if pres.status == BLOCKED:
        blocked += list(pres.reasons)
    elif pres.status == UNKNOWN:
        unknown += list(pres.reasons)
    anchors = load_trust_anchors(git_dir, base, pin=pres.pin, candidate_roots=candidate_roots)
    bind["trust_anchors_digest"] = anchors.digest
    if pres.status is not None:
        pass  # already reported; anchors without a usable pin add nothing
    elif anchors.status == BLOCKED:
        blocked += list(anchors.reasons)
    elif anchors.status == UNKNOWN:
        unknown += list(anchors.reasons)

    if signer is None:
        try:
            check_key_custody(key_path, forbidden_roots=tuple(candidate_roots) + (git_dir,))
        except CustodyError as exc:
            unknown.append(f"signing key unusable: {exc}")
    elif not hasattr(signer, "sign") or not isinstance(getattr(signer, "custody", None), str):
        unknown.append("external signer client malformed")
    elif anchors.status is None and (anchors.keys.get(getattr(signer, "key_id", None)) != getattr(signer, "public_key_hex", None)
                                     or signer.custody not in anchors.allowed_custody):
        unknown.append("external signer key or custody is not pinned by the trust anchors")
    if not ledger_dir or any(os.path.realpath(ledger_dir).startswith(os.path.realpath(r).rstrip("/") + "/")
                             or os.path.realpath(ledger_dir) == os.path.realpath(r) for r in candidate_roots):
        unknown.append("evidence ledger missing or inside a candidate root")

    policy_raw = gitread.blob(git_dir, base, RESOURCE_POLICY_PATH)
    try:
        policy_ok = policy_raw is not None and json.loads(policy_raw) == RESOURCE_POLICY_V1
    except ValueError:
        policy_ok = False
    bind["resource_policy_digest"] = sha256_hex(policy_raw) if policy_raw else None
    if not policy_ok:
        unknown.append("resource policy v1 absent or differs at base_commit")
    if lock is None:
        unknown.append("runtime lock eea/requirements.lock absent at base_commit; runtime cannot be built/verified")
    bind["runtime_lock_digest"] = sha256_hex(lock) if lock else None

    result["capability_static"] = capability.probe(env)
    if exec_config is None:
        unknown.append("no execution configuration (work root, delegated cgroup, id pool): candidate not run")
        return finish()
    for root in candidate_roots:
        if os.path.realpath(exec_config.work_root).startswith(os.path.realpath(root).rstrip("/") + "/"):
            blocked.append("Supervisor work root is inside a candidate root")
            return finish()
    from . import runner_attestation
    ra_ledger = None
    if exec_config.env.get(runner_attestation.FILE_ENV):
        try:
            ra_dir = os.path.realpath(ledger_dir).rstrip("/") + ".runner-attestation-nonces"  # sibling: the evidence ledger holds only its chain
            os.makedirs(ra_dir, mode=0o700, exist_ok=True)
            ra_ledger = NonceLedger(ra_dir, forbidden_roots=tuple(candidate_roots))
        except (OSError, LedgerError):
            ra_ledger = None  # evaluate() then reports the statement as invalid
    bind["runner_attestation"] = {k: v for k, v in runner_attestation.evaluate(
        exec_config.env, anchors.runner_keys, exec_config.env.get(selftest.CGROUP_ENV),
        anchors_digest=anchors.digest, run_id=request.get("run_id"),
        supervisor_code_digest=bind["supervisor_code_digest"], nonce_ledger=ra_ledger,
        repository_id=request.get("repository_id"), environment=bind["environment"]).items()}
    run_lock = None  # without a delegated root the selftest fails cgroup2_delegation and nothing runs
    if exec_config.env.get(selftest.CGROUP_ENV):
        try:
            run_lock = runlock.RunLock(selftest.lock_dir(exec_config.env), exec_config.env[selftest.CGROUP_ENV],
                                   run_id=str(request["run_id"]))
            bind["run_lock"] = run_lock.acquire()
        except (runlock.RunLockError, OSError) as exc:
            unknown.append(f"exclusive cgroup execution lock not acquired: {exc}")
            return finish()
    try:
        cap = selftest.run(exec_config.work_root, exec_config.env)
        result["capability"] = cap
        bind["capability_report_digest"] = digest(cap["capabilities"])
        for name, state in sorted(cap["capabilities"].items()):
            if state != "PASS":
                unknown.append(f"runner capability {name}: {state}")
        if unknown or blocked:
            return finish()
        try:
            if signer is None:
                signer = Signer.from_runner_file(key_path, forbidden_roots=tuple(candidate_roots) + (git_dir,))
            ledger = EvidenceLedger(ledger_dir, forbidden_roots=tuple(candidate_roots))
        except (CustodyError, LedgerError) as exc:
            unknown.append(f"signer/ledger unusable: {exc}")
            return finish()
        forbid = tuple(p for p in (key_path, ledger_dir, os.path.dirname(os.path.realpath(git_dir)), *candidate_roots)
                       if p)
        cfg = ExecConfig(**{**exec_config.__dict__, "forbid": tuple(exec_config.forbid) + forbid})
        ex = launch_candidate(request=request, git_dir=git_dir, bind=bind, policy=RESOURCE_POLICY_V1, lock_bytes=lock,
                              anchors_digest=anchors.digest, cap_digest=bind["capability_report_digest"], signer=signer,
                              ledger=ledger, cfg=cfg, self_digest=bind["supervisor_code_digest"])
        result["candidate_executed"] = ex["candidate_executed"]
        result["units"] = ex["units"]
        result["evidence"] = ex["evidence"]
        result["status"] = ex["status"]
        result["reasons"] = ex["reasons"]
        return result
    finally:
        try:
            if run_lock is not None:
                run_lock.release()
        except runlock.RunLockError as exc:
            result.setdefault("reasons", []).append(str(exc))
            if result.get("status") not in (BLOCKED,):
                result["status"] = UNKNOWN
