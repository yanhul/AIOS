"""EEA Supervisor preflight and gate (design section 8).

Runs outside any candidate sandbox, reads only git objects of the locked ``base_commit`` in a
Supervisor-owned repository, and refuses to launch candidate code unless every precondition holds.
In this code the sandbox launcher does not exist, so the result is always UNKNOWN or BLOCKED and
``candidate_executed`` is always False.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from . import BLOCKED, UNKNOWN
from . import capability, gitread
from .canonical import digest, sha256_hex
from .protected import locked_import_names, protected_hits
from .signer import CustodyError, check_key_custody
from .trust_anchor import PIN_ENV, load_trust_anchors

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
SELF_PATHS = tuple(sorted(f"core/eea/{p.name}" for p in Path(__file__).parent.glob("*.py"))) + (
    "scripts/eea_supervisor.py",)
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


class CandidateLaunchRefused(RuntimeError):
    pass


def git_blob_id(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def launch_candidate(*_a, **_k):
    """The OS sandbox launcher (section 5) is not implemented. Never runs candidate code."""
    raise CandidateLaunchRefused("sandbox launcher not implemented; candidate code is never executed")


def _self_integrity(git_dir, base, root: Path):
    reasons = []
    entries = {p: oid for p, _m, oid in gitread.tree_entries(git_dir, base)}
    for rel in SELF_PATHS:
        try:
            local = git_blob_id((root / rel).read_bytes())
        except OSError:
            reasons.append(f"supervisor file missing locally: {rel}")
            continue
        if entries.get(rel) != local:
            reasons.append(f"supervisor code {rel} is not the locked base_commit version")
    return reasons, digest({rel: entries.get(rel) for rel in SELF_PATHS})


def run(request: dict, *, git_dir: str, key_path: str | None, ledger_dir: str | None,
        candidate_roots=(), environ=None, supervisor_root: Path = PACKAGE_ROOT) -> dict:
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

    anchors = load_trust_anchors(git_dir, base, pin=env.get(PIN_ENV), candidate_roots=candidate_roots)
    bind["trust_anchors_digest"] = anchors.digest
    if anchors.status == BLOCKED:
        blocked += list(anchors.reasons)
    elif anchors.status == UNKNOWN:
        unknown += list(anchors.reasons)

    try:
        check_key_custody(key_path, forbidden_roots=tuple(candidate_roots) + (git_dir,))
    except CustodyError as exc:
        unknown.append(f"signing key unusable: {exc}")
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

    cap = capability.probe(env)
    bind["capability_report_digest"] = cap["digest"]
    result["capability"] = cap
    for name in capability.missing(cap):
        unknown.append(f"runner capability missing: {name}")

    if unknown or blocked:
        return finish()
    try:  # unreachable while SANDBOX_LAUNCHER_IMPLEMENTED is False; kept as a second barrier
        launch_candidate()
    except CandidateLaunchRefused as exc:
        unknown.append(str(exc))
    return finish()
