"""Evidence schema aios.eea/v1 (design section 9). No PASS field exists."""
from __future__ import annotations

from . import ATTESTED, SCHEMA, STATUSES

TOP_FIELDS = (
    "schema", "attestation_id", "nonce", "run_id", "repository", "base_commit", "base_ref_resolution",
    "candidate_commit", "candidate_tree", "patch_digest", "hash_seed", "base_inventory", "base_inventory_digest",
    "inventory_count", "plan_digest", "test_bundle_digest", "runtime_digest", "env_digest", "config_digest",
    "sandbox_policy_digest", "resource_policy_digest", "probe_result", "probe_mount_table_digest",
    "init_digest", "runtime_inventory_digest", "runtime_tree_digest", "trust_anchors_digest", "trust_pin_digest",
    "runner_attestation", "launcher_source_digest", "toolchain", "interpreter_sha256", "environment",
    "capability_report_digest", "execution_units", "started_at", "finished_at", "expires_at",
    "status", "reasons", "supervisor_identity",
)
REF_FIELDS = ("repository_id", "pr_number", "pr_base_sha", "pr_head_sha", "merge_base_sha", "resolved_at")
UNIT_FIELDS = (
    "unit_id", "granularity", "requested_nodes", "process_identity", "observed_end", "exit_status", "signal",
    "timed_out", "wall_ns", "stdout_digest", "stderr_digest", "stdout_retained_digest",
    "stderr_retained_digest", "untrusted_claim_digest", "termination_outcome", "output_truncated",
    "stdout_bytes_total", "stderr_bytes_total", "cgroup_events", "init_report",
)
OUTCOMES = frozenset({"exited", "signaled", "oom_kill", "pids_max", "timeout"})
GRANULARITY = frozenset({"file", "test_node"})


class EvidenceBuildError(ValueError):
    pass


def build_unsigned(fields: dict) -> dict:
    missing = [f for f in TOP_FIELDS if f not in fields]
    extra = [f for f in fields if f not in TOP_FIELDS]
    if missing or extra:
        raise EvidenceBuildError(f"missing={missing} extra={extra}")
    if fields["schema"] != SCHEMA or fields["status"] not in STATUSES:
        raise EvidenceBuildError("schema/status")
    if fields["status"] == ATTESTED and fields["probe_result"] != "clean":
        raise EvidenceBuildError("ATTESTED requires a clean probe")
    return dict(fields)


def sign(unsigned: dict, signer) -> dict:
    ev = build_unsigned(unsigned)
    ident = ev["supervisor_identity"]
    if ident.get("key_id") != signer.key_id or ident.get("custody") != signer.custody:
        raise EvidenceBuildError("supervisor_identity does not match signer")
    return dict(ev, signature=signer.sign(ev))
