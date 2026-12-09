"""GitLab CI trace provenance binding (explicitly non-authenticating).

This module binds a raw trace digest to independently retrieved GitLab API
metadata. It does NOT authenticate the API response, the GitLab account, or
the trace producer. Its output is audit metadata only and MUST NOT authorize
targeted test selection; callers must retain FULL_SUITE unless a separate,
independent signed trust anchor is verified.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

_SCHEMA = "aios.gitlab-trace-provenance/v1"
_SHA_RE = re.compile(r"[0-9a-f]{40,64}")


def _required_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} is required")
    return value


def build_gitlab_trace_provenance(
    *, project_id: int, pipeline: dict[str, Any], job: dict[str, Any],
    raw_trace: str,
) -> dict[str, Any]:
    """Bind trace bytes to a failed job and its pipeline metadata.

    IDs, commit and ref must agree across the pipeline and job records.
    Only failed pipeline/job pairs are accepted as failure evidence.
    """
    if type(project_id) is not int or project_id <= 0:
        raise ValueError("project_id must be a positive integer")
    if not isinstance(pipeline, dict) or not isinstance(job, dict):
        raise ValueError("pipeline and job metadata must be objects")
    if not isinstance(raw_trace, str) or not raw_trace:
        raise ValueError("raw_trace must be non-empty text")

    pipeline_id = pipeline.get("id")
    job_pipeline = job.get("pipeline")
    if type(pipeline_id) is not int or pipeline_id <= 0:
        raise ValueError("pipeline id is invalid")
    if pipeline.get("project_id") != project_id:
        raise ValueError("pipeline project mismatch")
    if pipeline.get("status") != "failed" or job.get("status") != "failed":
        raise ValueError("pipeline and job must both be failed")
    if not isinstance(job_pipeline, dict) or job_pipeline.get("id") != pipeline_id:
        raise ValueError("job pipeline mismatch")
    if job_pipeline.get("project_id") != project_id:
        raise ValueError("job pipeline project mismatch")

    job_id = job.get("id")
    commit_sha = _required_text(pipeline.get("sha"), "pipeline sha")
    ref = _required_text(pipeline.get("ref"), "pipeline ref")
    if type(job_id) is not int or job_id <= 0:
        raise ValueError("job id is invalid")
    if job.get("ref") != ref:
        raise ValueError("job ref mismatch")
    commit = job.get("commit")
    if not isinstance(commit, dict) or commit.get("id") != commit_sha:
        raise ValueError("job commit mismatch")
    if not _SHA_RE.fullmatch(commit_sha):
        raise ValueError("pipeline sha is malformed")

    encoded = raw_trace.encode("utf-8")
    return {
        "schema": _SCHEMA,
        "project_id": project_id,
        "pipeline_id": pipeline_id,
        "job_id": job_id,
        "job_name": _required_text(job.get("name"), "job name"),
        "pipeline_status": "failed",
        "job_status": "failed",
        "commit_sha": commit_sha,
        "ref": ref,
        "trace_bytes": len(encoded),
        "trace_sha256": hashlib.sha256(encoded).hexdigest(),
        "provenance_status": "API_METADATA_BOUND_UNATTESTED",
        "trusted_for_narrowing": False,
    }


def verify_gitlab_trace_provenance(
    value: Any, *, expected_project_id: int, expected_pipeline_id: int,
    expected_job_id: int, expected_commit_sha: str, expected_ref: str,
    raw_trace: str,
) -> dict[str, Any]:
    """Check manifest consistency and expected identities; never authenticate it."""
    if not isinstance(value, dict):
        raise ValueError("provenance must be an object")
    expected_keys = {
        "schema", "project_id", "pipeline_id", "job_id", "job_name",
        "pipeline_status", "job_status", "commit_sha", "ref",
        "trace_bytes", "trace_sha256", "provenance_status",
        "trusted_for_narrowing",
    }
    if set(value) != expected_keys:
        raise ValueError("provenance fields are missing or unexpected")
    expected = {
        "schema": _SCHEMA,
        "project_id": expected_project_id,
        "pipeline_id": expected_pipeline_id,
        "job_id": expected_job_id,
        "commit_sha": expected_commit_sha,
        "ref": expected_ref,
        "pipeline_status": "failed",
        "job_status": "failed",
        "provenance_status": "API_METADATA_BOUND_UNATTESTED",
        "trusted_for_narrowing": False,
    }
    for key, item in expected.items():
        if value.get(key) != item:
            raise ValueError(f"provenance {key} mismatch")
    if not isinstance(value.get("job_name"), str) or not value["job_name"]:
        raise ValueError("provenance job_name is invalid")
    if not isinstance(raw_trace, str) or not raw_trace:
        raise ValueError("raw_trace must be non-empty text")
    encoded = raw_trace.encode("utf-8")
    if type(value.get("trace_bytes")) is not int or value["trace_bytes"] != len(encoded):
        raise ValueError("provenance trace_bytes mismatch")
    digest = value.get("trace_sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("provenance trace_sha256 is malformed")
    if digest != hashlib.sha256(encoded).hexdigest():
        raise ValueError("provenance trace_sha256 mismatch")
    return value


__all__ = ["build_gitlab_trace_provenance", "verify_gitlab_trace_provenance"]
