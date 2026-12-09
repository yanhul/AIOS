from __future__ import annotations

import copy

import pytest

from core.gitlab_trace_provenance import (
    build_gitlab_trace_provenance,
    verify_gitlab_trace_provenance,
)

PROJECT = 88352511
PIPELINE_ID = 3172858632
JOB_ID = 18785283341
COMMIT = "99836e03288078cc65750d2bfa0ef35b1ff5bd90"
REF = "wip/failure-fingerprint-targeted-runner"
TRACE = "trace\nModuleNotFoundError: No module named 'core'\n"


def metadata():
    pipeline = {
        "id": PIPELINE_ID, "project_id": PROJECT, "sha": COMMIT,
        "ref": REF, "status": "failed",
    }
    job = {
        "id": JOB_ID, "status": "failed", "name": "aios-freehand-always-on-full-suite",
        "ref": REF, "commit": {"id": COMMIT},
        "pipeline": {"id": PIPELINE_ID, "project_id": PROJECT},
    }
    return pipeline, job


def test_builds_and_verifies_failed_gitlab_trace_binding():
    pipeline, job = metadata()
    manifest = build_gitlab_trace_provenance(
        project_id=PROJECT, pipeline=pipeline, job=job, raw_trace=TRACE,
    )
    assert manifest["provenance_status"] == "API_METADATA_BOUND_UNATTESTED"
    assert manifest["trusted_for_narrowing"] is False
    assert manifest["trace_bytes"] == len(TRACE.encode("utf-8"))
    assert len(manifest["trace_sha256"]) == 64
    assert verify_gitlab_trace_provenance(
        manifest, expected_project_id=PROJECT, expected_pipeline_id=PIPELINE_ID,
        expected_job_id=JOB_ID, expected_commit_sha=COMMIT,
        expected_ref=REF, raw_trace=TRACE,
    ) == manifest


@pytest.mark.parametrize("mutation, message", [
    (lambda p: p.update(project_id=7), "project_id mismatch"),
    (lambda p: p.update(pipeline_id=7), "pipeline_id mismatch"),
    (lambda p: p.update(job_id=7), "job_id mismatch"),
    (lambda p: p.update(commit_sha="0" * 40), "commit_sha mismatch"),
    (lambda p: p.update(ref="main"), "ref mismatch"),
    (lambda p: p.update(job_status="success"), "job_status mismatch"),
    (lambda p: p.update(trusted_for_narrowing=True), "trusted_for_narrowing mismatch"),
    (lambda p: p.update(trace_sha256="0" * 64), "trace_sha256 mismatch"),
    (lambda p: p.update(extra="unexpected"), "missing or unexpected"),
])
def test_verifier_rejects_tampered_manifest(mutation, message):
    pipeline, job = metadata()
    manifest = build_gitlab_trace_provenance(
        project_id=PROJECT, pipeline=pipeline, job=job, raw_trace=TRACE,
    )
    mutation(manifest)
    with pytest.raises(ValueError, match=message):
        verify_gitlab_trace_provenance(
            manifest, expected_project_id=PROJECT, expected_pipeline_id=PIPELINE_ID,
            expected_job_id=JOB_ID, expected_commit_sha=COMMIT,
            expected_ref=REF, raw_trace=TRACE,
        )


def test_builder_rejects_pipeline_job_identity_mismatch():
    pipeline, job = metadata()
    job["commit"]["id"] = "0" * 40
    with pytest.raises(ValueError, match="job commit mismatch"):
        build_gitlab_trace_provenance(
            project_id=PROJECT, pipeline=pipeline, job=job, raw_trace=TRACE,
        )


def test_builder_rejects_non_failed_job_or_pipeline():
    pipeline, job = metadata()
    job["status"] = "success"
    with pytest.raises(ValueError, match="both be failed"):
        build_gitlab_trace_provenance(
            project_id=PROJECT, pipeline=pipeline, job=job, raw_trace=TRACE,
        )


def test_verifier_rejects_trace_byte_or_content_change():
    pipeline, job = metadata()
    manifest = build_gitlab_trace_provenance(
        project_id=PROJECT, pipeline=pipeline, job=job, raw_trace=TRACE,
    )
    with pytest.raises(ValueError, match="trace_bytes mismatch"):
        verify_gitlab_trace_provenance(
            manifest, expected_project_id=PROJECT, expected_pipeline_id=PIPELINE_ID,
            expected_job_id=JOB_ID, expected_commit_sha=COMMIT,
            expected_ref=REF, raw_trace=TRACE + "extra",
        )
