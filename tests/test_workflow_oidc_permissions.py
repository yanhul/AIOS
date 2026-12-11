"""No job that can run untrusted code may receive an OIDC token or attestation write.

PR #189 granted ``id-token: write`` and ``attestations: write`` to the full-suite job,
which also ran on ``pull_request`` (head code) and ``workflow_dispatch`` (any ref). A job
with those permissions may run only on a push to main, and runs no other trigger.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
PRIVILEGED = ("id-token", "attestations")
_TRUSTED_IF = re.compile(
    r"^\$\{\{\s*github\.event_name\s*==\s*'push'\s*&&\s*github\.ref\s*==\s*'refs/heads/main'\s*\}\}$")


def _triggers(doc) -> set[str]:
    on = doc.get("on", doc.get(True))  # PyYAML reads a bare `on:` key as True
    if isinstance(on, str):
        return {on}
    return set(on or {})


def _grants_privileged(perms) -> bool:
    if perms in ("write-all",):
        return True
    if isinstance(perms, dict):
        return any(perms.get(k) == "write" for k in PRIVILEGED)
    return False


def violations(doc) -> list[str]:
    out = []
    if _grants_privileged(doc.get("permissions")):
        out.append("workflow-level permissions grant OIDC/attestation write")
    for name, job in (doc.get("jobs") or {}).items():
        perms = job.get("permissions", doc.get("permissions"))
        if not _grants_privileged(perms):
            continue
        cond = str(job.get("if", "")).strip()
        if not _TRUSTED_IF.match(cond):
            out.append(f"job {name!r} has OIDC/attestation write without the push-to-main gate (if: {cond!r})")
    return out


OLD_189 = """
on:
  push: {branches: [wip/f7-sigstore-provenance-main]}
  pull_request: {branches: [main]}
  workflow_dispatch:
permissions: {contents: read}
jobs:
  full-suite:
    runs-on: ubuntu-latest
    permissions: {contents: read, id-token: write, attestations: write}
    steps: [{run: python -m pytest -q}]
"""


@pytest.mark.parametrize("text,bad", [
    (OLD_189, True),
    ("on: [pull_request]\npermissions: write-all\njobs: {t: {runs-on: x, steps: []}}", True),
    ("on: [pull_request, push]\njobs: {a: {runs-on: x, if: \"${{ github.event_name != 'pull_request' }}\","
     " permissions: {id-token: write}, steps: []}}", True),
    ("on: [workflow_dispatch, push]\njobs: {a: {runs-on: x, if: \"${{ github.event_name == 'workflow_dispatch' "
     "|| github.ref == 'refs/heads/main' }}\", permissions: {attestations: write}, steps: []}}", True),
    ("on: [push]\njobs: {a: {runs-on: x, if: \"${{ github.event_name == 'push' && "
     "github.ref == 'refs/heads/main' }}\", permissions: {id-token: write}, steps: []}}", False),
])
def test_detector(text, bad):
    assert bool(violations(yaml.safe_load(text))) is bad


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_repository_workflows_never_hand_oidc_to_untrusted_jobs(path):
    assert violations(yaml.safe_load(path.read_text(encoding="utf-8"))) == []


def test_f7_test_jobs_assert_they_have_no_oidc_token():
    doc = yaml.safe_load((ROOT / ".github/workflows/f7-targeted-runner.yml").read_text(encoding="utf-8"))
    for name in ("targeted", "full-suite"):
        job = doc["jobs"][name]
        assert job["permissions"] == {"contents": "read"}, name
        assert "ACTIONS_ID_TOKEN_REQUEST_URL" in job["steps"][0]["run"], name
    assert set(doc["jobs"]["attest"]["needs"]) == {"targeted", "full-suite"}
