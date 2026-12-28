"""P0 guard: autonomous repair remains disabled until trust gates are independently proven."""
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")
ROOT = Path(__file__).resolve().parents[1]


def _names(value):
    if value is None:
        return set()
    if isinstance(value, str):
        return {value}
    return set(value)


def test_autonomous_repair_entrypoint_is_hard_disabled():
    workflow = yaml.safe_load(
        (ROOT / "tests/legacy_reference/workflows/ci-autonomous-repair.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    # Do not let workflow_run or workflow_dispatch reach TRY while the independent
    # issuer, reconciled durable state, and external trust anchor remain unresolved.
    assert str(jobs["propose1"].get("if", "")).strip().startswith("${{ false &&")


def test_every_autonomous_repair_job_is_downstream_of_disabled_entrypoint():
    workflow = yaml.safe_load(
        (ROOT / "tests/legacy_reference/workflows/ci-autonomous-repair.yml").read_text(encoding="utf-8")
    )
    jobs = workflow["jobs"]
    assert "propose1" in jobs
    for name in jobs:
        if name == "propose1":
            continue
        seen = set()
        pending = list(_names(jobs[name].get("needs")))
        while pending:
            dependency = pending.pop()
            if dependency in seen:
                continue
            seen.add(dependency)
            pending.extend(_names(jobs.get(dependency, {}).get("needs")))
        assert "propose1" in seen, f"{name} can bypass the disabled entrypoint"
