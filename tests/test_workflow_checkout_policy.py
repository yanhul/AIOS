"""CI-CREDENTIAL-01: no workflow persists the job token into a checkout's .git/config.

Parses the workflow YAML (comments and unrelated keys cannot satisfy it) and requires every
``actions/checkout`` step to set ``persist-credentials`` to the YAML boolean ``false``.
"""
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
ACTIONS = sorted((ROOT / ".github" / "actions").rglob("action.y*ml")) if (ROOT / ".github" / "actions").exists() else []


def _steps(doc):
    """(location, step) for every step in workflow jobs and composite actions."""
    if not isinstance(doc, dict):
        raise AssertionError("workflow is not a mapping")
    for job_name, job in (doc.get("jobs") or {}).items():
        assert isinstance(job, dict), job_name
        for i, step in enumerate(job.get("steps") or []):
            yield f"{job_name}/step{i}", step
    runs = doc.get("runs")
    if isinstance(runs, dict):
        for i, step in enumerate(runs.get("steps") or []):
            yield f"runs/step{i}", step


def _checkout_steps():
    found = []
    for path in WORKFLOWS + ACTIONS:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        for where, step in _steps(doc):
            uses = step.get("uses") if isinstance(step, dict) else None
            if isinstance(uses, str) and uses.split("@", 1)[0].strip().lower() == "actions/checkout":
                found.append((f"{path.name}:{where}", step))
    return found


def test_scan_sees_the_checkout_steps():
    assert len(_checkout_steps()) >= 29, "scan found too few checkout steps; parser regression?"


def test_every_checkout_disables_credential_persistence():
    bad = []
    for where, step in _checkout_steps():
        with_ = step.get("with")
        value = with_.get("persist-credentials") if isinstance(with_, dict) else None
        if value is not False:  # YAML false only; "false" strings, true, or absence fail
            bad.append(f"{where}: persist-credentials={value!r}")
    assert not bad, "checkout persists the job token in .git/config: " + "; ".join(bad)


def test_detector_rejects_missing_true_and_string_values(tmp_path):
    cases = {
        "missing": "jobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n",
        "comment": "jobs:\n  j:\n    steps:\n      # persist-credentials: false\n      - uses: actions/checkout@v4\n",
        "true": "jobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: true\n",
        "string": "jobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          persist-credentials: 'false'\n",
        "other_step": ("jobs:\n  j:\n    steps:\n      - uses: actions/setup-python@v5\n        with:\n"
                       "          persist-credentials: false\n      - uses: actions/checkout@v4\n"),
    }
    for name, text in cases.items():
        doc = yaml.safe_load(text)
        steps = [s for _, s in _steps(doc) if str(s.get("uses", "")).startswith("actions/checkout")]
        assert steps and any((s.get("with") or {}).get("persist-credentials") is not False for s in steps), name
    ok = yaml.safe_load("jobs:\n  j:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n"
                        "          persist-credentials: false\n")
    assert all((s.get("with") or {}).get("persist-credentials") is False for _, s in _steps(ok))
