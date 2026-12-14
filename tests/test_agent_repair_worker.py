from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from core.agent_repair_worker import (
    AgentRepairWorker,
    ProposedFile,
    RepairProposal,
    RepairWorkerError,
)


class FakeAuthority:
    def __init__(self):
        self.calls = []

    def authorize_patch(self, *, base_sha, paths):
        self.calls.append((base_sha, paths))
        return "PERMIT-REPAIR-1"


class FakeProposer:
    def __init__(self, files):
        self.files = files

    def propose(self, *, failure, repository_snapshot):
        return RepairProposal(
            root_cause="known test failure",
            proposed_fix="replace broken implementation",
            files=tuple(self.files),
            regression_tests=("trusted",),
        )


def init_repo(tmp_path: Path) -> str:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "AIOS Test"], cwd=tmp_path, check=True)
    (tmp_path / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "module.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "base"], cwd=tmp_path, check=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=tmp_path, text=True,
        capture_output=True, check=True
    ).stdout.strip()


def test_worker_requires_authority_before_mutation(tmp_path):
    base = init_repo(tmp_path)
    authority = FakeAuthority()
    worker = AgentRepairWorker(
        tmp_path,
        authority,
        allowed_test_commands=(("python", "-c", "assert open('module.py').read().strip() == 'VALUE = 2'"),),
    )

    applied = worker.apply(
        base_sha=base,
        files=(ProposedFile("module.py", "VALUE = 2\n"),),
    )

    assert applied.status == "APPLIED"
    assert authority.calls == [(base, ("module.py",))]
    assert (tmp_path / "module.py").read_text(encoding="utf-8") == "VALUE = 2\n"


def test_worker_refuses_protected_paths(tmp_path):
    base = init_repo(tmp_path)
    worker = AgentRepairWorker(tmp_path, FakeAuthority())

    with pytest.raises(RepairWorkerError, match="protected"):
        worker.apply(
            base_sha=base,
            files=(ProposedFile(".github/workflows/ci.yml", "evil"),),
        )


@pytest.mark.parametrize("path", [
    "tests/test_auth.py", "src/tests/test_auth.py", "test/test_auth.py",
    "conftest.py", "pytest.ini", "pyproject.toml", "sitecustomize.py", "module_test.py",
])
def test_worker_refuses_test_and_test_configuration_changes(tmp_path, path):
    base = init_repo(tmp_path)
    worker = AgentRepairWorker(tmp_path, FakeAuthority())
    with pytest.raises(RepairWorkerError, match="protected"):
        worker.apply(base_sha=base, files=(ProposedFile(path, "tampered"),))


def test_worker_refuses_stale_base(tmp_path):
    base = init_repo(tmp_path)
    worker = AgentRepairWorker(tmp_path, FakeAuthority())

    with pytest.raises(RepairWorkerError, match="stale repair base"):
        worker.apply(
            base_sha="0" * 40,
            files=(ProposedFile("module.py", "VALUE = 2\n"),),
        )


def test_worker_never_accepts_untrusted_test_command(tmp_path):
    init_repo(tmp_path)
    trusted = ("python", "-c", "assert True")
    worker = AgentRepairWorker(
        tmp_path, FakeAuthority(), allowed_test_commands=(trusted,)
    )

    with pytest.raises(RepairWorkerError, match="allowlist"):
        worker.test((("python", "-c", "open('owned').write('bad')"),))


def test_worker_reports_test_failure_without_claiming_pass(tmp_path):
    init_repo(tmp_path)
    trusted = ("python", "-c", "assert False")
    worker = AgentRepairWorker(
        tmp_path, FakeAuthority(), allowed_test_commands=(trusted,)
    )

    result = worker.test()

    assert result.status == "FAIL"
    assert result.action == "TEST"
    assert result.details["results"][0]["returncode"] != 0


def test_worker_git_uses_isolated_environment_and_disables_fsmonitor(tmp_path, monkeypatch):
    init_repo(tmp_path)
    for name in (
        "OPENAI_API_KEY", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN",
        "AIOS_AUTHORITY_ATTESTATION_SECRET", "AIOS_EVIDENCE_SIGNING_SECRET",
        "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
    ):
        monkeypatch.setenv(name, "must-not-reach-git")

    captured = {}

    class Result:
        returncode = 0
        stdout = "HEAD-SHA\\n"
        stderr = ""

    def fake_run(command, **kwargs):
        captured["command"] = command
        captured["env"] = kwargs["env"]
        return Result()

    monkeypatch.setattr(subprocess, "run", fake_run)
    worker = AgentRepairWorker(tmp_path, FakeAuthority())
    assert worker._git("rev-parse", "HEAD") == "HEAD-SHA"

    assert captured["command"][:3] == ("git", "-c", "core.fsmonitor=false")
    child_env = captured["env"]
    assert child_env["GIT_CONFIG_NOSYSTEM"] == "1"
    assert child_env["GIT_CONFIG_GLOBAL"] == __import__("os").devnull
    assert child_env["GIT_TERMINAL_PROMPT"] == "0"
    assert child_env["GIT_OPTIONAL_LOCKS"] == "0"
    for name in (
        "OPENAI_API_KEY", "GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN",
        "AIOS_AUTHORITY_ATTESTATION_SECRET", "AIOS_EVIDENCE_SIGNING_SECRET",
        "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0",
    ):
        assert name not in child_env


def test_worker_test_subprocess_does_not_inherit_credentials(tmp_path, monkeypatch):
    init_repo(tmp_path)
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-leak")
    monkeypatch.setenv("ACTIONS_RUNTIME_TOKEN", "must-not-leak")
    monkeypatch.setenv("AIOS_AUTHORITY_ATTESTATION_SECRET", "must-not-leak")
    command = (
        "python", "-c",
        "import os; "
        "assert 'GITHUB_TOKEN' not in os.environ; "
        "assert 'ACTIONS_RUNTIME_TOKEN' not in os.environ; "
        "assert 'AIOS_AUTHORITY_ATTESTATION_SECRET' not in os.environ; "
        "assert 'aios-worker-test-home-' in os.environ['HOME']"
    )
    worker = AgentRepairWorker(tmp_path, FakeAuthority(), allowed_test_commands=(command,))
    result = worker.test()
    assert result.status == "PASS"


def test_worker_full_repair_path(tmp_path):
    base = init_repo(tmp_path)
    trusted = ("python", "-c", "assert open('module.py').read().strip() == 'VALUE = 2'")
    worker = AgentRepairWorker(
        tmp_path, FakeAuthority(), allowed_test_commands=(trusted,)
    )

    proposal, applied, tested = worker.repair(
        base_sha=base,
        failure={"job": "pytest", "error": "VALUE mismatch"},
        repository_snapshot="module.py: VALUE = 1",
        proposer=FakeProposer((ProposedFile("module.py", "VALUE = 2\n"),)),
    )

    assert proposal.root_cause
    assert applied.status == "APPLIED"
    assert tested.status == "PASS"
