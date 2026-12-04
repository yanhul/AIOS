"""Regression tests for audit finding C1 (patch-path guard bypass via ./ etc.)."""
from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from core.agent_repair_worker import AgentRepairWorker, RepairWorkerError
from core.repo_paths import UnsafePatchPath, canonical_patch_parts, safe_patch_target
from core.repository_patch_adapter import _safe_repo_path

BYPASSES = [
    "./.git/config", ".git/config", ".GIT/config", "a//.git/config", "a/.git/hooks/pre-commit",
    "./.github/workflows/x.yml", ".github/workflows/x.yml", ".GitHub/CODEOWNERS",
    "./.aios/state.json", "./secrets/k", "Secrets/k", "./tests/test_x.py", "x/Tests/a.py",
    "./conftest.py", "pkg/CONFTEST.py", "../x", "a/../../x", "/etc/passwd", "a/./b",
    "a/", "", " ", "a\\b", "C:/x", "a/b:stream", "a\x00b", ".gitmodules",
]


@pytest.fixture()
def repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    return tmp_path.resolve()


@pytest.mark.parametrize("raw", BYPASSES)
def test_every_call_site_rejects_non_canonical_or_protected_paths(repo, raw):
    with pytest.raises(UnsafePatchPath):
        canonical_patch_parts(raw)
    with pytest.raises(ValueError):
        _safe_repo_path(repo, raw)
    worker = AgentRepairWorker.__new__(AgentRepairWorker)
    worker.root = repo
    with pytest.raises(RepairWorkerError):
        worker._safe_path(raw)


@pytest.mark.parametrize("raw", ["src/app.py", "core/x.py", "README.md", ".github_notes.md"])
def test_canonical_source_paths_are_accepted(repo, raw):
    assert safe_patch_target(repo, raw) == repo.joinpath(*raw.split("/"))


def test_symlinked_component_is_refused(repo, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    (repo / "link").symlink_to(outside, target_is_directory=True)
    with pytest.raises(UnsafePatchPath):
        safe_patch_target(repo, "link/x.py")


def test_trusted_test_tree_mode_allows_tests_but_not_git():
    assert canonical_patch_parts("tests/test_a.py", protected=False) == ("tests", "test_a.py")
    for raw in ("./tests/test_a.py", ".git/config", "a//b", "../x"):
        with pytest.raises(UnsafePatchPath):
            canonical_patch_parts(raw, protected=False)
