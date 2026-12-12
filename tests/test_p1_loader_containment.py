"""Regression tests for P1 canonical path containment and loader hardening."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from core import governed_memory, repo_paths
from core.policy_registry import persist_policy, resolve_policy


def test_repo_paths_rejects_traversal_absolute_and_protected(tmp_path: Path):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "core").mkdir()
    (root / "core" / "ok.py").write_text("x = 1\n", encoding="utf-8")

    resolved = repo_paths.resolve_contained_path(root, "core/ok.py")
    assert resolved == (root / "core" / "ok.py").resolve()

    for bad in ("../outside.py", "core/../../outside.py", "/etc/passwd", "\\windows\\win.ini", "C:evil.py", "a\x00b"):
        with pytest.raises(ValueError):
            repo_paths.resolve_contained_path(root, bad)

    for protected in (
        ".git/config",
        ".github/workflows/ci.yml",
        ".aios/state.json",
        "secrets/key.pem",
        "tests/test_evil.py",
        "core/test_helper.py",
        "core/helper_test.py",
        "conftest.py",
        ".env",
        ".env.production",
        "pyproject.toml",
    ):
        with pytest.raises(ValueError, match="protected"):
            repo_paths.resolve_contained_path(root, protected, reject_protected=True)


def test_repo_paths_rejects_symlink_escape(tmp_path: Path):
    if not hasattr(os, "symlink"):
        pytest.skip("symlinks unavailable")
    root = tmp_path / "repo"
    root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"ok": true}', encoding="utf-8")
    link = root / "escape.json"
    try:
        os.symlink(outside, link)
    except OSError:
        pytest.skip("symlink creation not permitted")

    with pytest.raises(ValueError, match="symlink"):
        repo_paths.resolve_contained_path(root, "escape.json", reject_protected=False)
    with pytest.raises(ValueError):
        repo_paths.load_verified_json(root, "escape.json")


def test_validate_single_component_id():
    assert repo_paths.validate_single_component_id("EF-123_abc.v1") == "EF-123_abc.v1"
    for bad in ("", ".", "..", "../x", "a/b", "a\\b", "a..b", "a\x00b", "bad id"):
        with pytest.raises(ValueError):
            repo_paths.validate_single_component_id(bad, label="id")


def test_policy_registry_rejects_symlink_and_allows_valid(tmp_path: Path):
    digest = persist_policy(str(tmp_path), {"policy_type": "GOVERNING_POLICY", "name": "p1-test"})
    resolved = resolve_policy(str(tmp_path), digest)
    assert resolved["name"] == "p1-test"

    if hasattr(os, "symlink"):
        outside = tmp_path / "outside_policy.json"
        outside.write_text('{"policy_type": "GOVERNING_POLICY"}', encoding="utf-8")
        bad_digest = "sha256:" + ("a" * 64)
        pol_dir = tmp_path / "policies"
        pol_dir.mkdir(exist_ok=True)
        try:
            os.symlink(outside, pol_dir / (("a" * 64) + ".json"))
        except OSError:
            pytest.skip("symlink creation not permitted")
        with pytest.raises(Exception):
            resolve_policy(str(tmp_path), bad_digest)


def test_governed_memory_rejects_traversal_decision_id(tmp_path: Path):
    for bad in ("../evil", "sub/evil", "..", "a..b"):
        with pytest.raises(ValueError, match="decision_id"):
            governed_memory.validate_single_component_id(bad, label="decision_id")

    if hasattr(os, "symlink"):
        dec_dir = tmp_path / "decisions"
        dec_dir.mkdir(exist_ok=True)
        outside = tmp_path / "outside_decision.json"
        outside.write_text('{"entity_type": "DECISION"}', encoding="utf-8")
        try:
            os.symlink(outside, dec_dir / "DEC-1.json")
        except OSError:
            pytest.skip("symlink creation not permitted")
        with pytest.raises(ValueError, match="symlink"):
            governed_memory.load_verified_json(str(tmp_path), os.path.join("decisions", "DEC-1.json"))


def test_agent_repair_worker_and_repository_patch_adapter_containment(tmp_path: Path):
    from core import agent_repair_worker, repository_patch_adapter

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "core").mkdir()
    (repo / "core" / "mod.py").write_text("x = 1\n", encoding="utf-8")

    worker = agent_repair_worker.AgentRepairWorker(repo, authority=object())
    assert worker._safe_path("core/mod.py") == (repo / "core" / "mod.py").resolve()
    assert repository_patch_adapter._safe_repo_path(repo, "core/mod.py") == (repo / "core" / "mod.py").resolve()

    for bad in ("../secret.txt", "/etc/passwd", ".github/workflows/x.yml", "tests/test_x.py", ".env"):
        with pytest.raises(agent_repair_worker.RepairWorkerError):
            worker._safe_path(bad)
        with pytest.raises(ValueError):
            repository_patch_adapter._safe_repo_path(repo, bad)


def test_ci_repair_run_trusted_tests_containment(tmp_path: Path):
    from scripts import ci_repair_run_trusted_tests as runner

    test_root = tmp_path / "trusted_repo"
    test_root.mkdir()
    (test_root / "core").mkdir()
    (test_root / "core" / "ok.py").write_text("x = 1\n", encoding="utf-8")

    assert runner.resolve_contained_path(test_root, "core/ok.py", reject_protected=True) == (test_root / "core" / "ok.py").resolve()
    for bad in ("../escape.py", ".github/workflows/ci.yml", "tests/test_x.py", ".env"):
        with pytest.raises(ValueError):
            runner.resolve_contained_path(test_root, bad, reject_protected=True)


def test_gateway_effect_adapter_rejects_traversal_and_symlink(tmp_path: Path):
    from core import gateway_effect_adapter as gea

    with pytest.raises(ValueError, match="effect_id"):
        gea._load_persisted_effect(str(tmp_path), "../secret")

    if hasattr(os, "symlink"):
        effects_dir = tmp_path / "effects"
        effects_dir.mkdir(exist_ok=True)
        outside = tmp_path / "outside_effect.json"
        outside.write_text(json.dumps({"effect_id": "EF-1"}), encoding="utf-8")
        try:
            os.symlink(outside, effects_dir / "EF-1.json")
        except OSError:
            pytest.skip("symlink creation not permitted")
        with pytest.raises(ValueError, match="symlink"):
            gea._load_persisted_effect(str(tmp_path), "EF-1")
