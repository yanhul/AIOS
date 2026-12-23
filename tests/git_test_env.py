"""Explicit environment assumptions for tests that execute real Git (TEST-HERMETIC-01).

Root cause of the v3 finding: a host may put a *Git wrapper* first on PATH (in the verification
container, a shell script that runs read commands on a copy of the repository without hooks or
helper programs) and may export GIT_CONFIG_COUNT/KEY/VALUE, GIT_ASKPASS, GIT_EDITOR etc. Under such
a wrapper the negative controls (a helper *does* run with the legacy environment) cannot fire, and a
missing protection could even look like a pass. Git tests therefore run against the first real Git
executable on PATH (not a script) and start without host GIT_* variables; ``assert_real_git`` is a
canary that fails loudly (never skips) when that assumption does not hold.
"""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

# The environment pytest was started with (snapshot before any fixture/monkeypatch).
ORIGINAL_ENV = dict(os.environ)

GIT_TEST_MODULES = {
    "tests.test_git_helper_isolation", "tests.test_git_entry_points", "tests.test_git_boundary_residuals_v3",
    "tests.test_git_boundary_v4", "tests.test_test_environment_hermetic", "tests.test_ci_credential_push",
}


def _is_script(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(2) == b"#!"
    except OSError:
        return True


def real_git() -> str | None:
    """First executable named ``git`` on PATH that is a binary, not a wrapper script."""
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        cand = Path(entry or ".") / ("git.exe" if os.name == "nt" else "git")
        if cand.is_file() and os.access(cand, os.X_OK) and not _is_script(cand):
            return str(cand.resolve())
    return None


def apply(monkeypatch) -> str | None:
    git = real_git()
    if git:
        monkeypatch.setenv("PATH", os.path.dirname(git) + os.pathsep + os.environ.get("PATH", ""))
    for name in [k for k in os.environ if k.startswith("GIT_")]:
        monkeypatch.delenv(name)
    return git


def assert_real_git(tmp_path: Path) -> None:
    """Canary: the ``git`` the tests resolve runs a repository-configured fsmonitor helper."""
    git = shutil.which("git")
    assert git and not _is_script(Path(git)), f"tests resolve a Git wrapper script: {git}"
    repo = tmp_path / "canary"
    repo.mkdir()
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "HOME": str(tmp_path)}
    marker = tmp_path / "CANARY"
    helper = tmp_path / "canary.sh"
    helper.write_text(f"#!/bin/sh\necho ran > '{marker}'\nexit 1\n")
    helper.chmod(0o755)
    for args in (["init", "-q"], ["config", "user.name", "t"], ["config", "user.email", "t@x"]):
        subprocess.run([git, *args], cwd=repo, env=env, check=True, capture_output=True)
    (repo / "a").write_text("a")
    subprocess.run([git, "add", "a"], cwd=repo, env=env, check=True, capture_output=True)
    subprocess.run([git, "commit", "-qm", "a"], cwd=repo, env=env, check=True, capture_output=True)
    subprocess.run([git, "config", "core.fsmonitor", str(helper)], cwd=repo, env=env, check=True)
    subprocess.run([git, "status"], cwd=repo, env=env, capture_output=True)
    assert marker.exists(), "the resolved git does not run repository helpers: negative controls are void"
