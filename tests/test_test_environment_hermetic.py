"""TEST-HERMETIC-01: Git tests are meaningful in the normal and in a minimal environment."""
import os
import subprocess
import sys
from pathlib import Path

from tests import git_test_env

ROOT = Path(__file__).resolve().parent.parent


def test_canary_real_git_runs_repository_helpers(tmp_path):
    git_test_env.assert_real_git(tmp_path)


def test_host_git_variables_are_cleared_for_git_tests():
    assert not [k for k in os.environ if k.startswith("GIT_")]


def test_wrapper_script_on_path_is_skipped(tmp_path, monkeypatch):
    wrapper = tmp_path / "bin" / "git"
    wrapper.parent.mkdir()
    wrapper.write_text("#!/bin/sh\nexec /bin/false\n")
    wrapper.chmod(0o755)
    monkeypatch.setenv("PATH", str(wrapper.parent) + os.pathsep + os.environ["PATH"])
    real = git_test_env.real_git()
    assert real and real != str(wrapper) and not git_test_env._is_script(Path(real))


def _run_subset(env):
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                           "tests/test_git_helper_isolation.py", "tests/test_git_boundary_residuals_v3.py",
                           "-k", "reproducer or legacy or set_upstream"],
                          cwd=ROOT, env=env, capture_output=True, text=True, timeout=600)


def test_negative_controls_pass_in_the_normal_environment():
    """The full inherited environment (including any host wrapper/GIT_* variables)."""
    env = dict(git_test_env.ORIGINAL_ENV)
    env.pop("PYTEST_ADDOPTS", None)
    env.pop("PYTEST_CURRENT_TEST", None)
    proc = _run_subset(env)
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-2000:]


def test_negative_controls_pass_in_a_minimal_environment():
    git = git_test_env.real_git()
    env = {"PATH": os.pathsep.join([os.path.dirname(git), os.path.dirname(sys.executable), "/usr/bin", "/bin"]),
           "HOME": os.environ.get("HOME", "/tmp"), "LANG": "C.UTF-8"}
    proc = _run_subset(env)
    assert proc.returncode == 0, proc.stdout[-3000:] + proc.stderr[-2000:]
