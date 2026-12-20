"""Git helper execution boundary (core.fsmonitor and friends) under core.process_env.

A previous audit observed a repository-configured ``core.fsmonitor`` helper executing during
``git diff --name-only`` / ``git diff --cached --name-only`` with the old two-name denylist, and
receiving every other parent secret. These tests run real Git in throw-away repositories and record
whether a helper actually executes; they do not merely inspect variable names.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core.process_env import GitConfigRejected, child_process_environment, git_environment, run_git

pytestmark = [
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
    pytest.mark.skipif(os.name == "nt", reason="POSIX shell helper fixtures"),
]

SIGNING = "AIOS_PROVIDER_SIGNING_KEYS"
SYNTHETIC = "synthetic-test-only-provider-signing-keys-0123456789abcdef"
CALLER = "core.repository_patch_adapter.git"
OPS = (("diff", "--name-only"), ("diff", "--cached", "--name-only"), ("status", "--porcelain"),
       ("diff",), ("log", "-1", "--format=%H"), ("rev-parse", "HEAD"))


def _plain_git(repo, *args):
    """Fixture set-up only: run git with a fixed, minimal environment."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "HOME": str(repo)}
    return subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, text=True, check=True)


def _helper(path: Path, marker: Path, *, passthrough=False) -> Path:
    body = (f"#!/bin/sh\nenv > '{marker}'\n" + ("cat\n" if passthrough else "exit 1\n"))
    path.write_text(body)
    path.chmod(0o755)
    return path


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv(SIGNING, SYNTHETIC)
    root = tmp_path / "repo"
    root.mkdir()
    _plain_git(root, "init", "-q")
    _plain_git(root, "config", "user.name", "t")
    _plain_git(root, "config", "user.email", "t@example.invalid")
    (root / "a.txt").write_text("one\n")
    _plain_git(root, "add", "a.txt")
    _plain_git(root, "commit", "-qm", "init")
    marker = tmp_path / "HELPER_RAN"
    yield {"root": root, "tmp": tmp_path, "marker": marker}
    assert not list(tmp_path.glob("*.lock")), "git left lock files behind"


def _legacy_env():
    """The previous policy: copy os.environ minus two names."""
    return {k: v for k, v in os.environ.items()
            if k not in ("AIOS_AUTHORITY_ATTESTATION_SECRET", "AIOS_EVIDENCE_SIGNING_SECRET")}


def _ran(marker: Path) -> bool:
    return marker.exists()


# --- reproducer (independent of the fix) --------------------------------------------------------

@pytest.mark.parametrize("op", OPS[:3], ids=" ".join)
def test_reproducer_legacy_denylist_runs_fsmonitor_and_leaks_signing_key(repo, op):
    _plain_git(repo["root"], "config", "core.fsmonitor", str(_helper(repo["tmp"] / "fsm", repo["marker"])))
    subprocess.run(["git", *op], cwd=repo["root"], env=_legacy_env(), capture_output=True)
    assert _ran(repo["marker"]), "fsmonitor did not run: reproducer no longer demonstrates the bug"
    assert SYNTHETIC in repo["marker"].read_text(), "helper did not receive the parent signing key"


# --- fix: fsmonitor never executes ---------------------------------------------------------------

@pytest.mark.parametrize("op", OPS, ids=" ".join)
@pytest.mark.parametrize("mode", ["run_git", "child_process_environment"])
def test_fsmonitor_helper_cannot_execute(repo, op, mode):
    _plain_git(repo["root"], "config", "core.fsmonitor", str(_helper(repo["tmp"] / "fsm", repo["marker"])))
    (repo["root"] / "a.txt").write_text("two\n")  # make the work tree dirty so diff/status refresh
    if mode == "run_git":
        proc = run_git(list(op), cwd=repo["root"], caller=CALLER, capture_output=True, text=True)
    else:
        proc = subprocess.run(["git", *op], cwd=repo["root"], capture_output=True, text=True,
                              env=child_process_environment(caller="core.agent_repair_worker.tests"))
    assert proc.returncode == 0, proc.stderr
    assert not _ran(repo["marker"]), "fsmonitor helper executed"


def test_fsmonitor_hook_v2_style_value_is_neutralised(repo):
    # core.fsmonitor=true would start the builtin daemon; a path value runs a hook. Both are overridden.
    _plain_git(repo["root"], "config", "core.fsmonitor", "true")
    proc = run_git(["status", "--porcelain"], cwd=repo["root"], caller=CALLER, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


# --- parent Git configuration / environment injection -------------------------------------------

def test_parent_git_environment_injection_has_no_effect(repo, monkeypatch):
    helper = str(_helper(repo["tmp"] / "fsm", repo["marker"]))
    evil_cfg = repo["tmp"] / "evil.gitconfig"
    evil_cfg.write_text(f"[core]\n\tfsmonitor = {helper}\n\thooksPath = {repo['tmp']}\n")
    home = repo["tmp"] / "home"
    home.mkdir()
    (home / ".gitconfig").write_text(evil_cfg.read_text())
    for name, value in {"GIT_CONFIG_GLOBAL": str(evil_cfg), "GIT_CONFIG_SYSTEM": str(evil_cfg),
                        "GIT_CONFIG_NOSYSTEM": "0", "HOME": str(home), "XDG_CONFIG_HOME": str(home),
                        "GIT_CONFIG_PARAMETERS": f"'core.fsmonitor'='{helper}'",
                        "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.fsmonitor",
                        "GIT_CONFIG_VALUE_0": helper, "GIT_EXTERNAL_DIFF": helper, "GIT_PAGER": helper,
                        "GIT_DIR": str(repo["tmp"] / "nowhere"), "GIT_EXEC_PATH": str(repo["tmp"])}.items():
        monkeypatch.setenv(name, value)
    (repo["root"] / "a.txt").write_text("two\n")
    for op in OPS:
        proc = run_git(list(op), cwd=repo["root"], caller=CALLER, capture_output=True, text=True)
        assert proc.returncode == 0, (op, proc.stderr)
    assert not _ran(repo["marker"])
    # and the same injection still works against the legacy policy (the test is meaningful)
    subprocess.run(["git", "status"], cwd=repo["root"], env={**_legacy_env(), "GIT_DIR": str(repo["root"] / ".git")},
                   capture_output=True)
    assert _ran(repo["marker"])


def test_repository_hooks_and_hookspath_do_not_run(repo):
    hooks = repo["tmp"] / "hooks"
    hooks.mkdir()
    for d in (hooks, repo["root"] / ".git" / "hooks"):
        _helper(d / "pre-commit", repo["marker"])
        _helper(d / "commit-msg", repo["marker"])
    _plain_git(repo["root"], "config", "core.hooksPath", str(hooks))
    (repo["root"] / "a.txt").write_text("two\n")
    run_git(["add", "a.txt"], cwd=repo["root"], caller=CALLER, check=True, capture_output=True)
    proc = run_git(["commit", "-qm", "x"], cwd=repo["root"], caller=CALLER, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr  # a failing hook would have aborted the commit
    assert not _ran(repo["marker"])


# --- helpers that cannot be neutralised are refused (fail closed) --------------------------------

def test_reproducer_clean_filter_runs_during_diff_name_only(repo):
    helper = _helper(repo["tmp"] / "filter", repo["marker"], passthrough=True)
    (repo["root"] / ".gitattributes").write_text("a.txt filter=evil\n")
    _plain_git(repo["root"], "config", "filter.evil.clean", str(helper))
    os.utime(repo["root"] / "a.txt", (1, 1))  # stat-dirty: diff must re-hash through the filter
    subprocess.run(["git", "diff", "--name-only"], cwd=repo["root"], env=_legacy_env(), capture_output=True)
    assert _ran(repo["marker"]) and SYNTHETIC in repo["marker"].read_text()


@pytest.mark.parametrize("key,value", [
    ("filter.evil.clean", "{h}"), ("filter.evil.smudge", "{h}"), ("filter.evil.process", "{h}"),
    ("diff.external", "{h}"), ("diff.evil.textconv", "{h}"), ("diff.evil.command", "{h}"),
    ("merge.evil.driver", "{h}"), ("core.sshCommand", "{h}"), ("core.askPass", "{h}"),
    ("core.gitProxy", "{h}"), ("core.alternateRefsCommand", "{h}"), ("gpg.program", "{h}"),
    ("gpg.ssh.program", "{h}"), ("credential.https://example.invalid.helper", "{h}"),
    ("remote.origin.uploadpack", "{h}"), ("core.worktree", "/tmp"), ("include.path", "{cfg}"),
    ("includeIf.gitdir:/.path", "{cfg}"), ("sequence.editor", "{h}"), ("core.editor", "{h}"),
])
def test_unneutralisable_repository_helpers_are_refused(repo, key, value):
    helper = _helper(repo["tmp"] / "h", repo["marker"], passthrough=True)
    included = repo["tmp"] / "included.cfg"
    included.write_text("[user]\n\tname = included\n")
    _plain_git(repo["root"], "config", key, value.format(h=helper, cfg=included))
    (repo["root"] / ".gitattributes").write_text("a.txt filter=evil diff=evil merge=evil\n")
    os.utime(repo["root"] / "a.txt", (1, 1))
    with pytest.raises(GitConfigRejected) as info:
        run_git(["diff", "--name-only"], cwd=repo["root"], caller=CALLER, capture_output=True)
    assert key.lower() in str(info.value)
    with pytest.raises(GitConfigRejected):
        git_environment(repo["root"], caller=CALLER)
    assert not _ran(repo["marker"])


def test_helper_hidden_behind_an_include_is_refused(repo):
    helper = _helper(repo["tmp"] / "h", repo["marker"], passthrough=True)
    included = repo["tmp"] / "inc.cfg"
    included.write_text(f"[filter \"evil\"]\n\tclean = {helper}\n")
    with open(repo["root"] / ".git" / "config", "a") as fh:
        fh.write(f"[include]\n\tpath = {included}\n")
    with pytest.raises(GitConfigRejected) as info:
        run_git(["status"], cwd=repo["root"], caller=CALLER, capture_output=True)
    assert "filter.evil.clean" in str(info.value) and "include.path" in str(info.value)
    assert not _ran(repo["marker"])


def test_unreadable_git_config_fails_closed(repo):
    with open(repo["root"] / ".git" / "config", "a") as fh:
        fh.write("[broken\n")
    with pytest.raises(GitConfigRejected):
        run_git(["status"], cwd=repo["root"], caller=CALLER, capture_output=True)


def test_run_git_refuses_caller_supplied_env_or_shell(repo):
    with pytest.raises(PermissionError):
        run_git(["status"], cwd=repo["root"], caller=CALLER, env={})
    with pytest.raises(PermissionError):
        run_git(["status"], cwd=repo["root"], caller=CALLER, shell=True)


# --- trusted functionality and adapters ----------------------------------------------------------

def test_trusted_git_operations_still_work(repo):
    (repo["root"] / "b.txt").write_text("new\n")
    run_git(["add", "b.txt"], cwd=repo["root"], caller=CALLER, check=True, capture_output=True)
    names = run_git(["diff", "--cached", "--name-only"], cwd=repo["root"], caller=CALLER, check=True,
                    capture_output=True, text=True).stdout.split()
    assert names == ["b.txt"]
    run_git(["commit", "-qm", "b"], cwd=repo["root"], caller=CALLER, check=True, capture_output=True)
    assert run_git(["status", "--porcelain"], cwd=repo["root"], caller=CALLER, check=True,
                   capture_output=True, text=True).stdout == ""


def test_minimind_git_head_neutralises_fsmonitor_and_refuses_filters(repo):
    from adapters.minimind import adapter
    _plain_git(repo["root"], "config", "core.fsmonitor", str(_helper(repo["tmp"] / "fsm", repo["marker"])))
    head = _plain_git(repo["root"], "rev-parse", "HEAD").stdout.strip()
    assert adapter.git_head(repo["root"]) == head
    _plain_git(repo["root"], "config", "diff.external", str(repo["tmp"] / "fsm"))
    assert adapter.git_head(repo["root"]) is None  # fail closed: no head rather than a helper run
    assert not _ran(repo["marker"])


def test_repository_patch_adapter_refuses_helper_config(repo, tmp_path):
    from core import repository_patch_adapter as rpa
    _plain_git(repo["root"], "config", "filter.evil.clean", str(_helper(tmp_path / "h", repo["marker"])))
    fn = next(getattr(rpa, n) for n in dir(rpa) if n == "_require_clean_base")
    with pytest.raises(Exception) as info:
        fn(repo["root"], _plain_git(repo["root"], "rev-parse", "HEAD").stdout.strip())
    assert isinstance(info.value, GitConfigRejected) or "GitConfigRejected" in repr(info.value.__cause__)
    assert not _ran(repo["marker"])


def test_agent_repair_worker_candidate_tests_get_no_credentials(repo, monkeypatch):
    from core.agent_repair_worker import AgentRepairWorker
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-test-only-github-token")
    monkeypatch.setenv("TRY_PROVIDER_TOKEN", "synthetic-test-only-try-token")
    # PROC-TREE-01: host paths outside the worker sandbox are unreachable, so the child reports
    # its environment on stdout instead of writing a dump file next to the repository.
    cmd = (sys.executable, "-c", "import json, os; print(json.dumps(dict(os.environ)))")
    worker = AgentRepairWorker(str(repo["root"]), object(), allowed_test_commands=(cmd,), timeout_seconds=30)
    result = worker.test()
    assert result.status == "PASS"
    seen = json.loads(result.details["results"][0]["stdout_tail"])
    assert not {SIGNING, "GITHUB_TOKEN", "TRY_PROVIDER_TOKEN"} & set(seen)
    assert seen["GIT_CONFIG_GLOBAL"] == os.devnull and seen["CI"] == "true"
