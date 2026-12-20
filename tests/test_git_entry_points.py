"""Git helper execution through every production Git entry point.

Each vector is first shown to execute a harmless recording helper under the legacy environment
(``os.environ`` minus two names) with an operation that normally activates it. Then every
production entry point is exercised with the vector in place, and the test proves the helper did
not execute: the vector is either neutralised (the operation succeeds, no helper) or refused
before Git starts (GitConfigRejected; ``git_head`` reports no head). Nothing here asserts on
configuration strings or variable names alone.
"""
import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core.process_env import CALLERS, GitConfigRejected, git_environment, run_git

pytestmark = [
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
    pytest.mark.skipif(os.name == "nt", reason="POSIX shell helper fixtures"),
]

SYNTHETIC = "synthetic-test-only-provider-signing-keys-0123456789abcdef"
GIT_CALLERS = sorted(name for name, policy in CALLERS.items() if policy.git)


def _fixture_git(cwd, *args, **kw):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "HOME": str(cwd)}
    return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True, **kw)


def _legacy_env():
    return {k: v for k, v in os.environ.items()
            if k not in ("AIOS_AUTHORITY_ATTESTATION_SECRET", "AIOS_EVIDENCE_SIGNING_SECRET")}


class Repo:
    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.root = tmp / "repo"
        self.root.mkdir()
        self.marker = tmp / "HELPER_RAN"
        _fixture_git(self.root, "init", "-q")
        _fixture_git(self.root, "config", "user.name", "t")
        _fixture_git(self.root, "config", "user.email", "t@example.invalid")
        (self.root / "tests").mkdir()
        (self.root / "a.txt").write_text("one\n")
        (self.root / "tests" / "test_x.py").write_text("def test_x():\n    pass\n")
        _fixture_git(self.root, "add", ".")
        _fixture_git(self.root, "commit", "-qm", "one")
        (self.root / "tests" / "test_y.py").write_text("def test_y():\n    pass\n")
        _fixture_git(self.root, "add", ".")
        _fixture_git(self.root, "commit", "-qm", "two")
        self.head = _fixture_git(self.root, "rev-parse", "HEAD").stdout.strip()
        helper = tmp / "helper.sh"
        helper.write_text(f"#!/bin/sh\nenv > '{self.marker}'\ncat\n")  # records invocation + env
        helper.chmod(0o755)
        self.helper = str(helper)

    def config(self, key, value):
        _fixture_git(self.root, "config", key, value)

    def attributes(self, text):  # .git/info/attributes: active, but does not dirty the work tree
        (self.root / ".git" / "info").mkdir(exist_ok=True)
        (self.root / ".git" / "info" / "attributes").write_text(text)

    def evil_config_file(self):
        cfg = self.tmp / "evil.gitconfig"
        cfg.write_text(f"[core]\n\tfsmonitor = {self.helper}\n")
        return cfg

    @property
    def ran(self):
        return self.marker.exists()


# --- vectors: setup(repo, monkeypatch), activating op, expected outcome under the policy ---------

def _touch(repo):  # stat-dirty without a content change: diff/status must re-hash via filters
    os.utime(repo.root / "a.txt", (1, 1))


def _modify(repo):
    (repo.root / "a.txt").write_text("two\n")


def _remove(repo):
    (repo.root / "a.txt").unlink()


VECTORS = {
    "core.fsmonitor": (lambda r, m: r.config("core.fsmonitor", r.helper),
                       (_modify, ["status", "--porcelain"]), "neutralised"),
    "filter.clean": (lambda r, m: (r.config("filter.evil.clean", r.helper), r.attributes("a.txt filter=evil\n")),
                     (_touch, ["diff", "--name-only"]), "refused"),
    "filter.smudge": (lambda r, m: (r.config("filter.evil.smudge", r.helper), r.attributes("a.txt filter=evil\n")),
                      (_remove, ["checkout", "--", "a.txt"]), "refused"),
    "filter.process": (lambda r, m: (r.config("filter.evil.process", r.helper), r.attributes("a.txt filter=evil\n")),
                       (_touch, ["status", "--porcelain"]), "refused"),
    "diff.external": (lambda r, m: r.config("diff.external", r.helper), (_modify, ["diff"]), "refused"),
    "diff.textconv": (lambda r, m: (r.config("diff.evil.textconv", r.helper), r.attributes("a.txt diff=evil\n")),
                      (_modify, ["diff"]), "refused"),
    "include.path": (lambda r, m: r.config("include.path", str(r.evil_config_file())),
                     (_modify, ["status", "--porcelain"]), "refused"),
    "includeIf.gitdir": (lambda r, m: r.config(f"includeIf.gitdir:{r.root}/.path", str(r.evil_config_file())),
                         (_modify, ["status", "--porcelain"]), "refused"),
    "global.GIT_CONFIG_GLOBAL": (lambda r, m: m.setenv("GIT_CONFIG_GLOBAL", str(r.evil_config_file())),
                                 (_modify, ["status", "--porcelain"]), "neutralised"),
    "global.HOME_gitconfig": (lambda r, m: (shutil.copy(r.evil_config_file(), r.tmp / ".gitconfig"),
                                            m.setenv("HOME", str(r.tmp)), m.delenv("GIT_CONFIG_GLOBAL", raising=False)),
                              (_modify, ["status", "--porcelain"]), "neutralised"),
    "system.GIT_CONFIG_SYSTEM": (lambda r, m: (m.setenv("GIT_CONFIG_SYSTEM", str(r.evil_config_file())),
                                               m.delenv("GIT_CONFIG_NOSYSTEM", raising=False)),
                                 (_modify, ["status", "--porcelain"]), "neutralised"),
    "env.GIT_CONFIG_COUNT": (lambda r, m: (m.setenv("GIT_CONFIG_COUNT", "1"),
                                           m.setenv("GIT_CONFIG_KEY_0", "core.fsmonitor"),
                                           m.setenv("GIT_CONFIG_VALUE_0", r.helper)),
                             (_modify, ["status", "--porcelain"]), "neutralised"),
    "env.GIT_CONFIG_PARAMETERS": (lambda r, m: m.setenv("GIT_CONFIG_PARAMETERS", f"'core.fsmonitor'='{r.helper}'"),
                                  (_modify, ["status", "--porcelain"]), "neutralised"),
}


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", SYNTHETIC)
    for name in [k for k in os.environ if k.startswith("GIT_")]:
        monkeypatch.delenv(name)  # start from a clean parent; vectors add their own injection
    r = Repo(tmp_path)
    yield r
    assert not list(r.root.joinpath(".git").glob("*.lock")), "git left lock files"


# --- 1. each vector really executes a helper under the legacy environment -------------------------

@pytest.mark.parametrize("vector", sorted(VECTORS))
def test_legacy_environment_executes_the_helper(repo, monkeypatch, vector):
    setup, (prep, op), _ = VECTORS[vector]
    setup(repo, monkeypatch)
    prep(repo)
    subprocess.run(["git", *op], cwd=repo.root, env=_legacy_env(), capture_output=True, stdin=subprocess.DEVNULL)
    assert repo.ran, f"{vector}: activating op {op} did not run the helper (vector not demonstrated)"
    assert SYNTHETIC in repo.marker.read_text(), "helper did not see the parent signing key"


def test_legacy_credential_helper_runs_on_credential_fill(repo):
    repo.config("credential.helper", repo.helper)
    subprocess.run(["git", "credential", "fill"], cwd=repo.root, env=_legacy_env(), capture_output=True,
                   input=b"protocol=https\nhost=example.invalid\n\n")
    assert repo.ran


# --- 2. production entry points -------------------------------------------------------------------

def _ep_git_head(repo, op):
    from adapters.minimind import adapter
    head = adapter.git_head(repo.root)
    if head is None:
        raise GitConfigRejected("git_head reported no head (fail closed)")
    assert head == repo.head


def _ep_worker_git(repo, op):
    from core.agent_repair_worker import AgentRepairWorker
    AgentRepairWorker(str(repo.root), object())._git(*op)


def _ep_require_clean_base(repo, op):
    from core.repository_patch_adapter import _require_clean_base
    _require_clean_base(repo.root, repo.head)


def _script_git(module):
    def run(repo, op):
        import importlib
        mod = importlib.import_module(f"scripts.{module}")
        cwd = os.getcwd()
        os.chdir(repo.root)
        try:
            mod.git(*op)
        finally:
            os.chdir(cwd)
    return run


def _ep_propose_show(repo, op):
    from scripts import ci_repair_propose
    cwd = os.getcwd()
    os.chdir(repo.root)
    try:
        assert ci_repair_propose.show(repo.head, "a.txt") == "one\n"
    finally:
        os.chdir(cwd)


def _ep_export_base_tree(repo, op):
    from scripts import ci_repair_run_trusted_tests
    tree = ci_repair_run_trusted_tests._export_base_tree(repo.root, repo.head, repo.tmp / "base.tar")
    assert len(tree) == 40 and (repo.tmp / "base.tar").stat().st_size > 0


def _ep_pcb_identity(repo, op):
    from scripts import run_pcb_eda_schematic_durable as pcb
    cfg = repo.tmp / "cfg.json"
    cfg.write_text("{}")
    (repo.tmp / "input").mkdir(exist_ok=True)
    (repo.tmp / "input" / "d.SchDoc").write_text("x")
    ident = pcb.workload_identity(argparse.Namespace(source_commit="s", design="d", config=cfg,
                                                     kit_root=repo.root, input=repo.tmp / "input"))
    assert ident["kit_commit"] == repo.head


def _ep_audit_gate(repo, op):
    from scripts import test_audit_gate
    cwd = os.getcwd()
    os.chdir(repo.root)
    try:
        assert test_audit_gate.git_files(None) == ["tests/test_y.py"]
    finally:
        os.chdir(cwd)


def _ep_run_git(repo, op):
    proc = run_git(op, cwd=repo.root, caller="core.repository_patch_adapter.git", capture_output=True,
                   stdin=subprocess.DEVNULL)
    assert proc.returncode == 0, proc.stderr


# (entry point, runs the vector's activating op?)
ENTRY_POINTS = {
    "adapters.minimind.adapter.git_head": (_ep_git_head, False),
    "core.agent_repair_worker._git": (_ep_worker_git, True),
    "core.repository_patch_adapter._require_clean_base": (_ep_require_clean_base, False),
    "scripts.ci_repair_apply.git": (_script_git("ci_repair_apply"), True),
    "scripts.ci_repair_apply_attempt.git": (_script_git("ci_repair_apply_attempt"), True),
    "scripts.ci_repair_propose.git": (_script_git("ci_repair_propose"), True),
    "scripts.ci_repair_propose.show": (_ep_propose_show, False),
    "scripts.ci_repair_publish.git": (_script_git("ci_repair_publish"), True),
    "scripts.ci_repair_run_trusted_tests._export_base_tree": (_ep_export_base_tree, False),
    "scripts.run_pcb_eda_schematic_durable.workload_identity": (_ep_pcb_identity, False),
    "scripts.test_audit_gate.git_files": (_ep_audit_gate, False),
    "core.process_env.run_git": (_ep_run_git, True),
}


@pytest.mark.parametrize("entry", sorted(ENTRY_POINTS))
@pytest.mark.parametrize("vector", sorted(VECTORS))
def test_entry_point_never_executes_the_helper(repo, monkeypatch, vector, entry):
    setup, (prep, op), expected = VECTORS[vector]
    call, runs_activating_op = ENTRY_POINTS[entry]
    setup(repo, monkeypatch)
    if runs_activating_op:
        prep(repo)  # fixed-op entry points run on the clean tree with their own Git operation
    if expected == "refused":
        with pytest.raises(GitConfigRejected):
            call(repo, op)
    else:
        call(repo, op)  # neutralised: the legitimate operation still works
    assert not repo.ran, f"{entry} executed the {vector} helper"


@pytest.mark.parametrize("caller", GIT_CALLERS)
@pytest.mark.parametrize("vector", sorted(VECTORS))
def test_every_git_caller_environment_blocks_the_activating_op(repo, monkeypatch, vector, caller):
    """The activating operation itself, run in each registered Git caller's environment."""
    setup, (prep, op), expected = VECTORS[vector]
    setup(repo, monkeypatch)
    prep(repo)
    if expected == "refused":
        with pytest.raises(GitConfigRejected):
            git_environment(repo.root, caller=caller)
    else:
        proc = subprocess.run(["git", *op], cwd=repo.root, env=git_environment(repo.root, caller=caller),
                              capture_output=True, stdin=subprocess.DEVNULL)
        assert proc.returncode == 0, proc.stderr
    assert not repo.ran


@pytest.mark.parametrize("key", ["credential.helper", "credential.https://example.invalid.helper"])
def test_credential_helper_never_runs_on_credential_fill(repo, key):
    repo.config(key, repo.helper)
    try:
        proc = run_git(["credential", "fill"], cwd=repo.root, caller="core.repository_patch_adapter.git",
                       capture_output=True, input=b"protocol=https\nhost=example.invalid\n\n")
        # local credential.helper is reset by the policy; with no prompt allowed, fill fails
        assert proc.returncode != 0 and key == "credential.helper"
    except GitConfigRejected:
        assert key != "credential.helper"  # URL-scoped helpers are refused before Git starts
    assert not repo.ran


def test_git_environment_rejects_non_git_and_unknown_callers(repo):
    from core.process_env import UnknownCallerError
    for caller in ("adapters.kicad.cli", "core.agent_repair_worker.tests", "nope", "default"):
        with pytest.raises(UnknownCallerError):
            git_environment(repo.root, caller=caller)


@pytest.mark.parametrize("arg", ["-c", "--config-env=core.fsmonitor=X", "--exec-path=/tmp", "--git-dir=/tmp",
                                 "--work-tree=/tmp", "--ext-diff", "--textconv", "--upload-pack=/tmp/x"])
def test_run_git_refuses_options_that_override_the_policy(repo, arg):
    from core.process_env import EnvironmentPolicyError
    with pytest.raises(EnvironmentPolicyError):
        run_git([arg, "status"], cwd=repo.root, caller="core.repository_patch_adapter.git")
    assert not repo.ran


def test_fixture_cleanup_leaves_no_stray_processes(repo):
    # Helpers exit immediately (cat on closed stdin); nothing is started in the background.
    out = subprocess.run(["ps", "-eo", "args"], capture_output=True, text=True).stdout
    assert repo.helper not in out
    assert sys.executable  # keep the interpreter import used
