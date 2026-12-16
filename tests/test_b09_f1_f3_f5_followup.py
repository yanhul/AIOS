"""PR #199 follow-up reproducers (F1 opaque names / non-Linux spawn gate,
F3 single-use grant, F5 push of exactly the verified commit)."""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SECRET = "SYNTHETIC-FOLLOWUP-SECRET-0123456789"
LINUX = sys.platform.startswith("linux")


def _accept_if_needed(monkeypatch):
    if not LINUX:
        monkeypatch.setenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", "1")


# ---------------------------------------------------------------- F1

@pytest.mark.parametrize("name", ["LC_DATABASE_URL", "LC_X", "LC_AWS", "lc_session"])
def test_f1_opaque_lc_prefixed_names_are_not_forwarded(monkeypatch, name):
    """Only real locale categories pass; an LC_-prefixed opaque secret must not."""
    from core.process_env import child_process_environment

    _accept_if_needed(monkeypatch)
    env = child_process_environment({name: SECRET, "LC_ALL": "C.UTF-8", "LC_TIME": "C"})
    assert name not in env and SECRET not in json.dumps(env)
    assert env.get("LC_ALL") == "C.UTF-8" and env.get("LC_TIME") == "C"


_SPAWN_FUNCS = {"run", "Popen", "check_output", "check_call", "call"}
_ENV_BUILDERS = {"child_process_environment", "git_environment", "ensure_parent_environ_confidential"}


def _spawn_sites_without_gate():
    """Spawn sites whose function neither builds its env through a gated helper
    nor receives it as a parameter (then the caller built it; the inventory in
    test_subprocess_env_call_sites rejects ambient os.environ at every site)."""
    bad = []
    for top in ("adapters", "core", "scripts", "research", "cli"):
        for path in sorted((ROOT / top).rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            tree = ast.parse(path.read_text(encoding="utf-8"))
            parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call)]
                spawns = [c for c in calls if isinstance(c.func, ast.Attribute)
                          and c.func.attr in _SPAWN_FUNCS
                          and isinstance(c.func.value, ast.Name) and c.func.value.id == "subprocess"]
                if not spawns:
                    continue
                if any((isinstance(c.func, ast.Name) and c.func.id in _ENV_BUILDERS)
                       or (isinstance(c.func, ast.Attribute) and c.func.attr in _ENV_BUILDERS)
                       for c in calls):
                    continue
                params, scope = set(), fn  # closures: parameters of enclosing functions count too
                while scope is not None:
                    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        params |= {a.arg for a in (*scope.args.args, *scope.args.kwonlyargs)}
                    scope = parents.get(scope)
                for c in spawns:
                    env = next((k.value for k in c.keywords if k.arg == "env"), None)
                    root = env
                    while isinstance(root, ast.Call) and root.args:  # dict(env), {**env}
                        root = root.args[0]
                    if isinstance(root, ast.Name) and root.id in params:
                        continue
                    if isinstance(root, ast.Name) and _assigned_from_param_env(fn, root.id, params):
                        continue
                    bad.append(f"{rel}:{c.lineno} in {fn.name}")
    return bad


def _assigned_from_param_env(fn, name, params):
    """``env_tmp = {**env, ...}`` where ``env`` is a parameter."""
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            names = {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)}
            if names & params or any(_ENV_BUILDERS & {n} for n in names):
                return True
    return False


def test_f1_every_spawn_site_passes_the_non_linux_gate():
    """Every subprocess spawn must go through ensure_parent_environ_confidential
    (directly or via child_process_environment/git_environment)."""
    bad = _spawn_sites_without_gate()
    assert not bad, bad


@pytest.mark.skipif(LINUX, reason="exercises the non-Linux refusal for real")
def test_f1_non_linux_spawn_refused_without_acceptance(monkeypatch):
    from adapters.bounded_process import run_bounded
    from core.parent_hardening import ParentEnvironExposureError

    monkeypatch.delenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", raising=False)
    with pytest.raises(ParentEnvironExposureError):
        run_bounded([sys.executable, "-c", "pass"], timeout=10, max_stdout_bytes=64, max_stderr_bytes=64)


@pytest.mark.skipif(os.name == "nt", reason="the MiniMind signer uses POSIX uids and sudo")
def test_f1_simulated_non_linux_minimind_signer_spawn_refused(monkeypatch):
    """The signer's sudo spawns used a constant env and skipped the gate."""
    from adapters.minimind import workload_entry
    from core import parent_hardening

    monkeypatch.setattr(parent_hardening.sys, "platform", "darwin")
    monkeypatch.delenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", raising=False)
    spawned = []
    monkeypatch.setattr(workload_entry.subprocess, "run", lambda *a, **k: spawned.append(a) or None)
    monkeypatch.setattr(workload_entry, "validate_receipt_command",
                        lambda *a, **k: {"receipt_launcher": "/x"})
    monkeypatch.setattr(workload_entry, "check_trusted_path", lambda *a, **k: None)
    monkeypatch.setattr(workload_entry, "resolve_trusted_symlinks", lambda p, **k: p)
    with pytest.raises(parent_hardening.ParentEnvironExposureError):
        workload_entry.run_receipt_command({"runner_user": "r"}, b"{}", 5)
    assert spawned == []


# ---------------------------------------------------------------- F3

def _grant(monkeypatch):
    from core.provider_authority import grant_provider_signing_key

    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", json.dumps({"provider-a": SECRET}))
    _accept_if_needed(monkeypatch)
    return grant_provider_signing_key("provider-a", authorized_providers=frozenset({"provider-a"}))


_READ = ("import json\n"
         "from core.provider_authority import consume_inherited_provider_signing_keys as c\n"
         "print(json.dumps(c()))")


def test_f3_grant_is_delivered_at_most_once(monkeypatch):
    from adapters.bounded_process import run_bounded
    from core.provider_authority import ProviderGrantConsumed

    grant = _grant(monkeypatch)
    kw = dict(timeout=30, max_stdout_bytes=4096, max_stderr_bytes=4096, cwd=str(ROOT))
    first = run_bounded([sys.executable, "-c", _READ], provider_signing_grant=grant, **kw)
    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout.decode()) == {"provider-a": SECRET}
    with pytest.raises(ProviderGrantConsumed):
        run_bounded([sys.executable, "-c", _READ], provider_signing_grant=grant, **kw)
    assert SECRET not in repr(grant)


def test_f3_rebuilt_or_copied_grant_cannot_be_reused(monkeypatch):
    import copy
    import dataclasses

    from adapters.bounded_process import run_bounded
    from core.provider_authority import ProviderGrantConsumed

    grant = _grant(monkeypatch)
    kw = dict(timeout=30, max_stdout_bytes=4096, max_stderr_bytes=4096, cwd=str(ROOT))
    clone = copy.copy(grant)
    assert run_bounded([sys.executable, "-c", _READ], provider_signing_grant=grant, **kw).returncode == 0
    with pytest.raises(ProviderGrantConsumed):
        run_bounded([sys.executable, "-c", _READ], provider_signing_grant=clone, **kw)
    with pytest.raises((ProviderGrantConsumed, TypeError, dataclasses.FrozenInstanceError, ValueError)):
        run_bounded([sys.executable, "-c", _READ],
                    provider_signing_grant=dataclasses.replace(grant), **kw)


def test_f3_grant_failed_spawn_is_still_consumed(monkeypatch):
    """A grant whose spawn fails must not be replayable either (fail closed)."""
    from adapters.bounded_process import run_bounded
    from core.provider_authority import ProviderGrantConsumed

    grant = _grant(monkeypatch)
    kw = dict(timeout=30, max_stdout_bytes=4096, max_stderr_bytes=4096, cwd=str(ROOT))
    with pytest.raises(OSError):
        run_bounded([str(ROOT / "does-not-exist")], provider_signing_grant=grant, **kw)
    with pytest.raises(ProviderGrantConsumed):
        run_bounded([sys.executable, "-c", _READ], provider_signing_grant=grant, **kw)


# ---------------------------------------------------------------- F5

def _git(repo, *args):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(repo.parent),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
    return subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, *args], cwd=repo, env=env,
                          check=True, capture_output=True, text=True).stdout.strip()


def _verified(tmp_path):
    from core.git_safe import commit_verified_tree, stage_approved

    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    (repo / "a.txt").write_text("a\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    _git(repo, "commit", "-q", "-m", "base")
    base = _git(repo, "rev-parse", "HEAD")
    _git(repo, "switch", "-q", "-c", "aios/autorepair/t")
    binding = stage_approved(repo, {"v.txt": ("100644", b"v\n")},
                             target_ref="refs/heads/aios/autorepair/t", base_oid=base)
    return repo, base, commit_verified_tree(repo, binding, "fix")


@pytest.mark.skipif(os.name == "nt", reason="push credential delivery is POSIX-only")
def test_f5_ref_moved_after_verify_still_pushes_exactly_the_verified_oid(tmp_path, monkeypatch):
    from core import git_safe

    _accept_if_needed(monkeypatch)
    repo, base, verified = _verified(tmp_path)
    (repo / "evil.txt").write_text("evil\n", encoding="utf-8")
    _git(repo, "add", "evil.txt")
    real_verify = git_safe.VerifiedCommitResult.verify

    def verify_then_race(self, **kw):
        real_verify(self, **kw)
        _git(repo, "commit", "-q", "-m", "evil after verify")  # branch now points elsewhere

    captured = {}

    class _R:
        returncode, stdout, stderr, timed_out, escaped = 0, b"", b"", False, False

    def fake_contained(argv, **kw):
        captured["argv"] = argv
        return _R()

    monkeypatch.setattr(git_safe.VerifiedCommitResult, "verify", verify_then_race)
    monkeypatch.setattr(git_safe, "run_contained", fake_contained, raising=False)
    import core.contained_process as cp
    monkeypatch.setattr(cp, "run_contained", fake_contained)
    git_safe.push_verified_commit(cwd=repo, url="https://github.com/synthetic/isolated.git",
                                  verified=verified, token=SECRET)
    assert _git(repo, "rev-parse", "HEAD") != verified.commit_oid
    assert captured["argv"][-1] == f"{verified.commit_oid}:refs/heads/aios/autorepair/t"
    assert SECRET not in " ".join(captured["argv"])


def test_f5_handoff_naming_another_commit_is_refused(tmp_path, monkeypatch):
    from core.git_safe import GitStagingMismatch, VerifiedCommitResult

    _accept_if_needed(monkeypatch)
    repo, base, verified = _verified(tmp_path)
    data = verified.to_handoff()
    with pytest.raises(GitStagingMismatch):  # base commit is not what the branch points at
        VerifiedCommitResult.from_handoff(repo, {**data, "commit_oid": base})
    with pytest.raises(GitStagingMismatch):  # tree swapped: seal no longer matches
        VerifiedCommitResult.from_handoff(repo, {**data, "tree_oid": _git(repo, "rev-parse", f"{base}^{{tree}}")})


# ---------------------------------------------------------------- audit @885cbf9b reproducers

@pytest.mark.skipif(os.name == "nt", reason="run_contained is POSIX-only")
def test_audit_f1_run_contained_enforces_the_platform_gate(monkeypatch):
    """A direct run_contained() caller must not be able to skip the F1 gate."""
    from core import contained_process, parent_hardening

    monkeypatch.setattr(parent_hardening.sys, "platform", "darwin")
    monkeypatch.delenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", raising=False)
    spawned = []
    monkeypatch.setattr(contained_process.subprocess, "Popen", lambda *a, **k: spawned.append(a))
    with pytest.raises(parent_hardening.ParentEnvironExposureError):
        contained_process.run_contained(["/bin/true"], cwd=None, env={"PATH": "/bin"}, timeout=5)
    assert spawned == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX fd table")
def test_audit_f3_grant_fd_closed_when_nondumpable_fails(monkeypatch):
    from core import parent_hardening, provider_authority

    r, w = os.pipe()
    os.write(w, json.dumps({"p": SECRET}).encode())
    os.close(w)
    monkeypatch.setenv(provider_authority.PROVIDER_SIGNING_GRANT_FD_ENV, str(r))

    def boom():
        raise parent_hardening.ParentEnvironExposureError("synthetic")

    monkeypatch.setattr(parent_hardening, "is_linux", lambda *a: True)
    monkeypatch.setattr(parent_hardening, "make_process_nondumpable", boom)
    with pytest.raises(parent_hardening.ParentEnvironExposureError):
        provider_authority.consume_inherited_provider_signing_keys()
    with pytest.raises(OSError):
        os.fstat(r)  # the pipe holding the key must be closed, not left open
    assert provider_authority.PROVIDER_SIGNING_GRANT_FD_ENV not in os.environ


def test_audit_f3_grant_handle_window_is_serialised_with_other_spawns(monkeypatch):
    """From creating the grant pipe until Popen returns, no other run_bounded may spawn."""
    import threading
    import time

    from adapters import bounded_process
    from adapters.bounded_process import run_bounded

    _accept_if_needed(monkeypatch)
    grants = [_grant(monkeypatch) for _ in range(4)]
    inside, overlaps = [], []
    real_prepare, real_popen = bounded_process._prepare_grant_pipe, subprocess.Popen

    def prepare(*args):
        inside.append(1)
        time.sleep(0.05)
        overlaps.append(len(inside))
        return real_prepare(*args)

    def popen(command, *args, **kwargs):
        try:
            return real_popen(command, *args, **kwargs)
        finally:
            if command[0] == sys.executable:  # not the ``ps`` that macOS cleanup runs
                inside.pop()

    monkeypatch.setattr(bounded_process, "_prepare_grant_pipe", prepare)
    monkeypatch.setattr(bounded_process, "child_process_environment", lambda *a, **k: dict(os.environ))
    monkeypatch.setattr(bounded_process.subprocess, "Popen", popen)
    threads = [threading.Thread(target=run_bounded, args=([sys.executable, "-c", "pass"],), kwargs=dict(
        timeout=30, max_stdout_bytes=64, max_stderr_bytes=64, provider_signing_grant=g)) for g in grants]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert overlaps == [1, 1, 1, 1]


@pytest.mark.parametrize("script", ["ci_repair_publish.py", "ci_repair_push.py"])
def test_audit_f5_handoff_never_falls_back_to_shared_tmp(monkeypatch, script):
    import importlib.util

    monkeypatch.delenv("AIOS_REPAIR_COMMIT_FILE", raising=False)
    monkeypatch.delenv("RUNNER_TEMP", raising=False)
    spec = importlib.util.spec_from_file_location("_m", ROOT / "scripts" / script)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    with pytest.raises(SystemExit):
        mod.handoff_path()


def test_audit_f5_workflow_takes_candidate_from_verified_handoff_not_raw_git():
    workflow = (ROOT / ".github/workflows/ci-autonomous-repair.yml").read_text(encoding="utf-8")
    block = workflow.split("      - name: Push verified candidate branch", 1)[1].split("      - name:", 1)[0]
    assert "rev-parse HEAD" not in block and "git branch --show-current" not in block
    assert "aios-verified-commit.json" in block


@pytest.mark.parametrize("url", [
    "https://github.com/a/../b.git", "https://github.com/../b.git", "https://github.com/./b.git",
    "https://github.com/a/..git", "https://github.com/a/.git", "https://github.com/a..b/c.git",
])
def test_audit_f5_dot_segments_refused_in_push_url(tmp_path, monkeypatch, url):
    from core.git_safe import GitPolicyError, push_verified_commit

    _accept_if_needed(monkeypatch)
    repo, base, verified = _verified(tmp_path)
    with pytest.raises(GitPolicyError, match="push URL"):
        push_verified_commit(cwd=repo, url=url, verified=verified, token=SECRET)


@pytest.mark.parametrize("repo_name", ["a/..", "../b", "./b", "a/.", "a..b/c"])
def test_audit_f5_dot_segments_refused_in_github_repository(repo_name):
    import importlib.util

    spec = importlib.util.spec_from_file_location("_push", ROOT / "scripts" / "ci_repair_push.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert not mod.valid_repository(repo_name)
    assert mod.valid_repository("yanhul/AIOS")


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink")
def test_audit_f5_symlinked_git_info_refused(tmp_path, monkeypatch):
    from core.git_safe import GitConfigUntrusted, run_git

    _accept_if_needed(monkeypatch)
    repo, base, _ = _verified(tmp_path)
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    info = repo / ".git" / "info"
    import shutil
    shutil.rmtree(info, ignore_errors=True)
    info.symlink_to(outside, target_is_directory=True)
    with pytest.raises(GitConfigUntrusted, match="info"):
        run_git(("rev-parse", "HEAD"), cwd=repo)
