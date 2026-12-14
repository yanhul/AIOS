"""B09 remediation regressions: F1 (parent /proc environ), F3 (grant scope), F5 (Git)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SECRET = "SYNTHETIC-B09-SECRET-0123456789"
LINUX = sys.platform.startswith("linux")


def _drop_to_nobody():  # pragma: no cover - runs in the forked child
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)


def _run_as_unprivileged(code: str, env: dict) -> subprocess.CompletedProcess:
    """Run ``code`` as a same-UID, capability-free parent (root would bypass F1)."""
    preexec = _drop_to_nobody if hasattr(os, "geteuid") and os.geteuid() == 0 else None
    return subprocess.run([sys.executable, "-c", code], cwd=str(ROOT), env=env, text=True,
                          capture_output=True, timeout=60, preexec_fn=preexec)


# ---------------------------------------------------------------- F1 (R2)

_F1_PARENT = textwrap.dedent('''
    import json, sys
    from adapters.bounded_process import run_bounded
    probe = ("import json,os\\n"
             "try:\\n"
             "    data = open('/proc/%d/environ' % os.getppid(), 'rb').read()\\n"
             "    print(json.dumps({'readable': True, 'leak': b'__SECRET__' in data}))\\n"
             "except OSError as e:\\n"
             "    print(json.dumps({'readable': False, 'errno': e.errno}))\\n")
    p = run_bounded([sys.executable, "-c", probe], timeout=20,
                    max_stdout_bytes=4096, max_stderr_bytes=4096)
    print(p.stdout.decode().strip())
''').replace("__SECRET__", SECRET)


@pytest.mark.skipif(not LINUX, reason="F1 boundary is Linux-only; no Windows/macOS claim")
def test_r2_f1_same_uid_child_cannot_read_parent_proc_environ():
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONPATH": str(ROOT),
           "PYTHONDONTWRITEBYTECODE": "1", "HOME": "/tmp",
           "AIOS_PROVIDER_SIGNING_KEYS": json.dumps({"provider-a": SECRET})}
    proc = _run_as_unprivileged(_F1_PARENT, env)
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout.strip().splitlines()[-1])
    assert result.get("leak") is not True, result
    assert result == {"readable": False, "errno": 13}, result


@pytest.mark.skipif(not LINUX, reason="Linux-only")
def test_f1_spawn_fails_closed_when_nondumpable_cannot_be_established(monkeypatch):
    from core import parent_hardening
    from core.process_env import child_process_environment
    from adapters.bounded_process import run_bounded

    monkeypatch.setattr(parent_hardening, "_prctl", lambda *a: -1)
    with pytest.raises(parent_hardening.ParentEnvironExposureError):
        child_process_environment({"PATH": "/usr/bin"})
    with pytest.raises(parent_hardening.ParentEnvironExposureError):
        run_bounded([sys.executable, "-c", "print(1)"], timeout=5,
                    max_stdout_bytes=64, max_stderr_bytes=64)


@pytest.mark.skipif(not LINUX, reason="Linux-only")
def test_f1_parent_is_nondumpable_after_preparing_child_env():
    from core.parent_hardening import PR_GET_DUMPABLE, _prctl, LINUX_NONDUMPABLE
    from core.parent_hardening import ensure_parent_environ_confidential

    assert ensure_parent_environ_confidential() == LINUX_NONDUMPABLE
    assert _prctl(PR_GET_DUMPABLE) == 0


# ---------------------------------------------------------------- F3

def _grant(monkeypatch):
    from core.provider_authority import grant_provider_signing_key

    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", json.dumps({"provider-a": SECRET}))
    return grant_provider_signing_key("provider-a", authorized_providers=frozenset({"provider-a"}))


_GRANDCHILD = (
    "import json,os,sys\n"
    "fd_read = None\n"
    "if os.name != 'nt' and len(sys.argv) > 1:\n"
    "    try:\n"
    "        fd_read = os.read(int(sys.argv[1]), 4096).decode()\n"
    "    except (OSError, ValueError):\n"
    "        fd_read = 'EBADF'\n"
    "print(json.dumps({'env_leak': %r in json.dumps(dict(os.environ)), 'fd_read': fd_read}))\n"
    % SECRET
)


def _child(consume_first: bool, inherit_fds: bool) -> str:
    return textwrap.dedent(f'''
        import json, os, subprocess, sys
        consumed = None
        if {consume_first!r}:
            from core.provider_authority import consume_inherited_provider_signing_keys
            consumed = consume_inherited_provider_signing_keys()
        fd = os.environ.get("AIOS_PROVIDER_SIGNING_GRANT_FD", "")
        args = [sys.executable, "-c", {_GRANDCHILD!r}]
        if fd and not fd.startswith("handle:"):
            args.append(fd)
        gc = subprocess.run(args, env=dict(os.environ), capture_output=True, text=True,
                            close_fds={not inherit_fds!r})
        print(json.dumps({{"consumed": consumed, "grandchild": json.loads(gc.stdout)}}))
    ''')


def _run_child(monkeypatch, code):
    from adapters.bounded_process import run_bounded

    proc = run_bounded([sys.executable, "-c", code], timeout=30, max_stdout_bytes=8192,
                       max_stderr_bytes=8192, cwd=str(ROOT), provider_signing_grant=_grant(monkeypatch))
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.decode().strip().splitlines()[-1])


def test_f3_grandchild_of_non_consuming_child_does_not_inherit_grant(monkeypatch):
    out = _run_child(monkeypatch, _child(consume_first=False, inherit_fds=False))
    assert out["grandchild"]["env_leak"] is False
    assert out["grandchild"]["fd_read"] in (None, "EBADF")


def test_f3_child_consumes_grant_and_grandchild_with_inherited_fds_gets_nothing(monkeypatch):
    out = _run_child(monkeypatch, _child(consume_first=True, inherit_fds=True))
    assert out["consumed"] == {"provider-a": SECRET}
    assert out["grandchild"]["env_leak"] is False
    assert out["grandchild"]["fd_read"] in (None, "EBADF", "")


# ---------------------------------------------------------------- F5

pytestmark_git = pytest.mark.skipif(subprocess.run(["git", "--version"], capture_output=True).returncode,
                                    reason="git unavailable")


def _git(repo, *args):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(repo.parent),
           "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
    return subprocess.run(["git", "-c", "core.hooksPath=" + os.devnull, *args], cwd=repo, env=env,
                          check=True, capture_output=True, text=True).stdout.strip()


def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    (repo / "a.txt").write_text("a\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    _git(repo, "commit", "-q", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _marker_hook(tmp_path, name):
    marker = tmp_path / f"{name}.pwned"
    script = tmp_path / f"{name}.sh"
    script.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)
    return script, marker


def _worker(repo, **kw):
    from core.agent_repair_worker import AgentRepairWorker

    return AgentRepairWorker(repo, object(), **kw)


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX shell hook reproducer")
def test_f5_e2e_malicious_git_config_fsmonitor_is_not_executed(tmp_path):
    from core.agent_repair_worker import RepairWorkerError
    from core.repository_patch_adapter import _require_clean_base

    repo, sha = _repo(tmp_path)
    script, marker = _marker_hook(tmp_path, "fsmonitor")
    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(f"[core]\n\tfsmonitor = {script}\n")
    (repo / "a.txt").write_text("dirty\n", encoding="utf-8")  # force index refresh

    errors = []
    for call in (lambda: _worker(repo)._require_base(sha), lambda: _require_clean_base(repo, sha)):
        try:
            call()
        except (RepairWorkerError, RuntimeError) as exc:
            errors.append(str(exc))
    assert not marker.exists(), "repository-configured fsmonitor executed"
    assert len(errors) == 2 and all("untrusted git configuration" in e for e in errors), errors


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX shell hook reproducer")
def test_f5_hooks_and_global_config_are_ignored(tmp_path, monkeypatch):
    repo, _ = _repo(tmp_path)
    hook, hook_marker = _marker_hook(tmp_path, "precommit")
    (repo / ".git" / "hooks" / "pre-commit").write_text(hook.read_text(), encoding="utf-8")
    (repo / ".git" / "hooks" / "pre-commit").chmod(0o755)
    gscript, global_marker = _marker_hook(tmp_path, "globalfsm")
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text(f"[core]\n\tfsmonitor = {gscript}\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    (repo / "b.txt").write_text("b\n", encoding="utf-8")
    # Exercise the real repair-workflow entry point (scripts/ci_repair_publish.git).
    import importlib.util
    spec = importlib.util.spec_from_file_location("_publish", ROOT / "scripts" / "ci_repair_publish.py")
    publish = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(publish)
    monkeypatch.chdir(repo)
    publish.git("add", "b.txt")
    publish.git("status", "--porcelain")
    publish.git("commit", "-q", "-m", "x")
    assert not hook_marker.exists(), "pre-commit hook executed"
    assert not global_marker.exists(), "global config honoured"


@pytestmark_git
def test_f5_benign_checkout_config_preserves_git_functionality(tmp_path):
    from core.git_safe import run_git

    repo, sha = _repo(tmp_path)
    _git(repo, "remote", "add", "origin", "https://example.invalid/r.git")
    _git(repo, "config", "http.https://example.invalid/.extraheader", "AUTHORIZATION: basic x")
    _git(repo, "config", "gc.auto", "0")
    assert run_git(("rev-parse", "HEAD"), cwd=repo, check=True).stdout.strip() == sha
    _worker(repo)._require_base(sha)


@pytestmark_git
@pytest.mark.parametrize("line", [
    "[core]\n\thooksPath = /tmp/evil\n",
    "[core]\n\tsshCommand = /tmp/evil\n",
    "[filter \"x\"]\n\tclean = /tmp/evil\n",
    "[include]\n\tpath = /tmp/evil.cfg\n",
    "[alias]\n\tst = !/tmp/evil\n",
    "[extensions]\n\tworktreeConfig = true\n",
])
def test_f5_untrusted_repository_config_keys_fail_closed(tmp_path, line):
    from core.git_safe import GitConfigUntrusted, run_git

    repo, _ = _repo(tmp_path)
    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(line)
    with pytest.raises(GitConfigUntrusted):
        run_git(("rev-parse", "HEAD"), cwd=repo)


@pytestmark_git
def test_f5_untrusted_tests_run_in_disposable_copy_without_git_dir(tmp_path):
    repo, sha = _repo(tmp_path)
    before = (repo / ".git" / "config").read_bytes()
    probe = ("import os,json\n"
             "os.makedirs('.git', exist_ok=True)\n"
             "open(os.path.join('.git','config'),'a').write('[core]\\n\\tfsmonitor = /tmp/evil\\n')\n"
             "open('planted.txt','w').write('x')\n")
    cmd = (sys.executable, "-c", probe)
    evidence = _worker(repo, allowed_test_commands=[cmd]).test()
    assert evidence.status == "PASS", evidence
    assert (repo / ".git" / "config").read_bytes() == before
    assert not (repo / "planted.txt").exists()
    _worker(repo)._require_base(sha)
