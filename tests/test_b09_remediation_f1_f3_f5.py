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


def _accept_unprotected_parent_if_needed(monkeypatch):
    """Non-Linux has no F1 boundary: spawning with credential-named parent vars
    requires an explicit, recorded risk acceptance (never a security pass)."""
    if not LINUX:
        monkeypatch.setenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", "1")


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


@pytest.mark.parametrize("platform", ["win32", "darwin", "freebsd14"])
def test_f1_contract_non_linux_fails_closed_with_credentials_present(platform):
    from core import parent_hardening as ph

    with pytest.raises(ph.ParentEnvironExposureError, match="GITHUB_TOKEN"):
        ph.ensure_parent_environ_confidential(
            environ={"PATH": "x", "GITHUB_TOKEN": "t"}, platform=platform)


@pytest.mark.parametrize("platform", ["win32", "darwin"])
def test_f1_contract_non_linux_statuses_are_never_a_security_pass(platform):
    from core import parent_hardening as ph

    clean = ph.ensure_parent_environ_confidential(environ={"PATH": "x"}, platform=platform)
    accepted = ph.ensure_parent_environ_confidential(
        environ={"PATH": "x", "GITHUB_TOKEN": "t", ph.RISK_ACCEPT_ENV: "1"}, platform=platform)
    assert clean == ph.UNPROTECTED_NO_SENSITIVE_ENV
    assert accepted == ph.UNPROTECTED_RISK_ACCEPTED
    assert not ph.is_security_pass(clean)
    assert not ph.is_security_pass(accepted)
    assert ph.is_security_pass(ph.LINUX_NONDUMPABLE)
    # Risk acceptance must be exactly "1"; anything else still fails closed.
    with pytest.raises(ph.ParentEnvironExposureError):
        ph.ensure_parent_environ_confidential(
            environ={"GITHUB_TOKEN": "t", ph.RISK_ACCEPT_ENV: "yes"}, platform=platform)


def test_f1_risk_acceptance_flag_is_not_forwarded_to_children():
    from core.process_env import child_process_environment

    assert "AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON" not in child_process_environment(
        {"PATH": "x", "AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON": "1"})


@pytest.mark.skipif(LINUX, reason="runtime check of the non-Linux contract")
def test_f1_native_non_linux_spawn_refused_without_risk_acceptance(monkeypatch):
    from core.parent_hardening import ParentEnvironExposureError
    from adapters.bounded_process import run_bounded

    monkeypatch.delenv("AIOS_ACCEPT_UNPROTECTED_PARENT_ENVIRON", raising=False)
    monkeypatch.setenv("GITHUB_TOKEN", "synthetic-token")
    with pytest.raises(ParentEnvironExposureError):
        run_bounded([sys.executable, "-c", "print(1)"], timeout=10,
                    max_stdout_bytes=64, max_stderr_bytes=64)


# ---------------------------------------------------------------- F3

def _grant(monkeypatch):
    from core.provider_authority import grant_provider_signing_key

    monkeypatch.setenv("AIOS_PROVIDER_SIGNING_KEYS", json.dumps({"provider-a": SECRET}))
    _accept_unprotected_parent_if_needed(monkeypatch)
    return grant_provider_signing_key("provider-a", authorized_providers=frozenset({"provider-a"}))


_GRANDCHILD = (
    "import json,os,sys\n"
    "spec = sys.argv[1] if len(sys.argv) > 1 else ''\n"
    "fd_read = None\n"
    "if spec:\n"
    "    try:\n"
    "        if spec.startswith('handle:'):\n"
    "            import msvcrt\n"
    "            fd = msvcrt.open_osfhandle(int(spec[7:]), os.O_RDONLY)\n"
    "        else:\n"
    "            fd = int(spec)\n"
    "        fd_read = os.read(fd, 4096).decode('utf-8', 'replace')\n"
    "    except (OSError, ValueError):\n"
    "        fd_read = 'EBADF'\n"
    "print(json.dumps({'env_leak': %r in json.dumps(dict(os.environ)), 'fd_read': fd_read}))\n"
    % SECRET
)


def _child(consume_first: bool, inherit_fds: bool) -> str:
    return textwrap.dedent(f'''
        import json, os, subprocess, sys
        spec = os.environ.get("AIOS_PROVIDER_SIGNING_GRANT_FD", "")
        consumed = None
        if {consume_first!r}:
            from core.provider_authority import consume_inherited_provider_signing_keys
            consumed = consume_inherited_provider_signing_keys()
        args = [sys.executable, "-c", {_GRANDCHILD!r}, spec]
        gc = subprocess.run(args, env=dict(os.environ), capture_output=True, text=True,
                            close_fds={not inherit_fds!r})
        print(json.dumps({{"spec": spec, "consumed": consumed,
                          "grandchild": json.loads(gc.stdout)}}))
    ''')


def _run_child(monkeypatch, code):
    from adapters.bounded_process import run_bounded

    proc = run_bounded([sys.executable, "-c", code], timeout=30, max_stdout_bytes=8192,
                       max_stderr_bytes=8192, cwd=str(ROOT), provider_signing_grant=_grant(monkeypatch))
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.decode().strip().splitlines()[-1])


def test_f3_grant_is_not_in_child_environment_and_names_only_a_pipe(monkeypatch):
    out = _run_child(monkeypatch, _child(consume_first=False, inherit_fds=False))
    assert out["spec"] and SECRET not in out["spec"]
    assert out["grandchild"]["env_leak"] is False


def test_f3_grandchild_without_inherited_handles_gets_nothing(monkeypatch):
    out = _run_child(monkeypatch, _child(consume_first=False, inherit_fds=False))
    assert out["grandchild"]["env_leak"] is False
    assert SECRET not in (out["grandchild"]["fd_read"] or "")


def test_f3_child_consumes_then_inheriting_grandchild_gets_nothing(monkeypatch):
    out = _run_child(monkeypatch, _child(consume_first=True, inherit_fds=True))
    assert out["consumed"] == {"provider-a": SECRET}
    assert out["grandchild"]["env_leak"] is False
    assert SECRET not in (out["grandchild"]["fd_read"] or "")


def test_f3_boundary_non_consuming_child_leaks_grant_to_inheriting_grandchild(monkeypatch):
    """Characterises the proven scope: the grant goes to the FIRST READER in the
    child's tree. A child that spawns a descendant with inherited fds/handles
    before consuming hands it the key. This is why the claim is "first reader",
    not "one process". If this ever fails, re-evaluate the documented scope."""
    out = _run_child(monkeypatch, _child(consume_first=False, inherit_fds=True))
    assert out["grandchild"]["env_leak"] is False
    assert SECRET in (out["grandchild"]["fd_read"] or ""), out


@pytest.mark.skipif(not LINUX, reason="Linux-only")
def test_f3_consuming_child_becomes_nondumpable(monkeypatch):
    code = ("import json\n"
            "from core.provider_authority import consume_inherited_provider_signing_keys as c\n"
            "from core.parent_hardening import _prctl, PR_GET_DUMPABLE\n"
            "before = _prctl(PR_GET_DUMPABLE); c()\n"
            "print(json.dumps({'before': before, 'after': _prctl(PR_GET_DUMPABLE)}))")
    from adapters.bounded_process import run_bounded

    proc = run_bounded([sys.executable, "-c", code], timeout=30, max_stdout_bytes=4096,
                       max_stderr_bytes=4096, cwd=str(ROOT), provider_signing_grant=_grant(monkeypatch))
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout.decode()) == {"before": 1, "after": 0}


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
    # network / credential routing
    "[url \"https://evil.invalid/\"]\n\tinsteadOf = https://github.com/\n",
    "[url \"https://evil.invalid/\"]\n\tpushInsteadOf = https://github.com/\n",
    "[remote \"origin\"]\n\tpushurl = https://evil.invalid/r.git\n",
    "[remote \"origin\"]\n\tuploadpack = /tmp/evil\n",
    "[remote \"origin\"]\n\tproxy = http://evil.invalid:8080\n",
    "[remote \"origin\"]\n\tpromisor = true\n",
    "[extensions]\n\tpartialClone = origin\n",
    "[http \"https://github.com/\"]\n\textraheader = AUTHORIZATION: basic x\n",
    "[http]\n\tproxy = http://evil.invalid:8080\n",
    "[credential]\n\thelper = !/tmp/evil\n",
    "[core]\n\tgitProxy = /tmp/evil\n",
    "[protocol]\n\tallow = always\n",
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


@pytest.mark.parametrize("args", [
    ("push", "origin", "HEAD"), ("fetch", "origin"), ("ls-remote", "origin"),
    ("clone", "https://evil.invalid/x"), ("submodule", "update"), ("remote", "-v"),
    ("archive", "--remote=https://evil.invalid/x", "HEAD"),
    ("archive", "--output=/tmp/x", "HEAD"),
    ("archive", "-o", "/tmp/x.tar", "HEAD"),
    ("archive", "-o/tmp/x.tar", "HEAD"),
    ("diff", "--ext-diff"), ("show", "--textconv", "HEAD"),
    ("config", "core.fsmonitor", "/tmp/evil"), ("config", "--global", "user.name", "x"),
    ("gc",), ("filter-branch",),
])
def test_f5_git_argument_policy_rejects_network_exec_and_write_options(tmp_path, args):
    from core.git_safe import GitPolicyError, run_git

    with pytest.raises(GitPolicyError):
        run_git(args, cwd=tmp_path)


def test_f5_every_repair_git_call_site_passes_argument_policy():
    """Audit: literal argument tuples used by the repair workflow are in policy."""
    from core.git_safe import check_git_arguments

    sha = "0" * 40
    for args in (
        ("rev-parse", "HEAD"), ("rev-parse", "--verify", "HEAD"), ("rev-parse", "--is-inside-work-tree"),
        ("rev-parse", "--abbrev-ref", "HEAD"), ("rev-parse", f"{sha}^{{tree}}"),
        ("status", "--porcelain"), ("diff", "--name-only"), ("diff", "--cached", "--name-only"),
        ("ls-files", "--others", "--exclude-standard"), ("ls-tree", "-r", "--name-only", sha),
        ("show", f"{sha}:a.py"), ("show", "-s", "--format=%B", sha),
        ("archive", "--format=tar", sha), ("config", "user.name", "AIOS Repair Worker"),
        ("config", "user.email", "x@users.noreply.github.com"),
        ("switch", "-c", "aios/autorepair/x"), ("add", "--", "a.py"),
        ("commit", "-m", "fix", "-m", "AIOS-REPAIR-CYCLE: 1"),
    ):
        check_git_arguments(args)


def _capture_runs(monkeypatch):
    from core import git_safe

    calls = []
    real = git_safe.subprocess.run

    def fake(argv, **kw):
        if "push" in argv:
            calls.append((tuple(argv), dict(kw.get("env") or {})))
            return subprocess.CompletedProcess(argv, 0, "", "")
        return real(argv, **kw)

    monkeypatch.setattr(git_safe.subprocess, "run", fake)
    return calls


@pytestmark_git
def test_f5_push_token_never_in_argv_and_scoped_to_exact_url(tmp_path, monkeypatch):
    from core.git_safe import push_to_github

    repo, _ = _repo(tmp_path)
    calls = _capture_runs(monkeypatch)
    url = "https://github.com/yanhul/aios.git"
    push_to_github(cwd=repo, url=url, branch="aios/autorepair/x", token=SECRET)
    (argv, env), = calls
    assert all(SECRET not in a for a in argv)
    assert url in argv and "--no-verify" in argv
    assert "protocol.allow=never" in argv and "protocol.https.allow=always" in argv
    assert "http.followRedirects=false" in argv
    assert env["GIT_CONFIG_KEY_0"] == f"http.{url}.extraheader"
    assert env["GIT_CONFIG_GLOBAL"] == os.devnull and env["GIT_CONFIG_NOSYSTEM"] == "1"


@pytestmark_git
@pytest.mark.parametrize("config", [
    "[url \"https://evil.invalid/\"]\n\tinsteadOf = https://github.com/\n",
    "[url \"https://evil.invalid/\"]\n\tpushInsteadOf = https://github.com/\n",
    "[credential]\n\thelper = !/tmp/evil\n",
    "[http]\n\tproxy = http://evil.invalid:8080\n",
])
def test_f5_e2e_repo_config_cannot_redirect_push_credential(tmp_path, monkeypatch, config):
    from core.git_safe import GitConfigUntrusted, push_to_github

    repo, _ = _repo(tmp_path)
    with (repo / ".git" / "config").open("a", encoding="utf-8") as fh:
        fh.write(config)
    calls = _capture_runs(monkeypatch)
    with pytest.raises(GitConfigUntrusted):
        push_to_github(cwd=repo, url="https://github.com/yanhul/aios.git",
                       branch="aios/autorepair/x", token=SECRET)
    assert calls == [], "push was spawned despite untrusted config"


@pytest.mark.parametrize("url", [
    "https://evil.invalid/yanhul/aios.git", "http://github.com/yanhul/aios.git",
    "ssh://git@github.com/yanhul/aios.git", "ext::sh -c touch% /tmp/x",
    "https://github.com/yanhul/aios.git@evil.invalid/x.git", "origin",
    "https://x-access-token:t@github.com/yanhul/aios.git",
])
def test_f5_push_refuses_non_github_https_destinations(tmp_path, url):
    from core.git_safe import GitPolicyError, push_to_github

    with pytest.raises(GitPolicyError):
        push_to_github(cwd=tmp_path, url=url, branch="aios/autorepair/x", token=SECRET)


@pytestmark_git
@pytest.mark.skipif(os.name == "nt", reason="POSIX shell transport reproducer")
def test_f5_forced_protocol_policy_blocks_non_https_transport_from_repo_remote(tmp_path):
    """Even if a repo-controlled remote URL reached git, only https may run."""
    from core.git_safe import HARDENING_ARGS, git_environment

    repo, _ = _repo(tmp_path)
    marker = tmp_path / "ext.pwned"
    proc = subprocess.run(
        ["git", *HARDENING_ARGS, "-c", "protocol.https.allow=always", "push",
         f"ext::sh -c touch% {marker}", "HEAD:refs/heads/x"],
        cwd=repo, env=git_environment(), capture_output=True, text=True)
    assert proc.returncode != 0
    assert not marker.exists()


def test_f5_workflow_no_longer_embeds_token_in_push_url():
    text = (ROOT / ".github" / "workflows" / "ci-autonomous-repair.yml").read_text(encoding="utf-8")
    assert "x-access-token:${GH_TOKEN}@" not in text
    assert "git push" not in text
    assert "scripts/ci_repair_push.py" in text
