"""Open residuals of the Git boundary and CI credential handling (independent verification v3).

Each test is a harmless, executable reproducer of a gap that is still open at 7a52fd3. They are
``xfail(strict=True)``: today they fail (the gap is demonstrated); the day a fix closes the gap the
test XPASSes, strict mode turns that into a failure, and the marker has to be removed consciously.
Helpers only append to a marker file; no credentials are used.

* GIT-TOCTOU-01      repository config changed after git_config_findings() preflight, before Git runs.
* GIT-SUBMODULE-01   a submodule's own config is never preflighted, but ``git status`` runs its helpers.
* GIT-ARGS-01        ``-C <dir>`` is accepted by run_git(): preflight on cwd, Git runs on another repo.
* GIT-INTERP-01      ``.git/info/attributes`` changes ``git archive <trusted commit>`` output.
* GIT-INTERP-02      an untracked self-ignoring ``.gitignore`` hides untracked files from the dirty check.
* CI-CRED-PUSH-01    ``git push --set-upstream <token URL>`` stores the token in ``.git/config``.
"""
import io
import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from core.process_env import GitConfigRejected, run_git

pytestmark = [
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
    pytest.mark.skipif(os.name == "nt", reason="POSIX shell helper fixtures"),
]

CALLER = "core.repository_patch_adapter.git"
ROOT = Path(__file__).resolve().parent.parent


def _fx(cwd, *args):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "HOME": str(cwd), "GIT_ALLOW_PROTOCOL": "file"}
    return subprocess.run([shutil.which("git"), *args], cwd=cwd, env=env, capture_output=True, text=True, check=True)


def _repo(path: Path) -> Path:
    path.mkdir(parents=True)
    _fx(path, "init", "-q")
    _fx(path, "config", "user.name", "t")
    _fx(path, "config", "user.email", "t@example.invalid")
    (path / "a.txt").write_text("one\n")
    (path / "tests").mkdir()
    (path / "tests" / "test_a.py").write_text("def test_a():\n    pass\n")
    _fx(path, "add", ".")
    _fx(path, "commit", "-qm", "base")
    return path


def _helper(tmp: Path, marker: Path) -> Path:
    h = tmp / "helper.sh"
    h.write_text(f"#!/bin/sh\necho ran >> '{marker}'\ncat\n")
    h.chmod(0o755)
    return h


def _evil_filter(repo: Path, helper: Path, config_file: Path | None = None):
    (repo / ".gitattributes").write_text("a.txt filter=evil\n")
    subprocess.run([shutil.which("git"), "config", "--file", str(config_file or repo / ".git" / "config"),
                    "filter.evil.clean", str(helper)], check=True)


@pytest.mark.xfail(strict=True, reason="GIT-TOCTOU-01 open: preflight and Git read configuration separately")
def test_config_written_between_preflight_and_git_is_not_executed(tmp_path):
    repo = _repo(tmp_path / "repo")
    (repo / ".gitattributes").write_text("a.txt filter=evil\n")
    marker = tmp_path / "HELPER_RAN"
    helper = _helper(tmp_path, marker)
    real = shutil.which("git")
    # Timing shim used only for the preflight read: once `git config --list` has answered, the
    # configuration is changed (as a concurrent process would) before the real Git command starts.
    shim = tmp_path / "git-shim.sh"
    shim.write_text("#!/bin/sh\n"
                    f"case \" $* \" in *' config --list '*) \"{real}\" \"$@\"; rc=$?;"
                    f" \"{real}\" config --file '{repo}/.git/config' filter.evil.clean '{helper}'; exit $rc;; esac\n"
                    f"exec \"{real}\" \"$@\"\n")
    shim.chmod(0o755)
    os.utime(repo / "a.txt", (1, 1))
    try:
        # git=shim only wraps the preflight; the command itself is exec'd from the real binary.
        run_git(["diff", "--name-only"], cwd=repo, caller=CALLER, git=str(shim), capture_output=True)
    except GitConfigRejected:
        pass
    assert not marker.exists(), "helper configured after preflight executed"


@pytest.mark.xfail(strict=True, reason="GIT-SUBMODULE-01 open: submodule configuration is not preflighted")
def test_submodule_local_helper_does_not_run_through_the_boundary(tmp_path):
    src = _repo(tmp_path / "src")
    sup = _repo(tmp_path / "super")
    _fx(sup, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(src), "sub")
    _fx(sup, "commit", "-qm", "add sub")
    marker = tmp_path / "HELPER_RAN"
    gitdir = Path(_fx(sup / "sub", "rev-parse", "--absolute-git-dir").stdout.strip())
    _evil_filter(sup / "sub", _helper(tmp_path, marker), gitdir / "config")
    os.utime(sup / "sub" / "a.txt", (7, 7))
    try:
        run_git(["status", "--porcelain"], cwd=sup, caller=CALLER, capture_output=True)
    except GitConfigRejected:
        pass
    assert not marker.exists(), "submodule-local filter executed under the hardened boundary"


@pytest.mark.xfail(strict=True, reason="GIT-ARGS-01 open: run_git accepts -C, so preflight and target differ")
def test_run_git_refuses_dash_C_redirect(tmp_path):
    safe = _repo(tmp_path / "safe")
    evil = _repo(tmp_path / "evil")
    marker = tmp_path / "HELPER_RAN"
    _evil_filter(evil, _helper(tmp_path, marker))
    os.utime(evil / "a.txt", (3, 3))
    try:
        run_git(["-C", str(evil), "diff", "--name-only"], cwd=safe, caller=CALLER, capture_output=True)
    except Exception:  # an EnvironmentPolicyError refusal is the fixed behaviour
        pass
    assert not marker.exists(), "run_git preflighted cwd but ran Git (and its helper) in another repository"


def _archive(repo):
    out = run_git(["archive", "--format=tar", "HEAD"], cwd=repo, caller=CALLER, capture_output=True, check=True).stdout
    tf = tarfile.open(fileobj=io.BytesIO(out))
    return {m.name: tf.extractfile(m).read() for m in tf.getmembers() if m.isfile()}


@pytest.mark.xfail(strict=True, reason="GIT-INTERP-01 open: $GIT_DIR/info/attributes is honoured by git archive")
def test_info_attributes_cannot_change_the_trusted_archive(tmp_path):
    repo = _repo(tmp_path / "repo")
    before = _archive(repo)
    (repo / ".git" / "info").mkdir(exist_ok=True)
    (repo / ".git" / "info" / "attributes").write_text("tests/** export-ignore\na.txt text eol=crlf\n")
    assert _archive(repo) == before, "archive of a fixed commit changed with repository-local attributes"


@pytest.mark.xfail(strict=True, reason="GIT-INTERP-02 open: --exclude-standard honours an untracked .gitignore")
def test_untracked_self_ignoring_gitignore_is_reported_dirty(tmp_path):
    repo = _repo(tmp_path / "repo")
    (repo / "evil.py").write_text("x = 1\n")
    (repo / ".gitignore").write_text("*\n")
    dirty = set()
    for args in (("diff", "--name-only"), ("diff", "--cached", "--name-only"),
                 ("ls-files", "--others", "--exclude-standard")):  # as _require_clean_base / _require_base
        dirty |= set(run_git(list(args), cwd=repo, caller=CALLER, capture_output=True, text=True,
                             check=True).stdout.split())
    assert "evil.py" in dirty


def _push_lines():
    lines = []
    for path in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
        for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            s = line.strip()
            if s.startswith(("#",)):
                continue
            if "git push" in s and ("--set-upstream" in s or " -u " in f" {s} "):
                lines.append(f"{path.name}:{i}: {s}")
    return lines


@pytest.mark.xfail(strict=True, reason="CI-CRED-PUSH-01 open: ci-autonomous-repair publish uses push -u <token URL>")
def test_no_workflow_sets_upstream_while_pushing():
    # `git push --set-upstream <url>` writes branch.<b>.remote = <url>; with
    # https://x-access-token:$TOKEN@... in the URL the token lands in .git/config.
    assert _push_lines() == []


def test_set_upstream_to_token_url_persists_the_token(tmp_path):
    """Executable evidence for CI-CRED-PUSH-01 (synthetic token, local bare remote via insteadOf)."""
    bare = tmp_path / "bare.git"
    _fx(tmp_path, "init", "-q", "--bare", str(bare))
    work = tmp_path / "w"
    work.mkdir()
    _fx(work, "init", "-q")
    _fx(work, "-c", "user.name=t", "-c", "user.email=t@x", "commit", "-q", "--allow-empty", "-m", "x")
    _fx(work, "checkout", "-q", "-b", "aios/autorepair/x")
    url = "https://x-access-token:SYNTHETIC-TEST-TOKEN@github.com/o/r.git"
    _fx(work, "-c", "push.negotiate=false", "-c", f"url.file://{bare}.insteadOf={url}",
        "push", "-q", "--set-upstream", url, "aios/autorepair/x")
    assert "SYNTHETIC-TEST-TOKEN" in (work / ".git" / "config").read_text()
