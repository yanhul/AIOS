"""CI-CRED-PUSH-01: authenticated push in workflows never persists or exposes the token.

Structure: parses every workflow (YAML) and inspects the shell of each step. Runtime: executes the
exact ``git_auth`` function from the publish step with a synthetic token against a local bare
repository (success and failure paths) and inspects .git/config, remote URLs, credential storage,
Git's own trace of child process argv, and the script's output.
"""
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))
TOKEN = "SYNTHETIC-TEST-ONLY-TOKEN-0123456789"
CRED_URL = re.compile(r"https?://[^/\s\"']*@")
GIT_NET = re.compile(r"\bgit\b[^\n|;&]*\b(push|fetch|clone|ls-remote|pull)\b")


def _steps():
    for path in WORKFLOWS:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(doc, dict), path
        for job_name, job in (doc.get("jobs") or {}).items():
            for i, step in enumerate(job.get("steps") or []):
                yield path.name, job_name, i, doc, job, step


def test_no_credential_in_urls_argv_or_git_config():
    problems = []
    for wf, job, i, doc, jobdef, step in _steps():
        run = step.get("run") or ""
        where = f"{wf}:{job}/step{i}"
        for line in run.splitlines():
            code = line.split("#", 1)[0] if not line.lstrip().startswith("#") else ""
            if CRED_URL.search(code):
                problems.append(f"{where}: credentials in a URL: {code.strip()}")
            if GIT_NET.search(code) and re.search(r"(--set-upstream|\s-u\s)", f" {code} "):
                problems.append(f"{where}: push with upstream configuration: {code.strip()}")
            if re.search(r"git\s+(-c\s+\S+\s+)*config\b.*(extraheader|credential\.helper\s+store|url\..*insteadof)", code, re.I):
                problems.append(f"{where}: credential persisted via git config: {code.strip()}")
            if re.search(r"git\s+credential\s+(approve|store)", code):
                problems.append(f"{where}: credential stored: {code.strip()}")
            if "http.extraheader" in code.lower() and ("TOKEN" in code or "secrets." in code):
                problems.append(f"{where}: token in an http.extraheader argv: {code.strip()}")
    assert not problems, problems


def test_tokens_are_step_scoped():
    for wf, job, i, doc, jobdef, step in _steps():
        for scope, env in (("workflow", doc.get("env") or {}), ("job", jobdef.get("env") or {})):
            leaked = [k for k, v in env.items() if "secrets." in str(v) or "github.token" in str(v)]
            assert not leaked, f"{wf}:{job}: {scope}-level credential env {leaked}"


def _git_auth_definition():
    doc = yaml.safe_load((ROOT / ".github/workflows/ci-autonomous-repair.yml").read_text(encoding="utf-8"))
    steps = [s for s in doc["jobs"]["publish"]["steps"] if "git_auth push" in (s.get("run") or "")]
    assert len(steps) == 1, "publish push step not found"
    run = steps[0]["run"]
    m = re.search(r"^\s*git_auth\(\) \{\n.*?^\s*\}\n", run, re.S | re.M)
    assert m, "git_auth definition not found"
    assert "GH_TOKEN" in steps[0].get("env", {}), "token must come from the step environment"
    return m.group(0), run


@pytest.mark.skipif(shutil.which("git") is None or shutil.which("bash") is None, reason="git/bash required")
@pytest.mark.parametrize("outcome", ["success", "failure"])
def test_git_auth_helper_lifecycle(tmp_path, outcome):
    definition, run = _git_auth_definition()
    assert 'git_auth push "$remote_url" "HEAD:refs/heads/$branch"' in run
    bare = tmp_path / "remote.git"
    work = tmp_path / "work"
    home = tmp_path / "home"
    home.mkdir()
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "GH_TOKEN": TOKEN, "GIT_CONFIG_NOSYSTEM": "1",
           "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0", "LANG": "C.UTF-8"}
    subprocess.run(["git", "init", "-q", "--bare", str(bare)], env=env, check=True)
    subprocess.run(["git", "init", "-q", str(work)], env=env, check=True)
    for args in (["config", "user.name", "t"], ["config", "user.email", "t@x"],
                 ["commit", "-q", "--allow-empty", "-m", "c"], ["switch", "-q", "-c", "aios/autorepair/1"]):
        subprocess.run(["git", *args], cwd=work, env=env, check=True)
    config_before = (work / ".git" / "config").read_text()
    target = bare if outcome == "success" else tmp_path / "missing.git"
    script = (
        "set -euo pipefail\n" + definition +
        "branch=aios/autorepair/1\nremote_url=https://github.com/o/r.git\n"
        # map the GitHub URL to the local bare repository for this test only
        f"export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0='url.file://{target}.insteadOf' "
        "GIT_CONFIG_VALUE_0=https://github.com/o/r.git\n"
        'printf "protocol=https\\nhost=github.com\\n\\n" | git_auth credential fill > fill.out\n'
        'git_auth push "$remote_url" "HEAD:refs/heads/$branch"\n'
    )
    proc = subprocess.run(["bash", "-x", "-c", script], cwd=work, env={**env, "GIT_TRACE": "1"},
                          capture_output=True, text=True, timeout=60)
    fill = (work / "fill.out").read_text()
    assert f"password={TOKEN}" in fill, "helper must answer Git's request from the environment"
    (work / "fill.out").unlink()
    transcript = proc.stdout + proc.stderr  # includes bash -x argv trace and GIT_TRACE run_command lines
    assert TOKEN not in transcript, "token visible in argv / trace / output"
    assert "run_command" in transcript and "credential.helper" in transcript  # the trace was captured
    assert (proc.returncode == 0) == (outcome == "success"), transcript[-2000:]
    after = (work / ".git" / "config").read_text()
    assert TOKEN not in after and after == config_before, "push must not write .git/config"
    remotes = subprocess.run(["git", "remote", "-v"], cwd=work, env=env, capture_output=True, text=True).stdout
    assert TOKEN not in remotes and remotes == ""
    upstream = subprocess.run(["git", "config", "--get-regexp", r"^branch\."], cwd=work, env=env,
                              capture_output=True, text=True).stdout
    assert upstream == ""
    for p in list(home.rglob("*")) + list((work / ".git").rglob("*")):
        if p.is_file():
            assert TOKEN.encode() not in p.read_bytes(), f"token persisted in {p}"
    if outcome == "success":
        pushed = subprocess.run(["git", "rev-parse", "refs/heads/aios/autorepair/1"], cwd=bare, env=env,
                                capture_output=True, text=True, check=True).stdout.strip()
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=work, env=env, capture_output=True,
                              text=True, check=True).stdout.strip()
        assert pushed == head


@pytest.mark.parametrize("line", [
    'remote="https://x-access-token:${GH_TOKEN}@github.com/o/r.git"',
    'git push --set-upstream "$remote" "$branch"',
    'git push -u origin main',
    'git config http.https://github.com/.extraheader "AUTHORIZATION: basic $TOKEN"',
    'git -c http.extraheader="Authorization: bearer ${{ secrets.X }}" push origin x',
    'git credential approve < creds',
])
def test_detector_flags_the_old_patterns(monkeypatch, tmp_path, line):
    wf = tmp_path / "w.yml"
    wf.write_text("jobs:\n  j:\n    steps:\n      - run: |\n          " + line + "\n")
    monkeypatch.setattr(__import__("tests.test_ci_credential_push", fromlist=["x"]), "WORKFLOWS", [wf])
    with pytest.raises(AssertionError):
        test_no_credential_in_urls_argv_or_git_config()
