# AIOS-CONTRACT: F7 evidence integrity. scripts/f7_evidence.py binds each run to commit SHA, tree SHA,
#                clean tree, exact command, Python, OS/kernel, UID, exit code, counts, log and artifact
#                SHA256 inside the repository; verify rejects edited logs, swapped SHA/tree, swapped or
#                escaping artifacts, non-ancestor commits, dirty runs and unschematized (historical)
#                manifests. It proves integrity, not authenticity.
# AIOS-REGRESSION: evidence of 6cd6561 was bound only through .sha sidecars outside the repository.
# AIOS-OWNER: security/F7 independent verification (claude/f7-hardening-verification-aios-07x2ap)
# AIOS-BASELINE: at 6cd6561 no verifier exists; manifest.json carries no schema and logs no identity.
# AIOS-COVERAGE-GAP: a fully consistent fabrication (log + manifest rewritten together for a real
#                    commit) is undetectable without an independent re-run.
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "scripts" / "f7_evidence.py"


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def ev(tmp_path):
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "t@example.invalid")
    _git(repo, "config", "user.name", "t")
    (repo / "tests" / "test_ok.py").write_text("def test_a():\n    pass\n\ndef test_b():\n    pass\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "c1")
    first = _git(repo, "rev-parse", "HEAD")
    (repo / "tests" / "test_ok.py").write_text("def test_a():\n    pass\n")
    _git(repo, "commit", "-qam", "c2")
    out = repo / "evidence"
    for label in ("suite", "again"):
        p = subprocess.run([sys.executable, str(TOOL), "run", "--repo", str(repo), "--out", str(out),
                            "--label", label, "--", sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
                           capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        assert p.returncode == 0, p.stdout + p.stderr
    return {"repo": repo, "out": out, "first": first, "manifest": out / "manifest.json"}


def _verify(ev, head="HEAD"):
    p = subprocess.run([sys.executable, str(TOOL), "verify", str(ev["manifest"]), "--repo", str(ev["repo"]),
                        "--head", head], capture_output=True, text=True)
    return p.returncode, json.loads(p.stdout)


def _edit(ev, fn):
    m = json.loads(ev["manifest"].read_text())
    fn(m)
    ev["manifest"].write_text(json.dumps(m))


def _errors(out):
    return " | ".join(e for r in out.get("runs", []) for e in r["errors"]) + " | ".join(out.get("errors", []))


def test_genuine_evidence_is_bound(ev):
    rc, out = _verify(ev)
    assert rc == 0 and out["verdict"] == "BOUND"
    run = json.loads(ev["manifest"].read_text())["runs"][0]
    assert run["commit"] == _git(ev["repo"], "rev-parse", "HEAD") and run["clean"] is True
    assert run["tree"] == _git(ev["repo"], "rev-parse", "HEAD^{tree}")
    assert run["counts"] == {"passed": 1, "failed": 0, "skipped": 0, "errors": 0, "summary_found": True}
    assert run["exit_code"] == 0 and run["is_root"] == (os.geteuid() == 0) and run["kernel"] and run["python"]


def _swap_logs(ev):
    a, b = ev["out"] / "suite.log", ev["out"] / "again.log"
    tmp = a.read_bytes()
    a.write_bytes(b.read_bytes())
    b.write_bytes(tmp)


ATTACKS = {
    "edit-log-body": (lambda ev: (ev["out"] / "suite.log").write_text(
        (ev["out"] / "suite.log").read_text().replace("1 passed", "9 passed")), "log SHA256 mismatch"),
    "edit-log-and-rehash": (lambda ev: [(ev["out"] / "suite.log").write_text(
        (ev["out"] / "suite.log").read_text().replace("1 passed", "9 passed")),
        _edit(ev, lambda m: m["runs"][0].update(log_sha256=hashlib.sha256(
            (ev["out"] / "suite.log").read_bytes()).hexdigest()))], "counts re-parsed"),
    "replace-commit-sha": (lambda ev: _edit(ev, lambda m: m["runs"][0].update(commit=ev["first"])),
                           "tree SHA is not the tree"),
    "replace-commit-and-tree": (lambda ev: _edit(ev, lambda m: m["runs"][0].update(
        commit=ev["first"], tree=_git(ev["repo"], "rev-parse", ev["first"] + "^{tree}"))), "log header commit"),
    "replace-tree": (lambda ev: _edit(ev, lambda m: m["runs"][0].update(tree="0" * 40)), "tree SHA"),
    "unknown-commit": (lambda ev: _edit(ev, lambda m: m["runs"][0].update(commit="1" * 40)), "does not exist"),
    "swap-artifacts": (_swap_logs, "log SHA256 mismatch"),
    "inflate-counts": (lambda ev: _edit(ev, lambda m: m["runs"][0]["counts"].update(passed=5)), "counts re-parsed"),
    "flip-exit-code": (lambda ev: _edit(ev, lambda m: m["runs"][0].update(exit_code=1)), "exit code"),
    "claim-other-command": (lambda ev: _edit(ev, lambda m: m["runs"][0].update(command=["true"])), "header command"),
    "claim-non-root": (lambda ev: _edit(ev, lambda m: m["runs"][0].update(is_root=not m["runs"][0]["is_root"])),
                       "header is_root"),
    "path-traversal": (lambda ev: _edit(ev, lambda m: m["runs"][0].update(log="../evidence/suite.log")),
                       "not a plain relative path"),
    "absolute-path": (lambda ev: _edit(ev, lambda m: m["runs"][0].update(log=str(ev["out"] / "suite.log"))),
                      "not a plain relative path"),
    "shared-log": (lambda ev: _edit(ev, lambda m: m["runs"][1].update(log="suite.log",
                                                                       log_sha256=m["runs"][0]["log_sha256"])),
                   "share a log"),
    "extra-field": (lambda ev: _edit(ev, lambda m: m["runs"][0].update(note="trust me")), "schema mismatch"),
}


@pytest.mark.parametrize("name", sorted(ATTACKS))
def test_tampered_evidence_is_rejected(ev, name):
    fn, match = ATTACKS[name]
    fn(ev)
    rc, out = _verify(ev)
    assert rc == 1 and out["verdict"] == "REJECTED", out
    assert match in _errors(out), _errors(out)


def test_symlinked_log_is_rejected(ev):
    real = ev["out"] / "suite.log"
    moved = ev["out"].parent / "outside.log"
    shutil.move(real, moved)
    real.symlink_to(moved)
    rc, out = _verify(ev)
    assert rc == 1 and "not a regular file" in _errors(out)


def test_commit_outside_the_verified_history_is_rejected(ev):
    _git(ev["repo"], "checkout", "-q", "--orphan", "other")
    _git(ev["repo"], "commit", "-qm", "unrelated", "--allow-empty")
    rc, out = _verify(ev, head="other")
    assert rc == 1 and "not an ancestor" in _errors(out)


def test_dirty_tree_run_is_never_bound(ev):
    (ev["repo"] / "tests" / "test_ok.py").write_text("def test_a():\n    assert True\n")
    subprocess.run([sys.executable, str(TOOL), "run", "--repo", str(ev["repo"]), "--out", str(ev["out"]),
                    "--label", "dirty", "--", sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"],
                   check=True, capture_output=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
    rc, out = _verify(ev)
    assert rc == 1 and "dirty working tree" in _errors(out)


def test_historical_manifest_stays_unbound(tmp_path):
    """The 2026-12-02 manifest (no schema, sidecar-bound) is reported HISTORICAL_UNBOUND, never BOUND."""
    legacy = ROOT / "docs" / "evidence" / "f7-runtime" / "independent-verification-20261202" / "manifest.json"
    p = subprocess.run([sys.executable, str(TOOL), "verify", str(legacy), "--repo", str(ROOT)],
                       capture_output=True, text=True)
    assert p.returncode == 1 and json.loads(p.stdout)["verdict"] == "HISTORICAL_UNBOUND"


def test_verifier_reads_no_sidecar_outside_the_repository(ev, tmp_path):
    """Planting a .sha sidecar next to the evidence or in the parent changes nothing: it is never read."""
    (ev["out"] / "suite.sha").write_text(ev["first"] + "\n")
    (ev["out"].parent.parent / "full_fix.sha").write_text(ev["first"] + "\n")
    rc, out = _verify(ev)
    assert rc == 0 and out["verdict"] == "BOUND"
    _edit(ev, lambda m: m["runs"][0].update(commit=ev["first"]))
    rc, out = _verify(ev)
    assert rc == 1  # a sidecar agreeing with the forged SHA does not rescue it
