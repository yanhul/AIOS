#!/usr/bin/env python3
"""Self-contained, commit-bound test evidence (F7 evidence integrity).

``run``    executes one command in a git checkout and writes ``<label>.log`` into an evidence
           directory. The log itself starts with a header line binding commit SHA, tree SHA,
           clean-tree status, exact argv, Python, OS/kernel and UID, and ends with a footer line
           with the exit code. The directory's ``manifest.json`` gets one run entry with the same
           fields plus the parsed pytest counts, the log SHA256 and every artifact SHA256.
``verify`` re-checks a manifest against the repository and the files next to it: schema, commit
           exists and is an ancestor of (or equal to) HEAD, tree SHA equals the commit's tree, the
           tree was clean, every path stays inside the evidence directory and is a regular file,
           every SHA256 matches, the log header/footer equal the manifest entry and the counts
           re-parsed from the log equal the recorded counts. Nothing outside the repository (no
           sidecar file) is consulted. A manifest without this schema is HISTORICAL_UNBOUND.

Scope: this proves integrity and internal consistency, not authenticity. A party able to run code
can fabricate a fully consistent log + manifest; only an independent re-run of the recorded command
on the recorded commit authenticates a result. Exit code of ``verify``: 0 only if every run is BOUND.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from pathlib import Path

SCHEMA = "aios.f7-evidence/v2"
HEADER = "AIOS-EVIDENCE-HEADER "
FOOTER = "AIOS-EVIDENCE-FOOTER "
_SHA40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}")
RUN_KEYS = {"label", "commit", "tree", "clean", "command", "cwd", "python", "os", "kernel", "uid", "euid",
            "is_root", "exit_code", "counts", "log", "log_sha256", "artifacts", "kind", "tools", "mutation"}
HEADER_KEYS = ("label", "commit", "tree", "clean", "command", "cwd", "python", "os", "kernel", "uid", "euid", "is_root",
               "kind", "tools")
# v2 (Round 4): a run has a KIND. "pytest": counts are parsed from the single pytest invocation's summary.
# "mutation": counts are NEVER parsed from pytest summaries (a mutation log holds one per mutant; Round 3
# took the last mutant's "1 failed" as the aggregate). The runner's structured result document is assessed
# fail-closed against the runner's own plan at the recorded commit (scripts/f7_mutation_result.py).
# "command": exit code only.
KINDS = ("pytest", "mutation", "command")
DEFAULT_MUTATION_RUNNER = "scripts/f7_runtime_mutation.py"
sys.path.insert(0, str(Path(__file__).resolve().parent))
import f7_mutation_result as MR  # noqa: E402


def _git(repo, *args) -> str:
    env = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM": "1", "HOME": os.devnull, "LANG": "C",
           "GIT_NO_REPLACE_OBJECTS": "1"}
    p = subprocess.run(["git", "--no-replace-objects", "-c", "safe.directory=*", "-C", str(repo), *args],
                       capture_output=True, text=True, env=env)
    if p.returncode != 0:
        raise ValueError(f"git {' '.join(args[:2])} failed: {p.stderr.strip()[:200]}")
    return p.stdout


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_counts(text: str) -> dict:
    """Counts from the LAST pytest summary line, e.g. '2 failed, 10 passed, 1 skipped in 3.2s'."""
    lines = [ln for ln in text.splitlines() if re.search(r"\b(passed|failed|error|errors|skipped|no tests ran)\b", ln)
             and re.search(r" in [0-9.]+s", ln)]
    out = {"passed": 0, "failed": 0, "skipped": 0, "errors": 0, "summary_found": bool(lines)}
    if lines:
        for n, k in re.findall(r"(\d+) (passed|failed|skipped|errors?)", lines[-1]):
            out["errors" if k.startswith("error") else k] = int(n)
    return out


def tool_versions(repo: Path) -> dict:
    """Tool provenance: pytest (as importable by this interpreter in ``repo``) and git versions."""
    p = subprocess.run([sys.executable, "-m", "pytest", "--version"], cwd=repo, capture_output=True, text=True)
    g = subprocess.run(["git", "--version"], capture_output=True, text=True)
    return {"pytest": (p.stdout or p.stderr).strip().splitlines()[0] if p.returncode == 0 else "UNAVAILABLE",
            "git": g.stdout.strip() or "UNAVAILABLE"}


def mutation_plan(repo: Path, commit: str, runner: str) -> list:
    """[(mutant id, [tests])] defined by the runner AS COMMITTED (not by the run's own output). Loaded in a
    separate interpreter from ``git show`` of the runner and its result module at ``commit``. A runner
    without ``plans()`` (per-mutant tests) is refused: the records' tests could not be checked (R4-M1)."""
    import tempfile
    rel_mr = str(Path(runner).parent / "f7_mutation_result.py")
    with tempfile.TemporaryDirectory() as d:
        for rel in (runner, rel_mr):
            (Path(d) / Path(rel).name).write_text(_git(repo, "show", f"{commit}:{rel}"), encoding="utf-8")
        p = subprocess.run([sys.executable, "-I", "-c", "import json, sys; sys.path.insert(0, sys.argv[1]); "
                            f"import {Path(runner).stem} as m; "
                            "print(json.dumps([[n, list(t)] for n, _, t in m.plans()]))", d],
                           capture_output=True, text=True, cwd=d)
    if p.returncode != 0:
        raise ValueError(f"mutation plan cannot be loaded from {runner}@{commit[:12]}: {p.stderr.strip()[-200:]}")
    plan = json.loads(p.stdout)
    if not isinstance(plan, list) or not all(
            isinstance(e, list) and len(e) == 2 and isinstance(e[0], str) and isinstance(e[1], list)
            and e[1] and all(isinstance(t, str) and t for t in e[1]) for e in plan):
        raise ValueError("mutation plan is not a list of (id, non-empty tests)")
    return [(n, t) for n, t in plan]


def mutation_plan_ids(repo: Path, commit: str, runner: str) -> list:
    return [n for n, _ in mutation_plan(repo, commit, runner)]


def control_targets(repo: Path, commit: str, plan: list) -> list:
    """The control run's tests the runner would choose at ``commit``: every plan test whose file exists there."""
    files = set(_git(repo, "ls-tree", "-r", "--name-only", commit).splitlines())
    return sorted({t for _, ts in plan for t in ts if t.split("::")[0] in files})


def mutation_section(repo: Path, commit: str, runner: str, body: str, exit_code) -> dict:
    try:
        plan = mutation_plan(repo, commit, runner)
        targets = control_targets(repo, commit, plan)
    except (ValueError, OSError) as exc:
        return {"runner": runner, "status": "UNKNOWN", "errors": [str(exc)], "counts": None, "control": None,
                "runner_exit_code": exit_code, "tools": None}
    return {"runner": runner, **MR.assess_log(body, plan_ids=[n for n, _ in plan], runner_exit_code=exit_code,
                                              plan_tests=dict(plan), control_targets=targets)}


def trusted_interpreters(extra=()) -> frozenset:
    """B2: the interpreters this runner vouches for: its own (canonical) interpreter plus any canonical absolute
    path the operator passes with --trusted-python. Never derived from the evidence being checked."""
    out = {os.path.realpath(sys.executable)}
    for p in extra or ():
        if not isinstance(p, str) or not os.path.isabs(p) or os.path.realpath(p) != p:
            raise SystemExit(f"--trusted-python {p!r} is not a canonical absolute path")
        out.add(p)
    return frozenset(out)


def interpreter_errors(exe, repo, trusted) -> list:
    """The executable must be exactly one of the trusted interpreters, by canonical absolute path (a relative
    name, ``./python``, a symlink such as /tmp/python, or anything inside the candidate repository is refused:
    a basename like ``python`` says nothing about what ran)."""
    if not isinstance(exe, str) or not os.path.isabs(exe):
        return ["mutation interpreter is not an absolute path"]
    if os.path.realpath(exe) != exe:
        return ["mutation interpreter path is not canonical (symlink or relative component)"]
    root = os.path.realpath(str(repo))
    if exe == root or exe.startswith(root + os.sep):
        return ["mutation interpreter lies inside the candidate repository"]
    if exe not in trusted:
        return ["mutation interpreter is not one this runner trusts"]
    return []


def mutation_command_errors(command, runner, *, repo, trusted) -> list:
    """R4-M1/B2: a mutation run must be exactly ``<trusted interpreter> <runner>``, with the runner the tool
    assesses against. Otherwise any command could print a consistent result document."""
    if not isinstance(runner, str) or runner != DEFAULT_MUTATION_RUNNER:
        return [f"mutation runner must be {DEFAULT_MUTATION_RUNNER}"]
    if not (isinstance(command, list) and len(command) == 2 and all(isinstance(c, str) for c in command)
            and os.path.normpath(command[1]) == os.path.normpath(runner)):
        return [f"mutation run command is not exactly [python, {runner}]"]
    return interpreter_errors(command[0], repo, trusted)


def os_identity() -> dict:
    os_name = platform.system()
    try:
        rel = dict(line.split("=", 1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line)
        os_name = rel.get("PRETTY_NAME", os_name).strip('"')
    except OSError:
        pass
    return {"python": sys.version.split()[0] + f" ({sys.executable})", "os": os_name,
            "kernel": f"{platform.system()} {platform.release()} {platform.machine()}",
            "uid": os.getuid(), "euid": os.geteuid(), "is_root": os.geteuid() == 0}


def _inside(base: Path, rel: str) -> Path:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or ".." in Path(rel).parts:
        raise ValueError(f"path {rel!r} is not a plain relative path")
    p = base / rel
    if p.is_symlink() or not p.is_file():
        raise ValueError(f"{rel} is not a regular file")
    if base.resolve() not in p.resolve().parents:
        raise ValueError(f"{rel} escapes the evidence directory")
    return p


def run(args) -> int:
    repo = Path(args.repo).resolve()
    out = Path(args.out).resolve()
    if not _LABEL.fullmatch(args.label):
        raise SystemExit("label must match " + _LABEL.pattern)
    out.mkdir(parents=True, exist_ok=True)
    commit = _git(repo, "rev-parse", "HEAD").strip()
    tree = _git(repo, "rev-parse", "HEAD^{tree}").strip()
    status = _git(repo, "status", "--porcelain", "--untracked-files=all")
    try:
        rel_out = out.relative_to(repo).as_posix() + "/"
    except ValueError:
        rel_out = None
    dirty = [ln for ln in status.splitlines() if not (rel_out and ln[3:].startswith(rel_out))]
    command = list(args.command)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise SystemExit("no command given")
    if args.kind == "mutation":
        errs = mutation_command_errors(command, args.mutation_runner, repo=repo,
                                       trusted=trusted_interpreters(args.trusted_python))
        if errs:
            raise SystemExit("refusing mutation run: " + "; ".join(errs))
    header = {"label": args.label, "commit": commit, "tree": tree, "clean": not dirty, "command": command, "cwd": ".",
              "kind": args.kind, "tools": tool_versions(repo), **os_identity()}
    log = out / f"{args.label}.log"
    proc = subprocess.run(command, cwd=repo, capture_output=True, text=True)
    body = proc.stdout + ("\n--- stderr ---\n" + proc.stderr if proc.stderr else "")
    log.write_text(HEADER + json.dumps(header, sort_keys=True) + "\n" + body.rstrip("\n") + "\n"
                   + FOOTER + json.dumps({"exit_code": proc.returncode}, sort_keys=True) + "\n", encoding="utf-8")
    artifacts = {}
    for a in args.artifact or []:
        artifacts[a] = sha256_file(_inside(out, a))
    entry = {**header, "exit_code": proc.returncode,
             "counts": parse_counts(body) if args.kind == "pytest" else None,
             "mutation": mutation_section(repo, commit, args.mutation_runner, body, proc.returncode)
             if args.kind == "mutation" else None,
             "log": log.name, "log_sha256": sha256_file(log), "artifacts": artifacts}
    mpath = out / "manifest.json"
    manifest = json.loads(mpath.read_text()) if mpath.exists() else {"schema": SCHEMA, "runs": []}
    if manifest.get("schema") != SCHEMA:
        raise SystemExit("refusing to append to a manifest of another schema")
    manifest["runs"] = [r for r in manifest["runs"] if r["label"] != args.label] + [entry]
    mpath.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"label": args.label, "kind": args.kind, "exit_code": proc.returncode, "counts": entry["counts"],
                      "mutation_status": (entry["mutation"] or {}).get("status"),
                      "clean": header["clean"], "commit": commit}, sort_keys=True))
    return 0


def verify_run(repo: Path, base: Path, r: dict, head: str, trusted=frozenset()) -> list[str]:
    errs = []
    if not isinstance(r, dict) or set(r) != RUN_KEYS:
        return ["run entry schema mismatch"]
    if not isinstance(r["commit"], str) or not _SHA40.fullmatch(r["commit"]) \
            or not isinstance(r["tree"], str) or not _SHA40.fullmatch(r["tree"]):
        return ["commit/tree is not a full SHA"]
    try:
        _git(repo, "cat-file", "-e", r["commit"] + "^{commit}")
    except ValueError:
        return [f"commit {r['commit']} does not exist in this repository"]
    if _git(repo, "rev-parse", r["commit"] + "^{tree}").strip() != r["tree"]:
        errs.append("tree SHA is not the tree of the recorded commit")
    if subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", r["commit"], head],
                      capture_output=True).returncode != 0:
        errs.append("recorded commit is not an ancestor of the verified HEAD")
    if r["clean"] is not True:
        errs.append("run was made on a dirty working tree")
    try:
        log = _inside(base, r["log"])
    except ValueError as exc:
        return errs + [str(exc)]
    if not isinstance(r["log_sha256"], str) or not _HEX64.fullmatch(r["log_sha256"]) \
            or sha256_file(log) != r["log_sha256"]:
        errs.append("log SHA256 mismatch")
    for rel, digest in (r["artifacts"] or {}).items():
        try:
            if sha256_file(_inside(base, rel)) != digest:
                errs.append(f"artifact {rel} SHA256 mismatch")
        except ValueError as exc:
            errs.append(str(exc))
    text = log.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    if not lines or not lines[0].startswith(HEADER) or not lines[-1].startswith(FOOTER):
        return errs + ["log has no evidence header/footer"]
    try:
        header, footer = json.loads(lines[0][len(HEADER):]), json.loads(lines[-1][len(FOOTER):])
    except ValueError:
        return errs + ["log header/footer is not JSON"]
    if sum(ln.startswith(HEADER) for ln in lines) != 1 or sum(ln.startswith(FOOTER) for ln in lines) != 1:
        errs.append("log has more than one header/footer")
    for k in HEADER_KEYS:
        if header.get(k) != r[k]:
            errs.append(f"log header {k} differs from the manifest")
    if footer.get("exit_code") != r["exit_code"]:
        errs.append("log exit code differs from the manifest")
    body = "\n".join(lines[1:-1])
    if r["kind"] not in KINDS:
        errs.append("run kind is unknown")
    elif r["kind"] == "pytest":
        if parse_counts(body) != r["counts"] or r["mutation"] is not None:
            errs.append("counts re-parsed from the log differ from the manifest")
    elif r["counts"] is not None:
        errs.append("a non-pytest run carries pytest counts")
    if r["kind"] != "mutation" and isinstance(r["label"], str) and "mutation" in r["label"].lower():
        errs.append("a run labelled as mutation is not of kind mutation")
    if r["kind"] == "mutation":
        runner = (r["mutation"] or {}).get("runner") if isinstance(r["mutation"], dict) else None
        if not isinstance(runner, str):
            errs.append("mutation section has no runner")
        elif mutation_command_errors(r["command"], runner, repo=repo, trusted=trusted):
            errs.extend(mutation_command_errors(r["command"], runner, repo=repo, trusted=trusted))
        elif mutation_section(repo, r["commit"], runner, body, r["exit_code"]) != r["mutation"]:
            errs.append("mutation result re-assessed from the log differs from the manifest")
    elif r["kind"] in KINDS and r["mutation"] is not None:
        errs.append("a non-mutation run carries a mutation section")
    return errs


def verify(args) -> int:
    repo = Path(args.repo).resolve()
    mpath = Path(args.manifest).resolve()
    base = mpath.parent
    head = _git(repo, "rev-parse", args.head).strip()
    trusted = trusted_interpreters(args.trusted_python)
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(json.dumps({"manifest": str(mpath), "verdict": "INVALID", "errors": [str(exc)]}))
        return 1
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        print(json.dumps({"manifest": str(mpath), "verdict": "HISTORICAL_UNBOUND",
                          "errors": [f"manifest has no {SCHEMA} schema; its results are not bound by this tool"]}))
        return 1
    if set(manifest) != {"schema", "runs"} or not isinstance(manifest["runs"], list) or not manifest["runs"]:
        print(json.dumps({"manifest": str(mpath), "verdict": "INVALID", "errors": ["manifest schema mismatch"]}))
        return 1
    labels = [r.get("label") for r in manifest["runs"] if isinstance(r, dict)]
    results, ok = [], len(set(labels)) == len(labels) == len(manifest["runs"])
    logs = [r.get("log") for r in manifest["runs"] if isinstance(r, dict)]
    if len(set(logs)) != len(logs):
        ok = False
        results.append({"label": None, "verdict": "INVALID", "errors": ["two runs share a log file"]})
    for r in manifest["runs"]:
        errs = verify_run(repo, base, r, head, trusted)
        result = None
        if not errs and r["kind"] == "mutation":
            result = r["mutation"]["status"]  # PASS only if the structured records fully agree
        elif not errs and r["kind"] == "pytest":
            result = "PASS" if r["exit_code"] == 0 and r["counts"]["summary_found"] else "FAIL"
        elif not errs:
            result = "PASS" if r["exit_code"] == 0 else "FAIL"
        results.append({"label": r.get("label") if isinstance(r, dict) else None,
                        "command": r.get("command") if isinstance(r, dict) else None,
                        "verdict": "BOUND" if not errs else "REJECTED", "result": result, "errors": errs})
        ok = ok and not errs
    print(json.dumps({"manifest": str(mpath), "head": head, "verdict": "BOUND" if ok else "REJECTED",
                      "runs": results}, indent=1, sort_keys=True))
    return 0 if ok else 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--repo", default=".")
    r.add_argument("--out", required=True)
    r.add_argument("--label", required=True)
    r.add_argument("--artifact", action="append")
    r.add_argument("--kind", choices=KINDS, default="pytest")
    r.add_argument("--mutation-runner", default=DEFAULT_MUTATION_RUNNER)
    r.add_argument("--trusted-python", action="append", default=[])
    r.add_argument("command", nargs=argparse.REMAINDER)
    v = sub.add_parser("verify")
    v.add_argument("manifest")
    v.add_argument("--repo", default=".")
    v.add_argument("--head", default="HEAD")
    v.add_argument("--trusted-python", action="append", default=[],
                   help="another canonical interpreter path this verifier trusts (its own is always trusted)")
    args = ap.parse_args(argv)
    return run(args) if args.cmd == "run" else verify(args)


if __name__ == "__main__":
    raise SystemExit(main())
