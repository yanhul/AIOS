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

SCHEMA = "aios.f7-evidence/v1"
HEADER = "AIOS-EVIDENCE-HEADER "
FOOTER = "AIOS-EVIDENCE-FOOTER "
_SHA40 = re.compile(r"[0-9a-f]{40}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,100}")
RUN_KEYS = {"label", "commit", "tree", "clean", "command", "cwd", "python", "os", "kernel", "uid", "euid",
            "is_root", "exit_code", "counts", "log", "log_sha256", "artifacts"}
HEADER_KEYS = ("label", "commit", "tree", "clean", "command", "cwd", "python", "os", "kernel", "uid", "euid", "is_root")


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
    header = {"label": args.label, "commit": commit, "tree": tree, "clean": not dirty, "command": command, "cwd": ".",
              **os_identity()}
    log = out / f"{args.label}.log"
    proc = subprocess.run(command, cwd=repo, capture_output=True, text=True)
    body = proc.stdout + ("\n--- stderr ---\n" + proc.stderr if proc.stderr else "")
    log.write_text(HEADER + json.dumps(header, sort_keys=True) + "\n" + body.rstrip("\n") + "\n"
                   + FOOTER + json.dumps({"exit_code": proc.returncode}, sort_keys=True) + "\n", encoding="utf-8")
    artifacts = {}
    for a in args.artifact or []:
        artifacts[a] = sha256_file(_inside(out, a))
    entry = {**header, "exit_code": proc.returncode, "counts": parse_counts(body),
             "log": log.name, "log_sha256": sha256_file(log), "artifacts": artifacts}
    mpath = out / "manifest.json"
    manifest = json.loads(mpath.read_text()) if mpath.exists() else {"schema": SCHEMA, "runs": []}
    if manifest.get("schema") != SCHEMA:
        raise SystemExit("refusing to append to a manifest of another schema")
    manifest["runs"] = [r for r in manifest["runs"] if r["label"] != args.label] + [entry]
    mpath.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"label": args.label, "exit_code": proc.returncode, "counts": entry["counts"],
                      "clean": header["clean"], "commit": commit}, sort_keys=True))
    return 0


def verify_run(repo: Path, base: Path, r: dict, head: str) -> list[str]:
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
    if parse_counts("\n".join(lines[1:-1])) != r["counts"]:
        errs.append("counts re-parsed from the log differ from the manifest")
    return errs


def verify(args) -> int:
    repo = Path(args.repo).resolve()
    mpath = Path(args.manifest).resolve()
    base = mpath.parent
    head = _git(repo, "rev-parse", args.head).strip()
    try:
        manifest = json.loads(mpath.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(json.dumps({"manifest": str(mpath), "verdict": "INVALID", "errors": [str(exc)]}))
        return 1
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA:
        print(json.dumps({"manifest": str(mpath), "verdict": "HISTORICAL_UNBOUND",
                          "errors": ["manifest has no aios.f7-evidence/v1 schema; its results are not bound"]}))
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
        errs = verify_run(repo, base, r, head)
        results.append({"label": r.get("label") if isinstance(r, dict) else None,
                        "verdict": "BOUND" if not errs else "REJECTED", "errors": errs})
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
    r.add_argument("command", nargs=argparse.REMAINDER)
    v = sub.add_parser("verify")
    v.add_argument("manifest")
    v.add_argument("--repo", default=".")
    v.add_argument("--head", default="HEAD")
    args = ap.parse_args(argv)
    return run(args) if args.cmd == "run" else verify(args)


if __name__ == "__main__":
    raise SystemExit(main())
