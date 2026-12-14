"""Read-only access to git objects in a Supervisor/verifier-owned repository.

Only object reads (cat-file, ls-tree, merge-base, diff of two commits). No checkout of the
candidate, no hooks, no repository- or user-level config, no external diff or textconv.
"""
from __future__ import annotations

import os
import re
import subprocess

_SHA = re.compile(r"^[0-9a-f]{40}$")


class GitReadError(RuntimeError):
    pass


def is_sha(value) -> bool:
    return isinstance(value, str) and bool(_SHA.match(value))


def _env() -> dict[str, str]:
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C", "HOME": "/nonexistent",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_TERMINAL_PROMPT": "0",
            "GIT_ATTR_NOSYSTEM": "1"}


def git(git_dir: str, *args: str, input_bytes: bytes | None = None) -> bytes:
    cmd = ["git", "--git-dir", str(git_dir), "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=",
           "-c", "core.attributesFile=/dev/null", "-c", "diff.external=", *args]
    proc = subprocess.run(cmd, input=input_bytes, capture_output=True, env=_env(), timeout=60, check=False)
    if proc.returncode != 0:
        raise GitReadError(f"git {args[0]} failed: {proc.stderr.decode('utf-8', 'replace').strip()[:300]}")
    return proc.stdout


def blob(git_dir: str, commit: str, path: str) -> bytes | None:
    if not is_sha(commit):
        raise GitReadError("commit must be a full SHA")
    try:
        return git(git_dir, "cat-file", "blob", f"{commit}:{path}")
    except GitReadError:
        return None


def resolve_commit(git_dir: str, commit: str) -> str:
    if not is_sha(commit):
        raise GitReadError("commit must be a full SHA")
    out = git(git_dir, "rev-parse", "--verify", "--end-of-options", f"{commit}^{{commit}}").decode().strip()
    if out != commit:
        raise GitReadError("commit does not resolve to itself")
    return out


def merge_base(git_dir: str, a: str, b: str) -> str:
    return git(git_dir, "merge-base", a, b).decode().strip()


def tree_entries(git_dir: str, commit: str) -> list[tuple[str, str, str]]:
    """[(path, mode, object_id)] for every blob in the commit tree."""
    out = git(git_dir, "ls-tree", "-r", "-z", "--full-tree", commit)
    rows = []
    for rec in out.split(b"\0"):
        if not rec:
            continue
        meta, path = rec.split(b"\t", 1)
        mode, _typ, oid = meta.decode().split(" ")
        rows.append((path.decode("utf-8", "surrogateescape"), mode, oid))
    return rows


def changed_paths(git_dir: str, base: str, head: str) -> list[str]:
    out = git(git_dir, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--name-only", "-z", base, head)
    return [p.decode("utf-8", "surrogateescape") for p in out.split(b"\0") if p]


def binary_patch(git_dir: str, base: str, head: str) -> bytes:
    return git(git_dir, "diff", "--no-ext-diff", "--no-textconv", "--no-renames", "--binary", "--full-index",
               base, head)


def tree_id(git_dir: str, commit: str) -> str:
    return git(git_dir, "rev-parse", f"{commit}^{{tree}}").decode().strip()
