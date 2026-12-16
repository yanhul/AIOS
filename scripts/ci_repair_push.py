"""F5: push the verified repair candidate through the hardened Git wrapper.

Replaces a raw ``git push https://x-access-token:$TOKEN@github.com/...`` in the
workflow: the token no longer appears in argv or a URL, repository-controlled
config (insteadOf, pushurl, hooks, credential helpers) cannot redirect or
observe it, and only https://github.com/<GITHUB_REPOSITORY>.git is reachable.

Token lifetime: the F1 boundary is established first (Linux: non-dumpable, so
same-UID processes cannot read this process's initial environment), then
GH_TOKEN is removed from os.environ before any child is spawned, handed to the
one-shot credential pipe, and dropped. Every line printed (stdout, stderr,
error messages) is masked. Exit codes: 0 ok, 1 push failed, 2 policy/
configuration refusal, 3 timeout/containment failure.
"""
from __future__ import annotations

import base64
import json
import os
import re
import sys
from pathlib import Path

from core.git_safe import (
    GitConfigTampered, GitConfigUntrusted, GitPolicyError, GitPushContainmentError, GitPushTimeout,
    VerifiedCommitResult, push_verified_commit, run_git,
)
from core.parent_hardening import ParentEnvironExposureError, ensure_parent_environ_confidential

_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def valid_repository(value: str) -> bool:
    """owner/repo with no dot-only or '..' segments."""
    return (isinstance(value, str) and bool(_REPOSITORY.match(value))
            and all(part not in (".", "..") and ".." not in part for part in value.split("/")))


def handoff_path() -> Path:
    """Same rule as ci_repair_publish.handoff_path: never a shared /tmp fallback."""
    explicit = os.environ.get("AIOS_REPAIR_COMMIT_FILE")
    if explicit:
        return Path(explicit)
    runner_temp = os.environ.get("RUNNER_TEMP")
    if not runner_temp:
        raise SystemExit("BLOCKED: set AIOS_REPAIR_COMMIT_FILE or RUNNER_TEMP for the verified commit handoff")
    return Path(runner_temp) / "aios-verified-commit.json"


def _masker(token: str):
    needles = [n for n in (
        token,
        base64.b64encode(f"x-access-token:{token}".encode()).decode() if token else "",
        base64.b64encode(token.encode()).decode() if token else "",
    ) if n]

    def mask(text: str) -> str:
        for needle in needles:
            text = text.replace(needle, "***")
        return text

    return mask


def main() -> int:
    try:
        ensure_parent_environ_confidential()
    except ParentEnvironExposureError as exc:
        print(f"BLOCKED: {exc}", file=sys.stderr)
        return 2
    token = os.environ.pop("GH_TOKEN", "")
    mask = _masker(token)
    try:
        repository = os.environ.get("GITHUB_REPOSITORY", "")
        if not valid_repository(repository):
            print("BLOCKED: GITHUB_REPOSITORY is not owner/repo", file=sys.stderr)
            return 2
        if not token:
            print("BLOCKED: GH_TOKEN is not set", file=sys.stderr)
            return 2
        branch = run_git(("rev-parse", "--abbrev-ref", "HEAD"), check=True).stdout.strip()
        if not branch.startswith("aios/autorepair/"):
            print(f"BLOCKED: publisher did not create an authorized candidate branch: {mask(branch)}")
            return 2
        # F5 v6: push only the exact commit ci_repair_publish.py verified, re-verified
        # here (ref, tree/parent, object graph) in this separate process.
        try:
            handoff = handoff_path()
        except SystemExit as exc:
            print(str(exc), file=sys.stderr)
            return 2
        try:
            data = json.loads(handoff.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            print("BLOCKED: verified commit handoff from the publisher is missing or unreadable",
                  file=sys.stderr)
            return 2
        verified = VerifiedCommitResult.from_handoff(os.getcwd(), data)
        if verified.target_ref != f"refs/heads/{branch}":
            print(f"BLOCKED: verified commit is bound to {mask(verified.target_ref)}, not the current branch",
                  file=sys.stderr)
            return 2
        expected_base = os.environ.get("AIOS_REPAIR_SHA")
        if expected_base and verified.base_oid != expected_base:
            print("BLOCKED: verified commit is not based on AIOS_REPAIR_SHA", file=sys.stderr)
            return 2
        proc = push_verified_commit(cwd=os.getcwd(), url=f"https://github.com/{repository}.git",
                                    verified=verified, token=token)
        sys.stdout.write(mask(proc.stdout))
        sys.stderr.write(mask(proc.stderr))
        return 0 if proc.returncode == 0 else 1
    except (GitPolicyError, GitConfigUntrusted, GitConfigTampered) as exc:
        print(f"BLOCKED: {type(exc).__name__}: {mask(str(exc))}", file=sys.stderr)
        return 2
    except (GitPushTimeout, GitPushContainmentError) as exc:
        print(f"FAILED: {type(exc).__name__}: {mask(str(exc))}", file=sys.stderr)
        return 3
    except Exception as exc:  # noqa: BLE001 - never print a traceback with locals/args
        print(f"FAILED: {type(exc).__name__}: {mask(str(exc))}", file=sys.stderr)
        return 3
    finally:
        token = ""  # drop the reference; the pipe copy was consumed by the helper


if __name__ == "__main__":
    raise SystemExit(main())
