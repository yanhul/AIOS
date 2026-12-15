"""F5: push the verified repair candidate through the hardened Git wrapper.

Replaces a raw ``git push https://x-access-token:$TOKEN@github.com/...`` in the
workflow: the token no longer appears in argv or a URL, repository-controlled
config (insteadOf, pushurl, hooks, credential helpers) cannot redirect or
observe it, and only https://github.com/<GITHUB_REPOSITORY>.git is reachable.
"""
from __future__ import annotations

import os
import sys

from core.git_safe import push_to_github, run_git


def main() -> int:
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GH_TOKEN", "")
    branch = run_git(("rev-parse", "--abbrev-ref", "HEAD"), check=True).stdout.strip()
    if not branch.startswith("aios/autorepair/"):
        print(f"BLOCKED: publisher did not create an authorized candidate branch: {branch}")
        return 1
    url = f"https://github.com/{repository}.git"
    proc = push_to_github(cwd=os.getcwd(), url=url, branch=branch, token=token)
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr.replace(token, "***") if token else proc.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
