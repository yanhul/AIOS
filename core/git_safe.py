"""F5: hardened Git invocation for the repair workflow.

Every Git call made by AIOS repair code goes through :func:`run_git`, which

* refuses to run if the repository's ``.git/config`` contains any key outside a
  small allowlist (fsmonitor, hooksPath, sshCommand, filters, aliases,
  includes, pagers, ... are all rejected: ``.git/config`` is not trusted);
* disables system and global configuration (``GIT_CONFIG_NOSYSTEM``,
  ``GIT_CONFIG_GLOBAL=<devnull>``, ``GIT_ATTR_NOSYSTEM``);
* forces ``core.fsmonitor=false`` and ``core.hooksPath=<devnull>`` on the
  command line, which outranks repository configuration;
* starts from the strict child allowlist environment.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Sequence

from .process_env import child_process_environment


class GitConfigUntrusted(RuntimeError):
    """Repository Git configuration contains keys AIOS does not trust."""


_EXACT_KEYS = frozenset({
    "core.repositoryformatversion", "core.filemode", "core.bare",
    "core.logallrefupdates", "core.ignorecase", "core.precomposeunicode",
    "core.symlinks", "core.autocrlf", "core.sparsecheckout",
    "core.sparsecheckoutcone", "core.protectntfs", "core.longpaths",
    "extensions.objectformat", "extensions.partialclone",
    "gc.auto", "user.name", "user.email",
})
_PATTERN_KEYS = (
    re.compile(r"^remote\.[^\n]+\.(url|fetch|pushurl|promisor|partialclonefilter|tagopt)$"),
    re.compile(r"^branch\.[^\n]+\.(remote|merge)$"),
    # actions/checkout persist-credentials: a header, not an executable.
    re.compile(r"^http\.[^\n]+\.extraheader$"),
)
_OBJECT_FORMATS = frozenset({"sha1", "sha256"})

HARDENING_ARGS = (
    "-c", "core.fsmonitor=false",
    "-c", f"core.hooksPath={os.devnull}",
    "-c", "protocol.ext.allow=never",
    "-c", "core.untrackedCache=false",
)


def git_environment() -> dict[str, str]:
    env = child_process_environment()
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
    })
    return env


def _find_git_dir(start: Path) -> Path | None:
    for candidate in (start, *start.parents):
        marker = candidate / ".git"
        if marker.is_symlink():
            raise GitConfigUntrusted(f"refusing symlinked .git: {marker}")
        if marker.is_dir():
            return marker
        if marker.exists():
            raise GitConfigUntrusted(f"refusing indirect .git file (worktree/submodule): {marker}")
    return None


def _key_allowed(key: str, value: str) -> bool:
    if key in _EXACT_KEYS:
        if key == "extensions.objectformat":
            return value.lower() in _OBJECT_FORMATS
        return True
    return any(p.match(key) for p in _PATTERN_KEYS)


def assert_repository_config_trusted(cwd: str | os.PathLike[str]) -> None:
    """Parse ``.git/config`` without loading it into a repository context."""
    git_dir = _find_git_dir(Path(cwd).resolve())
    if git_dir is None:
        return
    for extra in ("config.worktree", "commondir"):
        if (git_dir / extra).exists():
            raise GitConfigUntrusted(f"refusing repository with {extra}")
    config = git_dir / "config"
    if not config.exists():
        return
    if config.is_symlink() or not config.is_file():
        raise GitConfigUntrusted("refusing non-regular .git/config")
    # --file reads exactly that file (no includes); run outside any repository.
    with tempfile.TemporaryDirectory(prefix="aios-git-config-") as neutral:
        proc = subprocess.run(
            ("git", *HARDENING_ARGS, "config", "--file", str(config), "--null", "--list"),
            cwd=neutral, capture_output=True, check=False, env=git_environment(),
        )
    if proc.returncode:
        raise GitConfigUntrusted("unable to parse .git/config: "
                                 + proc.stderr.decode("utf-8", "replace").strip())
    for entry in proc.stdout.decode("utf-8", "replace").split("\0"):
        if not entry:
            continue
        key, _, value = entry.partition("\n")
        if not _key_allowed(key.lower(), value):
            raise GitConfigUntrusted(f"untrusted repository config key: {key}")


def run_git(
    args: Sequence[str],
    *,
    cwd: str | os.PathLike[str] | None = None,
    check: bool = False,
    text: bool = True,
    timeout: float | None = None,
    stdout=None,
) -> subprocess.CompletedProcess:
    if any(not isinstance(a, str) for a in args):
        raise TypeError("git arguments must be strings")
    workdir = Path.cwd() if cwd is None else Path(cwd)
    assert_repository_config_trusted(workdir)
    kwargs = {"stdout": stdout, "stderr": subprocess.PIPE} if stdout is not None else {"capture_output": True}
    return subprocess.run(
        ("git", *HARDENING_ARGS, *args), cwd=str(workdir), text=text, check=check,
        timeout=timeout, env=git_environment(), **kwargs,
    )


__all__ = ["GitConfigUntrusted", "HARDENING_ARGS", "assert_repository_config_trusted",
           "git_environment", "run_git"]
