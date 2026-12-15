"""F5: hardened Git invocation for the repair workflow.

Every Git call made by AIOS repair code goes through :func:`run_git` (local
operations) or :func:`push_to_github` (the only network operation). Policy:

* ``.git/config`` is not trusted: any key outside a small allowlist fails
  closed (fsmonitor, hooksPath, sshCommand, filters, aliases, includes,
  ``url.*.insteadOf``/``pushInsteadOf``, ``remote.*.pushurl``/``uploadpack``/
  ``receivepack``/``proxy``, ``http.*``, credential helpers, promisor/partial-
  clone lazy fetch ... are all rejected);
* system and global configuration are disabled;
* ``core.fsmonitor=false``, ``core.hooksPath=<devnull>`` and
  ``protocol.allow=never`` are forced on the command line (outranks repo
  config), so local commands cannot reach any transport;
* subcommands are allowlisted; network subcommands and options that run
  programs, write files or redirect the repository are refused in ``run_git``;
* ``push_to_github`` takes an explicit ``https://github.com/<owner>/<repo>.git``
  URL (never a remote name, so repo-controlled ``remote.*.url`` cannot redirect
  it), allows only the https transport, disables redirects, and passes the
  token as a URL-scoped header through ``GIT_CONFIG_*`` environment entries,
  never in argv or the URL.
"""
from __future__ import annotations

import base64
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Sequence

from .process_env import child_process_environment


class GitConfigUntrusted(RuntimeError):
    """Repository Git configuration contains keys AIOS does not trust."""


class GitPolicyError(ValueError):
    """A Git invocation outside the AIOS repair-workflow policy."""


_EXACT_KEYS = frozenset({
    "core.repositoryformatversion", "core.filemode", "core.bare",
    "core.logallrefupdates", "core.ignorecase", "core.precomposeunicode",
    "core.symlinks", "core.autocrlf", "core.sparsecheckout",
    "core.sparsecheckoutcone", "core.protectntfs", "core.longpaths",
    "extensions.objectformat", "gc.auto", "user.name", "user.email",
})
# remote.<n>.url/fetch only name local tracking refs: no AIOS network call
# accepts a remote name, so their values cannot route traffic.
_PATTERN_KEYS = (
    re.compile(r"^remote\.[^\n]+\.(url|fetch|tagopt)$"),
    re.compile(r"^branch\.[^\n]+\.(remote|merge)$"),
)
_OBJECT_FORMATS = frozenset({"sha1", "sha256"})

# Local, side-effect-bounded subcommands used by the repair workflow.
_LOCAL_SUBCOMMANDS = frozenset({
    "rev-parse", "status", "diff", "ls-files", "ls-tree", "show", "archive",
    "switch", "add", "commit", "log", "cat-file", "config",
})
_NETWORK_SUBCOMMANDS = frozenset({
    "push", "fetch", "pull", "clone", "ls-remote", "remote", "submodule",
    "fetch-pack", "send-pack", "request-pull",
})
# Options that execute programs, write arbitrary files, reach remotes, or
# redirect which repository/config is used.
_FORBIDDEN_OPTION_PREFIXES = (
    "--upload-pack", "--receive-pack", "--exec", "--remote", "--output",
    "--config-env", "--git-dir", "--work-tree", "--namespace", "--ext-diff",
    "--textconv", "--open-files-in-pager", "--template", "--separate-git-dir",
)
_CONFIG_WRITABLE = frozenset({"user.name", "user.email"})

HARDENING_ARGS = (
    "-c", "core.fsmonitor=false",
    "-c", f"core.hooksPath={os.devnull}",
    "-c", "protocol.allow=never",
    "-c", "core.untrackedCache=false",
    "-c", "diff.external=",
    "-c", "core.pager=cat",
)
_GITHUB_URL = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git$")
_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")


def git_environment() -> dict[str, str]:
    env = child_process_environment()
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_ASKPASS": "",
        "SSH_ASKPASS": "",
        "GCM_INTERACTIVE": "never",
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


def check_git_arguments(args: Sequence[str]) -> None:
    """Enforce the subcommand/option policy for local Git calls."""
    if not args or any(not isinstance(a, str) for a in args):
        raise GitPolicyError("git arguments must be non-empty strings")
    sub = args[0]
    if sub in _NETWORK_SUBCOMMANDS:
        raise GitPolicyError(f"network git subcommand {sub!r} is not allowed here; use push_to_github")
    if sub not in _LOCAL_SUBCOMMANDS:
        raise GitPolicyError(f"git subcommand {sub!r} is not in the repair-workflow allowlist")
    rest = list(args[1:])
    options = rest[: rest.index("--")] if "--" in rest else rest
    for arg in options:
        if "\0" in arg or "\n" in arg:
            raise GitPolicyError("git argument contains control characters")
        low = arg.lower()
        if any(low == p or low.startswith(p + "=") for p in _FORBIDDEN_OPTION_PREFIXES):
            raise GitPolicyError(f"forbidden git option: {arg}")
        # git archive writes an arbitrary output path with its short -o form;
        # reject both "-o path" and the attached "-opath" spelling.
        if sub == "archive" and (low == "-o" or (low.startswith("-o") and not low.startswith("--"))):
            raise GitPolicyError(f"forbidden git archive output option: {arg}")
    if sub == "config":
        if len(rest) != 2 or rest[0].lower() not in _CONFIG_WRITABLE:
            raise GitPolicyError("git config may only set user.name or user.email")


def _run(argv: Sequence[str], *, cwd: Path, env: dict[str, str], check: bool, text: bool,
         timeout: float | None, stdout) -> subprocess.CompletedProcess:
    kwargs = {"stdout": stdout, "stderr": subprocess.PIPE} if stdout is not None else {"capture_output": True}
    return subprocess.run(tuple(argv), cwd=str(cwd), text=text, check=check, timeout=timeout,
                          env=env, **kwargs)


def run_git(
    args: Sequence[str],
    *,
    cwd: str | os.PathLike[str] | None = None,
    check: bool = False,
    text: bool = True,
    timeout: float | None = None,
    stdout=None,
) -> subprocess.CompletedProcess:
    check_git_arguments(args)
    workdir = Path.cwd() if cwd is None else Path(cwd)
    assert_repository_config_trusted(workdir)
    return _run(("git", *HARDENING_ARGS, *args), cwd=workdir, env=git_environment(),
                check=check, text=text, timeout=timeout, stdout=stdout)


def push_to_github(
    *, cwd: str | os.PathLike[str], url: str, branch: str, token: str,
    timeout: float = 300,
) -> subprocess.CompletedProcess:
    """Push ``HEAD`` to ``refs/heads/<branch>`` at an explicit GitHub https URL."""
    if not isinstance(url, str) or not _GITHUB_URL.match(url):
        raise GitPolicyError("push URL must be https://github.com/<owner>/<repo>.git")
    if not isinstance(branch, str) or not _BRANCH.match(branch) or ".." in branch:
        raise GitPolicyError("invalid branch name")
    if not isinstance(token, str) or not token or any(c in token for c in "\r\n\0"):
        raise GitPolicyError("invalid token")
    workdir = Path(cwd)
    assert_repository_config_trusted(workdir)
    env = git_environment()
    header = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    # Credential travels only in this git process's environment, scoped to the
    # exact URL; never argv (world-readable /proc/<pid>/cmdline) or the URL.
    env.update({
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.{url}.extraheader",
        "GIT_CONFIG_VALUE_0": f"AUTHORIZATION: basic {header}",
    })
    argv = ("git", *HARDENING_ARGS,
            "-c", "protocol.https.allow=always",
            "-c", "http.followRedirects=false",
            "-c", "credential.helper=",
            "push", "--no-verify", "--porcelain", url, f"HEAD:refs/heads/{branch}")
    return _run(argv, cwd=workdir, env=env, check=False, text=True, timeout=timeout, stdout=None)


__all__ = ["GitConfigUntrusted", "GitPolicyError", "HARDENING_ARGS",
           "assert_repository_config_trusted", "check_git_arguments", "git_environment",
           "push_to_github", "run_git"]
