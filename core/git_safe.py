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

import hashlib
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Sequence

from .process_env import child_process_environment


class GitConfigUntrusted(RuntimeError):
    """Repository Git configuration contains keys AIOS does not trust."""


class GitConfigTampered(GitConfigUntrusted):
    """Git metadata changed while AIOS was vetting or running Git."""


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

_EMPTY_TREE = {
    "sha1": "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
    "sha256": "6ef19b41225c5369f1c104d45d8d85efa9b057b53b14b4b9b939dd74decc5321",
}
_MIN_GIT = (2, 40)  # GIT_ATTR_SOURCE

# ---------------------------------------------------------------------------
# Per-subcommand argument grammar (exact forms; no free options).
# ---------------------------------------------------------------------------
_NETWORK_SUBCOMMANDS = frozenset({
    "push", "fetch", "pull", "clone", "ls-remote", "remote", "submodule",
    "fetch-pack", "send-pack", "request-pull",
})
_HEX_OID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_BRANCH = re.compile(r"^aios/autorepair/[A-Za-z0-9][A-Za-z0-9._-]{0,150}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _plain(value: str) -> bool:
    """Free text that can never be parsed as an option or carry control chars."""
    return bool(value) and not value.startswith("-") and not _CONTROL.search(value)


def _oid(value: str) -> bool:
    return bool(_HEX_OID.match(value))


def _tree_of(value: str) -> bool:
    return value.endswith("^{tree}") and _oid(value[: -len("^{tree}")])


def _relpath(value: str) -> bool:
    # Leading ":" is Git pathspec magic (":(exclude)", ":!", ":/", ":(glob)"...).
    return (bool(value) and not _CONTROL.search(value) and not value.startswith(("/", "\\", ":"))
            and ".." not in value.replace("\\", "/").split("/"))


def _blob_spec(value: str) -> bool:
    oid, sep, path = value.partition(":")
    return bool(sep) and _oid(oid) and _relpath(path)


def _branch(value: str) -> bool:
    return bool(_BRANCH.match(value)) and ".." not in value and not value.endswith(".lock")


# argv after the subcommand must equal one form exactly: same length, every
# literal identical (no abbreviation, reordering, --opt=value, extra options).
_FORMS: dict[str, tuple[tuple, ...]] = {
    "rev-parse": (("HEAD",), ("--verify", "HEAD"), ("--verify", _oid),
                  ("--abbrev-ref", "HEAD"), ("--is-inside-work-tree",), (_tree_of,)),
    "status": (("--porcelain",),),
    "diff": (("--name-only",), ("--cached", "--name-only")),
    "ls-files": (("--others", "--exclude-standard"),),
    "ls-tree": (("-r", "--name-only", _oid),),
    "show": ((_blob_spec,), ("-s", "--format=%B", _oid)),
    "archive": (("--format=tar", _oid),),
    "config": (("user.name", _plain), ("user.email", _plain)),
    "switch": (("-c", _branch),),
}


def _match_form(form: tuple, rest: Sequence[str]) -> bool:
    return len(form) == len(rest) and all(
        want(got) if callable(want) else want == got for want, got in zip(form, rest)
    )


def check_git_arguments(args: Sequence[str]) -> None:
    """Accept only the exact argument forms the repair workflow uses."""
    if not args or any(not isinstance(a, str) for a in args):
        raise GitPolicyError("git arguments must be non-empty strings")
    sub, rest = args[0], list(args[1:])
    if sub in _NETWORK_SUBCOMMANDS:
        raise GitPolicyError(f"network git subcommand {sub!r} is not allowed here; use push_to_github")
    if sub == "add":
        if len(rest) < 2 or rest[0] != "--" or not all(_relpath(p) for p in rest[1:]):
            raise GitPolicyError("git add requires '--' followed by repository-relative paths")
        return
    if sub == "commit":
        if not rest or len(rest) % 2 or any(
            rest[i] != "-m" or not _plain(rest[i + 1]) for i in range(0, len(rest), 2)
        ):
            raise GitPolicyError("git commit accepts only '-m MESSAGE' pairs")
        return
    forms = _FORMS.get(sub)
    if forms is None:
        raise GitPolicyError(f"git subcommand {sub!r} is not in the repair-workflow allowlist")
    if not any(_match_form(form, rest) for form in forms):
        raise GitPolicyError(f"git {sub} arguments do not match an allowed form: {rest!r}")


# ---------------------------------------------------------------------------
# Environment and forced configuration.
# ---------------------------------------------------------------------------
HARDENING_ARGS = (
    "-c", "core.fsmonitor=false",
    "-c", f"core.hooksPath={os.devnull}",
    "-c", "protocol.allow=never",
    "-c", "core.untrackedCache=false",
    "-c", "diff.external=",
    "-c", "core.pager=cat",
    "-c", f"core.attributesFile={os.devnull}",
    "-c", "commit.gpgSign=false",
    "-c", "tag.gpgSign=false",
    "-c", "submodule.recurse=false",
    "-c", "diff.ignoreSubmodules=all",
    "-c", "status.submoduleSummary=false",
    "-c", "credential.helper=",
)
_GITHUB_URL = re.compile(r"^https://github\.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git)$")


def git_environment(object_format: str = "sha1") -> dict[str, str]:
    env = child_process_environment()
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        # Worktree .gitattributes are repository-controlled and select filter
        # drivers (clean/smudge/process = program execution): read none.
        "GIT_ATTR_SOURCE": _EMPTY_TREE[object_format],
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        # Every pathspec is a literal path: no glob/magic expansion.
        "GIT_LITERAL_PATHSPECS": "1",
        "GIT_ASKPASS": "",
        "SSH_ASKPASS": "",
        "GCM_INTERACTIVE": "never",
    })
    return env


_VERSION_CACHE: list[tuple[int, int]] = []


def _require_git_version() -> None:
    if not _VERSION_CACHE:
        with tempfile.TemporaryDirectory(prefix="aios-git-version-") as neutral:
            proc = subprocess.run(("git", "version"), cwd=neutral, capture_output=True, text=True,
                                  check=False, env=child_process_environment())
        m = re.search(r"(\d+)\.(\d+)", proc.stdout or "")
        _VERSION_CACHE.append((int(m.group(1)), int(m.group(2))) if m and proc.returncode == 0 else (0, 0))
    if _VERSION_CACHE[0] < _MIN_GIT:
        raise GitPolicyError(
            f"git >= {_MIN_GIT[0]}.{_MIN_GIT[1]} required (GIT_ATTR_SOURCE); found {_VERSION_CACHE[0]}")


# ---------------------------------------------------------------------------
# Repository configuration vetting and integrity.
# ---------------------------------------------------------------------------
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


_INTEGRITY_PATHS = ("config", "config.worktree", "commondir", "info/attributes", "modules")


def _require_owned_not_shared(path: Path) -> None:
    """Trusted-workspace assumption: only this UID may write the Git metadata."""
    if os.name == "nt" or not path.exists():
        return
    st = path.lstat()
    if st.st_uid != os.geteuid():
        raise GitConfigUntrusted(f"{path} is not owned by the current user")
    if st.st_mode & 0o022:
        raise GitConfigUntrusted(f"{path} is group/world writable")


def _snapshot(git_dir: Path) -> tuple:
    items = []
    for rel in _INTEGRITY_PATHS:
        p = git_dir / rel
        try:
            st = p.lstat()
        except FileNotFoundError:
            items.append((rel, None))
            continue
        data = p.read_bytes() if p.is_file() and not p.is_symlink() else b""
        items.append((rel, (st.st_ino, st.st_size, st.st_mtime_ns, st.st_mode,
                            hashlib.sha256(data).hexdigest())))
    return tuple(items)


class _VettedRepository:
    __slots__ = ("git_dir", "object_format", "snapshot")

    def __init__(self, git_dir: Path | None, object_format: str, snapshot: tuple) -> None:
        self.git_dir, self.object_format, self.snapshot = git_dir, object_format, snapshot

    def verify_unchanged(self) -> None:
        if self.git_dir is not None and _snapshot(self.git_dir) != self.snapshot:
            raise GitConfigTampered(
                "repository Git metadata changed during a Git operation; the trusted "
                "immutable-workspace assumption was violated")


def _vet(cwd: Path) -> _VettedRepository:
    git_dir = _find_git_dir(cwd.resolve())
    if git_dir is None:
        return _VettedRepository(None, "sha1", ())
    for path in (git_dir, git_dir / "config", git_dir / "info"):
        _require_owned_not_shared(path)
    for extra in ("config.worktree", "commondir", "info/attributes", "modules"):
        if (git_dir / extra).exists():
            raise GitConfigUntrusted(f"refusing repository with {extra}")
    before = _snapshot(git_dir)
    object_format = "sha1"
    config = git_dir / "config"
    if config.exists():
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
            if key.lower() == "extensions.objectformat":
                object_format = value.lower()
    vetted = _VettedRepository(git_dir, object_format, before)
    vetted.verify_unchanged()  # changed while being parsed
    return vetted


def assert_repository_config_trusted(cwd: str | os.PathLike[str]) -> None:
    """Vet ``.git`` metadata (ownership, allowlisted config keys, no side files)."""
    _vet(Path(cwd))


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
    """Run one allowlisted local Git command.

    Race model: config is vetted before the run and its integrity re-checked
    after. A *concurrent same-UID writer* can still change ``.git`` between the
    two; the forced overrides above neutralise the known execution vectors
    (fsmonitor, hooks, filters via attributes, diff/textconv, gpg, submodules,
    credential helpers, transports), and the post-check reports tampering as
    GitConfigTampered. The guarantee therefore rests on the enforced trusted-
    workspace assumption: Git metadata owned by and writable only by this UID,
    and no untrusted process running concurrently as this UID.
    """
    check_git_arguments(args)
    _require_git_version()
    workdir = Path.cwd() if cwd is None else Path(cwd)
    vetted = _vet(workdir)
    try:
        result = _run(("git", *HARDENING_ARGS, *args), cwd=workdir,
                      env=git_environment(vetted.object_format),
                      check=check, text=text, timeout=timeout, stdout=stdout)
    finally:
        vetted.verify_unchanged()
    return result


# ---------------------------------------------------------------------------
# The only network operation.
# ---------------------------------------------------------------------------
CREDENTIAL_FD_ENV = "AIOS_GIT_CREDENTIAL_FD"
CREDENTIAL_PATH_ENV = "AIOS_GIT_CREDENTIAL_PATH"
CREDENTIAL_HOST_ENV = "AIOS_GIT_CREDENTIAL_HOST"
_HELPER = Path(__file__).resolve().with_name("git_credential_helper.py")


def credential_helper_args(python: str | None = None, helper: str | os.PathLike[str] | None = None
                           ) -> tuple[str, ...]:
    """``-c`` args wiring Git to the fixed helper.

    Git runs ``!``-helpers through ``sh -c``; both paths are POSIX-shell quoted
    (shlex.quote) so spaces, quotes, ``$``, backticks or ``;`` in an install
    path cannot inject shell syntax.
    """
    py = Path(sys.executable if python is None else python).as_posix()
    hp = Path(_HELPER if helper is None else helper).as_posix()
    for value in (py, hp):
        if _CONTROL.search(value):
            raise GitPolicyError("credential helper path contains control characters")
    return ("-c", f"credential.helper=!{shlex.quote(py)} -I {shlex.quote(hp)}",
            "-c", "credential.useHttpPath=true")


CREDENTIAL_ARGS = credential_helper_args()


def credential_environment(read_fd: int, repo_path: str, host: str = "github.com") -> dict[str, str]:
    """Non-secret pointers for the helper: fd number, bound host and repo path."""
    return {CREDENTIAL_FD_ENV: str(read_fd), CREDENTIAL_PATH_ENV: repo_path,
            CREDENTIAL_HOST_ENV: host}


class GitPushTimeout(RuntimeError):
    """The push exceeded its deadline; its whole process group was killed."""


class GitPushContainmentError(RuntimeError):
    """A push descendant outlived the process group while holding its pipes."""


def push_to_github(
    *, cwd: str | os.PathLike[str], url: str, branch: str, token: str,
    timeout: float = 300,
) -> subprocess.CompletedProcess:
    """Push ``HEAD`` to ``refs/heads/<branch>`` at an explicit GitHub https URL.

    Credential delivery: the token is written to a one-shot pipe whose read end
    is inherited by Git; Git's credential protocol asks the fixed helper
    ``core/git_credential_helper.py``, which reads the pipe only for a request
    for ``https://github.com/<exact repo path>`` and returns it over Git's
    private stdin/stdout. The token is never in argv, a URL, any process
    environment, or a file. POSIX only; Windows fails closed.
    """
    m = _GITHUB_URL.match(url) if isinstance(url, str) else None
    if not m:
        raise GitPolicyError("push URL must be https://github.com/<owner>/<repo>.git")
    return _push(cwd=cwd, url=url, host="github.com", repo_path=m.group(1), branch=branch,
                 token=token, timeout=timeout, transport_args=())


def _push(*, cwd, url: str, host: str, repo_path: str, branch: str, token: str,
          timeout: float, transport_args: Sequence[str]) -> subprocess.CompletedProcess:
    """Shared push path. ``transport_args`` exists only for the local-HTTPS
    integration test (e.g. ``http.sslCAInfo``); push_to_github passes none."""
    if os.name == "nt":
        raise GitPolicyError("push_to_github credential delivery is POSIX-only (Windows unsupported)")
    if not isinstance(branch, str) or not _branch(branch):
        raise GitPolicyError("invalid branch name (must be aios/autorepair/<name>)")
    if not isinstance(token, str) or not token or _CONTROL.search(token) or len(token) > 1024:
        raise GitPolicyError("invalid token")
    from .contained_process import run_contained

    _require_git_version()
    workdir = Path(cwd)
    vetted = _vet(workdir)
    env = git_environment(vetted.object_format)
    read_fd, write_fd = os.pipe()
    try:
        os.write(write_fd, token.encode("utf-8"))
    finally:
        os.close(write_fd)
    env.update(credential_environment(read_fd, repo_path, host))
    argv = ("git", *HARDENING_ARGS, *CREDENTIAL_ARGS,
            "-c", "protocol.https.allow=always",
            "-c", "http.followRedirects=false",
            *transport_args,
            "push", "--no-verify", "--porcelain", url, f"HEAD:refs/heads/{branch}")
    try:
        result = run_contained(argv, cwd=workdir, env=env, timeout=timeout, pass_fds=(read_fd,))
    finally:
        os.close(read_fd)
        vetted.verify_unchanged()
    if result.timed_out:
        raise GitPushTimeout(f"git push exceeded {timeout}s; process group killed")
    if result.escaped:
        raise GitPushContainmentError("git push left a descendant outside its process group")
    return subprocess.CompletedProcess(argv, result.returncode,
                                       result.stdout.decode("utf-8", "replace"),
                                       result.stderr.decode("utf-8", "replace"))


__all__ = ["CREDENTIAL_ARGS", "CREDENTIAL_FD_ENV", "GitConfigTampered", "GitConfigUntrusted",
           "GitPolicyError", "GitPushContainmentError", "GitPushTimeout", "HARDENING_ARGS",
           "assert_repository_config_trusted", "check_git_arguments", "credential_environment",
           "credential_helper_args", "git_environment", "push_to_github", "run_git"]
