"""F5 v6: hardened Git invocation for the repair workflow.

Every Git call made by AIOS repair code goes through :func:`run_git` (read/setup
operations), :func:`stage_approved` + :func:`commit_verified_tree` (proposal-
derived staging & tree-bound commit), or :func:`push_verified_commit` /
:func:`push_to_github` (network push).

Race model & trusted-workspace assumption:
  * Repository ``.git/config`` is vetted before every operation and its metadata
    snapshot is re-verified before ref updates and afterward. If post-update
    verification detects tampering after ``update-ref --no-deref`` has already
    moved the ref, :class:`GitPostUpdateTampered` is raised explicitly naming the
    changed commit and ref.
  * A *concurrent same-UID writer* can still mutate ``.git`` between checks;
    forced CLI overrides neutralise known execution vectors (fsmonitor, hooks,
    filters via ``GIT_ATTR_SOURCE``, diff/textconv, gpg, submodules, credential
    helpers, transports). The guarantee therefore rests on the enforced
    trusted-workspace assumption: Git metadata owned by and writable only by
    this UID, and no untrusted process running concurrently as this UID.
  * Worktree ``git add`` and unbound ``git commit`` are refused: staging
    requires explicit ``base_oid`` and ``target_ref``, verifies the entire base
    commit/tree/blob object graph recursively, rejects case-fold and Unicode
    NFC/NFD collisions, rejects undeclared overwrites of existing base paths,
    writes blobs via ``git hash-object -w --stdin --no-filters`` with readback
    verification, builds the complete tree in an isolated ``GIT_INDEX_FILE``,
    binds ``commit_verified_tree`` with an unforgeable single-use capability,
    updates the ref via ``update-ref --no-deref`` CAS, and enables cross-process
    ``VerifiedCommitResult.verify()`` / ``push_verified_commit()`` via
    independent object-graph and ref verification.
"""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import threading
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Mapping, Sequence

from .process_env import child_process_environment


class GitConfigUntrusted(RuntimeError):
    """Repository Git configuration or object graph contains untrusted state."""


class GitConfigTampered(GitConfigUntrusted):
    """Git metadata changed while AIOS was vetting or running Git."""


class GitPostUpdateTampered(GitConfigTampered):
    """Git metadata changed AFTER update-ref already moved the target ref."""


class GitPolicyError(ValueError):
    """A Git invocation outside the AIOS repair-workflow policy."""


class GitStagingMismatch(GitConfigTampered):
    """Staging, tree, object, ref, or binding verification failed."""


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
_MIN_GIT = (2, 41)  # GIT_ATTR_SOURCE fix & reliable behavior

_MAX_REPAIR_CYCLES = 3

# Private single-use capability registry (never reconstructible from public fields).
_BINDING_LOCK = threading.Lock()
_ACTIVE_BINDINGS: dict[str, bytes] = {}
_CONSUMED_NONCES: set[str] = set()

# ---------------------------------------------------------------------------
# Per-subcommand argument grammar (exact forms; no free options).
# ---------------------------------------------------------------------------
_NETWORK_SUBCOMMANDS = frozenset({
    "push", "fetch", "pull", "clone", "ls-remote", "remote", "submodule",
    "fetch-pack", "send-pack", "request-pull",
})
_HEX_OID = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
_BRANCH = re.compile(r"^aios/autorepair/[A-Za-z0-9][A-Za-z0-9._-]{0,150}$")
_SAFE_HEAD_REF = re.compile(r"^refs/heads/[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_MSG_CONTROL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")

_DRIVE_PREFIX = re.compile(r"^[A-Za-z]:")
_WIN_RESERVED = re.compile(
    r"^(con|prn|aux|nul|com[0-9\u00b9\u00b2\u00b3]|lpt[0-9\u00b9\u00b2\u00b3])(\..*)?$",
    re.IGNORECASE,
)
_SHORT_NAME = re.compile(r"~[0-9]")
_APPROVED_MODES = frozenset({b"100644", b"100755"})
_REPAIR_CYCLE_LINE = re.compile(r"^AIOS-REPAIR-CYCLE:\s*(\d+)\s*$")


def _plain(value: str) -> bool:
    """Free text that can never be parsed as an option or carry control chars."""
    return bool(value) and not value.startswith("-") and not _CONTROL.search(value)


def _validate_commit_message(message: str) -> None:
    """Validate commit message and structured AIOS-REPAIR-CYCLE trailer."""
    if not isinstance(message, str) or not message.strip() or message.startswith("-"):
        raise GitPolicyError("commit message must be a non-empty string not starting with '-'")
    if _MSG_CONTROL.search(message):
        raise GitPolicyError("commit message contains disallowed control characters")
    cycle_lines = []
    for line in message.splitlines():
        if line.startswith("AIOS-REPAIR-CYCLE:"):
            m = _REPAIR_CYCLE_LINE.match(line)
            if not m:
                raise GitPolicyError(f"malformed AIOS-REPAIR-CYCLE trailer: {line!r}")
            cycle = int(m.group(1))
            if cycle < 1 or cycle > _MAX_REPAIR_CYCLES:
                raise GitPolicyError(
                    f"AIOS-REPAIR-CYCLE {cycle} exceeds allowed range 1..{_MAX_REPAIR_CYCLES}"
                )
            cycle_lines.append(cycle)
    if len(cycle_lines) > 1:
        raise GitPolicyError("duplicate AIOS-REPAIR-CYCLE trailers are not allowed")


def _oid(value: str) -> bool:
    return isinstance(value, str) and bool(_HEX_OID.match(value))


def _tree_of(value: str) -> bool:
    return value.endswith("^{tree}") and _oid(value[: -len("^{tree}")])


def _relpath(value: str) -> bool:
    return (bool(value) and not _CONTROL.search(value) and not value.startswith(("/", "\\", ":"))
            and ".." not in value.replace("\\", "/").split("/"))


def _stage_path(value: str) -> bool:
    """Syntax for one approved repository-relative file path."""
    if not isinstance(value, str) or not _relpath(value) or "\\" in value or ":" in value or _DRIVE_PREFIX.match(value):
        return False
    for part in value.split("/"):
        if part in ("", ".", "..") or part.lower() == ".git" or part[-1] in ". ":
            return False
        if _WIN_RESERVED.match(part) or _SHORT_NAME.search(part):
            return False
    return True


def _canonical_path_keys(rel: str) -> tuple[str, str]:
    """Return (NFC-casefold, NFD-casefold) keys for collision detection."""
    return (
        unicodedata.normalize("NFC", rel).casefold(),
        unicodedata.normalize("NFD", rel).casefold(),
    )


def _blob_spec(value: str) -> bool:
    oid, sep, path = value.partition(":")
    return bool(sep) and _oid(oid) and _relpath(path)


def _branch(value: str) -> bool:
    return bool(_BRANCH.match(value)) and ".." not in value and not value.endswith(".lock")


def _valid_target_ref(value: str) -> bool:
    return (isinstance(value, str)
            and bool(_SAFE_HEAD_REF.match(value))
            and ".." not in value
            and "//" not in value
            and not value.endswith(("/", ".lock"))
            and not _CONTROL.search(value))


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
        raise GitPolicyError(f"network git subcommand {sub!r} is not allowed here; use push_verified_commit")
    if sub == "add":
        raise GitPolicyError("direct worktree 'git add' is prohibited in F5 v6; use stage_approved()")
    if sub == "commit":
        raise GitPolicyError("unbound 'git commit' is prohibited in F5 v6; use commit_verified_tree()")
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
    if object_format not in _OBJECT_FORMATS:
        raise GitPolicyError(f"unsupported object format: {object_format!r}")
    env = child_process_environment()
    env.update({
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_ATTR_SOURCE": _EMPTY_TREE[object_format],
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_LITERAL_PATHSPECS": "1",
        "GIT_ASKPASS": "",
        "SSH_ASKPASS": "",
        "GCM_INTERACTIVE": "never",
    })
    return env


_VERSION_CACHE: list[tuple[int, int]] = []


def _require_git_version(timeout: float | None = 15.0) -> None:
    if not _VERSION_CACHE:
        with tempfile.TemporaryDirectory(prefix="aios-git-version-") as neutral:
            proc = subprocess.run(("git", "version"), cwd=neutral, capture_output=True, text=True,
                                  check=False, timeout=timeout, env=child_process_environment())
            m = re.search(r"(\d+)\.(\d+)", proc.stdout or "")
            ver = (int(m.group(1)), int(m.group(2))) if m and proc.returncode == 0 else (0, 0)
            if ver < _MIN_GIT:
                _VERSION_CACHE.append(ver)
            else:
                init_p = subprocess.run(("git", "init", "-q"), cwd=neutral, capture_output=True,
                                        text=True, check=False, timeout=timeout, env=child_process_environment())
                (Path(neutral) / ".gitattributes").write_text("* filter=evil\n", encoding="utf-8")
                chk = subprocess.run(
                    ("git", *HARDENING_ARGS, "check-attr", "filter", "--", "probe.txt"),
                    cwd=neutral, capture_output=True, text=True, check=False,
                    timeout=timeout, env=git_environment("sha1"),
                )
                if init_p.returncode != 0 or chk.returncode != 0 or "filter: unspecified" not in chk.stdout:
                    raise GitPolicyError(f"git GIT_ATTR_SOURCE feature check failed: {chk.stdout!r} {chk.stderr!r}")
                _VERSION_CACHE.append(ver)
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


def _vet(cwd: Path, *, timeout: float | None = None) -> _VettedRepository:
    git_dir = _find_git_dir(cwd.resolve())
    if git_dir is None:
        return _VettedRepository(None, "sha1", ())
    for path in (git_dir, git_dir / "config", git_dir / "info"):
        _require_owned_not_shared(path)
    if (git_dir / "info").is_symlink():
        raise GitConfigUntrusted("refusing repository with symlinked .git/info")
    for extra in ("config.worktree", "commondir", "info/attributes", "modules"):
        if (git_dir / extra).exists():
            raise GitConfigUntrusted(f"refusing repository with {extra}")
    before = _snapshot(git_dir)
    object_format = "sha1"
    config = git_dir / "config"
    if config.exists():
        if config.is_symlink() or not config.is_file():
            raise GitConfigUntrusted("refusing non-regular .git/config")
        with tempfile.TemporaryDirectory(prefix="aios-git-config-") as neutral:
            proc = subprocess.run(
                ("git", *HARDENING_ARGS, "config", "--file", str(config), "--null", "--list"),
                cwd=neutral, capture_output=True, check=False, timeout=timeout, env=git_environment(),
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
                if object_format not in _OBJECT_FORMATS:
                    raise GitConfigUntrusted(f"unsupported object format: {object_format!r}")
    vetted = _VettedRepository(git_dir, object_format, before)
    vetted.verify_unchanged()
    return vetted


def assert_repository_config_trusted(cwd: str | os.PathLike[str]) -> None:
    """Vet ``.git`` metadata (ownership, allowlisted config keys, no side files)."""
    _vet(Path(cwd))


# ---------------------------------------------------------------------------
# F5 v6: Proposal contract, recursive object-graph verification, CAS & push.
# ---------------------------------------------------------------------------
_TREE_RECORD = re.compile(rb"([0-7]{6}) (blob|tree|commit) ([0-9a-f]{40}|[0-9a-f]{64})\t([^\0]+)", re.DOTALL)


@dataclass(frozen=True)
class ProposalEntry:
    """Explicit proposal operation with explicit mode source."""
    action: Literal["create", "replace", "delete"]
    mode: str | bytes | None = None
    content: bytes | None = None
    mode_source: str = "proposal"


def _hash_object_bytes(obj_type: str, raw: bytes, object_format: str) -> str:
    if object_format not in _OBJECT_FORMATS:
        raise GitPolicyError(f"unsupported object format: {object_format!r}")
    header = f"{obj_type} {len(raw)}\0".encode("ascii")
    h = hashlib.sha256() if object_format == "sha256" else hashlib.sha1()
    h.update(header)
    h.update(raw)
    return h.hexdigest()


def _commit_seal(target_ref: str, base_oid: str, tree_oid: str, commit_oid: str,
                 object_format: str, proposal_digest: str) -> str:
    payload = "\0".join((target_ref, base_oid, tree_oid, commit_oid, object_format, proposal_digest))
    return hashlib.sha256(payload.encode("utf-8", "surrogateescape")).hexdigest()


@dataclass(frozen=True)
class VerifiedStagingBinding:
    """Immutable, single-use capability binding a verified tree to target_ref and base_oid."""
    git_dir: Path
    target_ref: str
    base_oid: str
    tree_oid: str
    object_format: str
    nonce: str
    seal: str
    proposal_digest: str = ""
    _token: bytes = field(default=b"", repr=False, compare=False)

    def _consume_once(self) -> None:
        with _BINDING_LOCK:
            expected_token = _ACTIVE_BINDINGS.get(self.nonce)
            if not expected_token or not self._token or self._token != expected_token:
                if self.nonce in _CONSUMED_NONCES:
                    raise GitStagingMismatch("staging binding has already been consumed")
                raise GitStagingMismatch("staging binding capability token invalid or missing")
            _ACTIVE_BINDINGS.pop(self.nonce, None)
            _CONSUMED_NONCES.add(self.nonce)


@dataclass(frozen=True)
class VerifiedCommitResult:
    """Immutable result of commit_verified_tree(), independently verifiable across processes."""
    git_dir: Path
    target_ref: str
    base_oid: str
    tree_oid: str
    commit_oid: str
    object_format: str
    seal: str
    proposal_digest: str = ""

    _HANDOFF_FIELDS = ("target_ref", "base_oid", "tree_oid", "commit_oid", "object_format",
                       "seal", "proposal_digest")

    def to_handoff(self) -> dict[str, str]:
        """Public fields for the separate push process. Not a credential: the
        receiver must still call :meth:`verify`, which re-checks the ref, the
        commit's tree/parent and the whole object graph in its own repository."""
        return {"schema": "aios-verified-commit/1",
                **{name: getattr(self, name) for name in self._HANDOFF_FIELDS}}

    @classmethod
    def from_handoff(cls, cwd: str | os.PathLike[str], data: Mapping[str, object],
                     *, timeout: float | None = 30.0) -> "VerifiedCommitResult":
        """Rebuild and verify a commit result in another process (``ci_repair_push.py``)."""
        if not isinstance(data, Mapping) or data.get("schema") != "aios-verified-commit/1":
            raise GitPolicyError("verified commit handoff has an unknown schema")
        values = {name: data.get(name) for name in cls._HANDOFF_FIELDS}
        if set(data) - {"schema", *cls._HANDOFF_FIELDS}:
            raise GitPolicyError("verified commit handoff has unexpected fields")
        if any(not isinstance(v, str) for v in values.values()):
            raise GitPolicyError("verified commit handoff fields must be strings")
        _require_git_version(timeout=timeout)
        vetted = _vet(Path(cwd), timeout=timeout)
        try:
            if vetted.git_dir is None:
                raise GitPolicyError("verified commit handoff requires a vetted repository")
            git_dir = vetted.git_dir.resolve()
        finally:
            vetted.verify_unchanged()
        result = cls(git_dir=git_dir, **values)  # type: ignore[arg-type]
        result.verify(timeout=timeout)
        return result

    def verify(self, *, timeout: float | None = 30.0) -> None:
        if not isinstance(self.git_dir, Path) or not self.git_dir.is_dir():
            raise GitStagingMismatch("verified commit git_dir is missing")
        if not _valid_target_ref(self.target_ref):
            raise GitPolicyError(f"invalid target_ref: {self.target_ref!r}")
        if not _oid(self.base_oid) or not _oid(self.tree_oid) or not _oid(self.commit_oid):
            raise GitStagingMismatch("verified commit contains invalid OIDs")
        if self.object_format not in _OBJECT_FORMATS:
            raise GitPolicyError(f"unsupported object format: {self.object_format!r}")

        expected_seal = _commit_seal(
            self.target_ref, self.base_oid, self.tree_oid, self.commit_oid,
            self.object_format, self.proposal_digest,
        )
        if self.seal != expected_seal:
            raise GitStagingMismatch("verified commit digest seal mismatch")

        root = self.git_dir.parent.resolve()
        _require_git_version(timeout=timeout)
        vetted = _vet(root, timeout=timeout)
        if vetted.git_dir is None or vetted.git_dir.resolve() != self.git_dir.resolve():
            raise GitStagingMismatch("verified commit repository mismatch")
        if vetted.object_format != self.object_format:
            raise GitStagingMismatch("verified commit object_format mismatch")

        env = git_environment(self.object_format)
        try:
            _assert_not_symref(root, env, self.target_ref, timeout)
            cur_oid = _resolve_ref_oid(root, env, self.target_ref, timeout)
            if cur_oid != self.commit_oid:
                raise GitStagingMismatch(
                    f"target_ref {self.target_ref!r} points to {cur_oid!r}, expected {self.commit_oid!r}"
                )
            commit_tree_oid, parents = _verify_commit_object(
                root, env, self.commit_oid, self.object_format, timeout
            )
            if commit_tree_oid != self.tree_oid or parents != (self.base_oid,):
                raise GitStagingMismatch(
                    f"commit {self.commit_oid} tree/parent mismatch: got tree={commit_tree_oid} parents={parents}"
                )
            _verify_tree_recursive(root, env, self.base_oid, self.object_format, timeout)
            _verify_tree_recursive(root, env, self.commit_oid, self.object_format, timeout)
        finally:
            vetted.verify_unchanged()


def _parse_tree_entries(raw: bytes) -> dict[bytes, tuple[bytes, bytes, bytes]]:
    if raw and not raw.endswith(b"\0"):
        raise GitStagingMismatch("malformed tree listing: missing NUL terminator")
    entries: dict[bytes, tuple[bytes, bytes, bytes]] = {}
    for record in raw.split(b"\0")[:-1]:
        match = _TREE_RECORD.fullmatch(record)
        if match is None:
            raise GitStagingMismatch(f"malformed tree listing record: {record[:80]!r}")
        mode, obj_type, oid, path = match.groups()
        if path in entries:
            raise GitStagingMismatch(f"duplicate tree listing record: {path[:80]!r}")
        entries[path] = (mode, obj_type, oid)
    return entries


def _parse_raw_tree_object(raw: bytes, object_format: str) -> list[tuple[bytes, bytes, str]]:
    """Parse raw binary tree object into [(mode_6byte, name_bytes, hex_oid)]."""
    oid_len = 32 if object_format == "sha256" else 20
    idx = 0
    total = len(raw)
    out: list[tuple[bytes, bytes, str]] = []
    while idx < total:
        sp = raw.find(b" ", idx)
        if sp <= idx:
            raise GitConfigUntrusted("corrupt tree object: missing mode separator")
        mode_raw = raw[idx:sp]
        nul = raw.find(b"\0", sp + 1)
        if nul <= sp + 1:
            raise GitConfigUntrusted("corrupt tree object: missing path NUL")
        name = raw[sp + 1:nul]
        oid_end = nul + 1 + oid_len
        if oid_end > total:
            raise GitConfigUntrusted("corrupt tree object: truncated OID")
        oid_hex = raw[nul + 1:oid_end].hex()
        mode_6 = mode_raw.rjust(6, b"0")
        out.append((mode_6, name, oid_hex))
        idx = oid_end
    return out


def _verify_commit_object(
    root: Path, env: dict[str, str], commit_oid: str, object_format: str, timeout: float | None,
) -> tuple[str, tuple[str, ...]]:
    """Verify commit object hash and return (tree_oid, parent_oids)."""
    t = _run(("git", *HARDENING_ARGS, "cat-file", "-t", commit_oid),
             cwd=root, env=env, check=False, text=True, timeout=timeout, stdout=None)
    if t.returncode != 0 or t.stdout.strip() != "commit":
        raise GitConfigUntrusted(f"missing or invalid commit object {commit_oid!r}")
    cat = subprocess.run(
        ("git", *HARDENING_ARGS, "cat-file", "commit", commit_oid),
        cwd=str(root), env=env, capture_output=True, check=False, timeout=timeout,
    )
    if cat.returncode != 0:
        raise GitConfigUntrusted(f"unable to read commit object {commit_oid!r}")
    if _hash_object_bytes("commit", cat.stdout, object_format) != commit_oid:
        raise GitConfigUntrusted(f"commit object hash mismatch for {commit_oid!r}")
    header, _, _body = cat.stdout.partition(b"\n\n")
    tree_oid = ""
    parents: list[str] = []
    for line in header.decode("utf-8", "replace").splitlines():
        if line.startswith("tree "):
            tree_oid = line[5:].strip()
        elif line.startswith("parent "):
            parents.append(line[7:].strip())
    if not _oid(tree_oid):
        raise GitConfigUntrusted(f"commit {commit_oid!r} has invalid tree {tree_oid!r}")
    return tree_oid, tuple(parents)


def _verify_blob_object(
    root: Path, env: dict[str, str], blob_oid: str, object_format: str, timeout: float | None,
) -> None:
    cat = subprocess.run(
        ("git", *HARDENING_ARGS, "cat-file", "blob", blob_oid),
        cwd=str(root), env=env, capture_output=True, check=False, timeout=timeout,
    )
    if cat.returncode != 0:
        raise GitConfigUntrusted(f"missing or unreadable blob object {blob_oid!r}")
    if _hash_object_bytes("blob", cat.stdout, object_format) != blob_oid:
        raise GitConfigUntrusted(f"blob object hash mismatch (poisoned object) for {blob_oid!r}")


def _verify_tree_recursive(
    root: Path, env: dict[str, str], commit_oid: str, object_format: str, timeout: float | None,
) -> tuple[str, dict[bytes, tuple[bytes, bytes, bytes]]]:
    """Recursively verify every tree and blob object reachable from commit_oid."""
    root_tree_oid, _parents = _verify_commit_object(root, env, commit_oid, object_format, timeout)
    # Git dedups identical directories into one subtree OID, so a tree may be
    # reached under several prefixes (a DAG). Only an OID already on the active
    # recursion stack is a cycle; verified tree bytes are cached and re-expanded
    # under every prefix.
    active_trees: set[str] = set()
    verified_trees: dict[str, bytes] = {}
    verified_blobs: set[str] = set()
    flat_entries: dict[bytes, tuple[bytes, bytes, bytes]] = {}

    def read_verified_tree(tree_oid: str) -> bytes:
        cached = verified_trees.get(tree_oid)
        if cached is not None:
            return cached
        t = _run(("git", *HARDENING_ARGS, "cat-file", "-t", tree_oid),
                 cwd=root, env=env, check=False, text=True, timeout=timeout, stdout=None)
        if t.returncode != 0 or t.stdout.strip() != "tree":
            raise GitConfigUntrusted(f"missing or invalid tree object {tree_oid!r}")
        cat = subprocess.run(
            ("git", *HARDENING_ARGS, "cat-file", "tree", tree_oid),
            cwd=str(root), env=env, capture_output=True, check=False, timeout=timeout,
        )
        if cat.returncode != 0:
            raise GitConfigUntrusted(f"unable to read tree object {tree_oid!r}")
        if _hash_object_bytes("tree", cat.stdout, object_format) != tree_oid:
            raise GitConfigUntrusted(f"corrupt or poisoned tree object {tree_oid!r}")
        verified_trees[tree_oid] = cat.stdout
        return cat.stdout

    def walk(tree_oid: str, prefix: bytes) -> None:
        if tree_oid in active_trees:
            raise GitConfigUntrusted(f"cycle detected in tree object {tree_oid!r}")
        raw = read_verified_tree(tree_oid)
        active_trees.add(tree_oid)
        try:
            expand(raw, prefix)
        finally:
            active_trees.discard(tree_oid)

    def expand(raw: bytes, prefix: bytes) -> None:
        for mode_6, name, oid_hex in _parse_raw_tree_object(raw, object_format):
            rel = prefix + name
            if mode_6 == b"040000":
                walk(oid_hex, rel + b"/")
            elif mode_6 == b"160000":
                flat_entries[rel] = (b"160000", b"commit", oid_hex.encode("ascii"))
            elif mode_6 in (b"100644", b"100755", b"120000"):
                if oid_hex not in verified_blobs:
                    _verify_blob_object(root, env, oid_hex, object_format, timeout)
                    verified_blobs.add(oid_hex)
                flat_entries[rel] = (mode_6, b"blob", oid_hex.encode("ascii"))
            else:
                raise GitConfigUntrusted(f"unsupported tree entry mode {mode_6!r} at {rel!r}")

    walk(root_tree_oid, b"")
    return root_tree_oid, flat_entries


def _resolve_head_ref(root: Path, env: dict[str, str], timeout: float | None) -> str:
    proc = _run(("git", *HARDENING_ARGS, "symbolic-ref", "-q", "HEAD"),
                cwd=root, env=env, check=False, text=True, timeout=timeout, stdout=None)
    ref = proc.stdout.strip()
    if proc.returncode != 0 or not _valid_target_ref(ref):
        raise GitStagingMismatch(f"HEAD must point to a branch ref (refs/heads/...), got {ref!r}")
    return ref


def _assert_not_symref(root: Path, env: dict[str, str], ref: str, timeout: float | None) -> None:
    sym = _run(("git", *HARDENING_ARGS, "symbolic-ref", "-q", ref),
               cwd=root, env=env, check=False, text=True, timeout=timeout, stdout=None)
    if sym.returncode == 0:
        raise GitConfigUntrusted(f"target_ref {ref!r} must not be a symbolic ref (points to {sym.stdout.strip()!r})")


def _resolve_ref_oid(root: Path, env: dict[str, str], ref: str, timeout: float | None) -> str:
    proc = _run(("git", *HARDENING_ARGS, "rev-parse", "--verify", ref),
                cwd=root, env=env, check=False, text=True, timeout=timeout, stdout=None)
    if proc.returncode != 0:
        return ""
    oid = proc.stdout.strip()
    if not _oid(oid):
        raise GitStagingMismatch(f"unexpected OID for {ref!r}: {oid!r}")
    return oid


def _write_and_verify_blob(
    root: Path, env: dict[str, str], data: bytes, object_format: str, timeout: float | None,
) -> str:
    expected = _hash_object_bytes("blob", data, object_format)
    proc = subprocess.run(
        ("git", *HARDENING_ARGS, "hash-object", "-w", "--stdin", "--no-filters"),
        cwd=str(root), env=env, input=data, capture_output=True, check=False, timeout=timeout,
    )
    if proc.returncode != 0:
        raise GitStagingMismatch("git hash-object failed: " + proc.stderr.decode("utf-8", "replace").strip())
    oid = proc.stdout.decode("ascii", "replace").strip()
    if oid != expected or not _oid(oid):
        raise GitStagingMismatch(f"hash-object oid mismatch: {oid!r} != {expected!r}")
    cat = subprocess.run(
        ("git", *HARDENING_ARGS, "cat-file", "blob", oid),
        cwd=str(root), env=env, capture_output=True, check=False, timeout=timeout,
    )
    if cat.returncode != 0:
        raise GitStagingMismatch(f"git cat-file blob verification failed for {oid}")
    if cat.stdout != data or _hash_object_bytes("blob", cat.stdout, object_format) != oid:
        raise GitStagingMismatch(f"object store corruption/poisoning detected for blob {oid}")
    return oid


def _normalize_mode(raw_mode: str | bytes) -> bytes:
    mode_b = raw_mode.encode("ascii") if isinstance(raw_mode, str) else raw_mode
    if mode_b not in _APPROVED_MODES:
        raise GitPolicyError(f"unsupported approved mode {raw_mode!r}; only 100644 and 100755 allowed")
    return mode_b


def _parse_proposal_entry(rel: str, spec: object) -> tuple[str, bytes | None, bytes | None]:
    """Parse one proposal entry into (action, mode_bytes, content_bytes)."""
    if spec is None:
        return "delete", None, None
    if isinstance(spec, ProposalEntry):
        if spec.action == "delete":
            if spec.mode is not None or spec.content is not None:
                raise GitPolicyError(f"delete entry for {rel!r} must not carry mode or content")
            return "delete", None, None
        if spec.action not in ("create", "replace"):
            raise GitPolicyError(f"unsupported proposal action {spec.action!r} for {rel!r}")
        if not spec.mode_source:
            raise GitPolicyError(f"proposal entry for {rel!r} missing mode_source")
        if not isinstance(spec.content, (bytes, bytearray)):
            raise GitPolicyError(f"proposal entry {spec.action!r} for {rel!r} requires bytes content")
        if spec.mode_source == "base":
            # Keep the base entry's mode: only valid for replace, resolved against the verified base tree.
            if spec.action != "replace" or spec.mode is not None:
                raise GitPolicyError(f"mode_source='base' requires action 'replace' and mode=None for {rel!r}")
            return spec.action, None, bytes(spec.content)
        if spec.mode is None:
            raise GitPolicyError(f"proposal entry {spec.action!r} for {rel!r} requires mode and bytes content")
        return spec.action, _normalize_mode(spec.mode), bytes(spec.content)
    if isinstance(spec, tuple) and len(spec) == 2:
        mode_raw, data = spec
        if not isinstance(data, (bytes, bytearray)):
            raise GitPolicyError(f"approved content for {rel!r} must be bytes")
        return "create", _normalize_mode(mode_raw), bytes(data)
    raise GitPolicyError(f"invalid change entry for {rel!r}: expected (mode, bytes), ProposalEntry, or None")


def stage_approved(
    cwd: str | os.PathLike[str],
    changes: Mapping[str, tuple[str | bytes, bytes] | ProposalEntry | None],
    *,
    target_ref: str | None = None,
    base_oid: str | None = None,
    timeout: float | None = 30.0,
) -> VerifiedStagingBinding:
    """Build and verify a complete tree from explicit ``base_oid`` + ``target_ref`` + proposal.

    Never reads worktree file contents, never defaults ``base_oid`` to ``HEAD``,
    and never modifies shared ``.git/index``.
    """
    if not isinstance(changes, Mapping) or not changes:
        raise GitPolicyError("approved changes mapping must be non-empty")
    if not _valid_target_ref(target_ref or ""):
        raise GitPolicyError("target_ref is required and must be a valid refs/heads/... branch")
    if not _oid(base_oid or ""):
        raise GitPolicyError("base_oid is required and must be a valid full object ID")
    assert target_ref is not None and base_oid is not None

    _require_git_version(timeout=timeout)
    workdir = Path(cwd)
    vetted = _vet(workdir, timeout=timeout)
    if vetted.git_dir is None:
        raise GitPolicyError("stage_approved requires a vetted repository")
    root = vetted.git_dir.parent.resolve()
    git_dir_res = vetted.git_dir.resolve()
    env = git_environment(vetted.object_format)

    try:
        _assert_not_symref(root, env, target_ref, timeout)
        head_ref = _resolve_head_ref(root, env, timeout)
        if head_ref != target_ref:
            raise GitStagingMismatch(f"target_ref mismatch: expected {target_ref!r}, HEAD points to {head_ref!r}")
        resolved_base = _resolve_ref_oid(root, env, target_ref, timeout)
        if resolved_base != base_oid:
            raise GitStagingMismatch(f"base_oid mismatch: expected {base_oid!r}, {target_ref!r} is at {resolved_base!r}")

        base_tree_oid, expected_tree = _verify_tree_recursive(
            root, env, base_oid, vetted.object_format, timeout
        )

        # Build canonical collision index of base paths.
        base_canon: dict[str, bytes] = {}
        for bp in expected_tree:
            bp_str = bp.decode("utf-8", "surrogateescape")
            for k in _canonical_path_keys(bp_str):
                if k in base_canon and base_canon[k] != bp:
                    raise GitConfigUntrusted(f"base tree already has colliding paths: {bp!r}")
                base_canon[k] = bp

        seen_proposal_keys: set[str] = set()
        digest_h = hashlib.sha256()

        for rel, spec in sorted(changes.items()):
            if not _stage_path(rel):
                raise GitPolicyError(f"invalid approved path: {rel!r}")
            rel_b = rel.encode("utf-8")
            keys = set(_canonical_path_keys(rel))
            for k in keys:
                if k in seen_proposal_keys:
                    raise GitPolicyError(f"colliding path in proposal (case/NFC/NFD): {rel!r}")
                if k in base_canon and base_canon[k] != rel_b:
                    raise GitPolicyError(
                        f"proposal path {rel!r} collides (case/NFC/NFD) with base path {base_canon[k]!r}"
                    )
            seen_proposal_keys.update(keys)

            action, mode_b, data_b = _parse_proposal_entry(rel, spec)
            if action == "delete":
                if rel_b not in expected_tree:
                    raise GitPolicyError(f"cannot delete absent path from base tree: {rel!r}")
                del expected_tree[rel_b]
                digest_h.update(b"D\0" + rel_b + b"\0")
            elif action == "create":
                if rel_b in expected_tree:
                    raise GitPolicyError(
                        f"path {rel!r} already exists in base; explicit replace action required"
                    )
                assert mode_b is not None and data_b is not None
                oid = _write_and_verify_blob(root, env, data_b, vetted.object_format, timeout)
                expected_tree[rel_b] = (mode_b, b"blob", oid.encode("ascii"))
                digest_h.update(b"A\0" + rel_b + b"\0" + mode_b + b"\0" + oid.encode("ascii") + b"\0")
            else:  # replace
                if rel_b not in expected_tree:
                    raise GitPolicyError(f"cannot replace absent path in base tree: {rel!r}")
                if mode_b is None:
                    mode_b = expected_tree[rel_b][0]
                    if mode_b not in (b"100644", b"100755"):
                        raise GitPolicyError(
                            f"mode_source='base' cannot replace non-regular base entry {rel!r} (mode {mode_b!r})")
                assert data_b is not None
                oid = _write_and_verify_blob(root, env, data_b, vetted.object_format, timeout)
                expected_tree[rel_b] = (mode_b, b"blob", oid.encode("ascii"))
                digest_h.update(b"M\0" + rel_b + b"\0" + mode_b + b"\0" + oid.encode("ascii") + b"\0")

        if not expected_tree:
            raise GitStagingMismatch("resulting tree is empty; empty tree commit refused")

        with tempfile.TemporaryDirectory(prefix="aios-git-idx-") as tmp_dir:
            tmp_index = Path(tmp_dir) / "index"
            env_tmp = {**env, "GIT_INDEX_FILE": str(tmp_index)}
            lines = [
                mode + b" " + oid + b" 0\t" + path + b"\0"
                for path, (mode, _obj_type, oid) in sorted(expected_tree.items())
            ]
            upd = subprocess.run(
                ("git", *HARDENING_ARGS, "update-index", "-z", "--index-info"),
                cwd=str(root), env=env_tmp, input=b"".join(lines),
                capture_output=True, check=False, timeout=timeout,
            )
            if upd.returncode != 0:
                raise GitStagingMismatch("git update-index failed: " + upd.stderr.decode("utf-8", "replace").strip())

            wt = _run(("git", *HARDENING_ARGS, "write-tree"),
                      cwd=root, env=env_tmp, check=False, text=True, timeout=timeout, stdout=None)
            if wt.returncode != 0:
                raise GitStagingMismatch("git write-tree failed: " + wt.stderr.strip())
            tree_oid = wt.stdout.strip()
            if not _oid(tree_oid):
                raise GitStagingMismatch(f"invalid tree oid: {tree_oid!r}")
            if base_tree_oid and tree_oid == base_tree_oid:
                raise GitStagingMismatch("approved changes produced no tree change; empty commit refused")

            lst = _run(("git", *HARDENING_ARGS, "ls-tree", "-r", "-z", "--full-tree", tree_oid),
                       cwd=root, env=env_tmp, check=False, text=False, timeout=timeout, stdout=None)
            if lst.returncode != 0:
                raise GitStagingMismatch("git ls-tree verification failed")
            actual_tree = _parse_tree_entries(lst.stdout)
            if actual_tree != expected_tree:
                raise GitStagingMismatch("verified tree does not match base tree + approved changes")
    finally:
        vetted.verify_unchanged()

    nonce = secrets.token_hex(16)
    token = secrets.token_bytes(32)
    proposal_digest = digest_h.hexdigest()
    seal = _commit_seal(target_ref, base_oid, tree_oid, "0" * len(base_oid), vetted.object_format, proposal_digest)
    with _BINDING_LOCK:
        _ACTIVE_BINDINGS[nonce] = token
    return VerifiedStagingBinding(
        git_dir=git_dir_res,
        target_ref=target_ref,
        base_oid=base_oid,
        tree_oid=tree_oid,
        object_format=vetted.object_format,
        nonce=nonce,
        seal=seal,
        proposal_digest=proposal_digest,
        _token=token,
    )


def _sync_index_after_commit(
    root: Path, git_dir: Path, env: dict[str, str], tree_oid: str, timeout: float | None,
) -> None:
    """Sync .git/index to the newly committed tree_oid without clobbering index.lock or permissions."""
    index_path = git_dir / "index"
    lock_path = git_dir / "index.lock"
    if lock_path.exists():
        return
    orig_mode = (index_path.stat().st_mode & 0o777) if index_path.exists() and os.name != "nt" else None
    rt = _run(("git", *HARDENING_ARGS, "read-tree", tree_oid),
              cwd=root, env=env, check=False, text=True, timeout=timeout, stdout=None)
    if rt.returncode != 0:
        raise GitStagingMismatch(f"post-commit index sync failed (ref already moved): {rt.stderr.strip()}")
    if orig_mode is not None and index_path.exists() and os.name != "nt":
        os.chmod(index_path, orig_mode)


def commit_verified_tree(
    cwd: str | os.PathLike[str],
    binding: VerifiedStagingBinding,
    message: str,
    *,
    timeout: float | None = 30.0,
) -> VerifiedCommitResult:
    """Create a commit from a single-use :class:`VerifiedStagingBinding` using CAS ``--no-deref``."""
    if not isinstance(binding, VerifiedStagingBinding):
        raise GitPolicyError("commit_verified_tree requires a VerifiedStagingBinding")
    binding._consume_once()
    _validate_commit_message(message)

    _require_git_version(timeout=timeout)
    workdir = Path(cwd)
    vetted = _vet(workdir, timeout=timeout)
    if vetted.git_dir is None or vetted.git_dir.resolve() != binding.git_dir:
        raise GitStagingMismatch("commit repository does not match staging binding")
    root = vetted.git_dir.parent.resolve()
    env = git_environment(vetted.object_format)

    ref_moved = False
    commit_oid = ""
    try:
        _assert_not_symref(root, env, binding.target_ref, timeout)
        cur_ref = _resolve_head_ref(root, env, timeout)
        if cur_ref != binding.target_ref:
            raise GitStagingMismatch(
                f"HEAD switched from {binding.target_ref!r} to {cur_ref!r}; commit refused")
        cur_oid = _resolve_ref_oid(root, env, binding.target_ref, timeout)
        if cur_oid != binding.base_oid:
            raise GitStagingMismatch(
                f"target ref {binding.target_ref!r} moved from {binding.base_oid!r} to {cur_oid!r}")

        lst = _run(("git", *HARDENING_ARGS, "ls-tree", "-r", "-z", "--full-tree", binding.tree_oid),
                   cwd=root, env=env, check=False, text=False, timeout=timeout, stdout=None)
        if lst.returncode != 0 or not _parse_tree_entries(lst.stdout):
            raise GitStagingMismatch("bound tree is missing or invalid")

        argv = ["git", *HARDENING_ARGS, "commit-tree", binding.tree_oid, "-p", binding.base_oid, "-m", message]
        ct = _run(argv, cwd=root, env=env, check=False, text=True, timeout=timeout, stdout=None)
        if ct.returncode != 0:
            raise GitStagingMismatch("git commit-tree failed: " + ct.stderr.strip())
        commit_oid = ct.stdout.strip()
        if not _oid(commit_oid):
            raise GitStagingMismatch(f"invalid commit oid: {commit_oid!r}")

        # Pre-update verification of config, symref, and ref state BEFORE moving target_ref.
        vetted.verify_unchanged()
        _assert_not_symref(root, env, binding.target_ref, timeout)

        upd = _run(
            ("git", *HARDENING_ARGS, "update-ref", "--no-deref", "-m", "aios-safe-commit",
             binding.target_ref, commit_oid, binding.base_oid),
            cwd=root, env=env, check=False, text=True, timeout=timeout, stdout=None,
        )
        if upd.returncode != 0:
            raise GitStagingMismatch(
                f"CAS update-ref failed on {binding.target_ref!r}: {upd.stderr.strip()}")
        ref_moved = True
        _sync_index_after_commit(root, binding.git_dir, env, binding.tree_oid, timeout)
    finally:
        try:
            vetted.verify_unchanged()
        except GitConfigTampered as exc:
            if ref_moved:
                raise GitPostUpdateTampered(
                    f"POST-UPDATE TAMPERING: commit {commit_oid} and ref {binding.target_ref!r} "
                    f"HAVE ALREADY CHANGED, but repository metadata changed afterward: {exc}"
                ) from exc
            raise

    seal = _commit_seal(
        binding.target_ref, binding.base_oid, binding.tree_oid,
        commit_oid, binding.object_format, binding.proposal_digest,
    )
    return VerifiedCommitResult(
        git_dir=binding.git_dir,
        target_ref=binding.target_ref,
        base_oid=binding.base_oid,
        tree_oid=binding.tree_oid,
        commit_oid=commit_oid,
        object_format=binding.object_format,
        seal=seal,
        proposal_digest=binding.proposal_digest,
    )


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
    """Run one allowlisted local Git command (worktree add and unbound commit refused)."""
    check_git_arguments(args)
    _require_git_version(timeout=timeout)
    workdir = Path.cwd() if cwd is None else Path(cwd)
    vetted = _vet(workdir, timeout=timeout)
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
    py = Path(sys.executable if python is None else python).as_posix()
    hp = Path(_HELPER if helper is None else helper).as_posix()
    for value in (py, hp):
        if _CONTROL.search(value):
            raise GitPolicyError("credential helper path contains control characters")
    return ("-c", f"credential.helper=!{shlex.quote(py)} -I {shlex.quote(hp)}",
            "-c", "credential.useHttpPath=true")


CREDENTIAL_ARGS = credential_helper_args()


def credential_environment(read_fd: int, repo_path: str, host: str = "github.com") -> dict[str, str]:
    return {CREDENTIAL_FD_ENV: str(read_fd), CREDENTIAL_PATH_ENV: repo_path,
            CREDENTIAL_HOST_ENV: host}


class GitPushTimeout(RuntimeError):
    """The push exceeded its deadline; its whole process group was killed."""


class GitPushContainmentError(RuntimeError):
    """A push descendant outlived the process group while holding its pipes."""


def push_verified_commit(
    *, cwd: str | os.PathLike[str], url: str, verified: VerifiedCommitResult, token: str,
    timeout: float = 300,
) -> subprocess.CompletedProcess:
    """Push the exact verified ``commit_oid`` to its bound ``refs/heads/<branch>``."""
    if not isinstance(verified, VerifiedCommitResult):
        raise GitPolicyError("push_verified_commit requires a VerifiedCommitResult")
    verified.verify(timeout=timeout)
    if not verified.target_ref.startswith("refs/heads/"):
        raise GitPolicyError(f"invalid verified target_ref: {verified.target_ref!r}")
    branch = verified.target_ref[len("refs/heads/"):]
    m = _GITHUB_URL.match(url) if isinstance(url, str) else None
    if m and any(part in (".", "..") or ".." in part
                 for part in m.group(1)[: -len(".git")].split("/")):
        m = None  # no dot-only or '..' owner/repo segments
    if not m:
        raise GitPolicyError("push URL must be https://github.com/<owner>/<repo>.git")
    return _push(cwd=cwd, url=url, host="github.com", repo_path=m.group(1), branch=branch,
                 source_ref=verified.commit_oid, token=token, timeout=timeout, transport_args=())


def push_to_github(
    *, cwd: str | os.PathLike[str], url: str, branch: str, token: str,
    timeout: float = 300,
) -> subprocess.CompletedProcess:
    raise GitPolicyError("unverified HEAD push is prohibited in F5 v6; use push_verified_commit()")


def _push(*, cwd, url: str, host: str, repo_path: str, branch: str, source_ref: str,
          token: str, timeout: float, transport_args: Sequence[str]) -> subprocess.CompletedProcess:
    if os.name == "nt":
        raise GitPolicyError("push_verified_commit credential delivery is POSIX-only (Windows unsupported)")
    if not isinstance(branch, str) or not _branch(branch):
        raise GitPolicyError("invalid branch name (must be aios/autorepair/<name>)")
    if not _oid(source_ref):
        raise GitPolicyError("push source must be a verified commit OID")
    if not isinstance(token, str) or not token or _CONTROL.search(token) or len(token) > 1024:
        raise GitPolicyError("invalid token")
    from .contained_process import run_contained

    _require_git_version(timeout=timeout)
    workdir = Path(cwd)
    vetted = _vet(workdir, timeout=timeout)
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
            "push", "--no-verify", "--porcelain", url, f"{source_ref}:refs/heads/{branch}")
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
           "GitPolicyError", "GitPostUpdateTampered", "GitPushContainmentError", "GitPushTimeout",
           "GitStagingMismatch", "HARDENING_ARGS", "ProposalEntry", "VerifiedCommitResult",
           "VerifiedStagingBinding", "assert_repository_config_trusted", "check_git_arguments",
           "commit_verified_tree", "credential_environment", "credential_helper_args",
           "git_environment", "push_to_github", "push_verified_commit", "run_git", "stage_approved"]
