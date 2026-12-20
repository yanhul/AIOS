"""Hardened Git execution boundary.

AIOS Git commands never consume configuration that lives in the repository they operate on.

* Read commands run against a **shadow GIT_DIR**: a fresh private directory created by AIOS for one
  invocation, holding an AIOS-written ``config``, copies of ``HEAD`` / refs / ``shallow`` (data
  only), and ``objects/info/alternates`` pointing at the repository's object store. The work tree,
  when needed, is the repository's work tree with a fresh index built from the trusted commit, so
  candidate index flags (assume-unchanged, skip-worktree, split index, fsmonitor state) are never
  read. Repository ``config`` / includes, ``info/attributes``, ``info/exclude``, hooks, submodule
  git dirs and global/system/XDG configuration are never consulted; configuration written into the
  repository at any time (before, during or after a preflight) has no effect.
* Arguments follow an explicit grammar: the first argument is an allowed subcommand (no global
  options such as ``-C``, ``--git-dir``, ``--bare``), and options that would re-introduce
  configuration, executables, other repositories or output files are refused, including their
  unambiguous abbreviations.
* Trusted content (export of a commit, dirty inventory) is computed from objects whose hashes are
  verified here, not from Git's interpretation (attributes, filters, eol, ignore rules, index).
* The few write commands AIOS uses (``add``, ``commit``, ``switch``, ``config user.*``) must operate
  on the real repository; they keep the preflight and command-scope overrides and are a documented
  residual (only the disabled CI publish path uses them).

Not a confidentiality boundary against a same-UID process, which can write the shadow directory or
read process memory; see the v4 report (same-UID residual).
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence

from core import process_env as pe

READ_SUBCOMMANDS = frozenset({"rev-parse", "status", "diff", "show", "ls-tree", "ls-files", "log",
                              "cat-file", "archive", "merge-base", "rev-list", "diff-tree", "credential"})
WRITE_SUBCOMMANDS = frozenset({"add", "commit", "switch", "config"})
_WORKTREE_SUBCOMMANDS = frozenset({"status", "diff", "ls-files"})
_WRITABLE_CONFIG_KEYS = frozenset({"user.name", "user.email"})
# Long options refused anywhere (also as unambiguous abbreviations and --opt=value forms).
FORBIDDEN_LONG = ("config-env", "exec-path", "git-dir", "work-tree", "namespace", "super-prefix",
                  "attr-source", "upload-pack", "receive-pack", "ext-diff", "textconv", "bare",
                  "remote", "exec", "output", "open-files-in-pager", "git-common-dir")
_SUBMODULE_OPTIONS = ("ignore-submodules", "recurse-submodules", "submodule", "no-recurse-submodules")
_INJECT = {
    "status": ("--ignore-submodules=all",),
    "diff": ("--ignore-submodules=all", "--no-ext-diff", "--no-textconv"),
}
_HEX = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


def validate_git_args(args: Sequence[str]) -> str:
    """Return the subcommand, or raise EnvironmentPolicyError. Explicit grammar, default deny."""
    if not args or any(not isinstance(a, str) or "\0" in a for a in args):
        raise pe.EnvironmentPolicyError("git arguments must be non-empty strings without NUL")
    sub = args[0]
    if sub not in READ_SUBCOMMANDS | WRITE_SUBCOMMANDS:
        raise pe.EnvironmentPolicyError(
            f"git subcommand {sub!r} is not allowed (global options such as -C/--git-dir are refused)")
    if sub == "credential" and list(args[1:]) != ["fill"]:
        raise pe.EnvironmentPolicyError("only 'git credential fill' is allowed")
    if sub == "config" and (len(args) != 3 or args[1] not in _WRITABLE_CONFIG_KEYS):
        raise pe.EnvironmentPolicyError("git config may only set user.name / user.email")
    for a in args[1:]:
        if a == "--":
            break
        if a.startswith("--"):
            name = a[2:].split("=", 1)[0].lower()
            if not name:
                continue
            for bad in FORBIDDEN_LONG:
                if bad.startswith(name) or name.startswith(bad):
                    raise pe.EnvironmentPolicyError(f"git option {a!r} is refused (matches --{bad})")
            # Submodule traversal stays off (GIT-SUBMODULE-01): only --ignore-submodules=all.
            if any(opt.startswith(name) or name.startswith(opt) for opt in _SUBMODULE_OPTIONS) \
                    and a.lower() != "--ignore-submodules=all":
                raise pe.EnvironmentPolicyError(f"git option {a!r} would traverse submodules")
        # Short options after the subcommand are subcommand options (switch -c = create branch,
        # log -c = combined diff); Git reads -c/-C as config/directory only before the subcommand,
        # where the grammar admits nothing.
    return sub


# --- repository discovery and shadow GIT_DIR ----------------------------------------------------

@dataclass(frozen=True)
class Repository:
    worktree: Path
    gitdir: Path
    commondir: Path


def discover(cwd: str | os.PathLike) -> Repository | None:
    """Find the repository like Git does (upwards), reading only file metadata and .git files."""
    start = Path(cwd).resolve()
    for d in (start, *start.parents):
        dotgit = d / ".git"
        try:
            st = os.lstat(dotgit)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise pe.GitConfigRejected(f"{dotgit} is a symlink")
        if stat.S_ISDIR(st.st_mode):
            gitdir = dotgit
        elif stat.S_ISREG(st.st_mode):
            text = dotgit.read_text(encoding="utf-8", errors="strict").strip()
            if not text.startswith("gitdir: "):
                raise pe.GitConfigRejected(f"{dotgit} is not a gitdir file")
            gitdir = (d / text[len("gitdir: "):]).resolve()
        else:
            raise pe.GitConfigRejected(f"{dotgit} has an unexpected type")
        common = gitdir
        cfile = gitdir / "commondir"
        if cfile.is_file():
            common = (gitdir / cfile.read_text(encoding="utf-8").strip()).resolve()
        if not (common / "objects").is_dir():
            raise pe.GitConfigRejected(f"{common} has no object store")
        return Repository(d, gitdir, common)
    return None


def _shadow_config(object_format: str) -> str:
    lines = ["[core]", "\trepositoryformatversion = %d" % (1 if object_format == "sha256" else 0),
             "\tbare = false", "\tfsmonitor = false", f"\thooksPath = {os.devnull}",
             f"\tattributesFile = {os.devnull}", f"\texcludesFile = {os.devnull}", "\tautocrlf = false",
             "\tsafecrlf = false", "\tsymlinks = true", "\tfilemode = true", "\tuntrackedCache = false",
             "\tsplitIndex = false", "\tpager = cat", "\tsparseCheckout = false",
             "[diff]", "\tignoreSubmodules = all", "[submodule]", "\trecurse = false",
             "[status]", "\tsubmoduleSummary = false", "[protocol]", "\tallow = never",
             "[gc]", "\tauto = 0", "[maintenance]", "\tauto = false", "[credential]", "\thelper ="]
    if object_format == "sha256":
        lines += ["[extensions]", "\tobjectFormat = sha256"]
    return "\n".join(lines) + "\n"


def _repo_object_format(repo: Repository, env: dict, git: str) -> str:
    """Read extensions.* from the repository config file as data (no includes, no execution)."""
    cfg = repo.commondir / "config"
    if not cfg.is_file():
        return "sha1"
    proc = subprocess.run([git, "config", "--file", str(cfg), "--no-includes", "--get-regexp",
                           r"^(extensions\.|core\.repositoryformatversion$)"],
                          env=env, capture_output=True, text=True, timeout=30, check=False)
    if proc.returncode not in (0, 1):
        raise pe.GitConfigRejected("cannot read repository format")
    fmt = "sha1"
    for line in proc.stdout.splitlines():
        key, _, value = line.partition(" ")
        key, value = key.lower(), value.strip().lower()
        if key == "core.repositoryformatversion":
            if value not in ("0", "1"):
                raise pe.GitConfigRejected(f"unsupported repositoryformatversion {value}")
        elif key == "extensions.objectformat" and value in ("sha1", "sha256"):
            fmt = value
        elif key == "extensions.worktreeconfig":
            continue  # worktree config is never read by the shadow directory
        else:
            raise pe.GitConfigRejected(f"unsupported repository extension {key}={value}")
    return fmt


def _copy_refs(repo: Repository, shadow: Path) -> None:
    head = (repo.gitdir / "HEAD").read_text(encoding="utf-8", errors="strict").strip()
    if not (_HEX.fullmatch(head) or re.fullmatch(r"ref: refs/[!-~]+", head)):
        raise pe.GitConfigRejected("unexpected HEAD content")
    (shadow / "HEAD").write_text(head + "\n")
    for name in ("packed-refs", "shallow"):
        src = repo.commondir / name
        if src.is_file() and not src.is_symlink():
            shutil.copyfile(src, shadow / name)
    src_refs = repo.commondir / "refs"
    for dirpath, dirnames, filenames in os.walk(src_refs):
        rel = Path(dirpath).relative_to(src_refs)
        if rel.parts[:1] == ("replace",):
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
        (shadow / "refs" / rel).mkdir(parents=True, exist_ok=True)
        for f in filenames:
            p = Path(dirpath) / f
            if p.is_file() and not p.is_symlink():
                shutil.copyfile(p, shadow / "refs" / rel / f)


@dataclass
class Invocation:
    argv: list
    env: dict
    cwd: str


@contextlib.contextmanager
def shadow_environment(cwd: str | os.PathLike, *, caller: str, git: str = "git",
                       index_from_head: bool = False,
                       copy_index: bool = False) -> Iterator[tuple[dict, Repository | None]]:
    """A per-invocation AIOS-owned GIT_DIR for the repository containing ``cwd``."""
    pe._require_git_caller(caller)
    base_env = pe._build_environment(None, caller)
    shadow = Path(tempfile.mkdtemp(prefix="aios-git-shadow-"))
    try:
        os.chmod(shadow, 0o700)
        (shadow / "objects" / "info").mkdir(parents=True)
        (shadow / "refs").mkdir()
        (shadow / "info").mkdir()
        home = shadow / "home"
        home.mkdir()
        repo = discover(cwd)
        fmt = "sha1"
        if repo is not None:
            if (repo.commondir / "objects" / "info" / "alternates").exists():
                raise pe.GitConfigRejected("repository object store uses alternates (fail closed)")
            fmt = _repo_object_format(repo, base_env, git)
            (shadow / "objects" / "info" / "alternates").write_text(str(repo.commondir / "objects") + "\n")
            _copy_refs(repo, shadow)
        else:
            (shadow / "HEAD").write_text("ref: refs/heads/aios-no-repository\n")
        (shadow / "config").write_text(_shadow_config(fmt))
        env = dict(base_env)
        env.update({"GIT_DIR": str(shadow), "GIT_INDEX_FILE": str(shadow / "index"),
                    "HOME": str(home), "XDG_CONFIG_HOME": str(home), "GIT_ATTR_NOSYSTEM": "1",
                    "GIT_NO_LAZY_FETCH": "1", "GIT_OPTIONAL_LOCKS": "0"})
        if repo is not None:
            env["GIT_WORK_TREE"] = str(repo.worktree)
            real_index = repo.gitdir / "index"
            if copy_index and real_index.is_file() and not real_index.is_symlink():
                # index-vs-commit only (diff --cached): entry flags are irrelevant without a work tree
                shutil.copyfile(real_index, shadow / "index")
            elif index_from_head:
                head = subprocess.run([git, "rev-parse", "--verify", "-q", "HEAD^{tree}"], env=env,
                                      capture_output=True, text=True, timeout=60, check=False)
                if head.returncode == 0:
                    subprocess.run([git, "read-tree", head.stdout.strip()], env=env, capture_output=True,
                                   timeout=120, check=True)
        yield env, repo
    finally:
        shutil.rmtree(shadow, ignore_errors=True)


@contextlib.contextmanager
def git_invocation(args: Sequence[str], *, cwd: str | os.PathLike | None = None, caller: str,
                   git: str = "git") -> Iterator[Invocation]:
    """Validated argv + environment for one AIOS Git command (see module docstring)."""
    root = os.getcwd() if cwd is None else os.fspath(cwd)
    pe._require_git_caller(caller)
    findings = pe.git_config_findings(root, caller=caller, git=git)  # defence in depth
    if findings:
        raise pe.GitConfigRejected("git configuration would run an external helper: " + ", ".join(findings))
    sub = validate_git_args(args)
    argv = [git, sub, *_INJECT.get(sub, ()), *args[1:]]
    if sub in WRITE_SUBCOMMANDS:
        # Real repository (writes must land there): preflight + command-scope overrides only.
        yield Invocation(argv, pe._build_environment(None, caller), root)
        return
    staged = sub == "diff" and any(a in ("--cached", "--staged") for a in args[1:])
    with shadow_environment(root, caller=caller, git=git, index_from_head=sub in _WORKTREE_SUBCOMMANDS
                            and not staged, copy_index=staged) as (env, _repo):
        yield Invocation(argv, env, root)


def run_git(args: Sequence[str], *, cwd: str | os.PathLike | None = None, caller: str, git: str = "git",
            **kwargs) -> subprocess.CompletedProcess:
    if "env" in kwargs or "shell" in kwargs:
        raise pe.EnvironmentPolicyError("run_git owns env and never uses a shell")
    with git_invocation(args, cwd=cwd, caller=caller, git=git) as inv:
        return subprocess.run(inv.argv, cwd=inv.cwd, env=inv.env, shell=False, **kwargs)


# --- verified object access ----------------------------------------------------------------------

class ObjectIntegrityError(pe.GitConfigRejected):
    pass


class TrustedObjects:
    """Objects read through ``git cat-file --batch`` (no filters/textconv), each hash re-verified."""

    def __init__(self, env: dict, git: str = "git"):
        self._p = subprocess.Popen([git, "cat-file", "--batch"], env=env, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def close(self):
        try:
            self._p.stdin.close()
        finally:
            try:
                self._p.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self._p.kill()
                self._p.wait()

    def read(self, oid: str, expected: str | None = None) -> tuple[str, bytes]:
        if not _HEX.fullmatch(oid):
            raise ObjectIntegrityError(f"not a full object id: {oid!r}")
        self._p.stdin.write(oid.encode() + b"\n")
        self._p.stdin.flush()
        header = self._p.stdout.readline().decode("ascii", "replace").split()
        if len(header) != 3 or header[0] != oid:
            raise ObjectIntegrityError(f"object {oid} unavailable: {' '.join(header)}")
        otype, size = header[1], int(header[2])
        data = self._p.stdout.read(size)
        self._p.stdout.read(1)
        algo = "sha1" if len(oid) == 40 else "sha256"
        if len(data) != size or hashlib.new(algo, f"{otype} {size}\0".encode() + data).hexdigest() != oid:
            raise ObjectIntegrityError(f"object {oid} failed hash verification")
        if expected and otype != expected:
            raise ObjectIntegrityError(f"object {oid} is a {otype}, expected {expected}")
        return otype, data

    def commit_tree(self, commit: str) -> str:
        _, data = self.read(commit, "commit")
        first = data.split(b"\n", 1)[0].decode("ascii", "replace")
        if not first.startswith("tree ") or not _HEX.fullmatch(first[5:]):
            raise ObjectIntegrityError("malformed commit object")
        return first[5:]

    def walk(self, tree: str, prefix: str = "") -> Iterator[tuple[str, str, str]]:
        """(path, mode, oid) for every non-tree entry, recursively; refuses unsafe names."""
        _, data = self.read(tree, "tree")
        rawlen = 20 if len(tree) == 40 else 32
        i = 0
        while i < len(data):
            sp = data.index(b" ", i)
            nul = data.index(b"\0", sp)
            mode = data[i:sp].decode("ascii")
            name = data[sp + 1:nul].decode("utf-8", "surrogateescape")
            oid = data[nul + 1:nul + 1 + rawlen].hex()
            i = nul + 1 + rawlen
            if not name or "/" in name or name in (".", "..") or name.lower() == ".git":
                raise ObjectIntegrityError(f"unsafe tree entry name {name!r}")
            path = f"{prefix}{name}"
            if mode in ("40000", "040000"):
                yield from self.walk(oid, path + "/")
            else:
                yield path, mode, oid


@contextlib.contextmanager
def trusted_objects(cwd, *, caller: str, git: str = "git") -> Iterator[tuple[TrustedObjects, dict]]:
    pe._require_git_caller(caller)
    findings = pe.git_config_findings(cwd, caller=caller, git=git)  # defence in depth (fail closed)
    if findings:
        raise pe.GitConfigRejected("git configuration would run an external helper: " + ", ".join(findings))
    with shadow_environment(cwd, caller=caller, git=git) as (env, repo):
        if repo is None:
            raise pe.GitConfigRejected(f"{cwd} is not a Git repository")
        reader = TrustedObjects(env, git)
        try:
            yield reader, env
        finally:
            reader.close()


def resolve_commit(env: dict, rev: str, git: str = "git") -> str:
    proc = subprocess.run([git, "rev-parse", "--verify", "-q", f"{rev}^{{commit}}"], env=env,
                          capture_output=True, text=True, timeout=60, check=False)
    oid = proc.stdout.strip()
    if proc.returncode or not _HEX.fullmatch(oid):
        raise pe.GitConfigRejected(f"cannot resolve {rev!r} to a commit")
    return oid


def _check_mode(path: str, mode: str) -> None:
    if mode == "160000":
        raise pe.GitConfigRejected(f"gitlink (submodule) {path!r} in a trusted tree (fail closed)")
    if mode not in ("100644", "100755", "120000"):
        raise pe.GitConfigRejected(f"unsupported tree entry mode {mode} for {path!r}")


def export_tree(cwd, rev: str, archive_path: Path, *, caller: str, git: str = "git") -> tuple[str, str]:
    """Write the exact tree of ``rev`` to a tar from verified blobs. Returns (commit, tree)."""
    with trusted_objects(cwd, caller=caller, git=git) as (objs, env):
        commit = resolve_commit(env, rev, git)
        tree = objs.commit_tree(commit)
        with tarfile.open(archive_path, "w", format=tarfile.PAX_FORMAT) as tar:
            for path, mode, oid in objs.walk(tree):
                _check_mode(path, mode)
                _, data = objs.read(oid, "blob")
                info = tarfile.TarInfo(path)
                info.mtime = 0
                if mode == "120000":
                    info.type = tarfile.SYMTYPE
                    info.linkname = data.decode("utf-8", "surrogateescape")
                    tar.addfile(info)
                else:
                    info.mode = 0o755 if mode == "100755" else 0o644
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
    return commit, tree


# --- trusted dirty inventory ---------------------------------------------------------------------

def _blob_id(data: bytes, algo: str) -> str:
    return hashlib.new(algo, f"blob {len(data)}\0".encode() + data).hexdigest()


def _walk_worktree(root: Path) -> tuple[dict[str, os.stat_result], set[str]]:
    files: dict[str, os.stat_result] = {}
    nested: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir + "/"
        keep = []
        for d in dirnames:
            p = Path(dirpath) / d
            if not rel_dir and d == ".git":
                continue
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                files[rel_dir + d] = st
            elif os.path.lexists(p / ".git"):
                nested.add(rel_dir + d + "/")
            else:
                keep.append(d)
        dirnames[:] = keep
        for f in filenames:
            if not rel_dir and f == ".git":
                continue
            files[rel_dir + f] = os.lstat(Path(dirpath) / f)
    return files, nested


def dirty_paths(cwd, base_commit: str, *, caller: str, git: str = "git") -> list[str]:
    """Work-tree paths that differ from the verified tree of ``base_commit``.

    Tracked files are compared byte-for-byte (blob id of the raw bytes, executable bit, symlink
    target): no index, filters, eol conversion or assume-unchanged/skip-worktree flags are used.
    Untracked files are dirty unless ignored by the *committed* .gitignore files of the trusted
    tree; work-tree ignore files, info/exclude and global excludes are not consulted. Gitlinks in
    the trusted tree are refused.
    """
    with trusted_objects(cwd, caller=caller, git=git) as (objs, env):
        commit = resolve_commit(env, base_commit, git)
        if commit != base_commit:
            raise pe.GitConfigRejected("base commit id must be a full commit SHA")
        algo = "sha1" if len(commit) == 40 else "sha256"
        repo = discover(cwd)
        root = repo.worktree
        tracked = {}
        gitignores = {}
        for path, mode, oid in objs.walk(objs.commit_tree(commit)):
            _check_mode(path, mode)
            tracked[path] = (mode, oid)
            if path == ".gitignore" or path.endswith("/.gitignore"):
                gitignores[path] = objs.read(oid, "blob")[1]
        files, nested = _walk_worktree(root)
        dirty = set()
        for path, (mode, oid) in tracked.items():
            st = files.get(path)
            if st is None:
                dirty.add(path)
                continue
            full = root / path
            if mode == "120000":
                if not stat.S_ISLNK(st.st_mode) or _blob_id(os.fsencode(os.readlink(full)), algo) != oid:
                    dirty.add(path)
                continue
            if not stat.S_ISREG(st.st_mode):
                dirty.add(path)
                continue
            if os.name != "nt" and bool(st.st_mode & 0o111) != (mode == "100755"):
                dirty.add(path)
                continue
            if _blob_id(full.read_bytes(), algo) != oid:
                dirty.add(path)
        untracked = sorted([p for p in files if p not in tracked] + sorted(nested))
        if untracked:
            ignored = _committed_ignored(untracked, gitignores, env, git)
            dirty.update(p for p in untracked if p not in ignored)
        return sorted(dirty)


def _committed_ignored(paths: list[str], gitignores: dict[str, bytes], env: dict, git: str) -> set[str]:
    """Which ``paths`` the committed .gitignore files ignore (evaluated in a scratch work tree)."""
    if not gitignores:
        return set()
    scratch = Path(tempfile.mkdtemp(prefix="aios-git-ignore-"))
    try:
        for path, data in gitignores.items():
            target = scratch / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        for p in paths:
            target = scratch / p.rstrip("/")
            if p.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                if not target.exists():
                    target.touch()
        e = dict(env)
        e["GIT_WORK_TREE"] = str(scratch)
        proc = subprocess.run([git, "check-ignore", "--no-index", "--stdin", "-z"], cwd=scratch, env=e,
                              input="\0".join(p.rstrip("/") for p in paths).encode("utf-8", "surrogateescape") + b"\0",
                              capture_output=True, timeout=120, check=False)
        if proc.returncode not in (0, 1):
            raise pe.GitConfigRejected("cannot evaluate committed ignore rules")
        hit = {x.decode("utf-8", "surrogateescape") for x in proc.stdout.split(b"\0") if x}
        return {p for p in paths if p.rstrip("/") in hit}
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
