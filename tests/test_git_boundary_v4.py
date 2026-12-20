"""v4 Git boundary: shadow GIT_DIR, argument grammar, verified export, trusted dirty inventory.

Every negative test has a legacy/positive control in the same file showing the vector is real with
plain Git, and helpers only append to a marker file. Synthetic data only.
"""
import io
import multiprocessing as mp
import os
import tempfile
import shutil
import subprocess
import tarfile
import time
from pathlib import Path

import pytest

from core import git_boundary as gb
from core.process_env import EnvironmentPolicyError, GitConfigRejected, run_git

pytestmark = [
    pytest.mark.skipif(shutil.which("git") is None, reason="git not installed"),
    pytest.mark.skipif(os.name == "nt", reason="POSIX shell helper fixtures"),
]

CALLER = "core.repository_patch_adapter.git"


def fx(cwd, *args, check=True, **kw):
    env = {"PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "HOME": str(cwd), "GIT_ALLOW_PROTOCOL": "file"}
    return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=check, **kw)


class R:
    def __init__(self, tmp: Path, name="repo"):
        self.tmp, self.root = tmp, tmp / name
        self.root.mkdir(parents=True)
        fx(self.root, "init", "-q")
        fx(self.root, "config", "user.name", "t")
        fx(self.root, "config", "user.email", "t@example.invalid")
        (self.root / "a.txt").write_text("one\ntwo\n")
        (self.root / "tests").mkdir()
        (self.root / "tests" / "test_a.py").write_text("def test_a():\n    pass\n")
        (self.root / "run.sh").write_text("#!/bin/sh\necho hi\n")
        (self.root / "run.sh").chmod(0o755)
        os.symlink("a.txt", self.root / "link")
        (self.root / ".gitignore").write_text("*.pyc\nbuild/\n")
        (self.root / "fmt.txt").write_text("$Format:%H$\n")
        (self.root / ".gitattributes").write_text("fmt.txt export-subst\ntests/** export-ignore\n")
        fx(self.root, "add", "-A")
        fx(self.root, "commit", "-qm", "base")
        self.head = fx(self.root, "rev-parse", "HEAD").stdout.strip()
        self.marker = tmp / "HELPER_RAN"
        self.helper = tmp / "helper.sh"
        self.helper.write_text(f"#!/bin/sh\necho ran >> '{self.marker}'\ncat\n")
        self.helper.chmod(0o755)

    def tree(self):
        out = fx(self.root, "ls-tree", "-r", "HEAD").stdout.splitlines()
        return {line.split("\t", 1)[1]: line.split()[2] for line in out}

    @property
    def ran(self):
        return self.marker.exists()


@pytest.fixture()
def r(tmp_path):
    return R(tmp_path)


# --- GIT-ARGS-01: explicit grammar ---------------------------------------------------------------

@pytest.mark.parametrize("args", [
    ["-C", "/tmp", "status"], ["--bare", "status"], ["--git-dir=/x", "status"], ["--git-dir", "/x", "status"],
    ["--work-tree=/x", "status"], ["--namespace=x", "log"], ["--config-env=core.fsmonitor=X", "status"],
    ["-c", "core.fsmonitor=x", "status"], ["-ccore.fsmonitor=x", "status"], ["-C/tmp", "status"],
    ["--exec-path=/tmp", "status"], ["--attr-source=HEAD", "archive", "HEAD"], ["diff", "--ext-diff"],
    ["diff", "--ext"], ["diff", "--textconv"], ["diff", "--text"], ["show", "--textc"],
    ["archive", "--remote=x", "HEAD"], ["archive", "--exec=/bin/sh", "HEAD"], ["diff", "--output=/tmp/x"],
    ["diff", "--out=/tmp/x"], ["log", "--upload-pack=x"], ["log", "--receive-pack=x"], ["status", "--GIT-DIR=/x"],
    ["fetch"], ["push", "origin"], ["clone", "x"], ["submodule", "update"], ["checkout", "x"], ["gc"],
    ["credential", "approve"], ["config", "core.fsmonitor", "/x"], ["config", "--global", "user.name", "x"],
    [], ["status", "x\0y"],
])
def test_grammar_refuses(args):
    with pytest.raises(EnvironmentPolicyError):
        gb.validate_git_args(args)


@pytest.mark.parametrize("args", [
    ["status", "--porcelain"], ["diff", "--name-only"], ["diff", "--cached", "--name-only"],
    ["rev-parse", "--verify", "HEAD"], ["show", "-s", "--format=%B", "HEAD"], ["ls-tree", "-r", "--name-only", "HEAD"],
    ["archive", "--format=tar", "HEAD"], ["config", "user.name", "AIOS"], ["add", "--", "a.txt"],
    ["commit", "-m", "x"], ["switch", "-c", "b"], ["log", "-1", "--format=%H"], ["diff", "--", "--textconv"],
    ["diff", "--name-status"], ["credential", "fill"], ["log", "-c", "-1"], ["diff", "-C"],
])
def test_grammar_allows_what_aios_uses(args):
    assert gb.validate_git_args(args) == args[0]


def test_dash_C_cannot_redirect_to_another_repository(r, tmp_path):
    evil = R(tmp_path / "e", "evil")
    fx(evil.root, "config", "filter.evil.clean", str(r.helper))
    (evil.root / ".git" / "info").mkdir(exist_ok=True)
    (evil.root / ".git" / "info" / "attributes").write_text("a.txt filter=evil\n")
    os.utime(evil.root / "a.txt", (3, 3))
    fx(evil.root, "diff", "--name-only")  # positive control: plain Git runs the helper
    assert r.ran
    r.marker.unlink()
    for args in (["-C", str(evil.root), "diff", "--name-only"], [f"--git-dir={evil.root}/.git", "status"]):
        with pytest.raises(EnvironmentPolicyError):
            run_git(args, cwd=r.root, caller=CALLER, capture_output=True)
    assert not r.ran


# --- GIT-TOCTOU-01: repository config is never consumed --------------------------------------------

EVIL_KEYS = ("filter.evil.clean", "filter.evil.process", "diff.external", "diff.evil.textconv", "core.fsmonitor")


@pytest.mark.parametrize("key", EVIL_KEYS)
def test_config_written_after_preflight_is_never_consumed(r, monkeypatch, key):
    """Deterministic: the evil configuration appears right after the preflight returned clean."""
    (r.root / ".git" / "info").mkdir(exist_ok=True)
    (r.root / ".git" / "info" / "attributes").write_text("a.txt filter=evil diff=evil\n")
    real = gb.pe.git_config_findings

    def preflight_then_tamper(*a, **kw):
        found = real(*a, **kw)
        fx(r.root, "config", key, str(r.helper))
        return found
    monkeypatch.setattr(gb.pe, "git_config_findings", preflight_then_tamper)
    (r.root / "a.txt").write_text("changed\n")
    os.utime(r.root / "a.txt", (5, 5))
    for args in (["status", "--porcelain"], ["diff", "--name-only"], ["diff"], ["diff", "--cached"],
                 ["show", "HEAD"], ["log", "-p", "-1"]):
        fx(r.root, "config", "--unset-all", key, check=False)  # clean before each preflight
        proc = run_git(args, cwd=r.root, caller=CALLER, capture_output=True, text=True)
        assert proc.returncode == 0, (args, proc.stderr)
    assert not r.ran, f"{key} written after the preflight was consumed"
    # positive control: the same configuration does run with plain Git
    fx(r.root, "diff", check=False)
    fx(r.root, "status", check=False)
    assert r.ran


def _flipper(cfg, clean, evil, stop):
    i = 0
    while not stop.is_set():
        tmpf = cfg.with_name(f"config.tmp{i % 2}")
        shutil.copyfile(evil if i % 2 else clean, tmpf)
        os.replace(tmpf, cfg)
        i += 1


def test_natural_concurrency_config_swapping_never_runs_a_helper(r):
    """Natural mode: another process swaps .git/config between clean and evil in a tight loop."""
    cfg = r.root / ".git" / "config"
    clean, evil = r.tmp / "clean.cfg", r.tmp / "evil.cfg"
    shutil.copyfile(cfg, clean)
    shutil.copyfile(cfg, evil)
    for key in ("filter.evil.clean", "diff.external", "core.fsmonitor"):
        fx(r.tmp, "config", "--file", str(evil), key, str(r.helper))
    (r.root / ".git" / "info").mkdir(exist_ok=True)
    (r.root / ".git" / "info" / "attributes").write_text("a.txt filter=evil\n")
    ctx = mp.get_context("spawn")
    stop = ctx.Event()
    p = ctx.Process(target=_flipper, args=(cfg, clean, evil, stop))
    p.start()
    passed = rejected = 0
    try:
        time.sleep(0.2)
        for i in range(150):
            os.utime(r.root / "a.txt", (i + 10, i + 10))
            try:
                run_git(["diff", "--name-only"], cwd=r.root, caller=CALLER, capture_output=True, timeout=30)
                passed += 1
            except GitConfigRejected:
                rejected += 1
    finally:
        stop.set()
        p.join(10)
    assert passed > 0 and rejected > 0, (passed, rejected)  # both states were observed
    assert not r.ran, "a helper ran during natural config swapping"


def test_shadow_directories_are_removed(r, tmp_path, monkeypatch):
    # Private temp root so concurrent test runs cannot add or remove shadows here.
    private = tmp_path / "private-tmp"
    private.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(private))
    for args in (["status"], ["diff", "--cached"], ["rev-parse", "HEAD"]):
        run_git(args, cwd=r.root, caller=CALLER, capture_output=True, check=True)
    created = list(private.glob("aios-git-*"))
    assert created == []
    # positive control: the shadow really is created under tempfile.tempdir
    seen = []
    real = tempfile.mkdtemp
    monkeypatch.setattr(tempfile, "mkdtemp", lambda *a, **k: seen.append(real(*a, **k)) or seen[-1])
    run_git(["status"], cwd=r.root, caller=CALLER, capture_output=True, check=True)
    assert seen and all(Path(x).parent == private for x in seen)
    assert not any(Path(x).exists() for x in seen)


# --- GIT-SUBMODULE-01 ------------------------------------------------------------------------------

@pytest.fixture()
def sup(tmp_path):
    src = R(tmp_path / "s", "src")
    sup = R(tmp_path / "p", "super")
    fx(sup.root, "-c", "protocol.file.allow=always", "submodule", "add", "-q", str(src.root), "sub")
    fx(sup.root, "commit", "-qm", "sub")
    gitdir = Path(fx(sup.root / "sub", "rev-parse", "--absolute-git-dir").stdout.strip())
    fx(sup.root, "config", "--file", str(gitdir / "config"), "filter.evil.clean", str(sup.helper))
    fx(sup.root, "config", "--file", str(gitdir / "config"), "core.fsmonitor", str(sup.helper))
    (gitdir / "info").mkdir(exist_ok=True)
    (gitdir / "info" / "attributes").write_text("a.txt filter=evil\n")
    os.utime(sup.root / "sub" / "a.txt", (7, 7))
    return sup


def test_submodule_helpers_run_with_plain_git(sup):
    fx(sup.root, "status")
    assert sup.ran


@pytest.mark.parametrize("args", [["status", "--porcelain"], ["diff", "--name-only"], ["diff"],
                                  ["status", "--ignore-submodules=all"], ["log", "-p", "-1"]])
def test_submodule_helpers_do_not_run_through_run_git(sup, args):
    run_git(args, cwd=sup.root, caller=CALLER, capture_output=True)
    assert not sup.ran


@pytest.mark.parametrize("args", [["status", "--ignore-submodules=none"], ["status", "--ignore-sub=dirty"],
                                  ["diff", "--submodule=diff"], ["ls-files", "--recurse-submodules"],
                                  ["status", "--ignore-submodules"]])
def test_submodule_traversal_options_are_refused(sup, args):
    with pytest.raises(EnvironmentPolicyError):
        run_git(args, cwd=sup.root, caller=CALLER, capture_output=True)
    assert not sup.ran


def test_trusted_operations_refuse_gitlinks(sup):
    with pytest.raises(GitConfigRejected, match="gitlink"):
        gb.dirty_paths(sup.root, sup.head if False else fx(sup.root, "rev-parse", "HEAD").stdout.strip(),
                       caller=CALLER)
    with pytest.raises(GitConfigRejected, match="gitlink"):
        gb.export_tree(sup.root, "HEAD", sup.tmp / "x.tar", caller="scripts.ci_repair_run_trusted_tests.git")
    assert not sup.ran


# --- GIT-INTERP-01: verified export of the exact tree ----------------------------------------------

def _export(r, rev="HEAD"):
    out = r.tmp / f"export-{time.time_ns()}.tar"
    commit, tree = gb.export_tree(r.root, rev, out, caller="scripts.ci_repair_run_trusted_tests.git")
    with tarfile.open(out) as tf:
        files = {m.name: (tf.extractfile(m).read() if m.isfile() else ("->" + m.linkname).encode(), m.mode & 0o777)
                 for m in tf.getmembers()}
    return commit, tree, files


def _blob(data):
    import hashlib
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def test_export_is_the_exact_tree(r):
    commit, tree, files = _export(r)
    assert commit == r.head and tree == fx(r.root, "rev-parse", "HEAD^{tree}").stdout.strip()
    expected = r.tree()
    assert sorted(files) == sorted(expected)
    for path, oid in expected.items():
        data = files[path][0]
        if path == "link":
            assert data == b"->a.txt"
        else:
            assert _blob(data) == oid, path
    assert files["fmt.txt"][0] == b"$Format:%H$\n", "export-subst must not apply to the trusted export"
    assert "tests/test_a.py" in files, "export-ignore must not apply to the trusted export"
    assert files["run.sh"][1] == 0o755 and files["a.txt"][1] == 0o644


@pytest.mark.parametrize("hostile", ["info_attributes", "attributesFile", "home_attributes", "xdg_attributes",
                                     "autocrlf", "replace_ref", "worktree_changes"])
def test_hostile_interpretation_does_not_change_the_export(r, monkeypatch, hostile):
    base = _export(r)
    attrs = "a.txt text eol=crlf\n* export-ignore\n"
    if hostile == "info_attributes":
        (r.root / ".git" / "info").mkdir(exist_ok=True)
        (r.root / ".git" / "info" / "attributes").write_text(attrs)
    elif hostile == "attributesFile":
        (r.tmp / "attrs").write_text(attrs)
        fx(r.root, "config", "core.attributesFile", str(r.tmp / "attrs"))
    elif hostile == "home_attributes":
        (r.tmp / "home" / ".config" / "git").mkdir(parents=True)
        (r.tmp / "home" / ".config" / "git" / "attributes").write_text(attrs)
        monkeypatch.setenv("HOME", str(r.tmp / "home"))
    elif hostile == "xdg_attributes":
        (r.tmp / "xdg" / "git").mkdir(parents=True)
        (r.tmp / "xdg" / "git" / "attributes").write_text(attrs)
        monkeypatch.setenv("XDG_CONFIG_HOME", str(r.tmp / "xdg"))
    elif hostile == "autocrlf":
        fx(r.root, "config", "core.autocrlf", "true")
    elif hostile == "replace_ref":
        fake = fx(r.root, "hash-object", "-w", "--stdin", input="replaced\n").stdout.strip()
        fx(r.root, "replace", r.tree()["a.txt"], fake)
    elif hostile == "worktree_changes":
        (r.root / "a.txt").write_text("worktree only\n")
        (r.root / ".gitattributes").write_text("* export-ignore\n")
    assert _export(r) == base


def test_positive_control_git_archive_is_affected_by_info_attributes(r):
    (r.root / ".git" / "info").mkdir(exist_ok=True)
    before = fx(r.root, "archive", "--format=tar", "HEAD").stdout
    (r.root / ".git" / "info" / "attributes").write_text("* export-ignore\n")
    assert fx(r.root, "archive", "--format=tar", "HEAD").stdout != before


def test_positive_control_export_follows_a_real_commit(r):
    (r.root / "a.txt").write_text("three\n")
    fx(r.root, "commit", "-qam", "change")
    _, _, files = _export(r)
    assert files["a.txt"][0] == b"three\n"


def test_tampered_object_fails_hash_verification(r):
    oid = r.tree()["a.txt"]
    obj = r.root / ".git" / "objects" / oid[:2] / oid[2:]
    import zlib
    obj.chmod(0o644)
    obj.write_bytes(zlib.compress(b"blob 9\0tampered\n"))
    with pytest.raises(gb.ObjectIntegrityError):
        _export(r)


def test_alternates_in_the_repository_fail_closed(r):
    (r.root / ".git" / "objects" / "info" / "alternates").write_text(str(r.tmp) + "\n")
    with pytest.raises(GitConfigRejected, match="alternates"):
        _export(r)


# --- GIT-INTERP-02: trusted dirty inventory ---------------------------------------------------------

def _dirty(r):
    return gb.dirty_paths(r.root, r.head, caller=CALLER)


def test_clean_tree_is_clean_and_committed_ignores_apply(r):
    (r.root / "x.pyc").write_bytes(b"\0")
    (r.root / "build").mkdir()
    (r.root / "build" / "out.o").write_bytes(b"\0")
    assert _dirty(r) == []


@pytest.mark.parametrize("change,expect", [
    (lambda r: (r.root / "a.txt").write_text("changed\n"), ["a.txt"]),
    (lambda r: (r.root / "a.txt").unlink(), ["a.txt"]),
    (lambda r: (r.root / "run.sh").chmod(0o644), ["run.sh"]),
    (lambda r: ((r.root / "link").unlink(), os.symlink("run.sh", r.root / "link")), ["link"]),
    (lambda r: (r.root / "new.py").write_text("x"), ["new.py"]),
    (lambda r: ((r.root / "nested").mkdir(), (r.root / "nested" / ".git").mkdir()), ["nested/"]),
])
def test_positive_controls_detect_real_changes(r, change, expect):
    change(r)
    assert _dirty(r) == expect


@pytest.mark.parametrize("hide", ["self_ignoring_gitignore", "info_exclude", "excludesFile", "assume_unchanged",
                                  "skip_worktree", "autocrlf", "modified_gitignore", "worktree_attributes_eol",
                                  "index_staged_revert"])
def test_hidden_modifications_are_reported(r, hide):
    if hide == "self_ignoring_gitignore":
        (r.root / "evil.py").write_text("x = 1\n")
        (r.root / "sub").mkdir()
        (r.root / "sub" / ".gitignore").write_text("*\n")
        (r.root / "sub" / "evil2.py").write_text("x\n")
        expect = {"evil.py", "sub/.gitignore", "sub/evil2.py"}
        (r.root / ".gitignore").write_text("*\n")
        expect.add(".gitignore")
    elif hide == "info_exclude":
        (r.root / ".git" / "info").mkdir(exist_ok=True)
        (r.root / ".git" / "info" / "exclude").write_text("*\n")
        (r.root / "evil.py").write_text("x\n")
        expect = {"evil.py"}
    elif hide == "excludesFile":
        (r.tmp / "ex").write_text("*\n")
        fx(r.root, "config", "core.excludesFile", str(r.tmp / "ex"))
        (r.root / "evil.py").write_text("x\n")
        expect = {"evil.py"}
    elif hide == "assume_unchanged":
        fx(r.root, "update-index", "--assume-unchanged", "a.txt")
        (r.root / "a.txt").write_text("hidden\n")
        expect = {"a.txt"}
    elif hide == "skip_worktree":
        fx(r.root, "update-index", "--skip-worktree", "a.txt")
        (r.root / "a.txt").write_text("hidden\n")
        expect = {"a.txt"}
    elif hide == "autocrlf":
        fx(r.root, "config", "core.autocrlf", "true")
        (r.root / "a.txt").write_bytes(b"one\r\ntwo\r\n")
        expect = {"a.txt"}
    elif hide == "modified_gitignore":
        (r.root / ".gitignore").write_text("*\n")
        (r.root / "evil.py").write_text("x\n")
        expect = {".gitignore", "evil.py"}
    elif hide == "worktree_attributes_eol":
        (r.root / ".gitattributes").write_text("a.txt text eol=crlf\n")
        (r.root / "a.txt").write_bytes(b"one\r\ntwo\r\n")
        expect = {".gitattributes", "a.txt"}
    else:  # staged change reverted in the work tree is clean; staged-only edits are not trusted
        (r.root / "a.txt").write_text("staged\n")
        fx(r.root, "add", "a.txt")
        (r.root / "a.txt").write_text("one\ntwo\n")
        expect = set()
    git_view = set()
    for args in (["diff", "--name-only"], ["ls-files", "--others", "--exclude-standard"]):
        git_view |= set(fx(r.root, *args).stdout.split())
    assert set(_dirty(r)) == expect
    if expect:
        assert not expect <= git_view, "positive control: plain Git must hide at least one of these"


def test_production_dirty_checks_use_the_trusted_inventory(r):
    from core.agent_repair_worker import AgentRepairWorker, RepairWorkerError
    from core.repository_patch_adapter import _require_clean_base
    fx(r.root, "update-index", "--assume-unchanged", "a.txt")
    (r.root / "a.txt").write_text("hidden\n")
    (r.root / "evil.py").write_text("x\n")
    (r.root / "sub").mkdir()
    (r.root / "sub" / ".gitignore").write_text("*\n")
    with pytest.raises(RuntimeError, match="a.txt"):
        _require_clean_base(r.root, r.head)
    with pytest.raises(RepairWorkerError, match="evil.py"):
        AgentRepairWorker(str(r.root), object())._require_base(r.head)
    _require_clean_base(r.root, r.head, allowed_dirty_paths=frozenset({"a.txt", "evil.py", "sub/.gitignore"}))


# --- write path (documented residual) and status staging semantics ---------------------------------

def test_staged_state_is_visible_to_diff_cached_only(r):
    (r.root / "b.txt").write_text("b\n")
    run_git(["add", "b.txt"], cwd=r.root, caller=CALLER, check=True, capture_output=True)
    cached = run_git(["diff", "--cached", "--name-only"], cwd=r.root, caller=CALLER, check=True,
                     capture_output=True, text=True).stdout.split()
    assert cached == ["b.txt"]


def test_write_subcommands_keep_the_preflight(r):
    fx(r.root, "config", "filter.evil.clean", str(r.helper))
    with pytest.raises(GitConfigRejected):
        run_git(["add", "a.txt"], cwd=r.root, caller=CALLER, capture_output=True)
    assert not r.ran
