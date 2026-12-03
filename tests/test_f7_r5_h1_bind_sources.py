"""Round 5 / R4-H1 follow-up: bind SOURCES. realpath() in the caller is only a string, not a trust boundary.
The supervisor must resolve each source exactly once (openat2, no symlinks), clone from that fd, and never
resolve the pathname again. Every e2e test checks the worker could not read root-only host content."""
import ctypes
import errno
import os
import shutil
import stat
import tempfile
from pathlib import Path

import pytest

from core import sandbox_supervisor as sv
from core import worker_sandbox as ws
from tests.f7_audit_support import leased_kw, sandbox_available

needs_sandbox = pytest.mark.skipif(not sandbox_available(), reason="needs root or sudo -n for the supervisor")
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="open_tree clone needs CAP_SYS_ADMIN in-process")
SECRET = "R5-H1-SRC-SECRET"
READ = ("import os\nfor p in ('/r/secret', '/r/sub/secret'):\n"
        "    print(p, open(p).read() if os.path.exists(p) else None)\n")


@pytest.fixture
def world():
    """Root-only ``priv/pub/secret`` (worker cannot reach it on the host) and an attacker-writable parent.
    Kept outside /tmp so stage_dir=/tmp cannot hide anything (same topology as the H1 reproducer)."""
    top = Path(tempfile.mkdtemp(prefix=".r5h1-src-", dir=os.path.dirname(os.path.dirname(__file__))))
    os.chmod(top, 0o755)
    pub = top / "priv" / "pub"
    pub.mkdir(parents=True)
    os.chmod(top / "priv", 0o700)
    os.chmod(pub, 0o755)
    (pub / "secret").write_text(SECRET)
    os.chmod(pub / "secret", 0o644)
    (pub / "sub").mkdir(mode=0o755)
    (pub / "sub" / "secret").write_text(SECRET)
    os.chmod(pub / "sub" / "secret", 0o644)
    atk = top / "attacker"
    (atk / "repo" / "sub").mkdir(parents=True)
    os.chmod(atk, 0o777)
    yield {"top": top, "pub": pub, "atk": atk}
    shutil.rmtree(top, ignore_errors=True)


def run_with_swap(binds, swap):
    """Build the config (caller-side realpath happens here), then ``swap()``, then run the supervisor."""
    cfg = ws.build_config(run_token=ws.new_run_token(), **leased_kw(), stage_dir="/tmp", binds=binds,
                          argv_tail=["-c", READ], timeout=20)
    swap()
    return ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=4096)


def fail_closed(r, why):
    assert SECRET.encode() not in r["channel"], f"worker read root-only host content: {r['channel']!r}"
    st = r["status"]
    assert st["ok"] is False and st["phase"] == "setup" and st["exit_code"] is None, st
    assert any(why in x for x in st["reasons"]), st["reasons"]
    assert r["channel"] == b"", "worker program ran after a failed root build"


@needs_sandbox
def test_control_without_swap_runs_and_sees_only_attacker_tree(world):
    r = run_with_swap([(str(world["atk"] / "repo"), "/r")], lambda: None)
    assert r["status"]["ok"] is True, r["status"]
    assert SECRET.encode() not in r["channel"]


@needs_sandbox
def test_source_leaf_swapped_for_symlink_after_caller_check_fails_closed(world):
    repo = world["atk"] / "repo"

    def swap():
        shutil.rmtree(repo)
        os.symlink(world["pub"], repo)
    fail_closed(run_with_swap([(str(repo), "/r")], swap), "Too many levels of symbolic links")


@needs_sandbox
def test_source_parent_swapped_for_symlink_after_caller_check_fails_closed(world):
    repo = world["atk"] / "repo"

    def swap():
        shutil.rmtree(repo)
        os.symlink(world["pub"], repo)  # repo/sub now resolves to priv/pub/sub
    fail_closed(run_with_swap([(str(repo / "sub"), "/r")], swap), "Too many levels of symbolic links")


@needs_sandbox
def test_relative_symlink_swap_fails_closed(world):
    repo = world["atk"] / "repo"

    def swap():
        shutil.rmtree(repo)
        os.symlink("../priv/pub", repo)
    fail_closed(run_with_swap([(str(repo), "/r")], swap), "Too many levels of symbolic links")


@needs_sandbox
def test_missing_source_fails_closed(world):
    repo = world["atk"] / "repo"
    fail_closed(run_with_swap([(str(repo), "/r")], lambda: shutil.rmtree(repo)), "No such file or directory")


@needs_sandbox
def test_magic_link_source_fails_closed(world):
    cfg = ws.build_config(run_token=ws.new_run_token(), **leased_kw(), stage_dir="/tmp", binds=[],
                          argv_tail=["-c", READ], timeout=20)
    cfg["ro_binds"].append(["/proc/self/root", "/r"])  # bypasses the caller's realpath on purpose
    fail_closed(ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=4096), "Too many levels of symbolic links")


# --- in-process: the fd that is cloned is the object that was checked ------------------------------------

class Recorder:
    """Wraps libc.syscall: records fd-mount syscalls and can inject one errno for one syscall name."""

    def __init__(self, real, fail=None, err=0):
        self.real, self.fail, self.err, self.calls = real, fail, err, []
        self.names = {nr: name for name, nr in sv._SYS_FDMOUNT.items()}

    def syscall(self, nr, *args):
        name = self.names.get(nr.value)
        if name:
            self.calls.append((name, args))
        if name and name == self.fail:
            ctypes.set_errno(self.err)
            return -1
        return self.real.syscall(nr, *args)

    def __getattr__(self, item):
        return getattr(self.real, item)


@needs_root
def test_clone_is_bound_to_the_opened_fd_not_the_pathname(world, monkeypatch):
    repo = world["atk"] / "repo"
    (repo / "MARK-ATTACKER").write_text("x")
    want = os.stat(repo)
    rec = Recorder(sv._LIBC)
    monkeypatch.setattr(sv, "_LIBC", rec)
    fd = sv._open_source(str(repo))
    try:
        os.rename(repo, world["atk"] / "moved")  # pathname now names a symlink to root-only content
        os.symlink(world["pub"], repo)
        clone = sv._clone_fd(fd, recursive=True)
    finally:
        os.close(fd)
    try:
        st = os.fstat(clone)
        assert (st.st_dev, st.st_ino) == (want.st_dev, want.st_ino)
        assert (st.st_dev, st.st_ino) != (os.stat(world["pub"]).st_dev, os.stat(world["pub"]).st_ino)
        d = os.open(".", os.O_RDONLY | os.O_DIRECTORY, dir_fd=clone)
        try:
            assert sorted(os.listdir(d)) == ["MARK-ATTACKER", "sub"]  # the opened directory, not priv/pub
        finally:
            os.close(d)
    finally:
        os.close(clone)
    trees = [a for n, a in rec.calls if n == "open_tree"]
    assert len(trees) == 1
    dirfd, path, flags = trees[0]
    assert path.value == b"" and flags.value & sv._AT_EMPTY_PATH and dirfd.value >= 0


@needs_root
def test_clone_source_resolves_the_pathname_exactly_once(world, monkeypatch):
    rec = Recorder(sv._LIBC)
    monkeypatch.setattr(sv, "_LIBC", rec)
    os.close(sv._clone_source(str(world["atk"] / "repo"), recursive=True))
    assert [n for n, _ in rec.calls] == ["openat2", "open_tree"]
    _, path, how, _ = rec.calls[0][1]
    assert path.value == str(world["atk"] / "repo").encode()
    resolve = how._obj  # the _OpenHow passed by reference
    assert resolve.resolve & sv._RESOLVE_NO_SYMLINKS and resolve.resolve & sv._RESOLVE_NO_MAGICLINKS
    assert resolve.flags & os.O_NOFOLLOW and resolve.flags & sv._O_PATH
    assert rec.calls[1][1][1].value == b""


@needs_root
@pytest.mark.parametrize("err", [errno.ELOOP, errno.ENOENT, errno.ENOSYS, errno.EPERM, errno.EBUSY])
@pytest.mark.parametrize("fail", ["openat2", "open_tree"])
def test_syscall_errors_fail_closed_without_pathname_fallback(world, monkeypatch, fail, err):
    rec = Recorder(sv._LIBC, fail=fail, err=err)
    monkeypatch.setattr(sv, "_LIBC", rec)
    with pytest.raises(sv.SandboxError):
        sv._clone_source(str(world["atk"] / "repo"), recursive=True)
    names = [n for n, _ in rec.calls]
    assert names == (["openat2"] if fail == "openat2" else ["openat2", "open_tree"]), names
    for name, args in rec.calls:  # the only pathname ever passed is the single openat2 resolution
        if name == "open_tree":
            assert args[1].value == b""


@needs_root
def test_trailing_symlink_and_non_canonical_sources_are_refused(world):
    os.symlink(world["pub"], world["atk"] / "link")
    for bad in (str(world["atk"] / "link"), str(world["atk"]) + "/repo/../repo", str(world["atk"]) + "/repo/",
                "relative/path", "/proc/self/root"):
        with pytest.raises(sv.SandboxError):
            os.close(sv._clone_source(bad, recursive=True))


def test_no_pathname_based_clone_helper_remains():
    assert not hasattr(sv, "_clone_tree")
    src = Path(sv.__file__).read_text()
    assert src.count('_fdsys("open_tree"') == 1
    assert "_AT_FDCWD), ctypes.c_char_p(src" not in src
