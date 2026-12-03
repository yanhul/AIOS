"""Round 5 / R4-H1 nit: _child_dir creates a missing mount-point directory only on errno ENOENT, never by
matching the error message text."""
import errno
import os

import pytest

from core import sandbox_supervisor as sv


@pytest.fixture
def dirfd(tmp_path):
    fd = os.open(tmp_path, os.O_PATH | os.O_DIRECTORY)
    yield fd, tmp_path
    os.close(fd)


def first_call_raises(monkeypatch, exc):
    real, calls = sv._openat2, []

    def fake(*args, **kw):
        calls.append(args)
        if len(calls) == 1:
            raise exc
        return real(*args, **kw)
    monkeypatch.setattr(sv, "_openat2", fake)
    return calls


def test_sandbox_error_carries_the_syscall_errno(dirfd):
    fd, _ = dirfd
    with pytest.raises(sv.SandboxError) as info:
        sv._openat2(fd, "missing", sv._O_PATH)
    assert info.value.errno == errno.ENOENT


def test_enoent_with_unrecognised_message_text_still_creates(dirfd, monkeypatch):
    fd, top = dirfd
    first_call_raises(monkeypatch, sv.SandboxError("openat2: <localised text>", errno.ENOENT))
    os.close(sv._child_dir(fd, "new"))
    assert (top / "new").is_dir()


@pytest.mark.parametrize("err", [errno.EACCES, errno.ELOOP, errno.EXDEV, None])
def test_other_errno_with_enoent_like_text_is_not_treated_as_missing(dirfd, monkeypatch, err):
    fd, top = dirfd
    first_call_raises(monkeypatch, sv.SandboxError("openat2: No such file or directory", err))
    with pytest.raises(sv.SandboxError):
        sv._child_dir(fd, "new")
    assert not (top / "new").exists()


def test_symlink_component_is_refused_and_nothing_created(dirfd):
    fd, top = dirfd
    os.symlink("/", top / "esc")
    with pytest.raises(sv.SandboxError) as info:
        sv._child_dir(fd, "esc")
    assert info.value.errno == errno.ELOOP
    assert sorted(os.listdir(top)) == ["esc"]
