"""R4-H2: root bind-mounts caller-chosen sources, so a bind must never expose a host file that the caller
itself could not read (a 0644 file behind a 0700 directory). The supervisor checks every bind source with
the caller's own DAC (uid + groups, as sudo reported them) before it builds anything."""
import os
import shutil
import sys
import sysconfig
import tempfile
from pathlib import Path

import pytest

from core import sandbox_supervisor as sv
from core import worker_sandbox as ws

NOBODY = (65534, {65534})
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="lease and in-process supervisor need root")


@pytest.fixture
def behind_0700(tmp_path):
    """A world-readable file inside a directory only its owner may search (the H2 reproducer topology)."""
    top = Path(tempfile.mkdtemp(prefix=".r4h2-", dir=os.path.dirname(os.path.dirname(__file__))))
    os.chmod(top, 0o755)
    priv = top / "priv"
    priv.mkdir(mode=0o700)
    os.chmod(priv, 0o700)
    secret = priv / "secret"
    secret.write_text("R4-H2-SECRET")
    os.chmod(secret, 0o644)
    yield secret
    shutil.rmtree(top, ignore_errors=True)


def test_file_behind_a_0700_directory_is_refused_for_a_caller_who_cannot_search_it(behind_0700):
    with pytest.raises(sv.SandboxError, match="cannot search .*priv"):
        sv.check_bind_sources_caller_dac([[str(behind_0700), "/r/secret"]], NOBODY)


def test_unreadable_source_itself_is_refused(behind_0700):
    os.chmod(behind_0700.parent, 0o755)
    os.chmod(behind_0700, 0o600)
    with pytest.raises(sv.SandboxError, match="cannot read"):
        sv.check_bind_sources_caller_dac([[str(behind_0700), "/r/secret"]], NOBODY)


def test_public_runtime_paths_are_allowed_for_an_unprivileged_caller():
    stdlib = os.path.realpath(sysconfig.get_paths()["stdlib"])
    if any(os.stat(p).st_mode & 0o005 != 0o005 for p in [stdlib] + [str(x) for x in Path(stdlib).parents]):
        pytest.skip("this interpreter's stdlib is not world-readable here")
    sv.check_bind_sources_caller_dac([[stdlib, stdlib]], NOBODY)


def test_symlink_component_is_refused(tmp_path):
    os.chmod(tmp_path, 0o755)
    (tmp_path / "real").mkdir(mode=0o755)
    (tmp_path / "link").symlink_to(tmp_path / "real")
    for p in tmp_path.parents:
        if os.stat(p).st_mode & 0o001 == 0:
            pytest.skip("tmp_path has a non-searchable ancestor here")
    with pytest.raises(sv.SandboxError, match="symbolic links"):
        sv.check_bind_sources_caller_dac([[str(tmp_path / "link"), "/r"]], NOBODY)


def test_root_caller_is_not_restricted(behind_0700):
    sv.check_bind_sources_caller_dac([[str(behind_0700), "/r/secret"]], None)


def test_caller_identity_trusts_sudo_variables_only_when_sudo_is_the_parent(monkeypatch):
    if os.getuid() != 0:
        uid, gids = sv.caller_identity()
        assert uid == os.getuid() and os.getgid() in gids
        return
    env = {"SUDO_UID": "65534", "SUDO_GID": "65534"}
    # A root process that merely inherited SUDO_* (e.g. a `sudo pytest` session) is a root caller.
    assert sv.caller_identity(env, ppid=os.getpid()) is None
    monkeypatch.setattr(sv.os, "readlink", lambda p: "/usr/bin/sudo")
    uid, gids = sv.caller_identity(env, ppid=1)
    assert uid == 65534 and 65534 in gids
    with pytest.raises(sv.SandboxError):
        sv.caller_identity({}, ppid=1)


@needs_root
def test_supervisor_refuses_the_bind_before_building_anything(behind_0700, monkeypatch):
    """Reproducer (H2): before the fix the leased worker read the secret and status was ok."""
    from tests.f7_audit_support import leased_kw
    cfg = ws.build_config(run_token=ws.new_run_token(), **leased_kw(), stage_dir="/tmp",
                          binds=[[str(behind_0700), "/r/secret"]], argv_tail=["-c", "print(open('/r/secret').read())"],
                          timeout=20)
    monkeypatch.setattr(sv, "caller_identity", lambda: NOBODY)
    st = sv.supervise(sv.validate_config(cfg))
    assert st["ok"] is False and st["phase"] == "binds" and st["exit_code"] is None, st
    assert any("cannot search" in r and "priv" in r for r in st["reasons"]), st["reasons"]
