"""Round 5 / R4-H1: the root supervisor must never follow a symlink (or write through a hardlink) while it
builds sandbox bind mount points. Every test checks host state (content, inode, owner, mode, mtime, link
count, directory listing), not just the supervisor's ``ok`` flag."""
import copy
import ctypes
import hashlib
import os
import secrets
import shutil
import tempfile
from pathlib import Path

import pytest

from core import sandbox_supervisor as sv
from core import worker_sandbox as ws
from tests.f7_audit_support import leased_kw, sandbox_available

needs_sandbox = pytest.mark.skipif(not sandbox_available(), reason="needs root or sudo -n for the supervisor")
MARK = "R5-H1-WORKER-RAN"
VICTIM_CONTENT = b"ORIGINAL-CONTENT\n"


def snapshot(top):
    """Every object below ``top`` (lstat, never followed): identity, metadata and content."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
        for name in [""] + dirnames + filenames:
            p = os.path.join(dirpath, name) if name else dirpath
            st = os.lstat(p)
            rec = (st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink, st.st_mtime_ns,
                   st.st_size if not os.path.isdir(p) or os.path.islink(p) else None)
            if os.path.islink(p):
                rec += ("link", os.readlink(p))
            elif os.path.isfile(p):
                rec += ("sha256", hashlib.sha256(open(p, "rb").read()).hexdigest())
            out[os.path.relpath(p, top)] = rec
    return out


@pytest.fixture
def world():
    """Mirror the audit reproducer: attacker/victim live OUTSIDE /tmp, which is the pivot-root mountpoint."""
    # pytest's tmp_path is normally below /tmp. Mounting the sandbox tmpfs at /tmp would then hide the
    # victim and change the symlink-resolution topology, causing the baseline to stop before the exploit.
    # Put both trees in the checkout (same topology as the audit reproducer's W=docs/evidence directory).
    top = tempfile.mkdtemp(prefix=".r5h1-world-", dir=os.path.dirname(os.path.dirname(__file__)))
    os.chmod(top, 0o755)
    victim = os.path.join(top, "victim")
    os.mkdir(victim, 0o700)
    with open(os.path.join(victim, "target"), "wb") as fh:
        fh.write(VICTIM_CONTENT)
    atk = os.path.join(top, "atk")
    os.mkdir(atk, 0o755)
    yield {"tmp": top, "victim": Path(victim),
           "atk": Path(atk), "stage": "/tmp"}
    shutil.rmtree(top, ignore_errors=True)


def run(world, extra_binds, code=f"print({MARK!r})"):
    cfg = ws.build_config(run_token=ws.new_run_token(), **leased_kw(), stage_dir=world["stage"], binds=[],
                          argv_tail=["-c", code], timeout=20)
    cfg["ro_binds"] += [[str(s), d] for s, d in extra_binds]
    # stage_dir=/tmp exactly matches h1_bind_symlink_escape.py. The attacker/victim tree is outside
    # /tmp, so mounting the sandbox tmpfs cannot hide the host target from the symlink escape.
    before = snapshot(world["tmp"])
    r = ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=4096)
    after = snapshot(world["tmp"])
    assert after == before, "host filesystem changed while building the sandbox root"
    victim = world["victim"] / "target"
    assert victim.read_bytes() == VICTIM_CONTENT and os.lstat(victim).st_nlink >= 1
    return r


def refused(r, why):
    st = r["status"]
    assert st["ok"] is False and st["phase"] == "setup", st
    assert any(why in x for x in st["reasons"]), st["reasons"]
    assert MARK.encode() not in r["channel"], "worker program ran after a failed root build"
    assert st["exit_code"] is None


AUDIT_CHAIN = [("{atk}", "/a"), ("/dev/null", "/a/esc/target"), ("/dev/null", "/a/esc/created_by_root"),
               ("{atk}", "/a/esc/newdir/sub")]


def expand(world, binds):
    return [(s.format(**{k: str(v) for k, v in world.items()}), d) for s, d in binds]


@needs_sandbox
def test_audit_reproducer_chain_is_refused_and_host_untouched(world):
    os.symlink(world["victim"], world["atk"] / "esc")
    r = run(world, expand(world, AUDIT_CHAIN))
    refused(r, "Too many levels of symbolic links")
    assert sorted(os.listdir(world["victim"])) == ["target"]
    assert os.stat(world["victim"] / "target").st_uid == os.lstat(world["victim"]).st_uid


@needs_sandbox
def test_adverse_order_children_before_parent(world):
    os.symlink(world["victim"], world["atk"] / "esc")
    r = run(world, list(reversed(expand(world, AUDIT_CHAIN))))
    refused(r, "Too many levels of symbolic links")
    assert sorted(os.listdir(world["victim"])) == ["target"]


@needs_sandbox
def test_nested_symlink_chain_and_relative_escape(world):
    os.symlink("hop1", world["atk"] / "esc")
    os.symlink("hop2", world["atk"] / "hop1")
    os.symlink("../victim", world["atk"] / "hop2")
    r = run(world, expand(world, [("{atk}", "/a"), ("/dev/null", "/a/esc/target")]))
    refused(r, "Too many levels of symbolic links")


@needs_sandbox
def test_symlink_leaf_introduced_by_earlier_bind(world):
    os.symlink(world["victim"] / "target", world["atk"] / "leaf")
    os.symlink("/", world["atk"] / "rootlink")
    for dst in ("/a/leaf", "/a/rootlink/etc"):
        r = run(world, expand(world, [("{atk}", "/a"), ("/dev/null", dst)]))
        refused(r, "Too many levels of symbolic links")


@needs_sandbox
def test_symlink_introduced_by_second_level_bind(world):
    (world["atk"] / "d").mkdir()
    atk2 = Path(world["tmp"]) / "atk2"
    atk2.mkdir()
    os.symlink(world["victim"], atk2 / "esc")
    r = run(world, expand(world, [("{atk}", "/a"), (str(atk2), "/a/d"), ("/dev/null", "/a/d/esc/target"),
                                  ("{atk}", "/a/d/esc/newdir")]))
    refused(r, "Too many levels of symbolic links")
    assert sorted(os.listdir(world["victim"])) == ["target"]


@needs_sandbox
def test_hardlink_to_host_file_is_never_written(world):
    os.link(world["victim"] / "target", world["atk"] / "hl")
    ino = os.stat(world["victim"] / "target").st_ino
    r = run(world, expand(world, [("{atk}", "/a"), ("/dev/null", "/a/hl")]),
            code=f"import os; print({MARK!r}, os.path.getsize('/a/hl'))")
    # Mounting over the existing (read-only) entry is allowed; it must never be opened for writing.
    assert r["status"]["ok"] is True, r["status"]
    assert f"{MARK} 0".encode() in r["channel"]  # the worker sees /dev/null, not the host file
    assert os.stat(world["victim"] / "target").st_ino == ino


@needs_sandbox
def test_mountpoint_inside_earlier_bind_fails_closed(world):
    r = run(world, expand(world, [("{atk}", "/a"), ("/dev/null", "/a/newfile")]))
    refused(r, "Read-only file system")
    r = run(world, expand(world, [("{atk}", "/a"), ("{atk}", "/a/newdir/sub")]))
    refused(r, "Read-only file system")
    assert os.listdir(world["atk"]) == []


@needs_sandbox
def test_mountpoint_type_mismatch_fails_closed(world):
    (world["atk"] / "f").write_bytes(b"x")
    r = run(world, expand(world, [("{atk}", "/a"), ("{atk}", "/a/f")]))
    refused(r, "worker isolation failed")


@needs_sandbox
def test_legitimate_nested_binds_still_work_in_any_order(world):
    # Sources live in a world-readable tree so this test does not depend on R4-H2 (parent-DAC) behaviour.
    pub = tempfile.mkdtemp(prefix="r5h1-pub-", dir=world["tmp"])
    try:
        os.chmod(pub, 0o755)
        outer, inner = os.path.join(pub, "outer"), os.path.join(pub, "inner")
        os.makedirs(os.path.join(outer, "inner"), mode=0o755)
        os.makedirs(inner, mode=0o755)
        for path, text in ((os.path.join(inner, "m.txt"), "INNER"), (os.path.join(pub, "f"), "FILE")):
            with open(path, "w") as fh:
                fh.write(text)
            os.chmod(path, 0o644)
        before = snapshot(pub)
        code = f"print({MARK!r}, open('/o/inner/m.txt').read(), open('/f').read())"
        f = os.path.join(pub, "f")
        for binds in ([(outer, "/o"), (inner, "/o/inner"), (f, "/f")],
                      [(f, "/f"), (inner, "/o/inner"), (outer, "/o")]):
            r = run(world, binds, code=code)
            assert r["status"]["ok"] is True, r["status"]
            assert f"{MARK} INNER FILE".encode() in r["channel"]
        assert snapshot(pub) == before
    finally:
        shutil.rmtree(pub)


BAD_DSTS = ["/", "", "a", "/a/../b", "/a//b", "/a/", "/./a", "/a/.", "/dev", "/dev/x", "/scratch", "/scratch/x",
            "/tmp", "/tmp/x", "/a\0b", "/" + "x" * 256]


@pytest.mark.parametrize("dst", BAD_DSTS)
def test_validation_rejects_unsafe_destinations(dst):
    cfg = ws.build_config(run_token=ws.new_run_token(), uid=60001, lease_token="x" * 32, stage_dir="/tmp",
                          binds=[], argv_tail=["-c", "1"], timeout=10)
    good = copy.deepcopy(cfg)
    sv.validate_config(good)
    cfg["ro_binds"].append(["/dev/null", dst])
    with pytest.raises(sv.SandboxError):
        sv.validate_config(cfg)


def test_validation_rejects_duplicates_and_malformed_entries():
    base = ws.build_config(run_token=ws.new_run_token(), uid=60001, lease_token="x" * 32, stage_dir="/tmp",
                           binds=[], argv_tail=["-c", "1"], timeout=10)
    for extra in ([["/dev/null", "/x"], ["/dev/null", "/x"]], [["/dev/null"]], [["/dev/null", "/x", "y"]],
                  [["rel", "/x"]], [[1, "/x"]], ["/dev/null"]):
        cfg = copy.deepcopy(base)
        cfg["ro_binds"] += extra
        with pytest.raises(sv.SandboxError):
            sv.validate_config(cfg)


def test_missing_kernel_interface_fails_closed(monkeypatch):
    monkeypatch.setitem(sv._SYS_FDMOUNT, "openat2", 1023)  # unassigned syscall number: ENOSYS
    with pytest.raises(sv.SandboxError, match="lacks the fd-based mount API"):
        sv._openat2(sv._AT_FDCWD, "/", sv._O_PATH)


def test_openat2_refuses_symlinks_and_escapes(tmp_path):
    (tmp_path / "d").mkdir()
    os.symlink("/etc", tmp_path / "d" / "s")
    fd = os.open(tmp_path / "d", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for bad in ("s", "s/passwd", "../d", "/etc"):
            with pytest.raises(sv.SandboxError):
                sv._openat2(fd, bad, sv._O_PATH)
        os.close(sv._openat2(fd, ".", sv._O_PATH | os.O_DIRECTORY))
    finally:
        os.close(fd)
    assert ctypes.sizeof(sv._OpenHow) == 24 and ctypes.sizeof(sv._MountAttr) == 32
