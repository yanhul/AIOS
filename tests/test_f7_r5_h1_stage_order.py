"""Round 5 / R4-H1 follow-up: every bind source is cloned BEFORE the stage tmpfs (or any bind) is mounted, so
mounting the sandbox root can never hide or re-route a source pathname. Independent of the fd-based source
opening (tests/test_f7_r5_h1_bind_sources.py): these sources contain no symlinks at all."""
import ctypes
import json
import os
import shutil
import tempfile
from pathlib import Path

import pytest

from core import sandbox_supervisor as sv
from core import worker_sandbox as ws
from tests.f7_audit_support import leased_kw, sandbox_available

needs_sandbox = pytest.mark.skipif(not sandbox_available(), reason="needs root or sudo -n for the supervisor")
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="builds a root in a forked root child")


def snapshot(top):
    out = {}
    for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
        for name in [""] + dirnames + filenames:
            p = os.path.join(dirpath, name) if name else dirpath
            st = os.lstat(p)
            out[os.path.relpath(p, top)] = (st.st_ino, st.st_mode, st.st_uid, st.st_nlink, st.st_mtime_ns,
                                            Path(p).read_bytes() if os.path.isfile(p) else None)
    return out


def put(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    os.chmod(path, 0o644)


@pytest.fixture
def world():
    top = Path(tempfile.mkdtemp(prefix=".r5h1-stage-", dir=os.path.dirname(os.path.dirname(__file__))))
    os.chmod(top, 0o755)
    stage = top / "stage"
    put(stage / "data" / "file", "STAGE-DATA")
    put(stage / "a" / "real" / "file", "HOST")         # host content at <stage>/a/real
    put(top / "other" / "real" / "file", "FROM-BIND1")  # what an earlier bind at /a would put there
    for d in (stage, stage / "data", stage / "a", stage / "a" / "real", top / "other", top / "other" / "real"):
        os.chmod(d, 0o755)
    yield {"top": top, "stage": stage}
    shutil.rmtree(top, ignore_errors=True)


def run(world, binds, code):
    cfg = ws.build_config(run_token=ws.new_run_token(), **leased_kw(), stage_dir=str(world["stage"]),
                          binds=binds, argv_tail=["-c", code], timeout=20)
    before = snapshot(world["top"])
    r = ws.run_sandboxed(cfg, stdin_bytes=b"", max_stdout=4096)
    assert snapshot(world["top"]) == before, "host filesystem changed while building the sandbox root"
    return r


@needs_sandbox
def test_source_under_stage_dir_is_the_host_object(world):
    r = run(world, [(str(world["stage"] / "data"), "/d")], "print(open('/d/file').read())")
    assert r["status"]["ok"] is True, r["status"]
    assert b"STAGE-DATA" in r["channel"]


@needs_sandbox
def test_stage_dir_itself_as_source_is_the_host_directory(world):
    r = run(world, [(str(world["stage"]), "/s")], "import os; print(sorted(os.listdir('/s')))")
    assert r["status"]["ok"] is True, r["status"]
    assert b"['a', 'data']" in r["channel"]


@needs_sandbox
def test_source_path_is_not_rerouted_through_an_earlier_bind(world):
    # Before: <stage>/a/real resolved through the sandbox root, i.e. through bind 1 (other -> /a).
    binds = [(str(world["top"] / "other"), "/a"), (str(world["stage"] / "a" / "real"), "/b")]
    r = run(world, binds, "print(open('/b/file').read(), open('/a/real/file').read())")
    assert r["status"]["ok"] is True, r["status"]
    assert b"HOST FROM-BIND1" in r["channel"]


@needs_root
def test_all_sources_are_cloned_before_the_first_mount(world):
    """Run the real _build_root in a forked child and record the order of the fd-mount syscalls."""
    cfg = ws.build_config(run_token=ws.new_run_token(), uid=60001, stage_dir=str(world["stage"]),
                          binds=[(str(world["top"] / "other"), "/a"), (str(world["stage"] / "data"), "/a/real")],
                          argv_tail=["-c", "1"], timeout=10)
    rd, wr = os.pipe()
    pid = os.fork()
    if pid == 0:  # pragma: no cover - child
        try:
            os.close(rd)
            names, real = {nr: n for n, nr in sv._SYS_FDMOUNT.items()}, sv._LIBC
            seq = []

            class Rec:
                def syscall(self, nr, *args):
                    n = getattr(nr, "value", nr)
                    seq.append(names.get(n, str(n)))
                    return real.syscall(nr, *args)

                def __getattr__(self, item):
                    return getattr(real, item)
            sv._LIBC = Rec()
            err = None
            try:
                sv._build_root(cfg)
            except BaseException as exc:  # noqa: B902
                err = f"{type(exc).__name__}: {exc}"
            os.write(wr, json.dumps({"seq": seq, "err": err}).encode())
        finally:
            os._exit(0)
    os.close(wr)
    data = b""
    while chunk := os.read(rd, 65536):
        data += chunk
    os.close(rd)
    os.waitpid(pid, 0)
    out = json.loads(data)
    assert out["err"] is None, out
    seq = out["seq"]
    first_mount = min(i for i, n in enumerate(seq) if n in ("move_mount", "fsopen"))
    clones = [i for i, n in enumerate(seq) if n == "open_tree"]
    assert len(clones) == len(cfg["ro_binds"]) + len(sv.DEVICES), seq
    assert max(clones) < first_mount, seq
    assert seq.count("move_mount") >= len(clones) + 1, seq  # stage + every clone attached
