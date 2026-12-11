"""Adversarial L5 durability / crash-consistency regression tests.

Scope of evidence: these tests inject failures and abrupt process stops
(exceptions at every primitive step, real SIGKILL). They prove PROCESS-CRASH
behaviour only. They do not prove power-loss durability.
"""
import hashlib
import json
import multiprocessing
import os
import shutil
import signal
import stat
import subprocess
import sys
import textwrap

import pytest

from core import mutation
from core.mutation import (
    DurabilityError, RecoveryQuarantineError, StateConflictError,
    canonical_json, commit_batch, recover_pending,
)

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX L5 protocol")
ROOT_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _payload(obj):
    return (canonical_json(obj) + "\n").encode("utf-8")


def _read(path):
    with open(path, "rb") as fh:
        return fh.read()


def _batches(root):
    staging = os.path.join(root, ".staging")
    if not os.path.isdir(staging):
        return []
    return sorted(os.listdir(staging))


class _Crash(BaseException):
    """Abrupt stop: BaseException so no ``except Exception`` cleanup runs."""


OLD = {"effects/e.json": {"v": "old"}}
NEW = {"effects/e.json": {"v": "new"}, "events/ev.json": {"v": "event"}}


def _seed(root):
    commit_batch(root, list(OLD.items()))


def _state(root):
    out = {}
    for rel in NEW:
        path = os.path.join(root, rel)
        out[rel] = json.loads(_read(path)) if os.path.exists(path) else None
    return out


OLD_STATE = {"effects/e.json": {"v": "old"}, "events/ev.json": None}
NEW_STATE = {"effects/e.json": {"v": "new"}, "events/ev.json": {"v": "event"}}

PRIMITIVES = ("_fsync", "_replace", "_publish_journal", "_unlink", "_rmdir", "_mkdir")


def _install_crash(monkeypatch, crash_at, after):
    counter = {"n": 0}
    for name in PRIMITIVES:
        real = getattr(mutation, name)

        def wrapped(*args, _real=real, **kwargs):
            counter["n"] += 1
            if counter["n"] == crash_at and not after:
                raise _Crash(f"crash before primitive #{crash_at}")
            result = _real(*args, **kwargs)
            if counter["n"] == crash_at and after:
                raise _Crash(f"crash after primitive #{crash_at}")
            return result
        monkeypatch.setattr(mutation, name, wrapped)
    return counter


@posix_only
@pytest.mark.parametrize("after", [False, True], ids=["before-op", "after-op"])
def test_crash_at_every_primitive_is_all_or_nothing(tmp_path, monkeypatch, after):
    """Crash before/after every write-fsync, dir fsync, mkdir, rename, unlink, rmdir."""
    crash_at = 1
    outcomes = set()
    while True:
        root = str(tmp_path / f"case-{int(after)}-{crash_at}" / ".aios")
        _seed(root)
        with monkeypatch.context() as m:
            _install_crash(m, crash_at, after)
            try:
                commit_batch(root, list(NEW.items()))
                completed = True
            except _Crash:
                completed = False
        if completed:
            assert _state(root) == NEW_STATE and _batches(root) == []
            break
        try:
            recover_pending(root)
        except RecoveryQuarantineError:
            # Pre-commit-point crash: nothing published, evidence preserved.
            assert _state(root) == OLD_STATE, f"crash #{crash_at}: mixed state"
            assert _batches(root), "ambiguous batch must be preserved, not deleted"
            outcomes.add("quarantined-old")
        else:
            state = _state(root)
            assert state in (OLD_STATE, NEW_STATE), f"crash #{crash_at}: mixed state {state}"
            assert _batches(root) == []
            outcomes.add("old" if state == OLD_STATE else "rolled-forward")
            # Recovery is idempotent.
            recover_pending(root)
            assert _state(root) == state
        crash_at += 1
    assert crash_at > 10, "trace must cover the full protocol"
    assert "rolled-forward" in outcomes and "quarantined-old" in outcomes


@posix_only
def test_sigkill_after_commit_point_rolls_forward(tmp_path):
    root = str(tmp_path / ".aios")
    _seed(root)
    script = textwrap.dedent(f"""
        import os, signal, sys
        sys.path.insert(0, {ROOT_REPO!r})
        from core import mutation
        real = mutation._replace
        state = {{"n": 0}}
        def killer(src, dst):
            real(src, dst)
            state["n"] += 1
            if state["n"] == 1:
                os.kill(os.getpid(), signal.SIGKILL)
        mutation._replace = killer
        mutation.commit_batch({root!r}, [("effects/e.json", {{"v": "new"}}),
                                         ("events/ev.json", {{"v": "event"}})])
    """)
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True)
    assert proc.returncode == -signal.SIGKILL
    assert len(_batches(root)) == 1
    recover_pending(root)
    assert _state(root) == NEW_STATE
    assert _batches(root) == []


@posix_only
def test_sigkill_before_commit_point_is_quarantined(tmp_path):
    root = str(tmp_path / ".aios")
    _seed(root)
    script = textwrap.dedent(f"""
        import os, signal, sys
        sys.path.insert(0, {ROOT_REPO!r})
        from core import mutation
        def killer(src, dst):
            os.kill(os.getpid(), signal.SIGKILL)
        mutation._publish_journal = killer
        mutation.commit_batch({root!r}, [("effects/e.json", {{"v": "new"}})])
    """)
    proc = subprocess.run([sys.executable, "-c", script], capture_output=True)
    assert proc.returncode == -signal.SIGKILL
    with pytest.raises(RecoveryQuarantineError, match="no journal"):
        recover_pending(root)
    assert _state(root) == OLD_STATE
    with pytest.raises(RecoveryQuarantineError):
        commit_batch(root, [("effects/other.json", {"v": 1})])


def _journal_tmp_path(batch_dir, op):
    raw = op["tmp"]
    return raw if os.path.isabs(raw) else os.path.join(batch_dir, raw)


def _crash_after_commit_point(root, monkeypatch):
    """Leave a durable journal with no destination renamed."""
    _seed(root)
    with monkeypatch.context() as m:
        def crash(src, dst):
            raise _Crash("after journal")
        m.setattr(mutation, "_replace", crash)
        with pytest.raises(_Crash):
            commit_batch(root, list(NEW.items()))
    (batch,) = _batches(root)
    batch_dir = os.path.join(root, ".staging", batch)
    with open(os.path.join(batch_dir, "journal.json"), "rb") as fh:
        journal = json.loads(fh.read())
    return batch_dir, journal


@posix_only
def test_relative_v3_journal_survives_store_relocation(tmp_path, monkeypatch):
    old_root = str(tmp_path / "before" / ".aios")
    batch_dir, journal = _crash_after_commit_point(old_root, monkeypatch)
    assert journal["version"] == 3
    assert all(not os.path.isabs(op["tmp"]) for op in journal["ops"])
    assert all(not os.path.isabs(op["dest"]) for op in journal["ops"])

    new_root = str(tmp_path / "after" / ".aios")
    os.makedirs(os.path.dirname(new_root), exist_ok=True)
    os.rename(old_root, new_root)

    recover_pending(new_root)
    assert _state(new_root) == NEW_STATE
    assert _batches(new_root) == []


@posix_only
def test_staged_payload_tampering_is_quarantined(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    batch_dir, journal = _crash_after_commit_point(root, monkeypatch)
    tmp = _journal_tmp_path(batch_dir, journal["ops"][0])
    with open(tmp, "wb") as fh:
        fh.write(_payload({"v": "forged"}))
    with pytest.raises(RecoveryQuarantineError, match="staged payload digest mismatch"):
        recover_pending(root)
    assert _state(root) == OLD_STATE and os.path.isdir(batch_dir)


@posix_only
def test_second_op_tamper_prevents_any_partial_roll_forward(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    batch_dir, journal = _crash_after_commit_point(root, monkeypatch)
    with open(_journal_tmp_path(batch_dir, journal["ops"][1]), "wb") as fh:
        fh.write(b"tampered")
    with pytest.raises(RecoveryQuarantineError):
        recover_pending(root)
    # Validation is complete before the first write: op 0 was NOT applied.
    assert _state(root) == OLD_STATE


@posix_only
@pytest.mark.parametrize("mutate", ["digest", "dest", "noncanonical", "version", "extra-key", "delete"])
def test_journal_tampering_and_deletion_are_quarantined(tmp_path, monkeypatch, mutate):
    root = str(tmp_path / ".aios")
    batch_dir, journal = _crash_after_commit_point(root, monkeypatch)
    jpath = os.path.join(batch_dir, "journal.json")
    if mutate == "delete":
        os.unlink(jpath)
    else:
        if mutate == "digest":
            journal["ops"][0]["digest"] = hashlib.sha256(b"x").hexdigest()
            data = canonical_json(journal)
        elif mutate == "dest":
            journal["ops"][0]["dest"] = os.path.join(root, "effects", "victim.json")
            data = canonical_json(journal)
        elif mutate == "noncanonical":
            data = json.dumps(journal, indent=1)
        elif mutate == "version":
            journal["version"] = 1
            data = canonical_json(journal)
        else:
            journal["extra"] = True
            data = canonical_json(journal)
        with open(jpath, "w", encoding="utf-8") as fh:
            fh.write(data)
    with pytest.raises(RecoveryQuarantineError):
        recover_pending(root)
    assert _state(root) == OLD_STATE
    assert not os.path.exists(os.path.join(root, "effects", "victim.json"))
    assert os.path.isdir(batch_dir)


@posix_only
def test_destination_replaced_after_commit_point_is_quarantined(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    _crash_after_commit_point(root, monkeypatch)
    with open(os.path.join(root, "effects", "e.json"), "wb") as fh:
        fh.write(_payload({"v": "attacker"}))
    with pytest.raises(RecoveryQuarantineError, match="prior state"):
        recover_pending(root)


@posix_only
def test_destination_symlink_after_commit_point_is_quarantined(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    _crash_after_commit_point(root, monkeypatch)
    dest = os.path.join(root, "effects", "e.json")
    outside = tmp_path / "outside.json"
    outside.write_bytes(_payload({"v": "old"}))
    os.unlink(dest)
    os.symlink(outside, dest)
    with pytest.raises(StateConflictError):
        recover_pending(root)
    assert json.loads(outside.read_bytes()) == {"v": "old"}


@posix_only
def test_destination_deleted_after_commit_point_is_quarantined(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    _crash_after_commit_point(root, monkeypatch)
    os.unlink(os.path.join(root, "effects", "e.json"))
    with pytest.raises(RecoveryQuarantineError, match="prior state"):
        recover_pending(root)


@posix_only
def test_unexpected_file_in_batch_is_quarantined(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    batch_dir, _ = _crash_after_commit_point(root, monkeypatch)
    with open(os.path.join(batch_dir, "planted.tmp"), "w") as fh:
        fh.write("x")
    with pytest.raises(RecoveryQuarantineError, match="unexpected entry"):
        recover_pending(root)
    assert _state(root) == OLD_STATE


@posix_only
def test_orphan_batch_without_journal_blocks_all_commits(tmp_path):
    root = str(tmp_path / ".aios")
    _seed(root)
    orphan = os.path.join(root, ".staging", "batch-" + "e" * 32)
    os.mkdir(orphan, 0o700)
    with pytest.raises(RecoveryQuarantineError, match="no journal"):
        commit_batch(root, [("effects/x.json", {"v": 1})])
    assert os.path.isdir(orphan)
    assert not os.path.exists(os.path.join(root, "effects", "x.json"))


@posix_only
def test_symlinked_staging_directory_is_rejected(tmp_path):
    root = str(tmp_path / ".aios")
    _seed(root)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    os.rmdir(os.path.join(root, ".staging"))
    os.symlink(elsewhere, os.path.join(root, ".staging"))
    with pytest.raises(StateConflictError, match="staging directory"):
        commit_batch(root, [("effects/x.json", {"v": 1})])
    assert list(elsewhere.iterdir()) == []


@posix_only
def test_symlinked_batch_directory_is_rejected(tmp_path):
    root = str(tmp_path / ".aios")
    _seed(root)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir(mode=0o700)
    os.symlink(elsewhere, os.path.join(root, ".staging", "batch-" + "a" * 32))
    with pytest.raises(StateConflictError, match="journal batch"):
        recover_pending(root)


@posix_only
def test_symlinked_destination_parent_and_file_rejected(tmp_path):
    root = str(tmp_path / ".aios")
    _seed(root)
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    os.symlink(outside, os.path.join(root, "linked"))
    with pytest.raises(StateConflictError, match="parent"):
        commit_batch(root, [("linked/x.json", {"v": 1})])
    target = tmp_path / "target.json"
    target.write_text("{}")
    os.symlink(target, os.path.join(root, "effects", "s.json"))
    with pytest.raises(StateConflictError, match="single-link regular file"):
        commit_batch(root, [("effects/s.json", {"v": 1})])
    assert list(outside.iterdir()) == [] and target.read_text() == "{}"


@posix_only
def test_symlinked_store_root_rejected(tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o700)
    alias = tmp_path / "alias"
    alias.symlink_to(real, target_is_directory=True)
    with pytest.raises(StateConflictError, match="symlink"):
        commit_batch(str(alias), [("effects/x.json", {"v": 1})])
    assert list(real.iterdir()) == []


@posix_only
@pytest.mark.parametrize("rel", ["../x.json", "/abs.json", ".staging/x.json", "effects/../../x.json", "."])
def test_destination_traversal_and_staging_targets_rejected(tmp_path, rel):
    root = str(tmp_path / ".aios")
    with pytest.raises(StateConflictError):
        commit_batch(root, [(rel, {"v": 1})])
    assert not (tmp_path / "x.json").exists()


@posix_only
def test_journal_destination_into_staging_is_quarantined(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    batch_dir, journal = _crash_after_commit_point(root, monkeypatch)
    journal["ops"][0]["dest"] = os.path.join(root, ".staging", "x.json")
    with open(os.path.join(batch_dir, "journal.json"), "w") as fh:
        fh.write(canonical_json(journal))
    with pytest.raises(RecoveryQuarantineError, match="staging"):
        recover_pending(root)


@posix_only
def test_file_fsync_failure_is_fatal(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    _seed(root)

    def failing(fd):
        if stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(5, "EIO injected")
        return os.fsync(fd)
    monkeypatch.setattr(mutation, "_fsync", failing)
    with pytest.raises(DurabilityError, match="file fsync failed"):
        commit_batch(root, list(NEW.items()))
    monkeypatch.undo()
    assert _state(root) == OLD_STATE


@posix_only
def test_directory_fsync_failure_is_fatal_not_swallowed(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    _seed(root)

    def failing(fd):
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(22, "EINVAL: directory fsync unsupported")
        return os.fsync(fd)
    monkeypatch.setattr(mutation, "_fsync", failing)
    with pytest.raises(DurabilityError, match="directory fsync failed"):
        commit_batch(root, list(NEW.items()))


@posix_only
def test_directory_open_failure_is_fatal(tmp_path, monkeypatch):
    real_open = os.open

    def failing_open(path, flags, *args, **kwargs):
        if flags & os.O_DIRECTORY and str(path).endswith(".staging"):
            raise PermissionError(13, "EACCES injected")
        return real_open(path, flags, *args, **kwargs)
    monkeypatch.setattr(os, "open", failing_open)
    with pytest.raises(DurabilityError, match="cannot open directory"):
        commit_batch(str(tmp_path / ".aios"), [("effects/x.json", {"v": 1})])


@posix_only
def test_every_created_directory_and_rename_is_parent_fsynced(tmp_path, monkeypatch):
    root = str(tmp_path / "fresh" / ".aios")
    trace = []
    real_mkdir, real_replace, real_unlink, real_rmdir = (
        mutation._mkdir, mutation._replace, mutation._unlink, mutation._rmdir)
    real_fsync_dir = mutation._fsync_dir
    monkeypatch.setattr(mutation, "_mkdir", lambda p, m=0o777: (real_mkdir(p, m), trace.append(("mkdir", p)))[0])
    monkeypatch.setattr(mutation, "_replace", lambda s, d: (real_replace(s, d), trace.append(("rename", d)))[0])
    monkeypatch.setattr(mutation, "_unlink", lambda p: (real_unlink(p), trace.append(("unlink", p)))[0])
    monkeypatch.setattr(mutation, "_rmdir", lambda p: (real_rmdir(p), trace.append(("rmdir", p)))[0])
    monkeypatch.setattr(mutation, "_fsync_dir", lambda p: (real_fsync_dir(p), trace.append(("fsyncdir", p)))[0])
    commit_batch(root, [("effects/sub/e.json", {"v": 1})])
    for index, (op, path) in enumerate(trace):
        if op in ("mkdir", "rename", "unlink", "rmdir"):
            parent = os.path.dirname(path)
            later = [p for o, p in trace[index + 1:] if o == "fsyncdir"]
            assert parent in later, f"{op} {path} not followed by parent fsync"
    created = {p for o, p in trace if o == "mkdir"}
    assert os.path.join(root, ".staging") in created
    assert os.path.join(root, "effects", "sub") in created


@posix_only
def test_unsupported_platform_is_rejected(tmp_path, monkeypatch):
    monkeypatch.delattr(mutation.os, "O_DIRECTORY")
    with pytest.raises(DurabilityError, match="POSIX"):
        commit_batch(str(tmp_path / ".aios"), [("effects/x.json", {"v": 1})])


@posix_only
def test_group_writable_staging_rejected(tmp_path):
    root = str(tmp_path / ".aios")
    _seed(root)
    os.chmod(os.path.join(root, ".staging"), 0o777)
    with pytest.raises(StateConflictError, match="unsafe"):
        commit_batch(root, [("effects/x.json", {"v": 1})])


@posix_only
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root to chown")
def test_foreign_owned_batch_rejected(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    batch_dir, _ = _crash_after_commit_point(root, monkeypatch)
    os.chown(batch_dir, 65534, 65534)
    with pytest.raises(StateConflictError, match="ownership"):
        recover_pending(root)


def _cas_increment(root, n):
    counter = os.path.join(root, "effects", "counter.json")
    for _ in range(n):
        while True:
            with open(counter, "rb") as fh:
                current = json.loads(fh.read())

            def pre(_dir, expected=current):
                with open(counter, "rb") as fh:
                    if json.loads(fh.read()) != expected:
                        raise mutation.TransitionError("cas")
            try:
                commit_batch(root, [("effects/counter.json", {"n": current["n"] + 1})], precondition=pre)
                break
            except mutation.TransitionError:
                continue


@posix_only
def test_concurrent_commits_serialize_without_lost_updates(tmp_path):
    root = str(tmp_path / ".aios")
    commit_batch(root, [("effects/counter.json", {"n": 0})])
    ctx = multiprocessing.get_context("fork")
    procs = [ctx.Process(target=_cas_increment, args=(root, 10)) for _ in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
        assert p.exitcode == 0
    assert json.loads(_read(os.path.join(root, "effects", "counter.json"))) == {"n": 40}
    assert _batches(root) == []


def _recover_quietly(root, queue):
    try:
        recover_pending(root)
        queue.put("ok")
    except Exception as exc:  # pragma: no cover - reported to parent
        queue.put(repr(exc))


@posix_only
def test_concurrent_recovery_is_serialized_and_idempotent(tmp_path, monkeypatch):
    root = str(tmp_path / ".aios")
    _crash_after_commit_point(root, monkeypatch)
    ctx = multiprocessing.get_context("fork")
    queue = ctx.Queue()
    procs = [ctx.Process(target=_recover_quietly, args=(root, queue)) for _ in range(4)]
    for p in procs:
        p.start()
    for p in procs:
        p.join(60)
    results = [queue.get(timeout=5) for _ in procs]
    assert results == ["ok"] * 4
    assert _state(root) == NEW_STATE and _batches(root) == []


@posix_only
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0 or shutil.which("setpriv") is None,
                    reason="needs root + setpriv to drop to an unprivileged uid")
def test_commit_and_recovery_as_non_root_user():
    import pathlib
    import tempfile
    outer = pathlib.Path(tempfile.mkdtemp(prefix="aios-l5-nonroot-", dir="/tmp"))
    os.chmod(outer, 0o755)
    base = outer / "nobody"
    base.mkdir()
    os.chown(base, 65534, 65534)
    root = str(base / ".aios")
    script = textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {ROOT_REPO!r})
        from core.mutation import commit_batch, recover_pending
        commit_batch({root!r}, [("effects/e.json", {{"v": 1}})])
        recover_pending({root!r})
        print(open({root!r} + "/effects/e.json").read().strip())
    """)
    proc = subprocess.run(["setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
                           sys.executable, "-c", script], capture_output=True, text=True,
                          env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PYTHONDONTWRITEBYTECODE": "1"})
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == '{"v":1}'
    assert os.stat(root).st_uid == 65534
    shutil.rmtree(outer)
