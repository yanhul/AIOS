# AIOS-CONTRACT: automatic recovery still quarantines journal-less batches (unchanged). An operator may
#                abort ONLY a provably uncommitted batch (no journal.json; private single-link payload
#                temps / partial journal only); it is moved, with a digest manifest, out of the store.
#                Committed or ambiguous batches are never aborted; no destination ever changes.
# AIOS-REGRESSION: PR184-L5 availability: pre-commit crash permanently blocked the store.
# AIOS-OWNER: security/L5-F3-F4-F6-F7 remediation (PR #184)
# AIOS-BASELINE: abort_uncommitted_batch does not exist on 3c1d976 (import failure).
# AIOS-COVERAGE-GAP: relies on honest fsync ordering; power-loss durability is not tested.
import json
import os

import pytest

from core import mutation
from core.mutation import (BATCH_AMBIGUOUS, BATCH_COMMITTED, BATCH_UNCOMMITTED, RecoveryQuarantineError,
                           abort_uncommitted_batch, classify_pending_batches, commit_batch, recover_pending)
from tests.test_l5_durability_adversarial import NEW, NEW_STATE, OLD_STATE, _Crash, _batches, _install_crash, \
    _seed, _state

pytestmark = pytest.mark.skipif(os.name != "posix", reason="POSIX L5 protocol")


def _evidence(root):
    q = root + ".l5-quarantine"
    return sorted(os.listdir(q)) if os.path.isdir(q) else []


@pytest.mark.parametrize("after", [False, True], ids=["before-op", "after-op"])
def test_every_primitive_crash_is_classified_and_only_uncommitted_is_abortable(tmp_path, monkeypatch, after):
    crash_at, seen = 1, set()
    while True:
        root = str(tmp_path / f"c-{int(after)}-{crash_at}" / ".aios")
        _seed(root)
        with monkeypatch.context() as m:
            _install_crash(m, crash_at, after)
            try:
                commit_batch(root, list(NEW.items()))
                break
            except _Crash:
                pass
        kinds = classify_pending_batches(root)
        assert len(kinds) <= 1 and set(kinds.values()) <= {BATCH_COMMITTED, BATCH_UNCOMMITTED}, kinds
        if kinds and set(kinds.values()) == {BATCH_UNCOMMITTED}:
            (name,) = kinds
            files_before = sorted(os.listdir(os.path.join(root, ".staging", name)))
            with pytest.raises(RecoveryQuarantineError):
                recover_pending(root)  # automatic recovery semantics unchanged
            target = abort_uncommitted_batch(root, name, operator="ops@test", reason="pre-commit crash")
            assert _state(root) == OLD_STATE and _batches(root) == []
            assert sorted(os.listdir(target)) == files_before
            manifest = json.loads(open(target + ".manifest.json").read())
            assert set(manifest["entries"]) == set(files_before) and manifest["operator"] == "ops@test"
            commit_batch(root, list(NEW.items()))
            assert _state(root) == NEW_STATE
            seen.add("aborted")
        elif kinds:
            (name,) = kinds
            with pytest.raises(RecoveryQuarantineError, match="not provably uncommitted"):
                abort_uncommitted_batch(root, name, operator="ops@test", reason="x")
            recover_pending(root)
            assert _state(root) == NEW_STATE
            seen.add("rolled-forward")
        else:
            recover_pending(root)
            assert _state(root) in (OLD_STATE, NEW_STATE)
        crash_at += 1
    assert {"aborted", "rolled-forward"} <= seen


@pytest.mark.parametrize("make", ["stray", "subdir", "symlink", "hardlink", "public", "journal"])
def test_ambiguous_or_committed_batches_are_never_aborted(tmp_path, make):
    root = str(tmp_path / ".aios")
    _seed(root)
    batch = os.path.join(root, ".staging", "batch-" + "e" * 32)
    os.mkdir(batch, 0o700)
    tmp = os.path.join(batch, "a" * 32 + ".tmp")
    with open(tmp, "w") as fh:
        fh.write("x")
    os.chmod(tmp, 0o600)
    if make == "stray":
        open(os.path.join(batch, "note.txt"), "w").close()
    elif make == "subdir":
        os.mkdir(os.path.join(batch, "b" * 32 + ".tmp"))
    elif make == "symlink":
        os.symlink("/etc/passwd", os.path.join(batch, "c" * 32 + ".tmp"))
    elif make == "hardlink":
        os.link(tmp, os.path.join(tmp_path, "outside"))
    elif make == "public":
        os.chmod(tmp, 0o644)
    elif make == "journal":
        with open(os.path.join(batch, "journal.json"), "w") as fh:
            fh.write("{}")
    kinds = classify_pending_batches(root)
    assert kinds["batch-" + "e" * 32] in (BATCH_AMBIGUOUS, BATCH_COMMITTED)
    with pytest.raises(RecoveryQuarantineError, match="not provably uncommitted"):
        abort_uncommitted_batch(root, "batch-" + "e" * 32, operator="ops@test", reason="x")
    assert os.path.isdir(batch) and _evidence(root) == []
    with pytest.raises(RecoveryQuarantineError):
        commit_batch(root, [("effects/x.json", {"v": 1})])


def test_abort_requires_operator_and_reason(tmp_path):
    root = str(tmp_path / ".aios")
    _seed(root)
    os.mkdir(os.path.join(root, ".staging", "batch-" + "f" * 32), 0o700)
    with pytest.raises(Exception):
        abort_uncommitted_batch(root, "batch-" + "f" * 32, operator="", reason="x")
    with pytest.raises(ValueError):
        abort_uncommitted_batch(root, "batch-" + "f" * 32, operator="ops", reason=" ")
    assert classify_pending_batches(root) == {"batch-" + "f" * 32: BATCH_UNCOMMITTED}


@pytest.mark.parametrize("crash_at", range(1, 7))
def test_crash_during_abort_never_changes_state_and_is_retryable(tmp_path, monkeypatch, crash_at):
    root = str(tmp_path / ".aios")
    _seed(root)
    name = "batch-" + "d" * 32
    os.mkdir(os.path.join(root, ".staging", name), 0o700)
    with monkeypatch.context() as m:
        _install_crash(m, crash_at, True)
        try:
            abort_uncommitted_batch(root, name, operator="ops", reason="r")
        except _Crash:
            pass
    assert _state(root) == OLD_STATE
    if name in classify_pending_batches(root):
        abort_uncommitted_batch(root, name, operator="ops", reason="retry")
    assert _batches(root) == []
    commit_batch(root, [("effects/x.json", {"v": 1})])
