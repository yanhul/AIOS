"""Round-2 cutover regressions (offline reference, separate W process, fixture keys).

R1: a candidate whose history or cutoff was edited, with manifest, byte hash
    and logical head recomputed and an owner approval signed over it, must not
    reserve or commit: the entrypoint reconstructs the expected v3 state from
    an independent read-only v2 snapshot, not from the candidate's own claims.
R2: W must bind the exact approval at reserve time. A different (validly
    signed) approval cannot finish or recover the pending cutover, and regular
    W operations cannot resolve it.
"""
import os
from pathlib import Path
import shutil
import sqlite3
import time
import pytest
from core.vnext_anchor import AnchorDenied, FixtureAnchor
from core.vnext_ipc import IPCError
from core.vnext_ledger import Ledger
import scripts.dr_reset_ledger_cutover as cut
from scripts.dr_reset_ledger_migration_prepare import _json, _sha
from tests.dr_reset.test_public_writer import pilot, WriterFake, BEFORE, A  # noqa: F401
from tests.dr_reset.test_public_timon_receiver import graph_pilot  # noqa: F401
from tests.dr_reset.test_ledger_cutover import Env, _assert_committed, _kernel_after  # noqa: F401


@pytest.fixture
def env(graph_pilot, tmp_path):
    h, sub, b, plan, _ = graph_pilot
    e = Env(h, sub, b, plan, tmp_path, receipt=True)
    yield e
    e.close()


FORGERIES = {
    "history": "UPDATE events SET payload='{\"forged\":true}' WHERE seq=(SELECT min(seq) FROM events)",
    "cutoff": "UPDATE schema_guard SET launch_mode_cutoff=launch_mode_cutoff+1000",
}


def _forge(e, kind):
    """Rewrite the prepared candidate and recompute every self-declared digest."""
    forged = e.root / ("forged-" + kind)
    forged.mkdir(mode=0o700)
    db_path = forged / "ledger.sqlite"
    shutil.copyfile(e.candidate / "ledger.sqlite", db_path)
    os.chmod(db_path, 0o600)
    with sqlite3.connect(db_path, isolation_level=None) as db:
        db.execute(FORGERIES[kind])
        cutoff = Ledger.require_current(db)
        head = Ledger.state_digest(db)
    assert not any(Path(str(db_path) + s).exists() for s in ("-wal", "-shm"))
    assert head != e.manifest["candidate_head"]
    manifest = dict(e.manifest, candidate_head=head, launch_mode_cutoff=cutoff,
                    candidate_sha256=_sha(db_path.read_bytes()))
    fd = os.open(forged / "MANIFEST.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, (_json(manifest) + "\n").encode()); os.close(fd)
    approval = e.approval(new_head=head, launch_mode_cutoff=cutoff,
                          candidate_sha256=manifest["candidate_sha256"],
                          manifest_sha256=_sha((forged / "MANIFEST.json").read_bytes()))
    return forged, approval


def _v2_bytes(e):
    return {s: Path(str(e.target) + s).read_bytes() for s in ("", "-wal") if Path(str(e.target) + s).exists()}


# --- R1: forged rehashed candidate -------------------------------------------

@pytest.mark.parametrize("kind", sorted(FORGERIES))
def test_forged_rehashed_candidate_cannot_reserve_or_commit(env, kind):
    forged, approval = _forge(env, kind)
    before = _v2_bytes(env)
    with pytest.raises(cut.Hold):
        cut.cutover(env.target, forged, approval, witness_client=env.client,
                    principals=env.h.principals, store=env.h.ledger.store_id)
    assert env.w() == (env.pre, None)           # never reserved
    assert _v2_bytes(env) == before             # predecessor untouched
    paths = cut._paths(env.target)
    assert not paths["stage"].exists() and not paths["archive"].exists()


@pytest.mark.parametrize("kind", sorted(FORGERIES))
def test_forged_reservation_made_outside_entrypoint_cannot_be_published(env, kind):
    forged, approval = _forge(env, kind)
    env.client.reserve(approval)                # owner bypasses the entrypoint; W cannot reconstruct
    assert env.w() == (env.pre, approval["body"]["new_head"])
    before = _v2_bytes(env)
    with pytest.raises(cut.Hold):
        cut.recover(env.target, forged, approval, witness_client=env.client,
                    principals=env.h.principals, store=env.h.ledger.store_id)
    assert _v2_bytes(env) == before             # nothing published
    assert env.w() == (env.pre, approval["body"]["new_head"])  # W never cleared or finished


# --- R2: W binds the exact approval at reserve --------------------------------

def _reserved_then_crash(env, monkeypatch, approval):
    monkeypatch.setattr(cut.WitnessClient, "finish", lambda *a, **k: (_ for _ in ()).throw(IPCError("crash")))
    assert cut.cutover(env.target, env.candidate, approval, witness_client=env.client,
                       principals=env.h.principals, store=env.h.ledger.store_id)["status"] == "HOLD_RECONCILE"
    monkeypatch.undo()
    assert env.w() == (env.pre, env.manifest["candidate_head"])


@pytest.mark.parametrize("change", ["expires", "target"])
def test_different_approval_cannot_finish_or_recover(env, monkeypatch, change):
    original = env.approval()
    _reserved_then_crash(env, monkeypatch, original)
    if change == "expires":
        other = env.approval(expires=original["body"]["expires"] + 1)
    else:
        other = env.approval(target=_sha(_json({"target": "/elsewhere/ledger.sqlite"}).encode()))
    with pytest.raises(AnchorDenied):
        env.client.finish(other, env.manifest["candidate_head"])
    assert env.w() == (env.pre, env.manifest["candidate_head"])
    if change == "expires":
        with pytest.raises((cut.Hold, AnchorDenied)):
            env.run("recover", approval=other)
        assert env.w() == (env.pre, env.manifest["candidate_head"])
    # regular W operations cannot resolve a pending cutover either
    anchor = FixtureAnchor(env.h.anchor.filename)
    store = env.h.ledger.store_id
    with pytest.raises(AnchorDenied):
        anchor.verify(store, env.manifest["candidate_head"])
    with pytest.raises(AnchorDenied):
        anchor.finish(store, env.manifest["candidate_head"])
    assert env.w() == (env.pre, env.manifest["candidate_head"])
    # only the exact original approval reconciles, forward only
    assert env.run("recover", approval=original)["status"] == "RECONCILED_COMMITTED"
    _assert_committed(env)


def test_lost_acks_happy_path_with_exact_original_expired_approval(env, monkeypatch):
    original = env.approval(expires=int(time.time()) + 3)   # fixture value, not a default
    real = cut.WitnessClient.reserve
    def lost(self, approval):
        real(self, approval)
        raise IPCError("reserve ACK lost")
    monkeypatch.setattr(cut.WitnessClient, "reserve", lost)
    assert env.run(approval=original)["status"] == "HOLD_RECONCILE"
    monkeypatch.undo()
    while time.time() < original["body"]["expires"] + 0.2:
        time.sleep(0.1)
    real_finish = cut.WitnessClient.finish
    def lost_finish(self, approval, head):
        real_finish(self, approval, head)
        raise IPCError("finish ACK lost")
    monkeypatch.setattr(cut.WitnessClient, "finish", lost_finish)
    with pytest.raises(IPCError):
        env.run("recover", approval=original)
    monkeypatch.undo()
    assert env.w() == (env.manifest["candidate_head"], None)
    assert env.run("recover", approval=original)["status"] == "ALREADY_COMMITTED"
    _assert_committed(env)
    with pytest.raises((cut.Hold, AnchorDenied)):
        env.run("recover", approval=env.approval(expires=original["body"]["expires"] + 600))  # not the reserved one
