"""Findings A1/A3/A5 (docs/F7_EEA_NONCE_LEDGER_REMEDIATION.md): nonce ledger rollback and storage
failure semantics, signed sequenced trust pin v2.

All high-water marks here are in-process test doubles and all keys are throwaway. Nothing here is a
durable store, a production pin or a pin authority.
"""
# ruff: noqa: F811 - pytest fixtures are imported from the existing EEA test modules
import errno
import json
import multiprocessing as mp
import os
import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.eea import ATTESTED, BLOCKED, UNKNOWN, trust_pin
from core.eea import ledger as L
from core.eea.ledger import LedgerError, NonceLedger
from core.eea.signer import Signer
from tests.test_eea_supervisor import launches, repo, vctx  # noqa: F401
from tests.test_eea_trust import (
    NOW,
    MemoryHighWaterMark,
    _prod_ev,
    _prod_ra_ctx,
    _pv,
    sign_pin_v2,
    sign_revocations,
)

N = "n" * 32


def _dir(tmp_path, name="l"):
    d = tmp_path / f"{name}-{os.urandom(3).hex()}"
    d.mkdir(mode=0o700)
    return str(d)


def _status(fn):
    try:
        return fn()
    except LedgerError as exc:
        return exc.status


# ------------------------------------------------------------------ A1: rollback / truncation / corruption

def test_a1_deleted_entry_is_detected_not_reconsumable(tmp_path):
    """A1 reproducer: deleting the consumed entry made the nonce consumable again (True)."""
    d = _dir(tmp_path)
    led = NonceLedger(d)
    assert led.consume("a" * 32) and led.consume("b" * 32)
    os.unlink(os.path.join(d, min(n for n in os.listdir(d) if not n.startswith("."))))
    assert _status(lambda: led.consume("a" * 32)) == BLOCKED


def test_a1_tail_truncation_and_snapshot_restore_detected_with_high_water(tmp_path):
    hw = MemoryHighWaterMark()
    d = _dir(tmp_path)
    led = NonceLedger(d, high_water=hw)
    assert led.consume("a" * 32)
    snap = _dir(tmp_path, "snap")
    shutil.rmtree(snap)
    shutil.copytree(d, snap)                       # backup taken here
    assert led.consume("b" * 32)
    shutil.rmtree(d)
    shutil.copytree(snap, d)                       # backup restore = consistent rollback
    os.chmod(d, 0o700)
    assert _status(lambda: led.consume("b" * 32)) == BLOCKED   # replay of "b" refused
    assert _status(lambda: led.consumed("b" * 32)) == BLOCKED


def test_a1_without_high_water_consistent_rollback_is_undetectable_and_flagged(tmp_path):
    """Documented limit: the chain alone cannot see a whole-directory restore; such a ledger is not
    rollback_protected and the production verifier refuses it (test_a1_production_requires_...)."""
    d = _dir(tmp_path)
    led = NonceLedger(d)
    assert led.rollback_protected is False
    assert led.consume("a" * 32)
    for n in os.listdir(d):
        os.unlink(os.path.join(d, n))
    assert led.consume("a" * 32) is True


def test_a1_production_requires_rollback_protected_ledger(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    ev = _prod_ev(vctx, p, p.ra())
    v = _pv(vctx, p, ev, nonce_ledger=NonceLedger(_dir(tmp_path)))
    assert v.status == UNKNOWN and "high-water" in v.reasons[0], v
    assert _pv(vctx, p, ev, nonce_ledger=vctx.nonces).status == ATTESTED
    assert _pv(vctx, p, ev, nonce_ledger=vctx.nonces).status == BLOCKED


def test_a1_production_snapshot_restore_then_resubmit_not_attested(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    d, snap = vctx.nonces.path, _dir(tmp_path, "snap")
    shutil.rmtree(snap)
    shutil.copytree(d, snap)
    ev = _prod_ev(vctx, p, p.ra())
    assert _pv(vctx, p, ev, nonce_ledger=vctx.nonces).status == ATTESTED
    shutil.rmtree(d)
    shutil.copytree(snap, d)
    os.chmod(d, 0o700)
    v = _pv(vctx, p, ev, nonce_ledger=vctx.nonces)
    assert v.status == BLOCKED and "rolled back" in v.reasons[0], v


@pytest.mark.parametrize("tamper", ["modify", "duplicate", "foreign_file", "partial"])
def test_a1_corruption_blocked(tmp_path, tamper):
    d = _dir(tmp_path)
    led = NonceLedger(d)
    led.consume("a" * 32)
    led.consume("b" * 32)
    first = os.path.join(d, "00000000.nonce")
    if tamper == "modify":
        e = json.loads(Path(first).read_text())
        e["nonce"] = "z" * 32
        Path(first).write_text(json.dumps(e))
    elif tamper == "duplicate":
        shutil.copy(first, os.path.join(d, "00000002.nonce"))
    elif tamper == "foreign_file":
        Path(d, "x").write_text("1")
    else:
        Path(first).write_text('{"seq": 0, "pre')
    assert _status(lambda: led.consumed("c" * 32)) == BLOCKED
    assert _status(lambda: led.consume("c" * 32)) == BLOCKED


def _consume(args):
    d, nonce = args
    try:
        return NonceLedger(d).consume(nonce)
    except LedgerError as exc:
        return exc.status


def test_a1_concurrent_consumers_exactly_one_winner(tmp_path):
    d = _dir(tmp_path)
    with mp.get_context("fork").Pool(16) as pool:
        r = pool.map(_consume, [(d, N)] * 96)
    assert r.count(True) == 1 and all(x is False for x in r if x is not True), r
    with mp.get_context("fork").Pool(16) as pool:
        r2 = pool.map(_consume, [(d, f"{i:032x}") for i in range(64)])
    assert r2.count(True) == 64
    led = NonceLedger(d)
    assert len(led._chain()[0]) == 65


def test_a1_duplicate_nonce(tmp_path):
    led = NonceLedger(_dir(tmp_path))
    assert led.consume(N) is True and led.consume(N) is False and led.consumed(N) is True


def test_a1_crash_before_commit_leaves_nonce_unconsumed(tmp_path, monkeypatch):
    d = _dir(tmp_path)
    led = NonceLedger(d)
    real = os.link

    def die(src, dst):
        raise KeyboardInterrupt  # killed after the temp write, before link (commit point)
    monkeypatch.setattr(L.os, "link", die)
    with pytest.raises(KeyboardInterrupt):
        led.consume(N)
    monkeypatch.setattr(L.os, "link", real)
    assert led.consumed(N) is False and led.consume(N) is True


def test_a1_crash_after_commit_before_high_water_rolls_forward(tmp_path):
    hw = MemoryHighWaterMark()
    led = NonceLedger(_dir(tmp_path), high_water=hw)
    assert led.consume("a" * 32)
    hw.fail_cas = ConnectionError("down")                      # entry committed, mark advance lost
    assert _status(lambda: led.consume(N)) == UNKNOWN          # outcome uncertain, not success
    hw.fail_cas = None
    assert led.consume(N) is False                              # committed: no blind retry succeeds
    assert hw.value[0] == 1                                     # mark rolled forward under lock


def test_a1_stale_temp_from_killed_writer_does_not_block(tmp_path):
    d = _dir(tmp_path)
    Path(d, f".tmp-00000000.nonce-{os.getpid()}").touch()
    assert NonceLedger(d).consume(N) is True


def test_a1_high_water_unavailable_or_malformed_unknown(tmp_path):
    hw = MemoryHighWaterMark()
    led = NonceLedger(_dir(tmp_path), high_water=hw)
    hw.fail = TimeoutError()
    assert _status(lambda: led.consume(N)) == UNKNOWN
    assert _status(lambda: led.consumed(N)) == UNKNOWN
    hw.fail, hw.value = None, ("x", "y")
    assert _status(lambda: led.consumed(N)) == UNKNOWN


def test_a1_high_water_sequence_rollback_and_concurrent_restore(tmp_path):
    hw = MemoryHighWaterMark()
    d = _dir(tmp_path)
    led = NonceLedger(d, high_water=hw)
    for i in range(3):
        led.consume(f"{i:032x}")
    hw.value = (0, hw.value[1])                     # mark rolled back below the chain head
    assert _status(lambda: led.consume(N)) == BLOCKED
    hw2 = MemoryHighWaterMark()
    led2 = NonceLedger(_dir(tmp_path), high_water=hw2)
    led2.consume("a" * 32)
    hw2.value = (5, "f" * 64)                       # another (forked/restored) writer advanced the mark
    assert _status(lambda: led2.consume(N)) == BLOCKED


def test_a1_entries_without_mark_blocked(tmp_path):
    d = _dir(tmp_path)
    NonceLedger(d).consume("a" * 32)
    assert _status(lambda: NonceLedger(d, high_water=MemoryHighWaterMark()).consume(N)) == BLOCKED


# ------------------------------------------------------------------ A3: storage failure semantics

def test_a3_missing_ledger_directory_is_ledger_error_unknown(tmp_path):
    with pytest.raises(LedgerError) as e:
        NonceLedger(str(tmp_path / "absent"))
    assert e.value.status == UNKNOWN


@pytest.mark.parametrize("err", [errno.EROFS, errno.EIO, errno.ENOSPC, errno.EACCES])
def test_a3_write_failure_unknown_never_success(tmp_path, monkeypatch, err):
    led = NonceLedger(_dir(tmp_path))

    def fail(*a, **k):
        raise OSError(err, os.strerror(err))
    monkeypatch.setattr(L, "_write_excl", fail)
    assert _status(lambda: led.consume(N)) == UNKNOWN


def test_a3_read_failure_unknown(tmp_path, monkeypatch):
    led = NonceLedger(_dir(tmp_path))

    def fail(_p):
        raise OSError(errno.EIO, "io")
    monkeypatch.setattr(L.os, "listdir", fail)
    assert _status(lambda: led.consumed(N)) == UNKNOWN


def test_a3_storage_disappears_unknown(tmp_path):
    d = _dir(tmp_path)
    led = NonceLedger(d)
    shutil.rmtree(d)
    assert _status(lambda: led.consume(N)) == UNKNOWN


@pytest.mark.parametrize("err", [errno.EROFS, errno.EIO])
def test_a3_verifier_returns_unknown_verdict_on_storage_failure(vctx, tmp_path, monkeypatch, err):
    """A3 reproducer: a read-only/failed ledger made verify() raise OSError instead of a verdict."""
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    ev = _prod_ev(vctx, p, p.ra())

    def fail(*a, **k):
        raise OSError(err, os.strerror(err))
    monkeypatch.setattr(L, "_write_excl", fail)
    v = _pv(vctx, p, ev, nonce_ledger=vctx.nonces)
    assert v.status == UNKNOWN, v


def test_a3_signer_refuses_on_ledger_failure(tmp_path, monkeypatch, vctx):
    from core.eea import signing
    from tests.test_eea_supervisor import _evidence
    from tests.test_eea_trust import _auth, _TestBackend
    backend, authz = _TestBackend(), Signer(Ed25519PrivateKey.generate(), "a")
    auth = signing.SigningAuthority(backend, authorizer_keys={authz.key_id: authz.public_key_hex},
                                    auth_ledger=NonceLedger(_dir(tmp_path)),
                                    evidence_nonce_ledger=NonceLedger(_dir(tmp_path)), production=False)
    u = {k: v for k, v in _evidence(vctx.repo.signer, vctx.req, now=vctx.now).items() if k != "signature"}
    u["supervisor_identity"] = {"key_id": backend.key_id, "code_digest": "x" * 64, "custody": backend.custody}
    monkeypatch.setattr(L, "_write_excl", lambda *a, **k: (_ for _ in ()).throw(OSError(errno.EIO, "io")))
    with pytest.raises(signing.SigningRefused, match="UNKNOWN"):
        auth.sign(u, _auth(authz, vctx.req))


# ------------------------------------------------------------------ A5: trust pin v2

REPO, ANCH = 1, "a" * 64


@pytest.fixture
def pa():
    a = Signer(Ed25519PrivateKey.generate(), "pin-authority")  # throwaway
    hw = MemoryHighWaterMark()

    def check(raw, *, rev=None, keys=None, high_water=hw, env="eea-production", repo_id=REPO, now=NOW):
        return trust_pin.verify_v2(raw, authority_keys={a.key_id: a.public_key_hex} if keys is None else keys,
                                   repository_id=repo_id, environment=env, high_water=high_water,
                                   revocations_raw=sign_revocations(a, repository_id=REPO) if rev is None else rev,
                                   now=now)
    return type("PA", (), {"a": a, "hw": hw, "check": check})


def _pin(pa, **kw):
    return sign_pin_v2(pa.a, repository_id=REPO, anchors_sha256=ANCH, **kw)


def test_a5_genesis_and_rotation_chain(pa):
    r1 = pa.check(_pin(pa))
    assert r1.status is None and r1.pin.sequence == 1 and r1.pin.rollback_protected
    assert pa.check(_pin(pa)).status is None                     # same pin again: same sequence, same digest
    r2 = pa.check(_pin(pa, sequence=2, previous_pin_digest=r1.pin.digest))
    assert r2.status is None and pa.hw.value == (2, r2.pin.digest)
    r3 = pa.check(_pin(pa, sequence=3, previous_pin_digest="0" * 64))
    assert r3.status == BLOCKED and "chain" in r3.reasons[0]   # interrupted/forged rotation


def test_a5_replay_old_pin_and_sequence_rollback_blocked(pa):
    r1 = pa.check(_pin(pa))
    old = _pin(pa)
    pa.check(_pin(pa, sequence=2, previous_pin_digest=r1.pin.digest))
    r = pa.check(old)
    assert r.status == BLOCKED and "rollback" in r.reasons[0]


def test_a5_same_sequence_different_digest_blocked(pa):
    pa.check(_pin(pa))
    r = pa.check(_pin(pa, expires_at=NOW + 7200))
    assert r.status == BLOCKED and "equivocation" in r.reasons[0]


def test_a5_revoked_and_min_sequence(pa):
    r1 = pa.check(_pin(pa))
    rev = sign_revocations(pa.a, repository_id=REPO, revoked=[r1.pin.digest])
    assert pa.check(_pin(pa), rev=rev).status == BLOCKED
    rev2 = sign_revocations(pa.a, repository_id=REPO, min_sequence=2)
    assert pa.check(_pin(pa), rev=rev2).status == BLOCKED


def test_a5_revocation_list_missing_stale_or_forged(pa):
    assert trust_pin.verify_v2(_pin(pa), authority_keys={pa.a.key_id: pa.a.public_key_hex}, repository_id=REPO,
                               environment="eea-production", high_water=pa.hw, revocations_raw=None,
                               now=NOW).status == UNKNOWN
    stale = sign_revocations(pa.a, repository_id=REPO, issued_at=NOW - 7200, expires_at=NOW - 3600)
    assert pa.check(_pin(pa), rev=stale).status == UNKNOWN
    other = Signer(Ed25519PrivateKey.generate(), "x")
    assert pa.check(_pin(pa), rev=sign_revocations(other, repository_id=REPO)).status == BLOCKED


def test_a5_expired_invalid_signature_wrong_scope(pa):
    assert pa.check(_pin(pa, issued_at=NOW - 7200, expires_at=NOW - 1)).status == UNKNOWN
    doc = json.loads(_pin(pa))
    doc["anchors_sha256"] = "b" * 64
    assert pa.check(json.dumps(doc)).status == BLOCKED                        # invalid signature
    forger = Signer(Ed25519PrivateKey.generate(), "forger")
    assert pa.check(sign_pin_v2(forger, repository_id=REPO, anchors_sha256=ANCH)).status == BLOCKED
    assert pa.check(_pin(pa), repo_id=2).status == BLOCKED
    assert pa.check(_pin(pa, environment="eea-staging")).status == BLOCKED
    assert pa.check(_pin(pa), keys={}).status == UNKNOWN                      # no independent authority


def test_a5_high_water_unavailable_lost_or_absent(pa):
    pa.hw.fail = ConnectionError()
    assert pa.check(_pin(pa)).status == UNKNOWN
    pa.hw.fail = None
    r1 = pa.check(_pin(pa))
    lost = MemoryHighWaterMark()                                              # snapshot restore of the mark
    assert pa.check(_pin(pa, sequence=2, previous_pin_digest=r1.pin.digest), high_water=lost).status == UNKNOWN
    assert pa.check(_pin(pa), high_water=None).status == UNKNOWN


def test_a5_production_verifier_refuses_v1_pin(vctx, tmp_path, monkeypatch):
    """A5 reproducer: an unsigned v1 pin (no sequence) was accepted by the production verifier."""
    import dataclasses

    from tests.test_eea_supervisor import tpin
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    v1 = tpin(vctx.repo.pin, environment="eea-production")
    anchors = dataclasses.replace(p.anchors, pin=v1)
    ev = _prod_ev(vctx, p, p.ra(), trust_pin_digest=v1.digest)
    from core.eea.verify import verify
    v = verify(ev, vctx.req, anchors, production=True, now_ns=vctx.now, baseline=p.base, nonce_ledger=vctx.nonces)
    assert v.status == UNKNOWN and "v2" in v.reasons[0], v
