"""A1/A3/A4/A5 regression tests, ported to the b348ab2 ledger and trust-pin API, plus R1 (production gates).

b348ab2 replaced the hash-chained ledger (one file per nonce, content-checked) and trust_pin.verify_v2
(parse_v2 + HwmError + check_and_advance). Properties the new code still provides are tested directly;
properties it no longer provides locally (deleted-entry / snapshot detection) are tested at the production
verifier, which must refuse a ledger that is not rollback-protected (R1).

All marks, ledgers that declare protection, and keys here are test doubles / throwaway keys. Nothing
here is a durable store, an independent high-water mark, a production pin or a pin authority.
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
from core.eea.verify import verify
from tests.test_eea_supervisor import launches, repo, tpin, vctx  # noqa: F401
from tests.test_eea_trust import (
    NOW,
    IndependentHwmDouble,
    _prod_ev,
    _prod_ra_ctx,
    _pv,
    sign_pin_v2,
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


# ------------------------------------------------------------------ R1: production gates (reproducers on b348ab2)

def test_r1_production_refuses_v1_pin(vctx, tmp_path, monkeypatch):
    """R1 reproducer: at b348ab2 the production verifier returned ATTESTED for an unsigned v1 pin."""
    import dataclasses
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    v1 = tpin(vctx.repo.pin, environment="eea-production")
    ev = _prod_ev(vctx, p, p.ra(), trust_pin_digest=v1.digest)
    v = verify(ev, vctx.req, dataclasses.replace(p.anchors, pin=v1), production=True, now_ns=vctx.now,
               baseline=p.base, nonce_ledger=vctx.nonces)
    assert v.status == UNKNOWN and "v2" in v.reasons[0], v


def test_r1_production_refuses_v2_pin_with_non_independent_hwm(vctx, tmp_path, monkeypatch):
    import dataclasses

    from tests.test_eea_trust import v2_pin_for
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    local = v2_pin_for(vctx.req["repository_id"], vctx.repo.pin,
                       hwm=trust_pin.FileHighWaterMark(str(tmp_path / "hwm.json")))
    assert local.hwm_independent is False
    ev = _prod_ev(vctx, p, p.ra(), trust_pin_digest=local.digest)
    v = verify(ev, vctx.req, dataclasses.replace(p.anchors, pin=local), production=True, now_ns=vctx.now,
               baseline=p.base, nonce_ledger=vctx.nonces)
    assert v.status == UNKNOWN and "independent high-water mark" in v.reasons[0], v


def test_r1_production_refuses_local_nonce_ledger_and_replay_after_deletion(vctx, tmp_path, monkeypatch):
    """R1 reproducer: at b348ab2 deleting the ledger entries let the same evidence verify ATTESTED again."""
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    ev = _prod_ev(vctx, p, p.ra())
    v = _pv(vctx, p, ev, nonce_ledger=NonceLedger(_dir(tmp_path)))
    assert v.status == UNKNOWN and "rollback-protected" in v.reasons[0], v


def test_r1_v2_pin_independent_hwm_and_protected_ledger_attested_once(vctx, tmp_path, monkeypatch):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    ev = _prod_ev(vctx, p, p.ra())
    assert _pv(vctx, p, ev, nonce_ledger=vctx.nonces).status == ATTESTED
    assert _pv(vctx, p, ev, nonce_ledger=vctx.nonces).status == BLOCKED


def test_r1_no_test_double_reachable_from_core():
    """Nothing in core/ declares independence or rollback protection by default."""
    assert NonceLedger.rollback_protected is False
    assert trust_pin.FileHighWaterMark.independent is False
    src = "\n".join(p.read_text() for p in Path("core").rglob("*.py"))
    assert "IndependentHwmDouble" not in src and "RollbackProtectedLedgerDouble" not in src
    assert "rollback_protected = True" not in src and "independent = True" not in src


# ------------------------------------------------------------------ A1: local ledger properties

def _consume(args):
    d, nonce = args
    try:
        return NonceLedger(d).consume(nonce)
    except LedgerError as exc:
        return exc.status


def test_a1_concurrent_processes_exactly_one_winner(tmp_path):
    d = _dir(tmp_path)
    with mp.get_context("fork").Pool(16) as pool:
        r = pool.map(_consume, [(d, N)] * 96)
    assert r.count(True) == 1 and r.count(False) == 95, r


def test_a1_duplicate_nonce(tmp_path):
    led = NonceLedger(_dir(tmp_path))
    assert led.consume(N) is True and led.consume(N) is False and led.consumed(N) is True


def test_a1_crash_before_commit_leaves_nonce_unconsumed(tmp_path, monkeypatch):
    led = NonceLedger(_dir(tmp_path))
    real = os.link

    def die(src, dst):
        raise KeyboardInterrupt  # killed after the temp write, before link (commit point)
    monkeypatch.setattr(L.os, "link", die)
    with pytest.raises(KeyboardInterrupt):
        led.consume(N)
    monkeypatch.setattr(L.os, "link", real)
    assert led.consumed(N) is False and led.consume(N) is True


@pytest.mark.parametrize("tamper", ["modify", "partial", "symlink"])
def test_a1_entry_corruption_blocked(tmp_path, tamper):
    d = _dir(tmp_path)
    led = NonceLedger(d)
    led.consume(N)
    entry = Path(d, N)
    if tamper == "symlink":
        entry.unlink()
        entry.symlink_to("/etc/hostname")
    else:
        entry.write_text('{"nonce": "x"}' if tamper == "modify" else '{"no')
    assert _status(lambda: led.consumed(N)) == BLOCKED
    assert _status(lambda: led.consume(N)) == BLOCKED


def test_a1_local_limit_deleted_entry_or_restore_is_undetectable(tmp_path):
    """Documented limit of the b348ab2 ledger: deletion / snapshot restore cannot be seen locally. This is
    why the production verifier requires rollback_protected (test_r1_production_refuses_local_...)."""
    d = _dir(tmp_path)
    led = NonceLedger(d)
    snap = _dir(tmp_path, "snap")
    shutil.rmtree(snap)
    shutil.copytree(d, snap)
    assert led.consume(N)
    shutil.rmtree(d)
    shutil.copytree(snap, d)
    os.chmod(d, 0o700)
    assert led.consume(N) is True
    assert led.rollback_protected is False


# ------------------------------------------------------------------ A3: storage failure semantics

def test_a3_missing_ledger_directory_unknown(tmp_path):
    with pytest.raises(LedgerError) as e:
        NonceLedger(str(tmp_path / "absent"))
    assert e.value.status == UNKNOWN


@pytest.mark.parametrize("err", [errno.EROFS, errno.EIO, errno.ENOSPC, errno.EACCES])
def test_a3_write_failure_unknown(tmp_path, monkeypatch, err):
    led = NonceLedger(_dir(tmp_path))

    def fail(*a, **k):
        raise OSError(err, os.strerror(err))
    monkeypatch.setattr(L, "_write_excl", fail)
    assert _status(lambda: led.consume(N)) == UNKNOWN


def test_a3_storage_disappears_unknown(tmp_path):
    d = _dir(tmp_path)
    led = NonceLedger(d)
    shutil.rmtree(d)
    assert _status(lambda: led.consume(N)) == UNKNOWN


@pytest.mark.parametrize("err", [errno.EROFS, errno.EIO])
def test_a3_production_verifier_returns_unknown_verdict(vctx, tmp_path, monkeypatch, err):
    p = _prod_ra_ctx(vctx, tmp_path, monkeypatch)
    ev = _prod_ev(vctx, p, p.ra())

    def fail(*a, **k):
        raise OSError(err, os.strerror(err))
    monkeypatch.setattr(L, "_write_excl", fail)
    assert _pv(vctx, p, ev, nonce_ledger=vctx.nonces).status == UNKNOWN


# ------------------------------------------------------------------ A5: trust pin v2 (parse_v2 / load)

REPO, ANCH = 1, "a" * 64


@pytest.fixture
def pa():
    a = Signer(Ed25519PrivateKey.generate(), "pin-authority")  # throwaway
    hwm = IndependentHwmDouble()

    def check(raw, *, keys=None, high_water=hwm, repo_id=REPO, now=NOW):
        return trust_pin.parse_v2(raw, "file", authority_keys={a.key_id: a.public_key_hex} if keys is None else keys,
                                  hwm=high_water, now=now, repository_id=repo_id)
    return type("PA", (), {"a": a, "hw": hwm, "check": check})


def _pin(pa, **kw):
    return sign_pin_v2(pa.a, repository_id=REPO, anchors_sha256=ANCH, **kw)


def test_a5_valid_rotation_rollback_equivocation(pa):
    r1 = pa.check(_pin(pa))
    assert r1.status is None and r1.pin.hwm_independent is True
    old = _pin(pa)
    assert pa.check(_pin(pa, sequence=2)).status is None
    r = pa.check(old)
    assert r.status == BLOCKED and "rollback" in r.reasons[0]
    r = pa.check(_pin(pa, sequence=2, expires_at=NOW + 7200))
    assert r.status == BLOCKED and "equivocation" in r.reasons[0]


def test_a5_revoked_expired_bad_signature_wrong_repo(pa):
    assert pa.check(_pin(pa, revoked=[ANCH])).status == BLOCKED
    assert pa.check(_pin(pa, issued_at=NOW - 7200, expires_at=NOW - 1)).status == UNKNOWN
    doc = json.loads(_pin(pa))
    doc["anchors_sha256"] = "b" * 64
    assert pa.check(json.dumps(doc)).status == BLOCKED
    assert pa.check(_pin(pa), repo_id=2).status == BLOCKED


def test_a5_hwm_unavailable_unknown_and_absent_not_independent(pa):
    pa.hw.fail = "down"
    assert pa.check(_pin(pa)).status == UNKNOWN
    r = pa.check(_pin(pa), high_water=None)
    assert r.status is None and r.pin.hwm_independent is False   # accepted by the helper, refused by production


def test_a5_load_never_falls_back_to_v1(pa):
    """load(): a v2 pin without configured authority keys is UNKNOWN (no v1 fallback); require_v2 refuses v1."""
    env = {trust_pin.INLINE_ENV: _pin(pa)}
    assert trust_pin.load(env, repository_id=REPO, now=NOW).status == UNKNOWN
    v1 = json.dumps({"schema": trust_pin.SCHEMA, "repository_id": REPO, "environment": "eea-production",
                     "anchors_sha256": ANCH, "issued_at": NOW - 10, "expires_at": NOW + 3600})
    assert trust_pin.load({trust_pin.INLINE_ENV: v1}, repository_id=REPO, now=NOW, require_v2=True,
                          authority_keys={pa.a.key_id: pa.a.public_key_hex}).status == UNKNOWN


# ------------------------------------------------------------------ A4: who may mint a pin (code-level limits)

def test_a4_pin_signed_by_repo_admin_or_candidate_key_not_trusted(pa):
    """A key the repository owner or candidate controls is not in the out-of-band authority keyring."""
    admin = Signer(Ed25519PrivateKey.generate(), "repo-admin")
    raw = sign_pin_v2(admin, repository_id=REPO, anchors_sha256=ANCH)
    assert pa.check(raw).status in (UNKNOWN, BLOCKED)


def test_a4_authority_key_lost_or_unconfigured_unknown(pa):
    assert pa.check(_pin(pa), keys={}).status == UNKNOWN
