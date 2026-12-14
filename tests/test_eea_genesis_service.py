"""G1-G5 regression and adversarial tests: high-water mark genesis/recovery ceremonies, revocation-list
freshness witness, crash/uncertain writes, concurrent rotations, backend faults, production verifier
entrypoint (A2/A5).

All keys are throwaway test keys; all marks and ledgers that declare independence/rollback protection
are test doubles. Nothing here is a production pin, approver, custodian, mark or ledger.
"""
# ruff: noqa: F811 - pytest fixtures are imported from the existing EEA test modules
import json
import multiprocessing as mp
import os

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.eea import BLOCKED, UNKNOWN, trust_pin, verifier_service
from core.eea.canonical import digest, sha256_hex
from core.eea.signer import Signer
from core.eea.verify import verify
from tests.test_eea_supervisor import launches, repo, tpin, vctx  # noqa: F401
from tests.test_eea_trust import (
    NOW,
    IndependentHwmDouble,
    RollbackProtectedLedgerDouble,
    ceremony_signers,
    genesis_file_mark,
    sign_ceremony,
    sign_pin_v2,
    sign_revocations,
)

REPO, ANCH, ENV = 7, "a" * 64, "eea-production"


@pytest.fixture
def ctx(tmp_path):
    a = Signer(Ed25519PrivateKey.generate(), "pin-authority")
    keys = {a.key_id: a.public_key_hex}
    d = tmp_path / "mark"
    d.mkdir(mode=0o700)
    hw = trust_pin.FileHighWaterMark(str(d / "hwm.json"))

    def pin(**kw):
        return sign_pin_v2(a, repository_id=REPO, anchors_sha256=ANCH, **kw)

    def check(raw, mark=hw, **kw):
        return trust_pin.parse_v2(raw, "file", authority_keys=keys, hwm=mark, now=NOW, repository_id=REPO, **kw)

    def init(raw_ceremony, ck, mark=hw, **kw):
        kw.setdefault("now", NOW)
        return mark.initialize(raw_ceremony, ceremony_keys={s.key_id: s.public_key_hex for s in ck},
                               pin_authority_keys=keys, repository_id=REPO, environment=ENV, **kw)
    return type("C", (), {"a": a, "keys": keys, "hw": hw, "path": d / "hwm.json", "pin": pin, "check": check,
                         "init": init})


def _err(fn):
    try:
        fn()
    except trust_pin.HwmError as exc:
        return exc.status, str(exc)
    return None, ""


# ------------------------------------------------------------------ G1: genesis / missing / empty / deleted mark

def test_g1_first_pin_without_genesis_is_not_trusted(ctx):
    """Reproducer at 33b93d5: an absent FileHighWaterMark accepted whatever pin came first (any sequence,
    any previous digest) and recorded it."""
    r = ctx.check(ctx.pin())
    assert r.status == UNKNOWN and "ceremony" in r.reasons[0], r
    r = ctx.check(ctx.pin(sequence=5, previous_pin_digest="0" * 64))
    assert r.status == UNKNOWN and not ctx.path.exists()


def test_g1_empty_deleted_and_malformed_mark_unknown(ctx):
    raw = ctx.pin()
    genesis_file_mark(ctx.hw, raw, ctx.keys, REPO)
    assert ctx.check(raw).status is None
    ctx.path.unlink()                                   # deleted: indistinguishable from first use -> UNKNOWN
    assert ctx.check(raw).status == UNKNOWN
    fd = os.open(ctx.path, os.O_WRONLY | os.O_CREAT, 0o600)
    os.close(fd)                                        # emptied
    assert ctx.check(raw).status == UNKNOWN
    ctx.path.write_bytes(b'{"pin_digest":"' + b"a" * 64 + b'","sequence":1}')  # legacy / no ceremony digest
    assert ctx.check(raw).status == UNKNOWN


def test_g1_mark_file_permissions_and_symlink(ctx, tmp_path):
    raw = ctx.pin()
    genesis_file_mark(ctx.hw, raw, ctx.keys, REPO)
    os.chmod(ctx.path, 0o644)
    assert ctx.check(raw).status == UNKNOWN
    os.chmod(ctx.path, 0o600)
    real = tmp_path / "elsewhere.json"
    real.write_bytes(ctx.path.read_bytes())
    os.chmod(real, 0o600)
    ctx.path.unlink()
    ctx.path.symlink_to(real)
    assert ctx.check(raw).status == UNKNOWN


def test_g1_ceremony_seeds_exactly_one_pin(ctx):
    raw = ctx.pin()
    genesis_file_mark(ctx.hw, raw, ctx.keys, REPO)
    other = ctx.pin(expires_at=NOW + 1800)              # same sequence, different digest
    r = ctx.check(other)
    assert r.status == BLOCKED and "equivocation" in r.reasons[0], r
    r1 = ctx.check(raw)
    assert r1.status is None
    r = ctx.check(ctx.pin(sequence=2, previous_pin_digest="f" * 64))
    assert r.status == BLOCKED and "chain" in r.reasons[0]
    r = ctx.check(ctx.pin(sequence=3, previous_pin_digest=r1.pin.digest))
    assert r.status == UNKNOWN and "gap" in r.reasons[0]
    assert ctx.check(ctx.pin(sequence=2, previous_pin_digest=r1.pin.digest)).status is None
    assert ctx.check(raw).status == BLOCKED             # rollback


def test_g1_ceremony_threshold_and_separation_of_duties(ctx):
    raw = ctx.pin()
    dig = digest(json.loads(raw))
    ck = ceremony_signers()
    one = sign_ceremony(ck[:1], repository_id=REPO, pin_digest=dig)
    assert _err(lambda: ctx.init(one, ck))[0] == UNKNOWN                       # below threshold
    dup = json.loads(sign_ceremony(ck[:1], repository_id=REPO, pin_digest=dig))
    dup["approvals"] = dup["approvals"] * 2
    assert _err(lambda: ctx.init(json.dumps(dup), ck))[0] == UNKNOWN           # same approver twice
    alias = {"x1": ck[0].public_key_hex, "x2": ck[0].public_key_hex}
    st, why = _err(lambda: ctx.hw.initialize(sign_ceremony(ck, repository_id=REPO, pin_digest=dig), ceremony_keys=alias,
                                             pin_authority_keys=ctx.keys, repository_id=REPO, environment=ENV, now=NOW))
    assert st == UNKNOWN                                                       # one key under two ids
    mixed = [ck[0], ctx.a]                                                     # pin authority as approver
    st, why = _err(lambda: ctx.init(sign_ceremony(mixed, repository_id=REPO, pin_digest=dig), mixed))
    assert st == UNKNOWN and "separation" in why
    assert not ctx.path.exists()


def test_g1_ceremony_forgery_scope_staleness_replay(ctx):
    raw = ctx.pin()
    dig = digest(json.loads(raw))
    ck = ceremony_signers()
    doc = json.loads(sign_ceremony(ck, repository_id=REPO, pin_digest=dig))
    doc["sequence"] = 9
    assert _err(lambda: ctx.init(json.dumps(doc), ck))[0] == BLOCKED           # body altered after signing
    assert _err(lambda: ctx.init(sign_ceremony(ck, repository_id=REPO + 1, pin_digest=dig), ck))[0] == BLOCKED
    assert _err(lambda: ctx.init(sign_ceremony(ck, repository_id=REPO, pin_digest=dig, environment="eea-staging"),
                                 ck))[0] == BLOCKED
    stale = sign_ceremony(ck, repository_id=REPO, pin_digest=dig, issued_at=NOW - 7200, expires_at=NOW - 3601)
    assert _err(lambda: ctx.init(stale, ck))[0] == UNKNOWN
    outsider = ceremony_signers()
    assert _err(lambda: ctx.init(sign_ceremony(outsider, repository_id=REPO, pin_digest=dig), ck))[0] == UNKNOWN
    good = sign_ceremony(ck, repository_id=REPO, pin_digest=dig, ceremony_id="genesis-1")
    ctx.init(good, ck)
    st, why = _err(lambda: ctx.init(good, ck))
    assert st == BLOCKED and "already exists" in why                           # genesis over an existing mark
    assert ctx.check(raw).status is None


def test_g1_recovery_requires_ceremony_naming_current_state(ctx):
    raw = ctx.pin()
    genesis_file_mark(ctx.hw, raw, ctx.keys, REPO)
    r1 = ctx.check(raw)
    p2 = ctx.pin(sequence=2, previous_pin_digest=r1.pin.digest)
    assert ctx.check(p2).status is None
    d2 = digest(json.loads(p2))
    current = sha256_hex(ctx.path.read_bytes())
    ck = ceremony_signers()
    blind = sign_ceremony(ck, repository_id=REPO, pin_digest=d2, sequence=2, action="recovery")
    st, why = _err(lambda: ctx.init(blind, ck))
    assert st == BLOCKED and "current mark" in why                             # did not inspect the mark
    rec = sign_ceremony(ck, repository_id=REPO, pin_digest=d2, sequence=2, action="recovery",
                        prior_mark_digest=current, ceremony_id="recover-1")
    ctx.init(rec, ck)
    assert ctx.check(p2).status is None and ctx.check(raw).status == BLOCKED
    audit = [json.loads(x) for x in ctx.path.with_name("hwm.json.audit").read_bytes().splitlines()]
    assert [a["action"] for a in audit] == ["genesis", "recovery"] and audit[1]["prior_mark_digest"] == current
    st, why = _err(lambda: ctx.init(rec, ck))                                  # replayed ceremony
    assert st == BLOCKED
    # storage loss: recovery with prior null is allowed only when no mark exists
    ctx.path.unlink()
    assert ctx.check(p2).status == UNKNOWN
    lost = sign_ceremony(ck, repository_id=REPO, pin_digest=d2, sequence=2, action="recovery", ceremony_id="recover-2")
    ctx.init(lost, ck)
    assert ctx.check(p2).status is None


# ------------------------------------------------------------------ G2: restored snapshot vs revocation witness

def _rev(ctx, **kw):
    return sign_revocations(ctx.a, repository_id=REPO, **kw)


def test_g2_restored_snapshot_detected_by_fresh_revocation_minimum(ctx):
    raw = ctx.pin()
    genesis_file_mark(ctx.hw, raw, ctx.keys, REPO)
    r1 = ctx.check(raw, revocations_raw=_rev(ctx, min_sequence=1))
    assert trust_pin.production_pin_ok(r1.pin) is False                        # file mark never independent
    snap = ctx.path.read_bytes()
    assert ctx.check(ctx.pin(sequence=2, previous_pin_digest=r1.pin.digest)).status is None
    ctx.path.write_bytes(snap)                                                 # provider restores old snapshot
    r = ctx.check(raw, revocations_raw=_rev(ctx, min_sequence=2))
    assert r.status == BLOCKED and "minimum" in r.reasons[0]
    assert ctx.path.read_bytes() == snap                                       # refused pin did not advance


def test_g2_production_requires_list_naming_current_sequence():
    a = Signer(Ed25519PrivateKey.generate(), "pin-authority")
    keys = {a.key_id: a.public_key_hex}
    raw = sign_pin_v2(a, repository_id=REPO, anchors_sha256=ANCH)
    for mins, ok in ((0, False), (1, True)):
        r = trust_pin.parse_v2(raw, "f", authority_keys=keys, hwm=IndependentHwmDouble(), now=NOW, repository_id=REPO,
                               revocations_raw=sign_revocations(a, repository_id=REPO, min_sequence=mins))
        assert r.status is None and trust_pin.production_pin_ok(r.pin) is ok
    r = trust_pin.parse_v2(raw, "f", authority_keys=keys, hwm=IndependentHwmDouble(), now=NOW, repository_id=REPO,
                           revocations_raw=sign_revocations(a, repository_id=REPO, min_sequence=2))
    assert r.status == BLOCKED
    dig = digest(json.loads(raw))
    r = trust_pin.parse_v2(raw, "f", authority_keys=keys, hwm=IndependentHwmDouble(), now=NOW, repository_id=REPO,
                           revocations_raw=sign_revocations(a, repository_id=REPO, min_sequence=1, revoked=[dig]))
    assert r.status == BLOCKED                                                 # revoked current pin
    r = trust_pin.parse_v2(raw, "f", authority_keys=keys, hwm=IndependentHwmDouble(), now=NOW, repository_id=REPO,
                           revocations_raw="{not json")
    assert r.status == UNKNOWN                                                 # invalid list


# ------------------------------------------------------------------ G3: crash, uncertain write, concurrency

def test_g3_crash_before_rename_leaves_mark_unchanged(ctx, monkeypatch):
    raw = ctx.pin()
    genesis_file_mark(ctx.hw, raw, ctx.keys, REPO)
    r1 = ctx.check(raw)
    before = ctx.path.read_bytes()

    def crash(*a):
        raise OSError(5, "EIO")
    monkeypatch.setattr(trust_pin.os, "replace", crash)
    p2 = ctx.pin(sequence=2, previous_pin_digest=r1.pin.digest)
    assert ctx.check(p2).status == UNKNOWN and ctx.path.read_bytes() == before
    monkeypatch.undo()
    assert ctx.check(p2).status is None                                        # retry after crash is safe


def test_g3_uncertain_durability_is_unknown(ctx, monkeypatch):
    raw = ctx.pin()
    genesis_file_mark(ctx.hw, raw, ctx.keys, REPO)
    r1 = ctx.check(raw)
    real = trust_pin.os.fsync
    calls = []

    def dir_fsync_fails(fd):
        calls.append(fd)
        if len(calls) == 2:                                                    # directory fsync after rename
            raise OSError(5, "EIO")
        return real(fd)
    monkeypatch.setattr(trust_pin.os, "fsync", dir_fsync_fails)
    p2 = ctx.pin(sequence=2, previous_pin_digest=r1.pin.digest)
    r = ctx.check(p2)
    assert r.status == UNKNOWN and "uncertain" in r.reasons[0], r
    monkeypatch.undo()
    assert ctx.check(p2).status is None and ctx.check(raw).status == BLOCKED


def _rotate(args):
    path, raw, keys = args
    r = trust_pin.parse_v2(raw, "f", authority_keys=keys, hwm=trust_pin.FileHighWaterMark(path), now=NOW,
                           repository_id=REPO)
    return r.status


def test_g3_concurrent_rotations_one_winner(ctx):
    raw = ctx.pin()
    genesis_file_mark(ctx.hw, raw, ctx.keys, REPO)
    r1 = ctx.check(raw)
    rivals = [ctx.pin(sequence=2, previous_pin_digest=r1.pin.digest, expires_at=NOW + 600 + i) for i in range(24)]
    with mp.get_context("fork").Pool(12) as pool:
        out = pool.map(_rotate, [(str(ctx.path), x, ctx.keys) for x in rivals])
    assert out.count(None) == 1 and out.count(BLOCKED) == 23, out
    st = json.loads(ctx.path.read_bytes())
    assert st["sequence"] == 2 and st["pin_digest"] == digest(json.loads(rivals[out.index(None)]))


# ------------------------------------------------------------------ G4/G5: backend faults and incomplete requests

class _Broken:
    independent = True
    rollback_protected = True

    def check_and_advance(self, *a):
        raise ValueError("backend bug")

    def consumed(self, n):
        raise RuntimeError("backend bug")

    def consume(self, n):
        raise RuntimeError("backend bug")


def test_g4_mark_backend_exception_is_unknown():
    a = Signer(Ed25519PrivateKey.generate(), "pin-authority")
    r = trust_pin.parse_v2(sign_pin_v2(a, repository_id=REPO, anchors_sha256=ANCH), "f",
                           authority_keys={a.key_id: a.public_key_hex}, hwm=_Broken(), now=NOW, repository_id=REPO)
    assert r.status == UNKNOWN and r.pin is None


def test_g4_ledger_backend_exception_is_unknown_not_raised(vctx):
    """Reproducer at 33b93d5: a ledger backend raising anything but LedgerError/OSError escaped verify()."""
    from tests.test_eea_supervisor import _evidence
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    v = verify(ev, vctx.req, vctx.anchors, nonce_ledger=_Broken(), now_ns=vctx.now, production=False)
    assert v.status == UNKNOWN and "backend error" in v.reasons[0], v


def test_g5_incomplete_request_is_unknown_not_keyerror(vctx):
    from tests.test_eea_supervisor import _evidence
    ev = _evidence(vctx.repo.signer, vctx.req, now=vctx.now)
    for f in ("merge_base_sha", "run_id", "repository_id"):
        req = {k: v for k, v in vctx.req.items() if k != f}
        v = verify(ev, req, vctx.anchors, nonce_ledger=vctx.nonces, now_ns=vctx.now, production=False)
        assert v.status == UNKNOWN and "incomplete" in v.reasons[0]


# ------------------------------------------------------------------ A2/A5: production verifier entrypoint

def _svc(vctx, env, **kw):
    a = Signer(Ed25519PrivateKey.generate(), "pin-authority")
    now_s = vctx.now // 1_000_000_000
    raw = sign_pin_v2(a, repository_id=vctx.req["repository_id"], anchors_sha256=vctx.repo.pin,
                      issued_at=now_s - 10, expires_at=now_s + 3600)
    rev = sign_revocations(a, repository_id=vctx.req["repository_id"], min_sequence=1, issued_at=now_s - 10,
                           expires_at=now_s + 3600)
    args = {"env": env, "pin_raw": raw, "revocations_raw": rev, "authority_keys": {a.key_id: a.public_key_hex},
            "git_dir": vctx.repo.git_dir, "now_ns": vctx.now}
    args.update(kw)
    from tests.test_eea_supervisor import _evidence
    return verifier_service.production_verify(_evidence(vctx.repo.signer, vctx.req, now=vctx.now), vctx.req, **args)


def test_a2_shipped_registry_has_no_backend_and_every_call_is_unknown(vctx):
    assert verifier_service.PRODUCTION_BACKENDS == {} and verifier_service.STATUS == "NOT_AVAILABLE"
    v = _svc(vctx, {})
    assert v.status == UNKNOWN and "NOT_AVAILABLE" in v.reasons[0]
    env = {verifier_service.MARK_BACKEND_ENV: "IndependentHwmDouble",
           verifier_service.LEDGER_BACKEND_ENV: "RollbackProtectedLedgerDouble"}
    v = _svc(vctx, env)
    assert v.status == UNKNOWN and "not a registered production backend" in v.reasons[0]


def test_a2_missing_keys_pin_or_list_unknown(vctx):
    assert _svc(vctx, {}, authority_keys={}).status == UNKNOWN
    assert _svc(vctx, {}, revocations_raw=None).status == UNKNOWN
    assert _svc(vctx, {}, pin_raw=None).status == UNKNOWN
    from tests.test_eea_supervisor import _evidence
    req = {k: v for k, v in vctx.req.items() if k != "run_id"}
    v = verifier_service.production_verify(_evidence(vctx.repo.signer, vctx.req, now=vctx.now), req, env={},
                                           pin_raw="{}", revocations_raw="{}", authority_keys={"k": "00"},
                                           git_dir=vctx.repo.git_dir, now_ns=vctx.now)
    assert v.status == UNKNOWN and "incomplete" in v.reasons[0]


def test_a5_test_double_subclass_or_failing_factory_refused(vctx, monkeypatch, tmp_path):
    class Registered:
        independent = True

    class Sub(Registered):
        pass
    monkeypatch.setitem(verifier_service.PRODUCTION_BACKENDS, "m", (lambda env: Sub(), Registered))
    env = {verifier_service.MARK_BACKEND_ENV: "m", verifier_service.LEDGER_BACKEND_ENV: "m"}
    v = _svc(vctx, env)
    assert v.status == UNKNOWN and "unregistered type" in v.reasons[0]

    def down(env):
        raise ConnectionError("unreachable")
    monkeypatch.setitem(verifier_service.PRODUCTION_BACKENDS, "m", (down, Registered))
    v = _svc(vctx, env)
    assert v.status == UNKNOWN and "unavailable" in v.reasons[0]


def test_a5_wiring_reaches_pin_mark_anchors_and_verify(vctx, monkeypatch, tmp_path):
    """With doubles registered in-test only (never shipped), the entrypoint itself parses the raw pin, advances the
    mark, loads anchors and calls verify(production=True). Evidence bound to another pin is refused there."""
    monkeypatch.setattr("core.eea.verify.is_production_custody", lambda c: True)  # stands in for KMS custody only
    d = tmp_path / "pnl"
    d.mkdir(mode=0o700)
    hw = IndependentHwmDouble()
    led = RollbackProtectedLedgerDouble(str(d))
    monkeypatch.setitem(verifier_service.PRODUCTION_BACKENDS, "hwm", (lambda env: hw, IndependentHwmDouble))
    monkeypatch.setitem(verifier_service.PRODUCTION_BACKENDS, "led", (lambda env: led, RollbackProtectedLedgerDouble))
    env = {verifier_service.MARK_BACKEND_ENV: "hwm", verifier_service.LEDGER_BACKEND_ENV: "led"}
    v = _svc(vctx, env)
    assert hw.state is not None and hw.state[0] == 1                           # mark consulted by the entrypoint
    assert v.status == UNKNOWN and "not bound to the independent trust pin" in v.reasons[0], v  # inside verify()
    # a forged pin object cannot be supplied: the entrypoint takes bytes; a non-JSON object is malformed
    forged = trust_pin.TrustPin(1, "eea-production", ANCH, 0, 1, "f", "0" * 64, schema=trust_pin.SCHEMA_V2,
                                hwm_independent=True, revocation_checked=True, revocation_min_sequence=None)
    assert _svc(vctx, env, pin_raw=forged).status == UNKNOWN
