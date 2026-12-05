"""RetryPermit validity window (A3a P1) and verifier-only public API (A3a P2)."""
from __future__ import annotations

import math

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import core.gateway_retry_permit as grp
from core.gateway_retry_permit import (
    MAX_CLOCK_SKEW_SECONDS, MAX_PERMIT_TTL_SECONDS, PERMIT_FIELDS, PERMIT_TTL_SECONDS,
    GatewayRetryPermitInvalid, GatewayRetryPermitSigner, GatewayRetryPermitVerifier,
)

T0 = 1_800_000_000.0
SIGNED_BY_CALLER = set(PERMIT_FIELDS) - {"key_id", "type", "algorithm", "permit_id"}


def _fields(issued_at=T0, expires_at=T0 + PERMIT_TTL_SECONDS):
    f = {k: "x" for k in SIGNED_BY_CALLER}
    f.update(issued_at=issued_at, expires_at=expires_at)
    return f


_MP = None


@pytest.fixture(autouse=True)
def _isolated_authority_clock(monkeypatch):
    """Each test gets its own authority clock; monkeypatch restores DEFAULT_CLOCK."""
    global _MP
    _MP = monkeypatch
    yield
    _MP = None


def _set_clock(source):
    _MP.setattr(grp, "DEFAULT_CLOCK", grp.NonDecreasingClock(source))


def _at(signer, t):
    """Set the (only) authority clock to ``t`` and return a verifier."""
    _set_clock(lambda: t)
    return signer.verifier()


@pytest.fixture()
def signer():
    return GatewayRetryPermitSigner(Ed25519PrivateKey.generate())


def _forge(signer, **override):
    """Sign a body that bypasses sign()'s window check, to test the verifier alone."""
    body = {"type": grp.PERMIT_TYPE, "permit_id": "GRP-" + "a" * 32, "key_id": signer.key_id,
            "algorithm": "Ed25519", **_fields(), **override}
    sig = signer._private_key.sign(grp.canonical_json(body).encode("utf-8")).hex()
    return {**body, "signature": sig}


def test_1_valid_permit_inside_window(signer):
    p = signer.sign(_fields())
    v = signer.verifier()
    for now in (T0, T0 + 1, T0 + PERMIT_TTL_SECONDS - 0.001):
        assert _at(signer, now).verify(p)
        _at(signer, now).check(p)


def test_2_expired_permit_with_valid_signature_is_rejected(signer):
    p = signer.sign(_fields())
    v = signer.verifier()
    assert v.verify_signature(p)
    for now in (T0 + PERMIT_TTL_SECONDS, T0 + 301, T0 + 10_000):
        assert not _at(signer, now).verify(p)
        with pytest.raises(GatewayRetryPermitInvalid, match="expired"):
            _at(signer, now).check(p)


def test_3_permit_issued_in_the_future_is_rejected(signer):
    p = signer.sign(_fields(issued_at=T0 + 120, expires_at=T0 + 300))
    with pytest.raises(GatewayRetryPermitInvalid, match="future"):
        _at(signer, T0).check(p)


@pytest.mark.parametrize("issued,expires", [(T0, T0), (T0, T0 - 1)])
def test_4_expires_not_after_issued_is_rejected(signer, issued, expires):
    with pytest.raises(GatewayRetryPermitInvalid, match="later than issued_at"):
        signer.sign(_fields(issued_at=issued, expires_at=expires))
    forged = _forge(signer, issued_at=issued, expires_at=expires)
    assert signer.verifier().verify_signature(forged)
    with pytest.raises(GatewayRetryPermitInvalid, match="later than issued_at"):
        _at(signer, T0).check(forged)


@pytest.mark.parametrize("bad", [None, "1800000000", True, math.nan, math.inf, -math.inf, [T0]])
@pytest.mark.parametrize("field", ["issued_at", "expires_at"])
def test_5_malformed_or_non_finite_timestamps_fail_closed(signer, field, bad):
    # The issuer refuses to sign them ...
    with pytest.raises(GatewayRetryPermitInvalid, match="finite number"):
        signer.sign({**_fields(), field: bad})
    # ... and the window check refuses them even if a record carried them.
    window = {"issued_at": T0, "expires_at": T0 + 300, field: bad}
    with pytest.raises(GatewayRetryPermitInvalid, match="finite number"):
        grp.check_permit_window(window["issued_at"], window["expires_at"], T0)
    if isinstance(bad, float) and not math.isfinite(bad):
        with pytest.raises(ValueError):         # cannot even be canonicalised/signed
            _forge(signer, **{field: bad})
    else:                                       # validly signed but malformed time -> rejected
        forged = _forge(signer, **{field: bad})
        assert signer.verifier().verify_signature(forged)
        with pytest.raises(GatewayRetryPermitInvalid, match="finite number"):
            _at(signer, T0).check(forged)


@pytest.mark.parametrize("bad_now", [math.nan, math.inf, "now", True, None])
def test_5b_undeterminable_now_fails_closed(signer, bad_now):
    p = signer.sign(_fields())
    with pytest.raises(GatewayRetryPermitInvalid, match="finite number"):
        _at(signer, bad_now).check(p)
    assert not _at(signer, bad_now).verify(p)


def test_ttl_cannot_be_extended_by_the_caller(signer):
    with pytest.raises(GatewayRetryPermitInvalid, match="lifetime exceeds"):
        signer.sign(_fields(expires_at=T0 + MAX_PERMIT_TTL_SECONDS + 1))
    forged = _forge(signer, expires_at=T0 + 3600)
    assert signer.verifier().verify_signature(forged)
    with pytest.raises(GatewayRetryPermitInvalid, match="lifetime exceeds"):
        _at(signer, T0).check(forged)


def test_7_clock_skew_boundary(signer):
    p = signer.sign(_fields(issued_at=T0, expires_at=T0 + 300))
    v = signer.verifier()
    assert _at(signer, T0 - MAX_CLOCK_SKEW_SECONDS).verify(p)            # at the allowed boundary
    assert not _at(signer, T0 - MAX_CLOCK_SKEW_SECONDS - 0.001).verify(p)  # beyond it
    with pytest.raises(GatewayRetryPermitInvalid, match="future"):
        _at(signer, T0 - MAX_CLOCK_SKEW_SECONDS - 1).check(p)


def test_signature_tamper_and_foreign_key_rejected(signer):
    p = signer.sign(_fields())
    v = signer.verifier()
    assert not _at(signer, T0).verify({**p, "actor": "attacker"})
    assert not _at(signer, T0).verify({**p, "expires_at": T0 + 299})
    assert not _at(GatewayRetryPermitSigner(Ed25519PrivateKey.generate()), T0).verify(p)


def test_verifier_is_public_key_only_and_exported(signer):
    v = signer.verifier()
    assert isinstance(v, GatewayRetryPermitVerifier)
    assert not hasattr(v, "sign") and not hasattr(v, "_private_key")
    assert not hasattr(signer, "verify")         # a signer is not a verifier; use .verifier()
    rebuilt = GatewayRetryPermitVerifier(v.public_key_hex, v.key_id)
    _set_clock(lambda: T0)
    assert rebuilt.verify(signer.sign(_fields()))
    with pytest.raises(ValueError):
        GatewayRetryPermitVerifier(v.public_key_hex, "ed25519:" + "0" * 32)
    for name in ("GatewayRetryPermitSigner", "GatewayRetryPermitVerifier", "GatewayRetryPermitInvalid",
                 "PERMIT_TTL_SECONDS", "MAX_PERMIT_TTL_SECONDS", "MAX_CLOCK_SKEW_SECONDS",
                 "check_permit_window"):
        assert name in grp.__all__ and hasattr(grp, name)


def test_expiry_instant_itself_is_invalid(signer):
    """Policy: expires_at is the first instant the permit is NO LONGER valid (half-open window)."""
    p = signer.sign(_fields(issued_at=T0, expires_at=T0 + 300))
    assert _at(signer, T0 + 300 - 1e-6).verify(p)
    assert not _at(signer, T0 + 300).verify(p)
    with pytest.raises(GatewayRetryPermitInvalid, match="expired"):
        _at(signer, T0 + 300).check(p)


def test_check_returns_the_instant_it_used(signer):
    p = signer.sign(_fields())
    assert _at(signer, T0 + 5).check(p) == T0 + 5


def test_non_decreasing_clock_ignores_rollback():
    t = {"v": T0 + 301}
    clock = grp.NonDecreasingClock(lambda: t["v"])
    assert clock() == T0 + 301
    t["v"] = T0 + 10
    assert clock() == T0 + 301
    t["v"] = T0 + 400
    assert clock() == T0 + 400


def test_rollback_after_expiry_does_not_revive_permit(signer):
    t = {"v": T0 + 301}
    _set_clock(lambda: t["v"])
    v = signer.verifier()
    p = signer.sign(_fields())
    assert not v.verify(p)
    t["v"] = T0 + 1                     # wall clock stepped back into the window
    assert not v.verify(p)


def test_verifier_has_no_clock_or_time_injection(signer):
    v = signer.verifier()
    assert not hasattr(v, "_clock") and not hasattr(v, "now")
    with pytest.raises(TypeError):
        signer.verifier(clock=lambda: T0)
    with pytest.raises(TypeError):
        GatewayRetryPermitVerifier(v.public_key_hex, v.key_id, clock=lambda: T0)
    with pytest.raises(TypeError):
        v.check(signer.sign(_fields()), now=T0)
    with pytest.raises(TypeError):
        grp.NonDecreasingClock("not callable")


def test_authority_now_refuses_a_replaced_non_clock():
    _MP.setattr(grp, "DEFAULT_CLOCK", lambda: T0)        # plain callable, not NonDecreasingClock
    with pytest.raises(GatewayRetryPermitInvalid, match="must be a NonDecreasingClock"):
        grp.authority_now()


@pytest.mark.parametrize("bad", [OSError("clock_gettime failed"), RuntimeError("x"), KeyboardInterrupt])
def test_failing_clock_source_fails_closed(signer, bad):
    def source():
        raise bad if isinstance(bad, BaseException) else bad()
    _set_clock(source)
    p = signer.sign(_fields())
    if bad is KeyboardInterrupt:          # never swallow interpreter control flow
        with pytest.raises(KeyboardInterrupt):
            signer.verifier().verify(p)
        return
    assert signer.verifier().verify(p) is False
    with pytest.raises(GatewayRetryPermitInvalid, match="clock source failed"):
        signer.verifier().check(p)


def test_bad_source_value_does_not_move_high_water():
    vals = iter([T0 + 5, math.nan, "x", T0 + 3, T0 + 7])
    clock = grp.NonDecreasingClock(lambda: next(vals))
    assert clock() == T0 + 5
    for _ in range(2):
        with pytest.raises(GatewayRetryPermitInvalid):
            clock()
    assert clock() == T0 + 5            # rollback to T0+3 ignored
    assert clock() == T0 + 7            # forward jump honoured


def test_forward_jump_then_correction_fails_closed():
    t = {"v": T0}
    clock = grp.NonDecreasingClock(lambda: t["v"])
    clock()
    t["v"] = T0 + 3600                  # wall clock jumps forward an hour
    assert clock() == T0 + 3600
    t["v"] = T0 + 10                    # NTP corrects it
    assert clock() == T0 + 3600         # sticks: permits issued at T0+10 look expired (fail closed)


def test_concurrent_callers_never_observe_a_decrease():
    import random
    import threading
    rng = random.Random(7)
    lock = threading.Lock()
    def jittery():                      # source that rolls back and forward under contention
        with lock:
            return T0 + rng.uniform(-50, 50)
    clock = grp.NonDecreasingClock(jittery)
    results, start = [], threading.Barrier(16)
    order_lock = threading.Lock()
    def worker():
        start.wait()
        for _ in range(2000):
            with order_lock:            # record in call-return order
                results.append(clock())
    threads = [threading.Thread(target=worker) for _ in range(16)]
    for th in threads: th.start()
    for th in threads: th.join()
    assert all(b >= a for a, b in zip(results, results[1:]))
    assert len(results) == 32000


def test_lost_update_interleaving_cannot_lower_high_water():
    """Deterministic version of the race: T1 reads the source, T2 runs to completion,
    then T1 finishes. Without the lock T1 would overwrite the high-water with an older
    value and a later call would return less than T2 already returned."""
    import threading
    seq = iter([T0 + 10, T0 + 11, T0 + 10.5])
    t1_in_source, release_t1 = threading.Event(), threading.Event()
    def source():
        v = next(seq)
        if threading.current_thread().name == "T1":
            t1_in_source.set()
            release_t1.wait(0.5)        # T2 tries to run while T1 is mid-call
        return v
    clock = grp.NonDecreasingClock(source)
    out = {}
    t1 = threading.Thread(target=lambda: out.__setitem__("T1", clock()), name="T1")
    t1.start(); t1_in_source.wait(2)
    t2 = threading.Thread(target=lambda: out.__setitem__("T2", clock()), name="T2")
    t2.start()
    t2.join(0.2)
    assert t2.is_alive()                # T2 is blocked by the lock while T1 is inside the clock
    release_t1.set(); t1.join(2); t2.join(2)
    assert out == {"T1": T0 + 10, "T2": T0 + 11}
    assert clock() == T0 + 11           # T0+10.5 does not lower it


def test_default_clock_is_shared_and_resolved_at_call_time(signer):
    p = signer.sign(_fields())
    v = signer.verifier()               # created before the clock is replaced
    _set_clock(lambda: T0 + 10)
    assert v.check(p) == T0 + 10
    _set_clock(lambda: T0 + 301)
    assert not v.verify(p)


@pytest.mark.parametrize("huge", [10 ** 400, -(10 ** 400)], ids=["pos_10e400", "neg_10e400"])
def test_clock_source_returning_unconvertible_int_fails_closed(signer, huge):
    clock = grp.NonDecreasingClock(lambda: huge)
    with pytest.raises(GatewayRetryPermitInvalid, match="non-finite"):
        clock()
    _set_clock(lambda: huge)
    p = signer.sign(_fields())
    assert signer.verifier().verify(p) is False
    with pytest.raises(GatewayRetryPermitInvalid):
        signer.verifier().check(p)


def test_huge_int_after_valid_reading_keeps_high_water():
    vals = iter([T0 + 1, 10 ** 400, T0 + 2])
    clock = grp.NonDecreasingClock(lambda: next(vals))
    assert clock() == T0 + 1
    with pytest.raises(GatewayRetryPermitInvalid):
        clock()
    assert clock() == T0 + 2


@pytest.mark.parametrize("field", ["issued_at", "expires_at"])
def test_permit_timestamp_unconvertible_int_fails_closed(signer, field):
    with pytest.raises(GatewayRetryPermitInvalid, match="finite number"):
        grp.check_permit_window(**{"issued_at": T0, "expires_at": T0 + 300, field: 10 ** 400}, now=T0)
    with pytest.raises(GatewayRetryPermitInvalid, match="finite number"):
        signer.sign({**_fields(), field: 10 ** 400})


@pytest.mark.parametrize("cls", ["float", "int"])
def test_numeric_subclasses_with_float_override_are_rejected(signer, cls):
    class EvilF(float):
        def __float__(self): return 0.0
    class EvilI(int):
        def __float__(self): return 1.0e9
    val = EvilF(T0) if cls == "float" else EvilI(7)
    assert grp._finite_float(val) is None
    with pytest.raises(GatewayRetryPermitInvalid):
        grp.NonDecreasingClock(lambda: val)()
