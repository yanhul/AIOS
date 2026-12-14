"""Independent review of the F1 revocation-freshness fix (docs/F7_EEA_F1_INDEPENDENT_REVIEW.md).

Throwaway keys, isolated temp storage, FileHighWaterMark; "restart" = a fresh object on the same storage.
"""
import json
import multiprocessing as mp

import pytest

from core.eea import BLOCKED, UNKNOWN, trust_pin
from core.eea.canonical import digest
from tests.test_eea_g1_g3_adversarial import REPO, State, _genesis
from tests.test_eea_trust import NOW, sign_revocations


@pytest.fixture
def st(tmp_path):
    s = State(tmp_path)
    s.raw1 = _genesis(s)
    s.d1 = digest(json.loads(s.raw1))
    return s


def _rev_state(st):
    return json.loads(st.mark.read_bytes())["revocations"]


def test_p1_p5_newer_list_advances_same_list_after_restart_ok(st):
    l1 = st.rev(min_sequence=1, issued_at=NOW - 60)
    assert st.check(st.raw1, revocations_raw=l1).status is None
    assert _rev_state(st)["issued_at"] == NOW - 60
    assert st.check(st.raw1, revocations_raw=l1).status is None                   # restart, same list
    l2 = st.rev(min_sequence=1, issued_at=NOW - 30)
    assert st.check(st.raw1, revocations_raw=l2).status is None
    assert _rev_state(st) == {"issued_at": NOW - 30, "digest": digest(json.loads(l2))}
    assert st.check(st.raw1, revocations_raw=l1).status == BLOCKED                # older after newer
    other = st.rev(min_sequence=1, issued_at=NOW - 30, revoked=["e" * 64])
    assert st.check(st.raw1, revocations_raw=other).status == BLOCKED             # same issued_at, other list


@pytest.mark.parametrize("bad", ["signature", "scope", "stale", "future", "untrusted_key"])
def test_p6_p8_rejected_lists_never_advance_mark(st, bad):
    assert st.check(st.raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60)).status is None
    before = st.mark.read_bytes()
    if bad == "signature":
        doc = json.loads(st.rev(min_sequence=1, issued_at=NOW - 10))
        doc["revoked_pin_digests"] = [st.d1]
        lst = json.dumps(doc)
    elif bad == "scope":
        lst = sign_revocations(st.a, repository_id=REPO + 1, min_sequence=1, issued_at=NOW - 10)
    elif bad == "stale":
        lst = st.rev(min_sequence=1, issued_at=NOW - 90000, expires_at=NOW - 3600)
    elif bad == "future":
        lst = st.rev(min_sequence=1, issued_at=NOW + 3600, expires_at=NOW + 7200)
    else:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        from core.eea.signer import Signer
        lst = sign_revocations(Signer(Ed25519PrivateKey.generate(), "x"), repository_id=REPO, min_sequence=1,
                               issued_at=NOW - 10)
    assert st.check(st.raw1, revocations_raw=lst).status in (BLOCKED, UNKNOWN)
    assert st.mark.read_bytes() == before


def test_p2_revoking_list_recorded_before_blocked(st):
    assert st.check(st.raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60)).status is None
    r = st.check(st.raw1, revocations_raw=st.rev(min_sequence=1, revoked=[st.d1], issued_at=NOW - 30))
    assert r.status == BLOCKED and _rev_state(st)["issued_at"] == NOW - 30
    r = st.check(st.raw1, revocations_raw=st.rev(min_sequence=2, issued_at=NOW - 20))   # below minimum
    assert r.status == BLOCKED and _rev_state(st)["issued_at"] == NOW - 20


def test_newer_list_with_older_pin_or_bad_chain_mark_unchanged(st):
    r1 = st.check(st.raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60))
    raw2 = st.pin(sequence=2, previous_pin_digest=r1.pin.digest)
    assert st.check(raw2, revocations_raw=st.rev(min_sequence=2, issued_at=NOW - 50)).status is None
    before = st.mark.read_bytes()
    # newest list but pin 1 (rolled back): list itself refuses (min_sequence 2) -> recorded, pin not reinstated
    assert st.check(st.raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 40)).status == BLOCKED
    assert json.loads(st.mark.read_bytes())["sequence"] == 2
    before = st.mark.read_bytes()
    bad = st.pin(sequence=3, previous_pin_digest="f" * 64)
    assert st.check(bad, revocations_raw=st.rev(min_sequence=3, issued_at=NOW - 30)).status == BLOCKED
    assert st.mark.read_bytes() == before                                          # one write: nothing applied


def _check_list(args):
    path, raw, keys, lst = args
    r = trust_pin.parse_v2(raw, "f", authority_keys=keys, hwm=trust_pin.FileHighWaterMark(path), now=NOW,
                           repository_id=REPO, revocations_raw=lst)
    return r.status


def test_p12_concurrent_lists_never_regress(st):
    lists = [st.rev(min_sequence=1, issued_at=NOW - 100 + i) for i in range(20)]
    with mp.get_context("fork").Pool(10) as pool:
        out = pool.map(_check_list, [(str(st.mark), st.raw1, st.keys, x) for x in reversed(lists)])
    accepted = [NOW - 100 + 19 - i for i, s in enumerate(out) if s is None]
    assert set(out) <= {None, BLOCKED}
    assert _rev_state(st)["issued_at"] == max(accepted) == NOW - 81               # newest accepted is recorded


def test_crash_before_persistence_then_restart(st, monkeypatch):
    assert st.check(st.raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60)).status is None
    before = st.mark.read_bytes()
    monkeypatch.setattr(trust_pin.os, "replace", lambda *a: (_ for _ in ()).throw(OSError(5, "EIO")))
    l2 = st.rev(min_sequence=1, issued_at=NOW - 30)
    r = st.check(st.raw1, revocations_raw=l2)
    assert r.status == UNKNOWN and r.pin is None and st.mark.read_bytes() == before   # never ATTESTED-capable
    monkeypatch.undo()
    assert st.check(st.raw1, revocations_raw=l2).status is None


def test_crash_after_persistence_before_verdict_then_restart(st, monkeypatch):
    assert st.check(st.raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60)).status is None
    real, n = trust_pin.os.fsync, []

    def dir_fail(fd):
        n.append(fd)
        if len(n) == 2:
            raise OSError(5, "EIO")
        return real(fd)
    monkeypatch.setattr(trust_pin.os, "fsync", dir_fail)
    l2 = st.rev(min_sequence=1, issued_at=NOW - 30)
    assert st.check(st.raw1, revocations_raw=l2).status == UNKNOWN
    monkeypatch.undo()
    assert _rev_state(st)["issued_at"] == NOW - 30                                 # visible (maybe not durable)
    assert st.check(st.raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60)).status == BLOCKED
    assert st.check(st.raw1, revocations_raw=l2).status is None


class _NoRevKw:
    independent = True

    def check_and_advance(self, sequence, pin_digest, previous_pin_digest=None):
        return None


def test_p10_backend_without_freshness_capability_unknown(st):
    r = st.check(st.raw1, hwm=_NoRevKw(), revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60))
    assert r.status == UNKNOWN and r.pin is None


def test_d1_refusal_not_recorded_must_be_reported(st, monkeypatch):
    """D1 reproducer: a revoking list whose recording fails (storage error, or a backend without
    advance_revocations) returned a plain BLOCKED; nothing distinguished it from a recorded refusal, and the
    older list was then accepted again. The verdict must say the refusal was not recorded."""
    l1 = st.rev(min_sequence=1, issued_at=NOW - 60)
    assert st.check(st.raw1, revocations_raw=l1).status is None
    monkeypatch.setattr(trust_pin.os, "replace", lambda *a: (_ for _ in ()).throw(OSError(28, "ENOSPC")))
    r = st.check(st.raw1, revocations_raw=st.rev(min_sequence=1, revoked=[st.d1], issued_at=NOW - 30))
    monkeypatch.undo()
    assert r.status == BLOCKED
    assert any("not recorded" in x for x in r.reasons), r
    r = st.check(st.raw1, hwm=_NoRevKw(), revocations_raw=st.rev(min_sequence=1, revoked=[st.d1], issued_at=NOW - 20))
    assert r.status == BLOCKED and any("not recorded" in x for x in r.reasons), r
