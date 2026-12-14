"""G1-G3 adversarial trust-state audit harness (docs/F7_EEA_G1_G3_ADVERSARIAL_AUDIT.md).

Snapshot / restore / replay / crash-injection / restart / concurrency against the file high-water mark,
its ceremony audit log, the local nonce ledger and the signed revocation list. Every key is a throwaway
test key; IndependentHwmDouble and RollbackProtectedLedgerDouble are test doubles that only *declare*
independence. "Restart" = a fresh FileHighWaterMark / NonceLedger object on the same storage.
"""
import json
import multiprocessing as mp
import os
import shutil

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.eea import BLOCKED, UNKNOWN, trust_pin
from core.eea.canonical import digest, sha256_hex
from core.eea.ledger import LedgerError, NonceLedger
from core.eea.signer import Signer
from tests.test_eea_trust import (
    NOW,
    IndependentHwmDouble,
    ceremony_signers,
    sign_ceremony,
    sign_pin_v2,
    sign_revocations,
)

REPO, ANCH, ENV = 11, "a" * 64, "eea-production"


class State:
    """Isolated trust state: mark + audit log + lock in one 0700 directory, a throwaway pin authority and
    two throwaway ceremony keys."""

    def __init__(self, root):
        self.dir = root / "state"
        self.dir.mkdir(mode=0o700)
        self.mark = self.dir / "hwm.json"
        self.audit = self.dir / "hwm.json.audit"
        self.a = Signer(Ed25519PrivateKey.generate(), "pin-authority")
        self.keys = {self.a.key_id: self.a.public_key_hex}
        self.ck = ceremony_signers()
        self.snaps = {}

    def hw(self):  # every call is a "restart": a fresh object on the same storage
        return trust_pin.FileHighWaterMark(str(self.mark))

    def pin(self, **kw):
        return sign_pin_v2(self.a, repository_id=REPO, anchors_sha256=ANCH, **kw)

    def rev(self, **kw):
        return sign_revocations(self.a, repository_id=REPO, **kw)

    def ceremony(self, raw_pin, **kw):
        return sign_ceremony(self.ck, repository_id=REPO, pin_digest=digest(json.loads(raw_pin)), **kw)

    def init(self, raw_ceremony, now=NOW):
        return self.hw().initialize(raw_ceremony, ceremony_keys={s.key_id: s.public_key_hex for s in self.ck},
                                    pin_authority_keys=self.keys, repository_id=REPO, environment=ENV, now=now)

    def check(self, raw, hwm=None, now=NOW, **kw):
        return trust_pin.parse_v2(raw, "file", authority_keys=self.keys, hwm=self.hw() if hwm is None else hwm,
                                  now=now, repository_id=REPO, environment=ENV, **kw)

    def files(self):
        return {p.name: p.read_bytes() for p in self.dir.iterdir() if not p.name.endswith(".lock")}

    def snapshot(self, name):
        self.snaps[name] = self.files()

    def restore(self, name, only=None):
        snap = self.snaps[name]
        for p in list(self.dir.iterdir()):
            if (only is None or p.name in only) and not p.name.endswith(".lock"):
                p.unlink()
        for n, data in snap.items():
            if only is None or n in only:
                (self.dir / n).write_bytes(data)
                os.chmod(self.dir / n, 0o600)


def _hwm_err(fn):
    try:
        fn()
    except trust_pin.HwmError as exc:
        return exc.status
    return None


@pytest.fixture
def st(tmp_path):
    return State(tmp_path)


def _genesis(st, raw=None, cid="genesis-1"):
    raw = raw or st.pin()
    st.init(st.ceremony(raw, ceremony_id=cid))
    return raw


# ================================================================== G1: ceremony replay / restore

def test_g1_a1_replay_accepted_ceremony_blocked(st):
    c = st.ceremony(st.pin(), ceremony_id="g")
    st.init(c)
    before = st.files()
    assert _hwm_err(lambda: st.init(c)) == BLOCKED              # mark exists
    assert st.files() == before


def test_g1_a2_full_snapshot_restore_reuses_ceremony_within_ttl_only(st):
    """L1 (limitation, reproduced): restoring the pre-genesis state (no mark, no audit) lets the same
    unexpired ceremony seed the mark again. Bounded by the ceremony TTL (<= 1 h); the file mark is never
    independent, so production refuses it regardless."""
    st.snapshot("empty")
    raw1 = st.pin()
    c = st.ceremony(raw1, ceremony_id="g")
    st.init(c)
    r1 = st.check(raw1)
    assert st.check(st.pin(sequence=2, previous_pin_digest=r1.pin.digest)).status is None
    st.restore("empty")
    assert st.init(c)["ceremony_id"] == "g"                     # reused: local storage cannot tell
    r = st.check(raw1, revocations_raw=st.rev(min_sequence=1))
    assert r.status is None and trust_pin.production_pin_ok(r.pin) is False
    st.restore("empty")
    assert _hwm_err(lambda: st.init(c, now=NOW + 3600)) == UNKNOWN  # expired ceremony
    assert not st.mark.exists()


def test_g1_a3_mark_deleted_audit_kept(st):
    raw = st.pin()
    c = st.ceremony(raw, ceremony_id="g")
    st.init(c)
    st.mark.unlink()
    assert st.check(raw).status == UNKNOWN                      # missing mark is not genesis
    assert _hwm_err(lambda: st.init(c)) == BLOCKED              # replay caught by the audit log
    assert not st.mark.exists()


def test_g1_a4_audit_deleted_mark_kept(st):
    raw = st.pin()
    c = st.ceremony(raw, ceremony_id="g")
    st.init(c)
    r1 = st.check(raw)
    st.audit.unlink()
    assert _hwm_err(lambda: st.init(c)) == BLOCKED              # genesis over an existing mark
    cur = sha256_hex(st.mark.read_bytes())
    rec = st.ceremony(raw, action="recovery", prior_mark_digest=cur, ceremony_id="r")
    st.init(rec)
    st.audit.unlink()
    assert _hwm_err(lambda: st.init(rec)) == BLOCKED            # mark changed: prior digest no longer current
    assert st.check(raw).status is None and r1.status is None


def test_g1_a5_restore_mark_and_audit_from_old_snapshot(st):
    """Restoring both files to a post-genesis snapshot rolls the local mark back; a recovery ceremony bound to
    the newer mark is not applicable to the restored one."""
    raw1 = _genesis(st)
    r1 = st.check(raw1)
    st.snapshot("seq1")
    raw2 = st.pin(sequence=2, previous_pin_digest=r1.pin.digest)
    assert st.check(raw2).status is None
    cur = sha256_hex(st.mark.read_bytes())
    rec = st.ceremony(raw2, sequence=2, action="recovery", prior_mark_digest=cur, ceremony_id="r")
    st.restore("seq1")
    assert st.check(raw1).status is None                        # local rollback: accepted by the helper
    assert _hwm_err(lambda: st.init(rec)) == BLOCKED
    # the signed list naming the current sequence refuses the rolled-back pin
    assert st.check(raw1, revocations_raw=st.rev(min_sequence=2)).status == BLOCKED


def test_g1_a6_storage_loss_requires_new_ceremony(st):
    raw = _genesis(st)
    shutil.rmtree(st.dir)
    st.dir.mkdir(mode=0o700)
    assert st.check(raw).status == UNKNOWN
    st.init(st.ceremony(raw, action="recovery", ceremony_id="lost-1"))
    assert st.check(raw).status is None


def test_g1_a7_reused_id_or_signatures_on_altered_target(st):
    raw = st.pin()
    c = json.loads(st.ceremony(raw, ceremony_id="g"))
    st.init(json.dumps(c))
    st.mark.unlink()
    again = st.ceremony(raw, ceremony_id="g")                   # same id, fresh signatures
    assert _hwm_err(lambda: st.init(again)) == BLOCKED
    c["pin_digest"] = "e" * 64                                  # reuse signatures, change target
    c["ceremony_id"] = "g2"
    assert _hwm_err(lambda: st.init(json.dumps(c))) == BLOCKED  # invalid signature


def test_g1_a8_recovery_target_digest_changed_blocked(st):
    raw = _genesis(st)
    cur = sha256_hex(st.mark.read_bytes())
    doc = json.loads(st.ceremony(raw, action="recovery", prior_mark_digest=cur, ceremony_id="r"))
    doc["prior_mark_digest"] = "0" * 64
    assert _hwm_err(lambda: st.init(json.dumps(doc))) == BLOCKED


def test_g1_a9_two_keys_one_principal_is_accepted_code_cannot_tell(st):
    """Two key pairs generated by the same process (one principal) satisfy the threshold. Code proves key
    distinctness only; approver independence is governance evidence (A4)."""
    raw = st.pin()
    st.init(st.ceremony(raw))
    assert st.check(raw).status is None


def _genesis_worker(args):
    path, raw_c, ck, keys = args
    try:
        trust_pin.FileHighWaterMark(path).initialize(raw_c, ceremony_keys=ck, pin_authority_keys=keys,
                                                     repository_id=REPO, environment=ENV, now=NOW)
        return "ok"
    except trust_pin.HwmError as exc:
        return exc.status


def test_g1_a10_concurrent_genesis_one_winner(st):
    rivals = [st.ceremony(st.pin(expires_at=NOW + 600 + i), ceremony_id=f"g{i}") for i in range(16)]
    ck = {s.key_id: s.public_key_hex for s in st.ck}
    with mp.get_context("fork").Pool(8) as pool:
        out = pool.map(_genesis_worker, [(str(st.mark), c, ck, st.keys) for c in rivals])
    assert out.count("ok") == 1 and out.count(BLOCKED) == 15, out
    assert len(st.audit.read_bytes().splitlines()) == 1


def test_g1_a11_crash_after_audit_before_mark_fails_closed(st, monkeypatch):
    """Crash between audit append and mark write: ceremony consumed, no mark -> UNKNOWN; retrying the same
    ceremony is BLOCKED (availability cost, never acceptance); a new ceremony is required."""
    raw = st.pin()
    c = st.ceremony(raw, ceremony_id="g")
    real = trust_pin.os.replace

    def crash(*a):
        raise OSError(5, "EIO")
    monkeypatch.setattr(trust_pin.os, "replace", crash)
    assert _hwm_err(lambda: st.init(c)) == UNKNOWN
    monkeypatch.setattr(trust_pin.os, "replace", real)
    assert not st.mark.exists() and st.audit.exists()
    assert st.check(raw).status == UNKNOWN
    assert _hwm_err(lambda: st.init(c)) == BLOCKED
    st.init(st.ceremony(raw, action="recovery", ceremony_id="r"))
    assert st.check(raw).status is None


def test_g1_a12_uncertain_write_then_retry(st, monkeypatch):
    """Directory fsync fails after the rename: outcome uncertain -> UNKNOWN. The mark is visible; retrying the
    ceremony is BLOCKED and the pin verifies against the (possibly durable) mark: no duplicate transition."""
    raw = st.pin()
    c = st.ceremony(raw, ceremony_id="g")
    real, n = trust_pin.os.fsync, []

    def flaky(fd):
        n.append(fd)
        if len(n) == 3:                                         # audit fsync, tmp fsync, dir fsync
            raise OSError(5, "EIO")
        return real(fd)
    monkeypatch.setattr(trust_pin.os, "fsync", flaky)
    assert _hwm_err(lambda: st.init(c)) == UNKNOWN
    monkeypatch.undo()
    assert _hwm_err(lambda: st.init(c)) == BLOCKED
    assert st.check(raw).status is None
    assert len(st.audit.read_bytes().splitlines()) == 1


# ================================================================== G2: pin / revocation-list rollback

@pytest.fixture
def g2(st):
    """Independent-mark double so production_pin_ok is reachable; the double cannot be rolled back, which
    isolates the revocation list as the only replayed artifact."""
    hw = IndependentHwmDouble()
    raw1 = st.pin()
    r1 = st.check(raw1, hwm=hw, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 100))
    assert r1.status is None and trust_pin.production_pin_ok(r1.pin)
    raw2 = st.pin(sequence=2, previous_pin_digest=r1.pin.digest)
    return type("G2", (), {"hw": hw, "raw1": raw1, "raw2": raw2, "d1": r1.pin.digest,
                           "d2": digest(json.loads(raw2))})


def _prod(st, raw, hw, rev):
    r = st.check(raw, hwm=hw, revocations_raw=rev)
    return r.status if r.status is not None else ("OK" if trust_pin.production_pin_ok(r.pin) else "NOT_PRODUCTION")


def test_g2_matrix_pin_and_list_combinations(st, g2):
    old_list = st.rev(min_sequence=1, issued_at=NOW - 100)
    new_list = st.rev(min_sequence=2, issued_at=NOW - 50)
    assert _prod(st, g2.raw2, g2.hw, new_list) == "OK"                       # current + current
    assert _prod(st, g2.raw1, g2.hw, old_list) == BLOCKED                    # old pin + old list (mark)
    assert _prod(st, g2.raw1, g2.hw, new_list) == BLOCKED                    # old pin + new list
    assert _prod(st, g2.raw2, g2.hw, old_list) == BLOCKED                    # new pin + old list (F1: older list)
    eq = st.pin(sequence=2, previous_pin_digest=g2.d1, expires_at=NOW + 1800)
    assert _prod(st, eq, g2.hw, new_list) == BLOCKED                         # same seq, other digest
    assert _prod(st, st.pin(sequence=4, previous_pin_digest=g2.d2), g2.hw, new_list) == UNKNOWN  # gap
    assert _prod(st, st.pin(sequence=3, previous_pin_digest="f" * 64), g2.hw, new_list) == BLOCKED
    assert _prod(st, g2.raw2, g2.hw, st.rev(min_sequence=2, revoked=[g2.d2])) == BLOCKED  # revoked
    assert _prod(st, g2.raw2, g2.hw, st.rev(min_sequence=2, issued_at=NOW - 90000,
                                            expires_at=NOW - 3600)) == UNKNOWN          # expired list
    assert _prod(st, g2.raw2, g2.hw, st.rev(min_sequence=2, issued_at=NOW + 3600,
                                            expires_at=NOW + 7200)) == UNKNOWN          # not yet valid
    assert _prod(st, g2.raw2, g2.hw, sign_revocations(st.a, repository_id=REPO + 1, min_sequence=2)) == BLOCKED
    rotated = Signer(Ed25519PrivateKey.generate(), "pin-authority-2")                   # list key not in keyring
    assert _prod(st, g2.raw2, g2.hw, sign_revocations(rotated, repository_id=REPO, min_sequence=2)) == UNKNOWN


def test_g2_f1_old_unexpired_list_bypasses_later_revocation(st, g2):
    """F1 reproducer. The authority revokes the current pin (sequence 2) without issuing a successor. An
    attacker who withholds the new list and replays the previous, still-valid list (same min_sequence)
    keeps the revoked pin in force - also after a verifier restart - until that list expires (<= 24 h)."""
    assert _prod(st, g2.raw2, g2.hw, st.rev(min_sequence=2, issued_at=NOW - 60)) == "OK"
    revoke = st.rev(min_sequence=2, revoked=[g2.d2], issued_at=NOW - 30)
    assert _prod(st, g2.raw2, g2.hw, revoke) == BLOCKED                      # verifier saw the revocation
    replay = st.rev(min_sequence=2, issued_at=NOW - 60)                      # older list, still valid
    assert _prod(st, g2.raw2, g2.hw, replay) == BLOCKED                      # expected: list rollback refused


def test_g2_f1_list_rollback_survives_restart_on_file_mark(st):
    raw1 = _genesis(st)
    assert st.check(raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 30)).status is None
    # restart (fresh object), replay an older still-valid list
    r = st.check(raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60))
    assert r.status == BLOCKED and "revocation list" in r.reasons[0], r


def test_g2_restored_mark_and_old_list_file_mark_never_production(st):
    """Restored file mark + old list: the helper accepts the old pin; production refuses (file mark is not
    independent). Against an independent mark this combination is test_g2_matrix 'old pin + old list'."""
    raw1 = _genesis(st)
    old_list = st.rev(min_sequence=1, issued_at=NOW - 100)
    r1 = st.check(raw1, revocations_raw=old_list)
    st.snapshot("seq1")
    raw2 = st.pin(sequence=2, previous_pin_digest=r1.pin.digest)
    assert st.check(raw2, revocations_raw=st.rev(min_sequence=2, issued_at=NOW - 50)).status is None
    st.restore("seq1")
    r = st.check(raw1, revocations_raw=old_list)
    assert r.status is None and not trust_pin.production_pin_ok(r.pin)
    assert st.check(raw1, revocations_raw=st.rev(min_sequence=2, issued_at=NOW - 10)).status == BLOCKED


# ================================================================== G3: crash points, ledger, concurrency

@pytest.mark.parametrize("point", ["lock", "tmp_open", "tmp_fsync", "rename", "dir_fsync"])
def test_g3_crash_points_in_mark_update(st, monkeypatch, point):
    raw1 = _genesis(st)
    r1 = st.check(raw1)
    before = st.mark.read_bytes()
    raw2 = st.pin(sequence=2, previous_pin_digest=r1.pin.digest)
    real = {"flock": trust_pin.fcntl.flock, "open": trust_pin.os.open, "fsync": trust_pin.os.fsync,
            "replace": trust_pin.os.replace}
    calls = []

    def boom(*a, **k):
        raise OSError(5, "EIO")
    if point == "lock":
        monkeypatch.setattr(trust_pin.fcntl, "flock", boom)
    elif point == "tmp_open":
        monkeypatch.setattr(trust_pin.os, "open",
                            lambda p, *a, **k: boom() if ".tmp-" in str(p) else real["open"](p, *a, **k))
    elif point == "tmp_fsync":
        monkeypatch.setattr(trust_pin.os, "fsync", boom)
    elif point == "rename":
        monkeypatch.setattr(trust_pin.os, "replace", boom)
    else:
        def dir_fail(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError(5, "EIO")
            return real["fsync"](fd)
        monkeypatch.setattr(trust_pin.os, "fsync", dir_fail)
    r = st.check(raw2)
    assert r.status == UNKNOWN and r.pin is None
    monkeypatch.undo()
    committed = st.mark.read_bytes() != before
    assert committed is (point == "dir_fsync")                  # only after rename is the new state visible
    assert st.check(raw2).status is None                        # retry: same transition, applied once
    assert st.check(raw1).status == BLOCKED                     # never reversed
    leftovers = [p.name for p in st.dir.iterdir() if ".tmp-" in p.name]
    assert st.check(raw2).status is None and all(n != "hwm.json" for n in leftovers)


def test_g3_ledger_crash_between_evidence_and_runner_nonce(tmp_path, monkeypatch):
    """Crash after the evidence nonce is consumed and before the runner-attestation nonce: the evidence
    nonce stays consumed (retry BLOCKED); the runner nonce is still free, so at most one ATTESTED can ever use
    it. No state permits a second acceptance of either nonce."""
    d = tmp_path / "led"
    d.mkdir(mode=0o700)
    led = NonceLedger(str(d))
    assert led.consume("ev-1") is True
    led2 = NonceLedger(str(d))                                  # restart
    assert led2.consume("ev-1") is False and led2.consumed("ra-1") is False
    assert led2.consume("ra-1") is True and NonceLedger(str(d)).consume("ra-1") is False


def test_g3_ledger_uncertain_link_is_unknown_and_retry_single_winner(tmp_path, monkeypatch):
    from core.eea import ledger as L
    d = tmp_path / "led"
    d.mkdir(mode=0o700)
    real = L.os.fsync
    n = []

    def dir_fail(fd):
        n.append(fd)
        if len(n) == 2:
            raise OSError(5, "EIO")
        return real(fd)
    monkeypatch.setattr(L.os, "fsync", dir_fail)
    with pytest.raises(LedgerError) as e:
        NonceLedger(str(d)).consume("n1")
    assert e.value.status == UNKNOWN
    monkeypatch.undo()
    assert NonceLedger(str(d)).consume("n1") is False           # visible entry: never consumed twice


def _verify_or_recover(args):
    kind, path, raw, extra = args
    hw = trust_pin.FileHighWaterMark(path)
    try:
        if kind == "verify":
            r = trust_pin.parse_v2(raw, "f", authority_keys=extra, hwm=hw, now=NOW, repository_id=REPO)
            return ("verify", r.status)
        hw.initialize(raw, ceremony_keys=extra[0], pin_authority_keys=extra[1], repository_id=REPO,
                      environment=ENV, now=NOW)
        return ("recover", None)
    except trust_pin.HwmError as exc:
        return (kind, exc.status)


def test_g3_simultaneous_verification_and_recovery_serialized(st):
    raw1 = _genesis(st)
    r1 = st.check(raw1)
    raw2 = st.pin(sequence=2, previous_pin_digest=r1.pin.digest)
    cur = sha256_hex(st.mark.read_bytes())
    rec = st.ceremony(raw1, action="recovery", prior_mark_digest=cur, ceremony_id="r")
    ck = {s.key_id: s.public_key_hex for s in st.ck}
    jobs = [("verify", str(st.mark), raw2, st.keys)] * 8 + [("recover", str(st.mark), rec, (ck, st.keys))]
    with mp.get_context("fork").Pool(9) as pool:
        out = pool.map(_verify_or_recover, jobs)
    final = json.loads(st.mark.read_bytes())
    rec_ok = ("recover", None) in out
    # either the recovery saw the mark it names (before any rotation) or it was refused: never both applied
    # on a state it did not inspect
    if rec_ok:
        assert final["sequence"] in (1, 2)
    else:
        assert final["sequence"] == 2 and ("recover", BLOCKED) in out
    assert all(s in (None, BLOCKED) for k, s in out if k == "verify")


def test_g2_f1_refusing_list_recorded_on_file_mark_and_equivocation(st):
    raw1 = _genesis(st)
    d1 = digest(json.loads(raw1))
    assert st.check(raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60)).status is None
    assert st.check(raw1, revocations_raw=st.rev(min_sequence=1, revoked=[d1], issued_at=NOW - 30)).status == BLOCKED
    assert json.loads(st.mark.read_bytes())["revocations"]["issued_at"] == NOW - 30  # refusal recorded
    r = st.check(raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60))      # restart + replay
    assert r.status == BLOCKED and "rollback" in r.reasons[0]
    r = st.check(raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 30))      # same time, other list
    assert r.status == BLOCKED and "equivocation" in r.reasons[0]


def test_g2_f1_residual_full_restore_of_file_mark_reopens_window(st):
    """Residual (documented): restoring the whole file mark erases the list watermark too; the older list is
    accepted locally again. Only an independent mark closes this; production refuses the file mark."""
    raw1 = _genesis(st)
    assert st.check(raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60)).status is None
    st.snapshot("before")
    d1 = digest(json.loads(raw1))
    assert st.check(raw1, revocations_raw=st.rev(min_sequence=1, revoked=[d1], issued_at=NOW - 30)).status == BLOCKED
    st.restore("before")
    r = st.check(raw1, revocations_raw=st.rev(min_sequence=1, issued_at=NOW - 60))
    assert r.status is None and not trust_pin.production_pin_ok(r.pin)
