"""B2a independent fixture journal and real process-crash recovery probes."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import signal

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from core.vnext_anchor import FixtureAnchor,AnchorDenied
from core.vnext_authority import Denied, Kernel, VERSION,canonical,digest
from core.vnext_broker import FixtureBroker
from core.vnext_ledger import Ledger
from tests.dr_reset.test_reference_kernel import Harness


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path,anchored=True)


def snapshot(h,path):
    with sqlite3.connect(h.path) as src, sqlite3.connect(path) as dst:
        src.backup(dst)


def restore(h,path):
    with sqlite3.connect(path) as src, sqlite3.connect(h.path) as dst:
        src.backup(dst)


def anchor_state(h):
    with sqlite3.connect(f"file:{h.anchor.filename}?mode=ro",uri=True) as db:
        return db.execute("SELECT head,pending FROM stores WHERE store=?",(h.ledger.store_id,)).fetchone()


def process_config(h,fault):
    return dict(
        ledger=str(h.path),anchor=str(h.anchor.filename),fault=fault,
        principals={name:[p.role,p.key.hex()] for name,p in h.principals.items()},
        fixture_witness_key=h.keys["witness"].private_bytes(
            Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex(),
        checkpoint=dict(issuer_epoch=1,permit_epoch=1,permit_digest=digest(h.permit),
                        status="ACTIVE",observed_at=h.time),
        time=h.time,request=h.sign("broker","send",{"effect":h.effect}))


def crashing_peer(h,fault):
    proc=subprocess.run([sys.executable,"-m","tests.dr_reset.process_peer"],
                        input=canonical(process_config(h,fault))+"\n",
                        capture_output=True,text=True,timeout=20)
    assert proc.returncode==-signal.SIGKILL,(proc.returncode,proc.stderr)


def test_positive_anchor_and_independent_signature_verification(h):
    h.claim(); h.send()
    assert h.kernel.finalize(h.sign("oracle","decision",h.decision()))=="PASS"
    head,pending=anchor_state(h)
    assert pending is None
    with h.ledger.transaction() as db:
        assert head==h.ledger.state_digest(db)
    rows=h.sql("SELECT digest,kind,envelope FROM proofs")
    assert {r[1] for r in rows}=={"contract","permit","claim","checkpoint","send","decision"}
    for proof_sha,kind,encoded in rows:
        e=json.loads(encoded)
        assert proof_sha==digest(e) and kind==e["kind"]
        payload={"version":VERSION,"signer":e["signer"],"kind":e["kind"],"body":e["body"]}
        Ed25519PublicKey.from_public_bytes(h.principals[e["signer"]].key).verify(
            bytes.fromhex(e["signature"]),canonical(payload).encode())
    assert h.count()==1


def test_sigkill_after_reserve_before_commit_is_ambiguous_and_blocks(h):
    h.claim()
    before,_=anchor_state(h)
    crashing_peer(h,"after_reserve")
    old,pending=anchor_state(h)
    assert old==before and pending is not None and pending!=old
    assert h.count()==0
    assert h.sql("SELECT state FROM effects")==[("CLAIMED",)]
    with pytest.raises(Denied,match="anchor"):
        FixtureBroker(h.new_kernel()).dispatch(h.sign("broker","send",{"effect":h.effect}))
    assert h.count()==0 and anchor_state(h)==(old,pending)


def test_sigkill_after_real_commit_before_anchor_finalize_recovers_exact_head(h):
    h.claim()
    crashing_peer(h,"before_finish")
    old,pending=anchor_state(h)
    assert pending is not None and pending!=old
    assert h.count()==1 and h.sql("SELECT state FROM effects")==[("OBSERVED",)]
    assert FixtureBroker(h.new_kernel()).dispatch(h.sign("broker","send",{"effect":h.effect}))=="OBSERVED"
    assert anchor_state(h)==(pending,None)
    assert h.count()==1
    assert h.sql("SELECT count(*) FROM events WHERE kind='OBSERVED'")==[(1,)]


def test_restore_pre_effect_snapshot_detected_even_with_active_witness(h,tmp_path):
    h.claim()
    prior=tmp_path/"before.sqlite"; snapshot(h,prior)
    h.send()
    accepted_head,_=anchor_state(h)
    restore(h,prior)
    assert h.count()==0 and h.sql("SELECT state FROM effects")==[("CLAIMED",)]
    with pytest.raises(Denied,match="anchor"):
        h.send()
    assert h.count()==0 and anchor_state(h)==(accepted_head,None)


def test_same_uid_tamper_detected_by_independent_state_commitment(h):
    h.claim()
    with sqlite3.connect(h.path) as db:
        db.execute("UPDATE permits SET body='{}' WHERE id='p1'")
    with pytest.raises(Denied,match="anchor"):
        h.send()
    assert h.count()==0


def test_anchor_rebootstrap_cannot_accept_rollback(h):
    with h.ledger.transaction() as db:
        with pytest.raises(AnchorDenied,match="already"):
            h.anchor.bootstrap(h.ledger.store_id,h.ledger.state_digest(db))
    h.claim(); assert h.send()=="OBSERVED"


def test_cross_store_signed_contract_replay_denied(h,tmp_path):
    other=Ledger(tmp_path/"other.sqlite")
    k=Kernel(other,h.principals,h.witness,clock=lambda:h.time)
    with pytest.raises(Denied,match="identity"):
        k.register(h.sign("owner","contract",h.contract))
    assert other.store_id!=h.ledger.store_id
    with other.transaction() as db:
        assert db.execute("SELECT count(*) FROM contracts").fetchone()[0]==0


def test_witness_negative_survives_local_rollback_when_anchor_verify_out(h,tmp_path,monkeypatch):
    h.claim()
    before=tmp_path/"before.sqlite"; snapshot(h,before)
    with monkeypatch.context() as m:
        def offline(*_): raise OSError("anchor service unavailable")
        m.setattr(h.anchor,"verify",offline)
        h.revoke("issuer","issuer")
        assert h.sql("SELECT state FROM effects")==[("CANCELLED_BEFORE_SEND",)]
    # Independent negative journal remained reachable even when the active
    # anchor verify service was unavailable; restoring old local state cannot
    # resurrect a revoked issuer, even if the separate ACTIVE callback lies.
    restore(h,before)
    assert h.sql("SELECT count(*) FROM revoked")==[(0,)]
    assert h.anchor.is_negative(h.ledger.store_id,"issuer","p1")
    with pytest.raises(Denied,match="independent revocation"):
        h.send()
    assert h.count()==0


def test_anchor_loss_blocks_normal_write_but_local_negative_still_commits(h,monkeypatch):
    h.claim()
    with monkeypatch.context() as m:
        def offline(*_): raise OSError("whole anchor unavailable")
        m.setattr(h.anchor,"verify",offline)
        m.setattr(h.anchor,"record_negative",offline)
        with pytest.raises(Denied,match="anchor"):
            h.send()
        h.revoke()
        assert h.sql("SELECT state FROM effects")==[("CANCELLED_BEFORE_SEND",)]
    # When the anchor returns, its old head differs from local negative commit;
    # a normal write still fails closed. Simultaneous loss of local and
    # independent negative records remains an explicit production limitation.
    with pytest.raises(Denied,match="anchor"):
        h.send()
    assert h.count()==0


def test_anchor_finalize_timeout_is_not_success_and_recovery_no_resend(h,monkeypatch):
    h.claim()
    with monkeypatch.context() as m:
        from contextlib import contextmanager
        real=h.anchor.fence
        @contextmanager
        def offline(*args):
            with real(*args):
                yield
                raise OSError("receipt lost")
        m.setattr(h.anchor,"fence",offline)
        with pytest.raises(Denied,match="finalization uncertain"):
            h.send()
    assert h.count()==1 and anchor_state(h)[1] is not None
    assert h.send()=="OBSERVED"
    assert h.count()==1 and anchor_state(h)[1] is None


def test_legacy_v1_database_refused_without_mutation(tmp_path):
    old=tmp_path/"v1.sqlite"
    old.touch(mode=0o600)
    with sqlite3.connect(old) as db:
        db.execute("PRAGMA user_version=1")
        db.execute("CREATE TABLE effects(id TEXT)")
        db.execute("INSERT INTO effects VALUES('historical')")
    with pytest.raises(ValueError,match="unsupported ledger"):
        Ledger(old)
    with sqlite3.connect(old) as db:
        assert db.execute("PRAGMA user_version").fetchone()==(1,)
        assert db.execute("SELECT * FROM effects").fetchall()==[("historical",)]


def test_negative_between_reservation_and_actual_commit_blocks(h,monkeypatch):
    # Distinct negative journal accepts a signed fixture revoke after reserve
    # but before the actual commit fence. The former "reserve==start" mistake
    # would cause one effect here.
    h.claim()
    real=h.anchor.reserve
    def reserve_and_revoke(store,pre,post):
        real(store,pre,post)
        h.anchor.record_negative(store,"permit","p1",
                                 h.sign("owner","revoke",{"domain":"permit","subject":"p1"}))
    monkeypatch.setattr(h.anchor,"reserve",reserve_and_revoke)
    with pytest.raises(Denied,match="commit fence"):
        h.send()
    assert h.count()==0 and h.sql("SELECT state FROM effects")==[("CLAIMED",)]
    assert h.anchor.is_negative(h.ledger.store_id,"issuer","p1")


def test_expiry_between_reservation_and_actual_commit_blocks(h,monkeypatch):
    h.claim()
    real=h.anchor.reserve
    def reserve_and_expire(store,pre,post):
        real(store,pre,post)
        h.time=180
    monkeypatch.setattr(h.anchor,"reserve",reserve_and_expire)
    with pytest.raises(Denied,match="expired at commit"):
        h.send()
    assert h.count()==0 and h.sql("SELECT state FROM effects")==[("CLAIMED",)]


def test_same_principal_name_replaced_key_rejected_on_restart(h):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    from core.vnext_authority import Principal
    h.claim()
    changed={**h.principals,"issuer":Principal("issuer",Ed25519PrivateKey.generate().public_key().public_bytes(
        Encoding.Raw,PublicFormat.Raw))}
    with pytest.raises(Denied,match="trust registry mismatch"):
        Kernel(Ledger(h.path),changed,h.witness,clock=lambda:h.time,anchor=h.anchor)
    assert h.count()==0
    assert h.send()=="OBSERVED"


def test_negative_before_claim_commit_blocks(h,monkeypatch):
    real=h.anchor.reserve
    def reserve_and_revoke(store,pre,post):
        real(store,pre,post)
        h.anchor.record_negative(store,"issuer","issuer",
             h.sign("owner","revoke",{"domain":"issuer","subject":"issuer"}))
    monkeypatch.setattr(h.anchor,"reserve",reserve_and_revoke)
    with pytest.raises(Denied,match="commit fence"):
        h.claim()
    assert h.sql("SELECT count(*) FROM effects")==[(0,)]
    assert h.count()==0


def test_real_sqlite_full_at_fixture_insert_rolls_back_without_anchor_reservation(h,monkeypatch):
    # Deliberately force SQLITE_FULL via the actual SQLite allocator, not a
    # mocked exception. Injection expands only the temporary fixture write.
    h.claim()
    before=anchor_state(h)
    real=h.ledger.commit_fixture
    def full(db,effect,req,receipt):
        pages=db.execute("PRAGMA page_count").fetchone()[0]
        db.execute(f"PRAGMA max_page_count={pages}")
        return real(db,effect,req+" "*2_000_000,receipt)
    monkeypatch.setattr(h.ledger,"commit_fixture",full)
    # h.kernel has its own ledger instance; wire injected test fault there.
    monkeypatch.setattr(h.kernel.ledger,"commit_fixture",full)
    with pytest.raises(sqlite3.DatabaseError) as exc:
        h.send()
    assert exc.value.sqlite_errorcode==sqlite3.SQLITE_FULL
    assert h.count()==0
    assert h.sql("SELECT state FROM effects")==[("CLAIMED",)]
    assert anchor_state(h)==before
