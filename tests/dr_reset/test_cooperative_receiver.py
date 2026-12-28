"""Actual synthetic receiver counter in separate storage; no network/model effects."""
import json
import sqlite3
import subprocess
import sys
import signal
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
import pytest
from core.vnext_authority import Denied,canonical,digest
from core.vnext_receiver import FixtureReceiver
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_anchored_recovery import process_config


@pytest.fixture
def pair(tmp_path):
    h=Harness(tmp_path,anchored=True,cooperative=True)
    receiver=FixtureReceiver(h.kernel,tmp_path/"receiver.sqlite","receiver",h.keys["receiver"])
    return h,receiver


def count(receiver):
    with sqlite3.connect(f"file:{receiver.filename}?mode=ro",uri=True) as db:
        return db.execute("SELECT count(*) FROM applied").fetchone()[0]


def begin(h):
    h.claim()
    result=h.kernel.begin_cooperative(h.sign("broker","submit",{"effect":h.effect}))
    assert result["state"]=="SUBMITTING"
    sub=result["submission"]
    assert sub is not None
    req=h.sign("broker","receiver-send",{"effect":h.effect,"operation":sub["operation"]})
    return sub,req


def unknown(h,sub):
    return h.kernel.mark_unknown(h.sign("broker","unknown",{"effect":h.effect,"operation":sub["operation"]}))


def independent_decision(h,receiver,sub,receipt):
    with sqlite3.connect(f"file:{receiver.filename}?mode=ro",uri=True) as db:
        rows=db.execute("SELECT submission,receipt FROM applied WHERE operation=?",(sub["operation"],)).fetchall()
    assert len(rows)==1
    actual=json.loads(rows[0][0])
    assert actual==sub and json.loads(rows[0][1])==receipt
    return h.sign("oracle","decision",dict(effect=h.effect,receipt=digest(receipt),
                evidence=digest({"operation":sub["operation"],"submission":actual}),result="PASS"))


def test_actual_cooperative_positive_and_reconcile_no_resend(pair):
    h,r=pair
    sub,req=begin(h)
    assert count(r)==0 and h.count()==0
    assert h.kernel.begin_cooperative(h.sign("broker","submit",{"effect":h.effect}))=={
        "state":"SUBMITTING","submission":None}
    receipt=r.send(req)
    assert count(r)==1 and h.count()==0
    assert unknown(h,sub)=="UNKNOWN_AFTER_SEND"
    with pytest.raises(Denied,match="reconcile only"):
        r.send(req)
    assert h.kernel.receive_cooperative(r.lookup(sub["operation"]))=="OBSERVED"
    assert h.kernel.receive_cooperative(receipt)=="OBSERVED"
    assert h.kernel.finalize(independent_decision(h,r,sub,receipt))=="PASS"
    assert count(r)==1


@pytest.mark.parametrize("domain,subject",[("permit","p1"),("issuer","issuer")])
def test_revocation_after_durable_submit_before_receiver_blocks(pair,domain,subject):
    h,r=pair
    sub,req=begin(h)
    h.revoke(domain,subject)
    with pytest.raises(Denied):
        r.send(req)
    assert count(r)==0 and r.lookup(sub["operation"]) is None
    assert unknown(h,sub)=="UNKNOWN_AFTER_SEND"
    assert h.kernel.begin_cooperative(h.sign("broker","submit",{"effect":h.effect}))=={
        "state":"UNKNOWN_AFTER_SEND","submission":None}


def test_wrong_adapter_or_operation_zero_receiver_effects(pair):
    h,r=pair
    h.claim()
    with pytest.raises(Denied,match="wrong broker capability"):
        h.send()
    sub=h.kernel.begin_cooperative(h.sign("broker","submit",{"effect":h.effect}))["submission"]
    with pytest.raises(Denied,match="binding"):
        r.send(h.sign("broker","receiver-send",{"effect":h.effect,"operation":"a"*64}))
    with pytest.raises(Denied):
        r.send(h.sign("worker","receiver-send",{"effect":h.effect,"operation":sub["operation"]}))
    assert count(r)==0


def test_lost_receipt_actual_killed_receiver_process(pair):
    h,r=pair
    sub,req=begin(h)
    config=process_config(h,"receiver_after_commit")
    config.update(receiver=str(r.filename),receiver_key=h.keys["receiver"].private_bytes(
        Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex(),request=req)
    proc=subprocess.run([sys.executable,"-m","tests.dr_reset.process_peer"],
                        input=canonical(config)+"\n",capture_output=True,text=True,timeout=20)
    assert proc.returncode==-signal.SIGKILL,(proc.returncode,proc.stderr)
    assert count(r)==1 and h.sql("SELECT state FROM effects")==[("SUBMITTING",)]
    assert unknown(h,sub)=="UNKNOWN_AFTER_SEND"
    observed=r.lookup(sub["operation"])
    assert h.kernel.receive_cooperative(observed)=="OBSERVED"
    assert h.kernel.finalize(independent_decision(h,r,sub,observed))=="PASS"
    assert count(r)==1


def test_signed_wrong_or_forged_receipt_rejected_even_if_effect_exists(pair):
    h,r=pair
    sub,req=begin(h)
    receipt=r.send(req)
    for field in ("store","effect","operation","submission","evidence"):
        body={**receipt["body"],field:"f"*64}
        with pytest.raises(Denied):
            h.kernel.receive_cooperative(h.sign("receiver","receipt",body))
    with pytest.raises(Denied):
        h.kernel.receive_cooperative(h.sign("worker","receipt",receipt["body"]))
    assert h.sql("SELECT state FROM effects")==[("SUBMITTING",)]
    assert h.kernel.receive_cooperative(receipt)=="OBSERVED"
    assert count(r)==1


def test_receipt_after_revoke_is_historical_not_new_send(pair):
    h,r=pair
    sub,req=begin(h)
    receipt=r.send(req)
    h.revoke()
    assert h.kernel.receive_cooperative(receipt)=="OBSERVED"
    assert h.kernel.finalize(independent_decision(h,r,sub,receipt))=="PASS"
    with pytest.raises(Denied):
        r.send(req)
    assert count(r)==1


def test_witness_outage_before_receive_blocks(pair):
    h,r=pair
    sub,req=begin(h)
    h.w_fail=True
    with pytest.raises(Denied,match="witness"):
        r.send(req)
    assert count(r)==0
    assert unknown(h,sub)=="UNKNOWN_AFTER_SEND"


def test_negative_at_receiver_fence_not_earlier_preparation(pair,monkeypatch):
    h,r=pair
    sub,req=begin(h)
    original=h.anchor.receiver_fence
    def new_fence(store,head,issuer,permit,*rest):
        h.anchor.record_negative(store,"permit",permit,
                                 h.sign("owner","revoke",{"domain":"permit","subject":permit}))
        return original(store,head,issuer,permit,*rest)
    monkeypatch.setattr(h.anchor,"receiver_fence",new_fence)
    with pytest.raises(Denied):
        r.send(req)
    assert count(r)==0


def test_expiration_during_receiver_transaction_rolls_back(pair,monkeypatch):
    h,r=pair
    sub,req=begin(h)
    original=r._receipt
    def expired(submission):
        receipt=original(submission)
        h.time=180
        return receipt
    monkeypatch.setattr(r,"_receipt",expired)
    with pytest.raises(Denied,match="expired at receiver"):
        r.send(req)
    assert count(r)==0


def test_restore_local_submission_after_external_effect_still_no_second_effect(pair,tmp_path):
    h,r=pair
    sub,req=begin(h)
    from tests.dr_reset.test_anchored_recovery import snapshot,restore
    prior=tmp_path/"prior.sqlite"; snapshot(h,prior)
    receipt=r.send(req)
    h.kernel.receive_cooperative(receipt)
    restore(h,prior)
    assert h.sql("SELECT state FROM effects")==[("SUBMITTING",)]
    assert count(r)==1
    with pytest.raises(Denied,match="anchor"):
        r.send(req)
    assert count(r)==1


def test_receiver_store_rollback_does_not_allow_second_operation(pair,tmp_path):
    h,r=pair
    sub,req=begin(h)
    empty=tmp_path/"receiver-before.sqlite"
    with sqlite3.connect(r.filename) as src,sqlite3.connect(empty) as dst:
        src.backup(dst)
    receipt=r.send(req)
    assert count(r)==1
    with sqlite3.connect(empty) as src,sqlite3.connect(r.filename) as dst:
        src.backup(dst)
    assert count(r)==0 and r.lookup(sub["operation"]) is None
    with pytest.raises(Denied):
        r.send(req)
    assert count(r)==0
    assert unknown(h,sub)=="UNKNOWN_AFTER_SEND"
    # There is no automatic resend or fabricated evidence.
    assert h.sql("SELECT state FROM effects")==[("UNKNOWN_AFTER_SEND",)]


def test_receiver_restart_cannot_replace_registered_instance(pair,tmp_path):
    h,r=pair
    from core.vnext_anchor import AnchorDenied
    with pytest.raises(AnchorDenied,match="already registered"):
        FixtureReceiver(h.kernel,tmp_path/"replacement.sqlite","receiver",h.keys["receiver"],provision=True)
    sub,req=begin(h)
    first=r.send(req)
    with pytest.raises(Denied):
        r.send(req)
    assert count(r)==1 and r.lookup(sub["operation"])==first


def test_receiver_crash_before_commit_after_marker_is_not_retry_permission(pair):
    h,r=pair
    sub,req=begin(h)
    config=process_config(h,"receiver_before_commit")
    config.update(receiver=str(r.filename),receiver_key=h.keys["receiver"].private_bytes(
        Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex(),request=req)
    proc=subprocess.run([sys.executable,"-m","tests.dr_reset.process_peer"],
                        input=canonical(config)+"\n",capture_output=True,text=True,timeout=20)
    assert proc.returncode==-signal.SIGKILL,(proc.returncode,proc.stderr)
    assert count(r)==0 and r.lookup(sub["operation"]) is None
    with pytest.raises(Denied):
        r.send(req)
    assert unknown(h,sub)=="UNKNOWN_AFTER_SEND"
    assert count(r)==0


def test_cooperative_json_ingress_and_signed_receipt(pair):
    from core.vnext_endpoint import ReferenceEndpoint
    h,r=pair
    endpoint=ReferenceEndpoint(h.kernel)
    def call(name,kind,body,**extra):
        return endpoint.handle(canonical({"request":h.sign(name,kind,body),**extra}).encode())
    assert call("worker","claim",{"effect":h.effect,"contract":h.cd},
                permit=h.sign("issuer","permit",h.permit))=="CLAIMED"
    sub=call("broker","submit",{"effect":h.effect})["submission"]
    receipt=r.send(h.sign("broker","receiver-send",{"effect":h.effect,"operation":sub["operation"]}))
    assert call("broker","unknown",{"effect":h.effect,"operation":sub["operation"]})=="UNKNOWN_AFTER_SEND"
    assert endpoint.handle(canonical({"request":receipt}).encode())=="OBSERVED"
    assert endpoint.handle(canonical({"request":independent_decision(h,r,sub,receipt)}).encode())=="PASS"
    assert count(r)==1
