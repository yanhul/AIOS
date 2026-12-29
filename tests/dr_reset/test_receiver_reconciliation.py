"""Retained receipt recovery, never a launch grant."""
import json
import os
import sqlite3
import pytest
from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
from core.vnext_authority import Denied,canonical,digest
from core.vnext_anchor import AnchorDenied
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_ipc import IPCError
from scripts import dr_reset_receiver as cli
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_cooperative_receiver import begin,unknown,count,independent_decision


@pytest.fixture
def recovery(tmp_path,monkeypatch):
    h=Harness(tmp_path,anchored=True,cooperative=True)
    root=tmp_path/"receiver";root.mkdir(mode=0o700)
    old=h.receiver.filename
    # Create the product identity metadata on the actual fixture DB, without
    # changing the already registered immutable instance or any receipt.
    new=root/"receiver.sqlite"
    db=sqlite3.connect(old)
    try:
        db.execute("CREATE TABLE receiver_identity(schema TEXT PRIMARY KEY,body TEXT NOT NULL)")
        body={"store":h.ledger.store_id,"receiver":"receiver","instance":h.receiver.instance,
              "receiver_key":h.principals["receiver"].key.hex()}
        db.execute("INSERT INTO receiver_identity VALUES(?,?)",(cli.SCHEMA,canonical(body)));db.commit()
    finally:db.close()
    # SQLite handles WAL transfer through its online backup API; moving only
    # the main file can leave committed metadata in the old WAL.
    src=sqlite3.connect(old);dst=sqlite3.connect(new)
    try:src.backup(dst)
    finally:src.close();dst.close()
    new.chmod(0o600);h.receiver.filename=new
    key=tmp_path/"receiver.key";key.write_text(h.keys["receiver"].private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex());key.chmod(0o600)
    actual=os.getuid();uids={n:actual+100+i for i,n in enumerate(h.principals)};uids["receiver"]=actual
    cfg={"store":h.ledger.store_id,"kernel_socket":"/test/kernel","witness_socket":"/test/w","witness":"witness",
         "kernel_uid":actual+200,"principals":{n:{"uid":uids[n],"role":p.role,"key":p.key.hex()} for n,p in h.principals.items()},
         "ledger":str(h.path),"anchor_db":str(h.anchor.filename)}
    calls=[]
    endpoint=ReferenceEndpoint(h.kernel)
    def request(path,uid,packet):
        assert path==cfg["kernel_socket"] and uid==cfg["kernel_uid"]
        calls.append(packet["request"]["kind"])
        try:return {"ok":True,"value":endpoint.handle(canonical(packet).encode())}
        except (Denied,AnchorDenied):return {"ok":False,"reason":"DENIED"}
    monkeypatch.setattr(cli,"request",request)
    sub,req=begin(h)
    args=(cfg,"receiver",root,key,h.effect,sub["operation"])
    return h,sub,req,args,calls,request


def test_missing_receipt_is_unknown_not_send_permission(recovery):
    h,sub,req,args,calls,_=recovery
    result=cli.reconcile(*args)
    assert result["status"]=="HOLD_MISSING_RECEIPT" and not result["reserved"] and result["provider_execution"]=="UNKNOWN"
    assert calls==["receiver-reconciliation-status"] and count(h.receiver)==0
    assert h.sql("SELECT state FROM effects")==[("SUBMITTING",)]
    assert not h.anchor.receiver_reservation(h.ledger.store_id,sub["operation"],"receiver",h.receiver.instance,digest(sub))


def test_actual_retained_receipt_one_delivery_and_terminal_no_resend(recovery):
    h,sub,req,args,calls,_=recovery
    receipt=h.receiver.send(req);unknown(h,sub);h.revoke()
    result=cli.reconcile(*args)
    assert result["status"]=="RECONCILED" and result["kernel_state"]=="OBSERVED" and result["receipt"]==digest(receipt)
    assert calls==["receiver-reconciliation-status","receipt"] and count(h.receiver)==1
    assert h.kernel.finalize(independent_decision(h,h.receiver,sub,receipt))=="PASS"
    assert cli.reconcile(*args)["status"]=="ALREADY_RECONCILED"
    assert calls==["receiver-reconciliation-status","receipt","receiver-reconciliation-status"]
    assert count(h.receiver)==1


def test_lost_reply_explicit_reconciliation_never_relaunches(recovery,monkeypatch):
    h,sub,req,args,calls,request=recovery
    h.receiver.send(req)
    def lost(*a):
        reply=request(*a)
        if a[2]["request"]["kind"]=="receipt":raise IPCError("lost after commit")
        return reply
    monkeypatch.setattr(cli,"request",lost)
    with pytest.raises(IPCError):cli.reconcile(*args)
    assert h.sql("SELECT state FROM effects")==[("OBSERVED",)]
    monkeypatch.setattr(cli,"request",request)
    assert cli.reconcile(*args)["status"]=="ALREADY_RECONCILED"
    assert calls.count("receipt")==1 and count(h.receiver)==1


def test_even_valid_receiver_signature_without_reservation_is_refused(recovery):
    h,sub,req,args,calls,_=recovery
    receipt=h.receiver._receipt(sub)
    with sqlite3.connect(h.receiver.filename) as db:
        db.execute("INSERT INTO applied VALUES(?,?,?)",(sub["operation"],canonical(sub),canonical(receipt)))
    with pytest.raises(Denied,match="lacks witness reservation"):cli.reconcile(*args)
    assert calls==["receiver-reconciliation-status"] and h.sql("SELECT state FROM effects")==[("SUBMITTING",)]


@pytest.mark.parametrize("bad",["signature","submission","operation"])
def test_retained_tamper_never_reaches_receipt_delivery(recovery,bad):
    h,sub,req,args,calls,_=recovery
    receipt=h.receiver.send(req);local=sub
    if bad=="signature":receipt={**receipt,"signature":"0"*128}
    elif bad=="submission":local={**sub,"target":"forged"}
    else:receipt=h.sign("receiver","receipt",{**receipt["body"],"operation":"f"*64})
    with sqlite3.connect(h.receiver.filename) as db:db.execute("UPDATE applied SET submission=?,receipt=?",(canonical(local),canonical(receipt)))
    with pytest.raises((Denied,AnchorDenied)):cli.reconcile(*args)
    assert calls==["receiver-reconciliation-status"] and h.sql("SELECT state FROM effects")==[("SUBMITTING",)]


def test_wrong_operation_instance_and_role_fail_closed(recovery):
    h,sub,req,args,calls,_=recovery
    body={"store":h.ledger.store_id,"effect":h.effect,"operation":sub["operation"],"receiver_instance":h.receiver.instance}
    for role,b in (("worker",body),("receiver",{**body,"operation":"f"*64}),("receiver",{**body,"receiver_instance":"f"*64})):
        with pytest.raises(Denied):h.kernel.receiver_reconciliation_status(h.sign(role,"receiver-reconciliation-status",b))
    assert count(h.receiver)==0


def handoff_env(h,sub):
    return h.sign("broker","receiver-handoff",{"effect":sub["effect"],"operation":sub["operation"],"submission":digest(sub)})


def test_broker_handoff_retained_exact_once_no_reservation(recovery):
    h,sub,req,args,calls,_=recovery
    with pytest.raises(IPCError):cli.accept_handoff(*args)
    env=handoff_env(h,sub)
    prepared=h.kernel.prepare_receiver_handoff(env)
    assert prepared["provider_launch"]=="NOT_AUTHORIZED" and prepared["authority"]=="NONE"
    assert h.kernel.prepare_receiver_handoff(env)==prepared
    retained=cli.accept_handoff(*args)
    assert retained["submission"]==digest(sub) and retained["handoff_proof"]==digest(env) and retained["provider_launch"]=="NOT_AUTHORIZED"
    assert cli.accept_handoff(*args)==retained
    assert h.sql("SELECT count(*) FROM events WHERE kind='RECEIVER_HANDOFF_PREPARED'")==[(1,)]
    with sqlite3.connect(h.receiver.filename) as db:
        row=db.execute("SELECT operation,submission,broker FROM handoffs").fetchall()
    assert row==[(sub["operation"],canonical(sub),canonical(env))]
    assert count(h.receiver)==0 and not h.anchor.receiver_reservation(h.ledger.store_id,sub["operation"],"receiver",h.receiver.instance,digest(sub))


def test_wrong_broker_and_receiver_handoff_binding_denied(recovery):
    h,sub,req,args,calls,_=recovery
    env=handoff_env(h,sub)
    for role,b in (("worker",env["body"]),("broker",{**env["body"],"submission":"f"*64})):
        with pytest.raises(Denied):h.kernel.prepare_receiver_handoff(h.sign(role,"receiver-handoff",b))
    h.kernel.prepare_receiver_handoff(env)
    body={"store":h.ledger.store_id,"effect":h.effect,"operation":sub["operation"],"receiver_instance":h.receiver.instance}
    for role,b in (("worker",body),("receiver",{**body,"receiver_instance":"f"*64})):
        with pytest.raises(Denied):h.kernel.read_receiver_handoff(h.sign(role,"receiver-handoff-read",b))
    assert count(h.receiver)==0


def test_handoff_tampered_reply_never_retained(recovery,monkeypatch):
    h,sub,req,args,calls,request=recovery
    h.kernel.prepare_receiver_handoff(handoff_env(h,sub))
    def altered(*a):
        reply=request(*a)
        reply["value"]["submission"]["target"]="altered"
        return reply
    monkeypatch.setattr(cli,"request",altered)
    with pytest.raises(Denied):cli.accept_handoff(*args)
    with sqlite3.connect(h.receiver.filename) as db:
        assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='handoffs'").fetchone()


def test_handoff_revoke_and_reserved_operation_denied(recovery):
    h,sub,req,args,calls,_=recovery
    env=handoff_env(h,sub);h.kernel.prepare_receiver_handoff(env);cli.accept_handoff(*args)
    h.revoke()
    with pytest.raises(Denied):h.kernel.prepare_receiver_handoff(env)
    with pytest.raises(IPCError):cli.accept_handoff(*args)
    assert count(h.receiver)==0


def test_reserved_operation_no_new_handoff(recovery):
    h,sub,req,args,calls,_=recovery
    env=handoff_env(h,sub);h.kernel.prepare_receiver_handoff(env)
    h.receiver.send(req)
    with pytest.raises(Denied,match="reserved"):h.kernel.prepare_receiver_handoff(env)
    with pytest.raises(IPCError):cli.accept_handoff(*args)
    assert count(h.receiver)==1
