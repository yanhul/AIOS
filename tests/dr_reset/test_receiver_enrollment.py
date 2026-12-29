"""Separate receiver identity and immutable independently signed W enrollment."""
import json
import os
from pathlib import Path
import sqlite3
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from core.vnext_authority import VERSION,Principal,Denied,canonical,digest
from core.vnext_anchor import FixtureAnchor,AnchorDenied
from core.vnext_witness_ipc import WitnessService,receiver_endorsement
from scripts import dr_reset_receiver as receiver

STORE="a"*64

@pytest.fixture
def env(tmp_path):
    actual=os.getuid()
    assert actual>0
    roles=("owner","issuer","worker","broker","oracle","witness","receiver")
    keys={r:Ed25519PrivateKey.generate() for r in roles}
    principals={r:Principal(r,k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)) for r,k in keys.items()}
    uids={r:actual+100+i for i,r in enumerate(roles)}
    uids["receiver"]=actual
    cfg={"store":STORE,"kernel_uid":actual+200,"principals":{r:{"uid":uids[r],"role":r,"key":p.key.hex()} for r,p in principals.items()},
         "witness":"witness","witness_socket":"/test/w","ledger":str(tmp_path/"ledger.sqlite"),"anchor_db":str(tmp_path/"anchor.sqlite")}
    def sign(role,kind,body):
        return receiver.sign(keys[role],role,kind,body)
    anchor=FixtureAnchor(tmp_path/"anchor.sqlite");anchor.bootstrap(STORE,"b"*64)
    grant=sign("owner","witness-fixture-grant",{"store":STORE,"issuer":"issuer","permit":"p1","permit_digest":"c"*64,"expires":2**40})
    w=WitnessService(anchor,STORE,principals,uids,cfg["kernel_uid"],"witness",keys["witness"],[grant])
    root=tmp_path/"receiver";root.mkdir(mode=0o700)
    key_path=tmp_path/"receiver.key";key_path.write_bytes(keys["receiver"].private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex().encode());key_path.chmod(0o600)
    descriptor,_=receiver.local_descriptor(cfg,"receiver",root,key_path,initialize=True)
    def endorse(d):
        return sign("owner","witness-receiver-enroll",{"store":d["body"]["store"],"receiver":d["body"]["receiver"],"instance":d["body"]["instance"],"descriptor":digest(d)})
    return cfg,keys,principals,uids,root,key_path,descriptor,endorse,w,sign

def test_local_identity_private_immutable_and_describable(env):
    cfg,_,_,_,root,key_path,d,_,_,_=env
    assert receiver.local_descriptor(cfg,"receiver",root,key_path)[0]==d
    assert (root/"receiver.sqlite").stat().st_mode&0o777==0o600
    with pytest.raises(Denied,match="fresh"):receiver.local_descriptor(cfg,"receiver",root,key_path,initialize=True)
    with pytest.raises(Denied):receiver.local_descriptor(cfg,"worker",root,key_path)
    with sqlite3.connect(root/"receiver.sqlite") as db:
        assert db.execute("SELECT instance FROM metadata").fetchone()==(d["body"]["instance"],)
        assert db.execute("SELECT count(*) FROM applied").fetchone()==(0,)
        db.execute("UPDATE metadata SET instance=?",("f"*64,))
    with pytest.raises(Denied,match="mismatch"):receiver.local_descriptor(cfg,"receiver",root,key_path)

def test_owner_and_receiver_signatures_and_one_time_anchor(env,tmp_path):
    cfg,keys,p,uids,root,key_path,d,endorse,w,sign=env
    owner=endorse(d);body={k:d["body"][k] for k in ("store","receiver","instance")}
    query=sign("receiver","receiver-enrollment-status",body)
    assert w._receiver_status(query,uids["receiver"])["status"]=="NOT_ENROLLED"
    with pytest.raises(AnchorDenied):w._enroll(d,owner,uids["receiver"])
    with pytest.raises(AnchorDenied):w._enroll({**d,"signature":"0"*128},owner,uids["owner"])
    with pytest.raises(AnchorDenied):w._enroll(d,sign("worker","witness-receiver-enroll",owner["body"]),uids["owner"])
    wrong=sign("receiver","receiver-descriptor",{**d["body"],"receiver_key":"0"*64})
    with pytest.raises(AnchorDenied):w._enroll(wrong,endorse(wrong),uids["owner"])
    actual=w._enroll(d,owner,uids["owner"])
    assert actual["descriptor"]==digest(d) and actual["owner_proof"]==digest(owner)
    assert w._receiver_status(query,uids["receiver"])==actual
    assert w._enrolled("receiver",d["body"]["instance"])["owner"]==owner
    with pytest.raises(AnchorDenied,match="already"):w._enroll(d,owner,uids["owner"])
    other=sign("receiver","receiver-descriptor",{**d["body"],"instance":"f"*64})
    with pytest.raises(AnchorDenied,match="already"):w._enroll(other,endorse(other),uids["owner"])
    with pytest.raises(AnchorDenied):w._receiver_status(sign("receiver","receiver-enrollment-status",{**body,"instance":"f"*64}),uids["receiver"])
    reopened=FixtureAnchor(Path(cfg["anchor_db"]))
    assert reopened.receiver_enrollment(STORE,"receiver")==w.anchor.receiver_enrollment(STORE,"receiver")
    assert reopened.receiver_identity(STORE,"receiver")==d["body"]["instance"]

def test_corrupt_or_raw_only_witness_enrollment_fails_closed(env):
    cfg,_,_,uids,_,_,d,endorse,w,_=env
    w.anchor.register_receiver(STORE,"receiver",d["body"]["instance"])
    with pytest.raises(AnchorDenied,match="evidence"):w._enrolled("receiver")
    with pytest.raises(AnchorDenied,match="already"):w._enroll(d,endorse(d),uids["owner"])

def test_lost_ack_status_recovery_no_reregistration(env,monkeypatch):
    cfg,_,_,uids,root,key_path,d,endorse,w,_=env
    packet={"descriptor":d,"owner":endorse(d)}
    actual_uid=os.getuid
    def request_local(cfg,op,args):
        # Simulated RPC changes the peer credential, not the W process UID.
        # In this same-process fixture restore actual filesystem identity.
        with monkeypatch.context() as server:
            server.setattr(receiver.os,"getuid",actual_uid)
            if op=="receiver-status":return w._receiver_status(args[0],uids["receiver"])
            return w._enroll(args[0],args[1],uids["owner"])
    monkeypatch.setattr(receiver,"_wrequest",request_local)
    assert receiver.check(cfg,"receiver",root,key_path)["status"]=="NOT_ENROLLED"
    with monkeypatch.context() as mp:
        mp.setattr(receiver.os,"getuid",lambda:uids["owner"])
        assert receiver.enroll(cfg,packet)["status"]=="ENROLLED"
        with pytest.raises(AnchorDenied):receiver.enroll(cfg,packet)
    assert receiver.check(cfg,"receiver",root,key_path)["status"]=="ENROLLED"

def test_private_key_modes_symlink_and_duplicate_file_rejected(env,tmp_path):
    cfg,_,_,_,root,key_path,d,_,_,_=env
    key_path.chmod(0o644)
    with pytest.raises(Denied):receiver.local_descriptor(cfg,"receiver",root,key_path)
    key_path.chmod(0o600)
    link=tmp_path/"link";link.symlink_to(key_path)
    with pytest.raises(Denied):receiver.local_descriptor(cfg,"receiver",root,link)
    hard=tmp_path/"hard";os.link(key_path,hard)
    with pytest.raises(Denied):receiver.local_descriptor(cfg,"receiver",root,key_path)

def test_enrollment_proof_tamper_blocks_registered_receiver(env):
    cfg,_,_,uids,_,_,d,endorse,w,_=env
    w._enroll(d,endorse(d),uids["owner"])
    with sqlite3.connect(cfg["anchor_db"]) as db:
        db.execute("UPDATE receiver_enrollments SET descriptor=?", (json.dumps({**d,"signature":"0"*128}),))
    with pytest.raises(AnchorDenied):w._require_enrolled("receiver",d["body"]["instance"])
