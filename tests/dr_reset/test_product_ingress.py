"""Actual product entrypoint, role gate and package, no provider execution."""
import json
import os
from pathlib import Path
import subprocess
import sys
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from cli import vnext
from core.vnext_authority import VERSION,Principal,Denied,canonical
from core.vnext_anchor import AnchorDenied
from core.vnext_ipc import IPCError
from core import vnext_service

ROOT=Path(__file__).resolve().parents[2]
CFG={"store":"a"*64,"kernel_socket":"/test/kernel.sock","kernel_uid":9000}

@pytest.fixture
def role_gate(monkeypatch):
    roles=("owner","issuer","worker","broker","receiver","oracle")
    keys={n:Ed25519PrivateKey.generate() for n in roles}
    principals={n:Principal(n,k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)) for n,k in keys.items()}
    uids={n:100+i for i,n in enumerate(roles)}
    peer={"uid":uids["owner"]};calls=[]
    def signed(role,kind,body):
        p={"signer":role,"kind":kind,"body":body}
        return {**p,"signature":keys[role].sign(canonical({"version":VERSION,**p}).encode()).hex()}
    monkeypatch.setattr(vnext_service,"registry",lambda cfg:(principals,uids))
    monkeypatch.setattr(vnext.os,"getuid",lambda:peer["uid"])
    def request(path,uid,msg):calls.append((path,uid,msg));return {"ok":True,"value":"OBSERVED"}
    monkeypatch.setattr(vnext_service,"request",request)
    return signed,peer,uids,calls

def test_product_role_bind_signed_graph_only(role_gate):
    sign,peer,uids,calls=role_gate
    body={"store":CFG["store"],"graph":"b"*64,"graph_node":"n"}
    good=sign("owner","contract",body)
    assert vnext.relay(CFG,("mission","bind"),good)["ok"]
    assert calls==[(CFG["kernel_socket"],CFG["kernel_uid"],{"request":good})]
    for bad in (sign("owner","contract",{"store":CFG["store"]}),sign("owner","send",body),
                sign("owner","contract",{**body,"store":"c"*64}),{**good,"signature":"0"*128}):
        with pytest.raises((Denied,AnchorDenied)):vnext.relay(CFG,("mission","bind"),bad)
    peer["uid"]=uids["worker"]
    with pytest.raises(Denied):vnext.relay(CFG,("mission","bind"),good)
    assert len(calls)==1

def test_product_worker_claim_requires_issuer_signed_permit(role_gate):
    sign,peer,uids,calls=role_gate;peer["uid"]=uids["worker"]
    good={"request":sign("worker","claim",{"effect":"d"*64,"contract":"c"*64}),
          "permit":sign("issuer","permit",{"id":"p1"})}
    assert vnext.relay(CFG,("mission","claim"),good)["ok"]
    assert calls[-1][2]==good
    for packet in ({**good,"permit":sign("worker","permit",{"id":"p1"})},
                   {**good,"permit":{**good["permit"],"signature":"0"*128}},{**good,"extra":True}):
        with pytest.raises((Denied,AnchorDenied)):vnext.relay(CFG,("mission","claim"),packet)
    assert len(calls)==1

@pytest.mark.parametrize("route,role,kind",[(r,role,kind) for r,(role,kind) in vnext.RELAY.items() if kind not in ("claim","contract")])
def test_each_explicit_role_route_one_send(role_gate,route,role,kind):
    sign,peer,uids,calls=role_gate;peer["uid"]=uids[role]
    env=sign(role,kind,{"effect":"d"*64})
    assert vnext.relay(CFG,route,env)["ok"] and len(calls)==1
    with pytest.raises((Denied,AnchorDenied)):vnext.relay(CFG,route,sign(role,"other",env["body"]))
    peer["uid"]=uids["issuer"]
    with pytest.raises(Denied):vnext.relay(CFG,route,env)
    assert len(calls)==1

def test_lost_reply_never_auto_replayed(role_gate,monkeypatch):
    sign,peer,uids,calls=role_gate;peer["uid"]=uids["broker"]
    def fail(*args):calls.append(args);raise IPCError("lost")
    monkeypatch.setattr(vnext_service,"request",fail)
    with pytest.raises(IPCError):vnext.relay(CFG,("mission","submit"),sign("broker","submit",{"effect":"d"*64}))
    assert len(calls)==1

def test_public_aios_entrypoint_routes_and_does_not_load_legacy():
    p=subprocess.run([sys.executable,str(ROOT/"aios.py"),"routes"],capture_output=True,text=True,check=True)
    out=json.loads(p.stdout)
    assert out==vnext.route_inventory()
    assert {"mission claim","mission submit","review verify","task-control serve"}<={r["command"] for r in out["routes"]}
    code="import sys,aios;assert aios.main(['routes'])==0;assert 'cli.aios' not in sys.modules;assert 'core.runtime' not in sys.modules;assert 'core.mutation' not in sys.modules"
    subprocess.run([sys.executable,"-c",code],cwd=ROOT,capture_output=True,check=True)
    r=subprocess.run([sys.executable,str(ROOT/"aios.py"),"mission","execute","--config","/missing"],capture_output=True,text=True)
    assert r.returncode==2 and json.loads(r.stdout)["status"]=="DENIED"

def test_public_entrypoint_invalid_packet_fails_closed():
    p=subprocess.run([sys.executable,str(ROOT/"aios.py"),"mission","claim","--config","/missing"],
        input='{"request":1,"request":2}',capture_output=True,text=True)
    assert p.returncode==2 and json.loads(p.stdout)["status"]=="DENIED"

def test_historical_inspect_no_longer_exports_legacy_snapshot_writer():
    from cli import aios
    assert not hasattr(aios,"run_snapshot")
