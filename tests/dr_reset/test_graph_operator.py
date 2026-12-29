"""B18 exact signed owner/oracle client, no arbitrary forwarding or retries."""
import pytest
from types import SimpleNamespace
from core.vnext_authority import Denied
from core.vnext_ipc import IPCError
from scripts import dr_reset_operator as op

CFG={'store':'a'*64,'kernel_socket':'/fixture/socket','kernel_uid':10,'witness':'witness','witness_socket':'/fixture/witness'}

def envelope(kind,role='owner',store='a'*64):return {'signer':role,'kind':kind,'body':{'store':store,'graph':'b'*64},'signature':'0'*128}

@pytest.fixture
def harness(monkeypatch):
    registry=lambda cfg:({'owner':SimpleNamespace(role='owner'),'oracle':SimpleNamespace(role='oracle'),'worker':SimpleNamespace(role='worker'),'witness':SimpleNamespace(role='witness')},{'owner':100,'oracle':200,'worker':300,'witness':400})
    monkeypatch.setattr(op,'registry',registry)
    monkeypatch.setattr('core.vnext_service.registry',registry)
    monkeypatch.setattr(op.os,'getuid',lambda:100)
    calls=[]
    snapshot={'graph':'b'*64,'state':'IN_PROGRESS','authority':'NONE','nodes':[{'id':'a','state':'UNCLAIMED','readiness':'READY','contract':'c'*64,'effect':'d'*64,'operation':None}]}
    def request(path,uid,message):
        calls.append((path,uid,message))
        if path==CFG['witness_socket']:
            from core.vnext_authority import digest
            return {'ok':True,'value':{'graph':'b'*64,'state':'STOPPED_WITNESSED','proof':digest(message['args'][2]),'authority':'NONE','provider_cancel':'NOT_CONFIRMED'}}
        if message['request']['kind']=='mission-graph-stop':
            return {'ok':True,'value':{'graph':'b'*64,'state':'STOPPED_LOCAL','authority':'NONE','provider_cancel':'NOT_CONFIRMED'}}
        return {'ok':True,'value':snapshot}
    monkeypatch.setattr(op,'request',request)
    return calls,snapshot

@pytest.mark.parametrize('command,kind',[('graph-plan','mission-graph-plan'),('graph-status','mission-graph-status'),('experiment-plan','experiment-plan'),('experiment-status','experiment-status'),('experiment-freeze','experiment-freeze')])
def test_exact_owner_routes(harness,command,kind):
    calls,snapshot=harness;e=envelope(kind)
    assert op.invoke(CFG,command,e)=={'ok':True,'value':snapshot}
    assert calls==[('/fixture/socket',10,{'request':e})]


def test_graph_next_is_readonly_one_request(harness):
    calls,snapshot=harness;e=envelope('mission-graph-status');r=op.invoke(CFG,'graph-next',e)
    assert r['value']['snapshot']==snapshot and r['value']['authority']=='NONE'
    assert r['value']['next']['action']=='REQUEST_CLAIM' and len(calls)==1 and calls[0][2]['request']==e
    snapshot['nodes'][0].update(state='UNKNOWN_AFTER_SEND',readiness='UNKNOWN_AFTER_SEND',operation='e'*64)
    r=op.invoke(CFG,'graph-next',e)
    assert r['value']['next']['action']=='REQUEST_RECONCILE' and r['value']['next']['operation']=='e'*64 and len(calls)==2


def test_wrong_role_wrong_kind_and_wrong_store_no_send(harness):
    calls,_=harness
    for c,e in [('graph-next',envelope('send')),('graph-stop',envelope('mission-graph-stop','worker')),('experiment-status',envelope('experiment-status',store='c'*64)),('experiment-stage',envelope('experiment-stage','owner'))]:
        with pytest.raises(Denied):op.invoke(CFG,c,e)
    assert calls==[]


def test_oracle_stage_requires_uid(harness,monkeypatch):
    calls,_=harness;e=envelope('experiment-stage','oracle')
    with pytest.raises(Denied):op.invoke(CFG,'experiment-stage',e)
    monkeypatch.setattr(op.os,'getuid',lambda:200);assert op.invoke(CFG,'experiment-stage',e)['ok'] is True and len(calls)==1
    with pytest.raises(Denied):op.invoke(CFG,'graph-stop',envelope('mission-graph-stop','oracle'))


def test_invalid_graph_reply_fails_closed(harness,monkeypatch):
    monkeypatch.setattr(op,'request',lambda *_:{'ok':True,'value':{'state':'IN_PROGRESS'}})
    with pytest.raises(IPCError):op.invoke(CFG,'graph-next',envelope('mission-graph-status'))


def test_owner_stop_witness_first_even_kernel_offline(harness,monkeypatch):
    from core.vnext_authority import digest
    calls,_=harness;e=envelope('mission-graph-stop')
    ordinary=op.request
    def offline(path,uid,msg):
        if path==CFG['kernel_socket']:calls.append((path,uid,msg));raise IPCError('offline')
        return ordinary(path,uid,msg)
    monkeypatch.setattr(op,'request',offline)
    r=op.invoke(CFG,'graph-stop',e)
    assert r['value']['state']=='STOPPED_WITNESSED' and r['value']['proof']==digest(e)
    assert calls==[('/fixture/witness',400,{'op':'graph-stop','args':['a'*64,'b'*64,e]}),('/fixture/socket',10,{'request':e})]
    calls.clear();assert op.invoke(CFG,'graph-stop-witness',e)==r and len(calls)==1
