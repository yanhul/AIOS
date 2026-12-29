"""Real anchored SQLite graph, deterministic scheduling, adversarial handoff."""
import json
from concurrent.futures import ThreadPoolExecutor
import threading
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_broker import FixtureBroker
from core.vnext_mission import template,validate_plan
from core.vnext_graph_scheduler import next_turn
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_repo_review import call


def make(h,nodes=None):
    deps=nodes or {'a':[],'b':['a'],'c':['a'],'d':['b','c']}
    originals={n:{**h.contract,'mission':'graph-fixture','node':'counter-'+n,'source':digest({'fixture':n})} for n in deps}
    plan={'store':h.ledger.store_id,'tenant':h.contract['tenant'],'project':h.contract['project'],'name':'reference-graph',
          'nodes':[{'id':n,'template_sha256':template(originals[n]),'deps':ds} for n,ds in sorted(deps.items())],'expires':200}
    graph=call(h,'owner','mission-graph-plan',plan)['graph'];contracts={n:{**c,'graph':graph,'graph_node':n} for n,c in originals.items()}
    for n,c in contracts.items():call(h,'owner','contract',c)
    return graph,contracts,plan


def status(h,g):return call(h,'owner','mission-graph-status',{'store':h.ledger.store_id,'graph':g})

def claim(h,c,name=None):
    h.cd=digest(c);h.effect=h.kernel.effect_id(c);h.permit={'id':name or 'permit-'+c['graph_node'],'contract':h.cd,'worker':c['worker'],'issuer_epoch':1,'permit_epoch':1,'expires':min(180,c['expires'])}
    return h.kernel.claim(h.sign(c['worker'],'claim',{'contract':h.cd,'effect':h.effect}),h.sign('issuer','permit',h.permit))

def finish(h,c,result='PASS'):
    assert claim(h,c)=='CLAIMED';assert h.send()=='OBSERVED';decision=h.decision();decision['result']=result
    assert h.kernel.finalize(h.sign('oracle','decision',decision))==result


def test_graph_cannot_bypass_join_and_resume(tmp_path):
    h=Harness(tmp_path,anchored=True);g,cs,p=make(h)
    assert next_turn(status(h,g))['node']=='a'
    with pytest.raises(Denied,match='dependency'):claim(h,cs['d'])
    assert h.count()==0
    finish(h,cs['a']);h.kernel=h.new_kernel();h.broker=FixtureBroker(h.kernel)
    assert next_turn(status(h,g))['node']=='b'
    finish(h,cs['b']);assert next_turn(status(h,g))['node']=='c'
    with pytest.raises(Denied,match='dependency'):claim(h,cs['d'])
    finish(h,cs['c']);assert next_turn(status(h,g))['node']=='d';finish(h,cs['d'])
    s=status(h,g);assert s['state']=='TERMINAL_PASS' and all(n['state']=='TERMINAL_PASS' for n in s['nodes']) and h.count()==4
    h.time=250;assert status(h,g)['state']=='TERMINAL_PASS' and next_turn(status(h,g))['action']=='WAIT_OR_TERMINAL'


def test_observed_is_not_pass_and_fail_blocks_child(tmp_path):
    h=Harness(tmp_path,anchored=True);g,cs,_=make(h,{'a':[],'b':['a']})
    assert claim(h,cs['a'])=='CLAIMED';assert h.send()=='OBSERVED';d=h.decision();d['result']='FAIL'
    with pytest.raises(Denied,match='dependency'):claim(h,cs['b'])
    assert h.kernel.finalize(h.sign('oracle','decision',d))=='FAIL'
    s=status(h,g);assert s['state']=='HOLD_FAIL' and s['nodes'][1]['readiness']=='BLOCKED_DEPENDENCY'
    with pytest.raises(Denied,match='dependency'):claim(h,cs['b'])
    assert h.count()==1


def test_local_stop_cancels_claimed_not_running(tmp_path):
    h=Harness(tmp_path,anchored=True);g,cs,_=make(h,{'a':[],'b':['a']})
    claim(h,cs['a']);effect=h.effect
    stop=call(h,'owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':g})
    assert stop['state']=='STOPPED_LOCAL' and stop['provider_cancel']=='NOT_CONFIRMED'
    assert h.sql('select state from effects where id=?',(effect,))[0][0]=='CANCELLED_BEFORE_SEND'
    with pytest.raises(Denied):claim(h,cs['b'])
    assert h.count()==0 and next_turn(status(h,g))['action']=='WAIT_OR_TERMINAL'
    assert call(h,'owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':g})==stop
    assert h.sql("select count(*) from events where kind='MISSION_GRAPH_STOPPED'")[0][0]==1


def test_stop_after_submit_denies_receiver_preserves_unknown(tmp_path):
    h=Harness(tmp_path,anchored=True,cooperative=True);g,cs,_=make(h,{'a':[],'b':['a']});claim(h,cs['a']);effect=h.effect
    result=call(h,'broker','submit',{'effect':effect});sub=result['submission'];call(h,'owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':g})
    with pytest.raises(Denied,match='mission stopped'):h.receiver.send(h.sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']}))
    assert h.receiver.lookup(sub['operation']) is None
    assert call(h,'broker','unknown',{'effect':effect,'operation':sub['operation']})=='UNKNOWN_AFTER_SEND'
    assert status(h,g)['nodes'][0]['state']=='UNKNOWN_AFTER_SEND'
    with pytest.raises(Denied):claim(h,cs['b'])


def test_graph_rejects_mutated_contract_and_nonowner(tmp_path):
    h=Harness(tmp_path,anchored=True);g,cs,p=make(h,{'a':[],'b':['a']})
    for edits in ({'target':'different'},{'tenant':'other'},{'worker':'other_worker'},{'graph_node':'b'},{'expires':199}):
        with pytest.raises(Denied):call(h,'owner','contract',{**cs['a'],**edits})
    with pytest.raises(Denied):call(h,'worker','mission-graph-stop',{'store':h.ledger.store_id,'graph':g})
    with pytest.raises(Denied):call(h,'worker','mission-graph-status',{'store':h.ledger.store_id,'graph':g})
    assert h.sql("select count(*) from events where kind='MISSION_NODE_BOUND'")[0][0]==2

@pytest.mark.parametrize('nodes',[[{'id':'a','template_sha256':'a'*64,'deps':['a']}],[{'id':'a','template_sha256':'a'*64,'deps':['b']},{'id':'b','template_sha256':'b'*64,'deps':['a']}],[{'id':'a','template_sha256':'a'*64,'deps':['missing']}],[{'id':'b','template_sha256':'b'*64,'deps':[]},{'id':'a','template_sha256':'a'*64,'deps':[]}],[{'id':'a','template_sha256':'a'*64,'deps':[]},{'id':'b','template_sha256':'a'*64,'deps':[]}]])
def test_invalid_graphs_denied(nodes):
    with pytest.raises(Denied):validate_plan({'store':'a'*64,'tenant':'t','project':'p','name':'x','nodes':nodes,'expires':200})


def test_graph_requires_anchor(tmp_path):
    h=Harness(tmp_path,anchored=False)
    p={'store':h.ledger.store_id,'tenant':'tenant','project':'project','name':'x','nodes':[{'id':'a','template_sha256':template(h.contract),'deps':[]}],'expires':200}
    with pytest.raises(Denied,match='anchored store'):call(h,'owner','mission-graph-plan',p)


def test_unknown_then_same_receipt_unlocks_dependency(tmp_path):
    h=Harness(tmp_path,anchored=True,cooperative=True);g,cs,_=make(h,{'a':[],'b':['a']});claim(h,cs['a']);effect=h.effect
    sub=call(h,'broker','submit',{'effect':effect})['submission'];r=h.receiver.send(h.sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']}))
    assert call(h,'broker','unknown',{'effect':effect,'operation':sub['operation']})=='UNKNOWN_AFTER_SEND'
    assert status(h,g)['state']=='HOLD_UNKNOWN'
    with pytest.raises(Denied,match='dependency'):claim(h,cs['b'])
    h.kernel=h.new_kernel()
    assert h.receiver.lookup(sub['operation'])==r and h.kernel.receive_cooperative(r)=='OBSERVED'
    with pytest.raises(Denied,match='dependency'):claim(h,cs['b'])
    assert call(h,'oracle','decision',{'effect':effect,'receipt':digest(r),'evidence':r['body']['evidence'],'result':'PASS'})=='PASS'
    assert next_turn(status(h,g))['node']=='b' and claim(h,cs['b'])=='CLAIMED'


def test_real_graph_driver(tmp_path):
    from scripts.dr_reset_graph_demo import demo
    root=tmp_path/'demo';root.mkdir(mode=0o700)
    result=demo(root)
    assert result['verdict']=='PASS_REFERENCE_GRAPH' and result['terminal']==4 and result['unknown_reconciled']==1


def test_graph_stop_send_race_never_observed_after_stop(tmp_path):
    h=Harness(tmp_path,anchored=True);g,cs,_=make(h,{'a':[]});claim(h,cs['a']);effect=h.effect
    start=threading.Barrier(2)
    def sender():
        kernel=h.new_kernel();start.wait()
        try:return FixtureBroker(kernel).dispatch(h.sign('broker','send',{'effect':effect}))
        except Denied:return 'DENIED'
    def stopper():
        from core.vnext_mission import stop
        kernel=h.new_kernel();start.wait();return stop(kernel,h.sign('owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':g}))
    # Test both real SQLite connections under independent anchor fences.
    with ThreadPoolExecutor(max_workers=2) as pool:
        a=pool.submit(sender);b=pool.submit(stopper)
        try:a.result(timeout=15)
        except Denied:pass
        assert b.result(timeout=15)['state']=='STOPPED_LOCAL'
    events=h.sql("select seq,kind from events where kind in ('OBSERVED','MISSION_GRAPH_STOPPED') order by seq")
    assert len(events) in (1,2) and events[-1][1]=='MISSION_GRAPH_STOPPED' and h.count()<=1


def test_stop_anchor_unavailable_is_not_false_confirmation(tmp_path,monkeypatch):
    from core.vnext_anchor import AnchorDenied
    h=Harness(tmp_path,anchored=True);g,cs,_=make(h,{'a':[]});claim(h,cs['a'])
    with monkeypatch.context() as m:
        m.setattr(h.anchor,'verify',lambda *_:(_ for _ in ()).throw(AnchorDenied('unavailable')))
        with pytest.raises(Denied,match='anchor'):call(h,'owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':g})
        with pytest.raises(Denied,match='anchor'):h.send()
    assert h.sql("select count(*) from events where kind='MISSION_GRAPH_STOPPED'")[0][0]==0
    assert h.count()==0


def test_graph_public_writer_requires_dependency_and_review(tmp_path):
    import base64
    from core.vnext_authority import CAPABILITY,MANIFEST
    from core.vnext_repo_decision import suite_cases
    from core.vnext_timon_writer import assemble_public_candidate,sha
    from tests.dr_reset.test_public_writer import WriterFake,pilot as writer_fixture
    # Build the actual signed public-writer fixture in a fresh reference store.
    # pytest fixture wrapper is not invoked; use its original construction function.
    repo,h,receiver,plan,c,before,after,raw,runner=writer_fixture.__wrapped__(tmp_path)
    call(h,'owner','repo-review-plan',plan)
    base={**h.contract,'capability':CAPABILITY,'manifest':MANIFEST,'receiver':'local','receiver_instance':None,'node':'graph-counter','mission':'writer-precheck','source':'a'*64,'project':c['project'],'tenant':c['tenant']}
    after_c={**base,'node':'graph-postcheck','mission':'writer-postcheck','source':'b'*64}
    originals={'a':base,'b':c,'c':after_c};deps={'a':[],'b':['a'],'c':['b']}
    gplan={'store':h.ledger.store_id,'tenant':c['tenant'],'project':c['project'],'name':'writer-workflow','nodes':[{'id':n,'template_sha256':template(v),'deps':deps[n]} for n,v in originals.items()],'expires':190}
    # counter templates must expire no later than graph plan.
    for n in ('a','c'):originals[n]['expires']=185;gplan['nodes'][0 if n=='a' else 2]['template_sha256']=template(originals[n])
    g=call(h,'owner','mission-graph-plan',gplan)['graph'];cs={n:{**v,'graph':g,'graph_node':n} for n,v in originals.items()}
    for v in cs.values():call(h,'owner','contract',v)
    with pytest.raises(Denied,match='dependency'):claim(h,cs['b'])
    finish(h,cs['a']);assert claim(h,cs['b'])=='CLAIMED';effect=h.effect
    sub=call(h,'broker','submit',{'effect':effect})['submission'];fake=WriterFake(plan,before,after)
    receipt=receiver.run(h.sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']}),sub,fake)
    assert h.kernel.receive_cooperative(receipt)=='OBSERVED'
    with pytest.raises(Denied,match='dependency'):claim(h,cs['c'])
    candidate,obs=assemble_public_candidate(repo/'.git',tmp_path/'candidate.git',plan,after);o=call(h,'oracle','repo-review-observation',obs)
    d=call(h,'oracle','repo-review-decision',{'store':plan['store'],'plan':digest(plan),'observation':o['proof'],'base_commit':plan['base_commit'],'candidate_commit':candidate,'candidate_tree':obs['candidate_tree'],'suite':base64.b64encode(raw).decode(),'runner':runner,'evidence_id':'ev_fixture','report_sha256':'1'*64,'snapshot_sha256':'2'*64,'source_read_only':True,'source_unchanged':True,'cases':[{'id':x['id'],'exit':0,'stdout_sha256':sha(x['expected_stdout'].encode()),'sandboxed':True} for x in suite_cases(raw)],'verdict':'PASS'})
    assert call(h,'oracle','repo-writer-finalize',{'effect':effect,'receipt':digest(receipt),'review_proof':d['proof'],'result':'PASS'})=='PASS'
    assert next_turn(status(h,g))['node']=='c';finish(h,cs['c']);assert status(h,g)['state']=='TERMINAL_PASS' and fake.launches==1


def test_graph_demo_does_not_change_caller_umask(tmp_path):
    import os,stat
    from scripts.dr_reset_graph_demo import demo
    root=tmp_path/'demo';root.mkdir(mode=0o700)
    previous=os.umask(0o022)
    try:
        demo(root)
        observed=os.umask(0o022)
        assert observed==0o022
        assert stat.S_IMODE((root/'summary.json').stat().st_mode)==0o600
    finally:os.umask(previous)


def test_independent_stop_before_receiver_send_and_local_reconciliation(tmp_path):
    h=Harness(tmp_path,anchored=True,cooperative=True);g,cs,_=make(h,{'a':[]});claim(h,cs['a']);e=h.effect
    sub=call(h,'broker','submit',{'effect':e})['submission']
    stop=h.sign('owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':g})
    # Independent owner negative while kernel unavailable; no local event.
    h.anchor.record_graph_stop(h.ledger.store_id,g,stop)
    assert not h.sql("select seq from events where kind='MISSION_GRAPH_STOPPED'")
    h.kernel=h.new_kernel()
    assert status(h,g)['state']=='HOLD_UNKNOWN'
    with pytest.raises(Denied,match='mission stopped'):
        h.receiver.send(h.sign('broker','receiver-send',{'effect':e,'operation':sub['operation']}))
    assert h.receiver.lookup(sub['operation']) is None
    assert h.kernel.begin_cooperative(h.sign('broker','submit',{'effect':e}))['submission'] is None
    assert call(h,'owner','mission-graph-stop',stop['body'])['state']=='STOPPED_LOCAL'
    assert h.anchor.is_graph_stopped(h.ledger.store_id,g)


def test_independent_stop_in_commit_fence_after_active_check(tmp_path,monkeypatch):
    h=Harness(tmp_path,anchored=True);g,cs,_=make(h,{'a':[]});claim(h,cs['a'])
    stop=h.sign('owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':g})
    original=h.anchor.fence
    def after_active(store,pre,post,admissions):
        h.anchor.record_graph_stop(store,g,stop)
        return original(store,pre,post,admissions)
    monkeypatch.setattr(h.anchor,'fence',after_active)
    with pytest.raises(Denied,match='fence'):h.send()
    assert h.count()==0


def test_independent_stop_after_receiver_reservation_denies_commit(tmp_path,monkeypatch):
    h=Harness(tmp_path,anchored=True,cooperative=True);g,cs,_=make(h,{'a':[]});claim(h,cs['a']);e=h.effect
    sub=call(h,'broker','submit',{'effect':e})['submission']
    stop=h.sign('owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':g})
    real=h.anchor.receiver_fence
    def after_reservation(store,*args):
        h.anchor.record_graph_stop(store,g,stop)
        return real(store,*args)
    monkeypatch.setattr(h.anchor,'receiver_fence',after_reservation)
    with pytest.raises(Denied,match='anchor transaction failed'):h.receiver.send(h.sign('broker','receiver-send',{'effect':e,'operation':sub['operation']}))
    assert h.receiver.lookup(sub['operation']) is None
