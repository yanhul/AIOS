"""B16 domain graph stage admission, independent signed evidence, one OOS use."""
import json
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_experiment import DOMAIN,STAGES,DEPS,stage_subject,validate
from core.vnext_mission import template
from core.vnext_graph_scheduler import next_turn
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_repo_review import call
from tests.dr_reset.test_mission_graph import claim,finish,status


def experiment(h,label='one',register_plan=True,**edits):
    plan={'store':h.ledger.store_id,'graph':'a'*64,'repo':'yanhul/try','code_commit':'1'*40,'code_tree':'2'*40,
          'dataset_sha256':'d'*64,'feature_manifest_sha256':'e'*64,'protocol_sha256':'f'*64,'cost_model_sha256':'1'*64,'candidate_sha256':digest({'candidate':label}),
          'partitions':[{'role':'is','start':0,'end':60,'sha256':'3'*64},{'role':'validation','start':60,'end':80,'sha256':'4'*64},{'role':'oos','start':80,'end':100,'sha256':'5'*64}],
          'oracle':'oracle','expires':195,**edits}
    originals={n:{**h.contract,'mission':'experiment-'+label,'node':n,'source':stage_subject(plan,n),'expires':190} for n in STAGES}
    gplan={'store':h.ledger.store_id,'tenant':'tenant','project':'project','name':'experiment-'+label,'domain':DOMAIN,
           'nodes':[{'id':n,'template_sha256':template(originals[n]),'deps':DEPS[n]} for n in sorted(STAGES)],'expires':200}
    graph=call(h,'owner','mission-graph-plan',gplan)['graph'];plan['graph']=graph
    contracts={n:{**c,'graph':graph,'graph_node':n} for n,c in originals.items()}
    if register_plan:
        ex=call(h,'owner','experiment-plan',plan)['experiment']
        for c in contracts.values():call(h,'owner','contract',c)
    else:ex=digest(plan)
    return graph,ex,contracts,plan


def evidence(h,f,stage,outcome='PASS',**edits):
    g,ex,cs,plan=f;c=cs[stage];e=h.kernel.effect_id(c)
    d=json.loads(h.sql('SELECT decision FROM effects WHERE id=?',(e,))[0][0])
    b={'store':h.ledger.store_id,'experiment':ex,'stage':stage,'effect':e,'decision_sha256':digest(d),'subject_sha256':stage_subject(plan,stage),
       'evidence_sha256':digest({'model_free_fixture':stage,'result':outcome}),'outcome':outcome,**edits}
    return call(h,'oracle','experiment-stage',b)


def complete(h,f,stage,outcome='PASS'):
    _,_,cs,_=f;c=cs[stage]
    # Unique permits for multiple experiments: helper uses graph_node by default.
    assert claim(h,c,name='p-'+c['mission']+'-'+stage)=='CLAIMED';assert h.send()=='OBSERVED'
    assert h.kernel.finalize(h.sign('oracle','decision',h.decision()))=='PASS'
    return evidence(h,f,stage,outcome)


def freeze(h,f,proof):return call(h,'owner','experiment-freeze',{'store':h.ledger.store_id,'experiment':f[1],'is_proof':proof})


def test_graph_cannot_bypass_independent_stage_and_freeze(tmp_path):
    h=Harness(tmp_path,anchored=True);f=experiment(h);g,ex,cs,plan=f
    assert next_turn(status(h,g))['node']=='compile'
    assert claim(h,cs['compile'])=='CLAIMED';assert h.send()=='OBSERVED';assert h.kernel.finalize(h.sign('oracle','decision',h.decision()))=='PASS'
    assert next_turn(status(h,g))['action']=='REQUEST_DOMAIN_ORACLE'
    with pytest.raises(Denied,match='prior stage evidence'):claim(h,cs['signal'])
    ev=evidence(h,f,'compile');assert ev['authority']=='NONE'
    assert next_turn(status(h,g))['node']=='signal';complete(h,f,'signal');sel=complete(h,f,'is')
    turn=next_turn(status(h,g));assert turn['action']=='REQUEST_OWNER_FREEZE' and turn['is_proof']==sel['proof']
    with pytest.raises(Denied,match='not frozen'):claim(h,cs['validation'])
    with pytest.raises(Denied,match='exact independent IS PASS'):freeze(h,f,'a'*64)
    assert freeze(h,f,sel['proof'])['authority']=='NONE';complete(h,f,'validation')
    assert next_turn(status(h,g))['node']=='oos';assert claim(h,cs['oos'])=='CLAIMED';assert h.send()=='OBSERVED'
    assert h.kernel.finalize(h.sign('oracle','decision',h.decision()))=='PASS'
    s=status(h,g);assert s['state']=='WAITING_DOMAIN_EVIDENCE' and next_turn(s)['action']=='REQUEST_DOMAIN_ORACLE'
    evidence(h,f,'oos');assert status(h,g)['state']=='TERMINAL_PASS'
    summary=call(h,'owner','experiment-status',{'store':h.ledger.store_id,'experiment':ex})
    assert summary['frozen'] is True and summary['holdout_reserved'] is True and all(x['outcome']=='PASS' for x in summary['stages']) and summary['production']=='HOLD'
    with pytest.raises(Denied):call(h,'worker','experiment-status',{'store':h.ledger.store_id,'experiment':ex})


def test_semantic_fail_holds_despite_fixture_pass(tmp_path):
    h=Harness(tmp_path,anchored=True);f=experiment(h);complete(h,f,'compile','FAIL')
    assert status(h,f[0])['state']=='HOLD_DOMAIN'
    with pytest.raises(Denied,match='prior domain stage FAIL'):claim(h,f[2]['signal'])
    assert next_turn(status(h,f[0]))['action']=='WAIT_OR_TERMINAL'


def test_holdout_consumed_once_even_if_first_oos_never_sends(tmp_path):
    h=Harness(tmp_path,anchored=True);f=experiment(h,'first');complete(h,f,'compile');complete(h,f,'signal');p=complete(h,f,'is');freeze(h,f,p['proof']);complete(h,f,'validation')
    assert claim(h,f[2]['oos'],name='p-first-oos')=='CLAIMED'
    call(h,'owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':f[0]})
    second=experiment(h,'second');complete(h,second,'compile');complete(h,second,'signal');p=complete(h,second,'is');freeze(h,second,p['proof']);complete(h,second,'validation')
    assert status(h,second[0])['state']=='HOLD_DOMAIN'
    with pytest.raises(Denied,match='already consumed'):claim(h,second[2]['oos'],name='p-second-oos')
    assert h.sql("select count(*) from events where kind='EXPERIMENT_HOLDOUT_RESERVED'")[0][0]==1


def test_missing_plan_wrong_subject_or_false_stage_denied(tmp_path):
    h=Harness(tmp_path,anchored=True);f=experiment(h,register_plan=False)
    with pytest.raises(Denied,match='owner experiment plan'):call(h,'owner','contract',f[2]['compile'])
    call(h,'owner','experiment-plan',f[3]);[call(h,'owner','contract',c) for c in f[2].values()]
    assert claim(h,f[2]['compile'])=='CLAIMED';assert h.send()=='OBSERVED'
    assert h.kernel.finalize(h.sign('oracle','decision',h.decision()))=='PASS'
    with pytest.raises(Denied,match='subject mismatch'):evidence(h,f,'compile',subject_sha256='a'*64)
    with pytest.raises(Denied,match='contradicts'):evidence(h,f,'compile',decision_sha256='a'*64)
    e=evidence(h,f,'compile')
    with pytest.raises(Denied,match='conflicting'):evidence(h,f,'compile',outcome='FAIL')
    assert evidence(h,f,'compile')==e


def test_overlapping_duplicate_wrong_role_partition_denied(tmp_path):
    h=Harness(tmp_path,anchored=True);_,_,_,plan=experiment(h,register_plan=False)
    for change in ({'start':59},{'sha256':'3'*64},{'role':'oos'}):
        p={**plan,'partitions':[plan['partitions'][0],{**plan['partitions'][1],**change},plan['partitions'][2]]}
        with pytest.raises(Denied):validate(p)


def test_synthetic_actual_partition_reads(tmp_path):
    from scripts.dr_reset_experiment_demo import demo
    p=tmp_path/'demo';p.mkdir(mode=0o700)
    r=demo(p)
    assert r['verdict']=='PASS_SYNTHETIC_DOMAIN_GRAPH' and r['actual_try_engine'] is False and r['partition_reads']==['is','is','validation','oos']
    assert r['holdout_state']=='RESERVED_THIS_EXPERIMENT'
