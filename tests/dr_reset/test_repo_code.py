"""Model-free B11 proof of semantic acceptance and exact artifact binding."""
import base64
import json
import subprocess
import sys
from pathlib import Path
import pytest
from core.vnext_authority import (VERSION,Denied,digest, REPO_CODE_CAPABILITY,REPO_CODE_MANIFEST,
    REPO_CODE_POLICY,REPO_CODE_PATH,REPO_CODE_TARGET,REPO_CODE_NODE,REPO_CODE_SUITE)
from core.vnext_repo_decision import ORCHESTRA_COMMIT,ORCHESTRA_TREE,ORACLE_DIGEST,suite_cases
from core.vnext_timon_repo import sha
from core.vnext_timon_code import acceptance_suite,validate_code_scope,RepoCodeReceiver,assemble_code_candidate
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_repo_review import git,commit,call
from tests.dr_reset.test_timon_repo import Fake,register,received

BEFORE=(Path(__file__).parent/'fixtures/b11_ipc_before.py').read_bytes()
NEEDLE=b'    try:return json.loads(_read(sock,n).decode(),object_pairs_hook=_object,parse_constant=_nonfinite)'
A=BEFORE.replace(NEEDLE,b'''    def parse_float(value):
        import math
        number=float(value)
        if not math.isfinite(number):raise IPCError('nonfinite JSON')
        return number
    try:return json.loads(_read(sock,n).decode(),object_pairs_hook=_object,parse_constant=_nonfinite,parse_float=parse_float)''')
B=BEFORE.replace(NEEDLE,b'''    def validate(value):
        if isinstance(value,float) and not (-float('inf') < value < float('inf')):
            raise IPCError('nonfinite JSON')
        if isinstance(value,list):
            for item in value:validate(item)
        elif isinstance(value,dict):
            for item in value.values():validate(item)
        return value
    try:return validate(json.loads(_read(sock,n).decode(),object_pairs_hook=_object,parse_constant=_nonfinite))''')
BAD=BEFORE.replace(NEEDLE,b'''    def parse_float(value):raise IPCError('no floats')
    try:return json.loads(_read(sock,n).decode(),object_pairs_hook=_object,parse_constant=_nonfinite,parse_float=parse_float)''')

@pytest.mark.parametrize('candidate,passed',[(BEFORE,10),(A,14),(B,14),(BAD,10)],ids=["base","parse-float","walk","reject-all"])
def test_behavioral_suite_discriminates(tmp_path,candidate,passed):
    assert sha(BEFORE)=='45dd3782297653598aad3c25b7c4f38447da1584d15184cc6b2e7186ef905bdd'
    raw=acceptance_suite();assert sha(raw)==REPO_CODE_SUITE
    root=tmp_path/'core';root.mkdir();(root/'__init__.py').touch();(root/'vnext_ipc.py').write_bytes(candidate)
    if candidate!=BEFORE:validate_code_scope(BEFORE,candidate)
    observations=[]
    for c in suite_cases(raw):
        args=[sys.executable,*c['argv'][1:]];args[4]=args[4].replace("'/work'",repr(str(tmp_path)))
        p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        observations.append((c['id'],p.returncode,p.stdout.decode()==c['expected_stdout']))
    assert all(rc==0 for _,rc,_ in observations),observations
    assert sum(ok for _,_,ok in observations)==passed,observations
    assert A!=B and sha(A)!=sha(B)

@pytest.fixture
def pilot(tmp_path):
    repo=tmp_path/'repo';repo.mkdir();git(repo,'init','-q')
    path=repo/REPO_CODE_PATH;path.parent.mkdir(parents=True);path.write_bytes(BEFORE)
    (repo/'keep.txt').write_text('unchanged\n');base=commit(repo);tree=git(repo,'rev-parse','HEAD^{tree}')
    p=tmp_path/'kernel';p.mkdir();h=Harness(p,anchored=True,cooperative=True)
    receiver=RepoCodeReceiver(h.kernel,h.receiver.filename,'receiver',h.keys['receiver'])
    raw=acceptance_suite();runner={'orchestra_commit':ORCHESTRA_COMMIT,'orchestra_tree':ORCHESTRA_TREE,
        'oracle_sha256':ORACLE_DIGEST,'dependency_inventory_sha256':'a'*64,'adapter_sha256':'b'*64,'python_sha256':'c'*64}
    plan={'store':h.ledger.store_id,'tenant':'public','project':'code-pilot','repo':'yanhul/AIOS','base_commit':base,'base_tree':tree,
          'scope':[{'path':REPO_CODE_PATH,'op':'modify'}],'max_changed_bytes':131072,'oracle':'oracle','suite':sha(raw),'runner':digest(runner),'expires':180}
    c={'version':VERSION,'store':h.ledger.store_id,'owner':'owner','tenant':'public','project':'code-pilot','mission':digest(plan),
       'node':REPO_CODE_NODE,'worker':'worker','issuer':'issuer','capability':REPO_CODE_CAPABILITY,'manifest':REPO_CODE_MANIFEST,
       'policy':REPO_CODE_POLICY,'receiver':'receiver','receiver_instance':receiver.instance,'target':REPO_CODE_TARGET,
       'action':'propose','source':sha(raw),'proposal_input':sha(BEFORE),'oracle_suite':plan['suite'],'oracle_runner':plan['runner'],
       'cost_usd':0,'max_attempts':1,'expires':170}
    return repo,h,receiver,plan,c,BEFORE,A,raw,runner

def record_review(pilot,tmp_path,candidate,verdict='PASS'):
    repo,h,_,plan,_,_,_,raw,runner=pilot
    obj,obs=assemble_code_candidate(repo/'.git',tmp_path/'candidate.git',plan,candidate)
    o=call(h,'oracle','repo-review-observation',obs)
    rows=[{'id':x['id'],'exit':0,'stdout_sha256':sha(x['expected_stdout'].encode()),'sandboxed':True} for x in suite_cases(raw)]
    if verdict=='FAIL':rows[0]['stdout_sha256']=sha(b'wrong')
    decision={'store':plan['store'],'plan':digest(plan),'observation':o['proof'],'base_commit':plan['base_commit'],
       'candidate_commit':obj,'candidate_tree':obs['candidate_tree'],'suite':base64.b64encode(raw).decode(),'runner':runner,
       'evidence_id':'ev_fixture','report_sha256':'1'*64,'snapshot_sha256':'2'*64,'source_read_only':True,
       'source_unchanged':True,'cases':rows,'verdict':verdict}
    return call(h,'oracle','repo-review-decision',decision)

@pytest.mark.parametrize('candidate,verdict',[(A,'PASS'),(B,'PASS'),(BAD,'FAIL')])
def test_distinct_actual_artifacts_can_be_reviewed(pilot,tmp_path,candidate,verdict):
    repo,h,receiver,plan,c,before,_,raw,runner=pilot
    pilot=repo,h,receiver,plan,c,before,candidate,raw,runner
    effect,sub,fake,request,receipt=received(pilot)
    assert sub['source']==c['oracle_suite'] and receipt['body']['proposal']['artifact_sha256']==sha(candidate)!=sub['source']
    with pytest.raises(Denied,match='no respawn'):receiver.run(request,sub,fake)
    with pytest.raises(Denied,match='linked independent review'):
        call(h,'oracle','decision',{'effect':effect,'receipt':digest(receipt),'evidence':receipt['body']['evidence'],'result':'PASS'})
    decision=record_review(pilot,tmp_path,candidate,verdict)
    assert decision['authority']=='NONE'
    payload={'effect':effect,'receipt':digest(receipt),'review_proof':decision['proof'],'result':verdict}
    assert call(h,'oracle','repo-writer-finalize',payload)==verdict
    h.kernel=h.new_kernel(); assert call(h,'oracle','repo-writer-finalize',payload)==verdict
    status=call(h,'owner','effect-status',{'store':plan['store'],'contract':digest(c),'effect':effect})
    assert status['state']=='TERMINAL' and status['result']==verdict and status['authority']=='NONE'
    with pytest.raises(Denied,match='not confirmed memory'):
        call(h,'owner','memory-promote',{'store':plan['store'],'effect':effect,'receipt':digest(receipt),'decision':status['decision'],'expires':160,'previous':None})

def test_review_valid_other_bytes_cannot_finalize_received_bytes(pilot,tmp_path):
    _,h,_,_,_,*_=pilot
    effect,sub,fake,request,receipt=received(pilot)
    d=record_review(pilot,tmp_path,B)
    with pytest.raises(Denied,match='not the received writer artifact'):
        call(h,'oracle','repo-writer-finalize',{'effect':effect,'receipt':digest(receipt),'review_proof':d['proof'],'result':'PASS'})

@pytest.mark.parametrize('candidate',[BEFORE,A+b'\nprint("PASS")\n',A.replace(b'MAX_FRAME=131072',b'MAX_FRAME=999999')])
def test_scope_rejects_noop_or_other_change(candidate):
    with pytest.raises(Denied):validate_code_scope(BEFORE,candidate)

def test_pinned_suite_and_single_attempt(pilot):
    _,h,_,plan,c,*_=pilot
    call(h,'owner','repo-review-plan',plan)
    with pytest.raises(Denied,match='pinned acceptance suite'):call(h,'owner','contract',{**c,'source':'a'*64})
    with pytest.raises(Denied,match='original public defect input'):call(h,'owner','contract',{**c,'proposal_input':'a'*64})
    call(h,'owner','contract',c)
    with pytest.raises(Denied,match='one writer contract'):call(h,'owner','contract',{**c,'expires':169})

def test_revocation_blocks_code_launch(pilot):
    _,h,receiver,plan,c,before,after,*_=pilot
    _,effect,sub=register(pilot);h.revoke('permit','repo-p');fake=Fake(plan,before,after)
    with pytest.raises(Denied):receiver.run(h.sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']}),sub,fake)
    assert fake.launches==0


def test_code_quarantine_rejection_is_terminal_fail_not_success(pilot,monkeypatch,tmp_path):
    from core import vnext_timon_code as module
    from core.vnext_timon_code import reconcile_code_rejected,independently_observe_code_rejection
    repo,h,receiver,plan,c,before,after,*_=pilot
    _,effect,sub=register(pilot)
    class Rejected(Fake):
        def observe(self,*_):raise Denied('unexpected files or Git metadata changes')
    f=Rejected(plan,before,after);req=h.sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']})
    with pytest.raises(Denied):receiver.run(req,sub,f)
    assert call(h,'broker','unknown',{'effect':effect,'operation':sub['operation']})=='UNKNOWN_AFTER_SEND'
    cache=b'exact generated cache fixture'
    proof={'mission':f.mission_id(None),'review_id':sub['review_id'],'source_base_commit':plan['base_commit'],'workspace_base_commit':'b'*40,
           'input_sha256':sha(before),'suite_sha256':sub['source'],'actual_sha256':sha(after),'cache_sha256':sha(cache),'route':'opencode/deepseek-v4.1-flash-free',
           'route_digest':'a'*64,'result_digest':'b'*64,'live_result_digest':'c'*64,'total_cost_usd':0,'free_only':True,'turn_complete':True,
           'turn_proof':'result-before-scoped-stop','git_verification':'source-plus-quarantined-cache','reason':'EXTRA_WORKSPACE_ARTIFACT'}
    monkeypatch.setattr(module,'read_stopped_code_rejection',lambda *_:(after,cache,proof))
    receipt=reconcile_code_rejected(receiver,sub,f)
    d=independently_observe_code_rejection(h.kernel,receiver.filename,sub,receipt,f)
    with monkeypatch.context() as m:
        m.setattr(module,'read_stopped_code_rejection',lambda *_:(after,b'tampered cache',proof))
        with pytest.raises(Denied,match='independent rejected code artifact'):independently_observe_code_rejection(h.kernel,receiver.filename,sub,receipt,f)
    assert h.sql("select count(*) from events where kind='TERMINAL'")[0][0]==0
    with pytest.raises(Denied,match='negative review cannot pass'):call(h,'oracle','repo-writer-rejection',{**d,'result':'PASS'})
    with pytest.raises(Denied):h.kernel.receive_cooperative(receipt)
    assert call(h,'oracle','repo-writer-rejection',d)=='FAIL'
    assert call(h,'oracle','repo-writer-rejection',d)=='FAIL'
    assert h.sql("select count(*) from events where kind='UNKNOWN_AFTER_SEND'")[0][0]==1
    assert h.sql("select count(*) from events where kind='REPO_WRITER_REJECTED'")[0][0]==1
    status=call(h,'owner','effect-status',{'store':h.ledger.store_id,'effect':effect,'contract':digest(c)})
    assert status['result']=='FAIL' and status['rejection']=='EXTRA_WORKSPACE_ARTIFACT' and status['cache_sha256']==sha(cache) and status['suite_sha256']==sub['source'] and 'expected_sha256' not in status
    import sqlite3
    with sqlite3.connect(receiver.filename) as db:
        assert db.execute('select count(*) from proposal_artifacts').fetchone()[0]==0
        assert db.execute('select data,cache from rejected_code_artifacts').fetchone()==(after,cache)
    assert f.launches==1
