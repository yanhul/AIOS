"""B21 crash after durable receiver receipt; no provider or mutable-workspace recovery."""
import base64
import sqlite3
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_repo_decision import suite_cases
from core.vnext_timon_writer import sha
from scripts.dr_reset_timon_writer_reconcile import recover_receipt,reconcile
from tests.dr_reset.test_public_writer import pilot,WriterFake
from tests.dr_reset.test_timon_repo import register
from tests.dr_reset.test_repo_review import call

def committed(pilot):
    repo,h,receiver,plan,c,before,after,raw,runner=pilot
    _,effect,sub=register(pilot);fake=WriterFake(plan,before,after)
    r=receiver.run(h.sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']}),sub,fake)
    assert call(h,'broker','unknown',{'effect':effect,'operation':sub['operation']})=='UNKNOWN_AFTER_SEND'
    return repo,h,receiver,plan,effect,sub,r

def verifier(pilot,calls):
    *_,raw,runner=pilot
    def verify(plan,obs,proof,candidate,root):
        calls.append(obs['candidate_commit'])
        return {'store':plan['store'],'plan':digest(plan),'observation':proof,'base_commit':plan['base_commit'],'candidate_commit':obs['candidate_commit'],'candidate_tree':obs['candidate_tree'],'suite':base64.b64encode(raw).decode(),'runner':runner,'evidence_id':'ev_fixture','report_sha256':'1'*64,'snapshot_sha256':'2'*64,'source_read_only':True,'source_unchanged':True,'cases':[{'id':x['id'],'exit':0,'stdout_sha256':sha(x['expected_stdout'].encode()),'sandboxed':True} for x in suite_cases(raw)],'verdict':'PASS'}
    return verify

def test_committed_unknown_recovery_and_idempotent_terminal(pilot,tmp_path):
    repo,h,receiver,plan,effect,sub,r=committed(pilot)
    out=tmp_path/'recover';out.mkdir(mode=0o700);calls=[]
    result=reconcile(h.kernel,receiver.filename,effect,repo/'.git',out,h.sign,verify=verifier(pilot,calls))
    assert result['verdict']=='PASS' and result['previous_state']=='UNKNOWN_AFTER_SEND' and result['new_model_calls']==0
    assert len(calls)==1 and result['artifact_sha256']==sha(pilot[6])
    out2=tmp_path/'again';out2.mkdir(mode=0o700)
    replay=reconcile(h.kernel,receiver.filename,effect,repo/'.git',out2,h.sign,existing_candidate=out/'candidate.git',verify=lambda *_:pytest.fail('must not reverify terminal'))
    assert replay['candidate']==result['candidate'] and replay['verdict']=='PASS' and replay['previous_state']=='TERMINAL'
    assert h.sql("SELECT count(*) FROM events WHERE kind='SUBMITTING'")[0][0]==1
    assert h.sql("SELECT count(*) FROM events WHERE kind='TERMINAL'")[0][0]==1

@pytest.mark.parametrize('mutation',["DELETE FROM proposal_artifacts","UPDATE proposal_artifacts SET data=x'01'","UPDATE timon_attempts SET state='UNKNOWN'","UPDATE applied SET submission='{}'","UPDATE metadata SET instance='wrong'"])
def test_partial_or_conflicting_receiver_db_blocks(pilot,mutation):
    repo,h,receiver,_,effect,sub,r=committed(pilot)
    with sqlite3.connect(receiver.filename) as db:db.execute(mutation)
    with pytest.raises(Denied):recover_receipt(h.kernel,receiver.filename,effect,repo/'.git')
    assert h.sql('SELECT state FROM effects WHERE id=?',(effect,))[0][0]=='UNKNOWN_AFTER_SEND'

def test_existing_observation_requires_original_exact_candidate(pilot,tmp_path):
    repo,h,receiver,plan,effect,sub,r=committed(pilot);out=tmp_path/'recover';out.mkdir(mode=0o700)
    def fail(*_):raise Denied('review interrupted')
    with pytest.raises(Denied,match='interrupted'):reconcile(h.kernel,receiver.filename,effect,repo/'.git',out,h.sign,verify=fail)
    second=tmp_path/'second';second.mkdir(mode=0o700)
    with pytest.raises(Denied,match='exact candidate'):reconcile(h.kernel,receiver.filename,effect,repo/'.git',second,h.sign,verify=verifier(pilot,[]))
    assert reconcile(h.kernel,receiver.filename,effect,repo/'.git',second,h.sign,existing_candidate=out/'candidate.git',verify=verifier(pilot,[]))['verdict']=='PASS'

def test_recovery_does_not_seek_active_or_extend_expired_plan(pilot,tmp_path):
    repo,h,receiver,plan,effect,sub,r=committed(pilot)
    h.w_fail=True;h.time=190
    out=tmp_path/'recovery';out.mkdir(mode=0o700)
    with pytest.raises(Denied,match='expired review plan'):
        reconcile(h.kernel,receiver.filename,effect,repo/'.git',out,h.sign,verify=lambda *_:pytest.fail('expired plan may not review'))
    assert h.sql('SELECT state FROM effects WHERE id=?',(effect,))[0][0]=='OBSERVED'
    assert h.sql("SELECT count(*) FROM events WHERE kind='SUBMITTING'")[0][0]==1

def test_recovery_rejects_corrupted_receipt_signature(pilot):
    import json
    repo,h,receiver,plan,effect,sub,r=committed(pilot)
    r['signature']='0'*128
    with sqlite3.connect(receiver.filename) as db:db.execute('UPDATE applied SET receipt=?',(json.dumps(r),))
    with pytest.raises(Denied):recover_receipt(h.kernel,receiver.filename,effect,repo/'.git')
    assert h.sql('SELECT state FROM effects WHERE id=?',(effect,))[0][0]=='UNKNOWN_AFTER_SEND'
