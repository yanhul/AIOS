"""B13 owner-bound reusable source projection, real Git and model-free fixtures."""
import base64
import json
import os
from pathlib import Path
import py_compile
import subprocess
import sys
import pytest
from core.vnext_authority import (VERSION,Denied,digest,REPO_PUBLIC_WRITER_CAPABILITY,REPO_PUBLIC_WRITER_MANIFEST,
    REPO_PUBLIC_WRITER_POLICY,REPO_PUBLIC_WRITER_NODE)
from core.vnext_repo_decision import ORCHESTRA_COMMIT,ORCHESTRA_TREE,ORACLE_DIGEST,suite_cases
from core.vnext_repo_review import validate_plan
from core.vnext_timon_writer import (PublicWriterReceiver,PublicWriterCLI,assemble_public_candidate,check_scope,project_workspace,sha)
from core.vnext_timon_stage import TimonCLI
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_repo_review import git,commit,call
from tests.dr_reset.test_timon_repo import Fake,register

FIXTURE=Path(__file__).parent/'fixtures/b13_unicode';BEFORE=(FIXTURE/'before.py').read_bytes();PROMPT=(FIXTURE/'prompt.txt').read_bytes();RAW=(FIXTURE/'suite.json').read_bytes()
WRITER={'input_sha256':sha(BEFORE),'prompt_sha256':sha(PROMPT),'functions':['recv_frame','send_frame'],'imports':[],'cache_policy':'reproducible-pyc-v1'}
# Alternative A validates JSON-serializable Unicode using strict UTF-8; variant B walks values/keys.
R=b'    try:return json.loads(_read(sock,n).decode(),object_pairs_hook=_object,parse_constant=_nonfinite,parse_float=_float)'
S=b'    raw=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()'
A=BEFORE.replace(R,b'''    try:
        value=json.loads(_read(sock,n).decode(),object_pairs_hook=_object,parse_constant=_nonfinite,parse_float=_float)
        json.dumps(value,ensure_ascii=False,allow_nan=False).encode('utf-8')
        return value''').replace(S,b'''    try:json.dumps(value,ensure_ascii=False,allow_nan=False).encode('utf-8')
    except UnicodeError as exc:raise IPCError('invalid Unicode') from exc
'''+S)
WALK=b'''    def scalar(v):
        if isinstance(v,str):
            try:v.encode('utf-8')
            except UnicodeError as exc:raise IPCError('invalid Unicode') from exc
        elif isinstance(v,(list,tuple)):
            for item in v:scalar(item)
        elif isinstance(v,dict):
            for key,item in v.items():scalar(key);scalar(item)
'''
B=BEFORE.replace(R,WALK+b'''    try:
        value=json.loads(_read(sock,n).decode(),object_pairs_hook=_object,parse_constant=_nonfinite,parse_float=_float)
        scalar(value)
        return value''').replace(S,WALK+b'    scalar(value)\n'+S)
BAD=BEFORE.replace(R,b'    try:raise IPCError("all input rejected")').replace(S,b'    raise IPCError("all output rejected")')

@pytest.mark.parametrize('candidate,expected',[(BEFORE,10),(A,18),(B,18),(BAD,10)],ids=['base','serialization','walk','reject-all'])
def test_semantic_preflight(tmp_path,candidate,expected):
    root=tmp_path/'core';root.mkdir();(root/'__init__.py').touch();(root/'vnext_ipc.py').write_bytes(candidate)
    if candidate!=BEFORE:check_scope(BEFORE,candidate,WRITER)
    seen=[]
    for c in suite_cases(RAW):
        args=[sys.executable,*c['argv'][1:]];args[4]=args[4].replace("'/work'",repr(str(tmp_path)))
        res=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=10)
        seen.append((c['id'],res.returncode,res.stdout.decode()==c['expected_stdout']))
    assert all(rc==0 for _,rc,_ in seen),seen
    assert sum(ok for _,_,ok in seen)==expected,seen
    assert A!=B

@pytest.fixture
def workspace(tmp_path):
    repo=tmp_path/'timon';repo.mkdir();state=tmp_path/'state';state.mkdir();ws=tmp_path/'ws';ws.mkdir();home=tmp_path/'home';home.mkdir()
    c=TimonCLI(repo,state,ws,home);c.plan={'writer':dict(WRITER)};c.before=BEFORE
    c._git('init','-qb','main');(ws/'candidate.py').write_bytes(BEFORE);c._git('add','candidate.py')
    c._git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-qm','base');base=c._git('rev-parse','HEAD');c.git_metadata=c._git_metadata(base)
    (ws/'candidate.py').write_bytes(A);return c,base

def make_cache(c):
    p=c.workspace/'__pycache__';p.mkdir();f=p/('candidate.'+sys.implementation.cache_tag+'.pyc');py_compile.compile(str(c.workspace/'candidate.py'),cfile=str(f),doraise=True);return f

def test_source_only_no_cache(workspace):
    c,base=workspace;data,products=project_workspace(c,base);assert data==A and products==[]

def test_reproducible_cache_is_retained_not_admitted_as_source(workspace):
    c,base=workspace;f=make_cache(c);raw=f.read_bytes();data,products=project_workspace(c,base)
    assert data==A and products==[{'path':str(f.relative_to(c.workspace)),'sha256':sha(raw),'bytes':len(raw)}] and f.read_bytes()==raw

@pytest.mark.parametrize('variant',['none-policy','tamper','extra','symlink','hardlink','exec-mode','metadata','extra-inside-cache'])
def test_projection_fails_closed(workspace,variant,tmp_path):
    c,base=workspace
    if variant=='none-policy':make_cache(c);c.plan['writer']['cache_policy']='none'
    elif variant=='tamper':f=make_cache(c);f.write_bytes(f.read_bytes()+b'tamper')
    elif variant=='extra':(c.workspace/'unexpected.txt').write_text('bad')
    elif variant=='symlink':f=make_cache(c);other=tmp_path/'other';f.rename(other);f.symlink_to(other)
    elif variant=='hardlink':f=make_cache(c);os.link(f,tmp_path/'other')
    elif variant=='exec-mode':(c.workspace/'candidate.py').chmod(0o755)
    elif variant=='metadata':(c.workspace/'.git/config').write_text('changed')
    elif variant=='extra-inside-cache':make_cache(c);(c.workspace/'__pycache__/extra').write_text('bad')
    with pytest.raises((Denied,OSError)):project_workspace(c,base)

@pytest.mark.parametrize('bad',[BEFORE,A+b'\nprint("pass")\n',A.replace(b'MAX_FRAME=131072',b'MAX_FRAME=1'),A.replace(b'def send_frame(sock,value):',b'def send_frame(sock,value,*extra):')])
def test_scope_not_whole_file_authority(bad):
    with pytest.raises(Denied):check_scope(BEFORE,bad,WRITER)

@pytest.fixture
def pilot(tmp_path):
    repo=tmp_path/'repo';repo.mkdir();git(repo,'init','-q');path=repo/'core/vnext_ipc.py';path.parent.mkdir();path.write_bytes(BEFORE);(repo/'keep.txt').write_text('stable');base=commit(repo);tree=git(repo,'rev-parse','HEAD^{tree}')
    p=tmp_path/'kernel';p.mkdir();h=Harness(p,anchored=True,cooperative=True);receiver=PublicWriterReceiver(h.kernel,h.receiver.filename,'receiver',h.keys['receiver'])
    runner={'orchestra_commit':ORCHESTRA_COMMIT,'orchestra_tree':ORCHESTRA_TREE,'oracle_sha256':ORACLE_DIGEST,'dependency_inventory_sha256':'a'*64,'adapter_sha256':'b'*64,'python_sha256':'c'*64}
    plan={'store':h.ledger.store_id,'tenant':'public','project':'public-writer','repo':'yanhul/AIOS','base_commit':base,'base_tree':tree,'scope':[{'path':'core/vnext_ipc.py','op':'modify'}],'max_changed_bytes':131072,'oracle':'oracle','suite':sha(RAW),'runner':digest(runner),'expires':180,'writer':dict(WRITER)}
    c={'version':VERSION,'store':h.ledger.store_id,'owner':'owner','tenant':'public','project':'public-writer','mission':digest(plan),'node':REPO_PUBLIC_WRITER_NODE,'worker':'worker','issuer':'issuer','capability':REPO_PUBLIC_WRITER_CAPABILITY,'manifest':REPO_PUBLIC_WRITER_MANIFEST,'policy':REPO_PUBLIC_WRITER_POLICY,'receiver':'receiver','receiver_instance':receiver.instance,'target':'candidate.py','action':'propose','source':sha(RAW),'proposal_input':sha(BEFORE),'oracle_suite':plan['suite'],'oracle_runner':plan['runner'],'cost_usd':0,'max_attempts':1,'expires':170}
    return repo,h,receiver,plan,c,BEFORE,A,RAW,runner

class WriterFake(Fake):
    def observe(self,mission,base):
        data,proof=super().observe(mission,base)
        return data,{**proof,'git_verification':'source-projection-v1','writer_digest':digest(self.plan['writer']),'prompt_sha256':self.plan['writer']['prompt_sha256'],'byproducts':[{'path':'__pycache__/candidate.cpython-313.pyc','sha256':'a'*64,'bytes':500}]}

def test_full_signed_flow(pilot,tmp_path):
    repo,h,receiver,plan,c,before,after,raw,runner=pilot
    _,effect,sub=register(pilot);fake=WriterFake(plan,before,after);req=h.sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']});receipt=receiver.run(req,sub,fake)
    assert h.kernel.receive_cooperative(receipt)=='OBSERVED'
    with pytest.raises(Denied,match='no respawn'):receiver.run(req,sub,fake)
    candidate,obs=assemble_public_candidate(repo/'.git',tmp_path/'candidate.git',plan,after)
    assert len(obs['changes'])==1 and obs['changes'][0]['path']=='core/vnext_ipc.py'
    o=call(h,'oracle','repo-review-observation',obs)
    decision={'store':plan['store'],'plan':digest(plan),'observation':o['proof'],'base_commit':plan['base_commit'],'candidate_commit':candidate,'candidate_tree':obs['candidate_tree'],'suite':base64.b64encode(raw).decode(),'runner':runner,'evidence_id':'ev_fixture','report_sha256':'1'*64,'snapshot_sha256':'2'*64,'source_read_only':True,'source_unchanged':True,'cases':[{'id':x['id'],'exit':0,'stdout_sha256':sha(x['expected_stdout'].encode()),'sandboxed':True} for x in suite_cases(raw)],'verdict':'PASS'}
    d=call(h,'oracle','repo-review-decision',decision);assert d['authority']=='NONE'
    assert call(h,'oracle','repo-writer-finalize',{'effect':effect,'receipt':digest(receipt),'review_proof':d['proof'],'result':'PASS'})=='PASS'
    assert call(h,'owner','effect-status',{'store':h.ledger.store_id,'contract':digest(c),'effect':effect})['authority']=='NONE'

@pytest.mark.parametrize('key,value',[('prompt_sha256','a'*64),('writer_digest','b'*64),('byproducts',[{'path':'evil.py','sha256':'a'*64,'bytes':10}])])
def test_tampered_receipt_denied(pilot,key,value):
    _,h,receiver,plan,c,before,after,*_=pilot;_,effect,sub=register(pilot);fake=WriterFake(plan,before,after);req=h.sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']});r=receiver.run(req,sub,fake)
    b=dict(r['body']);proof=dict(b['proposal']);proof[key]=value;b['proposal']=proof;b['evidence']=digest({'operation':sub['operation'],'submission':sub,'proposal':proof})
    with pytest.raises(Denied):h.kernel.receive_cooperative(h.sign('receiver','receipt',b))

def test_plan_and_prompt_binding(pilot,tmp_path):
    repo,h,_,plan,c,*_=pilot
    call(h,'owner','repo-review-plan',plan)
    with pytest.raises(Denied,match='writer plan'):call(h,'owner','contract',{**c,'proposal_input':'b'*64})
    call(h,'owner','contract',c)
    with pytest.raises(Denied,match='one writer contract'):call(h,'owner','contract',{**c,'expires':169})
    with pytest.raises(Denied,match='prompt differs'):
        PublicWriterCLI(tmp_path/'tool',tmp_path/'state',tmp_path/'work',tmp_path/'home',git_dir=repo/'.git',plan=plan,prompt=b'different')
    with pytest.raises(Denied):validate_plan({**plan,'writer':{**plan['writer'],'cache_policy':'arbitrary'}})
