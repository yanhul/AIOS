"""Operational review admission and durable driver on real ledger/Git facts."""
import copy
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
import pytest
from core.vnext_authority import Denied,digest,canonical
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_ipc import IPCError
from core.vnext_repo_decision import ORACLE_RUN_MODE
from core.vnext_git_capture import capture
from tests.dr_reset.test_repo_review import fixture,call
from tests.dr_reset.test_repo_decision import prepare
from scripts import dr_reset_review_run as driver

REAL_PREFLIGHT=driver.runtime_preflight


def new_plan(fixture):
    repo,h,_=fixture
    h,old,b,record=prepare(fixture)
    plan={**old,"execution_mode":ORACLE_RUN_MODE}
    obs=capture(repo/".git",plan,b["candidate_commit"])
    decision={**b,"plan":digest(plan),"observation":digest(h.sign("oracle","repo-review-observation",obs))}
    call(h,"owner","repo-review-plan",plan)
    return repo,h,plan,obs,decision

def admission(h,p,o,nonce="a"*64):
    return h.sign("oracle","repo-review-run-admit",{"store":p["store"],"plan":digest(p),
        "observation":digest(h.sign("oracle","repo-review-observation",o)),"run":nonce})

def go(h,envelope):
    return ReferenceEndpoint(h.kernel).handle(canonical({"request":envelope}).encode())

def status(h,p):
    return call(h,"owner","repo-review-status",{"store":p["store"],"plan":digest(p)})


def test_admission_requires_exact_observed_and_is_one_shot_across_restart(fixture):
    repo,h,p,obs,d=new_plan(fixture)
    e=admission(h,p,obs)
    with pytest.raises(Denied,match="observed"):go(h,e)
    call(h,"oracle","repo-review-observation",obs)
    with pytest.raises(Denied):call(h,"worker","repo-review-run-admit",e["body"])
    with pytest.raises(Denied):call(h,"oracle","repo-review-run-admit",{**e["body"],"observation":"f"*64})
    with pytest.raises(Denied,match="admission"):call(h,"oracle","repo-review-decision",{**d,"run_admission":"f"*64})
    with pytest.raises(Denied,match="admission"):call(h,"oracle","repo-review-decision",d)
    ack=go(h,e)
    assert ack["status"]=="ADMITTED_ONCE" and ack["admission"]==digest(e)
    assert status(h,p)["verification"]=="UNKNOWN"
    h.kernel=h.new_kernel()
    assert status(h,p)["status"]=="REVIEW_RUN_ADMITTED"
    for other in (e,admission(h,p,obs,"b"*64)):
        with pytest.raises(Denied,match="reconcile only"):go(h,other)
    with pytest.raises(Denied):call(h,"oracle","repo-review-decision",{**d,"run_admission":"f"*64})
    result=call(h,"oracle","repo-review-decision",{**d,"run_admission":digest(e)})
    assert result["status"]=="REVIEW_PASS_ONLY" and result["decision"]["run_admission"]==digest(e)
    assert status(h,p)==result
    assert h.sql("SELECT count(*) FROM events WHERE kind='REPO_REVIEW_RUN_ADMITTED'")==[(1,)]


def test_concurrent_admissions_only_one_authorized(fixture):
    _,h,p,obs,_=new_plan(fixture);call(h,"oracle","repo-review-observation",obs)
    envelopes=[admission(h,p,obs,x*64) for x in ("a","b")]
    def attempt(e):
        try:return ReferenceEndpoint(h.new_kernel()).handle(canonical({"request":e}).encode())
        except Denied:return None
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(attempt,envelopes))
    assert sum(x is not None for x in results)==1
    assert status(h,p)["status"]=="REVIEW_RUN_ADMITTED"


def test_admission_proof_loss_cannot_fake_terminal(fixture):
    _,h,p,obs,d=new_plan(fixture);call(h,"oracle","repo-review-observation",obs);e=admission(h,p,obs);go(h,e)
    with h.ledger.transaction() as db:db.execute("DELETE FROM proofs WHERE kind='repo-review-run-admit'")
    with pytest.raises(Denied):status(h,p)
    with pytest.raises(Denied):call(h,"oracle","repo-review-decision",{**d,"run_admission":digest(e)})


@pytest.fixture
def actual_driver(fixture,tmp_path,monkeypatch):
    repo,h,p,obs,d=new_plan(fixture)
    # Source capture is actual Git. Verifier transport is a controlled test
    # substitute here; kernel/anchor/signatures and actual journal are real.
    import base64
    suite=tmp_path/"suite.json";suite.write_bytes(base64.b64decode(d["suite"]))
    orchestra=tmp_path/"orchestra";orchestra.mkdir()
    deps=tmp_path/"deps";deps.mkdir()
    args=SimpleNamespace(git_dir=repo/".git",orchestra_git_dir=orchestra,deps=deps,
                         suite=suite,oracle_key=tmp_path/"key",candidate=obs["candidate_commit"])
    cfg={"store":p["store"],"kernel_socket":"/test","kernel_uid":1}
    owner=h.sign("owner","repo-review-plan",p);calls=[];runs=[]
    monkeypatch.setattr(driver,"registry",lambda cfg:(h.principals,{}))
    monkeypatch.setattr(driver,"oracle_key",lambda *_:h.keys["oracle"])
    monkeypatch.setattr(driver,"runtime_preflight",lambda:None)
    monkeypatch.setattr(driver,"manifest",lambda *_:d["runner"])
    monkeypatch.setattr(driver,"sign_observation",lambda *_:h.sign("oracle","repo-review-observation",capture(repo/".git",p,args.candidate)))
    def verify(cfg,packet,opts,*,admission):
        runs.append(admission)
        assert opts.root.is_dir() and list(opts.root.iterdir())==[]
        assert opts.git_dir==opts.root.parent/"git-copy"/".git"
        assert capture(opts.git_dir,p,args.candidate)==obs
        assert packet["observation"]["body"]==obs
        return h.sign("oracle","repo-review-decision",{**d,"run_admission":admission})
    monkeypatch.setattr(driver,"sign_review",verify)
    def send(path,uid,msg):
        calls.append(msg["request"]["kind"])
        try:return {"ok":True,"value":go(h,msg["request"])}
        except Denied:return {"ok":False,"reason":"DENIED"}
    monkeypatch.setattr(driver,"request",send)
    return h,p,owner,args,cfg,calls,runs,send

def fresh(tmp_path,name):
    r=tmp_path/name;r.mkdir(mode=0o700);return r

def test_operational_review_one_run_and_retained_decision(actual_driver,tmp_path):
    h,p,owner,args,cfg,calls,runs,send=actual_driver
    root=fresh(tmp_path,"run")
    rc,result=driver.once(cfg,root,owner,args)
    assert rc==0 and result["status"]=="REVIEW_PASS_ONLY"
    assert calls==["repo-review-observation","repo-review-run-admit","repo-review-decision"] and len(runs)==1
    assert status(h,p)["proof"]==result["decision_proof"]
    assert {"intent.json","observation.json","observed.json","admission-request.json","admitted.json","decision.json","summary.json","oracle-run","git-copy"}=={f.name for f in root.iterdir()}
    assert all((f.stat().st_mode&0o777)==0o600 for f in root.iterdir() if f.is_file())
    with pytest.raises(Denied):driver.once(cfg,root,owner,args)
    rc,res=driver.once(cfg,fresh(tmp_path,"new-root"),owner,args)
    assert rc==2 and res["phase"]=="ADMISSION_SUBMITTING" and len(runs)==1

@pytest.mark.parametrize("fault",["lost-observation","lost-admission","lost-decision"])
def test_lost_reply_does_not_rerun_or_claim_success(actual_driver,tmp_path,monkeypatch,fault):
    h,p,owner,args,cfg,calls,runs,send=actual_driver
    lost={"lost-observation":"repo-review-observation","lost-admission":"repo-review-run-admit","lost-decision":"repo-review-decision"}[fault]
    def fail(path,uid,msg):
        reply=send(path,uid,msg)
        if msg["request"]["kind"]==lost:raise IPCError("lost reply after commit")
        return reply
    monkeypatch.setattr(driver,"request",fail)
    root=fresh(tmp_path,"lost")
    rc,res=driver.once(cfg,root,owner,args)
    assert rc==3 and res["status"]=="UNKNOWN" and res["retry"] is False
    assert calls.count(lost)==1
    assert len(runs)==(1 if fault=="lost-decision" else 0)
    if fault=="lost-admission":
        assert status(h,p)["status"]=="REVIEW_RUN_ADMITTED"
        monkeypatch.setattr(driver,"request",send)
        rc,res=driver.once(cfg,fresh(tmp_path,"new-root"),owner,args)
        assert rc==2 and not runs
    if fault=="lost-decision":
        assert status(h,p)["verification"]=="PASS"
        retained=json.loads((root/"decision.json").read_text())
        assert go(h,retained)["proof"]==status(h,p)["proof"] and len(runs)==1

def test_actual_signing_wrapper_binds_pinned_verifier_output(fixture,tmp_path,monkeypatch):
    repo,h,p,obs,d=new_plan(fixture)
    owner=h.sign("owner","repo-review-plan",p);observation=h.sign("oracle","repo-review-observation",obs)
    monkeypatch.setattr(driver,"registry",lambda cfg:(h.principals,{}))
    monkeypatch.setattr(driver,"oracle_key",lambda *_:h.keys["oracle"])
    monkeypatch.setattr(driver.time,"time",lambda:100)
    called=[]
    def verifier(*args):
        called.append(args);return copy.deepcopy(d)
    monkeypatch.setattr(driver,"run_review",verifier)
    args=SimpleNamespace(oracle_key=tmp_path/"key",git_dir=repo/".git",orchestra_git_dir=tmp_path/"orch",deps=tmp_path/"deps",suite=tmp_path/"suite",root=tmp_path/"out")
    result=driver.sign_review({"store":p["store"]},{"plan":owner,"observation":observation},args,admission="a"*64)
    assert result==h.sign("oracle","repo-review-decision",{**d,"run_admission":"a"*64})
    assert len(called)==1 and called[0][:3]==(p,obs,digest(observation))

def test_product_legacy_verify_rejects_one_shot_before_execution(tmp_path):
    import subprocess,sys
    root=Path(__file__).resolve().parents[2]
    argv=[sys.executable,str(root/"aios.py"),"review","verify"]
    for name in ("config","git-dir","orchestra-git-dir","deps","suite","oracle-key","root"):
        argv+=["--"+name,str(tmp_path/"missing")]
    r=subprocess.run(argv,input=json.dumps({"plan":{"body":{"execution_mode":ORACLE_RUN_MODE}}}),text=True,capture_output=True)
    assert r.returncode==2 and json.loads(r.stdout)["reason"]=="one-shot review requires review run"


def test_unqualified_interpreter_rejected_before_any_admission(actual_driver,tmp_path,monkeypatch):
    h,p,owner,args,cfg,calls,runs,_=actual_driver
    root=fresh(tmp_path,"outside-runtime")
    monkeypatch.setattr(driver,"runtime_preflight",REAL_PREFLIGHT)
    monkeypatch.setattr(driver.sys,"executable","/opt/private-venv/bin/python")
    with pytest.raises(Denied,match="system Python"):
        driver.once(cfg,root,owner,args)
    assert not calls and not runs and not list(root.iterdir())
    assert status(h,p)["status"]=="AWAITING_OBSERVATION"


def test_blocked_namespace_preflight_does_not_consume_admission(actual_driver,tmp_path,monkeypatch):
    import subprocess
    h,p,owner,args,cfg,calls,runs,_=actual_driver
    root=fresh(tmp_path,'no-namespace')
    monkeypatch.setattr(driver,'runtime_preflight',REAL_PREFLIGHT)
    monkeypatch.setattr(driver.sys,'executable','/usr/bin/python3')
    monkeypatch.setattr(driver.sysconfig,'get_path',lambda _: '/usr/lib')
    import resource
    monkeypatch.setattr(resource,'__file__','/usr/bin/python3')
    def unavailable(*args,**kwargs):raise subprocess.CalledProcessError(1,args[0])
    monkeypatch.setattr(driver.subprocess,'run',unavailable)
    with pytest.raises(Denied,match='namespace capability unavailable'):
        driver.once(cfg,root,owner,args)
    assert not calls and not runs and not list(root.iterdir())
    assert status(h,p)['status']=='AWAITING_OBSERVATION'


def test_private_copy_does_not_write_original_or_import_config(actual_driver,tmp_path,monkeypatch):
    import subprocess
    h,p,owner,args,cfg,calls,runs,_=actual_driver
    original=args.git_dir
    before={str(f.relative_to(original)):f.read_bytes() for f in original.rglob("*") if f.is_file()}
    root=fresh(tmp_path,"copy-proof")
    observation=capture(original,p,args.candidate)
    dest=driver.private_git_copy(original,p,observation,root)
    assert dest!=original and capture(dest,p,args.candidate)==observation
    subprocess.run(["/usr/bin/git","--git-dir="+str(dest),"hash-object","-w","--stdin"],
                   input=b"private verification object",capture_output=True,check=True)
    after={str(f.relative_to(original)):f.read_bytes() for f in original.rglob("*") if f.is_file()}
    assert before==after and not (dest/"objects/info/alternates").exists()
    assert "remote " not in (dest/"config").read_text()
    assert not list((dest/"hooks").glob("*")) if (dest/"hooks").exists() else True


def test_verifier_runtime_exception_retains_hold_after_admission(actual_driver,tmp_path,monkeypatch):
    h,p,owner,args,cfg,calls,runs,_=actual_driver
    def fail(*a,**kw):raise RuntimeError("could not hash files")
    monkeypatch.setattr(driver,"sign_review",fail)
    root=fresh(tmp_path,"verifier-error")
    rc,result=driver.once(cfg,root,owner,args)
    assert rc==2 and result["status"]=="HOLD" and result["phase"]=="VERIFIER_RUNNING" and result["retry"] is False
    assert json.loads((root/"summary.json").read_text())==result
    assert status(h,p)["status"]=="REVIEW_RUN_ADMITTED" and status(h,p)["verification"]=="UNKNOWN"
    assert calls==["repo-review-observation","repo-review-run-admit"] and not (root/"decision.json").exists()
