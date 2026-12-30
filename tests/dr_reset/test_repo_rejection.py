"""B10 one-shot stopped-result rejection; no model calls or fake PASS."""
import copy
import sqlite3
import pytest
from core.vnext_authority import Denied,digest
from core import vnext_timon_repo as repo_module
from core.vnext_timon_repo import sha,reconcile_rejected,independently_observe_rejection
from tests.dr_reset.test_timon_repo import pilot,register,Fake
from tests.dr_reset.test_repo_review import call


def prepare(pilot,monkeypatch):
    repo,h,receiver,plan,c,before,after,*_=pilot
    _,effect,sub=register(pilot)
    bad=after+b">";fake=Fake(plan,before,bad)
    with pytest.raises(Denied):
        receiver.run(h.sign("broker","receiver-send",{"effect":effect,"operation":sub["operation"]}),sub,fake)
    assert fake.launches==1
    assert call(h,"broker","unknown",{"effect":effect,"operation":sub["operation"]})=="UNKNOWN_AFTER_SEND"
    _,proof=fake.observe("00000000-0000-4000-8000-000000000001","b"*40)
    proof.pop("artifact_sha256")
    proof.update(expected_sha256=sha(after),actual_sha256=sha(bad),live_result_digest="e"*64,
                 turn_proof="result-before-scoped-stop",reason="EXACT_OUTPUT_MISMATCH")
    reads=[]
    def readback(client,mission,op):
        assert mission==proof["mission"] and op==sub["operation"]
        reads.append((mission,op))
        return bad,copy.deepcopy(proof)
    monkeypatch.setattr(repo_module,"read_stopped_rejection",readback)
    receipt=reconcile_rejected(receiver,sub,fake)
    oracle=independently_observe_rejection(h.kernel,receiver.filename,sub,receipt,fake)
    return h,receiver,c,effect,sub,fake,receipt,oracle,reads


def test_actual_negative_fixture_reconciles_append_only_fail(pilot,monkeypatch):
    h,receiver,c,effect,sub,fake,receipt,oracle,reads=prepare(pilot,monkeypatch)
    assert len(reads)==2 and fake.launches==1
    assert receiver.lookup(sub["operation"]) is None
    assert call(h,"oracle","repo-writer-rejection",oracle)=="FAIL"
    h.kernel=h.new_kernel()
    assert call(h,"oracle","repo-writer-rejection",oracle)=="FAIL"
    s=call(h,"owner","effect-status",{"store":c["store"],"contract":digest(c),"effect":effect})
    assert s["state"]=="TERMINAL" and s["result"]=="FAIL" and s["rejection"]=="EXACT_OUTPUT_MISMATCH"
    assert s["actual_sha256"]==oracle["actual_sha256"] and s["expected_sha256"]==c["source"]
    assert h.sql("SELECT count(*) FROM events WHERE kind='UNKNOWN_AFTER_SEND'")[0][0]==1
    assert h.sql("SELECT count(*) FROM events WHERE kind='REPO_WRITER_REJECTED'")[0][0]==1
    assert h.sql("SELECT count(*) FROM events WHERE kind='TERMINAL'")[0][0]==1
    assert call(h,"broker","submit",{"effect":effect})["submission"] is None
    assert reconcile_rejected(receiver,sub,fake)==receipt
    assert fake.launches==1
    with pytest.raises(Denied):
        call(h,"oracle","repo-writer-finalize",{"effect":effect,"receipt":digest(receipt),"review_proof":"a"*64,"result":"PASS"})
    with pytest.raises(Denied,match="not confirmed memory"):
        call(h,"owner","memory-promote",{"store":c["store"],"effect":effect,"receipt":digest(receipt),"decision":s["decision"],"expires":160,"previous":None})


@pytest.mark.parametrize("field,value",[("result","PASS"),("actual_sha256","0"*64),("effect","0"*64)])
def test_false_negative_decision_denied(pilot,monkeypatch,field,value):
    h,_,_,_,_,_,_,oracle,_=prepare(pilot,monkeypatch)
    with pytest.raises(Denied):call(h,"oracle","repo-writer-rejection",{**oracle,field:value})


@pytest.mark.parametrize("key,value",[
    ("actual_sha256","0"*64),("total_cost_usd",1),("free_only",False),("reason","UNKNOWN"),
    ("turn_proof","live-turn-complete"),("review_id","f"*64),("input_sha256","f"*64),
    ("source_base_commit","a"*40),("mission","not-a-uuid")])
def test_signed_negative_receipt_requires_exact_proven_evidence(pilot,monkeypatch,key,value):
    h,_,c,_,sub,_,receipt,oracle,_=prepare(pilot,monkeypatch)
    b={**receipt["body"],"proposal":{**receipt["body"]["proposal"],key:value}}
    b["evidence"]=digest({"operation":sub["operation"],"submission":sub,"proposal":b["proposal"],"outcome":"OBSERVED_REJECTED"})
    with pytest.raises(Denied):
        call(h,"oracle","repo-writer-rejection",{**oracle,"rejection":h.sign("receiver","repo-doc-rejected-receipt",b)})


def test_receiver_and_oracle_must_be_distinct_roles(pilot,monkeypatch):
    h,_,_,_,_,_,receipt,oracle,_=prepare(pilot,monkeypatch)
    for role in ("worker","owner","receiver"):
        with pytest.raises(Denied):call(h,role,"repo-writer-rejection",oracle)
    with pytest.raises(Denied):
        call(h,"oracle","repo-writer-rejection",{**oracle,"rejection":h.sign("oracle","repo-doc-rejected-receipt",receipt["body"])})


def test_negative_receipt_actual_mismatch_and_no_replay(pilot,monkeypatch):
    h,receiver,c,effect,sub,fake,receipt,oracle,_=prepare(pilot,monkeypatch)
    with sqlite3.connect(receiver.filename) as db:
        db.execute("UPDATE rejected_artifacts SET data=? WHERE operation=?",(b"changed",sub["operation"]))
    with pytest.raises(Denied,match="independent rejected artifact evidence mismatch"):
        independently_observe_rejection(h.kernel,receiver.filename,sub,receipt,fake)
    assert h.sql("SELECT state FROM effects WHERE id=?",(effect,))[0][0]=="UNKNOWN_AFTER_SEND"


def test_rejection_not_authority_and_can_reconcile_after_expiry(pilot,monkeypatch):
    h,_,c,effect,sub,_,_,oracle,_=prepare(pilot,monkeypatch)
    h.time=c["expires"]+5
    assert call(h,"oracle","repo-writer-rejection",oracle)=="FAIL"
    assert call(h,"broker","submit",{"effect":effect})["submission"] is None
    assert h.sql("SELECT count(*) FROM events WHERE kind='SUBMITTING'")[0][0]==1


@pytest.mark.parametrize("fault",["none","active","duplicate_stop","expected_output","metadata_changed","wrong_live","free_route_quota","free_route_unknown","durable_failed","durable_crash","durable_end_mismatch","forged_stop_without_journal","intent_without_confirmation","wrong_confirmation"])
def test_readback_actual_git_bytes_and_stopped_route_never_launch(pilot,tmp_path,monkeypatch,fault):
    from types import SimpleNamespace
    from core.vnext_timon_repo import RepoDocCLI,read_stopped_rejection
    from core.vnext_timon_stage import TIMON_SHA,TIMON_TREE,MODEL,ROUTE,verify_timon_evidence,capture_timon_turn_snapshot,record_stop_intent,record_stop_confirmation
    repo,h,_,plan,c,before,after,*_=pilot
    for name in ("pinned","state","workspace","home"):
        (tmp_path/name).mkdir()
    cli=RepoDocCLI(tmp_path/"pinned",tmp_path/"state",tmp_path/"workspace",tmp_path/"home",git_dir=repo/".git",plan=plan)
    cli._git("init","-qb","main")
    (cli.workspace/"candidate.md").write_bytes(before)
    cli._git("add","candidate.md")
    cli._git("-c","user.name=test","-c","user.email=r@e.invalid","commit","-qm","fixture")
    base=cli._git("rev-parse","HEAD");metadata=cli._git_metadata(base)
    (cli.home/"fixture-baseline.json").write_text(__import__("json").dumps({"base":base,"git_metadata":metadata}))
    (cli.workspace/".git/opencode").write_bytes(base.encode())
    actual=after if fault=="expected_output" else after+b">"
    (cli.workspace/"candidate.md").write_bytes(actual)
    if fault=="metadata_changed":(cli.workspace/".git/objects/info/alternates").write_text("/tmp/bad")
    mid="00000000-0000-4000-8000-000000000001";op="9"*64
    agent="aios-dr-reset-"+op[:12]
    route=f"[strict-route:{mid[:8]}] {ROUTE} model={MODEL} credential=anonymous cost=no-billable-credential"
    stop=f"2026-12-28T12:30:55.423+00:00 [stop] agent {agent} by daemon: 1 mission(s)"
    logs=cli.state/"tmp";logs.mkdir()
    (logs/"daemon-test.log").write_text(route+"\n"+stop+"\n"+(stop+"\n" if fault=="duplicate_stop" else ""))
    with sqlite3.connect(cli.state/"timon.db") as db:
        db.execute("CREATE TABLE missions(id TEXT,agent_name TEXT,free_only INTEGER,interrupted_reason TEXT,status TEXT,ended_at INTEGER)")
        db.execute("INSERT INTO missions VALUES(?,?,?,?,?,?)",(mid,agent,1, fault if fault.startswith("free_route_") else "crash" if fault=="durable_crash" else "killed", "failed" if fault=="durable_failed" else "terminated",1798461050000 if fault=="durable_end_mismatch" else 1798461055484))
        db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY,mission_id,type,timestamp,payload)")
        db.execute("INSERT INTO events(mission_id,type,timestamp,payload) VALUES(?,?,?,?)",
                   (mid,"result",1798461055021,'{"is_error":false,"stop_reason":"end_turn","total_cost_usd":0}'))
    live={"id":mid,"status":"running","turn_complete":True,"turn_active":False,"total_cost_usd":0,
          "events":[{"id":1,"type":"result","timestamp":1798461055021,"payload":{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0}}]}
    evidence=verify_timon_evidence(live,mid,[route],1)
    if fault!="forged_stop_without_journal":
        with sqlite3.connect(cli.state/"timon.db") as db:
            snapshot=capture_timon_turn_snapshot(db,mid,result=live)
        intent=record_stop_intent(cli.home,op,mid,agent,snapshot,evidence,requested_ms=1798461055423)
        if fault!="intent_without_confirmation":
            record_stop_confirmation(cli.home,intent,(1,"terminated","killed",1798461055483 if fault=="wrong_confirmation" else 1798461055484))
    (cli.home/"turn-evidence.json").write_text(__import__("json").dumps({**evidence,"mission":mid if fault!="wrong_live" else "bad"}))
    stopped={**live,"status":"terminated","interrupted_reason":"killed","ended_at":1798461055484,
             "agent_name":agent,"backend_override":"opencode","model_override":MODEL}
    if fault=="active":stopped["turn_active"]=True
    real_git=cli._git;real_run=cli._run;calls=[]
    def check_git(*args,cwd=None):
        if cwd==cli.repo:
            return {("rev-parse","HEAD"):TIMON_SHA,("rev-parse","HEAD^{tree}"):TIMON_TREE,("diff","--quiet","HEAD"):""}[args]
        return real_git(*args,cwd=cwd)
    def read_run(args,**kw):
        if args[0]==cli.cli:
            calls.append(args[1:]);assert args[1:]==["status",mid]
            return SimpleNamespace(stdout=__import__("json").dumps(stopped).encode())
        return real_run(args,**kw)
    monkeypatch.setattr(cli,"_git",check_git);monkeypatch.setattr(cli,"_run",read_run)
    if fault in ("none","duplicate_stop"):
        data,proof=read_stopped_rejection(cli,mid,op)
        assert data==actual and proof["actual_sha256"]==sha(actual) and proof["expected_sha256"]==sha(after)
        assert proof["reason"]=="EXACT_OUTPUT_MISMATCH" and proof["turn_proof"]=="result-before-scoped-stop"
    else:
        with pytest.raises(Denied):read_stopped_rejection(cli,mid,op)
    assert calls==[["status",mid]]


def test_revoke_does_not_prevent_recording_known_past_failure(pilot,monkeypatch):
    h,_,c,effect,_,_,_,oracle,_=prepare(pilot,monkeypatch)
    h.revoke("permit","repo-p")
    assert call(h,"oracle","repo-writer-rejection",oracle)=="FAIL"
    assert h.sql("SELECT state FROM effects WHERE id=?",(effect,))[0][0]=="TERMINAL"


def test_even_both_roles_cannot_reject_an_exact_good_hash(pilot,monkeypatch):
    h,_,c,_,sub,_,receipt,oracle,_=prepare(pilot,monkeypatch)
    b={**receipt["body"],"proposal":{**receipt["body"]["proposal"],"actual_sha256":c["source"]}}
    b["evidence"]=digest({"operation":sub["operation"],"submission":sub,"proposal":b["proposal"],"outcome":"OBSERVED_REJECTED"})
    with pytest.raises(Denied,match="artifact identity mismatch"):
        call(h,"oracle","repo-writer-rejection",{**oracle,"actual_sha256":c["source"],
             "rejection":h.sign("receiver","repo-doc-rejected-receipt",b)})


def test_unreserved_unknown_cannot_mint_rejected_receipt(pilot):
    _,h,receiver,plan,c,before,after,*_=pilot
    _,effect,sub=register(pilot)
    assert call(h,"broker","unknown",{"effect":effect,"operation":sub["operation"]})=="UNKNOWN_AFTER_SEND"
    fake=Fake(plan,before,after+b">")
    _,proof=fake.observe("00000000-0000-4000-8000-000000000001","b"*40)
    proof.pop("artifact_sha256")
    proof.update(expected_sha256=sha(after),actual_sha256=sha(after+b">"),live_result_digest="e"*64,
                 turn_proof="result-before-scoped-stop",reason="EXACT_OUTPUT_MISMATCH")
    body={"store":sub["store"],"effect":effect,"operation":sub["operation"],"submission":digest(sub),
          "receiver_instance":receiver.instance,"outcome":"OBSERVED_REJECTED","proposal":proof,
          "evidence":digest({"operation":sub["operation"],"submission":sub,"proposal":proof,"outcome":"OBSERVED_REJECTED"})}
    with pytest.raises(Denied,match="lacks one-shot reservation"):
        call(h,"oracle","repo-writer-rejection",{"effect":effect,"rejection":h.sign("receiver","repo-doc-rejected-receipt",body),
                                               "actual_sha256":proof["actual_sha256"],"result":"FAIL"})
