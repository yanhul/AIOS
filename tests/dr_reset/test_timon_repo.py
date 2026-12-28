"""B9 bounded real-file proposal authority and independent finalization.
Model-free fake receiver client, actual Git object assembly, actual SQLite gates.
"""
import base64
import hashlib
import json
from pathlib import Path
from contextlib import contextmanager
import pytest
from core.vnext_authority import (VERSION,Denied,digest,canonical,REPO_DOC_CAPABILITY,REPO_DOC_MANIFEST,REPO_DOC_POLICY,
                                  REPO_DOC_NODE,REPO_DOC_TARGET,REPO_DOC_PATH)
from core.vnext_repo_decision import ORCHESTRA_COMMIT,ORCHESTRA_TREE,ORACLE_DIGEST
from core.vnext_timon_repo import NOTE,RepoDocReceiver,proposed_doc,assemble_candidate,sha
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_repo_review import git,commit,call


@pytest.fixture
def pilot(tmp_path):
    repo=tmp_path/"repo";repo.mkdir();git(repo,"init","-q")
    path=repo/REPO_DOC_PATH;path.parent.mkdir(parents=True);path.write_bytes(b"Reference guide.\n")
    (repo/"keep.txt").write_text("untouched\n")
    base=commit(repo);tree=git(repo,"rev-parse","HEAD^{tree}")
    p=tmp_path/"kernel";p.mkdir();h=Harness(p,anchored=True,cooperative=True)
    # Reuse the already anchored receiver instance with the distinct B9 code.
    receiver=RepoDocReceiver(h.kernel,h.receiver.filename,"receiver",h.keys["receiver"])
    raw=json.dumps({"cases":[{"id":"doc","argv":["/usr/bin/printf","ok"],"expected_stdout":"ok","timeout_s":10}]},sort_keys=True,separators=(",",":")).encode()
    runner={"orchestra_commit":ORCHESTRA_COMMIT,"orchestra_tree":ORCHESTRA_TREE,"oracle_sha256":ORACLE_DIGEST,
            "dependency_inventory_sha256":"a"*64,"adapter_sha256":"b"*64,"python_sha256":"c"*64}
    plan={"store":h.ledger.store_id,"tenant":"public","project":"pilot","repo":"yanhul/AIOS","base_commit":base,"base_tree":tree,
          "scope":[{"path":REPO_DOC_PATH,"op":"modify"}],"max_changed_bytes":131072,"oracle":"oracle",
          "suite":sha(raw),"runner":digest(runner),"expires":180}
    before,after=proposed_doc(repo/".git",plan)
    assert after==before+NOTE
    c={"version":VERSION,"store":h.ledger.store_id,"owner":"owner","tenant":"public","project":"pilot",
       "mission":digest(plan),"node":REPO_DOC_NODE,"worker":"worker","issuer":"issuer",
       "capability":REPO_DOC_CAPABILITY,"manifest":REPO_DOC_MANIFEST,"policy":REPO_DOC_POLICY,
       "receiver":"receiver","receiver_instance":receiver.instance,"target":REPO_DOC_TARGET,
       "action":"propose","source":sha(after),"proposal_input":sha(before),"oracle_suite":plan["suite"],
       "oracle_runner":plan["runner"],"cost_usd":0,"max_attempts":1,"expires":170}
    return repo,h,receiver,plan,c,before,after,raw,runner


def register(pilot):
    _,h,_,plan,c,*_=pilot
    call(h,"owner","repo-review-plan",plan)
    cd=call(h,"owner","contract",c);effect=h.kernel.effect_id(c)
    h.permit={"id":"repo-p","contract":cd,"worker":"worker","issuer_epoch":1,"permit_epoch":1,"expires":160}
    assert h.kernel.claim(h.sign("worker","claim",{"contract":cd,"effect":effect}),h.sign("issuer","permit",h.permit))=="CLAIMED"
    sub=call(h,"broker","submit",{"effect":effect})["submission"]
    return cd,effect,sub


class Fake:
    def __init__(self,plan,before,after):
        self.plan=plan;self.before=before;self.after=after;self.launches=0;self.stops=0
    def prepare(self,sub):return "b"*40
    def launch(self,sub):self.launches+=1;return object()
    def mission_id(self,proc):return "00000000-0000-4000-8000-000000000001"
    def observe(self,mission,base):
        return self.after,{"mission":mission,"review_id":digest(self.plan),"source_base_commit":self.plan["base_commit"],
            "workspace_base_commit":base,"input_sha256":sha(self.before),"artifact_sha256":sha(self.after),
            "route":"opencode/deepseek-v4.1-flash-free","route_digest":"d"*64,"result_digest":"e"*64,
            "total_cost_usd":0,"free_only":True,"turn_complete":True,"turn_proof":"live-turn-complete",
            "git_verification":"exact-inventory+opencode-marker"}
    def stop(self):self.stops+=1


def received(pilot):
    repo,h,receiver,plan,c,before,after,*_=pilot
    _,effect,sub=register(pilot)
    fake=Fake(plan,before,after)
    request=h.sign("broker","receiver-send",{"effect":effect,"operation":sub["operation"]})
    receipt=receiver.run(request,sub,fake)
    assert fake.launches==1
    assert h.kernel.receive_cooperative(receipt)=="OBSERVED"
    return effect,sub,fake,request,receipt


def test_real_git_proposal_observed_then_review_terminal_no_effect_authority(pilot,tmp_path):
    repo,h,receiver,plan,c,before,after,raw,runner=pilot
    effect,sub,fake,request,receipt=received(pilot)
    with pytest.raises(Denied,match="no respawn"):receiver.run(request,sub,fake)
    assert fake.launches==1 and call(h,"broker","submit",{"effect":effect})["submission"] is None
    with pytest.raises(Denied,match="linked independent review"):
        call(h,"oracle","decision",{"effect":effect,"receipt":digest(receipt),"evidence":receipt["body"]["evidence"],"result":"PASS"})
    with pytest.raises(Denied,match="missing exact repo observation"):
        call(h,"oracle","repo-writer-finalize",{"effect":effect,"receipt":digest(receipt),"review_proof":"a"*64,"result":"PASS"})
    candidate,obs=assemble_candidate(repo/".git",tmp_path/"candidate.git",plan,after)
    assert obs["changes"][0]["path"]==REPO_DOC_PATH and obs["changes"][0]["after"]["sha256"]==sha(after)
    o=call(h,"oracle","repo-review-observation",obs)
    b={"store":plan["store"],"plan":digest(plan),"observation":o["proof"],"base_commit":plan["base_commit"],
       "candidate_commit":candidate,"candidate_tree":obs["candidate_tree"],"suite":base64.b64encode(raw).decode(),
       "runner":runner,"evidence_id":"ev_fixture","report_sha256":"1"*64,"snapshot_sha256":"2"*64,
       "source_read_only":True,"source_unchanged":True,"cases":[{"id":"doc","exit":0,"stdout_sha256":sha(b"ok"),"sandboxed":True}],"verdict":"PASS"}
    decision=call(h,"oracle","repo-review-decision",b)
    assert decision["authority"]=="NONE"
    payload={"effect":effect,"receipt":digest(receipt),"review_proof":decision["proof"],"result":"PASS"}
    assert call(h,"oracle","repo-writer-finalize",payload)=="PASS"
    h.kernel=h.new_kernel()
    assert call(h,"oracle","repo-writer-finalize",payload)=="PASS"
    status=call(h,"owner","effect-status",{"store":plan["store"],"contract":digest(c),"effect":effect})
    assert status["state"]=="TERMINAL" and status["result"]=="PASS" and status["authority"]=="NONE"
    with pytest.raises(Denied,match="not confirmed memory"):
        call(h,"owner","memory-promote",{"store":plan["store"],"effect":effect,"receipt":digest(receipt),
               "decision":status["decision"],"expires":160,"previous":None})


def test_one_plan_cannot_be_rebound_to_other_contract(pilot):
    _,h,_,plan,c,*_=pilot
    call(h,"owner","repo-review-plan",plan)
    call(h,"owner","contract",c)
    with pytest.raises(Denied,match="one writer contract"):
        call(h,"owner","contract",{**c,"source":"1"*64})
    assert h.sql("SELECT count(*) FROM events WHERE kind='REPO_WRITER_CONTRACT'")[0][0]==1


@pytest.mark.parametrize("field,value",[("mission","0"*64),("node","other"),("target","other"),
    ("policy","a"*64),("cost_usd",1),("max_attempts",2),("oracle_runner","a"*64),("expires",190)])
def test_no_contract_scope_bypass(pilot,field,value):
    _,h,_,plan,c,*_=pilot
    call(h,"owner","repo-review-plan",plan)
    with pytest.raises(Denied):call(h,"owner","contract",{**c,field:value})
    assert h.sql("SELECT count(*) FROM events WHERE kind='REPO_WRITER_CONTRACT'")[0][0]==0


def test_revocation_before_launch_prevents_actual_fake_send(pilot):
    _,h,receiver,plan,c,before,after,*_=pilot
    _,effect,sub=register(pilot)
    h.revoke("permit","repo-p")
    fake=Fake(plan,before,after)
    with pytest.raises(Denied):
        receiver.run(h.sign("broker","receiver-send",{"effect":effect,"operation":sub["operation"]}),sub,fake)
    assert fake.launches==0
    assert call(h,"broker","submit",{"effect":effect})["submission"] is None


def test_observed_plan_prevents_writer_launch(pilot,tmp_path):
    repo,h,receiver,plan,c,before,after,*_=pilot
    _,effect,sub=register(pilot)
    _,obs=assemble_candidate(repo/".git",tmp_path/"preobserved.git",plan,after)
    call(h,"oracle","repo-review-observation",obs)
    fake=Fake(plan,before,after)
    with pytest.raises(Denied,match="already observed"):
        receiver.run(h.sign("broker","receiver-send",{"effect":effect,"operation":sub["operation"]}),sub,fake)
    assert fake.launches==0


def test_wrong_artifact_refused_never_reconstruct_expected(pilot,tmp_path):
    repo,h,receiver,plan,c,before,after,*_=pilot
    _,effect,sub=register(pilot);fake=Fake(plan,before,b"wrong")
    with pytest.raises(Denied):
        receiver.run(h.sign("broker","receiver-send",{"effect":effect,"operation":sub["operation"]}),sub,fake)
    assert fake.launches==1 and receiver.lookup(sub["operation"]) is None
    with pytest.raises(Denied):assemble_candidate(repo/".git",tmp_path/"nope.git",plan,b"wrong")
    assert not (tmp_path/"nope.git").exists()


def test_signed_paid_or_wrong_plan_receipt_cannot_record_success(pilot):
    _,h,receiver,plan,c,before,after,*_=pilot
    _,effect,sub=register(pilot)
    fake=Fake(plan,before,after)
    request=h.sign("broker","receiver-send",{"effect":effect,"operation":sub["operation"]})
    receipt=receiver.run(request,sub,fake)
    for changes in ({"total_cost_usd":1},{"free_only":False},{"review_id":"1"*64},{"artifact_sha256":"2"*64}):
        body={**receipt["body"],"proposal":{**receipt["body"]["proposal"],**changes}}
        body["evidence"]=digest({"operation":sub["operation"],"submission":sub,"proposal":body["proposal"]})
        with pytest.raises(Denied):h.kernel.receive_cooperative(h.sign("receiver","receipt",body))
    assert h.sql("SELECT state FROM effects WHERE id=?",(effect,))[0][0]=="SUBMITTING"


def test_different_file_scope_not_a_repo_writer_authority(pilot):
    _,h,_,plan,c,*_=pilot
    plan["scope"]=[{"path":"README.md","op":"modify"}]
    call(h,"owner","repo-review-plan",plan)
    with pytest.raises(Denied,match="exact owner review plan"):
        call(h,"owner","contract",{**c,"mission":digest(plan)})
