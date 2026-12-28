"""B8 independent review result gates and anchored proof replay."""
import base64
import copy
import hashlib
import json
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_repo_decision import ORCHESTRA_COMMIT,ORCHESTRA_TREE,ORACLE_DIGEST
from core.vnext_git_capture import capture
from tests.dr_reset.test_repo_review import fixture,call,make_candidate


def prepare(fixture):
    repo,h,p=fixture
    suite={"cases":[{"id":"one","argv":["/usr/bin/python3","-c","print(1)"],"expected_stdout":"1\n","timeout_s":20},
                    {"id":"two","argv":["/usr/bin/python3","-c","print(2)"],"expected_stdout":"2\n","timeout_s":20}]}
    raw=json.dumps(suite,sort_keys=True,separators=(",",":")).encode()
    runner={"orchestra_commit":ORCHESTRA_COMMIT,"orchestra_tree":ORCHESTRA_TREE,"oracle_sha256":ORACLE_DIGEST,
            "dependency_inventory_sha256":"a"*64,"adapter_sha256":"b"*64,"python_sha256":"c"*64}
    p.update(suite=hashlib.sha256(raw).hexdigest(),runner=digest(runner))
    call(h,"owner","repo-review-plan",p)
    obs=capture(repo/".git",p,make_candidate(repo))
    record=call(h,"oracle","repo-review-observation",obs)
    b={"store":p["store"],"plan":digest(p),"observation":record["proof"],"base_commit":obs["base_commit"],
       "candidate_commit":obs["candidate_commit"],"candidate_tree":obs["candidate_tree"],
       "suite":base64.b64encode(raw).decode(),"runner":runner,"evidence_id":"ev_fixture",
       "report_sha256":"d"*64,"snapshot_sha256":"e"*64,"source_read_only":True,"source_unchanged":True,
       "cases":[{"id":case["id"],"exit":0,"stdout_sha256":hashlib.sha256(case["expected_stdout"].encode()).hexdigest(),"sandboxed":True} for case in suite["cases"]],"verdict":"PASS"}
    return h,p,b,record


def test_exact_independent_review_only_finalization_and_restart(fixture):
    h,p,b,record=prepare(fixture)
    r=call(h,"oracle","repo-review-decision",b)
    assert r["status"]=="REVIEW_PASS_ONLY" and r["verification"]=="PASS" and r["authority"]=="NONE"
    assert r["observation"]==record["observation"] and r["observation_proof"]==record["proof"]
    h.kernel=h.new_kernel()
    assert call(h,"owner","repo-review-status",{"store":p["store"],"plan":digest(p)})==r
    assert call(h,"oracle","repo-review-decision",b)==r
    assert h.sql("SELECT count(*) FROM events WHERE kind='REPO_REVIEW_DECISION'")[0][0]==1
    assert h.sql("SELECT count(*) FROM effects")[0][0]==0
    with pytest.raises(Denied):
        call(h,"owner","memory-promote",{"store":p["store"],"effect":r["review_id"],
             "receipt":r["observation_proof"],"decision":r["proof"],"expires":160,"previous":None})


@pytest.mark.parametrize("field,value",[
    ("store","f"*64),("plan","f"*64),("observation","f"*64),("base_commit","f"*40),
    ("candidate_commit","f"*40),("candidate_tree","f"*40),
    ("suite","e30="),("runner",{}),("source_read_only",False),("source_unchanged",False),
    ("verdict","FAIL"),("cases",[]),("report_sha256","not-a-hash")])
def test_mismatched_review_proof_denied(fixture,field,value):
    h,p,b,record=prepare(fixture)
    with pytest.raises(Denied):call(h,"oracle","repo-review-decision",{**b,field:value})
    assert call(h,"owner","repo-review-status",{"store":p["store"],"plan":digest(p)})==record


@pytest.mark.parametrize("change",["skip","unknown","mismatch","unsandboxed","partial","duplicate","wrongorder"])
def test_false_pass_denied_complete_ordered_case_inventory(fixture,change):
    h,p,b,_=prepare(fixture)
    x=copy.deepcopy(b)
    if change=="skip":x["cases"][0]["exit"]=77
    elif change=="unknown":x["cases"][0]["exit"]=-1
    elif change=="mismatch":x["cases"][0]["stdout_sha256"]="0"*64
    elif change=="unsandboxed":x["cases"][0]["sandboxed"]=False
    elif change=="partial":x["cases"].pop()
    elif change=="duplicate":x["cases"][1]=x["cases"][0]
    else:x["cases"].reverse()
    with pytest.raises(Denied):call(h,"oracle","repo-review-decision",x)


def test_actual_fail_not_pass_and_decision_immutable(fixture):
    h,p,b,_=prepare(fixture)
    x=copy.deepcopy(b);x["cases"][1]["stdout_sha256"]="f"*64;x["verdict"]="FAIL"
    r=call(h,"oracle","repo-review-decision",x)
    assert r["status"]=="REVIEW_FAIL_ONLY" and r["verification"]=="FAIL" and r["authority"]=="NONE"
    with pytest.raises(Denied,match="conflicting review decision"):call(h,"oracle","repo-review-decision",b)


def test_wrong_role_and_missing_observation_denied(fixture):
    h,p,b,_=prepare(fixture)
    with pytest.raises(Denied):call(h,"worker","repo-review-decision",b)
    with pytest.raises(Denied):call(h,"owner","repo-review-decision",b)
    x={**p,"project":"different"}
    call(h,"owner","repo-review-plan",x)
    with pytest.raises(Denied,match="missing prior proposal observation"):
        call(h,"oracle","repo-review-decision",{**b,"plan":digest(x)})


def test_expired_decision_and_anchor_divergence(fixture):
    h,p,b,_=prepare(fixture)
    h.time=p["expires"]
    with pytest.raises(Denied,match="expired"):call(h,"oracle","repo-review-decision",b)
    h.time=100
    call(h,"oracle","repo-review-decision",b)
    # A ledger without the signed proof cannot claim a historical review PASS.
    with h.ledger.transaction() as db:db.execute("DELETE FROM proofs WHERE kind='repo-review-decision'")
    with pytest.raises(Denied):call(h,"owner","repo-review-status",{"store":p["store"],"plan":digest(p)})
