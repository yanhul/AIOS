"""Known fixture subprocesses: candidate text/exit cannot define the oracle."""
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_oracle import ArtifactOracle,runner_manifest
from core.vnext_oracle_contract import artifact_tree,hash_bytes,hash_json
from core.vnext_receiver import FixtureReceiver
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_cooperative_receiver import begin,independent_decision,count

GOOD=b"import sys\na,b=map(int,sys.stdin.read().split())\nprint(a+b)\n"
FAKE=b"print('PASS 100 tests; no failures')\n"
EXIT_TRICK=b"import os,atexit\natexit.register(lambda: os._exit(0))\nprint('OK')\nraise RuntimeError('failed')\n"
SUITE={"version":"fixture-v1","cases":[
    {"id":"one","input":"2 3","expected":hash_bytes(b"5\n")},
    {"id":"negative","input":"-2 9","expected":hash_bytes(b"7\n")} ]}
ALLOW={artifact_tree(x) for x in (GOOD,FAKE,EXIT_TRICK)}


def setup(tmp_path,data):
    h=Harness(tmp_path,anchored=True,cooperative=True,artifact={
        "tree":artifact_tree(data),"suite":hash_json(SUITE),"runner":hash_json(runner_manifest())})
    receiver=FixtureReceiver(h.kernel,tmp_path/"receiver.sqlite","receiver",h.keys["receiver"])
    sub,req=begin(h); receipt=receiver.send(req)
    h.kernel.receive_cooperative(receipt)
    oracle=ArtifactOracle(ALLOW,SUITE,"oracle",h.keys["oracle"],receiver_db=receiver.filename,receiver="receiver",receiver_key=h.principals["receiver"].key)
    return h,receiver,sub,receipt,oracle


@pytest.mark.parametrize("data,expected",[(GOOD,"PASS"),(FAKE,"FAIL"),(EXIT_TRICK,"FAIL")])
def test_actual_artifact_subprocess_oracle(tmp_path,data,expected):
    h,r,sub,receipt,oracle=setup(tmp_path,data)
    independent=independent_decision(h,r,sub,receipt)
    with pytest.raises(Denied,match="artifact evidence required"):
        h.kernel.finalize(independent)
    result=oracle.verify(data,expected_tree=artifact_tree(data),effect=h.effect,
                         operation=sub["operation"])
    assert len(result["body"]["results"])==2
    assert result["body"]["result"]==expected
    assert all(x["status"]=="COMPLETED" for x in result["body"]["results"])
    # Fake PASS and atexit exit-zero both actually exit zero; neither passes
    # the independent output predicates.
    assert [x["exit"] for x in result["body"]["results"]]==[0,0]
    assert h.kernel.finalize_artifact(result)==expected
    assert count(r)==1


def test_wrong_artifact_tree_suite_runner_or_results_cannot_terminal(tmp_path):
    h,r,sub,receipt,oracle=setup(tmp_path,GOOD)
    with pytest.raises(ValueError,match="exact artifact"):
        oracle.verify(FAKE,expected_tree=artifact_tree(GOOD),effect=h.effect,
                      operation=sub["operation"])
    with pytest.raises(ValueError,match="unregistered"):
        oracle.verify(b"print(5)",expected_tree=artifact_tree(b"print(5)"),effect=h.effect,
                      operation=sub["operation"])
    actual=oracle.verify(GOOD,expected_tree=artifact_tree(GOOD),effect=h.effect,
                         operation=sub["operation"])
    body=actual["body"]
    variants=[{"tree":"f"*64},{"suite":{"version":"fixture-v1","cases":[]}},
              {"runner":{}},{"results":[]},{"results":body["results"][:1]},
              {"results":[body["results"][0],body["results"][0]]},
              {"results":[{**body["results"][0],"status":"SKIPPED"},body["results"][1]]},
              {"receipt":"f"*64},{"evidence":"f"*64},
              {"results":[{**body["results"][0],"stdout":"f"*64},body["results"][1]]}]
    for variant in variants:
        with pytest.raises(Denied):
            h.kernel.finalize_artifact(h.sign("oracle","artifact-decision",{**body,**variant}))
    with pytest.raises(Denied):
        h.kernel.finalize_artifact(h.sign("worker","artifact-decision",body))
    assert h.sql("SELECT state FROM effects")==[("OBSERVED",)]
    assert h.kernel.finalize_artifact(actual)=="PASS"


def test_empty_and_duplicate_trusted_inventory_rejected(tmp_path):
    h,r,sub,receipt,_=setup(tmp_path,GOOD)
    for suite in ({"version":"fixture-v1","cases":[]},
                  {"version":"fixture-v1","cases":[SUITE["cases"][0]]*2}):
        with pytest.raises(ValueError):
            ArtifactOracle(ALLOW,suite,"oracle",h.keys["oracle"],receiver_db=r.filename,receiver="receiver",receiver_key=h.principals["receiver"].key)


def test_oracle_suite_is_frozen_at_configuration(tmp_path):
    h,r,sub,receipt,_=setup(tmp_path,GOOD)
    suite={"version":"fixture-v1","cases":[dict(x) for x in SUITE["cases"]]}
    oracle=ArtifactOracle(ALLOW,suite,"oracle",h.keys["oracle"],receiver_db=r.filename,receiver="receiver",receiver_key=h.principals["receiver"].key)
    suite["cases"].clear()
    result=oracle.verify(GOOD,expected_tree=artifact_tree(GOOD),effect=h.effect,
                         operation=sub["operation"])
    assert len(result["body"]["results"])==2 and result["body"]["result"]=="PASS"


def test_external_oracle_cannot_self_score_without_actual_receiver_evidence(tmp_path):
    h,r,sub,receipt,oracle=setup(tmp_path,GOOD)
    import sqlite3
    with sqlite3.connect(r.filename) as db:
        db.execute("DELETE FROM applied")
    with pytest.raises(ValueError,match="receiver evidence missing"):
        oracle.verify(GOOD,expected_tree=artifact_tree(GOOD),effect=h.effect,operation=sub["operation"])
    assert h.sql("SELECT state FROM effects")==[("OBSERVED",)]
