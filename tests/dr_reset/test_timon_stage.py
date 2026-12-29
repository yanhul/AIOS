"""Model-free proposal adapter qualification: one launch, actual artifact oracle."""
import json
import sqlite3
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_oracle import ArtifactOracle,runner_manifest
from core.vnext_oracle_contract import artifact_tree,hash_json
from core.vnext_timon_stage import AFTER,BEFORE,MODEL,ROUTE,verify_timon_evidence
from scripts.dr_reset_timon_stage import SUITE
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_cooperative_receiver import begin,unknown

MID="11111111-2222-4333-8444-555555555555"


def valid_result():
    return {"id":MID,"status":"running","turn_complete":True,"turn_active":False,
            "total_cost_usd":0,"events":[{"type":"result","payload":{"is_error":False,
            "stop_reason":"end_turn","total_cost_usd":0}}]}

def valid_lines():
    return [f"{ROUTE} model={MODEL} credential=anonymous cost=no-billable-credential"]


class FixtureClient:
    def __init__(self,fault=None):
        self.fault=fault;self.launches=0;self.stops=0
    def prepare(self,sub):return "b"*40
    def launch(self,sub):
        self.launches+=1
        return object()
    def mission_id(self,proc):
        if self.fault=="unknown_spawn":raise Denied("spawn response unknown")
        return MID
    def observe(self,mission,base):
        if self.fault=="timeout":raise Denied("poll timeout")
        data=BEFORE if self.fault=="wrong_artifact" else AFTER
        proof=verify_timon_evidence(valid_result(),mission,valid_lines(),1)
        return data,{**proof,"mission":mission,"input_tree":artifact_tree(BEFORE),
                    "candidate_tree":artifact_tree(data),"base_commit":base,"git_verification":"exact-inventory+opencode-marker"}
    def stop(self):self.stops+=1


def setup(tmp_path):
    h=Harness(tmp_path,anchored=True,timon=True,artifact={
       "tree":artifact_tree(AFTER),"suite":hash_json(SUITE),"runner":hash_json(runner_manifest())})
    sub,req=begin(h)
    return h,sub,req


def test_timon_fixture_stage_one_launch_typed_receipt_and_independent_oracle(tmp_path):
    h,sub,req=setup(tmp_path); client=FixtureClient()
    receipt=h.receiver.run(req,sub,client)
    assert client.launches==1
    assert h.kernel.receive_cooperative(receipt)=="OBSERVED"
    oracle=ArtifactOracle({artifact_tree(AFTER)},SUITE,"oracle",h.keys["oracle"],
        receiver_db=h.receiver.filename,receiver="receiver",receiver_key=h.principals["receiver"].key)
    signed=oracle.verify(AFTER,expected_tree=artifact_tree(AFTER),effect=h.effect,operation=sub["operation"])
    assert h.kernel.finalize_artifact(signed)=="PASS"
    with pytest.raises(Denied):
        h.receiver.run(req,sub,client)
    assert client.launches==1


@pytest.mark.parametrize("fault",["unknown_spawn","timeout","wrong_artifact"])
def test_unknown_timeout_and_wrong_output_never_respawn_or_accept(tmp_path,fault):
    h,sub,req=setup(tmp_path);client=FixtureClient(fault)
    with pytest.raises(Denied):
        h.receiver.run(req,sub,client)
    assert client.launches==1
    assert unknown(h,sub)=="UNKNOWN_AFTER_SEND"
    with pytest.raises(Denied):
        h.receiver.run(req,sub,client)
    assert client.launches==1 and h.receiver.lookup(sub["operation"]) is None


def test_revoked_before_timon_local_launch_zero_launch(tmp_path):
    h,sub,req=setup(tmp_path);client=FixtureClient()
    h.revoke()
    with pytest.raises(Denied):
        h.receiver.run(req,sub,client)
    assert client.launches==0


@pytest.mark.parametrize("change",["wrong_status","active","unknown_cost","paid","error","wrong_route","no_route","nonfree"])
def test_timon_turn_and_route_evidence_not_just_exit_code(change):
    r=valid_result();lines=valid_lines();free=1
    if change=="wrong_status":r["status"]="queued"
    if change=="active":r["turn_active"]=True
    if change=="unknown_cost":r["total_cost_usd"]=None
    if change=="paid":r["total_cost_usd"]=0.01
    if change=="error":r["events"][0]["payload"]["is_error"]=True
    if change=="wrong_route":lines=["codex paid"]
    if change=="no_route":lines=[]
    if change=="nonfree":free=0
    with pytest.raises(Denied):verify_timon_evidence(r,MID,lines,free)


def test_operator_bus_only_for_systemctl_never_worker_env(tmp_path,monkeypatch):
    import os
    import stat
    from types import SimpleNamespace
    from pathlib import Path
    from core.vnext_timon_stage import TimonCLI
    for name in ("repo","state","workspace","private-home"):
        (tmp_path/name).mkdir()
    cli=TimonCLI(tmp_path/"repo",tmp_path/"state",tmp_path/"workspace",tmp_path/"private-home")
    bus=Path(f"/run/user/{os.getuid()}/bus")
    original=Path.lstat
    def lstat(path):
        if path==bus:return SimpleNamespace(st_mode=stat.S_IFSOCK,st_uid=os.getuid())
        return original(path)
    seen={}
    def run(args,**kwargs):
        seen.update(kwargs["env"])
        assert args[0]=="/usr/bin/systemctl"
        return SimpleNamespace(returncode=0,stdout=b"123\n")
    monkeypatch.setattr(Path,"lstat",lstat)
    monkeypatch.setattr("subprocess.run",run)
    assert cli._manager_pid()==123
    assert seen["DBUS_SESSION_BUS_ADDRESS"]=="unix:path="+str(bus)
    assert "DBUS_SESSION_BUS_ADDRESS" not in cli.env and "XDG_RUNTIME_DIR" not in cli.env


def test_retaining_route_requires_real_child_of_existing_operator_allowlist(tmp_path):
    from core.vnext_timon_stage import require_approved_workspace
    allowed=tmp_path/"approved";allowed.mkdir()
    child=allowed/"synthetic";child.mkdir()
    outside=tmp_path/"approved-lookalike";outside.mkdir()
    require_approved_workspace(child,str(allowed))
    for path in (outside,allowed):
        with pytest.raises(Denied,match="outside operator"):
            require_approved_workspace(path,str(allowed))
    link=allowed/"escape";link.symlink_to(outside,target_is_directory=True)
    with pytest.raises(Denied):
        require_approved_workspace(link,str(allowed))
    with pytest.raises(Denied):
        require_approved_workspace(child,"")


def test_failed_spawn_correlation_records_id_without_second_launch(tmp_path):
    from core.vnext_timon_stage import SpawnUncertain
    class KnownFailed(FixtureClient):
        def mission_id(self,proc):
            raise SpawnUncertain("retaining-route-refused; stderr_sha=abc",MID)
    h,sub,req=setup(tmp_path);client=KnownFailed()
    with pytest.raises(SpawnUncertain):
        h.receiver.run(req,sub,client)
    with sqlite3.connect(h.receiver.filename) as db:
        assert db.execute("SELECT mission,state,diagnostic FROM timon_attempts").fetchone()==(
            MID,"UNKNOWN","retaining-route-refused; stderr_sha=abc")
    assert unknown(h,sub)=="UNKNOWN_AFTER_SEND"
    with pytest.raises(Denied):
        h.receiver.run(req,sub,client)
    assert client.launches==1


def test_known_opencode_project_marker_only_and_semantic_git(tmp_path):
    from core.vnext_timon_stage import TimonCLI
    for name in ("repo","state","workspace","private-home"):
        (tmp_path/name).mkdir()
    cli=TimonCLI(tmp_path/"repo",tmp_path/"state",tmp_path/"workspace",tmp_path/"private-home")
    cli._git("init","-qb","main")
    (cli.workspace/"candidate.py").write_bytes(BEFORE)
    cli._git("add","candidate.py")
    cli._git("-c","user.name=Test","-c","user.email=fixture@example.invalid","commit","-qm","fixture")
    base=cli._git("rev-parse","HEAD")
    initial=cli._git_metadata(base)
    (cli.workspace/".git/opencode").write_bytes(base.encode())
    (cli.workspace/"candidate.py").write_bytes(AFTER)
    assert cli._git_metadata(base)==initial
    assert cli._semantic_git()==base
    (cli.workspace/".git/opencode").write_text("f"*40)
    with pytest.raises(Denied,match="marker"):
        cli._git_metadata(base)
    with pytest.raises(Denied,match="marker"):
        cli._semantic_git()
    (cli.workspace/".git/opencode").write_bytes(base.encode())
    (cli.workspace/".git/objects/info/alternates").write_text("/tmp/other")
    with pytest.raises(Denied,match="metadata path"):
        cli._semantic_git()


def test_existing_stopped_success_requires_result_before_stop_and_exact_zero_cost():
    r=valid_result()
    r.update(status="terminated",interrupted_reason="killed",ended_at=1798461055484)
    r["events"][0]["timestamp"]=1798461055021
    stop="2026-12-28T12:30:55.423+00:00 [stop] agent fixture by daemon: 1 mission(s)"
    assert verify_timon_evidence(r,MID,valid_lines(),1,stopped_after=stop)["turn_proof"]=="result-before-scoped-stop"
    r["events"][0]["timestamp"]=1798461055500
    with pytest.raises(Denied,match="before scoped stop"):
        verify_timon_evidence(r,MID,valid_lines(),1,stopped_after=stop)


def test_reconcile_existing_output_no_launch(tmp_path):
    h,sub,req=setup(tmp_path);client=FixtureClient("timeout")
    with pytest.raises(Denied):
        h.receiver.run(req,sub,client)
    assert unknown(h,sub)=="UNKNOWN_AFTER_SEND"
    class Recovery:
        def recover_stopped_proposal(self,mission,agent,operation):
            assert mission==MID and operation==sub["operation"]
            data,proof=FixtureClient().observe(mission,"b"*40)
            proof.update(git_verification="semantic-recovery-opencode-marker",turn_proof="result-before-scoped-stop")
            return data,proof
    receipt=h.receiver.reconcile_existing(sub,Recovery())
    assert h.kernel.receive_cooperative(receipt)=="OBSERVED"
    assert h.receiver.reconcile_existing(sub,Recovery())==receipt
    oracle=ArtifactOracle({artifact_tree(AFTER)},SUITE,"oracle",h.keys["oracle"],
        receiver_db=h.receiver.filename,receiver="receiver",receiver_key=h.principals["receiver"].key)
    decision=oracle.verify(AFTER,expected_tree=artifact_tree(AFTER),effect=h.effect,operation=sub["operation"])
    assert h.kernel.finalize_artifact(decision)=="PASS"
    assert client.launches==1


def test_trusted_git_disables_background_maintenance_without_changing_config(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from core.vnext_timon_stage import TimonCLI
    for name in ("repo","state","workspace","private-home"):
        (tmp_path/name).mkdir()
    cli=TimonCLI(tmp_path/"repo",tmp_path/"state",tmp_path/"workspace",tmp_path/"private-home")
    calls=[]
    monkeypatch.setattr(cli,"_run",lambda argv,**kwargs:(calls.append(argv),SimpleNamespace(stdout=b"ok\n"))[1])
    assert cli._git("commit","-qm","fixture")=="ok"
    assert calls==[["git","-c","maintenance.auto=false","-c","gc.auto=0","-C",str(cli.workspace),"commit","-qm","fixture"]]

@pytest.mark.parametrize("cost",[1,-1,0.01,None,False,True,"0",float("nan"),float("inf"),float("-inf")])
@pytest.mark.parametrize("before",[True,False])
@pytest.mark.parametrize("recovery",[True,False])
def test_every_result_cost_must_be_known_exact_zero(cost,before,recovery):
    r=valid_result()
    extra={"type":"result","payload":{"is_error":False,"stop_reason":"tool_use","total_cost_usd":cost}}
    r["events"].insert(0 if before else 1,extra)
    stop=None
    if recovery:
        r.update(status="terminated",interrupted_reason="killed",ended_at=1798461055484)
        for event in r["events"]:event["timestamp"]=1798461055021
        stop="2026-12-28T12:30:55.423+00:00 [stop] agent fixture by daemon: 1 mission(s)"
    with pytest.raises(Denied):
        verify_timon_evidence(r,MID,valid_lines(),1,stopped_after=stop)


def test_missing_result_cost_refused_even_with_zero_end_turn():
    r=valid_result()
    r["events"].append({"type":"result","payload":{"is_error":False,"stop_reason":"tool_use"}})
    with pytest.raises(Denied):
        verify_timon_evidence(r,MID,valid_lines(),1)


def test_multiple_zero_results_still_need_end_turn():
    r=valid_result()
    r["events"].insert(0,{"type":"result","payload":{"is_error":False,"stop_reason":"tool_use","total_cost_usd":0.0}})
    assert verify_timon_evidence(r,MID,valid_lines(),1)["total_cost_usd"]==0
    r["events"][1]["payload"]["stop_reason"]="tool_use"
    with pytest.raises(Denied):
        verify_timon_evidence(r,MID,valid_lines(),1)
