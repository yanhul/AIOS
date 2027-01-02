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

@pytest.mark.parametrize("reason",["tool_use","other",None,"MISSING"])
@pytest.mark.parametrize("recovery",[False,True])
@pytest.mark.parametrize("serialized",[False,True])
def test_a_later_nonterminal_result_cannot_hide_behind_end_turn(reason,recovery,serialized):
    r=valid_result()
    payload={"is_error":False,"stop_reason":reason,"total_cost_usd":0}
    if reason=="MISSING":payload.pop("stop_reason")
    r["events"].append({"type":"result","payload":json.dumps(payload) if serialized else payload})
    stop=None
    if recovery:
        r.update(status="terminated",interrupted_reason="killed",ended_at=1798461055484)
        for e in r["events"]:e["timestamp"]=1798461055021
        stop="2026-12-28T12:30:55.423+00:00 [stop] agent fixture by daemon: 1 mission(s)"
    with pytest.raises(Denied):
        verify_timon_evidence(r,MID,valid_lines(),1,stopped_after=stop)


@pytest.mark.parametrize("configured",[None,"http://localhost:33002","http://127.0.0.1:33001","http://127.0.0.1:33002"])
@pytest.mark.parametrize("path_ok",[True,False])
def test_native_preflight_requires_explicit_exact_orchestrator_url(tmp_path,monkeypatch,configured,path_ok):
    import os
    from pathlib import Path
    from types import SimpleNamespace
    from core.vnext_timon_stage import TimonCLI,TIMON_SHA,TIMON_TREE
    for n in ("repo","state","roots","home"):(tmp_path/n).mkdir()
    ws=tmp_path/"roots"/"child";ws.mkdir()
    client=TimonCLI(tmp_path/"repo",tmp_path/"state",ws,tmp_path/"home")
    client.backend_profile=tmp_path/"profile"
    client.env["TIMON_API"]="http://127.0.0.1:33002"
    token=client.state/"daemon-token";token.write_text("fixture");token.chmod(0o600)
    git_calls=[]
    def git(*a,**kw):
        git_calls.append(a)
        return TIMON_SHA if a[-1]=="HEAD" and a[0]=="rev-parse" else TIMON_TREE
    monkeypatch.setattr(client,"_git",git)
    monkeypatch.setattr(client,"_manager_pid",lambda:123)
    chosen="/opt/immutable-runtime/bin:/usr/bin"
    def checked(raw):
        assert raw==chosen.encode()
        if not path_ok:raise Denied("native executable path missing or mutable")
        return raw.decode()
    monkeypatch.setattr("core.vnext_timon_stage.native_cli_path",checked)
    proc_env={"PATH":chosen,"TIMON_STRICT_FREE_ONLY":"1","TIMON_MCP_HARD_ALLOWLIST":"1","TIMON_HOME":str(client.state),
        "TIMON_AIOS_PUBLIC_FENCE_PROFILE":str(client.backend_profile),"TIMON_RESOURCE_GUARD_ENABLED":"1",
        "TIMON_STRICT_RETAINING_ROUTE_ROOTS":str(ws.parent),"TIMON_API":client.env["TIMON_API"],"PORT":"33002"}
    if configured is not None:proc_env["TIMON_ORCH_URL"]=configured
    read=Path.read_bytes
    def read_bytes(p):
        return b"\0".join((k+"="+v).encode() for k,v in proc_env.items()) if str(p)=="/proc/123/environ" else read(p)
    monkeypatch.setattr(Path,"read_bytes",read_bytes)
    monkeypatch.setattr(client,"_run",lambda *a,**kw:SimpleNamespace(stdout=json.dumps({"strictHostPreflight":{
        "enabled":True,"host":{"fence":"verified","mechanism":"landlock","abi":7,"systemd":"verified"}}}).encode()))
    monkeypatch.setattr(os,"statvfs",lambda _:SimpleNamespace(f_bavail=2**30,f_frsize=2))
    if configured==client.env["TIMON_API"] and path_ok:
        client.preflight()
        assert client.env["PATH"]==chosen and len(git_calls)==3
    elif configured==client.env["TIMON_API"]:
        with pytest.raises(Denied,match="native executable path"):client.preflight()
        assert not git_calls
    else:
        with pytest.raises(Denied,match="orchestrator URL"):client.preflight()
        assert not git_calls


@pytest.mark.parametrize("payload",[
    '{"is_error":false,"stop_reason":"end_turn","total_cost_usd":5,"total_cost_usd":0}',
    '{"is_error":true,"is_error":false,"stop_reason":"end_turn","total_cost_usd":0}',
    '{"is_error":false,"stop_reason":"tool_use","stop_reason":"end_turn","total_cost_usd":0}',
    '{"is_error":false,"stop_reason":"end_turn","total_cost_usd":0,"total_cost_usd":0}',
    '{"is_error":false,"stop_reason":"end_turn","total_cost_usd":0,"meta":{"x":1,"x":2}}',
    '{"is_error":false,"stop_reason":"end_turn","total_cost_usd":0,"extra":NaN}',
    '{"is_error":false,"stop_reason":"end_turn","total_cost_usd":0,"extra":Infinity}',
    '{"is_error":false,"stop_reason":"end_turn","total_cost_usd":0,"extra":-Infinity}',
    '{"is_error":false,"stop_reason":"end_turn","total_cost_usd":0,"extra":1e999}',
    '{malformed',
])
@pytest.mark.parametrize("recovery",[True,False])
def test_serialized_result_payload_is_strict_json(payload,recovery):
    r=valid_result();r["events"][0]["payload"]=payload
    stop=None
    if recovery:
        r.update(status="terminated",interrupted_reason="killed",ended_at=1798461055484)
        r["events"][0]["timestamp"]=1798461055021
        stop="2026-12-28T12:30:55.423+00:00 [stop] agent fixture by daemon: 1 mission(s)"
    with pytest.raises(Denied):
        verify_timon_evidence(r,MID,valid_lines(),1,stopped_after=stop)


def test_serialized_result_valid_and_nonresult_text_unchanged():
    r=valid_result()
    r["events"][0]["payload"]=json.dumps(r["events"][0]["payload"])
    r["events"].insert(0,{"type":"log","payload":"ordinary unstructured log"})
    assert verify_timon_evidence(r,MID,valid_lines(),1)["total_cost_usd"]==0
    r["events"][0]["payload"]="free usage limit reached"
    with pytest.raises(Denied,match="quota"):
        verify_timon_evidence(r,MID,valid_lines(),1)


@pytest.mark.parametrize("bad",["AWS_SECRET_ACCESS_KEY","HF_TOKEN","ANTHROPIC_AUTH_TOKEN","NPM_TOKEN","DATABASE_URL","LD_PRELOAD","UNRECOGNIZED_KEY"])
def test_preflight_rejects_unrecognized_ambient_env_real_proc(tmp_path,monkeypatch,bad):
    import os,subprocess
    from types import SimpleNamespace
    from core.vnext_timon_stage import TimonCLI,TIMON_SHA,TIMON_TREE
    for n in ("repo","state","roots","home"):(tmp_path/n).mkdir()
    ws=tmp_path/"roots"/"child";ws.mkdir()
    c=TimonCLI(tmp_path/"repo",tmp_path/"state",ws,tmp_path/"home")
    token=c.state/"daemon-token";token.write_text("fixture");token.chmod(0o600)
    env={"PATH":"/usr/bin:/bin","TIMON_STRICT_FREE_ONLY":"1","TIMON_MCP_HARD_ALLOWLIST":"1",
         "TIMON_HOME":str(c.state),"TIMON_STRICT_RETAINING_ROUTE_ROOTS":str(ws.parent),bad:"dummy"}
    proc=subprocess.Popen(["/usr/bin/sleep","20"],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        import time
        from pathlib import Path
        deadline=time.monotonic()+2
        while time.monotonic()<deadline:
            if (bad+"=dummy").encode() in Path(f"/proc/{proc.pid}/environ").read_bytes().split(b"\0"):break
            time.sleep(.01)
        else:pytest.fail("fixture process environment never became readable")
        monkeypatch.setattr(c,"_manager_pid",lambda:proc.pid)
        monkeypatch.setattr(c,"_git",lambda *a,**kw:TIMON_SHA if a[-1]=="HEAD" and a[0]=="rev-parse" else TIMON_TREE)
        monkeypatch.setattr(c,"_run",lambda *a,**kw:SimpleNamespace(stdout=json.dumps({"strictHostPreflight":{
            "enabled":True,"host":{"fence":"verified","mechanism":"landlock","abi":7}}}).encode()))
        monkeypatch.setattr(os,"statvfs",lambda _:SimpleNamespace(f_bavail=2**30,f_frsize=2))
        with pytest.raises(Denied,match="ambient"):
            c.preflight()
    finally:
        proc.kill();proc.wait(timeout=5)


def test_native_provider_env_allowlist_values_and_local_token():
    from core.vnext_timon_stage import OPENCODE_ENV_FIXED,native_provider_environment,MODEL
    conf={"model":MODEL,"small_model":MODEL,"enabled_providers":["opencode"],"share":"disabled","autoupdate":False,"mcp":{}}
    env={**OPENCODE_ENV_FIXED,"OPENCODE_CONFIG_CONTENT":json.dumps(conf),"PATH":"/usr/bin:/bin",
         "HOME":"/fixture/home","TIMON_MISSION_ID":MID,"TIMON_AGENT":"aios-fenced-test",
         "TIMON_API":"http://127.0.0.1:33002","TIMON_API_TOKEN":"local-scoped-fixture",
         **{f"XDG_{kind.upper()}_HOME":"/fixture/route/"+kind for kind in ("config","data","cache","state")}}
    clean=native_provider_environment(env,required=True)
    assert "TIMON_API_TOKEN" not in clean and json.loads(clean["OPENCODE_CONFIG_CONTENT"])==conf
    for k,v in (("AWS_SECRET_ACCESS_KEY","dummy"),("HF_TOKEN","dummy"),("LD_PRELOAD","dummy"),
                ("OPENCODE_AUTH_CONTENT",'{"unexpected":"dummy"}'),("OPENCODE_CONFIG_CONTENT",json.dumps({**conf,"mcp":{"x":"dummy"}})),
                ("OPENCODE_CONFIG_CONTENT",'{"model":"unexpected",'+json.dumps(conf)[1:])):
        with pytest.raises(Denied):
            native_provider_environment({**env,k:v},required=True)


def test_daemon_env_exact_unit_names_and_local_bus_only():
    import os
    from core.vnext_timon_stage import parse_daemon_environment
    runtime=f"/run/user/{os.getuid()}".encode()
    old=b"HOME=/fixture\0LOGNAME=fixture\0PATH=/usr/bin:/bin\0PORT=33001\0TIMON_API=http://127.0.0.1:33001\0TIMON_HOME=/fixture/state\0TIMON_MCP_HARD_ALLOWLIST=1\0TIMON_STRICT_FREE_ONLY=1\0TIMON_STRICT_RETAINING_ROUTE_ROOTS=/fixture\0TIMON_TELEMETRY=0\0USER=fixture\0"
    assert len(parse_daemon_environment(old))==11
    bus=b"XDG_RUNTIME_DIR="+runtime+b"\0DBUS_SESSION_BUS_ADDRESS=unix:path="+runtime+b"/bus\0"
    assert len(parse_daemon_environment(old+bus))==13
    for invalid in (b"XDG_RUNTIME_DIR=/tmp\0",b"DBUS_SESSION_BUS_ADDRESS=unix:path=/tmp/bus\0",b"USER=duplicate\0"):
        with pytest.raises(Denied):parse_daemon_environment(old+invalid)

@pytest.mark.parametrize("fault",[None,"empty_entry","relative","writable_dir","mutable_binary","missing_binary","foreign_owner","symlink_target","writable_alias"])
def test_native_cli_path_only_root_controlled_tools(tmp_path,monkeypatch,fault):
    from pathlib import Path
    from types import SimpleNamespace
    from core.vnext_timon_stage import native_cli_path
    directory=tmp_path/"runtime";directory.mkdir(mode=0o755)
    for name in ("node","opencode","git"):
        p=directory/name;p.write_text("fixture, not executed");p.chmod(0o555)
    # Model immutable root-owned ancestors without root or touching system dirs.
    # Actual runtime directory ownership/modes are separately tested by Linux CI.
    original=Path.lstat
    ancestors={tmp_path,*tmp_path.parents}
    foreign=directory/"opencode"
    def lstat(p):
        st=original(p)
        return SimpleNamespace(st_mode=st.st_mode&~0o022 if p in ancestors else st.st_mode,
            st_uid=12345 if fault=="foreign_owner" and p==foreign else 0)
    monkeypatch.setattr(Path,"lstat",lstat)
    raw=str(directory)
    if fault=="empty_entry":raw+=":"
    elif fault=="relative":raw="runtime"
    elif fault=="writable_dir":directory.chmod(0o777)
    elif fault=="mutable_binary":foreign.chmod(0o777)
    elif fault=="missing_binary":foreign.unlink()
    elif fault in ("symlink_target","writable_alias"):
        other=tmp_path/"mutable";other.mkdir();other.chmod(0o777)
        p=other/"opencode"
        if fault=="writable_alias":p.symlink_to(directory/"node")
        else:p.write_text("fixture");p.chmod(0o555)
        foreign.unlink();foreign.symlink_to(p)
    if fault is None:
        assert native_cli_path(raw.encode())==raw
    else:
        with pytest.raises(Denied,match="native executable path"):
            native_cli_path(raw.encode())
