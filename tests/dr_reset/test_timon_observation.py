"""Model-free timing/diagnostic contracts for native one-shot observation."""
import json
import sqlite3
import subprocess
from types import SimpleNamespace

import pytest

from core.vnext_authority import Denied
from core.vnext_timon_stage import MODEL,TimonCLI

MID="11111111-2222-4333-8444-555555555555"
OTHER="11111111-2222-4333-8444-555555555556"

def fixture(tmp_path,monkeypatch,*,ready_at=None,finish_at=None,fail_at=None):
    c=TimonCLI(tmp_path/"repo",tmp_path/"state",tmp_path/"workspace",tmp_path/"private")
    c.state.mkdir()
    c.operation="a"*64
    c.agent="aios-dr-reset-"+c.operation[:12]
    db=c.state/"timon.db"
    with sqlite3.connect(db) as cx:
        cx.executescript("CREATE TABLE missions(id,status,interrupted_reason,free_only,ended_at,agent_name);"
                         "CREATE TABLE events(id INTEGER PRIMARY KEY,mission_id,type,timestamp,payload);")
        cx.execute("INSERT INTO missions VALUES(?, 'running',NULL,1,NULL,?)",(MID,c.agent))
    def event(mid,kind,payload,t):
        with sqlite3.connect(db) as cx:
            cx.execute("INSERT INTO events(mission_id,type,timestamp,payload) VALUES(?,?,?,?)",
                       (mid,kind,t,json.dumps(payload)))
    clock=[0]; calls=[]
    c.backend_profile=tmp_path/"profile"
    def watch():
        if fail_at is not None and clock[0]>=fail_at:raise Denied("revoked")
    c.watch=watch
    monkeypatch.setattr("core.vnext_timon_stage.time.monotonic",lambda:clock[0])
    monkeypatch.setattr("core.vnext_timon_stage.time.time_ns",lambda:max(15,clock[0])*1_000_000)
    def run(args,*,timeout,**kwargs):
        assert args[1:3]==["wait",MID]
        calls.append(timeout)
        before=clock[0]
        clock[0]+=int(args[3].split("=")[1])
        if ready_at is not None and before<ready_at<=clock[0]:
            event(MID,"system",{"type":"system","subtype":"init","backend":"opencode","model":MODEL,"session_id":"secret"},ready_at)
        if finish_at is not None and before<finish_at<=clock[0]:
            event(MID,"result",{"is_error":True,"error":"the agent produced nothing for too long: the turn was stopped","result":"private prompt"},finish_at)
            return SimpleNamespace(returncode=1,stdout=b"")
        return SimpleNamespace(returncode=3,stdout=b"")
    monkeypatch.setattr(c,"_run",run)
    return c,clock,calls,event

def read(c):
    raw=(c.home/"observation-diagnostic.json").read_text()
    assert "private prompt" not in raw and "secret" not in raw
    return json.loads(raw)

def test_inner_idle_error_survives_outer_observer(tmp_path,monkeypatch):
    c,clock,calls,_=fixture(tmp_path,monkeypatch,ready_at=20,finish_at=150)
    with pytest.raises(Denied,match="mission observer failed"):
        c._observe_turn(MID)
    assert clock[0]==150 and len(calls)>24
    d=read(c)
    assert d["phase"]=="TURN_OBSERVATION" and d["result_error"]=="ACP_IDLE_TIMEOUT"
    assert d["events"]["result"]["count"]==1

def test_open_deadline_bounded_and_other_mission_not_counted(tmp_path,monkeypatch):
    c,clock,_,event=fixture(tmp_path,monkeypatch)
    event(OTHER,"system",{"subtype":"init","backend":"opencode","model":MODEL},1)
    with pytest.raises(Denied,match="SESSION_OPEN"):c._observe_turn(MID)
    assert clock[0]==135 and not read(c)["session_ready"]

def test_late_init_cannot_extend_hard_limit(tmp_path,monkeypatch):
    c,clock,_,_=fixture(tmp_path,monkeypatch,ready_at=130)
    with pytest.raises(Denied,match="TURN_OBSERVATION"):c._observe_turn(MID)
    assert clock[0]==265 and read(c)["session_ready"]

def test_revocation_still_stops_and_records_no_raw_payload(tmp_path,monkeypatch):
    c,clock,_,_=fixture(tmp_path,monkeypatch,ready_at=10,fail_at=30)
    with pytest.raises(Denied,match="revoked"):c._observe_turn(MID)
    assert clock[0]==30 and read(c)["phase"]=="TURN_OBSERVATION"

def test_hung_cli_is_bounded_and_no_second_launch(tmp_path,monkeypatch):
    c,clock,calls,_=fixture(tmp_path,monkeypatch)
    def hang(args,*,timeout,**kwargs):
        calls.append(timeout)
        raise subprocess.TimeoutExpired(args,timeout)
    monkeypatch.setattr(c,"_run",hang)
    with pytest.raises(Denied,match="local observer timeout"):c._observe_turn(MID)
    assert calls==[15] and read(c)["phase"]=="SESSION_OPEN"

def test_real_cli_terminal_json_error_is_classified_not_success(tmp_path,monkeypatch):
    c,clock,_,event=fixture(tmp_path,monkeypatch,ready_at=20,finish_at=150)
    original=c._run
    def run(args,**kw):
        r=original(args,**kw)
        if r.returncode==1:
            return SimpleNamespace(returncode=0,stdout=json.dumps({
                "id":MID,"status":"running","turn_complete":True,"turn_active":False,
                "total_cost_usd":0,"events":[{"type":"result","payload":{"is_error":True,
                "error":"the agent produced nothing for too long: the turn was stopped","total_cost_usd":0}}]
            }).encode())
        return r
    monkeypatch.setattr(c,"_run",run)
    with pytest.raises(Denied,match="Timon provider returned error; diagnostic=ACP_IDLE_TIMEOUT"):
        c._observe_turn(MID)
    assert clock[0]==150 and read(c)["result_error"]=="ACP_IDLE_TIMEOUT"
    assert not (c.home/"turn-evidence.json").exists()

def test_wrong_model_init_does_not_extend_wait(tmp_path,monkeypatch):
    c,clock,_,event=fixture(tmp_path,monkeypatch)
    event(MID,"system",{"subtype":"init","backend":"opencode","model":"wrong","session_id":"secret"},1)
    with pytest.raises(Denied,match="SESSION_OPEN"):c._observe_turn(MID)
    assert clock[0]==135 and not read(c)["session_ready"]

def test_outcome_after_original_120s_still_requires_exact_success_and_stop(tmp_path,monkeypatch):
    from core.vnext_timon_stage import ROUTE
    c,clock,_,event=fixture(tmp_path,monkeypatch,ready_at=20)
    (c.state/"tmp").mkdir()
    (c.state/"tmp"/"daemon-test.log").write_text(
        f"[strict-route:{MID[:8]}] {ROUTE} model={MODEL} credential=anonymous cost=no-billable-credential\n")
    original=c._run
    def run(args,**kw):
        r=original(args,**kw)
        if clock[0]>=145:
            event(MID,"result",{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0},145)
            return SimpleNamespace(returncode=0,stdout=json.dumps({"id":MID,"status":"running",
                "turn_complete":True,"turn_active":False,"total_cost_usd":0,"events":[{"id":2,"type":"result","timestamp":145,
                "payload":{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0}}]}).encode())
        return r
    stops=[]
    monkeypatch.setattr(c,"_run",run)
    def clean_stop():
        stops.append(clock[0])
        with sqlite3.connect(c.state/"timon.db") as db:
            db.execute("UPDATE missions SET status='terminated',interrupted_reason='killed',ended_at=? WHERE id=?",(clock[0]+1,MID))
    monkeypatch.setattr(c,"stop",clean_stop)
    assert c._observe_turn(MID)["turn_complete"] is True
    assert stops==[145] and read(c)["events"]["result"]["count"]==1

@pytest.mark.parametrize("kind,category",[
    ("backend_failed","BACKEND_EXIT_REPORTED"),
    ("spawn_failed","BACKEND_SPAWN_FAILED"),
    ("fence_refused","FENCE_REFUSAL_REPORTED"),
    ("rate_limit_event","RATE_LIMIT_EVENT_REPORTED"),
    ("turn_interrupted","TURN_INTERRUPTED_REPORTED"),
])
def test_no_result_failure_markers_survive_stop_without_payload(tmp_path,monkeypatch,kind,category):
    c,clock,_,event=fixture(tmp_path,monkeypatch)
    event(OTHER,"result",{"is_error":True,"error":"free usage limit reached"},9)
    event(MID,kind,{"exitCode":42,"stderr":"private prompt", "sessionId":"secret"},10)
    monkeypatch.setattr(c,"_run",lambda *args,**kw:SimpleNamespace(returncode=1,stdout=b""))
    with pytest.raises(Denied,match="diagnostic="+category):c._observe_turn(MID)
    d=read(c); assert d["failure_category"]==category and d["result_error"] is None
    assert d["events"][kind]["count"]==1 and "result" not in d["events"]
    assert d["backend_exit_code"]==(42 if kind=="backend_failed" else None)

@pytest.mark.parametrize("bad",["secret",True,1000000,{"token":"secret"}])
def test_backend_exit_code_never_copies_untrusted_fields(tmp_path,monkeypatch,bad):
    c,_,_,event=fixture(tmp_path,monkeypatch)
    event(MID,"backend_failed",{"exitCode":bad,"sessionId":"secret"},10)
    d=c._observation_snapshot(MID)
    assert d["backend_exit_code"] is None and d["failure_category"]=="BACKEND_EXIT_REPORTED"
    assert "secret" not in json.dumps(d)

def test_actual_result_error_takes_priority_over_earlier_backend_exit(tmp_path,monkeypatch):
    c,_,_,event=fixture(tmp_path,monkeypatch)
    event(MID,"backend_failed",{"exitCode":0},10)
    event(MID,"result",{"is_error":True,"error":"free usage limit reached"},11)
    assert c._observation_snapshot(MID)["failure_category"]=="FREE_LIMIT_REPORTED"

def test_persisted_interruption_without_result_is_reported_not_assumed(tmp_path,monkeypatch):
    c,_,_,_=fixture(tmp_path,monkeypatch)
    with sqlite3.connect(c.state/"timon.db") as db:
        db.execute("UPDATE missions SET interrupted_reason='overloaded' WHERE id=?",(MID,))
    assert c._observation_snapshot(MID)["failure_category"]=="MISSION_OVERLOADED"
    with sqlite3.connect(c.state/"timon.db") as db:
        db.execute("UPDATE missions SET interrupted_reason='secret' WHERE id=?",(MID,))
    d=c._observation_snapshot(MID)
    assert d["failure_category"] is None and "secret" not in json.dumps(d)

@pytest.mark.parametrize("reason,category", [
    ("free_route_quota","FREE_LIMIT_REPORTED"),
    ("free_route_unknown","MISSION_FREE_ROUTE_UNKNOWN"),
])
def test_durable_free_stop_overrides_generic_result_diagnostic(tmp_path,monkeypatch,reason,category):
    c,_,_,event=fixture(tmp_path,monkeypatch)
    with sqlite3.connect(c.state/"timon.db") as db:
        db.execute("UPDATE missions SET status='failed', interrupted_reason=? WHERE id=?",(reason,MID))
    d=c._observation_snapshot(MID)
    assert d["interrupted_reason"]==reason
    assert d["failure_category"]==category
    event(MID,"result",{"is_error":True,"error":"session exited unexpectedly"},11)
    d=c._observation_snapshot(MID)
    assert d["failure_category"]==category
    assert d["result_error"]=="PROVIDER_OR_SESSION_ERROR"

def test_durable_unknown_cannot_be_relabelled_quota_by_error_text(tmp_path,monkeypatch):
    c,_,_,event=fixture(tmp_path,monkeypatch)
    with sqlite3.connect(c.state/"timon.db") as db:
        db.execute("UPDATE missions SET status='failed', interrupted_reason='free_route_unknown' WHERE id=?",(MID,))
    event(MID,"result",{"is_error":True,"error":"free usage limit reached","result":"private prompt"},11)
    d=c._observation_snapshot(MID)
    assert d["failure_category"]=="MISSION_FREE_ROUTE_UNKNOWN"
    assert d["result_error"]=="UNCONFIRMED_FREE_LIMIT_TEXT"

@pytest.mark.parametrize("reason",["free_route_quota","free_route_unknown"])
def test_durable_free_stop_denies_stale_cli_success(tmp_path,monkeypatch,reason):
    from core.vnext_timon_stage import ROUTE
    c,_,_,event=fixture(tmp_path,monkeypatch)
    (c.state/"tmp").mkdir()
    (c.state/"tmp"/"daemon-test.log").write_text(
        f"[strict-route:{MID[:8]}] {ROUTE} model={MODEL} credential=anonymous cost=no-billable-credential\n")
    with sqlite3.connect(c.state/"timon.db") as db:
        db.execute("UPDATE missions SET status='failed',interrupted_reason=? WHERE id=?",(reason,MID))
    event(MID,"result",{"is_error":True,"error":"session exited"},11)
    monkeypatch.setattr(c,"_run",lambda *a,**kw:SimpleNamespace(returncode=0,stdout=json.dumps({
        "id":MID,"status":"running","turn_complete":True,"turn_active":False,"total_cost_usd":0,
        "events":[{"id":1,"type":"result","timestamp":10,"payload":{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0}}]
    }).encode()))
    monkeypatch.setattr(c,"stop",lambda:None)
    with pytest.raises(Denied,match="durable free-route stop"):
        c._observe_turn(MID)
    assert not (c.home/"turn-evidence.json").exists()


@pytest.mark.parametrize("status,reason",[
    ("failed",None),("running","crash"),("completed","timeout"),
    ("terminated","killed"),("queued",None),("running","new_negative_reason"),
])
def test_live_cli_success_cannot_override_any_durable_negative(tmp_path,monkeypatch,status,reason):
    from core.vnext_timon_stage import ROUTE
    c,_,_,_=fixture(tmp_path,monkeypatch)
    (c.state/"tmp").mkdir()
    (c.state/"tmp"/"daemon-test.log").write_text(
        f"[strict-route:{MID[:8]}] {ROUTE} model={MODEL} credential=anonymous cost=no-billable-credential\n")
    with sqlite3.connect(c.state/"timon.db") as db:
        db.execute("UPDATE missions SET status=?,interrupted_reason=? WHERE id=?",(status,reason,MID))
    monkeypatch.setattr(c,"_run",lambda *a,**kw:SimpleNamespace(returncode=0,stdout=json.dumps({
        "id":MID,"status":"running","turn_complete":True,"turn_active":False,"total_cost_usd":0,
        "events":[{"id":1,"type":"result","timestamp":10,"payload":{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0}}]
    }).encode()))
    stops=[]
    monkeypatch.setattr(c,"stop",lambda:stops.append(True))
    with pytest.raises(Denied,match="durable mission state"):
        c._observe_turn(MID)
    assert not stops and not (c.home/"turn-evidence.json").exists()


@pytest.mark.parametrize("payloads",[
    [], [{"is_error":True,"stop_reason":"end_turn","total_cost_usd":0}],
    [{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0},{"is_error":True,"total_cost_usd":0}],
    [{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0},{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0}],
])
def test_stale_cli_success_cannot_override_durable_result_events(tmp_path,monkeypatch,payloads):
    from core.vnext_timon_stage import ROUTE
    c,_,_,event=fixture(tmp_path,monkeypatch)
    (c.state/"tmp").mkdir()
    (c.state/"tmp"/"daemon-test.log").write_text(
        f"[strict-route:{MID[:8]}] {ROUTE} model={MODEL} credential=anonymous cost=no-billable-credential\n")
    for i,payload in enumerate(payloads):event(MID,"result",payload,10+i)
    monkeypatch.setattr(c,"_run",lambda *a,**kw:SimpleNamespace(returncode=0,stdout=json.dumps({
        "id":MID,"status":"running","turn_complete":True,"turn_active":False,"total_cost_usd":0,
        "events":[{"id":1,"type":"result","timestamp":10,"payload":{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0}}]
    }).encode()))
    stops=[]
    monkeypatch.setattr(c,"stop",lambda:stops.append(True))
    with pytest.raises(Denied,match="durable result"):
        c._observe_turn(MID)
    assert not stops and not (c.home/"turn-evidence.json").exists()


@pytest.mark.parametrize("late",["paid","error","quota","backend_failed","rate_limit_event","turn_interrupted","mutated_result","extra_success"])
def test_no_late_evidence_after_live_snapshot_and_stop(tmp_path,monkeypatch,late):
    from core.vnext_timon_stage import ROUTE
    c,_,_,event=fixture(tmp_path,monkeypatch)
    (c.state/"tmp").mkdir()
    (c.state/"tmp"/"daemon-test.log").write_text(
        f"[strict-route:{MID[:8]}] {ROUTE} model={MODEL} credential=anonymous cost=no-billable-credential\n")
    ok={"is_error":False,"stop_reason":"end_turn","total_cost_usd":0}
    event(MID,"result",ok,10)
    monkeypatch.setattr(c,"_run",lambda *a,**kw:SimpleNamespace(returncode=0,stdout=json.dumps({
        "id":MID,"status":"running","turn_complete":True,"turn_active":False,"total_cost_usd":0,
        "events":[{"id":1,"type":"result","timestamp":10,"payload":ok}]
    }).encode()))
    def stop():
        with sqlite3.connect(c.state/"timon.db") as db:
            db.execute("UPDATE missions SET status='terminated',interrupted_reason=?,ended_at=20 WHERE id=?",
                       ("free_route_quota" if late=="quota" else "killed",MID))
            if late=="mutated_result":
                db.execute("UPDATE events SET payload=? WHERE mission_id=? AND type='result'",
                           (json.dumps({**ok,"extra":"changed"}),MID))
        if late=="paid":event(MID,"result",{**ok,"total_cost_usd":.37},11)
        elif late=="error":event(MID,"result",{**ok,"is_error":True},11)
        elif late=="extra_success":event(MID,"result",ok,11)
        elif late not in ("quota","mutated_result"):event(MID,late,{},11)
    monkeypatch.setattr(c,"stop",stop)
    with pytest.raises(Denied):
        c._observe_turn(MID)
    assert not (c.home/"turn-evidence.json").exists()


def test_native_scope_callback_late_diagnostic_denies_before_receipt(tmp_path,monkeypatch):
    from core.vnext_timon_stage import ROUTE
    c,_,_,event=fixture(tmp_path,monkeypatch)
    (c.state/"tmp").mkdir()
    (c.state/"tmp"/"daemon-test.log").write_text(
        f"[strict-route:{MID[:8]}] {ROUTE} model={MODEL} credential=anonymous cost=no-billable-credential\n")
    ok={"is_error":False,"stop_reason":"end_turn","total_cost_usd":0}
    event(MID,"result",ok,10)
    monkeypatch.setattr(c,"_run",lambda *a,**kw:SimpleNamespace(returncode=0,stdout=json.dumps({
        "id":MID,"status":"running","turn_complete":True,"turn_active":False,"total_cost_usd":0,
        "events":[{"id":1,"type":"result","timestamp":10,"payload":ok}]
    }).encode()))
    def stop():
        assert (c.home/"stop-intent.json").exists()
        with sqlite3.connect(c.state/"timon.db") as db:
            db.execute("UPDATE missions SET status='terminated',interrupted_reason='killed',ended_at=20 WHERE id=?",(MID,))
    def quiescence(mission):
        event(MID,"backend_failed",{"exitCode":1},19)
        return {"status":"LOCAL_SCOPE_EMPTY","mission":mission,"scope_digest":"a"*64,"method":"populated_zero"}
    monkeypatch.setattr(c,"stop",stop)
    c.quiescence=quiescence
    with pytest.raises(Denied,match="late durable result or diagnostic"):
        c._observe_turn(MID)
    assert (c.home/"stop-intent.json").exists() and not (c.home/"stop-confirmed.json").exists()
    assert not (c.home/"turn-evidence.json").exists()


def test_same_count_different_durable_result_is_not_cli_agreement(tmp_path,monkeypatch):
    from core.vnext_timon_stage import ROUTE
    c,_,_,event=fixture(tmp_path,monkeypatch)
    (c.state/"tmp").mkdir()
    (c.state/"tmp"/"daemon-test.log").write_text(
        f"[strict-route:{MID[:8]}] {ROUTE} model={MODEL} credential=anonymous cost=no-billable-credential\n")
    ok={"is_error":False,"stop_reason":"end_turn","total_cost_usd":0}
    event(MID,"result",{**ok,"result":"different"},10)
    monkeypatch.setattr(c,"_run",lambda *a,**kw:SimpleNamespace(returncode=0,stdout=json.dumps({
        "id":MID,"status":"running","turn_complete":True,"turn_active":False,"total_cost_usd":0,
        "events":[{"id":1,"type":"result","timestamp":10,"payload":{**ok,"result":"cli"}}]
    }).encode()))
    def stop():
        with sqlite3.connect(c.state/"timon.db") as db:
            db.execute("UPDATE missions SET status='terminated',interrupted_reason='killed',ended_at=20 WHERE id=?",(MID,))
    monkeypatch.setattr(c,"stop",stop)
    with pytest.raises(Denied,match="durable result"):
        c._observe_turn(MID)
