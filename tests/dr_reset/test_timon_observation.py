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
    db=c.state/"timon.db"
    with sqlite3.connect(db) as cx:
        cx.executescript("CREATE TABLE missions(id,status,interrupted_reason,free_only);"
                         "CREATE TABLE events(id INTEGER PRIMARY KEY,mission_id,type,timestamp,payload);")
        cx.execute("INSERT INTO missions VALUES(?, 'running',NULL,1)",(MID,))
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
                "turn_complete":True,"turn_active":False,"total_cost_usd":0,"events":[{"type":"result",
                "payload":{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0}}]}).encode())
        return r
    stops=[]
    monkeypatch.setattr(c,"_run",run)
    monkeypatch.setattr(c,"stop",lambda:stops.append(clock[0]))
    assert c._observe_turn(MID)["turn_complete"] is True
    assert stops==[145] and read(c)["events"]["result"]["count"]==1
