import copy
import json
import os
from pathlib import Path
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from core.vnext_authority import VERSION, Denied, canonical, digest
from core.vnext_ipc import IPCError
from core import vnext_task_control as tc


@pytest.fixture
def bound(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    uid = 1007
    monkeypatch.setattr(tc.os, "getuid", lambda: uid)
    # os.stat reflects actual test UID (root or unprivileged); only identity registry
    # is fixture-bound. Use actual local UID for the filesystem checks.
    actual = os.stat(tmp_path).st_uid
    monkeypatch.setattr(tc.os, "getuid", lambda: actual)
    cfg = {"store": "a"*64, "kernel_socket": "/fixture/kernel.sock", "kernel_uid": 20001,
           "witness":"witness","witness_socket":"/fixture/witness.sock",
           "principals": {"owner": {"uid": actual or uid, "role": "owner", "key": key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()},
                          "witness":{"uid":20004,"role":"witness","key":"a"*64}}}
    if actual == 0:
        # Test filesystem behavior under root only in this unit fixture; the
        # actual deployment registry intentionally rejects root.
        from core.vnext_authority import Principal
        registry=lambda _: ({"owner": Principal("owner", key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)),"witness":Principal("witness",bytes.fromhex("a"*64))}, {"owner": 0,"witness":20004})
        monkeypatch.setattr(tc, "registry", registry);monkeypatch.setattr("core.vnext_service.registry",registry)
    plan = {"store": cfg["store"], "tenant": "public", "project": "fixture", "name": "task",
            "nodes": [{"id": "a", "template_sha256": "b"*64, "deps": []}], "expires": 2**31}
    graph = digest(plan)
    def sign(kind, body):
        p = {"version": VERSION, "signer": "owner", "kind": kind, "body": body}
        return {"signer": "owner", "kind": kind, "body": body, "signature": key.sign(canonical(p).encode()).hex()}
    b = {"schema": tc.SCHEMA, "task": "task-1", "graph": graph, "caller_uid": 20002,
         "envelopes": {op: sign(kind, plan if op == "plan" else {"store": cfg["store"], "graph": graph}) for op, kind in tc.OPERATIONS.items()}}
    root = tmp_path / "state"; root.mkdir(mode=0o700)
    c = tc.TaskControl(cfg, b, root); c.provision()
    calls = []
    def request(path, uid, message):
        calls.append((path, uid, message))
        if path==cfg["witness_socket"]:
            return {"ok":True,"value":{"graph":graph,"state":"STOPPED_WITNESSED","proof":digest(message["args"][2]),"authority":"NONE","provider_cancel":"NOT_CONFIRMED"}}
        kind = message["request"]["kind"]
        v = {"graph": graph, "authority": "NONE"}
        if kind == "mission-graph-plan":
            v["plan"] = plan
        elif kind == "mission-graph-stop":
            v.update(state="STOPPED_LOCAL", provider_cancel="NOT_CONFIRMED")
        else:
            v.update(state="IN_PROGRESS", nodes=[], provider_cancel="NOT_CONFIRMED")
        return {"ok": True, "value": v}
    monkeypatch.setattr(tc, "request", request)
    return c, cfg, b, calls


def msg(op, task="task-1"):
    return {"schema": tc.SCHEMA, "task": task, "operation": op}


def test_start_status_and_stop_bound(bound):
    c, cfg, b, calls = bound
    assert c.invoke(msg("plan"), 20002)["value"] == {"state":"REGISTERED", "authority":"NONE"}
    assert c.invoke(msg("status"), 20002)["value"]["graph"] == b["graph"]
    assert c.invoke(msg("stop"), 20002)["value"] == {"state":"STOPPED_LOCAL","local_fence":"CONFIRMED","provider_cancel":"NOT_CONFIRMED"}
    assert c.invoke(msg("plan"), 20002)["status"] == "DENIED"
    assert [x[2]["request"] for x in calls if "request" in x[2]] == [b["envelopes"][op] for op in ("plan","status","stop")]
    assert calls[2][2]=={"op":"graph-stop","args":[cfg["store"],b["graph"],b["envelopes"]["stop"]]}


@pytest.mark.parametrize("uid,message", [(20003,msg("plan")), (20002,msg("send")), (20002,msg("plan","task-2")), (20002,{**msg("plan"),"envelope":{}})])
def test_wrong_uid_task_and_arbitrary_request_denied(bound, uid, message):
    c, _, _, calls = bound
    with pytest.raises(Denied):
        c.invoke(message, uid)
    assert not calls


def test_unknown_after_plan_intent_no_replay(bound, monkeypatch):
    c, cfg, b, calls = bound
    def lost(*a):
        calls.append(a); raise IPCError("lost")
    monkeypatch.setattr(tc, "request", lost)
    assert c.invoke(msg("plan"), 20002)["status"] == "UNKNOWN"
    c2 = tc.TaskControl(cfg, b, c.root)
    assert c2.invoke(msg("plan"), 20002)["status"] == "UNKNOWN"
    assert len(calls) == 1
    with pytest.raises(FileExistsError):
        c2.provision()


def test_stop_before_plan_denied_kernel_still_fences(bound, monkeypatch):
    c, cfg, b, calls = bound
    monkeypatch.setattr(tc, "request", lambda *a: calls.append(a) or {"ok":False,"reason":"DENIED"})
    assert c.invoke(msg("stop"), 20002)["status"] == "UNKNOWN"
    assert tc.TaskControl(cfg,b,c.root).invoke(msg("plan"), 20002)["status"] == "DENIED"
    assert len(calls) == 1


def test_lost_stop_not_confirmed_and_fences(bound, monkeypatch):
    c, cfg, b, calls = bound
    monkeypatch.setattr(tc, "request", lambda *a: (_ for _ in ()).throw(IPCError("lost")))
    assert c.invoke(msg("stop"),20002) == c.result("stop","UNKNOWN")
    assert tc.TaskControl(cfg,b,c.root).invoke(msg("plan"),20002)["status"] == "DENIED"


def test_wrong_graph_or_false_provider_cancel_never_confirms(bound, monkeypatch):
    c, _, b, _ = bound
    for bad in ({"graph":"f"*64,"state":"STOPPED_LOCAL","provider_cancel":"NOT_CONFIRMED","authority":"NONE"},
                {"graph":b["graph"],"state":"STOPPED_LOCAL","provider_cancel":"CONFIRMED","authority":"NONE"}):
        monkeypatch.setattr(tc,"request",lambda *a:{"ok":True,"value":bad})
        assert c.invoke(msg("stop"),20002)["status"]=="UNKNOWN"


@pytest.mark.parametrize("change", ["graph","task-envelope","signature","caller","mixed"])
def test_binding_pin_rejects_rebound(bound, change):
    c, cfg, b, _ = bound; bad=copy.deepcopy(b)
    if change=="graph":bad["graph"]="f"*64
    elif change=="task-envelope":bad["envelopes"]["status"]["body"]["graph"]="f"*64
    elif change=="signature":bad["envelopes"]["stop"]["signature"]="0"*128
    elif change=="caller":bad["caller_uid"]=cfg["kernel_uid"]
    else:bad["envelopes"]["status"]["signer"]="worker"
    with pytest.raises(Denied):tc.TaskControl(cfg,bad,c.root)


def test_state_rebound_or_missing_refuses_without_send(bound):
    c,cfg,b,calls=bound
    c.state.unlink()
    with pytest.raises(OSError):c.invoke(msg("plan"),20002)
    assert not calls
    with pytest.raises(FileExistsError):tc.TaskControl(cfg,b,c.root).provision()


def test_stop_reaches_witness_when_bridge_lock_busy(bound):
    import fcntl
    c,cfg,b,calls=bound
    fd=c._open_lock()
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        assert c.invoke(msg("stop"),20002)["status"]=="UNKNOWN"
        assert len(calls)==1 and calls[0][0]==cfg["witness_socket"] and calls[0][2]["op"]=="graph-stop"
    finally:os.close(fd)
