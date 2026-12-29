"""Actual anchored graph and fixture oracle; no CI network or provider calls."""
import json
import sqlite3
import subprocess
import pytest
from core import vnext_horde_contract as cfg
from core.vnext_authority import Denied,digest
from core.vnext_horde_stage import HordeReceiver,validate_response
from core.vnext_oracle import runner_manifest
from core.vnext_oracle_contract import artifact_tree,hash_json
from scripts.dr_reset_horde_stage import run
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_cooperative_receiver import begin,unknown
from tests.dr_reset.test_repo_review import call

def response(content=cfg.AFTER.decode(),model=cfg.MODEL,reason="stop"):
    return {"object":"chat.completion","id":"chatcmpl-fixture","model":model,
            "choices":[{"index":0,"finish_reason":reason,"message":{"role":"assistant","content":content}}],
            "usage":{"prompt_tokens":17,"completion_tokens":11,"total_tokens":28}}

def encoded(**kw):return json.dumps(response(**kw)).encode()

class Process:
    def __init__(self,data,rc=0,timeout=False):self.data=data;self.returncode=rc;self.timeout=timeout;self.killed=False
    def communicate(self,timeout=None):
        if self.timeout and not self.killed:raise subprocess.TimeoutExpired("fixed",timeout)
        return self.data,b""
    def poll(self):return self.returncode
    def kill(self):self.killed=True;self.returncode=-9

def fixture(tmp_path):
    h=Harness(tmp_path,anchored=True,cooperative=True)
    r=HordeReceiver(h.kernel,h.receiver.filename,"receiver",h.keys["receiver"])
    c={**h.contract,"tenant":"public","project":"horde-free-fixture","mission":"b28-test",
       "node":"horde-fixture","capability":cfg.CAPABILITY,"manifest":cfg.MANIFEST,"policy":cfg.POLICY,
       "target":"candidate.py","action":"propose","proposal_input":artifact_tree(cfg.BEFORE),
       "source":artifact_tree(cfg.AFTER),"oracle_suite":hash_json(cfg.SUITE),
       "oracle_runner":hash_json(runner_manifest())}
    gp={"store":h.ledger.store_id,"tenant":c["tenant"],"project":c["project"],"name":"b28-test",
        "nodes":[{"id":"writer","template_sha256":digest(c),"deps":[]}],"expires":200}
    g=call(h,"owner","mission-graph-plan",gp)["graph"]
    c.update(graph=g,graph_node="writer")
    h.cd=call(h,"owner","contract",c);h.effect=h.kernel.effect_id(c)
    h.permit.update(contract=h.cd)
    return h,r,g,c

def test_graph_live_shape_and_exact_artifact(tmp_path):
    root=tmp_path/"root";root.mkdir(mode=0o700); launches=[]
    final=run(root,launch=lambda:(launches.append(1) or Process(encoded())))
    assert final["verdict"]=="PASS" and final["graph_status"]["state"]=="TERMINAL_PASS"
    assert final["cases"]==3 and final["total_cost_usd"]==0 and len(launches)==1
    with sqlite3.connect(root/"controller"/"receiver.sqlite") as db:
        assert db.execute("SELECT state,response FROM horde_attempts").fetchone()==("OBSERVED",encoded())
        assert db.execute("SELECT data FROM proposal_artifacts").fetchone()==(cfg.AFTER,)
    with pytest.raises(Denied,match="fresh private"):run(root,launch=lambda:pytest.fail("must not relaunch"))
    assert len(launches)==1

@pytest.mark.parametrize("result",[
    encoded(content=cfg.BEFORE.decode()),encoded(content="\x60\x60\x60python\n"+cfg.AFTER.decode()+"\x60\x60\x60"),
    encoded(model="different"),encoded(reason="length"),b'{"x":1,"x":2}',b"",b"x"*65537,
])
def test_wrong_or_incomplete_response_never_executes(result):
    with pytest.raises(Denied):validate_response(result)

def test_optional_exact_final_lf_only():
    assert validate_response(encoded(content=cfg.AFTER[:-1].decode()))[0]==cfg.AFTER
    for bad in (" "+cfg.AFTER.decode(),cfg.AFTER.decode()+"\n"):
        with pytest.raises(Denied):validate_response(encoded(content=bad))

@pytest.mark.parametrize("change",["tool","role","usage","choices","index","id"])
def test_malformed_evidence_rejected(change):
    r=response()
    if change=="tool":r["choices"][0]["message"]["tool_calls"]=[{"id":"x"}]
    if change=="role":r["choices"][0]["message"]["role"]="user"
    if change=="usage":r["usage"]["total_tokens"]=1
    if change=="choices":r["choices"].append(r["choices"][0])
    if change=="index":r["choices"][0]["index"]=False
    if change=="id":r["id"]="bad id"
    with pytest.raises(Denied):validate_response(json.dumps(r).encode())

@pytest.mark.parametrize("fault",["timeout","http","wrong"])
def test_one_attempt_unknown_never_replayed(tmp_path,fault):
    h,r,g,c=fixture(tmp_path);sub,req=begin(h); launches=[]
    proc=Process(encoded(content="incorrect"),rc=1 if fault=="http" else 0,timeout=fault=="timeout")
    def launch():launches.append(1);return proc
    with pytest.raises(Denied):r.run(req,sub,launch=launch)
    assert unknown(h,sub)=="UNKNOWN_AFTER_SEND"
    assert call(h,"owner","mission-graph-status",{"store":h.ledger.store_id,"graph":g})["state"]=="HOLD_UNKNOWN"
    with pytest.raises(Denied,match="no retry"):r.run(req,sub,launch=launch)
    assert launches==[1] and r.lookup(sub["operation"]) is None

def test_stop_revocation_before_launch(tmp_path):
    h,r,g,c=fixture(tmp_path);sub,req=begin(h)
    call(h,"owner","mission-graph-stop",{"store":h.ledger.store_id,"graph":g})
    with pytest.raises(Denied,match="mission stopped"):r.run(req,sub,launch=lambda:pytest.fail("should never launch"))
    assert r.lookup(sub["operation"]) is None

def test_unsigned_or_rebound_route_in_receipt_denied(tmp_path):
    h,r,g,c=fixture(tmp_path);sub,req=begin(h)
    receipt=r.run(req,sub,launch=lambda:Process(encoded()))
    for key,val in (("route","other"),("model","other"),("total_cost_usd",1),("request_sha256","a"*64)):
        body={**receipt["body"]};body["proposal"]={**body["proposal"],key:val}
        body["evidence"]=digest({"operation":sub["operation"],"submission":sub,"proposal":body["proposal"]})
        with pytest.raises(Denied):h.kernel.receive_cooperative(h.sign("receiver","receipt",body))
    assert h.kernel.receive_cooperative(receipt)=="OBSERVED"

def test_horde_contract_cannot_be_general_or_unbound(tmp_path):
    h,r,g,c=fixture(tmp_path)
    for change in ({"source":"a"*64},{"proposal_input":"a"*64},{"tenant":"private"},{"cost_usd":1},{"policy":"a"*64}):
        with pytest.raises(Denied):call(h,"owner","contract",{**c,**change})
    with pytest.raises(Denied,match="graph-bound"):call(h,"owner","contract",{k:v for k,v in c.items() if k not in ("graph","graph_node")})

def test_fixed_transport_no_creds_redirect_or_input(monkeypatch):
    from core import vnext_horde_http as http
    import urllib.request
    class Response:
        status=200
        def __enter__(self):return self
        def __exit__(self,*a):return False
        def geturl(self):return cfg.ENDPOINT
        def read(self,n):assert n==http.MAX_RESPONSE+1;return encoded()
    calls=[]
    class Opener:
        def open(self,req,timeout):
            calls.append(req)
            assert req.full_url==cfg.ENDPOINT and req.get_method()=="POST"
            assert json.loads(req.data)==cfg.REQUEST
            assert not any(k.lower() in ("authorization","cookie","proxy-authorization") for k in req.headers)
            return Response()
    def make(*handlers):
        assert isinstance(handlers[0],urllib.request.ProxyHandler) and not handlers[0].proxies
        assert isinstance(handlers[1],http.NoRedirect) and handlers[1].redirect_request(None,None,None,None,None,None) is None
        return Opener()
    monkeypatch.setattr(urllib.request,"build_opener",make)
    assert http.fetch()==encoded() and len(calls)==1

def test_independent_oracle_rechecks_raw_provider_evidence(tmp_path):
    from core.vnext_oracle import ArtifactOracle
    h,r,g,c=fixture(tmp_path);sub,req=begin(h)
    receipt=r.run(req,sub,launch=lambda:Process(encoded()))
    assert h.kernel.receive_cooperative(receipt)=="OBSERVED"
    oracle=ArtifactOracle({artifact_tree(cfg.AFTER)},cfg.SUITE,"oracle",h.keys["oracle"],
        receiver_db=r.filename,receiver="receiver",receiver_key=h.principals["receiver"].key)
    with sqlite3.connect(r.filename) as db:
        changed=response();changed["id"]="chatcmpl-other"
        db.execute("UPDATE horde_attempts SET response=?",(json.dumps(changed).encode(),))
    with pytest.raises(ValueError,match="raw response"):oracle.verify(cfg.AFTER,expected_tree=artifact_tree(cfg.AFTER),effect=h.effect,operation=sub["operation"])

@pytest.mark.parametrize("fault",[False,True])
def test_run_preserves_caller_umask_and_private_files(tmp_path,fault):
    import os,stat
    root=tmp_path/"umask";root.mkdir(mode=0o700)
    original=os.umask(0o022)
    try:
        result=run(root,launch=lambda:Process(encoded(content="bad") if fault else encoded()))
        assert result["verdict"]==("HOLD" if fault else "PASS")
        actual=os.umask(0o022)
        assert actual==0o022
        state=root/"controller"
        for name in ("fixture-keys.json","summary.json","ledger.sqlite","anchor.sqlite","receiver.sqlite"):
            assert stat.S_IMODE((state/name).stat().st_mode)==0o600
        # A subsequent test's cwd must remain traversable when its owner
        # changes to the sandbox UID, without loosening any private B28 files.
        later=tmp_path/"later";later.mkdir()
        assert stat.S_IMODE(later.stat().st_mode)==0o755
    finally:
        os.umask(original)
