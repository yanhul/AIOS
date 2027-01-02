"""Exact public proposal socket admission and STOP; no network model calls."""
import os
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_fence import transaction_lock
from core.vnext_ipc import recv_frame,send_frame,recv_fence_fds
from core.vnext_service import KernelService
from core.vnext_timon_writer import public_writer_graph
from core.vnext_timon_stage import TimonCLI,SpawnUncertain
from scripts.dr_reset_timon_receiver import attempt,fenced_start
from tests.dr_reset.test_public_writer import pilot,workspace
from tests.dr_reset.test_timon_repo import register
from tests.dr_reset.test_receiver_reconciliation import handoff_env
from tests.dr_reset.test_repo_review import call


@pytest.fixture
def graph_pilot(pilot):
    repo,h,receiver,plan,c,*rest=pilot
    g,c=public_writer_graph(c)
    call(h,"owner","mission-graph-plan",g)
    p=(repo,h,receiver,plan,c,*rest)
    _,effect,sub=register(p)
    env=handoff_env(h,sub);h.kernel.prepare_receiver_handoff(env)
    body={"store":h.ledger.store_id,"effect":effect,"operation":sub["operation"],
          "receiver_instance":receiver.instance,"handoff_proof":digest(env)}
    return h,sub,body,plan,c


def test_exact_profile_and_one_shot_with_graph_stop(graph_pilot):
    h,sub,b,plan,c=graph_pilot
    q=h.sign("receiver","receiver-start-public-timon",b)
    watch=h.sign("receiver","receiver-watch-public-timon",b)
    with pytest.raises(Denied):
        with h.kernel.timon_transfer_gate(q,"f"*64):pytest.fail("wrong review")
    with pytest.raises(Denied):
        h.kernel.timon_observation_status(watch,digest(plan))
    with h.kernel.timon_transfer_gate(q,digest(plan)) as (actual,deadline,fds):
        assert actual==sub and len(fds)==2
    assert h.kernel.timon_observation_status(watch,digest(plan))["authority"]=="NONE"
    with pytest.raises(Denied):
        with h.kernel.timon_transfer_gate(q,digest(plan)):pytest.fail("second start")
    stop=h.sign("owner","mission-graph-stop",{"store":h.ledger.store_id,"graph":c["graph"]})
    h.anchor.record_graph_stop(h.ledger.store_id,c["graph"],stop)
    with pytest.raises(Denied):h.kernel.timon_observation_status(watch,digest(plan))


def test_local_counter_cannot_repurpose_grant(graph_pilot):
    h,_,b,plan,_=graph_pilot
    with pytest.raises(Denied):
        with h.kernel.cooperative_transfer_gate(h.sign("receiver","receiver-execute-local",b)):pytest.fail("cross capability")


def test_service_disabled_by_default(graph_pilot):
    h,_,b,plan,_=graph_pilot
    a,z=socket.socketpair()
    with a,z:
        send_frame(a,{"request":h.sign("receiver","receiver-start-public-timon",b)})
        KernelService(h.kernel,{"receiver":os.getuid()}).handler()(z,None,None)
        assert recv_frame(a)["ok"] is False


def test_real_socket_start_and_no_inherited_fences(graph_pilot,tmp_path,monkeypatch):
    h,sub,b,plan,_=graph_pilot
    # The test fixture has a synthetic clock; retain it for authority while
    # translating only the receiver's wall-clock deadline in this unit test.
    h.kernel.clock=lambda:h.time
    monkeypatch.setattr("scripts.dr_reset_timon_receiver.time.time",lambda:h.time)
    db=tmp_path/"attempts";sqlite3.connect(db).close()
    attempt(db,sub["operation"],"PREPARING",create=True)
    a,z=socket.socketpair()
    service=KernelService(h.kernel,{"receiver":os.getuid()},public_timon_review=digest(plan))
    t=threading.Thread(target=service.handler(),args=(z,None,None),daemon=True)
    t.start()
    monkeypatch.setattr("scripts.dr_reset_timon_receiver.connect",lambda *args:a)
    class Client:
        def launch(self,actual):
            assert actual==sub
            with sqlite3.connect(db) as d:
                assert d.execute("SELECT state FROM public_timon_attempts").fetchone()==("LOCAL_START_UNKNOWN",)
            # Even with application FDs open, a real child does not inherit
            # them; it can observe only its own descriptors.
            for path in (h.ledger.filename,h.anchor.filename):
                with pytest.raises(TimeoutError):
                    with transaction_lock(path,timeout=.05):pytest.fail("fence absent at Popen")
            p=subprocess.Popen([sys.executable,"-c","import os;print(os.listdir('/proc/self/fd'))"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,close_fds=True)
            return p
    try:
        proc=fenced_start({"kernel_socket":"unused","kernel_uid":os.getuid(),"witness":"witness"},
                          "receiver",db,h.keys["receiver"],b,sub,{"witness":os.getuid()},Client())
        out,err=proc.communicate(timeout=5)
        assert proc.returncode==0 and out.strip()==b"['0', '1', '2', '3']"
        t.join(2);assert not t.is_alive()
        for path in (h.ledger.filename,h.anchor.filename):
            with transaction_lock(path,timeout=.1):pass
        assert h.kernel.timon_observation_status(h.sign("receiver","receiver-watch-public-timon",b),digest(plan))["remote_acceptance"]=="UNKNOWN"
        with pytest.raises(sqlite3.IntegrityError):attempt(db,sub["operation"],"PREPARING",create=True)
    finally:
        a.close();z.close()


def test_guard_interruption_terminates_only_local_cli(tmp_path):
    c=TimonCLI(tmp_path/"repo",tmp_path/"state",tmp_path/"ws",tmp_path/"home")
    c.watch=lambda:(_ for _ in ()).throw(Denied("STOP"))
    c.launch_started_ms=0
    p=subprocess.Popen([sys.executable,"-c","import time;time.sleep(60)"],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    with pytest.raises(SpawnUncertain,match="remote acceptance unknown"):c.mission_id(p)
    assert p.poll() is not None


def test_pre_negative_prevents_new_start(graph_pilot):
    h,sub,b,plan,c=graph_pilot
    h.revoke(subject=sub["permit"])
    with pytest.raises(Denied):
        with h.kernel.timon_transfer_gate(h.sign("receiver","receiver-start-public-timon",b),digest(plan)):
            pytest.fail("revoked effect reached launch")
    assert not h.anchor.receiver_reservation(h.ledger.store_id,sub["operation"],"receiver",sub["receiver_instance"],digest(sub))


def test_cli_source_only_not_in_reference_bundle():
    import json
    from pathlib import Path
    registry=json.loads((Path(__file__).resolve().parents[2]/"contracts/vnext/ROUTES.json").read_text())
    assert "scripts/dr_reset_timon_receiver.py" not in registry["reference_bundle_files"]


@pytest.mark.parametrize("lose_ack",[False,True])
def test_product_receiver_persists_exact_artifact_and_no_respawn(graph_pilot,tmp_path,monkeypatch,lose_ack):
    from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption
    from core.vnext_authority import canonical
    from core.vnext_endpoint import ReferenceEndpoint
    from core.vnext_ipc import IPCError
    from scripts import dr_reset_receiver as receiver_cli, dr_reset_timon_receiver as product
    from tests.dr_reset.test_public_writer import BEFORE,A,WriterFake
    h,sub,b,plan,c=graph_pilot
    root=tmp_path/"product-receiver";root.mkdir(mode=0o700)
    db=root/"receiver.sqlite"
    with sqlite3.connect(h.receiver.filename) as src,sqlite3.connect(db) as dest:src.backup(dest)
    db.chmod(0o600)
    identity={"store":h.ledger.store_id,"receiver":"receiver","instance":sub["receiver_instance"],
              "receiver_key":h.principals["receiver"].key.hex()}
    env=handoff_env(h,sub)
    with sqlite3.connect(db) as d:
        d.execute("CREATE TABLE receiver_identity(schema TEXT PRIMARY KEY,body TEXT NOT NULL)")
        d.execute("INSERT INTO receiver_identity VALUES(?,?)",(receiver_cli.SCHEMA,canonical(identity)))
        d.execute("CREATE TABLE handoffs(operation TEXT PRIMARY KEY,submission TEXT,broker TEXT,receiver_read TEXT)")
        d.execute("INSERT INTO handoffs VALUES(?,?,?,?)",(sub["operation"],canonical(sub),canonical(env),"{}"))
    key=tmp_path/"key";key.write_text(h.keys["receiver"].private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex());key.chmod(0o600)
    uid=os.getuid();uids={n:uid+100+i for i,n in enumerate(h.principals)};uids["receiver"]=uid
    cfg={"store":h.ledger.store_id,"kernel_socket":"unused","kernel_uid":uid+200,"witness":"witness",
         "ledger":str(h.path),"anchor_db":str(h.anchor.filename),"public_timon_review":digest(plan),
         "principals":{n:{"uid":uids[n],"role":p.role,"key":p.key.hex()} for n,p in h.principals.items()}}
    assert product.retained(cfg,"receiver",root,key,b["effect"],b["operation"],h.sign("owner","repo-review-plan",plan))[3]==sub
    endpoint=ReferenceEndpoint(h.kernel)
    calls=[]
    def request(path,uid,packet):
        req=packet["request"];calls.append(req["kind"])
        if req["kind"]=="receiver-watch-public-timon":
            return {"ok":True,"value":h.kernel.timon_observation_status(req,digest(plan))}
        result=endpoint.handle(canonical(packet).encode())
        if req["kind"]=="receipt" and lose_ack:raise IPCError("lost ACK")
        return {"ok":True,"value":result}
    monkeypatch.setattr(product,"request",request)
    monkeypatch.setattr(product,"confirmed_public",lambda *args:None)
    fake=WriterFake(plan,BEFORE,A)
    class Process:
        def poll(self):return 0
    fake.launch=lambda actual:(setattr(fake,"launches",fake.launches+1) or Process())
    monkeypatch.setattr(product,"PublicWriterCLI",lambda *args,**kwargs:fake)
    def start(cfg,receiver,path,key,body,submission,uids,client):
        with h.kernel.timon_transfer_gate(h.sign(receiver,"receiver-start-public-timon",body),digest(plan)) as (actual,_,fds):
            product.attempt(path,body["operation"],"LOCAL_START_UNKNOWN")
            return client.launch(actual)
    monkeypatch.setattr(product,"fenced_start",start)
    args=(cfg,"receiver",root,key,b["effect"],b["operation"],h.sign("owner","repo-review-plan",plan))
    paths=dict(timon_repo=tmp_path,timon_state=tmp_path,workspace=tmp_path,source_git_dir=tmp_path,prompt=b"unused")
    if lose_ack:
        with pytest.raises(IPCError):product.run(*args,**paths)
    else:assert product.run(*args,**paths)["status"]=="PROPOSAL_OBSERVED"
    with sqlite3.connect(db) as d:
        assert d.execute("SELECT state FROM public_timon_attempts").fetchone()==("OBSERVED",)
        assert d.execute("SELECT data FROM proposal_artifacts").fetchone()==(A,)
    assert h.sql("SELECT state FROM effects WHERE id=?",(b["effect"],))==[("OBSERVED",)]
    with pytest.raises(Denied):product.run(*args,**paths)
    assert fake.launches==1 and calls.count("receipt")==1


def test_native_profile_only_reserves_at_final_launcher(graph_pilot):
    h,sub,b,plan,c=graph_pilot
    uid=os.getuid()
    service=KernelService(h.kernel,{"receiver":uid},public_timon_review=digest(plan),public_timon_mode="native-backend")
    w=h.sign("receiver","receiver-watch-public-timon",b)
    assert h.kernel.timon_observation_status(w,digest(plan),native=True)["status"]=="AWAITING_LOCAL_ADMISSION"
    a,z=socket.socketpair()
    with a,z:
        send_frame(a,{"request":h.sign("receiver","receiver-start-public-timon",b)})
        service.handler()(z,None,None)
        assert recv_frame(a)["ok"] is False
    a,z=socket.socketpair()
    t=threading.Thread(target=service.handler(),args=(z,None,None),daemon=True);t.start()
    try:
        send_frame(a,{"request":h.sign("receiver","receiver-exec-public-timon",b)})
        v=recv_frame(a)["value"]
        assert v["authority"]=="NATIVE_EXEC_ONLY" and v["remote_acceptance"]=="UNKNOWN"
        fds=recv_fence_fds(a,2)
        a.close();t.join(2);z.close()
        assert not t.is_alive()
        try:
            for p in (h.ledger.filename,h.anchor.filename):
                with pytest.raises(TimeoutError):
                    with transaction_lock(p,timeout=.05):pytest.fail("native transfer lost exclusion")
        finally:
            for fd in fds:os.close(fd)
        assert h.kernel.timon_observation_status(w,digest(plan),native=True)["status"]=="OBSERVATION_ACTIVE"
        assert h.sql("SELECT state FROM effects WHERE id=?",(b["effect"],))==[("SUBMITTING",)]
        with pytest.raises(Denied):
            with h.kernel.timon_transfer_gate(h.sign("receiver","receiver-exec-public-timon",b),digest(plan),native=True):
                pytest.fail("native relaunch admitted")
    finally:a.close();z.close()


def test_sealed_policy_prevents_mutation(tmp_path):
    import hashlib,fcntl
    from scripts.dr_reset_timon_backend_shim import sealed_policy,F_GET_SEALS,REQUIRED_SEALS
    root=tmp_path/"state";p=root/"run"/"fence";p.mkdir(parents=True)
    mission="00000000-0000-4000-8000-000000000001"
    file=p/("timon-test-mission-"+mission[:8]+"-1.policy")
    raw=b"timon-fence/1\0unix-sockets\0deny\0";file.write_bytes(raw);file.chmod(0o600)
    profile={"timon_state":str(root)}
    fd=sealed_policy(str(file),hashlib.sha256(raw).hexdigest(),profile,mission)
    try:
        file.write_bytes(b"mutated")
        assert os.read(fd,len(raw))==raw and not os.get_inheritable(fd)
        assert fcntl.fcntl(fd,F_GET_SEALS)&REQUIRED_SEALS==REQUIRED_SEALS
        with pytest.raises(PermissionError):os.write(fd,b"x")
    finally:os.close(fd)
    with pytest.raises(Denied):sealed_policy(str(file),hashlib.sha256(raw).hexdigest(),profile,mission)


def test_native_attempt_requires_live_controller_and_never_replays(tmp_path,monkeypatch):
    from scripts import dr_reset_timon_backend_support as native
    p=tmp_path/"receiver.db";sqlite3.connect(p).close()
    op="a"*64;mission="00000000-0000-4000-8000-000000000001"
    attempt(p,op,"PREPARING",create=True)
    native.controller_start(p,op,require_scope=False)
    with pytest.raises(Denied):native.claim_backend(p,op,mission,"b"*64,"c"*64)
    attempt(p,op,"CLI_REQUEST_UNKNOWN")
    native.claim_backend(p,op,mission,"b"*64,"c"*64)
    with pytest.raises(sqlite3.IntegrityError):native.claim_backend(p,op,mission,"b"*64,"c"*64)
    monkeypatch.setattr(native,"process_start",lambda pid:"different process")
    with pytest.raises(Denied):native.controller_live(p,op)


def test_dead_or_cancelled_controller_cannot_continue_native_admission(tmp_path):
    from scripts.dr_reset_timon_backend_support import process_start,require_request
    p=subprocess.Popen([sys.executable,"-c","pass"])
    try:
        end=time.monotonic()+5
        while time.monotonic()<end:
            stat=(__import__("pathlib").Path(f"/proc/{p.pid}/stat")).read_text()
            if stat[stat.rfind(")")+2:].split()[0]=="Z":break
            time.sleep(.02)
        with pytest.raises(Denied,match="exited"):process_start(p.pid)
    finally:p.wait(timeout=5)
    path=tmp_path/"receiver.db";sqlite3.connect(path).close()
    op="a"*64;mission="00000000-0000-4000-8000-000000000001"
    attempt(path,op,"PREPARING",create=True);attempt(path,op,"CLI_REQUEST_UNKNOWN")
    with sqlite3.connect(path) as db:require_request(db,op,mission)
    attempt(path,op,"UNKNOWN")
    with sqlite3.connect(path) as db:
        with pytest.raises(Denied):require_request(db,op,mission)


def test_operational_entrypoint_has_no_legacy_cli_fallback(monkeypatch,tmp_path,capsys):
    from scripts import dr_reset_timon_receiver as product
    monkeypatch.setattr(product,"load_config",lambda p:{"public_timon_mode":"local-cli"})
    monkeypatch.setattr(product,"run",lambda *a,**kw:pytest.fail("legacy operational launch"))
    argv=[]
    for n in ("config","state-root","key","timon-repo","timon-state","workspace","source-git-dir","prompt","plan","receiver","effect","operation"):
        argv += ["--"+n,str(tmp_path)]
    original=os.umask(0o022)
    try:
        assert product.main(argv)==2
        assert os.umask(0o022)==0o022 # no process-global private umask leak
        assert "HOLD_UNKNOWN_OR_DENIED" in capsys.readouterr().out
    finally:
        os.umask(original)


def test_scope_identity_and_populated_zero_before_artifact(tmp_path):
    from scripts.dr_reset_timon_backend_support import capture_scope,scope_empty
    cgroup=tmp_path/"cgroup";cgroup.mkdir()
    mission="00000000-0000-4000-8000-000000000001"
    directory=cgroup/"timon-test-mission-00000000-1.scope";directory.mkdir()
    proc=tmp_path/"cg";proc.write_text("0::/"+directory.name+"\n")
    (directory/"cgroup.procs").write_text(str(os.getpid())+"\n")
    (directory/"cgroup.events").write_text("populated 1\nfrozen 0\n")
    fact=capture_scope(mission,proc=proc,root=cgroup)
    assert scope_empty(fact,root=cgroup) is None
    (directory/"cgroup.events").write_text("populated 0\nfrozen 0\n")
    assert scope_empty(fact,root=cgroup)=="populated_zero"
    # Replacement under the same path is not evidence from the old scope.
    old=directory.with_name("old");directory.rename(old);directory.mkdir()
    (directory/"cgroup.events").write_text("populated 0\n")
    with pytest.raises(Denied,match="identity changed"):scope_empty(fact,root=cgroup)
    (directory/"cgroup.events").unlink();directory.rmdir()
    with pytest.raises(Denied,match="disappeared"):scope_empty(fact,root=cgroup)
    with pytest.raises((Denied,OSError)):capture_scope(mission,proc=proc,root=cgroup)


def test_native_artifact_is_not_read_before_scope_proof(workspace,monkeypatch):
    from core import vnext_timon_writer as w
    c,base=workspace
    # Actual writer observe path, not a made-up parallel helper.
    c._observe_turn=lambda mission:{}
    c.quiescence=lambda mission:(_ for _ in ()).throw(Denied("scope still populated"))
    monkeypatch.setattr(w,"project_workspace",lambda *args:pytest.fail("read before confirmed scope exit"))
    with pytest.raises(Denied,match="missing confirmed local scope proof"):
        w.PublicWriterCLI.observe(c,"00000000-0000-4000-8000-000000000001",base)


def test_native_receipt_requires_exact_local_stop_proof(graph_pilot):
    from tests.dr_reset.test_public_writer import WriterFake,BEFORE,A
    h,sub,b,plan,_=graph_pilot
    with h.kernel.timon_transfer_gate(h.sign("receiver","receiver-exec-public-timon",b),digest(plan),native=True):pass
    fake=WriterFake(plan,BEFORE,A);mission="00000000-0000-4000-8000-000000000001"
    _,proof=fake.observe(mission,"b"*40)
    def make(p):
        body={"store":sub["store"],"effect":sub["effect"],"operation":sub["operation"],
              "submission":digest(sub),"receiver_instance":sub["receiver_instance"],
              "evidence":digest({"operation":sub["operation"],"submission":sub,"proposal":p}),
              "outcome":"OBSERVED_SUCCESS","proposal":p}
        return h.sign("receiver","receipt",body)
    service=KernelService(h.kernel,{"receiver":os.getuid()},public_timon_review=digest(plan),public_timon_mode="native-backend")
    def call(p):
        a,z=socket.socketpair()
        with a,z:
            send_frame(a,{"request":make(p)})
            service.handler()(z,None,None)
            return recv_frame(a)
    assert call(proof)["ok"] is False
    assert call({**proof,"local_stop":{"status":"LOCAL_SCOPE_EMPTY","mission":"wrong","scope_digest":"a"*64,"method":"populated_zero"}})["ok"] is False
    assert call({**proof,"local_stop":{"status":"LOCAL_SCOPE_EMPTY","mission":mission,"scope_digest":"a"*64,"method":"populated_zero"}})=={"ok":True,"value":"OBSERVED"}


def test_operational_claim_rejects_missing_scope(tmp_path):
    from scripts.dr_reset_timon_backend_support import controller_start,claim_backend
    db=tmp_path/"attempt.db";sqlite3.connect(db).close()
    op="a"*64;mission="00000000-0000-4000-8000-000000000001"
    attempt(db,op,"PREPARING",create=True);controller_start(db,op);attempt(db,op,"CLI_REQUEST_UNKNOWN")
    with pytest.raises(Denied,match="requires exact scoped process"):
        claim_backend(db,op,mission,"b"*64,"c"*64)

@pytest.mark.parametrize("reason",["free_route_quota","free_route_unknown"])
def test_native_scope_empty_cannot_override_durable_free_stop(tmp_path,monkeypatch,reason):
    import sqlite3
    from scripts.dr_reset_timon_backend_support import ScopeObserver
    mid="11111111-2222-4333-8444-555555555555"
    agent="aios-fenced-test"
    state=tmp_path/"state";state.mkdir()
    with sqlite3.connect(state/"timon.db") as db:
        db.execute("CREATE TABLE missions(id,agent_name,status,interrupted_reason,free_only,ended_at)")
        db.execute("INSERT INTO missions VALUES(?,?,?,?,1,1)",(mid,agent,"failed",reason))
    obs=ScopeObserver(tmp_path/"receiver.db","a"*64,state,agent)
    obs.empty=True;obs.fact={"mission":mid}
    monkeypatch.setattr(obs,"refresh",lambda:None)
    with pytest.raises(Denied,match="durable free-route stop"):
        obs.wait(mid)


@pytest.mark.parametrize("status,reason,accepted",[
    ("completed",None,True),("terminated","killed",True),
    ("failed",None,False),("failed","crash",False),
    ("terminated","timeout",False),("completed","overloaded",False),
    ("terminated",None,False),("terminated","unknown_future_reason",False),
])
def test_native_empty_scope_requires_success_or_exact_controlled_stop(tmp_path,monkeypatch,status,reason,accepted):
    import sqlite3
    from scripts.dr_reset_timon_backend_support import ScopeObserver
    mid="11111111-2222-4333-8444-555555555555"
    agent="aios-fenced-test"
    state=tmp_path/"state";state.mkdir()
    with sqlite3.connect(state/"timon.db") as db:
        db.execute("CREATE TABLE missions(id,agent_name,status,interrupted_reason,free_only,ended_at)")
        db.execute("INSERT INTO missions VALUES(?,?,?,?,1,1)",(mid,agent,status,reason))
        db.execute("CREATE TABLE events(id INTEGER PRIMARY KEY,mission_id,type,timestamp,payload)")
        db.execute("INSERT INTO events(mission_id,type,timestamp,payload) VALUES(?,?,?,?)",
                   (mid,"result",1,'{"is_error":false,"stop_reason":"end_turn","total_cost_usd":0}'))
    obs=ScopeObserver(tmp_path/"receiver.db","a"*64,state,agent)
    obs.empty=True;obs.fact={"mission":mid}
    monkeypatch.setattr(obs,"refresh",lambda:None)
    if accepted:
        assert obs.wait(mid)["status"]=="LOCAL_SCOPE_EMPTY"
    else:
        with pytest.raises(Denied,match="durable mission state"):
            obs.wait(mid)


def test_native_completed_scope_with_late_failed_result_is_not_success(tmp_path,monkeypatch):
    import json,sqlite3
    from scripts.dr_reset_timon_backend_support import ScopeObserver
    mid="11111111-2222-4333-8444-555555555555"
    agent="aios-fenced-test"
    state=tmp_path/"state";state.mkdir()
    with sqlite3.connect(state/"timon.db") as db:
        db.executescript("CREATE TABLE missions(id,agent_name,status,interrupted_reason,free_only,ended_at);"
                         "CREATE TABLE events(id INTEGER PRIMARY KEY,mission_id,type,timestamp,payload);")
        db.execute("INSERT INTO missions VALUES(?,?,?,NULL,1,20)",(mid,agent,"completed"))
        for i,p in enumerate([{"is_error":False,"stop_reason":"end_turn","total_cost_usd":0},{"is_error":True,"total_cost_usd":0}]):
            db.execute("INSERT INTO events(mission_id,type,timestamp,payload) VALUES(?,?,?,?)",(mid,"result",10+i,json.dumps(p)))
    obs=ScopeObserver(tmp_path/"receiver.db","a"*64,state,agent)
    obs.empty=True;obs.fact={"mission":mid}
    monkeypatch.setattr(obs,"refresh",lambda:None)
    with pytest.raises(Denied,match="durable result"):
        obs.wait(mid)

@pytest.mark.parametrize("unsafe",[False,True])
def test_native_writer_client_uses_fresh_private_service_disk_home(tmp_path,monkeypatch,unsafe):
    from types import SimpleNamespace
    from scripts import dr_reset_timon_receiver as product
    root=tmp_path/"journal";root.mkdir(mode=0o700)
    state=tmp_path/"disk-state";state.mkdir(mode=0o700)
    workspace=tmp_path/"workspace";workspace.mkdir()
    if unsafe:state.chmod(0o755)
    profile={"timon_commit":"a"*40,"timon_tree":"b"*40,"agent":"fixture","timon_unit":"timon-test.service","timon_api":"http://127.0.0.1:33002"}
    calls=[]
    def fake(repo,s,w,home,**kwargs):
        calls.append(home)
        return SimpleNamespace(home=home,state=s,env={})
    monkeypatch.setattr(product,"PublicWriterCLI",fake)
    def build():
        return product.configured_writer_client(root,"c"*64,timon_repo=tmp_path,
            timon_state=state,workspace=workspace,source_git_dir=tmp_path,plan={},prompt=b"x",
            backend_profile=tmp_path/"profile",profile=profile)
    if unsafe:
        with pytest.raises(Denied,match="private service state"):build()
        assert not calls
    else:
        client=build()
        assert client.home==state/("aios-client-"+"c"*64)
        assert client.home.stat().st_dev==state.stat().st_dev and client.home.stat().st_mode&0o777==0o700
        assert client.env=={"TIMON_API":profile["timon_api"]}
        assert not list(root.iterdir())
        with pytest.raises(FileExistsError):build()
        assert len(calls)==1


def test_actual_daemon_preflight_uses_operational_receiver_factory_not_path_override():
    from pathlib import Path
    root=Path(__file__).resolve().parents[2]
    probe=(root/"scripts/dr_reset_timon_daemon_e2e.py").read_text()
    receiver=(root/"scripts/dr_reset_timon_receiver.py").read_text()
    assert "client=configured_writer_client(" in probe and "client=configured_writer_client(" in receiver
    assert 'client.env["PATH"]=' not in probe.replace('client.env["PATH"]==','')
    assert 'operational_client_path_and_home' in probe
