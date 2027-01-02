#!/usr/bin/env python3
"""Opt-in source-only independent public Timon proposal receiver.

An owner plan and graph, exact retained broker handoff and configured review
digest are required. The transferred fences cover local CLI process creation,
NOT the daemon's later provider acceptance. No deploy, publication or retry.
"""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import stat
import time

from core.vnext_authority import VERSION,Denied,canonical,digest,exact,hex_digest,REPO_PUBLIC_WRITER_CAPABILITY,REPO_PUBLIC_WRITER_CF_MANIFEST
from core.vnext_anchor import AnchorDenied
from core.vnext_ipc import IPCError,MAX_FRAME,_object,_nonfinite,connect,recv_frame,send_frame,recv_fence_fds
from core.vnext_service import load_config,registry,request
from core.vnext_witness_ipc import verify_envelope
from core.vnext_timon_stage import SpawnUncertain
from core.vnext_timon_writer import PublicWriterCLI,sha,check_scope,MAX_PROMPT
from core.vnext_repo_review import validate_plan
from scripts.dr_reset_receiver import local_descriptor,state_dir,_db_check,sign
from scripts.dr_reset_timon_writer import confirmed_public
from scripts.dr_reset_repo_verify import bounded_file


def decode(raw):
    return json.loads(raw,object_pairs_hook=_object,parse_constant=_nonfinite)


def retained(cfg,receiver,root,key_path,effect,operation,plan_env):
    hex_digest(effect);hex_digest(operation)
    desc,key=local_descriptor(cfg,receiver,root,key_path)
    principals,uids=registry(cfg)
    plan=verify_envelope(principals,plan_env,{"owner"},"repo-review-plan")
    validate_plan(plan)
    if cfg.get("public_timon_review")!=digest(plan) or "writer" not in plan:
        raise Denied("opt-in exact public writer review required")
    path=state_dir(root)/"receiver.sqlite";_db_check(path)
    with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
        row=db.execute("SELECT submission,broker FROM handoffs WHERE operation=?",(operation,)).fetchone()
        if row is None or db.execute("SELECT 1 FROM applied WHERE operation=?",(operation,)).fetchone():
            raise Denied("no unconsumed handoff")
    sub,broker=map(decode,row)
    if (canonical(sub),canonical(broker))!=tuple(row):raise Denied("noncanonical handoff")
    b=verify_envelope(principals,broker,{"broker"},"receiver-handoff")
    body={"store":cfg["store"],"effect":effect,"operation":operation,
          "receiver_instance":desc["body"]["instance"],"handoff_proof":digest(broker)}
    if any(sub.get(k)!=v for k,v in body.items() if k!="handoff_proof") or sub.get("version")!=VERSION or sub.get("receiver")!=receiver or sub.get("capability")!=REPO_PUBLIC_WRITER_CAPABILITY or sub.get("review_id")!=digest(plan):
        raise Denied("public receiver handoff binding")
    if plan["store"]!=cfg["store"] or digest({k:v for k,v in sub.items() if k!="operation"})!=operation or b!={"effect":effect,"operation":operation,"submission":digest(sub)} or broker["signer"]!=sub["broker"]:
        raise Denied("public handoff proof binding")
    return path,key,body,sub,plan,uids


def attempt(path,operation,state,mission=None,*,create=False):
    with sqlite3.connect(path,timeout=5) as db:
        db.execute("PRAGMA synchronous=FULL")
        if create:
            db.execute("CREATE TABLE IF NOT EXISTS public_timon_attempts(operation TEXT PRIMARY KEY,state TEXT NOT NULL,mission TEXT)")
            db.execute("INSERT INTO public_timon_attempts VALUES(?,?,?)",(operation,state,mission))
            db.execute("CREATE TABLE IF NOT EXISTS proposal_artifacts(operation TEXT PRIMARY KEY,data BLOB NOT NULL,proof TEXT NOT NULL)")
        else:
            if db.execute("UPDATE public_timon_attempts SET state=?,mission=coalesce(?,mission) WHERE operation=?",(state,mission,operation)).rowcount!=1:
                raise Denied("missing durable local attempt")


def fenced_start(cfg,receiver,path,key,body,sub,uids,client):
    query=sign(key,receiver,"receiver-start-public-timon",body)
    with connect(cfg["kernel_socket"],cfg["kernel_uid"]) as sock:
        send_frame(sock,{"request":query});reply=recv_frame(sock)
        if type(reply) is not dict or reply.get("ok") is not True:raise IPCError("public local start unavailable or denied")
        v=reply["value"];exact(v,"status submission deadline authority remote_acceptance")
        if v["status"]!="PUBLIC_TIMON_LOCAL_START_FENCED" or v["submission"]!=sub or v["authority"]!="LOCAL_START_ONLY" or v["remote_acceptance"]!="UNKNOWN" or type(v["deadline"]) is not int:
            raise Denied("wrong public start fence")
        fds=recv_fence_fds(sock,2)
        proc=None
        try:
            infos=[os.fstat(fd) for fd in fds]
            if len({(st.st_dev,st.st_ino) for st in infos})!=2 or any(not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or st.st_uid!=uid for st,uid in zip(infos,(cfg["kernel_uid"],uids[cfg["witness"]]))):
                raise Denied("wrong transferred descriptors")
            attempt(path,body["operation"],"LOCAL_START_UNKNOWN")
            if time.time()>=v["deadline"]:raise Denied("local start deadline expired")
            proc=client.launch(sub)
            # No descriptor is inherited by the CLI. Both locks cover only
            # this trusted local Popen, not daemon queues or network calls.
        finally:
            for fd in fds:os.close(fd)
        try:
            send_frame(sock,{"finish":"release"});ack=recv_frame(sock)
            if ack!={"ok":True,"value":{"status":"LOCAL_FENCE_RELEASED","authority":"NONE","remote_acceptance":"UNKNOWN"}}:
                raise IPCError("local start release acknowledgement uncertain")
            return proc
        except BaseException:
            if proc is not None:
                if proc.poll() is None:proc.kill()
                proc.communicate()
            raise



def configured_writer_client(root,operation,*,timon_repo,timon_state,workspace,source_git_dir,plan,prompt,backend_profile=None,profile=None):
    """Build both the operational receiver and no-inference preflight client.

    The durable receiver store can be on tmpfs; native preparation needs its
    private home on the actual service/workspace disk without changing the
    receiver journal or weakening TimonCLI's filesystem check.
    """
    hex_digest(operation)
    if (backend_profile is None)!=(profile is None):raise Denied("native client profile mismatch")
    if profile is not None:
        state=Path(timon_state)
        st=state.lstat()
        if state.resolve(strict=True)!=state or not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)&0o077:
            raise Denied("native client requires private service state")
        home=state/("aios-client-"+operation)
    else:
        home=state_dir(root)/("timon-"+operation)
    home.mkdir(mode=0o700)
    client=PublicWriterCLI(timon_repo,timon_state,workspace,home,git_dir=source_git_dir,plan=plan,prompt=prompt)
    if profile is not None:
        client.source_pin=(profile["timon_commit"],profile["timon_tree"])
        client.backend_profile=backend_profile
        client.profile_agent=profile["agent"]
        client.unit=profile["timon_unit"]
        client.env["TIMON_API"]=profile["timon_api"]
    return client

def run(cfg,receiver,root,key_path,effect,operation,plan_env,*,timon_repo,timon_state,workspace,source_git_dir,prompt,backend_profile=None):
    path,key,body,sub,plan,uids=retained(cfg,receiver,root,key_path,effect,operation,plan_env)
    if sub.get("manifest")==REPO_PUBLIC_WRITER_CF_MANIFEST:
        # B30: no AIOS<->Timon broker bridge exists at the pinned Timon commit
        # (broker receipts are stderr only; no evidence source). A Cloudflare
        # operation is HOLD here before any attempt row, request or spawn.
        raise Denied("CF route HOLD: no production broker bridge; nothing started")
    native=cfg.get("public_timon_mode","local-cli")=="native-backend"
    if native!=(backend_profile is not None):raise Denied("wrong configured receiver launch boundary")
    profile=None
    if native:
        from scripts.dr_reset_timon_backend_support import load_profile,root_file,controller_start,ScopeObserver
        profile=load_profile(backend_profile)
        if (profile["operation"],profile["effect"],profile["review"],profile["receiver"],profile["receiver_state"],profile["receiver_key"],profile["timon_repo"],profile["timon_state"],profile["workspace"])!=(operation,effect,digest(plan),receiver,str(root),str(key_path),str(timon_repo),str(timon_state),str(workspace)) or decode(root_file(profile["plan"],MAX_FRAME))!=plan_env or load_config(profile["receiver_config"])!=cfg:
            raise Denied("native backend profile does not bind this operation")
    attempt(path,operation,"PREPARING",create=True) # unique durable attempt, no automatic respawn
    # Trusted operator provisioned paths; child receives only public projection.
    client=None;mission=None;proc=None;scope_observer=None
    try:
        client=configured_writer_client(root,operation,timon_repo=timon_repo,timon_state=timon_state,
            workspace=workspace,source_git_dir=source_git_dir,plan=plan,prompt=prompt,
            backend_profile=backend_profile,profile=profile)
        if native:
            controller_start(path,operation,require_scope=True)
            scope_observer=ScopeObserver(path,operation,client.state,profile["agent"])
            client.quiescence=scope_observer.wait
        confirmed_public(plan,client.before)
        base=client.prepare(sub)
        def watch(require_active=False):
            env=sign(key,receiver,"receiver-watch-public-timon",body)
            result=request(cfg["kernel_socket"],cfg["kernel_uid"],{"request":env})
            allowed=("OBSERVATION_ACTIVE","AWAITING_LOCAL_ADMISSION") if native and not require_active else ("OBSERVATION_ACTIVE",)
            if not any(result=={"ok":True,"value":{**body,"status":state,"authority":"NONE","remote_acceptance":"UNKNOWN"}} for state in allowed):
                raise Denied("observation authority unavailable or stopped")
            if scope_observer is not None:scope_observer.refresh()
        client.watch=watch
        if native:
            # Merely submits the request to the daemon. Only the final
            # protected native launcher obtains the one-shot W reservation.
            watch();attempt(path,operation,"CLI_REQUEST_UNKNOWN")
            proc=client.launch(sub)
            attempt(path,operation,"CLI_REQUEST_RETURNED")
        else:
            proc=fenced_start(cfg,receiver,path,key,body,sub,uids,client)
            attempt(path,operation,"LOCAL_START_RETURNED")
        mission=client.mission_id(proc)
        attempt(path,operation,"OBSERVING",mission)
        watch()
        data,proof=client.observe(mission,base)
        watch(require_active=True)
        if native:
            with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
                native_attempt=db.execute("SELECT mission,state FROM public_timon_backend_attempts WHERE operation=?",(operation,)).fetchone()
            if native_attempt!=(mission,"NATIVE_EXEC_UNKNOWN") or proof.get("local_stop",{}).get("status")!="LOCAL_SCOPE_EMPTY":raise Denied("result lacks exact native attempt and confirmed local scope stop")
        check_scope(client.before,data,plan["writer"])
        if proof["artifact_sha256"]!=sha(data) or proof["mission"]!=mission or proof["review_id"]!=digest(plan):
            raise Denied("proposal evidence binding")
        receipt=sign(key,receiver,"receipt",{"store":sub["store"],"effect":effect,"operation":operation,
            "submission":digest(sub),"receiver_instance":sub["receiver_instance"],
            "evidence":digest({"operation":operation,"submission":sub,"proposal":proof}),"outcome":"OBSERVED_SUCCESS","proposal":proof})
        with sqlite3.connect(path,timeout=5) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("INSERT INTO applied VALUES(?,?,?)",(operation,canonical(sub),canonical(receipt)))
            db.execute("INSERT INTO proposal_artifacts VALUES(?,?,?)",(operation,data,canonical(proof)))
            db.execute("UPDATE public_timon_attempts SET state='OBSERVED' WHERE operation=?",(operation,))
        reply=request(cfg["kernel_socket"],cfg["kernel_uid"],{"request":receipt})
        if type(reply) is not dict or reply.get("ok") is not True or reply.get("value") not in ("OBSERVED","TERMINAL"):
            raise IPCError("retained receipt acknowledgement uncertain; reconcile only")
        return {**body,"status":"PROPOSAL_OBSERVED","receipt":digest(receipt),"mission":mission,"authority":"NONE",
                "remote_acceptance":"NOT_ATOMICALLY_FENCED","provider_cancel":"NOT_CONFIRMED","retry":False}
    except BaseException as exc:
        if isinstance(exc,SpawnUncertain):mission=mission or exc.mission
        # A retained receipt is historical evidence even if its ACK is lost.
        with sqlite3.connect(path) as db:
            observed=db.execute("SELECT 1 FROM applied WHERE operation=?",(operation,)).fetchone()
        if not observed:attempt(path,operation,"UNKNOWN",mission)
        raise
    finally:
        try:
            if proc is not None and proc.poll() is None:
                proc.kill();proc.communicate()
        finally:
            try:
                if client is not None:client.stop()
            finally:
                if scope_observer is not None:scope_observer.close()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("config","state-root","key","timon-repo","timon-state","workspace","source-git-dir","prompt","plan"):
        p.add_argument("--"+n,type=Path,required=True)
    for n in ("receiver","effect","operation"):p.add_argument("--"+n,required=True)
    p.add_argument("--backend-profile",type=Path)
    a=p.parse_args(argv);previous_umask=os.umask(0o077)
    try:
        cfg=load_config(a.config)
        # The earlier local-CLI gate is retained only for reference fixtures;
        # the operational source entrypoint cannot fall back to that weaker
        # boundary or run an unmodified Timon daemon.
        if cfg.get("public_timon_mode")!="native-backend" or a.backend_profile is None:
            raise Denied("operational writer requires exact native backend profile")
        out=run(cfg,a.receiver,a.state_root,a.key,a.effect,a.operation,decode(bounded_file(a.plan,MAX_FRAME)),
                timon_repo=a.timon_repo,timon_state=a.timon_state,workspace=a.workspace,source_git_dir=a.source_git_dir,
                prompt=bounded_file(a.prompt,MAX_PROMPT),backend_profile=a.backend_profile)
        print(json.dumps(out,sort_keys=True));return 0
    except (ValueError,OSError,AnchorDenied,sqlite3.Error,KeyError):
        print(json.dumps({"status":"HOLD_UNKNOWN_OR_DENIED","authority":"NONE","retry":False,
                          "remote_acceptance":"UNKNOWN","provider_cancel":"NOT_CONFIRMED"}));return 2
    finally:
        # The CLI can also be invoked by a long-lived trusted controller or
        # test process; do not leak its private umask into unrelated work.
        os.umask(previous_umask)


if __name__=="__main__":raise SystemExit(main())
