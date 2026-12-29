#!/usr/bin/env python3
"""B28 graph-bound fixed public AI Horde fixture, no Timon change or deployment."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from core import vnext_horde_contract as cfg
from core.vnext_anchor import FixtureAnchor
from core.vnext_authority import VERSION,Kernel,Principal,Denied,canonical,digest
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_ledger import Ledger
from core.vnext_oracle import ArtifactOracle,runner_manifest
from core.vnext_oracle_contract import artifact_tree,hash_json
from core.vnext_horde_stage import HordeReceiver,validate_response,launch_fixed

def run(root,*,launch=launch_fixed):
    root=Path(root)
    if root!=root.resolve(strict=True) or not root.is_dir() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077 or list(root.iterdir()):
        raise Denied("fresh private root required")
    state=root/"controller";state.mkdir(mode=0o700)
    keys={n:Ed25519PrivateKey.generate() for n in ("owner","issuer","worker","broker","oracle","witness","receiver")}
    # Do not change the embedding process's global umask. All controller
    # files have explicit private creation modes under the private root.
    fd=os.open(state/"fixture-keys.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:
        json.dump({n:k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex() for n,k in keys.items()},f)
    principals={n:Principal(n,k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)) for n,k in keys.items()}
    def sign(role,kind,b):
        msg={"kind":kind,"signer":role,"body":b}
        return {**msg,"signature":keys[role].sign(canonical({"version":VERSION,**msg}).encode()).hex()}
    ledger=Ledger(state/"ledger.sqlite");anchor=FixtureAnchor(state/"anchor.sqlite")
    with ledger.transaction() as db:anchor.bootstrap(ledger.store_id,ledger.state_digest(db))
    permit=None
    def witness(issuer,permit_id,challenge):
        return sign("witness","checkpoint",{"issuer":issuer,"permit":permit_id,"issuer_epoch":1,"permit_epoch":1,
            "permit_digest":digest(permit),"status":"ACTIVE","observed_at":int(time.time()),"challenge":challenge})
    kernel=Kernel(ledger,principals,witness,anchor=anchor);endpoint=ReferenceEndpoint(kernel)
    def call(role,kind,b,**extra):return endpoint.handle(canonical({"request":sign(role,kind,b),**extra}).encode())
    receiver=HordeReceiver(kernel,state/"receiver.sqlite","receiver",keys["receiver"],provision=True)
    now=int(time.time())
    c=dict(version=VERSION,store=ledger.store_id,owner="owner",tenant="public",project="horde-free-fixture",
        mission="b28-public",node="horde-fixture",worker="worker",issuer="issuer",capability=cfg.CAPABILITY,
        manifest=cfg.MANIFEST,policy=cfg.POLICY,receiver="receiver",receiver_instance=receiver.instance,
        target="candidate.py",action="propose",source=artifact_tree(cfg.AFTER),proposal_input=artifact_tree(cfg.BEFORE),
        oracle_suite=hash_json(cfg.SUITE),oracle_runner=hash_json(runner_manifest()),cost_usd=0,max_attempts=1,expires=now+300)
    gp={"store":ledger.store_id,"tenant":c["tenant"],"project":c["project"],"name":"horde-"+digest(c)[:16],
        "nodes":[{"id":"writer","template_sha256":digest(c),"deps":[]}],"expires":c["expires"]}
    graph=call("owner","mission-graph-plan",gp)["graph"]
    c.update(graph=graph,graph_node="writer")
    cd=call("owner","contract",c);effect=kernel.effect_id(c)
    permit=dict(id="horde-permit",contract=cd,worker="worker",issuer_epoch=1,permit_epoch=1,expires=now+240)
    call("worker","claim",{"contract":cd,"effect":effect},permit=sign("issuer","permit",permit))
    sub=call("broker","submit",{"effect":effect})["submission"]
    try:
        receipt=receiver.run(sign("broker","receiver-send",{"effect":effect,"operation":sub["operation"]}),sub,launch=launch)
        if endpoint.handle(canonical({"request":receipt}).encode())!="OBSERVED":raise Denied("not observed")
        with sqlite3.connect(receiver.filename.as_uri()+"?mode=ro",uri=True) as db:
            row=db.execute("SELECT data,proof FROM proposal_artifacts WHERE operation=?",(sub["operation"],)).fetchone()
            raw=db.execute("SELECT response FROM horde_attempts WHERE operation=? AND state='OBSERVED'",(sub["operation"],)).fetchone()
        if row is None or raw is None or validate_response(raw[0])!=(row[0],json.loads(row[1])):raise Denied("actual response evidence mismatch")
        oracle=ArtifactOracle({artifact_tree(cfg.AFTER)},cfg.SUITE,"oracle",keys["oracle"],receiver_db=receiver.filename,
                              receiver="receiver",receiver_key=principals["receiver"].key)
        decision=oracle.verify(row[0],expected_tree=c["source"],effect=effect,operation=sub["operation"])
        final=endpoint.handle(canonical({"request":decision}).encode())
        summary={"verdict":final,"scope":"public synthetic only","provider":cfg.ROUTE,"model":cfg.MODEL,
                 "total_cost_usd":0,"cases":len(decision["body"]["results"]),"response_sha256":receipt["body"]["proposal"]["response_sha256"]}
    except Exception as exc:
        try:status=call("broker","unknown",{"effect":effect,"operation":sub["operation"]})
        except Exception:status="UNKNOWN"
        summary={"verdict":"HOLD","scope":"public synthetic only","state":status,"reason":str(exc)[:200] if isinstance(exc,Denied) else type(exc).__name__,"retry":False}
    summary.update(graph=graph,effect=effect,operation=sub["operation"],
        graph_status=call("owner","mission-graph-status",{"store":ledger.store_id,"graph":graph}))
    if summary["verdict"]=="PASS" and summary["graph_status"]["state"]!="TERMINAL_PASS":summary["verdict"]="HOLD"
    fd=os.open(state/"summary.json",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:f.write(json.dumps(summary,sort_keys=True)+"\n")
    return summary

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--root",required=True,type=Path);a=p.parse_args()
    summary=run(a.root);print(json.dumps(summary,sort_keys=True))
    return 0 if summary["verdict"]=="PASS" else 1

if __name__=="__main__":raise SystemExit(main())
