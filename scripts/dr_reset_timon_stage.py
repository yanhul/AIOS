#!/usr/bin/env python3
"""One operator-authorized synthetic Timon proposal / AIOS headless mission.

Run only on the pinned strict-free service host. The root must be newly
prepared and private; an attempt marker prevents rerunning the same stage.
No real project or source credentials go to the agent.
"""
import argparse
import json
import os
from pathlib import Path
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from core.vnext_anchor import FixtureAnchor
from core.vnext_authority import TIMON_CAPABILITY,TIMON_MANIFEST,POLICY,VERSION,Kernel,Principal,Denied,canonical,digest
from core.vnext_ledger import Ledger
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_oracle import ArtifactOracle,runner_manifest
from core.vnext_oracle_contract import artifact_tree,hash_bytes,hash_json
from core.vnext_timon_stage import TimonCLI,TimonProposalReceiver,BEFORE,AFTER

SUITE={"version":"fixture-v1","cases":[
    {"id":"positive","input":"2 3","expected":hash_bytes(b"5\n")},
    {"id":"negative","input":"-2 9","expected":hash_bytes(b"7\n")}]}


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--root",required=True)
    parser.add_argument("--workspace",required=True)
    parser.add_argument("--timon-repo",required=True)
    parser.add_argument("--timon-state",required=True)
    args=parser.parse_args()
    root=Path(args.root).resolve()
    os.umask(0o077)
    if not root.is_dir() or root.stat().st_mode&0o077:
        raise SystemExit("BLOCKED: staging root must be private")
    state=root/"controller"/"state"
    state.mkdir(mode=0o700)
    # The marker is intentionally never removed, even on network/model refusal.
    (state/"attempt").mkdir(mode=0o700)
    workspace=Path(args.workspace).resolve(strict=True)
    client=TimonCLI(args.timon_repo,args.timon_state,workspace,root/"controller"/"home")
    keys={name:Ed25519PrivateKey.generate() for name in
          ("owner","issuer","worker","broker","oracle","witness","receiver")}
    # Private synthetic fixture keys remain in controller state, not workspace.
    keyfile=state/"fixture-keys.json"
    fd=os.open(keyfile,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as f:json.dump({name:k.private_bytes(
        Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex() for name,k in keys.items()},f)
    principals={name:Principal(name,k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))
                for name,k in keys.items()}
    def sign(role,kind,body):
        payload={"version":VERSION,"signer":role,"kind":kind,"body":body}
        return {"signer":role,"kind":kind,"body":body,
                "signature":keys[role].sign(canonical(payload).encode()).hex()}
    ledger=Ledger(state/"ledger.sqlite")
    anchor=FixtureAnchor(state/"anchor.sqlite")
    with ledger.transaction() as db:
        anchor.bootstrap(ledger.store_id,ledger.state_digest(db))
    permit=None
    def witness(issuer,permit_id,challenge):
        return sign("witness","checkpoint",dict(issuer=issuer,permit=permit_id,issuer_epoch=1,
                     permit_epoch=1,permit_digest=digest(permit),status="ACTIVE",
                     observed_at=int(time.time()),challenge=challenge))
    kernel=Kernel(ledger,principals,witness,anchor=anchor)
    endpoint=ReferenceEndpoint(kernel)
    receiver=TimonProposalReceiver(kernel,state/"receiver.sqlite","receiver",keys["receiver"],provision=True)
    runner=runner_manifest()
    now=int(time.time())
    contract=dict(version=VERSION,store=ledger.store_id,owner="owner",tenant="demo",project="timon-public-fixture",
        mission="stage",node="one",worker="worker",issuer="issuer",capability=TIMON_CAPABILITY,
        manifest=TIMON_MANIFEST,policy=POLICY,receiver="receiver",receiver_instance=receiver.instance,
        target="candidate.py",action="propose",source=artifact_tree(AFTER),proposal_input=artifact_tree(BEFORE),
        oracle_suite=hash_json(SUITE),oracle_runner=hash_json(runner),cost_usd=0,max_attempts=1,expires=now+600)
    def call(role,kind,body,**extra):
        return endpoint.handle(canonical({"request":sign(role,kind,body),**extra}).encode())
    cd=call("owner","contract",contract)
    effect=kernel.effect_id(contract)
    permit=dict(id="stage-permit",contract=cd,worker="worker",issuer_epoch=1,permit_epoch=1,expires=now+420)
    call("worker","claim",{"contract":cd,"effect":effect},permit=sign("issuer","permit",permit))
    sub=call("broker","submit",{"effect":effect})["submission"]
    try:
        receipt=receiver.run(sign("broker","receiver-send",{"effect":effect,"operation":sub["operation"]}),sub,client)
        observed=endpoint.handle(canonical({"request":receipt}).encode())
        if observed!="OBSERVED":
            raise Denied("unobserved proposal")
        data=(workspace/"candidate.py").read_bytes()
        oracle=ArtifactOracle({artifact_tree(AFTER)},SUITE,"oracle",keys["oracle"],
              receiver_db=receiver.filename,receiver="receiver",receiver_key=principals["receiver"].key)
        verdict=oracle.verify(data,expected_tree=contract["source"],effect=effect,operation=sub["operation"])
        final=endpoint.handle(canonical({"request":verdict}).encode())
        if final!="PASS":
            raise Denied("independent oracle rejected actual output")
        proof=receipt["body"]["proposal"]
        summary={"verdict":"PASS","scope":"staged public synthetic proposal only","effect":effect,
                 "operation":sub["operation"],"mission":proof["mission"],
                 "input_tree":proof["input_tree"],"candidate_tree":proof["candidate_tree"],
                 "route":proof["route"],"route_digest":proof["route_digest"],"result_digest":proof["result_digest"],
                 "total_cost_usd":proof["total_cost_usd"],"free_only":proof["free_only"],
                 "actual_artifact_cases":len(verdict["body"]["results"]),"terminal":final}
    except Exception as exc:
        try: status=call("broker","unknown",{"effect":effect,"operation":sub["operation"]})
        except Exception: status="UNKNOWN"
        # No transcript or credentials, never retry an unknown spawn.
        summary={"verdict":"HOLD","scope":"staged public synthetic proposal only","operation":sub["operation"],
                 "state":status,"reason":str(exc) if isinstance(exc,Denied) else type(exc).__name__}
    (state/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary))
    return 0 if summary["verdict"]=="PASS" else 1

if __name__=="__main__":
    raise SystemExit(main())
