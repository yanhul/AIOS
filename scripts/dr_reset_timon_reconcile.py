#!/usr/bin/env python3
"""Observe and verify an existing staged proposal. This script cannot spawn."""
import argparse
import json
import os
from pathlib import Path
import stat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_anchor import FixtureAnchor
from core.vnext_authority import VERSION,Kernel,Principal,Denied,canonical,digest
from core.vnext_ledger import Ledger
from core.vnext_oracle import ArtifactOracle,runner_manifest
from core.vnext_oracle_contract import artifact_tree,hash_json
from core.vnext_timon_stage import TimonCLI,TimonProposalReceiver,AFTER
from scripts.dr_reset_timon_stage import SUITE


def main():
    p=argparse.ArgumentParser()
    for arg in ("root","workspace","timon-repo","timon-state"): p.add_argument("--"+arg,required=True)
    args=p.parse_args()
    os.umask(0o077)
    root=Path(args.root).resolve();state=root/"controller"/"state";workspace=Path(args.workspace).resolve()
    if not (state/"attempt").is_dir():
        raise SystemExit("BLOCKED: no original stage attempt")
    keyfile=state/"fixture-keys.json"
    info=keyfile.lstat()
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o600 or info.st_uid!=os.getuid():
        raise SystemExit("BLOCKED: synthetic keys not private")
    keys={name:Ed25519PrivateKey.from_private_bytes(bytes.fromhex(value))
          for name,value in json.loads(keyfile.read_text()).items()}
    principals={name:Principal(name,key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))
                for name,key in keys.items()}
    ledger=Ledger(state/"ledger.sqlite");anchor=FixtureAnchor(state/"anchor.sqlite")
    def witness_unavailable(*_):
        raise Denied("reconciliation must not seek new ACTIVE")
    kernel=Kernel(ledger,principals,witness_unavailable,anchor=anchor)
    receiver=TimonProposalReceiver(kernel,state/"receiver.sqlite","receiver",keys["receiver"])
    with ledger.transaction() as db:
        rows=db.execute("SELECT id,contract,submission,state FROM effects").fetchall()
        if len(rows)!=1 or rows[0]["state"] not in ("UNKNOWN_AFTER_SEND","OBSERVED","TERMINAL") or rows[0]["submission"] is None:
            raise SystemExit("BLOCKED: not a single existing unresolved/observed proposal")
        row=rows[0];sub=json.loads(row["submission"])
        contract=json.loads(db.execute("SELECT body FROM contracts WHERE digest=?",(row["contract"],)).fetchone()[0])
    if (contract["source"],contract["oracle_suite"],contract["oracle_runner"])!=(
        artifact_tree(AFTER),hash_json(SUITE),hash_json(runner_manifest())):
        raise SystemExit("BLOCKED: original artifact oracle binding differs")
    client=TimonCLI(args.timon_repo,args.timon_state,workspace,root/"controller"/"home")
    try:
        receipt=receiver.reconcile_existing(sub,client)
        kernel.receive_cooperative(receipt)
        data=(workspace/"candidate.py").read_bytes()
        oracle=ArtifactOracle({artifact_tree(AFTER)},SUITE,"oracle",keys["oracle"],
                     receiver_db=receiver.filename,receiver="receiver",receiver_key=principals["receiver"].key)
        decision=oracle.verify(data,expected_tree=contract["source"],effect=row["id"],operation=sub["operation"])
        final=kernel.finalize_artifact(decision)
        proof=receipt["body"]["proposal"]
        summary={"verdict":final,"scope":"existing staged public fixture; read-only Timon recovery",
                 "operation":sub["operation"],"mission":proof["mission"],"candidate_tree":proof["candidate_tree"],
                 "input_tree":proof["input_tree"],"route":proof["route"],"total_cost_usd":proof["total_cost_usd"],
                 "free_only":proof["free_only"],"git_verification":proof["git_verification"],
                 "turn_proof":proof["turn_proof"],"actual_artifact_cases":len(decision["body"]["results"]),
                 "new_model_calls":0,"terminal":final}
    except Exception as exc:
        summary={"verdict":"HOLD","scope":"existing staged public fixture; read-only Timon recovery",
                 "operation":sub["operation"],"new_model_calls":0,
                 "reason":str(exc) if isinstance(exc,Denied) else type(exc).__name__}
    (state/"reconciliation-summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    print(json.dumps(summary))
    return 0 if summary["verdict"]=="PASS" else 1

if __name__=="__main__":
    raise SystemExit(main())
