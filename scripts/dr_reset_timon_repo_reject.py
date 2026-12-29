#!/usr/bin/env python3
"""Reconcile ONLY an existing stopped B9 or B11 rejected output, never a model call.

Operator explicitly supplies the existing local reference controller,
known effect/operation/mission, trusted original public repo and workspace.
Original summary and UNKNOWN event stay intact. New signed negative proof
and FAIL decision are appended; no candidate assembly or publication.
"""
import argparse
import json
import os
from pathlib import Path
import stat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Kernel,Principal,Denied,canonical,digest,hex_digest,REPO_DOC_CAPABILITY,REPO_CODE_CAPABILITY
from core.vnext_anchor import FixtureAnchor
from core.vnext_ledger import Ledger
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_timon_repo import (RepoDocCLI,RepoDocReceiver,read_stopped_rejection,
                                  reconcile_rejected,independently_observe_rejection)
from core.vnext_timon_stage import MISSION
from core.vnext_timon_code import (RepoCodeCLI,RepoCodeReceiver,read_stopped_code_rejection,reconcile_code_rejected,independently_observe_code_rejection)
from core import vnext_repo_review


def regular_private(path,limit):
    if not path.is_absolute() or path.resolve(strict=True)!=path:
        raise Denied("unsafe private reference state path")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        if st.st_uid!=os.getuid() or not stat.S_ISREG(st.st_mode) or st.st_mode&0o077 or st.st_size>limit:
            raise Denied("unsafe private reference state")
        with os.fdopen(fd,"rb",closefd=False) as f:raw=f.read(limit+1)
        if len(raw)!=st.st_size:raise Denied("private reference state changed")
        return raw
    finally:os.close(fd)


def reconcile(a):
    root=a.controller
    if not root.is_absolute() or root.resolve(strict=True)!=root or not root.is_dir() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077:
        raise Denied("private existing controller required")
    if not (root/"attempt").is_dir():raise Denied("missing original attempt marker")
    hex_digest(a.effect);hex_digest(a.operation)
    if not MISSION.fullmatch(a.mission):raise Denied("invalid stopped mission")
    summary=json.loads(regular_private(root/"summary.json",65536))
    if (summary.get("effect"),summary.get("operation"),summary.get("mission"),summary.get("state"),summary.get("verdict"),summary.get("retry"))!=(
            a.effect,a.operation,a.mission,"UNKNOWN_AFTER_SEND","HOLD",False):
        raise Denied("original hold record mismatch")
    roles=("owner","issuer","worker","broker","oracle","witness","receiver")
    raw=json.loads(regular_private(root/"fixture-keys.json",65536))
    if set(raw)!=set(roles):raise Denied("wrong reference role registry")
    keys={n:Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw[n])) for n in roles}
    principals={n:Principal(n,k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)) for n,k in keys.items()}
    def sign(role,kind,b):
        msg={"kind":kind,"signer":role,"body":b}
        return {**msg,"signature":keys[role].sign(canonical({"version":VERSION,**msg}).encode()).hex()}
    # Never create missing state during reconciliation; never issue ACTIVE.
    for name in ("ledger.sqlite","anchor.sqlite","receiver.sqlite"):
        p=root/name;st=p.lstat()
        if p.resolve(strict=True)!=p or not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077:
            raise Denied("missing or untrusted reference DB")
    def witness(*_):raise Denied("negative only; no live authority")
    ledger=Ledger(root/"ledger.sqlite")
    anchor=FixtureAnchor(root/"anchor.sqlite")
    kernel=Kernel(ledger,principals,witness,anchor=anchor)
    with kernel._transaction() as db:
        row=db.execute("SELECT * FROM effects WHERE id=?",(a.effect,)).fetchone()
        if row is None or row["state"] not in ("UNKNOWN_AFTER_SEND","TERMINAL") or row["submission"] is None:
            raise Denied("no existing rejected operation")
        c=kernel._load(db,row["contract"]);sub=json.loads(row["submission"])
        if c["capability"] not in (REPO_DOC_CAPABILITY,REPO_CODE_CAPABILITY) or sub["operation"]!=a.operation or sub["effect"]!=a.effect:
            raise Denied("existing operation identity mismatch")
        rec=vnext_repo_review._plan(kernel,db,c["mission"]);plan=rec["plan"]
        if c["receiver"]!="receiver" or plan["oracle"]!="oracle" or vnext_repo_review._observed(kernel,db,rec) is not None:
            raise Denied("wrong pilot or existing candidate observation")
        proof=db.execute("SELECT envelope FROM proofs WHERE subject=? AND kind='contract'",(row["contract"],)).fetchone()
        if proof is None:raise Denied("missing original signed contract")
        _,body,_=kernel._signed(json.loads(proof["envelope"]),"owner","contract")
        if body!=c or digest(c)!=row["contract"]:raise Denied("original signed contract mismatch")
    code=c["capability"]==REPO_CODE_CAPABILITY
    receiver=(RepoCodeReceiver if code else RepoDocReceiver)(kernel,root/"receiver.sqlite","receiver",keys["receiver"])
    client=(RepoCodeCLI if code else RepoDocCLI)(a.timon_repo,a.timon_state,a.workspace,root/"home",git_dir=a.source_git_dir,plan=plan)
    # First independently establish stable known stopped output; if the
    # actual evidence is unavailable or changed, append nothing.
    read=read_stopped_code_rejection if code else read_stopped_rejection
    observed=read(client,a.mission,a.operation);proof=observed[-1]
    if read(client,a.mission,a.operation)!=observed:
        raise Denied("rejected mission readback changed")
    source_key="suite_sha256" if code else "expected_sha256"
    reason="EXTRA_WORKSPACE_ARTIFACT" if code else "EXACT_OUTPUT_MISMATCH"
    if proof[source_key]!=sub["source"] or proof["input_sha256"]!=sub["proposal_input"] or proof["review_id"]!=sub["review_id"]:
        raise Denied("original contract/artifact identity mismatch")
    if a.dry_run:
        return {"status":"REJECTED_ARTIFACT_REPRODUCED_NO_LEDGER_WRITE","mission":a.mission,
                "actual_sha256":proof["actual_sha256"],source_key:proof[source_key],
                **({"cache_sha256":proof["cache_sha256"]} if code else {}),
                "total_cost_usd":proof["total_cost_usd"],"authority":"NONE","new_model_calls":0}
    receipt=(reconcile_code_rejected if code else reconcile_rejected)(receiver,sub,client)
    observed=(independently_observe_code_rejection if code else independently_observe_rejection)(kernel,receiver.filename,sub,receipt,client)
    endpoint=ReferenceEndpoint(kernel)
    result=endpoint.handle(canonical({"request":sign("oracle","repo-writer-rejection",observed)}).encode())
    status=endpoint.handle(canonical({"request":sign("owner","effect-status",{"store":ledger.store_id,"effect":a.effect,"contract":digest(c)})}).encode())
    if result!="FAIL" or status["state"]!="TERMINAL" or status["result"]!="FAIL" or status["rejection"]!=reason:
        raise Denied("unexpected negative finalization")
    record={"status":"TERMINAL_FAIL_RECONCILED","effect":a.effect,"operation":a.operation,"mission":a.mission,
            "receipt":status["receipt"],"decision":status["decision"],"actual_sha256":status["actual_sha256"],
            source_key:status[source_key],**({"cache_sha256":status["cache_sha256"]} if code else {}),"total_cost_usd":proof["total_cost_usd"],
            "authority":"NONE","new_model_calls":0}
    # Never replace original summary or existing reconciliation file.
    path=root/"rejection-reconciliation.json"
    if path.exists():
        if json.loads(regular_private(path,65536))!=record:raise Denied("conflicting saved negative decision")
    else:
        with path.open("x") as f:
            json.dump(record,f,sort_keys=True);f.flush();os.fsync(f.fileno())
    return record


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("controller","workspace","timon-repo","timon-state","source-git-dir"):
        p.add_argument("--"+name,required=True,type=Path)
    for name in ("effect","operation","mission"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--dry-run",action="store_true")
    a=p.parse_args(argv);os.umask(0o077)
    try:
        print(json.dumps(reconcile(a),sort_keys=True));return 0
    except (OSError,ValueError,TypeError,KeyError) as exc:
        print(json.dumps({"status":"HOLD","authority":"NONE","new_model_calls":0,
                          "reason":str(exc)[:240] if isinstance(exc,Denied) else type(exc).__name__}))
        return 2


if __name__=="__main__":raise SystemExit(main())
