#!/usr/bin/env python3
"""One bounded real public AIOS doc or code writer proposal, then independent review.

Operator must provision fresh private staging and approved remote-less
workspace, exact public Git objects and the existing strict free-only Timon
service. Never use a private repo or send credentials. No publish or retry.
Reference fixture keys/process only; production remains HOLD.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from core.vnext_anchor import FixtureAnchor
from core.vnext_authority import (VERSION,Kernel,Principal,Denied,canonical,digest,
    REPO_DOC_CAPABILITY,REPO_DOC_MANIFEST,REPO_DOC_POLICY,REPO_DOC_PATH,REPO_DOC_TARGET,REPO_DOC_NODE,
    REPO_CODE_CAPABILITY,REPO_CODE_MANIFEST,REPO_CODE_POLICY,REPO_CODE_PATH,REPO_CODE_TARGET,REPO_CODE_NODE)
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_git_capture import Capture
from core.vnext_ledger import Ledger
from core.vnext_repo_review import oid
from core.vnext_timon_repo import NOTE,RepoDocCLI,RepoDocReceiver,proposed_doc,assemble_candidate
from scripts.dr_reset_repo_verify import manifest,run_review
from core.vnext_timon_code import RepoCodeCLI,RepoCodeReceiver,public_input,acceptance_suite,assemble_code_candidate


def sha(data):return hashlib.sha256(data).hexdigest()


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("root","workspace","timon-repo","timon-state","source-git-dir","orchestra-git-dir","deps"):
        p.add_argument("--"+name,required=True,type=Path)
    p.add_argument("--base-commit",required=True)
    p.add_argument("--code",action="store_true",help="B11 bounded IPC code pilot; independent behavioral suite")
    a=p.parse_args(argv)
    os.umask(0o077);root=a.root.resolve(strict=True)
    if root!=a.root or not root.is_dir() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077 or list(root.iterdir()):
        raise SystemExit("BLOCKED: fresh private run root required")
    state=root/"controller";state.mkdir(mode=0o700)
    # Durable attempt marker; this entire run is never restarted.
    (state/"attempt").mkdir(mode=0o700)
    oid(a.base_commit);reader=Capture(a.source_git_dir);tree,_=reader.commit(a.base_commit)
    keys={name:Ed25519PrivateKey.generate() for name in ("owner","issuer","worker","broker","oracle","witness","receiver")}
    with (state/"fixture-keys.json").open("x") as f:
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
    receiver=(RepoCodeReceiver if a.code else RepoDocReceiver)(kernel,state/"receiver.sqlite","receiver",keys["receiver"],provision=True)
    # Provisional plan for reading the public file only; actual suite and
    # runner digests are computed before the signed plan is registered.
    now=int(time.time())
    capability,manifest_id,policy,path,target,node=(REPO_CODE_CAPABILITY,REPO_CODE_MANIFEST,REPO_CODE_POLICY,REPO_CODE_PATH,REPO_CODE_TARGET,REPO_CODE_NODE) if a.code else (REPO_DOC_CAPABILITY,REPO_DOC_MANIFEST,REPO_DOC_POLICY,REPO_DOC_PATH,REPO_DOC_TARGET,REPO_DOC_NODE)
    scope_name="fixed public AIOS IPC code proposal, no publish" if a.code else "fixed public AIOS doc proposal, no publish"
    plan={"store":ledger.store_id,"tenant":"public","project":"aios-code-pilot" if a.code else "aios-doc-pilot","repo":"yanhul/AIOS",
          "base_commit":a.base_commit,"base_tree":tree,"scope":[{"path":path,"op":"modify"}],
          "max_changed_bytes":131072,"oracle":"oracle","suite":"a"*64,"runner":"b"*64,"expires":now+600}
    if a.code:
        before=public_input(a.source_git_dir,plan);raw=acceptance_suite();source=sha(raw)
    else:
        before,after=proposed_doc(a.source_git_dir,plan)
        prefix="import hashlib;from pathlib import Path;d=Path('/work/"+REPO_DOC_PATH+"').read_bytes();"
        suite={"cases":[
            {"id":"exact-public-doc-output","argv":["/usr/bin/python3","-I","-B","-c",prefix+"print(hashlib.sha256(d).hexdigest())"],
             "expected_stdout":sha(after)+"\n","timeout_s":20},
            {"id":"operator-status-append","argv":["/usr/bin/python3","-I","-B","-c",prefix+"print(d.count("+repr(NOTE)+"))"],
             "expected_stdout":"1\n","timeout_s":20}]}
        raw=json.dumps(suite,sort_keys=True,separators=(",",":")).encode()
        source=sha(after)
    suite_path=root/"suite.json";suite_path.write_bytes(raw)
    runner=manifest(a.orchestra_git_dir,a.deps)
    plan.update(suite=sha(raw),runner=digest(runner))
    registered=call("owner","repo-review-plan",plan);pid=registered["review_id"]
    contract={"version":VERSION,"store":ledger.store_id,"owner":"owner","tenant":plan["tenant"],"project":plan["project"],
              "mission":pid,"node":node,"worker":"worker","issuer":"issuer","capability":capability,
              "manifest":manifest_id,"policy":policy,"receiver":"receiver","receiver_instance":receiver.instance,
              "target":target,"action":"propose","source":source,"proposal_input":sha(before),
              "oracle_suite":plan["suite"],"oracle_runner":plan["runner"],"cost_usd":0,"max_attempts":1,"expires":now+540}
    cd=call("owner","contract",contract);effect=kernel.effect_id(contract)
    permit={"id":"repo-doc-permit","contract":cd,"worker":"worker","issuer_epoch":1,"permit_epoch":1,"expires":now+420}
    call("worker","claim",{"contract":cd,"effect":effect},permit=sign("issuer","permit",permit))
    sub=call("broker","submit",{"effect":effect})["submission"]
    client=(RepoCodeCLI if a.code else RepoDocCLI)(a.timon_repo,a.timon_state,a.workspace,state/"home",git_dir=a.source_git_dir,plan=plan)
    try:
        receipt=receiver.run(sign("broker","receiver-send",{"effect":effect,"operation":sub["operation"]}),sub,client)
        if endpoint.handle(canonical({"request":receipt}).encode())!="OBSERVED":
            raise Denied("unobserved repo writer result")
        # Only durable actual receiver bytes, not the expected data, go into
        # the trusted repo assembly. No model commit or publication.
        with sqlite3.connect(receiver.filename.as_uri()+"?mode=ro",uri=True) as db:
            row=db.execute("SELECT data,proof FROM proposal_artifacts WHERE operation=?",(sub["operation"],)).fetchone()
        if row is None or json.loads(row[1])!=receipt["body"]["proposal"]:
            raise Denied("missing actual received artifact evidence")
        data=row[0]
        candidate_dir=root/"candidate.git"
        candidate,obs=(assemble_code_candidate if a.code else assemble_candidate)(a.source_git_dir,candidate_dir,plan,data)
        observation=call("oracle","repo-review-observation",obs)
        oracle_root=root/"oracle-run";oracle_root.mkdir(mode=0o700)
        decision=run_review(plan,obs,observation["proof"],candidate_dir,a.orchestra_git_dir,a.deps,suite_path,oracle_root)
        review=call("oracle","repo-review-decision",decision)
        result=call("oracle","repo-writer-finalize",{"effect":effect,"receipt":digest(receipt),
                    "review_proof":review["proof"],"result":review["verification"]})
        proof=receipt["body"]["proposal"]
        summary={"verdict":result,"scope":scope_name,"base":plan["base_commit"],
                 "candidate":candidate,"tree":obs["candidate_tree"],"review":pid,"effect":effect,
                 "operation":sub["operation"],"mission":proof["mission"],"changed_path":path,
                 "artifact_sha256":proof["artifact_sha256"],"free_only":proof["free_only"],
                 "total_cost_usd":proof["total_cost_usd"],"cases":len(decision["cases"]),
                 "review_proof":review["proof"],"oracle_evidence":decision["evidence_id"],
                 "source_read_only":decision["source_read_only"],"source_unchanged":decision["source_unchanged"]}
    except Exception as exc:
        try:status=call("broker","unknown",{"effect":effect,"operation":sub["operation"]})
        except Exception:status="UNKNOWN"
        summary={"verdict":"HOLD","scope":scope_name,"effect":effect,
                 "operation":sub["operation"],"state":status,"reason":str(exc)[:240] if isinstance(exc,Denied) else type(exc).__name__,
                 "retry":False}
        # Preserve a correlated existing mission, if one is known. No spawn
        # or provider call to recover an identity.
        try:
            with sqlite3.connect(receiver.filename.as_uri()+"?mode=ro",uri=True) as db:
                attempt=db.execute("SELECT mission,state FROM timon_attempts WHERE operation=?",(sub["operation"],)).fetchone()
            if attempt is not None:summary.update(mission=attempt[0],receiver_state=attempt[1])
        except sqlite3.Error:pass
    (state/"summary.json").write_text(json.dumps(summary,sort_keys=True)+"\n")
    print(json.dumps(summary,sort_keys=True))
    return 0 if summary["verdict"]=="PASS" else 1


if __name__=="__main__":raise SystemExit(main())
