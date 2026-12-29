#!/usr/bin/env python3
"""B21 recover an honest committed public-writer receipt; no model or launch.

Only a pre-existing signed receiver artifact can be reconciled. Missing,
partially committed or conflicting evidence stays HOLD. No fresh ACTIVE
checkpoint is requested, no Timon client or workspace is opened.
"""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import stat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Kernel,Principal,Denied,canonical,digest,hex_digest,REPO_PUBLIC_WRITER_CAPABILITY
from core.vnext_anchor import FixtureAnchor
from core.vnext_ledger import Ledger
from core.vnext_git_capture import capture
from core.vnext_repo_review import _plan,_observed,_decision
from core.vnext_timon_writer import MAX_CODE,sha,check_scope,input_bytes,assemble_public_candidate,bounded
from scripts.dr_reset_repo_verify import run_review,bounded_file
from core.vnext_repo_decision import MAX_SUITE

ROLES=('owner','issuer','worker','broker','oracle','witness','receiver')


def private_file(path):
    p=Path(path);st=p.lstat()
    if p.resolve(strict=True)!=p or not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1:
        raise Denied('unsafe original fixture file')
    return p


def private_dir(path,fresh=False):
    p=Path(path);st=p.lstat()
    if p.resolve(strict=True)!=p or not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700 or (fresh and list(p.iterdir())):
        raise Denied('private original/fresh fixture directory required')
    return p


def recover_receipt(kernel,receiver_db,effect,source_git_dir):
    """Read committed bytes and receiver receipt in one read-only snapshot."""
    hex_digest(effect);p=private_file(receiver_db)
    if any(os.path.samefile(p,x) for x in (kernel.ledger.filename,kernel.anchor.filename)):
        raise Denied('receiver storage aliases authority')
    with kernel._transaction() as db:
        row=db.execute('SELECT * FROM effects WHERE id=?',(effect,)).fetchone()
        if row is None or row['submission'] is None or row['state'] not in ('SUBMITTING','UNKNOWN_AFTER_SEND','OBSERVED','TERMINAL'):
            raise Denied('no existing reconcilable writer submission')
        contract=kernel._load(db,row['contract']);sub=json.loads(row['submission'])
        if contract['capability']!=REPO_PUBLIC_WRITER_CAPABILITY or sub['capability']!=REPO_PUBLIC_WRITER_CAPABILITY:
            raise Denied('not an existing public writer')
        rec=_plan(kernel,db,sub['review_id']);plan=rec['plan'];old_state=row['state']
    op=sub['operation']
    with sqlite3.connect(p.as_uri()+'?mode=ro',uri=True) as db:
        db.execute('BEGIN')
        instance=db.execute('SELECT instance FROM metadata').fetchall()
        if instance!=[(sub['receiver_instance'],)]:raise Denied('wrong durable receiver instance')
        row=db.execute('''SELECT a.submission,a.receipt,p.data,p.proof,t.mission,t.state
            FROM applied a JOIN proposal_artifacts p USING(operation) JOIN timon_attempts t USING(operation)
            WHERE a.operation=? AND length(p.data) BETWEEN 1 AND ? AND length(a.submission)<131072 AND length(a.receipt)<131072 AND length(p.proof)<131072''',(op,MAX_CODE)).fetchone()
        if row is None:raise Denied('no committed receiver artifact; never respawn')
        submitted,raw,data,proof,mission,state=row
        receipt=json.loads(raw);actual_proof=json.loads(proof)
    if type(receipt) is not dict or type(receipt.get('body')) is not dict or type(actual_proof) is not dict:raise Denied('invalid durable receiver evidence')
    body=receipt['body']
    if (receipt.get('signer')!=sub['receiver'] or (body.get('effect'),body.get('operation'),body.get('submission'),body.get('store'),body.get('receiver_instance'))!=(effect,op,digest(sub),sub['store'],sub['receiver_instance']) or
        submitted!=canonical(sub) or state!='OBSERVED' or type(data) is not bytes or not 0<len(data)<=MAX_CODE or
        body.get('proposal')!=actual_proof or actual_proof.get('mission')!=mission or actual_proof.get('artifact_sha256')!=sha(data)):
        raise Denied('committed receiver artifact or exact operation inconsistent')
    # Verify the signed source scope using immutable original Git objects
    # before mutating the canonical observation state.
    check_scope(input_bytes(source_git_dir,plan),data,plan['writer'])
    status=kernel.receive_cooperative(receipt) # validates signature, reservation and exact proof; replay idempotent
    return {'plan':plan,'sub':sub,'receipt':receipt,'data':data,'state':status,'previous_state':old_state}


def reconcile(kernel,receiver_db,effect,source_git_dir,evidence_root,sign,*,existing_candidate=None,verify=None):
    """Advance only the original receipt/review/final decision, no provider."""
    evidence_root=private_dir(evidence_root,fresh=True)
    received=recover_receipt(kernel,receiver_db,effect,source_git_dir)
    plan=received['plan'];pid=digest(plan);data=received['data'];receipt=received['receipt']
    with kernel._transaction() as db:
        record=_plan(kernel,db,pid);obs=_observed(kernel,db,record)
        dec=None if obs is None else _decision(kernel,db,record,obs)
    if obs is None:
        if existing_candidate is not None:raise Denied('no recorded candidate to reuse')
        candidate_dir=evidence_root/'candidate.git'
        _,observation=assemble_public_candidate(source_git_dir,candidate_dir,plan,data)
        from core.vnext_repo_review import observe
        obs=observe(kernel,sign('oracle','repo-review-observation',observation))
    else:
        if existing_candidate is None:raise Denied('existing observation requires exact candidate Git store')
        candidate_dir=Path(existing_candidate);observation=obs['observation']
        if capture(candidate_dir,plan,observation['candidate_commit'])!=observation:
            raise Denied('existing observed candidate differs')
    changes=obs['observation']['changes']
    if len(changes)!=1 or changes[0]['path']!=plan['scope'][0]['path'] or changes[0]['after']['sha256']!=sha(data):
        raise Denied('candidate differs from committed receiver artifact')
    if dec is None:
        if verify is None:raise Denied('independent review required')
        from core.vnext_repo_review import decide
        review_root=evidence_root/'oracle-run';review_root.mkdir(mode=0o700)
        decision=verify(plan,obs['observation'],obs['proof'],candidate_dir,review_root)
        dec=decide(kernel,sign('oracle','repo-review-decision',decision))
    result=kernel.finalize_repo_writer(sign('oracle','repo-writer-finalize',{'effect':effect,'receipt':digest(receipt),'review_proof':dec['proof'],'result':dec['verification']}))
    return {'verdict':result,'scope':'existing committed public writer receipt only','effect':effect,
            'operation':received['sub']['operation'],'mission':receipt['body']['proposal']['mission'],
            'candidate':obs['observation']['candidate_commit'],'tree':obs['observation']['candidate_tree'],
            'receipt_sha256':digest(receipt),'artifact_sha256':sha(data),'review_proof':dec['proof'],
            'previous_state':received['previous_state'],'new_model_calls':0,'authority':'NONE','production':'HOLD'}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('root','source-git-dir','evidence-root'):
        p.add_argument('--'+name,required=True,type=Path)
    for name in ('orchestra-git-dir','deps','candidate-git-dir'):p.add_argument('--'+name,type=Path)
    a=p.parse_args(argv);os.umask(0o077)
    try:
        root=private_dir(a.root);state=private_dir(root/'controller');out=private_dir(a.evidence_root,fresh=True)
        if root==out or root in out.parents or out in root.parents:raise Denied('original and recovery roots must not overlap')
        raw=json.loads(bounded(private_file(state/'fixture-keys.json'),32768))
        if set(raw)!=set(ROLES):raise Denied('wrong original role registry')
        keys={n:Ed25519PrivateKey.from_private_bytes(bytes.fromhex(v)) for n,v in raw.items()}
        principals={n:Principal(n,k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)) for n,k in keys.items()}
        def sign(role,kind,b):
            msg={'kind':kind,'signer':role,'body':b}
            return {**msg,'signature':keys[role].sign(canonical({'version':VERSION,**msg}).encode()).hex()}
        def no_active(*_):raise Denied('recovery cannot seek fresh ACTIVE')
        ledger=Ledger(private_file(state/'ledger.sqlite'));anchor=FixtureAnchor(private_file(state/'anchor.sqlite'))
        kernel=Kernel(ledger,principals,no_active,anchor=anchor)
        with kernel._transaction() as db:
            rows=db.execute('SELECT id FROM effects').fetchall()
            if len(rows)!=1:raise Denied('one original public writer effect required')
            effect=rows[0][0]
        suite=private_file(root/'suite.json')
        def verify(plan,obs,proof,candidate,review_root):
            if a.orchestra_git_dir is None or a.deps is None:raise Denied('pinned independent review runner and dependencies required')
            if sha(bounded_file(suite,MAX_SUITE))!=plan['suite']:raise Denied('original suite differs')
            return run_review(plan,obs,proof,candidate,a.orchestra_git_dir,a.deps,suite,review_root)
        result=reconcile(kernel,private_file(state/'receiver.sqlite'),effect,a.source_git_dir,out,sign,existing_candidate=a.candidate_git_dir,verify=verify)
    except (Denied,OSError,ValueError,KeyError,TypeError,sqlite3.Error) as exc:
        result={'verdict':'HOLD','reason':str(exc)[:200] if isinstance(exc,Denied) else type(exc).__name__,'new_model_calls':0,'authority':'NONE','production':'HOLD'}
    print(json.dumps(result,sort_keys=True))
    return 0 if result['verdict']=='PASS' else 2


if __name__=='__main__':raise SystemExit(main())
