#!/usr/bin/env python3
"""B13 signed public Python one-file writer; operator-provisioned reference.

Fresh run root and remote-less workspace, explicit public source path,
owner-pinned prompt/suite, strict free route, independent readonly review.
No generic effects or publication; no retry on unknown or failed result.
"""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import time
import urllib.request
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption
from core.vnext_anchor import FixtureAnchor
from core.vnext_authority import (VERSION,Kernel,Principal,Denied,canonical,digest,REPO_PUBLIC_WRITER_CAPABILITY,
    REPO_PUBLIC_WRITER_MANIFEST,REPO_PUBLIC_WRITER_POLICY,REPO_PUBLIC_WRITER_NODE)
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_git_capture import Capture
from core.vnext_ledger import Ledger
from core.vnext_repo_review import validate_plan,oid
from core.vnext_repo_decision import suite_cases,MAX_SUITE
from core.vnext_timon_writer import (PublicWriterCLI,PublicWriterReceiver,input_bytes,assemble_public_candidate,sha,MAX_PROMPT,MAX_CODE,public_writer_graph)
from scripts.dr_reset_repo_verify import manifest,run_review,bounded_file


def confirmed_public(plan,before):
    """Check source bytes through anonymous public HTTPS before sending a file."""
    name=plan['scope'][0]['path'];url='https://raw.githubusercontent.com/yanhul/AIOS/'+plan['base_commit']+'/'+name
    try:
        req=urllib.request.Request(url,headers={'Accept':'text/plain','User-Agent':'AIOS-public-source-check'})
        with urllib.request.urlopen(req,timeout=20) as response:
            if response.status!=200 or response.geturl()!=url or response.read(MAX_CODE+1)!=before:
                raise Denied('public input differs from Git objects')
    except (OSError,ValueError) as exc:raise Denied('anonymous exact public source unverified') from exc


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('root','workspace','timon-repo','timon-state','source-git-dir','orchestra-git-dir','deps','prompt','suite'):
        p.add_argument('--'+name,required=True,type=Path)
    p.add_argument('--base-commit',required=True);p.add_argument('--path',required=True)
    p.add_argument('--function',action='append',required=True);p.add_argument('--allow-import',action='append',default=[])
    p.add_argument('--cache-policy',choices=('none','reproducible-pyc-v1'),required=True)
    p.add_argument('--graph-bound',action='store_true',help='B27: bind same writer contract to signed one-node graph; no additional attempt')
    a=p.parse_args(argv);os.umask(0o077);root=a.root.resolve(strict=True)
    if root!=a.root or not root.is_dir() or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077 or list(root.iterdir()):
        raise SystemExit('BLOCKED: fresh private root required')
    state=root/'controller';state.mkdir(mode=0o700);(state/'attempt').mkdir(mode=0o700)
    oid(a.base_commit);reader=Capture(a.source_git_dir);tree,_=reader.commit(a.base_commit)
    keys={n:Ed25519PrivateKey.generate() for n in ('owner','issuer','worker','broker','oracle','witness','receiver')}
    with (state/'fixture-keys.json').open('x') as f:json.dump({n:k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex() for n,k in keys.items()},f)
    principals={n:Principal(n,k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)) for n,k in keys.items()}
    def sign(role,kind,b):
        msg={'kind':kind,'signer':role,'body':b};return {**msg,'signature':keys[role].sign(canonical({'version':VERSION,**msg}).encode()).hex()}
    ledger=Ledger(state/'ledger.sqlite');anchor=FixtureAnchor(state/'anchor.sqlite')
    with ledger.transaction() as db:anchor.bootstrap(ledger.store_id,ledger.state_digest(db))
    permit=None
    def witness(issuer,permit_id,challenge):
        return sign('witness','checkpoint',{'issuer':issuer,'permit':permit_id,'issuer_epoch':1,'permit_epoch':1,'permit_digest':digest(permit),'status':'ACTIVE','observed_at':int(time.time()),'challenge':challenge})
    kernel=Kernel(ledger,principals,witness,anchor=anchor);endpoint=ReferenceEndpoint(kernel)
    def call(role,kind,b,**extra):return endpoint.handle(canonical({'request':sign(role,kind,b),**extra}).encode())
    receiver=PublicWriterReceiver(kernel,state/'receiver.sqlite','receiver',keys['receiver'],provision=True)
    raw=bounded_file(a.suite,MAX_SUITE);suite_cases(raw);prompt=bounded_file(a.prompt,MAX_PROMPT)
    entry=reader.inventory(tree).get(a.path)
    if entry is None or entry['mode']!='100644' or not 0<entry['bytes']<=MAX_CODE:raise Denied('invalid public writer input')
    runner=manifest(a.orchestra_git_dir,a.deps);now=int(time.time())
    plan={'store':ledger.store_id,'tenant':'public','project':'aios-public-writer','repo':'yanhul/AIOS','base_commit':a.base_commit,'base_tree':tree,
          'scope':[{'path':a.path,'op':'modify'}],'max_changed_bytes':131072,'oracle':'oracle','suite':sha(raw),'runner':digest(runner),'expires':now+600,
          'writer':{'input_sha256':entry['sha256'],'prompt_sha256':sha(prompt),'functions':sorted(a.function),'imports':sorted(a.allow_import),'cache_policy':a.cache_policy}}
    validate_plan(plan);before=input_bytes(a.source_git_dir,plan);confirmed_public(plan,before)
    suite_path=root/'suite.json';suite_path.write_bytes(raw);(state/'prompt.txt').write_bytes(prompt)
    pid=call('owner','repo-review-plan',plan)['review_id']
    contract={'version':VERSION,'store':ledger.store_id,'owner':'owner','tenant':plan['tenant'],'project':plan['project'],'mission':pid,
              'node':REPO_PUBLIC_WRITER_NODE,'worker':'worker','issuer':'issuer','capability':REPO_PUBLIC_WRITER_CAPABILITY,
              'manifest':REPO_PUBLIC_WRITER_MANIFEST,'policy':REPO_PUBLIC_WRITER_POLICY,'receiver':'receiver','receiver_instance':receiver.instance,
              'target':'candidate.py','action':'propose','source':plan['suite'],'proposal_input':sha(before),'oracle_suite':plan['suite'],'oracle_runner':plan['runner'],'cost_usd':0,'max_attempts':1,'expires':now+540}
    graph=None
    if a.graph_bound:
        graph_plan,contract=public_writer_graph(contract)
        graph=call('owner','mission-graph-plan',graph_plan)['graph']
        if graph!=contract['graph']:raise Denied('graph registration rebound')
    cd=call('owner','contract',contract);effect=kernel.effect_id(contract)
    permit={'id':'public-writer-permit','contract':cd,'worker':'worker','issuer_epoch':1,'permit_epoch':1,'expires':now+420}
    call('worker','claim',{'contract':cd,'effect':effect},permit=sign('issuer','permit',permit))
    sub=call('broker','submit',{'effect':effect})['submission']
    client=PublicWriterCLI(a.timon_repo,a.timon_state,a.workspace,state/'home',git_dir=a.source_git_dir,plan=plan,prompt=prompt)
    try:
        receipt=receiver.run(sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']}),sub,client)
        if endpoint.handle(canonical({'request':receipt}).encode())!='OBSERVED':raise Denied('unobserved writer result')
        with sqlite3.connect(receiver.filename.as_uri()+'?mode=ro',uri=True) as db:
            row=db.execute('SELECT data,proof FROM proposal_artifacts WHERE operation=?',(sub['operation'],)).fetchone()
        if row is None or json.loads(row[1])!=receipt['body']['proposal']:raise Denied('missing actual received evidence')
        data=row[0];candidate_dir=root/'candidate.git';candidate,obs=assemble_public_candidate(a.source_git_dir,candidate_dir,plan,data)
        observation=call('oracle','repo-review-observation',obs);oracle_root=root/'oracle-run';oracle_root.mkdir(mode=0o700)
        decision=run_review(plan,obs,observation['proof'],candidate_dir,a.orchestra_git_dir,a.deps,suite_path,oracle_root)
        review=call('oracle','repo-review-decision',decision)
        result=call('oracle','repo-writer-finalize',{'effect':effect,'receipt':digest(receipt),'review_proof':review['proof'],'result':review['verification']})
        proof=receipt['body']['proposal']
        summary={'verdict':result,'scope':'signed public one-file source projection, no publish','base':plan['base_commit'],'candidate':candidate,'tree':obs['candidate_tree'],'review':pid,'effect':effect,'operation':sub['operation'],'mission':proof['mission'],'changed_path':a.path,'artifact_sha256':proof['artifact_sha256'],'byproducts':proof['byproducts'],'prompt_sha256':proof['prompt_sha256'],'writer_digest':proof['writer_digest'],'free_only':proof['free_only'],'total_cost_usd':proof['total_cost_usd'],'cases':len(decision['cases']),'review_proof':review['proof'],'oracle_evidence':decision['evidence_id'],'source_read_only':decision['source_read_only'],'source_unchanged':decision['source_unchanged'],'authority':review['authority']}
    except Exception as exc:
        try:status=call('broker','unknown',{'effect':effect,'operation':sub['operation']})
        except Exception:status='UNKNOWN'
        summary={'verdict':'HOLD','scope':'signed public one-file source projection','effect':effect,'operation':sub['operation'],'state':status,'reason':str(exc)[:240] if isinstance(exc,Denied) else type(exc).__name__,'retry':False}
        try:
            with sqlite3.connect(receiver.filename.as_uri()+'?mode=ro',uri=True) as db:
                attempt=db.execute('SELECT mission,state FROM timon_attempts WHERE operation=?',(sub['operation'],)).fetchone()
            if attempt is not None:summary.update(mission=attempt[0],receiver_state=attempt[1])
        except sqlite3.Error:pass
    if graph is not None:
        # Graph status is a canonical signed query to the same anchor; it
        # never causes a second send or changes the review result.
        try:summary['graph_status']=call('owner','mission-graph-status',{'store':ledger.store_id,'graph':graph})
        except (Denied,OSError):summary['graph_status']={'graph':graph,'state':'UNKNOWN','authority':'NONE','provider_cancel':'NOT_CONFIRMED'}
        summary['graph']=graph
        if summary['verdict']=='PASS' and summary['graph_status']['state']!='TERMINAL_PASS':summary['verdict']='HOLD'
    (state/'summary.json').write_text(json.dumps(summary,sort_keys=True)+'\n');print(json.dumps(summary,sort_keys=True))
    return 0 if summary['verdict']=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())
