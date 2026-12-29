#!/usr/bin/env python3
"""Model-free B14 graph demo: actual local/cooperative effects; no provider.

Different signed roles in a reference process, independent read-only oracle
queries, persisted anchored DAG and fresh kernel handle between turns.
Never configured against an existing controller, no production authority.
"""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import (VERSION,Kernel,Principal,Denied,canonical,digest,CAPABILITY,MANIFEST,POLICY,COOPERATIVE_CAPABILITY,COOPERATIVE_MANIFEST)
from core.vnext_ledger import Ledger
from core.vnext_anchor import FixtureAnchor
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_receiver import FixtureReceiver
from core.vnext_mission import template
from core.vnext_graph_scheduler import next_turn


def demo(root):
    root=Path(root)
    if not root.is_absolute() or root.resolve(strict=True)!=root or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077 or list(root.iterdir()):raise Denied('fresh private demo root required')
    keys={n:Ed25519PrivateKey.generate() for n in ('owner','issuer','worker','broker','oracle','witness','receiver')}
    principals={n:Principal(n,k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)) for n,k in keys.items()}
    def sign(role,kind,b):
        msg={'kind':kind,'signer':role,'body':b};return {**msg,'signature':keys[role].sign(canonical({'version':VERSION,**msg}).encode()).hex()}
    ledger=Ledger(root/'ledger.sqlite');anchor=FixtureAnchor(root/'anchor.sqlite')
    with ledger.transaction() as db:anchor.bootstrap(ledger.store_id,ledger.state_digest(db))
    permits={}
    def witness(issuer,permit,challenge):
        return sign('witness','checkpoint',{'issuer':issuer,'permit':permit,'issuer_epoch':1,'permit_epoch':1,'permit_digest':digest(permits[permit]),'status':'ACTIVE','observed_at':int(time.time()),'challenge':challenge})
    def reopen():return Kernel(Ledger(root/'ledger.sqlite'),principals,witness,anchor=FixtureAnchor(root/'anchor.sqlite'))
    kernel=reopen();receiver=FixtureReceiver(kernel,root/'receiver.sqlite','receiver',keys['receiver'],provision=True)
    def call(role,kind,b,**extra):return ReferenceEndpoint(kernel).handle(canonical({'request':sign(role,kind,b),**extra}).encode())
    now=int(time.time());deps={'a':[],'b':['a'],'c':['a'],'d':['b','c']};templates={}
    for n in deps:
        cooperative=n=='c'
        templates[n]={'version':VERSION,'store':ledger.store_id,'owner':'owner','tenant':'fixture','project':'reference-graph','mission':'dag-fixture','node':'node-'+n,'worker':'worker','issuer':'issuer',
                      'capability':COOPERATIVE_CAPABILITY if cooperative else CAPABILITY,'manifest':COOPERATIVE_MANIFEST if cooperative else MANIFEST,'policy':POLICY,
                      'receiver':'receiver' if cooperative else 'local','receiver_instance':receiver.instance if cooperative else None,'target':'counter','action':'increment','source':digest({'node':n}),
                      'proposal_input':None,'oracle_suite':None,'oracle_runner':None,'cost_usd':0,'max_attempts':1,'expires':now+500}
    plan={'store':ledger.store_id,'tenant':'fixture','project':'reference-graph','name':'dag-demo','nodes':[{'id':n,'template_sha256':template(templates[n]),'deps':deps[n]} for n in sorted(deps)],'expires':now+600}
    graph=call('owner','mission-graph-plan',plan)['graph'];contracts={n:{**c,'graph':graph,'graph_node':n} for n,c in templates.items()}
    for n,c in contracts.items():
        cd=call('owner','contract',c);permits['p-'+n]={'id':'p-'+n,'contract':cd,'worker':'worker','issuer_epoch':1,'permit_epoch':1,'expires':now+400}
    def status():return call('owner','mission-graph-status',{'store':ledger.store_id,'graph':graph})
    def claim(n):
        c=contracts[n];return call('worker','claim',{'contract':digest(c),'effect':kernel.effect_id(c)},permit=sign('issuer','permit',permits['p-'+n]))
    try:claim('d')
    except Denied as e:
        if 'dependency' not in str(e):raise
    else:raise Denied('dependent node admitted early')
    history=[]
    for _ in range(4):
        s=status();turn=next_turn(s)
        if turn['action']!='REQUEST_CLAIM' or turn['authority']!='NONE':raise Denied('missing ready turn')
        n=turn['node'];c=contracts[n];effect=kernel.effect_id(c)
        if turn['contract']!=digest(c) or turn['effect']!=effect or claim(n)!='CLAIMED':raise Denied('wrong graph claim')
        # Restart on claimed state, no duplicate claim or dispatch.
        kernel=reopen();receiver=FixtureReceiver(kernel,root/'receiver.sqlite','receiver',keys['receiver'])
        resumed=next_turn(status())
        if resumed['action']!='REQUEST_DISPATCH' or resumed['effect']!=effect:raise Denied('claimed graph node cannot resume safely')
        if c['capability']==CAPABILITY:
            if call('broker','send',{'effect':effect})!='OBSERVED':raise Denied('local graph effect not observed')
            with sqlite3.connect((root/'ledger.sqlite').as_uri()+'?mode=ro',uri=True) as db:
                row=db.execute('select receipt,state from effects where id=?',(effect,)).fetchone();actual=db.execute('select request from fixture_sends where effect=?',(effect,)).fetchone()
            receipt=json.loads(row[0]);req=json.loads(actual[0])
            if row[1]!='OBSERVED' or receipt!={'request':req,'observed':'fixture.counter.inserted'}:raise Denied('independent local graph observation')
            evidence=digest(req)
        else:
            sub=call('broker','submit',{'effect':effect})['submission']
            receipt=receiver.send(sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']}))
            # Simulate lost local receipt, prove scheduler won't advance, then reconcile same receiver operation.
            if call('broker','unknown',{'effect':effect,'operation':sub['operation']})!='UNKNOWN_AFTER_SEND' or next_turn(status())['action']!='REQUEST_RECONCILE' or next_turn(status())['operation']!=sub['operation']:raise Denied('unknown graph node not held for reconcile')
            kernel=reopen();receiver=FixtureReceiver(kernel,root/'receiver.sqlite','receiver',keys['receiver'])
            stored=receiver.lookup(sub['operation'])
            if stored!=receipt or ReferenceEndpoint(kernel).handle(canonical({'request':stored}).encode())!='OBSERVED':raise Denied('cooperative graph receipt mismatch')
            evidence=receipt['body']['evidence']
        review_turn=next_turn(status())
        if review_turn['action']!='REQUEST_ORACLE' or review_turn['effect']!=effect:raise Denied('missing observed graph oracle turn')
        if call('oracle','decision',{'effect':effect,'receipt':digest(receipt),'evidence':evidence,'result':'PASS'})!='PASS':raise Denied('independent graph decision mismatch')
        history.append({'node':n,'effect':effect,'result':'PASS'});kernel=reopen()
    final=status()
    if final['state']!='TERMINAL_PASS' or next_turn(final)['action']!='WAIT_OR_TERMINAL':raise Denied('graph did not finish')
    with sqlite3.connect((root/'ledger.sqlite').as_uri()+'?mode=ro',uri=True) as db:
        local=db.execute('select count(*) from fixture_sends').fetchone()[0];term=db.execute("select count(*) from effects where state='TERMINAL'").fetchone()[0];unknown=db.execute("select count(*) from events where kind='UNKNOWN_AFTER_SEND'").fetchone()[0]
    with sqlite3.connect((root/'receiver.sqlite').as_uri()+'?mode=ro',uri=True) as db:remote=db.execute('select count(*) from applied').fetchone()[0]
    if (local,remote,term,unknown)!=(3,1,4,1):raise Denied('wrong exact graph effects')
    out={'verdict':'PASS_REFERENCE_GRAPH','graph':graph,'nodes':history,'local_effects':local,'cooperative_effects':remote,'terminal':term,'unknown_reconciled':unknown,'no_early_join':True,'new_model_calls':0,'total_cost_usd':0,'authority':'NONE','production':'HOLD'}
    fd=os.open(root/'summary.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:f.write(json.dumps(out,sort_keys=True)+'\n')
    return out


if __name__=='__main__':
    os.umask(0o077)  # CLI process only; library callers keep their mask.
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,required=True);a=p.parse_args();print(json.dumps(demo(a.root),sort_keys=True))
