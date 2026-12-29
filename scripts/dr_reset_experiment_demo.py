#!/usr/bin/env python3
"""B16 synthetic offline adapter evidence replay, no financial data/provider.

Uses the existing authority/mission graph; synthetic data, deterministic
criteria and actual partition byte hashes. Reference roles only. No trade,
provider, real TRY data, or arbitrary workload execution.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Kernel,Principal,Denied,canonical,digest,CAPABILITY,MANIFEST,POLICY
from core.vnext_ledger import Ledger
from core.vnext_anchor import FixtureAnchor
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_mission import template
from core.vnext_experiment import DOMAIN,STAGES,DEPS,stage_subject,validate
from core.vnext_graph_scheduler import next_turn


def demo(root):
    root=Path(root)
    if not root.is_absolute() or root.resolve(strict=True)!=root or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077 or list(root.iterdir()):raise Denied('fresh private experiment root required')
    keys={n:Ed25519PrivateKey.generate() for n in ('owner','issuer','worker','broker','oracle','witness')}
    principals={n:Principal(n,k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)) for n,k in keys.items()}
    def sign(role,kind,b):
        msg={'kind':kind,'signer':role,'body':b};return {**msg,'signature':keys[role].sign(canonical({'version':VERSION,**msg}).encode()).hex()}
    ledger=Ledger(root/'ledger.sqlite');anchor=FixtureAnchor(root/'anchor.sqlite')
    with ledger.transaction() as db:anchor.bootstrap(ledger.store_id,ledger.state_digest(db))
    permits={}
    def witness(issuer,permit,challenge):return sign('witness','checkpoint',{'issuer':issuer,'permit':permit,'issuer_epoch':1,'permit_epoch':1,'permit_digest':digest(permits[permit]),'status':'ACTIVE','observed_at':int(time.time()),'challenge':challenge})
    def reopen():return Kernel(Ledger(root/'ledger.sqlite'),principals,witness,anchor=FixtureAnchor(root/'anchor.sqlite'))
    kernel=reopen()
    def call(role,kind,b,**extra):return ReferenceEndpoint(kernel).handle(canonical({'request':sign(role,kind,b),**extra}).encode())
    # Synthetic polarity classification, not a market data set or strategy.
    rows=[1,-1,2,-2,3,-3,4,-4,5,-5,6,-6,7,-7,8,-8]
    candidate={'rule':'positive_integer','version':1};protocol={'minimum_positive_per_partition':2,'policy':'fixed synthetic control'}
    parts=[];files={}
    for role,start,end in (('is',0,8),('validation',8,12),('oos',12,16)):
        raw=canonical(rows[start:end]).encode();file=root/(role+'.json');fd=os.open(file,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(raw)
        file.chmod(0o400);files[role]=file
        parts.append({'role':role,'start':start,'end':end,'sha256':hashlib.sha256(raw).hexdigest()})
    now=int(time.time())
    # Explicit synthetic code IDs, not a claim to use actual TRY repo code.
    plan={'store':ledger.store_id,'graph':'a'*64,'repo':'yanhul/try','code_commit':'1'*40,'code_tree':'2'*40,'dataset_sha256':digest(rows),
          'feature_manifest_sha256':digest({'input':'synthetic integer','feature':'positive'}),'protocol_sha256':digest(protocol),'cost_model_sha256':digest({'model':'no-cost fixture'}),'candidate_sha256':digest(candidate),
          'partitions':parts,'oracle':'oracle','expires':now+500}
    templates={n:{'version':VERSION,'store':ledger.store_id,'owner':'owner','tenant':'reference','project':'offline-domain','mission':'experiment-fixture','node':n,'worker':'worker','issuer':'issuer',
                  'capability':CAPABILITY,'manifest':MANIFEST,'policy':POLICY,'receiver':'local','receiver_instance':None,'target':'counter','action':'increment',
                  'source':stage_subject(plan,n),'proposal_input':None,'oracle_suite':None,'oracle_runner':None,'cost_usd':0,'max_attempts':1,'expires':now+450} for n in STAGES}
    gp={'store':ledger.store_id,'tenant':'reference','project':'offline-domain','name':'offline-demo','domain':DOMAIN,
        'nodes':[{'id':n,'template_sha256':template(templates[n]),'deps':DEPS[n]} for n in sorted(STAGES)],'expires':now+600}
    graph=call('owner','mission-graph-plan',gp)['graph'];plan['graph']=graph;validate(plan)
    ex=call('owner','experiment-plan',plan)['experiment'];contracts={n:{**c,'graph':graph,'graph_node':n} for n,c in templates.items()}
    for n,c in contracts.items():
        cd=call('owner','contract',c);permits['p-'+n]={'id':'p-'+n,'contract':cd,'worker':'worker','issuer_epoch':1,'permit_epoch':1,'expires':now+400}
    def status():return call('owner','mission-graph-status',{'store':ledger.store_id,'graph':graph})
    def claim(n):
        c=contracts[n];return call('worker','claim',{'contract':digest(c),'effect':kernel.effect_id(c)},permit=sign('issuer','permit',permits['p-'+n]))
    early=[]
    for n in ('validation','oos'):
        try:claim(n)
        except Denied:early.append(n)
        else:raise Denied('premature domain stage admitted')
    reads=[];outcomes=[]
    for n in STAGES:
        turn=next_turn(status())
        if n=='validation':
            if turn['action']!='REQUEST_OWNER_FREEZE':raise Denied('missing owner freeze turn')
            call('owner','experiment-freeze',{'store':ledger.store_id,'experiment':ex,'is_proof':turn['is_proof']});turn=next_turn(status())
        if turn['action']!='REQUEST_CLAIM' or turn['node']!=n or claim(n)!='CLAIMED':raise Denied('wrong experiment graph turn')
        kernel=reopen();effect=kernel.effect_id(contracts[n]);turn=next_turn(status())
        if turn['action']!='REQUEST_DISPATCH' or turn['effect']!=effect:raise Denied('wrong experiment restart')
        if call('broker','send',{'effect':effect})!='OBSERVED':raise Denied('fixture not observed')
        with sqlite3.connect((root/'ledger.sqlite').as_uri()+'?mode=ro',uri=True) as db:
            r=db.execute('SELECT receipt FROM effects WHERE id=?',(effect,)).fetchone();request=db.execute('SELECT request FROM fixture_sends WHERE effect=?',(effect,)).fetchone()
        receipt=json.loads(r[0]);request=json.loads(request[0]);assert receipt=={'request':request,'observed':'fixture.counter.inserted'}
        if call('oracle','decision',{'effect':effect,'receipt':digest(receipt),'evidence':digest(request),'result':'PASS'})!='PASS':raise Denied('fixture independent decision failure')
        turn=next_turn(status());assert turn['action']=='REQUEST_DOMAIN_ORACLE' and turn['node']==n
        if n=='compile':observation={'candidate':candidate,'passed':candidate=={'rule':'positive_integer','version':1}}
        else:
            role='is' if n in ('signal','is') else n
            raw=files[role].read_bytes();part=next(p for p in parts if p['role']==role)
            if hashlib.sha256(raw).hexdigest()!=part['sha256']:raise Denied('synthetic partition changed')
            values=json.loads(raw);count=sum(v>0 for v in values);reads.append(role)
            observation={'partition':part,'positive_count':count,'passed':count>=protocol['minimum_positive_per_partition']}
        ev={'subject':stage_subject(plan,n),'observation':observation,'fixture':True}
        (root/(n+'-evidence.json')).write_text(canonical(ev)+'\n')
        with sqlite3.connect((root/'ledger.sqlite').as_uri()+'?mode=ro',uri=True) as db:decision=json.loads(db.execute('SELECT decision FROM effects WHERE id=?',(effect,)).fetchone()[0])
        result=call('oracle','experiment-stage',{'store':ledger.store_id,'experiment':ex,'stage':n,'effect':effect,'decision_sha256':digest(decision),'subject_sha256':stage_subject(plan,n),'evidence_sha256':digest(ev),'outcome':'PASS' if observation['passed'] else 'FAIL'})
        assert result['authority']=='NONE';outcomes.append(result['body']['outcome']);kernel=reopen()
    final=call('owner','experiment-status',{'store':ledger.store_id,'experiment':ex});assert status()['state']=='TERMINAL_PASS' and final['frozen'] and final['holdout_reserved']
    assert early==['validation','oos'] and reads==['is','is','validation','oos'] and outcomes==['PASS']*5
    summary={'verdict':'PASS_SYNTHETIC_DOMAIN_GRAPH','experiment':ex,'graph':graph,'partition_reads':reads,'stages':outcomes,'early_admission_denied':early,'holdout_state':final['holdout_state'],'new_model_calls':0,'total_cost_usd':0,'authority':'NONE','production':'HOLD','actual_try_engine':False}
    (root/'summary.json').write_text(json.dumps(summary,sort_keys=True)+'\n');return summary

if __name__=='__main__':
    os.umask(0o077);p=argparse.ArgumentParser(description=__doc__);p.add_argument('--root',type=Path,required=True);a=p.parse_args();print(json.dumps(demo(a.root),sort_keys=True))
