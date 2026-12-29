"""L6 domain adapter evidence gate: frozen offline experiment, not trading.

The existing signed mission DAG remains the execution coordinator. This
specialization binds dataset partitions, code/protocol/candidate manifests
and independent stage verdicts. It never accepts a workload-minted permit or
a candidate's self-hash as verification; the oracle role is required. Actual
external evaluator/key custody and data isolation remain production gates.
"""
import json
from core.vnext_authority import (Denied,digest,exact,hex_digest,integer,identifier,CAPABILITY,COOPERATIVE_CAPABILITY)
from core.vnext_repo_review import oid

DOMAIN='try-offline-experiment-v1'
HISTORICAL_DATASETS={'69959f8163ba2124b87f4536128f04026df3140d61080f8a2b9b4d6a6286379b'}
STAGES=('compile','signal','is','validation','oos')
DEPS={n:[] if i==0 else [STAGES[i-1]] for i,n in enumerate(STAGES)}

class DomainWaiting(Denied):pass
class DomainBlocked(Denied):pass


def validate(plan):
    fields='store graph repo code_commit code_tree dataset_sha256 feature_manifest_sha256 protocol_sha256 cost_model_sha256 candidate_sha256 partitions oracle expires'
    if type(plan) is not dict:raise Denied('invalid experiment plan')
    mode=plan.get('mode','synthetic-reference')
    if mode not in ('synthetic-reference','historical-is-only','fresh-offline'):raise Denied('unknown experiment mode')
    if 'mode' in plan:fields+=' mode'
    if mode=='fresh-offline':fields+=' coverage'
    exact(plan,fields)
    for k in ('store','graph','dataset_sha256','feature_manifest_sha256','protocol_sha256','cost_model_sha256','candidate_sha256'):
        hex_digest(plan[k])
        if plan[k]=='0'*64:raise Denied('unknown experiment digest')
    oid(plan['code_commit']);oid(plan['code_tree']);integer(plan['expires'],1);identifier(plan['oracle'])
    if plan['repo']!='yanhul/try':raise Denied('unsupported offline domain adapter')
    parts=plan['partitions']
    if type(parts) is not list or len(parts)!=3:raise Denied('three pinned nonoverlapping partitions required')
    last=-1;hashes=[]
    for p,role in zip(parts,('is','validation','oos')):
        exact(p,'role start end sha256');integer(p['start']);integer(p['end'],1);hex_digest(p['sha256'])
        if p['role']!=role or p['start']<last or p['end']<=p['start'] or p['sha256']=='0'*64:raise Denied('misordered or overlapping experiment partition')
        last=p['end'];hashes.append(p['sha256'])
    if len(set(hashes))!=3:raise Denied('duplicate experiment partition content digest')
    if mode=='fresh-offline':
        if plan['dataset_sha256'] in HISTORICAL_DATASETS:raise Denied('known public historical dataset is not fresh')
        _validate_coverage(plan)
    return plan


def _validate_coverage(plan):
    c=plan['coverage'];exact(c,'series bar_seconds lookback_seconds label_horizon_seconds intervals')
    identifier(c['series'])
    if c['series']!=c['series'].lower():raise Denied('canonical lowercase series identity required')
    for k in ('bar_seconds','lookback_seconds','label_horizon_seconds'):integer(c[k],1 if k=='bar_seconds' else 0)
    intervals=c['intervals']
    if type(intervals) is not list or len(intervals)!=3:raise Denied('three chronological UTC intervals required')
    last=None
    for part,i in zip(plan['partitions'],intervals):
        exact(i,'role start end');integer(i['start']);integer(i['end'],1)
        if i['role']!=part['role'] or i['end']-i['start']!=(part['end']-part['start'])*c['bar_seconds'] or i['start']%c['bar_seconds'] or i['end']%c['bar_seconds']:
            raise Denied('UTC interval differs from pinned partition cardinality/grid')
        if i['start']<c['lookback_seconds'] or i['end']+c['label_horizon_seconds']>2**53-1:raise Denied('coverage outside supported time bounds')
        if last is not None and i['start']-c['lookback_seconds']<last+c['label_horizon_seconds']:raise Denied('overlapping protected partition coverage')
        last=i['end']


def _interval(plan,index):
    c=plan['coverage'];i=c['intervals'][index]
    return {'series':c['series'],'start':i['start']-c['lookback_seconds'],'end':i['end']+c['label_horizon_seconds']}


def _overlap(a,b):
    return a['series']==b['series'] and a['start']<b['end'] and b['start']<a['end']


def _inventory(kernel,db,rec):
    # Every declared fresh IS/validation is treated as exposed at registration,
    # before any worker sees it. Existing OOS reservations are permanent.
    rows=[]
    for row in db.execute("SELECT kind,subject,payload FROM events WHERE kind IN ('EXPERIMENT_EXPOSURE','EXPERIMENT_PLAN','EXPERIMENT_COVERAGE_RESERVED') ORDER BY seq"):
        value=json.loads(row['payload'])
        if row['kind']=='EXPERIMENT_EXPOSURE':
            signer,b=_signed_record(kernel,db,value,'experiment-exposure',row['subject'],'oracle')
            if b!=value['body'] or digest(b)!=row['subject']:raise Denied('exposure proof mismatch')
            rows.append((row['subject'],b))
        elif row['kind']=='EXPERIMENT_PLAN':
            p=value['plan']
            if p.get('mode')=='fresh-offline':
                _record(kernel,db,value['experiment'])
                for i in (0,1):rows.append((digest({'experiment':value['experiment'],'index':i}),_interval(p,i)))
        elif value['experiment']!=rec['experiment']:
            other=_record(kernel,db,value['experiment'])
            if other['plan'].get('mode')!='fresh-offline' or value['interval']!=_interval(other['plan'],2):raise Denied('coverage reservation identity mismatch')
            rows.append((row['subject'],value['interval']))
    rows=[(id,b) for id,b in rows if b['series']==rec['plan']['coverage']['series']]
    return digest(rows),[b for _,b in rows]


def exposure(kernel,envelope):
    oracle,b,signed=kernel._signed(envelope,'oracle','experiment-exposure')
    exact(b,'store series start end evidence_sha256')
    hex_digest(b['store']);hex_digest(b['evidence_sha256']);identifier(b['series']);integer(b['start']);integer(b['end'],1)
    if kernel.anchor is None or b['store']!=kernel.ledger.store_id or b['start']>=b['end'] or b['series']!=b['series'].lower() or b['evidence_sha256']=='0'*64:raise Denied('invalid prior exposure')
    key=digest(b)
    with kernel._transaction() as db:
        prior=_event(db,'EXPERIMENT_EXPOSURE',key)
        if prior is not None:
            original,body=_signed_record(kernel,db,prior,'experiment-exposure',key,'oracle')
            if body!=b:raise Denied('exposure identity mismatch')
            return prior
        value={'body':b,'proof':kernel._proof(db,key,'experiment-exposure',signed),'authority':'NONE'}
        kernel._event(db,'EXPERIMENT_EXPOSURE',key,value);return value


def certify_coverage(kernel,envelope):
    oracle,b,signed=kernel._signed(envelope,'oracle','experiment-coverage')
    exact(b,'store experiment coverage_sha256 inventory_sha256 evidence_sha256 complete')
    for k in ('store','experiment','coverage_sha256','inventory_sha256','evidence_sha256'):hex_digest(b[k])
    if b['complete'] is not True or b['evidence_sha256']=='0'*64:raise Denied('independent complete exposure inventory required')
    with kernel._transaction() as db:
        rec=_record(kernel,db,b['experiment']);plan=rec['plan']
        if plan.get('mode')!='fresh-offline' or oracle!=plan['oracle'] or b['store']!=plan['store'] or b['coverage_sha256']!=digest(plan['coverage']) or plan['expires']<=kernel._now():raise Denied('wrong coverage oracle, plan or digest')
        inventory,rows=_inventory(kernel,db,rec)
        if b['inventory_sha256']!=inventory:raise Denied('coverage inventory changed')
        if any(_overlap(_interval(plan,2),r) for r in rows):raise DomainBlocked('protected OOS overlaps prior exposure or reservation')
        old=_event(db,'EXPERIMENT_COVERAGE',rec['experiment'])
        if old is not None and old['body']==b and old['proof']==digest(signed):return old
        value={'body':b,'proof':kernel._proof(db,rec['experiment'],'experiment-coverage',signed),'authority':'NONE'}
        kernel._event(db,'EXPERIMENT_COVERAGE',rec['experiment'],value);return value


def _freshness(kernel,db,rec):
    plan=rec['plan']
    if plan.get('mode')!='fresh-offline':return None
    inventory,rows=_inventory(kernel,db,rec)
    if any(_overlap(_interval(plan,2),r) for r in rows):raise DomainBlocked('protected OOS overlaps prior exposure or reservation')
    record=_event(db,'EXPERIMENT_COVERAGE',rec['experiment'])
    if record is None:raise DomainWaiting('independent complete coverage attestation required')
    oracle,b=_signed_record(kernel,db,record,'experiment-coverage',rec['experiment'],'oracle')
    if oracle!=plan['oracle'] or b!=record['body'] or b['store']!=plan['store'] or b['experiment']!=rec['experiment'] or b['coverage_sha256']!=digest(plan['coverage']) or b['complete'] is not True:
        raise Denied('coverage attestation proof mismatch')
    if b['inventory_sha256']!=inventory:raise DomainWaiting('coverage inventory changed; new attestation required')
    return record


def stage_subject(plan,stage):
    validate(plan)
    if stage not in STAGES:raise Denied('unknown experiment stage')
    # No graph hash cycle: templates pin this subject before graph registration.
    basis={k:v for k,v in plan.items() if k!='graph'}
    part=None if stage=='compile' else (plan['partitions'][0] if stage in ('signal','is') else plan['partitions'][1 if stage=='validation' else 2])
    return digest({'domain':DOMAIN,'plan':basis,'stage':stage,'partition':part})


def _event(db,kind,subject):
    row=db.execute('SELECT payload FROM events WHERE kind=? AND subject=? ORDER BY seq DESC LIMIT 1',(kind,subject)).fetchone()
    return None if row is None else json.loads(row['payload'])


def _signed_record(kernel,db,row,kind,subject,role):
    p=db.execute('SELECT envelope FROM proofs WHERE digest=? AND subject=? AND kind=?',(row['proof'],subject,kind)).fetchone()
    if p is None:raise Denied('missing experiment proof')
    signer,b,signed=kernel._signed(json.loads(p['envelope']),role,kind)
    if digest(signed)!=row['proof']:raise Denied('experiment proof identity mismatch')
    return signer,b


def _record(kernel,db,experiment):
    row=_event(db,'EXPERIMENT_PLAN',experiment)
    if row is None:raise DomainWaiting('experiment plan not registered')
    plan=validate(row['plan']);owner,b=_signed_record(kernel,db,row,'experiment-plan',experiment,'owner')
    if digest(plan)!=experiment or owner!=row['owner'] or b!=plan:raise Denied('experiment plan proof mismatch')
    graph_bind=_event(db,'EXPERIMENT_GRAPH_BOUND',plan['graph'])
    if graph_bind!={'experiment':experiment}:raise Denied('experiment graph binding mismatch')
    return row


def _for_graph(kernel,db,graph):
    b=_event(db,'EXPERIMENT_GRAPH_BOUND',graph)
    if b is None:raise DomainWaiting('domain graph requires owner experiment plan')
    return _record(kernel,db,b['experiment'])


def register(kernel,envelope):
    from core import vnext_mission
    owner,plan,signed=kernel._signed(envelope,'owner','experiment-plan');validate(plan)
    if kernel.anchor is None or plan['store']!=kernel.ledger.store_id:raise Denied('experiment requires anchored store')
    experiment=digest(plan)
    with kernel._transaction() as db:
        g=vnext_mission.record(kernel,db,plan['graph']);gp=g['plan']
        if kernel.principals.get(plan['oracle']) is None or kernel.principals[plan['oracle']].role!='oracle':raise Denied('designated independent domain oracle required')
        if owner!=g['owner'] or gp.get('domain')!=DOMAIN or plan['expires']>gp['expires'] or plan['expires']<=kernel._now() or vnext_mission.stopped(kernel,db,plan['graph']):
            raise Denied('wrong experiment graph or expired plan')
        prior=_event(db,'EXPERIMENT_GRAPH_BOUND',plan['graph'])
        if prior is not None:
            if prior!={'experiment':experiment}:raise Denied('graph already bound to another experiment')
            return _record(kernel,db,experiment)
        if any(vnext_mission.binding(db,plan['graph'],n) is not None for n in STAGES):raise Denied('domain graph bound before experiment')
        proof=kernel._proof(db,experiment,'experiment-plan',signed)
        row={'experiment':experiment,'owner':owner,'plan':plan,'proof':proof,'authority':'NONE'}
        kernel._event(db,'EXPERIMENT_PLAN',experiment,row);kernel._event(db,'EXPERIMENT_GRAPH_BOUND',plan['graph'],{'experiment':experiment})
        return row


def check_contract(kernel,db,c):
    rec=_for_graph(kernel,db,c['graph']);plan=rec['plan'];stage=c['graph_node']
    # Only model-free fixtures qualified here; no authorized real adapter/effect.
    if c['capability'] not in (CAPABILITY,COOPERATIVE_CAPABILITY) or c['source']!=stage_subject(plan,stage) or c['expires']>plan['expires']:
        raise Denied('contract differs from pinned experiment stage')
    return rec


def _key(experiment,stage):return digest({'experiment':experiment,'stage':stage})


def stage_record(kernel,db,rec,stage):
    subject=_key(rec['experiment'],stage);row=_event(db,'EXPERIMENT_STAGE',subject)
    if row is None:return None
    oracle,b=_signed_record(kernel,db,row,'experiment-stage',subject,'oracle')
    if oracle!=rec['plan']['oracle'] or b!=row['body'] or b['experiment']!=rec['experiment'] or b['stage']!=stage:raise Denied('experiment stage proof mismatch')
    return row


def _freeze_record(kernel,db,rec):
    row=_event(db,'EXPERIMENT_FROZEN',rec['experiment'])
    if row is None:return None
    owner,b=_signed_record(kernel,db,row,'experiment-freeze',rec['experiment'],'owner')
    is_record=stage_record(kernel,db,rec,'is')
    if owner!=rec['owner'] or is_record is None or b!={'store':kernel.ledger.store_id,'experiment':rec['experiment'],'is_proof':is_record['proof']} or is_record['body']['outcome']!='PASS':
        raise Denied('experiment freeze proof mismatch')
    return row


def freeze(kernel,envelope):
    from core import vnext_mission
    owner,b,signed=kernel._signed(envelope,'owner','experiment-freeze');exact(b,'store experiment is_proof')
    for k in b:hex_digest(b[k])
    with kernel._transaction() as db:
        rec=_record(kernel,db,b['experiment']);plan=rec['plan']
        if owner!=rec['owner'] or b['store']!=plan['store'] or plan['expires']<=kernel._now() or vnext_mission.stopped(kernel,db,plan['graph']):raise Denied('wrong or inactive experiment owner')
        if plan.get('mode')=='historical-is-only':raise DomainBlocked('historical IS-only diagnostic cannot freeze')
        _freshness(kernel,db,rec)
        prev=stage_record(kernel,db,rec,'is')
        if prev is None or prev['body']['outcome']!='PASS' or prev['proof']!=b['is_proof']:raise Denied('freeze requires exact independent IS PASS')
        old=_freeze_record(kernel,db,rec)
        if old is not None:return old
        row={'experiment':rec['experiment'],'proof':kernel._proof(db,rec['experiment'],'experiment-freeze',signed),'authority':'NONE'}
        kernel._event(db,'EXPERIMENT_FROZEN',rec['experiment'],row)
        return row


def require_stage(kernel,db,c):
    rec=check_contract(kernel,db,c);plan=rec['plan'];stage=c['graph_node']
    if plan['expires']<=kernel._now():raise DomainBlocked('experiment expired')
    if plan.get('mode')=='historical-is-only' and stage in ('validation','oos'):raise DomainBlocked('historical IS-only diagnostic cannot evaluate holdout')
    if stage in ('validation','oos'):_freshness(kernel,db,rec)
    idx=STAGES.index(stage)
    if idx:
        prev=stage_record(kernel,db,rec,STAGES[idx-1])
        if prev is None:raise DomainWaiting('independent prior stage evidence required')
        if prev['body']['outcome']!='PASS':raise DomainBlocked('prior domain stage FAIL')
    if stage in ('validation','oos') and _freeze_record(kernel,db,rec) is None:raise DomainWaiting('candidate not frozen by owner after independent IS')
    if stage=='oos':
        holdout=plan['partitions'][2]['sha256'];expected={'experiment':rec['experiment'],'graph':c['graph'],'effect':kernel.effect_id(c)}
        prior=_event(db,'EXPERIMENT_HOLDOUT_RESERVED',holdout)
        if prior is not None and prior!=expected:raise DomainBlocked('holdout already consumed by another experiment')
        if plan.get('mode')=='fresh-offline':
            coverage_prior=_event(db,'EXPERIMENT_COVERAGE_RESERVED',rec['experiment'])
            value={'experiment':rec['experiment'],'effect':expected['effect'],'interval':_interval(plan,2)}
            if coverage_prior is not None and coverage_prior!=value:raise Denied('coverage reservation mismatch')
            if (prior is None)!=(coverage_prior is None):raise Denied('incomplete OOS coverage reservation')
        if prior is None and db.execute('SELECT 1 FROM effects WHERE id=?',(expected['effect'],)).fetchone():raise Denied('missing OOS holdout reservation')
    return rec


def reserve_holdout(kernel,db,c):
    """Called inside successful claim transaction only, before any effect."""
    rec=require_stage(kernel,db,c)
    if c['graph_node']=='oos':
        holdout=rec['plan']['partitions'][2]['sha256'];prior=_event(db,'EXPERIMENT_HOLDOUT_RESERVED',holdout)
        if prior is None:
            kernel._event(db,'EXPERIMENT_HOLDOUT_RESERVED',holdout,{'experiment':rec['experiment'],'graph':c['graph'],'effect':kernel.effect_id(c)})
            if rec['plan'].get('mode')=='fresh-offline':
                kernel._event(db,'EXPERIMENT_COVERAGE_RESERVED',rec['experiment'],{'experiment':rec['experiment'],'effect':kernel.effect_id(c),'interval':_interval(rec['plan'],2)})


def observe(kernel,envelope):
    from core import vnext_mission
    oracle,b,signed=kernel._signed(envelope,'oracle','experiment-stage')
    exact(b,'store experiment stage effect decision_sha256 subject_sha256 evidence_sha256 outcome')
    for k in ('store','experiment','effect','decision_sha256','subject_sha256','evidence_sha256'):hex_digest(b[k])
    if b['stage'] not in STAGES or b['outcome'] not in ('PASS','FAIL') or b['evidence_sha256']=='0'*64:raise Denied('invalid experiment outcome')
    with kernel._transaction() as db:
        rec=_record(kernel,db,b['experiment']);plan=rec['plan'];stage=b['stage']
        if oracle!=plan['oracle'] or b['store']!=plan['store'] or b['subject_sha256']!=stage_subject(plan,stage):raise Denied('experiment evidence subject mismatch')
        bind=vnext_mission.binding(db,plan['graph'],stage)
        if bind is None or b['effect']!=bind['effect']:raise Denied('experiment effect binding mismatch')
        c=kernel._load(db,bind['contract']);check_contract(kernel,db,c)
        row=db.execute('SELECT contract,state,decision FROM effects WHERE id=?',(b['effect'],)).fetchone()
        if row is None or row['contract']!=bind['contract'] or row['state']!='TERMINAL':raise Denied('experiment stage not independently terminal')
        d=json.loads(row['decision'])
        if digest(d)!=b['decision_sha256'] or d['result'] not in ('PASS','FAIL') or (d['result']=='FAIL' and b['outcome']=='PASS'):
            raise Denied('experiment evidence contradicts terminal decision')
        prior=stage_record(kernel,db,rec,stage)
        if prior is not None:
            if prior['body']!=b or prior['proof']!=digest(signed):raise Denied('conflicting experiment verdict')
            return prior
        subject=_key(rec['experiment'],stage);proof=kernel._proof(db,subject,'experiment-stage',signed)
        value={'body':b,'proof':proof,'authority':'NONE'};kernel._event(db,'EXPERIMENT_STAGE',subject,value)
        return value


def status(kernel,envelope):
    owner,b,_=kernel._signed(envelope,'owner','experiment-status');exact(b,'store experiment');hex_digest(b['store']);hex_digest(b['experiment'])
    with kernel._transaction() as db:
        rec=_record(kernel,db,b['experiment']);plan=rec['plan']
        if owner!=rec['owner'] or b['store']!=plan['store']:raise Denied('wrong experiment owner')
        stages=[]
        for n in STAGES:
            row=stage_record(kernel,db,rec,n);stages.append({'stage':n,'outcome':None if row is None else row['body']['outcome'],'proof':None if row is None else row['proof']})
        holdout=_event(db,'EXPERIMENT_HOLDOUT_RESERVED',plan['partitions'][2]['sha256'])
        mode=plan.get('mode','synthetic-reference');freshness='REFERENCE_ONLY' if mode=='synthetic-reference' else 'HISTORICAL_ONLY'
        inventory=None
        if mode=='fresh-offline':
            inventory,_=_inventory(kernel,db,rec)
            try:_freshness(kernel,db,rec);freshness='ATTESTED_REFERENCE'
            except DomainWaiting:freshness='UNKNOWN'
            except DomainBlocked:freshness='BLOCKED_OVERLAP'
        return {'mode':mode,'freshness':freshness,'inventory_sha256':inventory,'experiment':rec['experiment'],'graph':plan['graph'],'frozen':_freeze_record(kernel,db,rec) is not None,
                'holdout_reserved':holdout is not None,'holdout_state':'AVAILABLE' if holdout is None else ('RESERVED_THIS_EXPERIMENT' if holdout['experiment']==rec['experiment'] else 'RESERVED_OTHER_EXPERIMENT'),
                'stages':stages,'authority':'NONE','production':'HOLD'}
