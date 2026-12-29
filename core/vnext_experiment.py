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
STAGES=('compile','signal','is','validation','oos')
DEPS={n:[] if i==0 else [STAGES[i-1]] for i,n in enumerate(STAGES)}

class DomainWaiting(Denied):pass
class DomainBlocked(Denied):pass


def validate(plan):
    exact(plan,'store graph repo code_commit code_tree dataset_sha256 feature_manifest_sha256 protocol_sha256 cost_model_sha256 candidate_sha256 partitions oracle expires')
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
    return plan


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
        if prior is None and db.execute('SELECT 1 FROM effects WHERE id=?',(expected['effect'],)).fetchone():raise Denied('missing OOS holdout reservation')
    return rec


def reserve_holdout(kernel,db,c):
    """Called inside successful claim transaction only, before any effect."""
    rec=require_stage(kernel,db,c)
    if c['graph_node']=='oos':
        holdout=rec['plan']['partitions'][2]['sha256'];prior=_event(db,'EXPERIMENT_HOLDOUT_RESERVED',holdout)
        if prior is None:kernel._event(db,'EXPERIMENT_HOLDOUT_RESERVED',holdout,{'experiment':rec['experiment'],'graph':c['graph'],'effect':kernel.effect_id(c)})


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
        return {'experiment':rec['experiment'],'graph':plan['graph'],'frozen':_freeze_record(kernel,db,rec) is not None,
                'holdout_reserved':holdout is not None,'holdout_state':'AVAILABLE' if holdout is None else ('RESERVED_THIS_EXPERIMENT' if holdout['experiment']==rec['experiment'] else 'RESERVED_OTHER_EXPERIMENT'),
                'stages':stages,'authority':'NONE','production':'HOLD'}
