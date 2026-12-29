"""L6 owner-signed bounded mission DAG, enforced at claim and dispatch.

The graph is immutable and binds exact contract templates. A scheduler cannot
turn status into authority. Dependencies require signed, anchored terminal
PASS; UNKNOWN, OBSERVED, CANCELLED and FAIL are not satisfied. STOP is a
monotonic independent witness negative plus local reconciliation, not a
claim of remote provider cancellation.
"""
import json
from core.vnext_authority import Denied,canonical,digest,exact,hex_digest,identifier,integer
from core.vnext_anchor import AnchorDenied

MAX_NODES=32


def template(c):
    return digest({k:v for k,v in c.items() if k not in ('graph','graph_node')})


def validate_plan(plan):
    exact(plan,'store tenant project name nodes expires'+(' domain' if type(plan) is dict and 'domain' in plan else ''))
    hex_digest(plan['store']);integer(plan['expires'],1)
    for k in ('tenant','project','name'):identifier(plan[k])
    nodes=plan['nodes']
    if type(nodes) is not list or not 1<=len(nodes)<=MAX_NODES:raise Denied('bounded mission nodes required')
    ids=[];templates=[];deps={}
    for n in nodes:
        exact(n,'id template_sha256 deps');identifier(n['id']);hex_digest(n['template_sha256'])
        ids.append(n['id']);templates.append(n['template_sha256']);d=n['deps']
        if type(d) is not list or len(d)>MAX_NODES:raise Denied('invalid graph dependencies')
        for v in d:identifier(v)
        if d!=sorted(set(d)) or n['id'] in d:raise Denied('duplicate/self graph dependency')
        deps[n['id']]=set(d)
    if ids!=sorted(set(ids)) or len(set(templates))!=len(templates) or any(not d<=set(ids) for d in deps.values()):
        raise Denied('unordered duplicate or unknown mission nodes')
    remaining=dict(deps);done=set()
    while remaining:
        ready=[k for k,v in remaining.items() if v<=done]
        if not ready:raise Denied('mission graph cycle')
        for k in ready:done.add(k);remaining.pop(k)
    if 'domain' in plan:
        from core import vnext_experiment
        if plan['domain']!=vnext_experiment.DOMAIN or deps!={k:set(v) for k,v in vnext_experiment.DEPS.items()}:raise Denied('wrong domain experiment graph shape')
    return plan


def event(db,kind,subject):
    row=db.execute('SELECT payload FROM events WHERE kind=? AND subject=? ORDER BY seq DESC LIMIT 1',(kind,subject)).fetchone()
    return None if row is None else json.loads(row['payload'])


def record(kernel,db,graph):
    row=event(db,'MISSION_GRAPH',graph)
    if row is None:raise Denied('unknown mission graph')
    plan=validate_plan(row['plan'])
    if digest(plan)!=graph:raise Denied('stored mission graph identity mismatch')
    p=db.execute("SELECT envelope FROM proofs WHERE digest=? AND subject=? AND kind='mission-graph-plan'",(row['proof'],graph)).fetchone()
    if p is None:raise Denied('missing mission plan signature')
    owner,b,signed=kernel._signed(json.loads(p['envelope']),'owner','mission-graph-plan')
    if owner!=row['owner'] or b!=plan or digest(signed)!=row['proof']:raise Denied('mission plan signature mismatch')
    return row


def register(kernel,envelope):
    owner,plan,signed=kernel._signed(envelope,'owner','mission-graph-plan');validate_plan(plan)
    if kernel.anchor is None or plan['store']!=kernel.ledger.store_id:raise Denied('mission graph requires anchored store')
    graph=digest(plan)
    with kernel._transaction() as db:
        prior=event(db,'MISSION_GRAPH',graph)
        if prior is not None:return record(kernel,db,graph)
        if plan['expires']<=kernel._now():raise Denied('expired mission plan')
        if stopped(kernel,db,graph):raise Denied('mission stopped')
        proof=kernel._proof(db,graph,'mission-graph-plan',signed)
        row={'graph':graph,'owner':owner,'plan':plan,'proof':proof,'authority':'NONE'}
        kernel._event(db,'MISSION_GRAPH',graph,row)
        return row


def local_stopped(kernel,db,graph):
    row=event(db,'MISSION_GRAPH_STOPPED',graph)
    if row is None:return False
    p=db.execute("SELECT envelope FROM proofs WHERE digest=? AND subject=? AND kind='mission-graph-stop'",(row['proof'],graph)).fetchone()
    if p is None:raise Denied('missing mission stop proof')
    owner,b,signed=kernel._signed(json.loads(p['envelope']),'owner','mission-graph-stop')
    if owner!=row['owner'] or b!={'store':kernel.ledger.store_id,'graph':graph} or digest(signed)!=row['proof']:
        raise Denied('mission stop proof mismatch')
    return True


def stopped(kernel,db,graph):
    if local_stopped(kernel,db,graph):return True
    if kernel.anchor is None:raise Denied("mission needs independent stop journal")
    try:result=kernel.anchor.is_graph_stopped(kernel.ledger.store_id,graph)
    except (AnchorDenied,OSError) as exc:raise Denied("independent mission stop journal unavailable") from exc
    if type(result) is not bool:raise Denied("unknown independent mission stop state")
    return result


def node_key(graph,node):return digest({'graph':graph,'node':node})


def node_for(rec,node):
    match=[n for n in rec['plan']['nodes'] if n['id']==node]
    if len(match)!=1:raise Denied('unknown mission node')
    return match[0]


def binding(db,graph,node):return event(db,'MISSION_NODE_BOUND',node_key(graph,node))


def validate_contract(kernel,db,c,cd,*,bind=False):
    if 'graph' not in c:return None
    rec=record(kernel,db,c['graph']);n=node_for(rec,c['graph_node']);plan=rec['plan']
    if (c['owner'],c['store'],c['tenant'],c['project'],template(c))!=(rec['owner'],plan['store'],plan['tenant'],plan['project'],n['template_sha256']) or c['expires']>plan['expires']:
        raise Denied('contract differs from signed mission template')
    if 'domain' in plan:
        from core import vnext_experiment
        vnext_experiment.check_contract(kernel,db,c)
    prior=binding(db,c['graph'],n['id']);expected={'graph':c['graph'],'node':n['id'],'contract':cd,'effect':kernel.effect_id(c)}
    if prior is not None and prior!=expected:raise Denied('mission node already bound')
    if bind and prior is None:
        if plan['expires']<=kernel._now() or stopped(kernel,db,c['graph']):raise Denied('mission stopped or expired')
        kernel._event(db,'MISSION_NODE_BOUND',node_key(c['graph'],n['id']),expected)
    elif not bind and prior is None:raise Denied('unbound mission node')
    return rec,n


def _effect_state(kernel,db,rec,node):
    b=binding(db,rec['graph'],node)
    if b is None:return 'UNBOUND',None,None
    if (b['graph'],b['node'])!=(rec['graph'],node):raise Denied('mission binding mismatch')
    c=kernel._load(db,b['contract']);validate_contract(kernel,db,c,b['contract'])
    if digest(c)!=b['contract'] or kernel.effect_id(c)!=b['effect']:raise Denied('stored graph contract mismatch')
    p=db.execute("SELECT envelope FROM proofs WHERE subject=? AND kind='contract'",(b['contract'],)).fetchone()
    if p is None:raise Denied('missing mission bound contract proof')
    owner,body,_=kernel._signed(json.loads(p['envelope']),'owner','contract')
    if owner!=rec['owner'] or body!=c:raise Denied('mission bound contract proof mismatch')
    e=db.execute('SELECT contract,state,decision FROM effects WHERE id=?',(b['effect'],)).fetchone()
    if e is None:return 'UNCLAIMED',b['contract'],b['effect']
    if e['contract']!=b['contract']:raise Denied('mission effect contract mismatch')
    state=e['state']
    if state=='TERMINAL':
        d=json.loads(e['decision']);result=d.get('result')
        if result not in ('PASS','FAIL'):raise Denied('invalid mission terminal result')
        state='TERMINAL_'+result
    return state,b['contract'],b['effect']


def require_ready(kernel,db,c):
    if 'graph' not in c:return
    rec,n=validate_contract(kernel,db,c,digest(c))
    if rec['plan']['expires']<=kernel._now() or stopped(kernel,db,c['graph']):raise Denied('mission stopped or expired')
    if any(_effect_state(kernel,db,rec,dep)[0]!='TERMINAL_PASS' for dep in n['deps']):raise Denied('mission dependency not terminal PASS')
    if 'domain' in rec['plan']:
        from core import vnext_experiment
        vnext_experiment.require_stage(kernel,db,c)


def reserve_domain(kernel,db,c):
    if 'graph' not in c:return
    rec=record(kernel,db,c['graph'])
    if 'domain' in rec['plan']:
        from core import vnext_experiment
        vnext_experiment.reserve_holdout(kernel,db,c)


def stop(kernel,envelope):
    owner,b,signed=kernel._signed(envelope,'owner','mission-graph-stop');exact(b,'store graph');hex_digest(b['store']);hex_digest(b['graph'])
    with kernel._transaction() as db:
        rec=record(kernel,db,b['graph'])
        if owner!=rec['owner'] or b['store']!=kernel.ledger.store_id:raise Denied('wrong mission owner/store')
        # W records the owner-signed negative before the local commit. If a
        # later kernel error loses the ACK, the negative still blocks launch.
        if kernel.anchor is None:raise Denied('mission STOP requires independent anchor')
        kernel.anchor.record_graph_stop(b['store'],b['graph'],signed)
        previous=local_stopped(kernel,db,b['graph'])
        if not previous:
            proof=kernel._proof(db,b['graph'],'mission-graph-stop',signed)
            kernel._event(db,'MISSION_GRAPH_STOPPED',b['graph'],{'proof':proof,'owner':owner})
            for n in rec['plan']['nodes']:
                state,_,effect=_effect_state(kernel,db,rec,n['id'])
                if state=='CLAIMED':
                    changed=db.execute("UPDATE effects SET state='CANCELLED_BEFORE_SEND' WHERE id=? AND state='CLAIMED'",(effect,)).rowcount
                    if changed!=1:raise Denied('mission stop state conflict')
                    kernel._event(db,'CANCELLED_BEFORE_SEND',effect,{'domain':'mission','subject':b['graph']})
        return {'graph':b['graph'],'state':'STOPPED_LOCAL','authority':'NONE','provider_cancel':'NOT_CONFIRMED'}


def status(kernel,envelope):
    owner,b,_=kernel._signed(envelope,'owner','mission-graph-status');exact(b,'store graph');hex_digest(b['store']);hex_digest(b['graph'])
    with kernel._transaction() as db:
        rec=record(kernel,db,b['graph'])
        if owner!=rec['owner'] or b['store']!=kernel.ledger.store_id:raise Denied('wrong mission owner/store')
        is_local_stopped=local_stopped(kernel,db,b['graph']);is_stopped=stopped(kernel,db,b['graph']);expired=rec['plan']['expires']<=kernel._now()
        states={n['id']:_effect_state(kernel,db,rec,n['id']) for n in rec['plan']['nodes']};rows=[]
        experiment=None
        if 'domain' in rec['plan']:
            from core import vnext_experiment
            try:experiment=vnext_experiment._for_graph(kernel,db,b['graph'])
            except vnext_experiment.DomainWaiting:pass
        for n in rec['plan']['nodes']:
            state,cd,effect=states[n['id']];dep=[states[d][0] for d in n['deps']]
            if state in ('UNBOUND','UNCLAIMED'):
                if is_stopped:readiness='STOPPED'
                elif expired:readiness='EXPIRED'
                elif any(x in ('TERMINAL_FAIL','CANCELLED_BEFORE_SEND') for x in dep):readiness='BLOCKED_DEPENDENCY'
                elif state=='UNBOUND':readiness='UNBOUND'
                elif all(x=='TERMINAL_PASS' for x in dep):
                    readiness='READY'
                    if 'domain' in rec['plan']:
                        from core import vnext_experiment
                        try:vnext_experiment.require_stage(kernel,db,kernel._load(db,cd))
                        except vnext_experiment.DomainWaiting as exc:readiness='WAITING_OWNER_FREEZE' if 'not frozen' in str(exc) else ('WAITING_COVERAGE_ATTESTATION' if 'coverage' in str(exc) else 'WAITING_DOMAIN_EVIDENCE')
                        except vnext_experiment.DomainBlocked:readiness='BLOCKED_DOMAIN'
                else:readiness='WAITING_DEPENDENCY'
            else:readiness=state
            operation=None
            if effect is not None:
                stored=db.execute('SELECT submission FROM effects WHERE id=?',(effect,)).fetchone()
                if stored is not None and stored['submission'] is not None:
                    operation=json.loads(stored['submission'])['operation'];hex_digest(operation)
            if state in ('SUBMITTING','UNKNOWN_AFTER_SEND') and operation is None:raise Denied('missing graph recovery operation')
            entry={'id':n['id'],'contract':cd,'effect':effect,'operation':operation,'state':state,'readiness':readiness,'deps':n['deps']}
            if experiment is not None:
                stage=vnext_experiment.stage_record(kernel,db,experiment,n['id'])
                entry.update(domain_outcome=None if stage is None else stage['body']['outcome'],domain_proof=None if stage is None else stage['proof'])
                if state in ('TERMINAL_PASS','TERMINAL_FAIL'):
                    if stage is None:entry['readiness']='WAITING_DOMAIN_ORACLE'
                    elif stage['body']['outcome']=='FAIL':entry['readiness']='DOMAIN_FAIL'
            rows.append(entry)
        aggregate='TERMINAL_PASS' if all(r['state']=='TERMINAL_PASS' for r in rows) else ('STOPPED_LOCAL' if is_local_stopped else ('HOLD_UNKNOWN' if is_stopped else ('EXPIRED' if expired else ('HOLD_UNKNOWN' if any(r['state']=='UNKNOWN_AFTER_SEND' for r in rows) else ('HOLD_FAIL' if any(r['state'] in ('TERMINAL_FAIL','CANCELLED_BEFORE_SEND') for r in rows) else 'IN_PROGRESS')))))
        if aggregate in ('IN_PROGRESS','TERMINAL_PASS') and experiment is not None:
            if any(r['readiness'] in ('BLOCKED_DOMAIN','DOMAIN_FAIL') for r in rows):aggregate='HOLD_DOMAIN'
            elif aggregate=='TERMINAL_PASS' and not all(r['domain_outcome']=='PASS' for r in rows):aggregate='WAITING_DOMAIN_EVIDENCE'
        out={'graph':b['graph'],'state':aggregate,'nodes':rows,'authority':'NONE','provider_cancel':'NOT_CONFIRMED'}
        if experiment is not None:out['domain_experiment']=experiment['experiment']
        return out
