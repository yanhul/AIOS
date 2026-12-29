"""L4 deterministic planning from the canonical mission status, no authority."""
from core.vnext_mission_loop import request_turn


def ready_nodes(snapshot,limit=1):
    if type(limit) is not int or not 1<=limit<=32:raise ValueError('bounded scheduler selection')
    if type(snapshot) is not dict or snapshot.get('authority')!='NONE' or type(snapshot.get('nodes')) is not list:raise ValueError('invalid mission status')
    if snapshot.get('state')!='IN_PROGRESS':return []
    rows=[n for n in snapshot['nodes'] if n.get('readiness')=='READY' and n.get('state')=='UNCLAIMED']
    return sorted(rows,key=lambda n:n['id'])[:limit]


def next_turn(snapshot):
    ready=ready_nodes(snapshot,1);rows=sorted(snapshot['nodes'],key=lambda n:n['id'])
    # Once submission exists, recover/query ONLY. Do not grant dispatch even
    # if the graph stopped/expired. Observed results can still be verified.
    for state_set,action in (({'SUBMITTING','UNKNOWN_AFTER_SEND'},'REQUEST_RECONCILE'),({'OBSERVED'},'REQUEST_ORACLE')):
        existing=[r for r in rows if r['state'] in state_set]
        if existing:return request_turn(snapshot['graph'],existing[0],action)
    domain=[r for r in rows if r.get('readiness')=='WAITING_DOMAIN_ORACLE']
    if domain:return {**request_turn(snapshot['graph'],domain[0],'REQUEST_DOMAIN_ORACLE'),'experiment':snapshot['domain_experiment']}
    if snapshot['state']=='IN_PROGRESS':
        coverage=[r for r in rows if r.get('readiness')=='WAITING_COVERAGE_ATTESTATION']
        if coverage:return {'action':'REQUEST_COVERAGE_ATTESTATION','graph':snapshot['graph'],'experiment':snapshot['domain_experiment'],'authority':'NONE'}
        freeze=[r for r in rows if r.get('readiness')=='WAITING_OWNER_FREEZE']
        if freeze:
            selection=[r for r in rows if r['id']=='is' and r.get('domain_outcome')=='PASS']
            if len(selection)!=1 or not selection[0].get('domain_proof'):raise ValueError('missing independent IS selection proof')
            return {'action':'REQUEST_OWNER_FREEZE','graph':snapshot['graph'],'experiment':snapshot['domain_experiment'],'is_proof':selection[0]['domain_proof'],'authority':'NONE'}
        claimed=[r for r in rows if r['state']=='CLAIMED']
        if claimed:return request_turn(snapshot['graph'],claimed[0],'REQUEST_DISPATCH')
        if ready:return request_turn(snapshot['graph'],ready[0],'REQUEST_CLAIM')
    return {'action':'WAIT_OR_TERMINAL','authority':'NONE'}
