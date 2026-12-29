"""L3 bounded mission-turn decisions; never executes or grants authority."""


def request_turn(graph,row,action):
    if type(row) is not dict:raise ValueError('invalid mission node')
    state=row.get('state')
    if action=='REQUEST_CLAIM':
        if row.get('readiness')!='READY' or state!='UNCLAIMED':raise ValueError('not a ready mission node')
    elif action=='REQUEST_DISPATCH':
        if state!='CLAIMED':raise ValueError('not a claimed mission node')
    elif action=='REQUEST_ORACLE':
        if state!='OBSERVED':raise ValueError('not an observed mission node')
    elif action=='REQUEST_RECONCILE':
        if state not in ('SUBMITTING','UNKNOWN_AFTER_SEND') or not row.get('operation'):raise ValueError('not a recoverable submitted operation')
    else:raise ValueError('unsupported mission turn')
    return {'action':action,'graph':graph,'node':row['id'],'contract':row['contract'],'effect':row['effect'],'operation':row.get('operation'),'authority':'NONE'}
