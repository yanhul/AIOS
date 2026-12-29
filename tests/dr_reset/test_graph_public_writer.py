"""B27 real anchored ledger/Git, synthetic provider and independent decision fixtures."""
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_graph_scheduler import next_turn
from core.vnext_timon_writer import public_writer_graph
from scripts.dr_reset_timon_writer_reconcile import reconcile
from tests.dr_reset.test_public_writer import pilot,WriterFake
from tests.dr_reset.test_writer_reconciliation import verifier
from tests.dr_reset.test_repo_review import call
from tests.dr_reset.test_timon_repo import register


def bound(pilot):
    repo,h,receiver,plan,c,*tail=pilot
    gp,c=public_writer_graph(c)
    g=call(h,'owner','mission-graph-plan',gp)['graph']
    assert g==c['graph']
    b=(repo,h,receiver,plan,c,*tail)
    cd,effect,sub=register(b)
    return b,g,effect,sub


def query(h,g):
    return call(h,'owner','mission-graph-status',{'store':h.ledger.store_id,'graph':g})


def test_bound_graph_unknown_reconciles_one_writer_not_respawn(pilot,tmp_path):
    b,g,effect,sub=bound(pilot)
    repo,h,receiver,plan,c,before,after,*_=b
    assert next_turn(query(h,g))['action']=='REQUEST_RECONCILE'
    fake=WriterFake(plan,before,after)
    request=h.sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']})
    receipt=receiver.run(request,sub,fake)
    assert fake.launches==1
    assert call(h,'broker','unknown',{'effect':effect,'operation':sub['operation']})=='UNKNOWN_AFTER_SEND'
    assert query(h,g)['state']=='HOLD_UNKNOWN'
    with pytest.raises(Denied,match='no respawn'):receiver.run(request,sub,fake)
    out=tmp_path/'recover';out.mkdir(mode=0o700)
    calls=[]
    result=reconcile(h.kernel,receiver.filename,effect,repo/'.git',out,h.sign,verify=verifier(b,calls))
    assert result['verdict']=='PASS' and result['new_model_calls']==0 and fake.launches==1 and len(calls)==1
    assert query(h,g)['state']=='TERMINAL_PASS'
    assert h.sql("select count(*) from events where kind='SUBMITTING'")[0][0]==1


def test_graph_stop_after_submit_fences_real_receiver_gate(pilot):
    b,g,effect,sub=bound(pilot)
    _,h,receiver,plan,c,before,after,*_=b
    fake=WriterFake(plan,before,after)
    stop=call(h,'owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':g})
    assert stop['state']=='STOPPED_LOCAL' and stop['provider_cancel']=='NOT_CONFIRMED'
    request=h.sign('broker','receiver-send',{'effect':effect,'operation':sub['operation']})
    with pytest.raises(Denied,match='mission stopped'):receiver.run(request,sub,fake)
    assert fake.launches==0 and fake.stops==1
    assert receiver.lookup(sub['operation']) is None
    assert call(h,'broker','unknown',{'effect':effect,'operation':sub['operation']})=='UNKNOWN_AFTER_SEND'
    assert next_turn(query(h,g))['action']=='REQUEST_RECONCILE'
    with pytest.raises(Denied,match='no respawn'):receiver.run(request,sub,fake)
    assert fake.launches==0


def test_review_plan_cannot_rebind_graph_to_gain_extra_writer_attempt(pilot):
    b,g,effect,sub=bound(pilot)
    _,h,_,plan,c,*_=b
    # The signed review plan already binds exactly one writer contract.
    legacy={k:v for k,v in c.items() if k not in ('graph','graph_node')}
    with pytest.raises(Denied,match='one writer contract'):call(h,'owner','contract',legacy)
    gp,other=public_writer_graph({**legacy,'expires':169})
    call(h,'owner','mission-graph-plan',gp)
    with pytest.raises(Denied,match='one writer contract'):call(h,'owner','contract',other)
    assert h.sql("select count(*) from events where kind='SUBMITTING'")[0][0]==1
