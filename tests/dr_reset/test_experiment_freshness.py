"""B19 fail-closed temporal provenance reference; no live market data."""
import pytest
from core.vnext_authority import Denied,digest
from core.vnext_experiment import validate,HISTORICAL_DATASETS
from core.vnext_graph_scheduler import next_turn
from tests.dr_reset.test_reference_kernel import Harness
from tests.dr_reset.test_repo_review import call
from tests.dr_reset.test_experiment_adapter import experiment,complete,freeze
from tests.dr_reset.test_mission_graph import claim,status

def fresh(h,name,offset=0,oos=2000,lookback=10,other_sha=False):
    parts=[{'role':'is','start':0,'end':60,'sha256':'3'*64},{'role':'validation','start':60,'end':80,'sha256':'4'*64},{'role':'oos','start':80,'end':100,'sha256':digest({'other':name}) if other_sha else '5'*64}]
    return experiment(h,name,mode='fresh-offline',partitions=parts,coverage={'series':'test.market.instrument.10s','bar_seconds':10,'lookback_seconds':lookback,'label_horizon_seconds':10,
           'intervals':[{'role':'is','start':100+offset,'end':700+offset},{'role':'validation','start':1000+offset,'end':1200+offset},{'role':'oos','start':oos,'end':oos+200}]})

def st(h,f):return call(h,'owner','experiment-status',{'store':h.ledger.store_id,'experiment':f[1]})
def attest(h,f,**edits):
    return call(h,'oracle','experiment-coverage',{'store':h.ledger.store_id,'experiment':f[1],'coverage_sha256':digest(f[3]['coverage']),'inventory_sha256':st(h,f)['inventory_sha256'],'evidence_sha256':'a'*64,'complete':True,**edits})
def exposed(h,start,end):
    return call(h,'oracle','experiment-exposure',{'store':h.ledger.store_id,'series':'test.market.instrument.10s','start':start,'end':end,'evidence_sha256':'b'*64})
def is_pass(h,f):
    complete(h,f,'compile');complete(h,f,'signal');return complete(h,f,'is')

def test_historical_even_is_pass_cannot_freeze_or_validation(tmp_path):
    h=Harness(tmp_path,anchored=True);f=experiment(h,mode='historical-is-only');p=is_pass(h,f)
    with pytest.raises(Denied,match='IS-only'):freeze(h,f,p['proof'])
    with pytest.raises(Denied,match='IS-only'):claim(h,f[2]['validation'])
    assert st(h,f)['freshness']=='HISTORICAL_ONLY'

def test_fresh_attestation_required_and_coverage_one_use(tmp_path):
    h=Harness(tmp_path,anchored=True);f=fresh(h,'first');p=is_pass(h,f)
    assert st(h,f)['freshness']=='UNKNOWN'
    assert next_turn(status(h,f[0]))['action']=='REQUEST_COVERAGE_ATTESTATION'
    with pytest.raises(Denied,match='coverage attestation'):freeze(h,f,p['proof'])
    with pytest.raises(Denied,match='complete'):attest(h,f,complete=False)
    attest(h,f);assert st(h,f)['freshness']=='ATTESTED_REFERENCE'
    freeze(h,f,p['proof']);complete(h,f,'validation');assert claim(h,f[2]['oos'],name='oos-first')=='CLAIMED'
    call(h,'owner','mission-graph-stop',{'store':h.ledger.store_id,'graph':f[0]})
    second=fresh(h,'other-packaging',oos=2190,other_sha=True)
    assert second[3]['partitions'][2]['sha256']!=f[3]['partitions'][2]['sha256']
    with pytest.raises(Denied,match='overlaps'):attest(h,second)
    assert st(h,second)['freshness']=='BLOCKED_OVERLAP'
    assert h.sql("SELECT count(*) FROM events WHERE kind='EXPERIMENT_COVERAGE_RESERVED'")[0][0]==1

def test_prior_exposure_in_lookback_and_label_horizon(tmp_path):
    h=Harness(tmp_path,anchored=True);f=fresh(h,'first');exposed(h,1990,2000)
    with pytest.raises(Denied,match='overlaps'):attest(h,f)
    (tmp_path/'new').mkdir();h2=Harness(tmp_path/'new',anchored=True);f2=fresh(h2,'second');exposed(h2,2200,2210)
    with pytest.raises(Denied,match='overlaps'):attest(h2,f2)

def test_inventory_change_invalidates_before_dispatch(tmp_path):
    h=Harness(tmp_path,anchored=True);f=fresh(h,'first');p=is_pass(h,f);attest(h,f);freeze(h,f,p['proof']);complete(h,f,'validation')
    exposed(h,3000,3010)
    with pytest.raises(Denied,match='inventory changed'):claim(h,f[2]['oos'])
    attest(h,f);assert claim(h,f[2]['oos'])=='CLAIMED'
    exposed(h,2000,2010)
    with pytest.raises(Denied,match='overlaps'):h.send()
    assert h.sql("SELECT count(*) FROM events WHERE kind='EXPERIMENT_COVERAGE_RESERVED'")[0][0]==1

def test_protected_partition_overlap_and_false_cardinality(tmp_path):
    h=Harness(tmp_path,anchored=True);f=fresh(h,'first');c=f[3]['coverage']
    for start,end in [(710,910),(1000,1190)]:
        p={**f[3],'coverage':{**c,'intervals':[c['intervals'][0],{'role':'validation','start':start,'end':end},c['intervals'][2]]}}
        with pytest.raises(Denied):validate(p)


def test_known_public_data_digest_cannot_be_relabelled(tmp_path):
    h=Harness(tmp_path,anchored=True);f=fresh(h,'first')
    with pytest.raises(Denied,match='known public historical'):validate({**f[3],'dataset_sha256':next(iter(HISTORICAL_DATASETS))})

def test_owner_cannot_attest_and_other_plan_exposure_blocks(tmp_path):
    h=Harness(tmp_path,anchored=True);f=fresh(h,'first');p=is_pass(h,f)
    b={'store':h.ledger.store_id,'experiment':f[1],'coverage_sha256':digest(f[3]['coverage']),'inventory_sha256':st(h,f)['inventory_sha256'],'evidence_sha256':'a'*64,'complete':True}
    with pytest.raises(Denied):call(h,'owner','experiment-coverage',b)
    attest(h,f);freeze(h,f,p['proof']);complete(h,f,'validation')
    # A later registered plan reserves its declared training coverage even
    # before any worker is dispatched. Its IS overlaps this holdout.
    fresh(h,'later-training',offset=1900,oos=4000,other_sha=True)
    with pytest.raises(Denied,match='overlaps'):claim(h,f[2]['oos'])
    assert h.sql("SELECT count(*) FROM events WHERE kind='EXPERIMENT_COVERAGE_RESERVED'")[0][0]==0

def test_half_open_protected_endpoint_not_overlap(tmp_path):
    h=Harness(tmp_path,anchored=True);f=fresh(h,'first')
    exposed(h,1980,1990);exposed(h,2210,2220)
    assert attest(h,f)['authority']=='NONE'
