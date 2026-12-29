"""B17 diagnostic partition and pinned source contracts, no provider/OOS."""
from pathlib import Path
import pytest
from core.vnext_authority import Denied
from core.vnext_git_capture import Capture
from scripts import dr_reset_try_is_diagnostic as d
from tests.dr_reset.test_repo_review import git,commit


def test_split_exact_bytes_is_only(monkeypatch):
    raw=b'timestamp,open,high,low,close,volume\na\nb\nc\nd\ne\n'
    monkeypatch.setattr(d,'DATA_SHA',d.sha(raw));monkeypatch.setattr(d,'BARS',5);monkeypatch.setattr(d,'IS_END',2);monkeypatch.setattr(d,'VAL_END',4)
    parts,is_bytes=d.split_data(raw)
    assert is_bytes==b'timestamp,open,high,low,close,volume\na\nb\n'
    assert parts[0]['sha256']==d.sha(is_bytes) and len({p['sha256'] for p in parts})==3
    assert [(p['start'],p['end']) for p in parts]==[(0,2),(2,4),(4,5)]
    with pytest.raises(Denied,match='wrong historical'):d.split_data(raw+b'x')


def test_only_selected_git_objects(tmp_path):
    repo=tmp_path/'repo';repo.mkdir();git(repo,'init','-q');(repo/'engine').mkdir();(repo/'engine/a.py').write_text('x=1\n');(repo/'private.txt').write_text('not included')
    base=commit(repo);r=Capture(repo/'.git');out=d.selected_files(r,base,['engine'])
    assert set(out)=={'engine/a.py'} and out['engine/a.py'][1]==b'x=1\n'

@pytest.mark.parametrize('metrics,expected',[({'trade_count':0,'total_return':0,'profit_factor':None,'max_drawdown':0},False),({'trade_count':218,'total_return':-.527,'profit_factor':.61,'max_drawdown':.55},False),({'trade_count':20,'total_return':0,'profit_factor':1.05,'max_drawdown':.30},True)])
def test_independently_derive_historical_diagnostic_comparison(metrics,expected):assert d.diagnostic_gate(metrics)==expected

@pytest.mark.parametrize('metrics',[{'trade_count':True,'total_return':0,'profit_factor':1.1,'max_drawdown':0},{'trade_count':20,'total_return':float('nan'),'profit_factor':1.1,'max_drawdown':0}])
def test_diagnostic_gate_rejects_invalid_metrics(metrics):
    with pytest.raises(Denied):d.diagnostic_gate(metrics)


def test_builds_exact_domain_graph_before_sandbox():
    from core.vnext_mission import validate_plan,template
    from core.vnext_experiment import STAGES,stage_subject
    plan={'store':'a'*64,'graph':'b'*64,'repo':'yanhul/try','code_commit':'1'*40,'code_tree':'2'*40,'dataset_sha256':'d'*64,'feature_manifest_sha256':'e'*64,'protocol_sha256':'f'*64,'cost_model_sha256':'1'*64,'candidate_sha256':'2'*64,'oracle':'oracle','expires':600,
          'partitions':[{'role':'is','start':0,'end':60,'sha256':'3'*64},{'role':'validation','start':60,'end':80,'sha256':'4'*64},{'role':'oos','start':80,'end':100,'sha256':'5'*64}]}
    graph,contracts=d.graph_inputs(plan['store'],468,plan,100);validate_plan(graph)
    assert set(contracts)==set(STAGES)
    assert all(c['source']==stage_subject(plan,n) for n,c in contracts.items())
    assert all(n['template_sha256']==template(contracts[n['id']]) for n in graph['nodes'])
