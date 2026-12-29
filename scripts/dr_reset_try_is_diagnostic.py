#!/usr/bin/env python3
"""B17 real public TRY historical IS diagnostic via AIOS domain graph.

Read exact public pinned Git objects, create an IS-only workspace, run the
pinned deterministic TRY engine under the existing strict Orchestra sandbox.
Two historical diagnostic cases, not candidate search or viability claims.
No valuation/trading API, provider, validation/OOS execution or publication.
The authority effects here remain model-free local counters; the independent
oracle records separately observed domain evidence. No production deployment.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import sys
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Kernel,Principal,Denied,canonical,digest,CAPABILITY,MANIFEST,POLICY
from core.vnext_anchor import FixtureAnchor
from core.vnext_ledger import Ledger
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_git_capture import Capture
from core.vnext_experiment import DOMAIN,STAGES,DEPS,stage_subject,validate
from core.vnext_graph_scheduler import next_turn
from core.vnext_mission import template
from scripts.dr_reset_repo_verify import manifest,extract_orchestra,bounded_file

TRY_COMMIT='cfe92d7efc6ee399cb0c63d67db80934f029f95f'
DATA_SHA='69959f8163ba2124b87f4536128f04026df3140d61080f8a2b9b4d6a6286379b'
DATA_PATH='data/BTCUSDT_1h.csv';BARS=3624;IS_END=2174;VAL_END=2899
CANDIDATES=(468,471)
METRICS=('trade_count','total_return','profit_factor','max_drawdown')
DRIVER=r'''import json,sys,hashlib
from pathlib import Path
sys.path.insert(0,'/work')
from engine.backtest import load_bars
from engine.hypothesis_research import prepare_split,evaluate_prepared_split
from engine.autonomous_evaluator import discovered_predicate,mechanism_predicate,EVALUATION_SPEC,EVENT_MECHANISMS
from engine.hypotheses import HYPOTHESES
from research.cost_model import DEFAULT_COST_MODEL
from research.validation_policy import validation_gate
stage=sys.argv[1]; p=Path('/work/candidate.json');raw=p.read_bytes();c=json.loads(raw)
h=c['hypothesis_id'];spec=c.get('discovery_spec') or {}
if h=='mechanism_family':
 f=spec['mechanism_family'];pred=mechanism_predicate(spec);universe='reference_event_ledger' if f in EVENT_MECHANISMS else 'all_bars'
elif h=='discovered_primitive':
 f='discovered_primitive';pred=discovered_predicate(spec);universe='all_bars'
else:
 f=None;pred=HYPOTHESES[h];universe='reference_event_ledger'
base={'stage':stage,'candidate_sha256':hashlib.sha256(raw).hexdigest(),'hypothesis':h,'family':f,'universe':universe}
if stage=='compile':out=base
elif stage in ('signal','is'):
 data=Path('/work/data/is.csv')
 if Path('/work/data/validation.csv').exists() or Path('/work/data/oos.csv').exists(): raise RuntimeError('non-IS input')
 bars=load_bars(data)
 if len(bars)!=2174:raise RuntimeError('wrong IS slice')
 prepared=prepare_split(bars,0,len(bars),candidate_universe=universe,candidate_family=f,candidate_spec=spec)
 out={**base,'bars':len(bars),'partition_sha256':hashlib.sha256(data.read_bytes()).hexdigest(),'candidate_trades':len(prepared.ledger),'accepted_signals':sum(bool(pred(ctx,t.direction.value)) for t,ctx in zip(prepared.ledger,prepared.contexts))}
 if stage=='is':
  r=evaluate_prepared_split(prepared,pred,EVALUATION_SPEC['stop_fraction'],EVALUATION_SPEC['reward_multiple'],cost_model=DEFAULT_COST_MODEL)
  m=r['metrics'];ok,reasons=validation_gate(m)
  out.update(metrics={k:m[k] for k in ('trade_count','total_return','profit_factor','max_drawdown')},diagnostic_same_gate=ok,reasons=reasons)
else:raise RuntimeError('stage not allowed')
print(json.dumps(out,sort_keys=True,separators=(',',':'),allow_nan=False))
'''


def sha(raw):return hashlib.sha256(raw).hexdigest()


def split_data(raw):
    if sha(raw)!=DATA_SHA:raise Denied('wrong historical diagnostic dataset')
    lines=raw.splitlines(keepends=True)
    if len(lines)!=BARS+1 or lines[0].strip()!=b'timestamp,open,high,low,close,volume':raise Denied('unexpected dataset rows or schema')
    parts=[];content={}
    for role,start,end in (('is',0,IS_END),('validation',IS_END,VAL_END),('oos',VAL_END,BARS)):
        data=lines[0]+b''.join(lines[1+start:1+end]);content[role]=data
        parts.append({'role':role,'start':start,'end':end,'sha256':sha(data)})
    if b''.join(lines)!=raw:raise Denied('dataset byte partition mismatch')
    return parts,content['is']


def diagnostic_gate(metrics):
    """Recompute the pinned historical validation-quality comparison on IS;
    diagnostic only, explicitly not a newly approved IS selection policy."""
    if type(metrics) is not dict or set(metrics)!=set(METRICS) or type(metrics['trade_count']) is not int or metrics['trade_count']<0:
        raise Denied('malformed diagnostic metrics')
    for k in ('total_return','profit_factor','max_drawdown'):
        v=metrics[k]
        if v is not None and (type(v) not in (int,float) or not math.isfinite(v)):raise Denied('invalid diagnostic metric')
    return (metrics['trade_count']>=20 and metrics['profit_factor'] is not None and metrics['profit_factor']>=1.05
            and metrics['total_return'] is not None and metrics['total_return']>=0.0
            and metrics['max_drawdown'] is not None and metrics['max_drawdown']<=0.30)


def selected_files(reader,commit,paths):
    """Read only explicitly listed source paths; verify actual Git object bytes."""
    raw=reader._git('ls-tree','-r','-z',commit,'--',*paths);files={}
    for item in raw.split(b'\0'):
        if not item:continue
        meta,name=item.split(b'\t',1);mode,kind,oid=meta.decode('ascii').split();name=name.decode('ascii')
        if mode!='100644' or kind!='blob' or name in files:raise Denied('unsafe or duplicate diagnostic source')
        p=Path(name)
        if p.is_absolute() or '..' in p.parts or '.git' in p.parts:raise Denied('unsafe diagnostic source path')
        if not any(name==allowed or name.startswith(allowed.rstrip('/')+'/') for allowed in paths):raise Denied('unexpected diagnostic path')
        files[name]=(oid,reader.object(oid,'blob'))
    return files


def inventory(root):
    rows={}
    for p in sorted(root.rglob('*')):
        if p.is_symlink():raise Denied('unexpected diagnostic symlink')
        if p.is_file():rows[str(p.relative_to(root))]=sha(p.read_bytes())
        elif not p.is_dir():raise Denied('unexpected diagnostic special file')
    return rows


def stage_snapshot(root,reader,bc):
    if bc not in CANDIDATES:raise Denied('unregistered historical diagnostic')
    tree,_=reader.commit(TRY_COMMIT)
    names=['engine','research/cost_model.py','research/validation_policy.py','research/family_registry.py',f'research/autonomous_candidates/BC{bc}.json',f'research/bc{bc}_validation_result.json',DATA_PATH]
    selected=selected_files(reader,TRY_COMMIT,names)
    required=set(names)-{'engine'}
    if not required<=set(selected):raise Denied('missing diagnostic inputs')
    workspace=root/'is-workspace';workspace.mkdir(mode=0o700)
    source_manifest={}
    for name,(oid,data) in sorted(selected.items()):
        if (name.startswith('engine/') and name.endswith('.py')) or name.startswith('research/') and name.endswith('.py'):
            p=workspace/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data);p.chmod(0o400)
            source_manifest[name]={'git_blob':oid,'sha256':sha(data)}
    parts,is_data=split_data(selected[DATA_PATH][1]);(workspace/'data').mkdir();(workspace/'data/is.csv').write_bytes(is_data);(workspace/'data/is.csv').chmod(0o400)
    candidate=selected[f'research/autonomous_candidates/BC{bc}.json'][1];(workspace/'candidate.json').write_bytes(candidate);(workspace/'candidate.json').chmod(0o400)
    # Controller reads ONLY historical IS fields; no historical validation/OOS bytes mounted.
    historical=json.loads(selected[f'research/bc{bc}_validation_result.json'][1])['IS']
    expected={'candidate_trades':historical['candidate_trades'],'accepted_signals':historical['accepted_signals'],'metrics':{k:historical['metrics'][k] for k in METRICS}}
    if {p.name for p in (workspace/'data').iterdir()}!={'is.csv'}:raise Denied('non-IS data in diagnostic workspace')
    return workspace,tree,parts,source_manifest,sha(candidate),expected,sha(selected['research/validation_policy.py'][1]),sha(selected['research/cost_model.py'][1])


def graph_inputs(store,bc,plan,now):
    templates={n:{'version':VERSION,'store':store,'owner':'owner','tenant':'public','project':'try-is-diagnostic','mission':'historical-BC'+str(bc),'node':n,'worker':'worker','issuer':'issuer','capability':CAPABILITY,'manifest':MANIFEST,'policy':POLICY,'receiver':'local','receiver_instance':None,'target':'counter','action':'increment','source':stage_subject(plan,n),'proposal_input':None,'oracle_suite':None,'oracle_runner':None,'cost_usd':0,'max_attempts':1,'expires':now+450} for n in STAGES}
    gp={'store':store,'tenant':'public','project':'try-is-diagnostic','name':'historical-BC'+str(bc),'domain':DOMAIN,'nodes':[{'id':n,'template_sha256':template(templates[n]),'deps':DEPS[n]} for n in sorted(STAGES)],'expires':now+600}
    return gp,templates


def run_one(root,reader,bc,runner,runner_pin):
    root.mkdir(mode=0o700);workspace,tree,parts,source_manifest,candidate,expected,policy_sha,cost_sha=stage_snapshot(root,reader,bc)
    before=inventory(workspace);(root/'input-manifest.json').write_text(json.dumps({'code':source_manifest,'workspace':before,'partitions':parts,'candidate':candidate,'expected_is':expected},sort_keys=True)+'\n')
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
    now=int(time.time());plan={'mode':'historical-is-only','store':ledger.store_id,'graph':'a'*64,'repo':'yanhul/try','code_commit':TRY_COMMIT,'code_tree':tree,'dataset_sha256':DATA_SHA,'feature_manifest_sha256':digest(source_manifest),
        'protocol_sha256':digest({'mode':'historical-IS-diagnostic-only','policy_sha256':policy_sha,'driver_sha256':sha(DRIVER.encode()),'runner':runner_pin,'historical_IS_metrics':expected,'stop_after':'is'}),'cost_model_sha256':cost_sha,'candidate_sha256':candidate,'partitions':parts,'oracle':'oracle','expires':now+500}
    gp,templates=graph_inputs(ledger.store_id,bc,plan,now)
    graph=call('owner','mission-graph-plan',gp)['graph'];plan['graph']=graph;validate(plan);experiment=call('owner','experiment-plan',plan)['experiment']
    contracts={n:{**c,'graph':graph,'graph_node':n} for n,c in templates.items()}
    for n,c in contracts.items():
        cd=call('owner','contract',c);permits['p-'+n]={'id':'p-'+n,'contract':cd,'worker':'worker','issuer_epoch':1,'permit_epoch':1,'expires':now+400}
    def status():return call('owner','mission-graph-status',{'store':ledger.store_id,'graph':graph})
    def claim(n):
        c=contracts[n];return call('worker','claim',{'contract':digest(c),'effect':kernel.effect_id(c)},permit=sign('issuer','permit',permits['p-'+n]))
    results=[];early=[]
    for n in ('validation','oos'):
        try:claim(n)
        except Denied:early.append(n)
        else:raise Denied('premature diagnostic holdout stage')
    for stage in ('compile','signal','is'):
        turn=next_turn(status())
        if turn['action']!='REQUEST_CLAIM' or turn['node']!=stage or claim(stage)!='CLAIMED':raise Denied('wrong diagnostic graph turn')
        effect=kernel.effect_id(contracts[stage]);kernel=reopen()
        if next_turn(status())['action']!='REQUEST_DISPATCH' or call('broker','send',{'effect':effect})!='OBSERVED':raise Denied('wrong diagnostic graph effect')
        with sqlite3.connect((root/'ledger.sqlite').as_uri()+'?mode=ro',uri=True) as db:
            receipt=json.loads(db.execute('SELECT receipt FROM effects WHERE id=?',(effect,)).fetchone()[0]);request=json.loads(db.execute('SELECT request FROM fixture_sends WHERE effect=?',(effect,)).fetchone()[0])
        if receipt!={'request':request,'observed':'fixture.counter.inserted'}:raise Denied('wrong independent gate fixture observation')
        if call('oracle','decision',{'effect':effect,'receipt':digest(receipt),'evidence':digest(request),'result':'PASS'})!='PASS':raise Denied('wrong gate fixture result')
        if next_turn(status())['action']!='REQUEST_DOMAIN_ORACLE':raise Denied('missing independent domain oracle turn')
        # Only read-only IS snapshot visible in no-network/no-proc trusted oracle sandbox.
        out=root/'oracle';result=runner.run(phase=stage,workspace=str(workspace),command=['/usr/bin/python3','-I','-B','-c',DRIVER,stage],out_dir=str(out),timeout=45,workspace_mode='ro',oracle_case=True)
        if not result.sandboxed or result.exit_code!=0 or result.timed_out or result.killed or not result.output_complete or inventory(workspace)!=before:
            raise Denied('inconclusive actual domain sandbox observation')
        stdout=bounded_file(out/stage/'stdout.log',1024*1024)
        if stdout!=result.stdout.encode():raise Denied('domain persisted stdout mismatch')
        actual=json.loads(stdout)
        if actual.get('stage')!=stage or actual.get('candidate_sha256')!=candidate:raise Denied('wrong actual diagnostic identity')
        if stage=='compile':passed=True
        else:
            if actual.get('partition_sha256')!=parts[0]['sha256'] or actual.get('bars')!=IS_END or actual.get('candidate_trades')!=expected['candidate_trades'] or actual.get('accepted_signals')!=expected['accepted_signals']:
                raise Denied('actual IS signal evidence differs from pinned history')
            if stage=='signal':passed=actual['accepted_signals']>0
            else:
                if actual.get('metrics')!=expected['metrics']:raise Denied('actual IS metrics differ from pinned history')
                passed=diagnostic_gate(actual['metrics'])
                if actual.get('diagnostic_same_gate') is not passed:raise Denied('actual diagnostic gate differs from independent recomputation')
        # The oracle signs actual observed bytes, not the candidate's self-assertion.
        proof={'stage':stage,'actual':actual,'stdout_sha256':sha(stdout),'sandboxed':True,'source_read_only':True,'source_unchanged':True,'runner':runner_pin,'expected_historical_IS':expected}
        proof_path=root/(stage+'-oracle.json');proof_path.write_text(canonical(proof)+'\n')
        with sqlite3.connect((root/'ledger.sqlite').as_uri()+'?mode=ro',uri=True) as db:decision=json.loads(db.execute('SELECT decision FROM effects WHERE id=?',(effect,)).fetchone()[0])
        evidence=call('oracle','experiment-stage',{'store':ledger.store_id,'experiment':experiment,'stage':stage,'effect':effect,'decision_sha256':digest(decision),'subject_sha256':stage_subject(plan,stage),'evidence_sha256':digest(proof),'outcome':'PASS' if passed else 'FAIL'})
        results.append({'stage':stage,'result':evidence['body']['outcome'],'evidence':evidence['proof'],'actual':actual});kernel=reopen()
        if not passed:break
    last=status();domain=call('owner','experiment-status',{'store':ledger.store_id,'experiment':experiment})
    if domain['frozen'] or domain['holdout_reserved'] or any(n['effect'] is not None and n['state']!='UNCLAIMED' for n in last['nodes'] if n['id'] in ('validation','oos')):raise Denied('diagnostic touched holdout stage')
    # Diagnostic mode cannot continue even if an old candidate happens to pass.
    call('owner','mission-graph-stop',{'store':ledger.store_id,'graph':graph})
    summary={'status':'HISTORICAL_IS_DIAGNOSTIC_ONLY','bc':bc,'exact_try_commit':TRY_COMMIT,'tree':tree,'dataset_sha256':DATA_SHA,'partition':parts[0],
             'graph':graph,'experiment':experiment,'early_admission_denied':early,'stages':results,'domain_before_stop':last['state'],'frozen':False,'holdout_reserved':False,'validation_calls':0,'oos_calls':0,'new_model_calls':0,'total_cost_usd':0,'authority':'NONE','production':'HOLD'}
    (root/'summary.json').write_text(json.dumps(summary,sort_keys=True)+'\n');return summary


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('root','try-git-dir','orchestra-git-dir','deps'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args(argv);os.umask(0o077);root=a.root
    if not root.is_absolute() or root.resolve(strict=True)!=root or root.stat().st_uid!=os.getuid() or root.stat().st_mode&0o077 or list(root.iterdir()):raise Denied('fresh private root required')
    reader=Capture(a.try_git_dir);tree,_=reader.commit(TRY_COMMIT)
    runner_pin=manifest(a.orchestra_git_dir,a.deps);src=root/'orchestra-source';src.mkdir(mode=0o700);extract_orchestra(a.orchestra_git_dir,src)
    if any(n=='orchestra' or n.startswith('orchestra.') for n in sys.modules):raise Denied('fresh oracle process required')
    sys.path.insert(0,str(src));os.environ.clear();os.environ.update({'PATH':'/usr/local/bin:/usr/bin:/bin','HOME':str(root),'LANG':'C.UTF-8','PYTHONDONTWRITEBYTECODE':'1','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','ORCHESTRA_ISOLATION':'strict'})
    from orchestra.core.isolation import SandboxRunner,kernel_sandbox_available
    if not kernel_sandbox_available():raise Denied('strict sandbox unavailable')
    runner=SandboxRunner({'isolation':{'mode':'strict'}},bundle_dir=str(root/'oracle-bundle'))
    out=[run_one(root/('BC'+str(bc)),reader,bc,runner,digest(runner_pin)) for bc in CANDIDATES]
    if manifest(a.orchestra_git_dir,a.deps)!=runner_pin:raise Denied('runner changed during diagnosis')
    (root/'summary.json').write_text(json.dumps(out,sort_keys=True)+'\n');print(json.dumps(out,sort_keys=True))
    return 0

if __name__=='__main__':raise SystemExit(main())
