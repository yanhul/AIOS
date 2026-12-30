"""L2 bounded real-code writer proposal, not generic code or effect authority.

B11 binds a behavioral acceptance suite before a single public-file edit.
Unlike B9's exact-byte canary, actual output bytes are identified after the
scoped Timon agent stops. A separate B8 review decides PASS or FAIL.
"""
import ast
import hashlib
import json
import os
import stat
from core.vnext_authority import (Denied,canonical,digest,REPO_CODE_CAPABILITY,
    REPO_CODE_PATH,REPO_CODE_TARGET,REPO_CODE_INPUT)
from core.vnext_git_capture import Capture
from core.vnext_repo_review import validate_plan
from core.vnext_timon_stage import TimonCLI,TimonProposalReceiver,MODEL
from core.vnext_timon_repo import _assemble_single,sha

MAX_CODE=16*1024
PROMPT=("Fix only candidate.py, a public AIOS IPC module. recv_frame currently accepts JSON finite-looking "
        "numbers such as 1e309 that Python converts into infinity. Reject all nonfinite floating-point "
        "values including overflow in nested objects and arrays by raising IPCError, while preserving "
        "normal finite JSON floats including large finite numbers and underflow, existing duplicate-key, "
        "NaN/Infinity, UTF-8, framing and size behavior. Keep all other definitions and imports unchanged; "
        "you may add import math, and helper logic inside recv_frame. Do not modify other files, "
        "commit, push, fetch, call other agents or read outside the workspace. Implement the fix yourself.")


def public_input(git_dir,plan):
    validate_plan(plan)
    if plan["repo"]!="yanhul/AIOS" or plan["scope"]!=[{"path":REPO_CODE_PATH,"op":"modify"}]:
        raise Denied("only fixed public IPC code pilot")
    reader=Capture(git_dir);tree,_=reader.commit(plan["base_commit"])
    if tree!=plan["base_tree"]:raise Denied("wrong actual base tree")
    fact=reader.inventory(tree).get(REPO_CODE_PATH)
    if fact is None or fact["mode"]!="100644":raise Denied("missing regular public IPC module")
    data=reader.object(fact["blob"],"blob")
    if not 0<len(data)<=MAX_CODE or sha(data)!=REPO_CODE_INPUT:raise Denied("public code not the pinned original defect input")
    return data


def validate_code_scope(before,data):
    """Non-executing structural scope, plus independent execution still required."""
    if type(data) is not bytes or not 0<len(data)<=MAX_CODE or data==before:
        raise Denied("empty/unchanged or oversized code proposal")
    def split(raw):
        try:tree=ast.parse(raw.decode('utf-8'))
        except (SyntaxError,ValueError,UnicodeError) as exc:raise Denied("invalid Python proposal") from exc
        others=[];func=[];math=0
        for n in tree.body:
            if isinstance(n,ast.Import) and len(n.names)==1 and n.names[0].name=='math' and n.names[0].asname is None:
                math+=1
            elif isinstance(n,ast.FunctionDef) and n.name=='recv_frame':func.append(n)
            else:others.append(ast.dump(n,include_attributes=False))
        if len(func)!=1 or math>1:raise Denied("invalid scoped IPC function")
        f=func[0]
        if f.decorator_list:raise Denied("unexpected recv_frame decorator")
        return others,ast.dump(f.args,include_attributes=False),ast.dump(f,include_attributes=False)
    old,new=split(before),split(data)
    if old[:2]!=new[:2] or old[2]==new[2]:raise Denied("proposal modifies code outside recv_frame or is no-op")
    return data


def acceptance_suite():
    """Externally expected output for real recv_frame, not a writer test report.

    Each case starts an isolated interpreter in Orchestra. The actual function
    return or exact IPCError is observed; candidate stdout extras fail.
    """
    driver=("import io,struct,json,sys;sys.path.insert(0,'/work');"
            "from core.vnext_ipc import recv_frame,IPCError\n"
            "raw=bytes.fromhex(sys.argv[1])\n"
            "class S:\n def __init__(self): self.f=io.BytesIO(struct.pack('!I',len(raw))+raw)\n def recv(self,n): return self.f.read(n)\n"
            "try: value=recv_frame(S())\nexcept IPCError: print('REJECT')\n"
            "else: print(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=True))\n")
    data=[('positive-overflow',b'1e309','REJECT'),('negative-overflow',b'-9e999','REJECT'),
          ('nested-overflow',b'{"a":[1,{"b":2e900}]}','REJECT'),('negative-nested',b'[[[-3.7e500]]]','REJECT'),
          ('finite-large',b'1e308','1e+308'),('finite-negative',b'-1e308','-1e+308'),
          ('finite-mixed',b'{"s":"1e999","v":[1,0.25,-3.5,true,null]}','{"s":"1e999","v":[1,0.25,-3.5,true,null]}'),
          ('underflow',b'-1e-999','-0.0'),('nan',b'NaN','REJECT'),('infinity',b'{"f":Infinity}','REJECT'),
          ('duplicate',b'{"a":1,"a":2}','REJECT'),('invalid-utf8',b'"\xff"','REJECT'),
          ('syntax',b'{"a":','REJECT'),('integer',b'123456789012345678901234567890','123456789012345678901234567890')]
    return json.dumps({'cases':[{'id':i,'argv':['/usr/bin/python3','-I','-B','-c',driver,raw.hex()],
        'expected_stdout':expect+'\n','timeout_s':15} for i,raw,expect in data]},sort_keys=True,separators=(',',':')).encode()


class RepoCodeCLI(TimonCLI):
    def __init__(self,repo,state,workspace,private_home,*,git_dir,plan):
        super().__init__(repo,state,workspace,private_home)
        self.plan=validate_plan(plan);self.before=public_input(git_dir,plan)

    def prepare(self,sub):
        self.preflight()
        if (sub['capability'],sub['target'],sub['review_id'],sub['proposal_input'],sub['source'])!=(
                REPO_CODE_CAPABILITY,REPO_CODE_TARGET,digest(self.plan),sha(self.before),sha(acceptance_suite())) or sub['source']!=self.plan['suite']:
            raise Denied('code input or acceptance plan mismatch')
        self.workspace.mkdir(mode=0o700,exist_ok=True)
        if list(self.workspace.iterdir()):raise Denied('workspace not fresh')
        self._git('init','-qb','main');(self.workspace/'candidate.py').write_bytes(self.before)
        self._git('add','candidate.py')
        self._git('-c','user.name=AIOS public code fixture','-c','user.email=fixture@example.invalid','commit','-qm','public code')
        base=self._git('rev-parse','HEAD');self.git_metadata=self._git_metadata(base)
        (self.home/'fixture-baseline.json').write_text(canonical({'base':base,'git_metadata':self.git_metadata}))
        self.agent='aios-dr-reset-'+sub['operation'][:12]
        result=self._run([self.cli,'agent','create',self.agent,'--role','coder','--backend','opencode',
            '--model',MODEL,'--cwd',self.workspace,'--permission-mode','acceptEdits',
            '--no-account-connectors','true','--excluded-mcp-servers','instabox,open-computer-use'],data=PROMPT.encode())
        self.created=True;json.loads(result.stdout);return base

    def observe(self,mission,base):
        evidence=self._observe_turn(mission)  # also confirms scoped stop
        if {x.name for x in self.workspace.iterdir()}!={'.git','candidate.py'} or self._git_metadata(base)!=self.git_metadata:
            raise Denied('unexpected files or Git metadata changes')
        if self._git('rev-parse','HEAD')!=base or self._git('--no-optional-locks','status','--porcelain','--untracked-files=all')!='M candidate.py' or self._git('remote'):
            raise Denied('unexpected Git or workspace changes')
        p=self.workspace/'candidate.py';fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            info=os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or not 0<info.st_size<=MAX_CODE:
                raise Denied('unsafe code proposal artifact')
            with os.fdopen(fd,'rb',closefd=False) as f:data=f.read(MAX_CODE+1)
            after=os.fstat(fd)
            if (info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) or len(data)!=info.st_size:
                raise Denied('code artifact changed during read')
        finally:os.close(fd)
        validate_code_scope(self.before,data)
        return data,{**evidence,'mission':mission,'review_id':digest(self.plan),
                     'source_base_commit':self.plan['base_commit'],'workspace_base_commit':base,
                     'input_sha256':sha(self.before),'artifact_sha256':sha(data),
                     'git_verification':'exact-inventory+opencode-marker'}


class RepoCodeReceiver(TimonProposalReceiver):
    capability=REPO_CODE_CAPABILITY
    def launch_gate(self,request):
        return self.kernel.repo_code_proposal_gate(request,self.receiver,self.instance)
    def _store_proposal(self,sub,data,proof):
        if type(data) is not bytes or not 0<len(data)<=MAX_CODE or sha(data)==sub['proposal_input'] or sha(data)!=proof['artifact_sha256'] or proof['review_id']!=sub['review_id']:
            raise Denied('actual code artifact mismatch')
        return self._commit_proposal(sub,data,proof)
    def reconcile_existing(self,*_):
        raise Denied('code pilot does not replay an uncertain operation')


def assemble_code_candidate(source_git_dir,output_git_dir,plan,data):
    before=public_input(source_git_dir,plan);validate_code_scope(before,data)
    return _assemble_single(source_git_dir,output_git_dir,plan,data,REPO_CODE_PATH)


def read_stopped_code_rejection(client,mission,operation):
    """Read a proven stopped B11 extra-cache rejection; never clean or import it."""
    import re
    import sqlite3
    import tempfile
    import py_compile
    from core.vnext_timon_stage import MISSION,TIMON_SHA,TIMON_TREE,verify_timon_evidence,read_durable_timon_mission,verify_durable_timon_results
    if type(mission) is not str or not MISSION.fullmatch(mission) or not re.fullmatch('[0-9a-f]{64}',operation):
        raise Denied('invalid stopped code operation')
    agent='aios-dr-reset-'+operation[:12]
    if client._git('rev-parse','HEAD',cwd=client.repo)!=TIMON_SHA or client._git('rev-parse','HEAD^{tree}',cwd=client.repo)!=TIMON_TREE:
        raise Denied('wrong pinned Timon CLI')
    client._git('diff','--quiet','HEAD',cwd=client.repo)
    result=json.loads(client._run([client.cli,'status',mission],timeout=20).stdout)
    if (result.get('agent_name'),result.get('backend_override'),result.get('model_override'))!=(agent,'opencode',MODEL):
        raise Denied('wrong stopped code mission route or agent')
    lines=[];stops=[]
    for log in sorted((client.state/'tmp').glob('daemon-*.log')):
        with log.open(errors='replace') as f:
            for line in f:
                if f'[strict-route:{mission[:8]}]' in line:lines.append(line.rstrip('\n'))
                if f'[stop] agent {agent} by daemon:' in line:stops.append(line.rstrip('\n'))
    if len(stops)!=1:raise Denied('missing unique scoped stop')
    with sqlite3.connect((client.state/'timon.db').as_uri()+'?mode=ro',uri=True) as db:
        db.execute("BEGIN")
        row=read_durable_timon_mission(db,mission,agent=agent,phase="historical",result=result)
        evidence=verify_timon_evidence(result,mission,lines,row[0],stopped_after=stops[0],persisted_reason=row[2])
        verify_durable_timon_results(db,mission,result=result,stopped_after=stops[0])
    live=json.loads((client.home/'turn-evidence.json').read_text())
    for k in ('mission','route','route_digest','free_only','turn_complete','total_cost_usd'):
        if live.get(k)!=(mission if k=='mission' else evidence[k]):raise Denied('prior live code proof mismatch')
    if live.get('turn_proof')!='live-turn-complete' or not re.fullmatch('[0-9a-f]{64}',live.get('result_digest','')):
        raise Denied('missing live code proof')
    baseline=json.loads((client.home/'fixture-baseline.json').read_text());base=baseline['base']
    if not re.fullmatch('[0-9a-f]{40}',base) or client._git_metadata(base)!=baseline['git_metadata']:
        raise Denied('workspace metadata differs from trusted baseline')
    # Exactly one known generated cache. Any other unexpected file stays UNKNOWN.
    ws=client.workspace;cache_dir=ws/'__pycache__';cache=cache_dir/'candidate.cpython-313.pyc'
    if {p.name for p in ws.iterdir()}!={'.git','candidate.py','__pycache__'} or not stat.S_ISDIR(cache_dir.lstat().st_mode) or {p.name for p in cache_dir.iterdir()}!={cache.name}:
        raise Denied('other or unsafe workspace entries')
    if client._git('rev-parse','HEAD')!=base or client._git('remote') or client._git('--no-optional-locks','status','--porcelain','--untracked-files=all')!='M candidate.py\n?? __pycache__/candidate.cpython-313.pyc':
        raise Denied('unexpected stopped Git state')
    if client._run(['git','-C',ws,'show','HEAD:candidate.py']).stdout!=client.before:
        raise Denied('wrong public code baseline')
    def bounded(p,limit):
        fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or not 0<st.st_size<=limit:raise Denied('unsafe rejected artifact')
            with os.fdopen(fd,'rb',closefd=False) as f:raw=f.read(limit+1)
            after=os.fstat(fd)
            if len(raw)!=st.st_size or (st.st_ino,st.st_mtime_ns,st.st_ctime_ns,st.st_size)!=(after.st_ino,after.st_mtime_ns,after.st_ctime_ns,after.st_size):raise Denied('artifact changed during read')
            return raw
        finally:os.close(fd)
    source=ws/'candidate.py';data=bounded(source,MAX_CODE);cache_bytes=bounded(cache,65536)
    validate_code_scope(client.before,data)
    # Compile only into fresh private controller scratch; never load candidate bytecode.
    from pathlib import Path
    with tempfile.TemporaryDirectory(dir=client.home) as d:
        canary=Path(d)/'reproduced.pyc';py_compile.compile(str(source),cfile=str(canary),doraise=True)
        if bounded(canary,65536)!=cache_bytes:raise Denied('cache not reproducible from actual source')
    if bounded(source,MAX_CODE)!=data or bounded(cache,65536)!=cache_bytes or client._git_metadata(base)!=baseline['git_metadata']:
        raise Denied('stopped workspace changed')
    proof={**evidence,'mission':mission,'review_id':digest(client.plan),'source_base_commit':client.plan['base_commit'],
           'workspace_base_commit':base,'input_sha256':sha(client.before),'suite_sha256':client.plan['suite'],
           'actual_sha256':sha(data),'cache_sha256':sha(cache_bytes),'live_result_digest':live['result_digest'],
           'git_verification':'source-plus-quarantined-cache','reason':'EXTRA_WORKSPACE_ARTIFACT'}
    return data,cache_bytes,proof


def reconcile_code_rejected(receiver,sub,client):
    """Separate negative evidence only: original B11 is never admitted."""
    import sqlite3
    from core.vnext_authority import VERSION
    if sub['capability']!=REPO_CODE_CAPABILITY or sub['receiver_instance']!=receiver.instance:raise Denied('wrong rejected code receiver')
    op=sub['operation']
    with sqlite3.connect(receiver.filename.as_uri()+'?mode=ro',uri=True) as db:
        row=db.execute('SELECT mission,state FROM timon_attempts WHERE operation=?',(op,)).fetchone()
    if row is None or row[1] not in ('UNKNOWN','REJECTED') or not row[0] or receiver.lookup(op) is not None:
        raise Denied('missing eligible unknown code writer operation')
    data,cache,proof=read_stopped_code_rejection(client,row[0],op)
    if (proof['review_id'],proof['input_sha256'],proof['suite_sha256'],proof['actual_sha256'],proof['cache_sha256'])!=(sub['review_id'],sub['proposal_input'],sub['source'],sha(data),sha(cache)):
        raise Denied('rejected code identity mismatch')
    body={'store':sub['store'],'effect':sub['effect'],'operation':op,'submission':digest(sub),'receiver_instance':receiver.instance,
          'outcome':'OBSERVED_REJECTED','proposal':proof,'evidence':digest({'operation':op,'submission':sub,'proposal':proof,'outcome':'OBSERVED_REJECTED'})}
    env={'signer':receiver.receiver,'kind':'repo-code-rejected-receipt','body':body}
    receipt={**env,'signature':receiver.key.sign(canonical({'version':VERSION,**env}).encode()).hex()}
    with sqlite3.connect(receiver.filename) as db:
        db.execute('CREATE TABLE IF NOT EXISTS rejected_code_artifacts(operation TEXT PRIMARY KEY,submission TEXT NOT NULL,data BLOB NOT NULL,cache BLOB NOT NULL,receipt TEXT NOT NULL)')
        prior=db.execute('SELECT submission,data,cache,receipt FROM rejected_code_artifacts WHERE operation=?',(op,)).fetchone()
        if prior is not None:
            if prior!=(canonical(sub),data,cache,canonical(receipt)):raise Denied('conflicting negative code evidence')
            return receipt
        changed=db.execute("UPDATE timon_attempts SET state='REJECTED' WHERE operation=? AND mission=? AND state='UNKNOWN'",(op,row[0])).rowcount
        if changed!=1:raise Denied('rejected code writer state changed')
        db.execute('INSERT INTO rejected_code_artifacts VALUES(?,?,?,?,?)',(op,canonical(sub),data,cache,canonical(receipt)))
    return receipt


def independently_observe_code_rejection(kernel,receiver_db,sub,receipt,client):
    import sqlite3
    from pathlib import Path
    signer,body,signed=kernel._signed(receipt,'receiver','repo-code-rejected-receipt')
    if signer!=sub['receiver'] or body['operation']!=sub['operation']:raise Denied('wrong rejected code receiver evidence')
    data,cache,proof=read_stopped_code_rejection(client,body['proposal']['mission'],sub['operation'])
    with sqlite3.connect(Path(receiver_db).as_uri()+'?mode=ro',uri=True) as db:
        row=db.execute('SELECT submission,data,cache,receipt FROM rejected_code_artifacts WHERE operation=?',(sub['operation'],)).fetchone()
    if row!=(canonical(sub),data,cache,canonical(signed)) or body['proposal']!=proof or sha(data)!=proof['actual_sha256'] or sha(cache)!=proof['cache_sha256']:
        raise Denied('independent rejected code artifact evidence mismatch')
    return {'effect':sub['effect'],'rejection':signed,'actual_sha256':sha(data),'result':'FAIL'}
