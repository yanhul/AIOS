#!/usr/bin/env python3
"""B8 trusted oracle CLI: actual strict Orchestra review, then signed result.

Caller-provisioned immutable Git and dependency directories, private oracle
key and fresh run root only. No candidate-selected command, network or
publication. Run in a dedicated oracle process, never the server event loop.
"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Denied,canonical,digest,exact
from core.vnext_anchor import AnchorDenied
from core.vnext_git_capture import Capture,capture
from core.vnext_ipc import MAX_FRAME,IPCError,_object,_nonfinite
from core.vnext_repo_review import validate_plan,validate_observation
from core.vnext_repo_decision import (ORCHESTRA_COMMIT,ORCHESTRA_TREE,ORACLE_DIGEST,
                                     MAX_SUITE,suite_cases,runner_manifest,validate_decision)
from core.vnext_service import load_config,registry,request
from core.vnext_witness_ipc import verify_envelope

MAX_DEPS=128*1024*1024
MAX_DEP_FILES=8192
MAX_LOG=1024*1024


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def trusted_dir(value):
    p=Path(value)
    if not p.is_absolute() or p.resolve(strict=True)!=p or not p.is_dir():
        raise Denied("trusted directory must be absolute and non-symlink")
    return p


def bounded_file(p,limit):
    p=Path(p)
    if not p.is_absolute() or p.resolve(strict=True)!=p:
        raise Denied("unsafe trusted input path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size>limit:
            raise Denied("unsafe trusted input file")
        with os.fdopen(fd,"rb",closefd=False) as f:raw=f.read(limit+1)
        if len(raw)!=st.st_size or len(raw)>limit:
            raise Denied("trusted input changed during read")
        return raw
    finally:os.close(fd)


def dependency_inventory(path):
    root=trusted_dir(path)
    out=[];total=0
    for p in sorted(root.rglob("*")):
        st=p.lstat()
        if stat.S_ISDIR(st.st_mode):continue
        if not stat.S_ISREG(st.st_mode) or st.st_size>MAX_DEPS:
            raise Denied("unsafe dependency inventory entry")
        total+=st.st_size
        if total>MAX_DEPS or len(out)>=MAX_DEP_FILES:raise Denied("dependency inventory exceeds bound")
        out.append([str(p.relative_to(root)),st.st_size,sha(bounded_file(p,MAX_DEPS))])
    if not out:raise Denied("empty dependency inventory")
    return sha(json.dumps(out,separators=(",",":")).encode())


def orchestra_objects(git_dir):
    reader=Capture(git_dir)
    tree,_=reader.commit(ORCHESTRA_COMMIT)
    if tree!=ORCHESTRA_TREE:raise Denied("wrong Orchestra source tree")
    facts=reader.inventory(tree)
    h=hashlib.sha256()
    for name in ("trusted.py","isolation.py","sandbox_init.py"):
        entry=facts["orchestra/core/"+name]
        h.update(name.encode()+b"\0");h.update(reader.object(entry["blob"],"blob"))
    if h.hexdigest()!=ORACLE_DIGEST:raise Denied("wrong Orchestra evaluator")
    return reader,facts


def manifest(orchestra_git_dir,deps):
    orchestra_objects(orchestra_git_dir)
    return runner_manifest({
        "orchestra_commit":ORCHESTRA_COMMIT,"orchestra_tree":ORCHESTRA_TREE,
        "oracle_sha256":ORACLE_DIGEST,"dependency_inventory_sha256":dependency_inventory(deps),
        "adapter_sha256":sha(bounded_file(Path(__file__).resolve(),MAX_LOG)),
        "python_sha256":sha(bounded_file(Path("/usr/bin/python3").resolve(),32*MAX_LOG)),
    })


def extract_orchestra(git_dir,root):
    reader,facts=orchestra_objects(git_dir)
    for name,fact in facts.items():
        if not name.startswith("orchestra/"):continue
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True)
        with p.open("xb") as f:f.write(reader.object(fact["blob"],"blob"))
        p.chmod(0o500 if fact["mode"]=="100755" else 0o400)
    if (root/"orchestra").is_dir() is False:raise Denied("missing pinned verifier package")


def run_review(plan,observation,observation_proof,git_dir,orchestra_git_dir,deps,suite_path,root):
    """Trusted process drives verifier; only actual persisted evidence is returned."""
    validate_plan(plan);validate_observation(observation,plan)
    root=trusted_dir(root)
    st=root.stat()
    if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700 or list(root.iterdir()):
        raise Denied("fresh private review root required")
    deps=trusted_dir(deps);git_dir=trusted_dir(git_dir);orchestra_git_dir=trusted_dir(orchestra_git_dir)
    # Root cannot be nested in, or contain, a source/dependency directory.
    stores=[deps,git_dir,orchestra_git_dir]
    stores.extend(p.parent for p in (git_dir,orchestra_git_dir) if p.name==".git")
    if any(root==p or root in p.parents or p in root.parents for p in stores):
        raise Denied("review root overlaps source/dependency store")
    raw=bounded_file(suite_path,MAX_SUITE);cases=suite_cases(raw)
    runner=manifest(orchestra_git_dir,deps)
    if sha(raw)!=plan["suite"] or digest(runner)!=plan["runner"]:
        raise Denied("trusted suite/runner differs from signed plan")
    actual=capture(git_dir,plan,observation["candidate_commit"])
    if actual!=observation:raise Denied("actual immutable proposal differs")
    src=root/"orchestra-source";src.mkdir(mode=0o700)
    extract_orchestra(orchestra_git_dir,src)
    trusted_suite=root/"trusted-suite.json"
    with trusted_suite.open("xb") as f:f.write(raw)
    trusted_suite.chmod(0o400)
    # This import runs pinned control-plane bytes in the trusted process, not
    # candidate code. Candidate code is visible only via the readonly sandbox.
    if any(name=="orchestra" or name.startswith("orchestra.") for name in sys.modules):
        raise Denied("review requires a fresh independent verifier process")
    sys.path.insert(0,str(src))
    old_env=dict(os.environ)
    os.environ.clear()
    os.environ.update({"PATH":"/usr/local/bin:/usr/bin:/bin","HOME":str(root),
                       "LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1","GIT_CONFIG_NOSYSTEM":"1",
                       "GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0","ORCHESTRA_ISOLATION":"strict"})
    try:
        from orchestra.core.verification import Verifier
        from orchestra.core.isolation import SandboxRunner,kernel_sandbox_available
        from orchestra.core.store import Engine
        from orchestra.core import trusted
        if Path(trusted.__file__).resolve()!=src/"orchestra/core/trusted.py" or trusted.ORACLE_DIGEST!=ORACLE_DIGEST:
            raise Denied("unexpected control-plane evaluator import")
        if not kernel_sandbox_available():raise Denied("kernel sandbox unavailable")
        settings={"isolation":{"mode":"strict"},"verification":{"commands":[],"require_report":True,
            "trusted_suites":{plan["repo"]:{"path":str(trusted_suite),"sha256":plan["suite"]}}}}
        class PinnedDepsRunner(SandboxRunner):
            def run(self,*args,**kwargs):
                if kwargs.get("oracle_case") is not True or kwargs.get("workspace_mode")!="ro" or kwargs.get("extra_binds"):
                    raise Denied("only trusted readonly oracle cases")
                kwargs["extra_binds"]=[{"src":str(deps),"dst":"/deps","mode":"ro","dir":True}]
                return super().run(*args,**kwargs)
        class Repo:
            def workspace_dir(self,_):return str(git_dir.parent if git_dir.name==".git" else git_dir)
        engine=Engine(str(root/"verification.sqlite"))
        try:
            v=Verifier(engine,lambda:settings,PinnedDepsRunner(settings,bundle_dir=str(root/"oracle-bundle")))
            ticket={"id":"aios-review-"+digest(plan)[:20]}
            ev=v.verify(ticket,Repo(),observation["candidate_commit"],plan["base_commit"],
                        "review-only",str(root/"runs"/ticket["id"]),1,1,repo_name=plan["repo"])
            stored=v.get(ev["id"])
            if stored is None or stored["report"]!=ev["report"] or any(stored[k]!=ev[k] for k in
                  ("verdict","candidate_sha","tree_sha","base_sha","source_read_only","source_unchanged","snapshot_digest")):
                raise Denied("persisted verifier evidence mismatch")
            report=ev["report"].get("trusted",{})
            if (ev["candidate_sha"],ev["tree_sha"],ev["base_sha"],report.get("suite_sha256"),report.get("oracle_sha256"))!=(
                    observation["candidate_commit"],observation["candidate_tree"],plan["base_commit"],plan["suite"],ORACLE_DIGEST):
                raise Denied("verifier exact candidate, runner or suite mismatch")
            rows=report.get("cases")
            if type(rows) is not list or len(rows)!=len(cases) or ev["verdict"] not in ("PASS","FAIL") or report.get("verdict")!=ev["verdict"]:
                raise Denied("partial or inconclusive independent review; no signed decision")
            observed_cases=[]
            for index,(case,row) in enumerate(zip(cases,rows)):
                expected_log=root/"runs"/ticket["id"]/"verify"/("trusted-"+str(index))/"stdout.log"
                if row["id"]!=case["id"] or row["sandboxed"] is not True or Path(row["observation_log"])!=expected_log:
                    raise Denied("unexpected independent case evidence")
                output=bounded_file(expected_log,MAX_LOG)
                if sha(output)!=row["output_sha256"]:
                    raise Denied("actual stdout differs from verifier record")
                observed_cases.append({"id":row["id"],"exit":row["exit"],
                    "stdout_sha256":sha(output),"sandboxed":row["sandboxed"]})
            if manifest(orchestra_git_dir,deps)!=runner or capture(git_dir,plan,observation["candidate_commit"])!=observation:
                raise Denied("source or runner changed during review")
            b={"store":plan["store"],"plan":digest(plan),"observation":observation_proof,
               "base_commit":plan["base_commit"],"candidate_commit":observation["candidate_commit"],
               "candidate_tree":observation["candidate_tree"],"suite":base64.b64encode(raw).decode(),
               "runner":runner,"evidence_id":ev["id"],"report_sha256":digest(report),
               "snapshot_sha256":ev["snapshot_digest"],"source_read_only":ev["source_read_only"],
               "source_unchanged":ev["source_unchanged"],"cases":observed_cases,"verdict":ev["verdict"]}
            validate_decision(b,plan,{"proof":observation_proof,"observation":observation})
            return b
        finally:engine.close()
    finally:
        os.environ.clear();os.environ.update(old_env)
        sys.path.remove(str(src))


def sign_review(cfg,packet,args):
    exact(packet,"plan observation")
    principals,uids=registry(cfg)
    plan=validate_plan(verify_envelope(principals,packet["plan"],{"owner"},"repo-review-plan"))
    obs=validate_observation(verify_envelope(principals,packet["observation"],{"oracle"},"repo-review-observation"),plan)
    oracle=plan["oracle"]
    if (packet["observation"]["signer"]!=oracle or principals.get(oracle) is None
            or principals[oracle].role!="oracle" or uids[oracle]!=os.getuid()
            or plan["store"]!=cfg["store"] or plan["expires"]<=int(time.time())):
        raise Denied("wrong or expired independent oracle review")
    p=Path(args.oracle_key)
    if not p.is_absolute() or p.resolve(strict=True)!=p:
        raise Denied("unsafe oracle key path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        if st.st_uid!=os.getuid() or not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o600 or st.st_size!=64:
            raise Denied("oracle key not private")
        raw=os.read(fd,65)
        if len(raw)!=64:raise Denied("oracle key changed")
    finally:os.close(fd)
    key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw.decode("ascii")))
    if key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=principals[oracle].key:
        raise Denied("oracle key does not match registry")
    b=run_review(plan,obs,digest(packet["observation"]),args.git_dir,args.orchestra_git_dir,args.deps,args.suite,args.root)
    if plan["expires"]<=int(time.time()):raise Denied("review plan expired during run")
    env={"kind":"repo-review-decision","signer":oracle,"body":b}
    return {**env,"signature":key.sign(canonical({"version":VERSION,**env}).encode()).hex()}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("manifest","verify"))
    p.add_argument("--orchestra-git-dir",required=True,type=Path)
    p.add_argument("--deps",required=True,type=Path)
    for name in ("config","git-dir","suite","root","oracle-key"):
        p.add_argument("--"+name,type=Path)
    a=p.parse_args(argv)
    try:
        if a.command=="manifest":
            r=manifest(a.orchestra_git_dir,a.deps)
            print(json.dumps({"runner":r,"digest":digest(r)},sort_keys=True));return 0
        if any(x is None for x in (a.config,a.git_dir,a.suite,a.root,a.oracle_key)):
            raise Denied("missing oracle input")
        raw=sys.stdin.buffer.read(MAX_FRAME+1)
        if not 0<len(raw)<=MAX_FRAME:raise Denied("bounded signed packet required")
        packet=json.loads(raw.decode(),object_pairs_hook=_object,parse_constant=_nonfinite)
        cfg=load_config(a.config);signed=sign_review(cfg,packet,a)
    except (OSError,ValueError,TypeError,KeyError,RecursionError,AnchorDenied,ImportError) as exc:
        print(json.dumps({"ok":False,"status":"HOLD","authority":"NONE","reason":str(exc)[:200] if isinstance(exc,Denied) else type(exc).__name__}))
        return 2
    try:
        reply=request(cfg["kernel_socket"],cfg["kernel_uid"],{"request":signed})
        if type(reply) is not dict or type(reply.get("ok")) is not bool:
            raise IPCError("unrecognized service reply")
        print(json.dumps(reply,sort_keys=True))
        return 0 if reply["ok"] else 2
    except (OSError,IPCError):
        print(json.dumps({"ok":False,"status":"UNKNOWN","authority":"NONE","reason":"reply unavailable; reconcile owner status, no retry"}))
        return 3


if __name__=="__main__":
    sys.exit(main())
