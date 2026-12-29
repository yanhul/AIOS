#!/usr/bin/env python3
"""Operational, one-shot independent Git review under the actual oracle UID.

Owner registers an exact one-shot plan first. This command snapshots and
signs observation, obtains one durable admission from AIOS, runs the existing
pinned Orchestra verifier, then retains/submits the signed decision. It
never publishes or dispatches a model; a lost reply is not a retry grant.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import stat
import sqlite3
import subprocess
import sys
import sysconfig
import time
import zlib
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Denied,canonical,digest,hex_digest
from core.vnext_anchor import AnchorDenied
from core.vnext_ipc import MAX_FRAME,IPCError,_object,_nonfinite
from core.vnext_repo_review import validate_plan,validate_observation,oid
from core.vnext_git_capture import Capture,capture
from core.vnext_repo_decision import ORACLE_RUN_MODE,MAX_SUITE,suite_cases,validate_decision
from core.vnext_service import load_config,registry,request
from core.vnext_witness_ipc import verify_envelope
from scripts.dr_reset_repo_observe import sign_observation
from scripts.dr_reset_repo_verify import run_review,sign_review as legacy_sign_review,manifest,bounded_file,sha,trusted_dir


def private_root(value):
    root=trusted_dir(value)
    st=root.stat()
    if st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700 or list(root.iterdir()):
        raise Denied("fresh private review journal required")
    return root


def durable(root,name,value):
    # The journal is for local recovery/audit, not an additional authority.
    # Kernel one-shot admission survives even if this directory is lost.
    fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"w") as f:
        f.write(canonical(value)+"\n");f.flush();os.fsync(f.fileno())
    d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(d)
    finally:os.close(d)


def oracle_key(cfg,plan,path):
    principals,uids=registry(cfg);name=plan["oracle"];role=principals.get(name)
    if role is None or role.role!="oracle" or uids[name]!=os.getuid():raise Denied("independent oracle UID required")
    p=Path(path)
    if not p.is_absolute() or p.resolve(strict=True)!=p:raise Denied("unsafe oracle key path")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if st.st_uid!=os.getuid() or not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or st.st_size!=64:
            raise Denied("oracle key must be a private single-link hex Ed25519 file")
        raw=os.read(fd,65)
        if len(raw)!=64:raise Denied("oracle key changed")
    finally:os.close(fd)
    key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw.decode("ascii")))
    if key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=role.key:raise Denied("oracle key not pinned")
    return key


def signed(key,signer,kind,body):
    msg={"signer":signer,"kind":kind,"body":body}
    return {**msg,"signature":key.sign(canonical({"version":VERSION,**msg}).encode()).hex()}


def sign_review(cfg,packet,args,*,admission):
    # The existing pinned verifier source is unchanged. Add the new
    # one-shot admission only to the independently signed final envelope.
    principals,_=registry(cfg)
    plan=validate_plan(verify_envelope(principals,packet["plan"],{"owner"},"repo-review-plan"))
    obs=validate_observation(verify_envelope(principals,packet["observation"],{"oracle"},"repo-review-observation"),plan)
    if (plan.get("execution_mode")!=ORACLE_RUN_MODE or plan["store"]!=cfg["store"]
            or packet["observation"]["signer"]!=plan["oracle"] or plan["expires"]<=int(time.time())):
        raise Denied("wrong or expired admitted review")
    hex_digest(admission)
    key=oracle_key(cfg,plan,args.oracle_key)
    b=run_review(plan,obs,digest(packet["observation"]),args.git_dir,args.orchestra_git_dir,
                 args.deps,args.suite,args.root)
    if plan["expires"]<=int(time.time()):raise Denied("review expired during execution")
    b["run_admission"]=admission
    validate_decision(b,plan,{"proof":digest(packet["observation"]),"observation":obs})
    return signed(key,plan["oracle"],"repo-review-decision",b)


def runtime_preflight():
    """Reject a known incompatible verifier interpreter before one-shot admission.

    The pinned Orchestra starts sandbox_init with sys.executable and imports
    resource after chroot. The original manifest hashes /usr/bin/python3;
    a private /opt or virtualenv runtime can pass namespace creation but fail
    inside chroot because its stdlib is not among the pinned /usr mounts.
    This is an availability check, not a guarantee of subsequent execution.
    """
    try:
        import resource
        executable=Path(sys.executable).resolve(strict=True)
        pinned=Path('/usr/bin/python3').resolve(strict=True)
        stdlib=Path(sysconfig.get_path('stdlib')).resolve(strict=True)
        resource_path=Path(resource.__file__).resolve(strict=True)
        if executable!=pinned or not stdlib.is_relative_to('/usr') or not resource_path.is_relative_to('/usr'):
            raise Denied('review run requires pinned system Python with stdlib under /usr')
    except (OSError,TypeError,AttributeError,ImportError) as exc:
        raise Denied('review run requires pinned system Python with stdlib under /usr') from exc
    try:
        subprocess.run(['/usr/bin/unshare','--user','--map-root-user','--mount','--net',
                        '--pid','--fork','/usr/bin/true'],check=True,timeout=20,
                        stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                        env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},cwd='/')
    except (OSError,subprocess.SubprocessError) as exc:
        raise Denied('review runtime namespace capability unavailable; no admission consumed') from exc


def private_git_copy(original,plan,observation,root):
    """Build a private writable Git object store from verified exact objects.

    Orchestra uses hash-object -w during snapshot verification. Never give
    it a writable original repository, copied hooks/config or alternates.
    The two pinned commits and their complete trees are sufficient for the
    bounded review; no remote, checkout, filter, credential or parent fetch.
    """
    reader=Capture(original)
    base_tree,_=reader.commit(plan["base_commit"])
    tree,parents=reader.commit(observation["candidate_commit"])
    if (base_tree,tree,parents)!=(plan["base_tree"],observation["candidate_tree"],[plan["base_commit"]]):
        raise Denied("review copy exact candidate identity mismatch")
    reader.inventory(base_tree);reader.inventory(tree)
    work=root/"git-copy";work.mkdir(mode=0o700)
    subprocess.run(["/usr/bin/git","init","--quiet","--object-format=sha1","--template=",
                    "--initial-branch=review",str(work)],check=True,timeout=20,stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                   env={"PATH":"/usr/bin:/bin","HOME":str(root),"GIT_CONFIG_NOSYSTEM":"1",
                        "GIT_CONFIG_GLOBAL":"/dev/null","GIT_TERMINAL_PROMPT":"0"},cwd="/")
    target=work/".git";objects=target/"objects"
    for oid_value,(kind,raw) in reader.cache.items():
        directory=objects/oid_value[:2];directory.mkdir(mode=0o700,exist_ok=True)
        data=(kind+" "+str(len(raw))+"\0").encode()+raw
        fd=os.open(directory/oid_value[2:],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"wb") as f:f.write(zlib.compress(data))
    if capture(target,plan,observation["candidate_commit"])!=observation:
        raise Denied("private Git review copy differs from signed observation")
    return target


def once(cfg,root,owner,args):
    root=private_root(root)
    principals,_=registry(cfg)
    plan=validate_plan(verify_envelope(principals,owner,{"owner"},"repo-review-plan"))
    if plan.get("execution_mode")!=ORACLE_RUN_MODE or plan["store"]!=cfg["store"]:
        raise Denied("owner-signed one-shot review plan required")
    key=oracle_key(cfg,plan,args.oracle_key)
    pid=digest(plan);nonce=secrets.token_hex(32)
    for raw in (args.git_dir,args.orchestra_git_dir,args.deps):
        p=trusted_dir(raw)
        if p.name==".git":p=p.parent
        if root==p or root in p.parents or p in root.parents:raise Denied("journal overlaps source or dependencies")
    # Refuse known incompatible runtime and immutable inputs before admission.
    runtime_preflight()
    suite=bounded_file(args.suite,MAX_SUITE);suite_cases(suite)
    if sha(suite)!=plan["suite"] or digest(manifest(args.orchestra_git_dir,args.deps))!=plan["runner"]:
        raise Denied("suite or independent runner differs from signed plan")
    durable(root,"intent.json",{"plan":pid,"run":nonce,"candidate":args.candidate,"authority":"NONE"})
    phase="PREPARING"
    def send(message,expected):
        reply=request(cfg["kernel_socket"],cfg["kernel_uid"],{"request":message})
        if type(reply) is not dict or type(reply.get("ok")) is not bool:
            raise IPCError("unrecognized service reply")
        if reply["ok"] is not True:raise Denied("kernel denied review operation")
        if reply.get("value")!=expected:raise IPCError("unexpected review acknowledgment")
        return reply["value"]
    try:
        obs=sign_observation(cfg,owner,args.git_dir,args.candidate,args.oracle_key)
        if obs["signer"]!=plan["oracle"]:raise Denied("wrong observation signer")
        durable(root,"observation.json",obs)
        phase="COPY_PREPARING"
        private_git=private_git_copy(args.git_dir,plan,obs["body"],root)
        phase="OBSERVATION_SUBMITTING"
        observed=send(obs,{"review_id":pid,"oracle":plan["oracle"],"observation":obs["body"],
                           "proof":digest(obs),"status":"OBSERVED_REVIEW_ONLY","verification":"NOT_RUN","authority":"NONE"})
        durable(root,"observed.json",observed)
        grant=signed(key,plan["oracle"],"repo-review-run-admit",{
            "store":plan["store"],"plan":pid,"observation":observed["proof"],"run":nonce})
        durable(root,"admission-request.json",grant)
        phase="ADMISSION_SUBMITTING"
        ack=send(grant,{"review_id":pid,"run":nonce,"admission":digest(grant),"status":"ADMITTED_ONCE","authority":"NONE"})
        durable(root,"admitted.json",ack)
        phase="VERIFIER_RUNNING"
        oracle_root=root/"oracle-run";oracle_root.mkdir(mode=0o700)
        opts=SimpleNamespace(oracle_key=args.oracle_key,git_dir=private_git,orchestra_git_dir=args.orchestra_git_dir,
                             deps=args.deps,suite=args.suite,root=oracle_root)
        decision=sign_review(cfg,{"plan":owner,"observation":obs},opts,admission=ack["admission"])
        if decision["signer"]!=plan["oracle"] or decision["body"].get("run_admission")!=ack["admission"]:
            raise Denied("decision not bound to admitted run")
        durable(root,"decision.json",decision)
        phase="DECISION_SUBMITTING"
        verdict=decision["body"]["verdict"]
        result=send(decision,{"review_id":pid,"oracle":plan["oracle"],"observation":obs["body"],
            "observation_proof":digest(obs),"decision":decision["body"],"proof":digest(decision),
            "status":"REVIEW_"+verdict+"_ONLY","verification":verdict,"authority":"NONE"})
        summary={"ok":True,"status":result["status"],"verification":verdict,"review_id":pid,
                "run":nonce,"admission":ack["admission"],"decision_proof":result["proof"],
                "candidate":args.candidate,"authority":"NONE","retry":False}
        code=0 if verdict=="PASS" else 1
    except (OSError,IPCError) as exc:
        summary={"ok":False,"status":"UNKNOWN","phase":phase,"review_id":pid,"run":nonce,
                 "authority":"NONE","retry":False,"reason":"transport or local evidence unavailable; reconcile owner status"}
        code=3
    except (Denied,AnchorDenied,ValueError,TypeError,KeyError,RecursionError,ImportError) as exc:
        summary={"ok":False,"status":"HOLD","phase":phase,"review_id":pid,"run":nonce,
                 "authority":"NONE","retry":False,"reason":str(exc)[:160] if isinstance(exc,Denied) else type(exc).__name__}
        code=2
    except (RuntimeError,subprocess.SubprocessError,sqlite3.Error) as exc:
        # A pinned verifier may fail after the one-shot admission is durable.
        # Retain the phase and error class; never imply that it can be retried.
        summary={"ok":False,"status":"HOLD","phase":phase,"review_id":pid,"run":nonce,
                 "authority":"NONE","retry":False,"reason":"verifier/runtime exception "+type(exc).__name__}
        code=2
    durable(root,"summary.json",summary)
    return code,summary


def legacy_verify_main(argv=None):
    """Keep historical verifier byte identity, but refuse one-shot bypass on the product route."""
    p=argparse.ArgumentParser(description="Verify a historical review plan; one-shot plans require review run.")
    for name in ("config","git-dir","orchestra-git-dir","deps","suite","oracle-key","root"):
        p.add_argument("--"+name,required=True,type=Path)
    a=p.parse_args(argv)
    try:
        raw=sys.stdin.buffer.read(MAX_FRAME+1)
        if not 0<len(raw)<=MAX_FRAME:raise Denied("bounded signed packet required")
        packet=json.loads(raw.decode("utf-8"),object_pairs_hook=_object,parse_constant=_nonfinite)
        if type(packet) is not dict or type(packet.get("plan")) is not dict or type(packet["plan"].get("body")) is not dict:
            raise Denied("invalid review packet")
        if "execution_mode" in packet["plan"]["body"]:
            raise Denied("one-shot review requires review run")
        cfg=load_config(a.config);decision=legacy_sign_review(cfg,packet,a)
    except (OSError,ValueError,TypeError,KeyError,RecursionError,AnchorDenied,ImportError) as exc:
        print(json.dumps({"ok":False,"status":"HOLD","authority":"NONE","reason":str(exc)[:160] if isinstance(exc,Denied) else "invalid legacy review"}))
        return 2
    try:
        reply=request(cfg["kernel_socket"],cfg["kernel_uid"],{"request":decision})
        if type(reply) is not dict or type(reply.get("ok")) is not bool:raise IPCError("bad service reply")
        print(json.dumps(reply,sort_keys=True))
        return 0 if reply["ok"] else 2
    except (OSError,IPCError):
        print(json.dumps({"ok":False,"status":"UNKNOWN","authority":"NONE","reason":"reconcile owner status; no retry"}))
        return 3


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("config","git-dir","orchestra-git-dir","deps","suite","oracle-key","root"):
        p.add_argument("--"+name,required=True,type=Path)
    p.add_argument("--candidate",required=True)
    a=p.parse_args(argv)
    try:
        oid(a.candidate)
        raw=sys.stdin.buffer.read(MAX_FRAME+1)
        if not 0<len(raw)<=MAX_FRAME:raise Denied("bounded signed owner plan required")
        owner=json.loads(raw.decode("utf-8"),object_pairs_hook=_object,parse_constant=_nonfinite)
        code,summary=once(load_config(a.config),a.root,owner,a)
    except Denied as exc:
        code=2;summary={"ok":False,"status":"HOLD","authority":"NONE","retry":False,"reason":str(exc)[:160]}
    except (OSError,ValueError,TypeError,KeyError,RecursionError,AnchorDenied) as exc:
        code=2;summary={"ok":False,"status":"HOLD","authority":"NONE","retry":False,
                        "reason":"invalid inputs or existing review journal; inspect retained evidence"}
    print(json.dumps(summary,sort_keys=True))
    return code

if __name__=="__main__":raise SystemExit(main())
