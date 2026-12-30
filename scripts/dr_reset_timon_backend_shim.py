#!/usr/bin/env python3
"""Trusted local Timon backend shim, installed from an immutable reviewed tree.

Receives two authority descriptors only at the final native launcher. The
patched C launcher keeps them CLOEXEC until the actual provider process exec,
so no model or provider receives the descriptors. This is NOT remote acceptance.
"""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys
import time

# Python -I prevents writable PYTHONPATH or cwd from selecting this code.
# Only an independently provisioned root-owned release is executable.
if __name__=="__main__":
    own=Path(__file__)
    root=own.parent.parent
    for d in (root,root/"scripts",root/"core",*root.parents):
        st=d.lstat()
        if not d.is_absolute() or d.resolve()!=d or not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022:
            raise SystemExit(125)
    sys.path.insert(0,str(root))
    deps=root/"verified-deps"
    if deps.exists():
        st=deps.lstat()
        if not stat.S_ISDIR(st.st_mode) or st.st_uid!=0 or st.st_mode&0o022 or deps.resolve()!=deps:raise SystemExit(125)
        sys.path.insert(0,str(deps))

from core.vnext_authority import Denied,canonical,digest,exact,hex_digest
from core.vnext_ipc import connect,send_frame,recv_frame,recv_fence_fds
from core.vnext_service import load_config
from core.vnext_timon_stage import MISSION,native_provider_environment
from scripts.dr_reset_receiver import sign
from scripts.dr_reset_timon_receiver import retained,decode
from scripts.dr_reset_timon_backend_support import load_profile,root_file,claim_backend,controller_live,require_request,capture_scope


# Linux UAPI fcntl constants when the interpreter was built against older
# libc headers. The kernel operation must still succeed; never skip sealing.
F_ADD_SEALS=getattr(fcntl,"F_ADD_SEALS",1033)
F_GET_SEALS=getattr(fcntl,"F_GET_SEALS",1034)
REQUIRED_SEALS=15


def sealed_policy(path,expected,profile,mission):
    p=Path(path)
    if p.parent!=Path(profile["timon_state"])/"run"/"fence" or p.resolve(strict=True)!=p or not re.fullmatch(r"[a-zA-Z0-9_.-]+-mission-"+mission[:8]+r"-[a-z0-9]+\.policy",p.name):
        raise Denied("wrong mission policy")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or st.st_mode&0o077 or st.st_nlink!=1 or not 0<st.st_size<=16*1024*1024:raise Denied("unsafe mission policy")
        with os.fdopen(fd,"rb",closefd=False) as f:raw=f.read(16*1024*1024+1)
        if len(raw)!=st.st_size or hashlib.sha256(raw).hexdigest()!=expected:raise Denied("policy differs from sealed daemon launch")
    finally:os.close(fd)
    mem=os.memfd_create("aios-timon-policy",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
    try:
        os.fchmod(mem,0o600)
        with os.fdopen(mem,"wb",closefd=False) as f:f.write(raw);f.flush()
        os.lseek(mem,0,os.SEEK_SET)
        fcntl.fcntl(mem,F_ADD_SEALS,REQUIRED_SEALS)
        if fcntl.fcntl(mem,F_GET_SEALS)&REQUIRED_SEALS!=REQUIRED_SEALS:raise Denied("policy did not seal")
        return mem
    except BaseException:os.close(mem);raise


def cf_precheck(source):
    """CF-shaped env before any claim: route from its own config, re-checked
    exactly against the Kernel's admitted route after the grant."""
    from core.vnext_cf_admission import cf_native_environment,NAMESPACE,CfDenied
    try:
        model=json.loads(source["OPENCODE_CONFIG_CONTENT"])["model"]
        if type(model) is not str or not model.startswith(NAMESPACE+"/"):raise ValueError
        route={"opencode_model":model,"model":model[len(NAMESPACE)+1:]}
        return cf_native_environment(source,route)
    except (KeyError,ValueError,TypeError,CfDenied) as exc:raise Denied("CF native environment refused") from exc


def cf_final(source,reply,profile_raw):
    """After the grant: env equals the admitted route; profile bound by digest."""
    from core.vnext_cf_admission import cf_native_environment,CfDenied
    v=reply.get("cf_route")
    if type(v) is not dict or set(v)!={"route","profile_sha256"}:raise Denied("CF grant lacks admitted route")
    if hashlib.sha256(profile_raw).hexdigest()!=v["profile_sha256"]:raise Denied("native profile differs from CF admission")
    try:return cf_native_environment(source,v["route"])[0]
    except CfDenied as exc:raise Denied("CF native environment differs from admission") from exc


def launch(profile_path,mission,agent,policy_digest,argv):
    profile=load_profile(profile_path);hex_digest(policy_digest)
    cf_route=None
    if not MISSION.fullmatch(mission) or agent!=profile["agent"] or os.environ.get("TIMON_AGENT")!=agent or os.environ.get("TIMON_MISSION_ID")!=mission or os.environ.get("TIMON_API")!=profile["timon_api"] or os.getcwd()!=profile["workspace"]:
        raise Denied("backend mission identity")
    if len(argv)<5 or argv[1]!="--policy" or argv[3]!="--" or not Path(argv[4]).is_absolute():
        raise Denied("unsealed native command")
    if hashlib.sha256(root_file(argv[0],16*1024*1024)).hexdigest()!=profile["native_fence_sha256"]:
        raise Denied("native launcher pin differs")
    # A root-pinned but older launcher did not understand these descriptors:
    # it must never receive them even if an operator chose the wrong binary.
    probe=subprocess.run([argv[0],"--aios-local-fence-version"],env={"PATH":"/usr/bin:/bin"},
                         stdin=subprocess.DEVNULL,capture_output=True,timeout=3)
    if probe.returncode!=0 or probe.stdout!=b"aios-local-fence/1\n" or probe.stderr:
        raise Denied("native launcher lacks final-exec authority protocol")
    cfg=load_config(profile["receiver_config"])
    if cfg.get("public_timon_mode")!="native-backend" or cfg.get("public_timon_review")!=profile["review"]:
        raise Denied("native receiver profile mismatch")
    plan_env=decode(root_file(profile["plan"],131072))
    root=Path(profile["receiver_state"])
    path,key,body,sub,plan,uids=retained(cfg,profile["receiver"],root,profile["receiver_key"],profile["effect"],profile["operation"],plan_env)
    from core.vnext_authority import REPO_PUBLIC_WRITER_CF_MANIFEST
    cf_route=sub.get("manifest")==REPO_PUBLIC_WRITER_CF_MANIFEST
    if cf_route:cf_precheck(os.environ)
    else:native_provider_environment(os.environ)
    mem=sealed_policy(argv[2],policy_digest,profile,mission)
    try:
        # Operational controller requires the actual systemd cgroup before
        # any W reservation. Explicit reference-only harnesses never observe
        # or accept a model proposal.
        required=controller_live(path,profile["operation"])
        env=cf_precheck(os.environ)[0] if cf_route else native_provider_environment(os.environ,required=required)
        scope=capture_scope(mission) if required else None
        claim_backend(path,profile["operation"],mission,policy_digest,digest(argv),scope=scope)
        query=sign(key,profile["receiver"],"receiver-exec-public-timon",body)
        with connect(cfg["kernel_socket"],cfg["kernel_uid"]) as sock:
            send_frame(sock,{"request":query});reply=recv_frame(sock)
            if type(reply) is not dict or reply.get("ok") is not True:raise Denied("native exec admission denied")
            v=reply["value"];exact(v,"status submission deadline authority remote_acceptance"+(" cf_route" if cf_route else ""))
            if v["status"]!="PUBLIC_TIMON_NATIVE_EXEC_FENCED" or v["authority"]!="NATIVE_EXEC_ONLY" or v["remote_acceptance"]!="UNKNOWN" or v["submission"]!=sub or type(v["deadline"]) is not int:raise Denied("native exec grant binding")
            fds=recv_fence_fds(sock,2)
            try:
                infos=list(map(os.fstat,fds))
                if len({(i.st_dev,i.st_ino) for i in infos})!=2 or any(not stat.S_ISREG(i.st_mode) or stat.S_IMODE(i.st_mode)!=0o600 or i.st_nlink!=1 or i.st_uid!=uid for i,uid in zip(infos,(cfg["kernel_uid"],uids[cfg["witness"]]))):
                    raise Denied("wrong native authority descriptors")
                controller_live(path,profile["operation"])
                if cf_route:env=cf_final(os.environ,v,root_file(profile_path,8192))
                if required and capture_scope(mission)!=scope:
                    raise Denied("native scope moved before exec")
                with sqlite3.connect(path,timeout=2) as db:
                    db.execute("PRAGMA synchronous=FULL");db.execute("BEGIN IMMEDIATE")
                    require_request(db,profile["operation"],mission)
                    db.execute("UPDATE public_timon_backend_attempts SET state='NATIVE_EXEC_UNKNOWN' WHERE operation=?",(profile["operation"],))
                if time.time()>=v["deadline"]:raise Denied("native exec deadline")
                env.update(TIMON_AIOS_LOCAL_FD1=str(fds[0]),TIMON_AIOS_LOCAL_FD2=str(fds[1]),TIMON_AIOS_LOCAL_DEADLINE=str(v["deadline"]))
                # The only inheritable authority FDs cross into the pinned
                # native launcher, which marks them CLOEXEC immediately;
                # the model gets neither the FDs nor these environment keys.
                if sock.get_inheritable():raise Denied("inheritable control socket")
                for f in (*fds,mem):os.set_inheritable(f,True)
                os.execve(argv[0],[argv[0],"--policy",f"/proc/self/fd/{mem}",*argv[3:]],env)
            finally:
                for f in fds:os.close(f)
    finally:os.close(mem)


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--profile",required=True,type=Path);p.add_argument("--mission",required=True);p.add_argument("--agent",required=True);p.add_argument("--policy-sha256",required=True)
    p.add_argument("command",nargs=argparse.REMAINDER);a=p.parse_args(argv)
    try:
        if not a.command or a.command[0]!="--":raise Denied("native command separator")
        launch(a.profile,a.mission,a.agent,a.policy_sha256,a.command[1:])
    except Exception:
        print("AIOS native backend admission UNKNOWN or DENIED; no retry",file=sys.stderr)
        return 125
    return 125


if __name__=="__main__":raise SystemExit(main())
