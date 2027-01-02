"""B50: actual root-owned shim and native scope, no model/daemon/provider.

Used only by dr_reset_os_e2e's disposable one-grant fixture. The controller
initializes the real local attempt but does not fabricate a Timon result.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import select
import signal
import sqlite3
import subprocess
import sys
import time
import uuid

from core.vnext_authority import digest
from core.vnext_timon_stage import MODEL, OPENCODE_ENV_FIXED
from scripts.dr_reset_timon_backend_support import ScopeObserver, capture_scope, scope_empty

ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"}
TIMON_COMMIT="6df0fe0dcb6abc1497c617242b3acecca6513772"
TIMON_TREE="879ceca5c20396599e0be81a2b1765f2aab5b477"


def line(process, timeout):
    if not select.select([process.stdout], [], [], timeout)[0]:
        raise RuntimeError("native reference process output timeout")
    raw=process.stdout.readline(4097)
    if not raw or len(raw)>4096 or not raw.endswith(b"\n"):
        raise RuntimeError("native reference process output unavailable")
    return raw.decode("ascii").strip()


def run_shim_probe(*, base, lib, native, receiver, receiver_dir, receiver_root,
                   config, plan_envelope, sub, role_argv, cmd):
    if (os.geteuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true"
            or not re.fullmatch(r"[0-9]+",os.environ.get("GITHUB_RUN_ID",""))
            or Path("/proc/1/comm").read_text().strip()!="systemd"):
        raise RuntimeError("disposable systemd CI only")
    op=sub["operation"];mission=str(uuid.uuid4());agent="aios-fenced-"+op[:24]
    unit=f"aios-ci-mission-{mission[:8]}-{uuid.uuid4().hex[:8]}.scope"
    uid=receiver.pw_uid;gid=receiver.pw_gid
    if uid<=0:raise RuntimeError("non-root receiver required")
    def private_dir(p):
        p.mkdir(mode=0o700);os.chown(p,uid,gid);return p
    def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    def private_file(p,raw):
        p.write_bytes(raw);os.chown(p,uid,gid);p.chmod(0o600);return p
    workspace=private_dir(receiver_dir/"shim-workspace")
    state=private_dir(receiver_dir/"shim-timon-state")
    root_run=private_dir(state/"run")
    fence=private_dir(root_run/"fence")
    xdg={k:str(private_dir(state/k.lower())) for k in ("XDG_CONFIG_HOME","XDG_DATA_HOME","XDG_CACHE_HOME","XDG_STATE_HOME")}
    src=native.parent/"shim-probe.c";probe=native.parent/"shim-probe"
    src.write_text(r"""
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <unistd.h>
int main(int argc,char **argv) {
    struct rlimit lim;
    if (argc!=2 || (unsigned long)getuid()!=strtoul(argv[1],0,10)) return 1;
    if (getrlimit(RLIMIT_NOFILE,&lim)!=0 || lim.rlim_cur>1048576) return 2;
    for (int fd=3;fd<(int)lim.rlim_cur;fd++) {
        errno=0;
        if (fcntl(fd,F_GETFD)!=-1 || errno!=EBADF) return 3;
    }
    if (getenv("TIMON_API_TOKEN") || getenv("TIMON_AIOS_LOCAL_FD1") ||
        getenv("TIMON_AIOS_LOCAL_FD2") || getenv("TIMON_AIOS_LOCAL_DEADLINE")) return 4;
    if (prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1) return 5;
    printf("ACTUAL_SHIM_NATIVE_READY %ld %ld\n",(long)getpid(),(long)getuid());
    fflush(stdout);
    if (getchar()!='x') return 6;
    return 0;
}
""")
    cmd(["/usr/bin/cc","-O2","-Wall","-Wextra","-Werror","-static","-o",probe,src])
    probe.chmod(0o555)
    policy=private_file(fence/f"timon-test-mission-{mission[:8]}-1.policy",
                        b"timon-fence/1\0unix-sockets\0deny\0ro\0"+os.fsencode(probe)+b"\0")
    plan=base/"native-shim-owner-plan.json";plan.write_text(json.dumps(plan_envelope));plan.chmod(0o644)
    shim=lib/"scripts/dr_reset_timon_backend_shim.py"
    profile=base/"native-shim-profile.json"
    api="http://127.0.0.1:1" # no service is started or contacted by this probe
    profile.write_text(json.dumps({"version":"aios.timon-backend-fence.v1","operation":op,"agent":agent,
        "workspace":str(workspace),"review":sub["review_id"],"effect":sub["effect"],"shim":str(shim),
        "shim_sha256":sha(shim),"receiver_config":str(config),"receiver_state":str(receiver_root),
        "receiver_key":str(receiver_dir/"key"),"receiver":"receiver","plan":str(plan),
        "native_fence_sha256":sha(native),"timon_commit":TIMON_COMMIT,"timon_tree":TIMON_TREE,
        "timon_state":str(state),"timon_repo":str(native.parent),
        "timon_unit":"timon-reference.service","timon_api":api}))
    profile.chmod(0o644)
    db=receiver_root/"receiver.sqlite"
    controller_code="""
import sys
from pathlib import Path
from scripts.dr_reset_timon_receiver import attempt
from scripts.dr_reset_timon_backend_support import controller_start
path=Path(sys.argv[1]);op=sys.argv[2];mission=sys.argv[3]
attempt(path,op,"PREPARING",create=True)
controller_start(path,op)
attempt(path,op,"CLI_REQUEST_UNKNOWN",mission)
print("CONTROLLER_READY",flush=True)
if sys.stdin.read(1)!="x":raise RuntimeError("controller probe was not released")
"""
    env={"PATH":"/usr/bin:/bin","HOME":str(receiver_dir),"TIMON_AGENT":agent,"TIMON_MISSION_ID":mission,
        "TIMON_API":api,"TIMON_API_TOKEN":"fixture-not-a-credential",**OPENCODE_ENV_FIXED,**xdg,
        "OPENCODE_CONFIG_CONTENT":json.dumps({"model":MODEL,"small_model":MODEL,"enabled_providers":["opencode"],
                   "share":"disabled","autoupdate":False,"mcp":{}})}
    controller=process=None
    observer=ScopeObserver(db,op,state,agent)
    try:
        controller=subprocess.Popen(role_argv("receiver",controller_code,db,op,mission),env=ENV,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=None,start_new_session=True)
        if line(controller,10)!="CONTROLLER_READY":raise RuntimeError("controller readiness missing")
        argv=["/usr/bin/systemd-run","--scope","--quiet","--unit",unit,"--property=RuntimeMaxSec=40s",
            "/usr/sbin/runuser","-u",receiver.pw_name,"--","/usr/bin/env","-i",
            *[f"{k}={v}" for k,v in env.items()],sys.executable,"-I","-B",str(shim),
            "--profile",str(profile),"--mission",mission,"--agent",agent,"--policy-sha256",sha(policy),"--",
            str(native),"--policy",str(policy),"--",str(probe),str(uid)]
        process=subprocess.Popen(argv,cwd=workspace,env=ENV,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=None)
        ready=line(process,18).split()
        if len(ready)!=3 or ready[0]!="ACTUAL_SHIM_NATIVE_READY" or int(ready[2])!=uid:
            raise RuntimeError("native scoped exec marker missing or wrong UID")
        pid=int(ready[1])
        real=capture_scope(mission,proc=Path(f"/proc/{pid}/cgroup"),pid=pid)
        if Path(real["path"]).name!=unit or Path(f"/proc/{pid}").stat().st_uid!=uid or scope_empty(real) is not None:
            raise RuntimeError("actual child scope not exact or not populated")
        observer.refresh()
        if observer.empty or observer.fd is None or observer.fact!=real:
            raise RuntimeError("scope observer not bound to actual shim attempt")
        with sqlite3.connect(db.as_uri()+"?mode=ro",uri=True) as conn:
            row=conn.execute("SELECT state,scope FROM public_timon_backend_attempts WHERE operation=? AND mission=?",(op,mission)).fetchone()
            if row is None or row[0]!="NATIVE_EXEC_UNKNOWN" or json.loads(row[1])!=real:
                raise RuntimeError("actual shim did not retain launch intent and scope")
        process.stdin.write(b"x");process.stdin.flush();process.stdin.close()
        until=time.monotonic()+10
        while time.monotonic()<until:
            observer.refresh()
            if observer.empty:break
            time.sleep(.025)
        if not observer.empty or observer.error is not None or process.wait(timeout=5)!=0:
            raise RuntimeError("populated zero or native clean exit not confirmed")
        controller.stdin.write(b"x");controller.stdin.flush();controller.stdin.close()
        if controller.wait(timeout=5)!=0:raise RuntimeError("controller did not remain live")
        return {"status":"PASS_ACTUAL_OPERATIONAL_SHIM_SCOPE_REFERENCE","scope_digest":digest(real),
                "actual_child_uid":uid,"actual_scope":unit,"observed_populated_one":True,
                "observed_populated_zero":True,"controller_live_during_launch":True,
                "native_marker":"ACTUAL_SHIM_NATIVE_READY","provider_requests":0,
                "timon_daemon":"NOT_RUN","timon_result":"NOT_RUN",
                "remote_acceptance":"UNKNOWN","production":"HOLD"}
    finally:
        observer.close()
        if process is not None and process.poll() is None:
            subprocess.run(["/usr/bin/systemctl","stop",unit],env=ENV,timeout=10,check=False)
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        if controller is not None and controller.poll() is None:
            os.killpg(controller.pid,signal.SIGTERM)
            try:controller.wait(timeout=5)
            except subprocess.TimeoutExpired:os.killpg(controller.pid,signal.SIGKILL);controller.wait(timeout=5)
