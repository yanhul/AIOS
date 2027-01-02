"""B51: actual pinned Timon daemon preflight and protected agent creation.

Only the disposable CI receiver identity. No spawn, model, provider call or
application result. A slice denies non-loopback networking before startup.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid

ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"}
TIMON_COMMIT="6df0fe0dcb6abc1497c617242b3acecca6513772"
TIMON_TREE="879ceca5c20396599e0be81a2b1765f2aab5b477"


def run_daemon_probe(**kwargs):
    if (os.geteuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true"
            or not re.fullmatch(r"[0-9]+",os.environ.get("GITHUB_RUN_ID",""))
            or Path("/proc/1/comm").read_text().strip()!="systemd"):
        raise RuntimeError("disposable systemd CI required")
    # The provider preparation requires a 1 GiB disk reserve; /run may be tmpfs.
    with tempfile.TemporaryDirectory(prefix="aios-timon-daemon-ci-",dir="/var/lib") as temp:
        disk=Path(temp);disk.chmod(0o755)
        return _run_daemon_probe(disk=disk,**kwargs)


def _run_daemon_probe(*,disk,base,lib,native,receiver,receiver_dir,receiver_root,config,
                     plan_envelope,sub,source_git,prompt,timon_source,node_path,role_argv,cmd):
    if (os.geteuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true"
            or not re.fullmatch(r"[0-9]+",os.environ.get("GITHUB_RUN_ID",""))
            or Path("/proc/1/comm").read_text().strip()!="systemd"):
        raise RuntimeError("disposable systemd CI required")
    uid=receiver.pw_uid;gid=receiver.pw_gid;user=receiver.pw_name
    if uid<=0:raise RuntimeError("non-root receiver required")
    op=sub["operation"];agent="aios-fenced-"+op[:24]
    unit="timon-ci-"+uuid.uuid4().hex[:8]+".service"
    slice_name=f"user-{uid}.slice"
    runtime=Path(f"/run/user/{uid}");bus=runtime/"bus"
    if runtime.exists():raise RuntimeError("receiver user manager must be fresh")
    def private_dir(p):
        p.mkdir(mode=0o700);os.chown(p,uid,gid);return p
    def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    workspace_parent=private_dir(disk/"approved-workspaces")
    workspace=private_dir(workspace_parent/"public-fixture")
    state=private_dir(disk/"daemon-state")
    home=private_dir(disk/"operator-home")
    daemon_home=private_dir(disk/"daemon-home")
    release=disk/"timon-release"
    source=Path(timon_source).resolve(strict=True)
    if cmd(["git","-c","safe.directory="+str(source),"-C",source,"rev-parse","HEAD"]).stdout.strip()!=TIMON_COMMIT:
        raise RuntimeError("Timon runtime source commit drift")
    if cmd(["git","-c","safe.directory="+str(source),"-C",source,"rev-parse","HEAD^{tree}"]).stdout.strip()!=TIMON_TREE:
        raise RuntimeError("Timon runtime source tree drift")
    # Copy the exact checkout, including its Git object identity, and
    # prebuilt lockfile dependencies. No writable path is used by daemon.
    shutil.copytree(source,release,symlinks=True)
    for p in [release,*release.rglob("*")]:
        if p.is_symlink():
            if not p.resolve(strict=False).is_relative_to(release):
                raise RuntimeError("runtime release symlink escapes immutable root")
            continue
        st=p.stat()
        if st.st_uid!=0:raise RuntimeError("non-root-owned runtime release")
        p.chmod(stat.S_IMODE(st.st_mode)&~0o022 | 0o444 | (0o111 if p.is_dir() else 0))
    cmd(["git","-c","safe.directory="+str(release),"-C",release,"diff","--quiet","HEAD"])
    native_out=release/"native/timon-fence/build/linux-x64/timon-fence"
    native_out.parent.mkdir(parents=True,exist_ok=True)
    shutil.copyfile(native,native_out);native_out.chmod(0o555)
    # The Node toolcache is not a trusted writable runtime directory.
    # Use a root-owned copy of the exact CI-pinned Node interpreter.
    node_source=Path(node_path).resolve(strict=True)
    if not node_source.is_file():raise RuntimeError("CI Node binary unavailable")
    bindir=disk/"runtime-bin";bindir.mkdir(mode=0o755)
    node=bindir/"node";shutil.copyfile(node_source,node);node.chmod(0o555)
    if cmd([node,"--version"]).stdout.strip()!="v22.24.0":
        raise RuntimeError("unexpected Node release")
    path=str(bindir)+":/usr/local/bin:/usr/bin:/bin"
    shim=lib/"scripts/dr_reset_timon_backend_shim.py"
    plan=base/"daemon-plan.json";plan.write_text(json.dumps(plan_envelope));plan.chmod(0o644)
    profile=base/"daemon-profile.json"
    # Pick a free loopback port on this disposable host. Preflight subsequently
    # binds the exact daemon PID and configured URL, not a stray process.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1",0));port=probe.getsockname()[1]
    api=f"http://127.0.0.1:{port}"
    profile.write_text(json.dumps({"version":"aios.timon-backend-fence.v1","operation":op,"agent":agent,
        "workspace":str(workspace),"review":sub["review_id"],"effect":sub["effect"],"shim":str(shim),
        "shim_sha256":sha(shim),"receiver_config":str(config),"receiver_state":str(receiver_root),
        "receiver_key":str(receiver_dir/"key"),"receiver":"receiver","plan":str(plan),
        "native_fence_sha256":sha(native_out),"timon_commit":TIMON_COMMIT,"timon_tree":TIMON_TREE,
        "timon_state":str(state),"timon_repo":str(release),"timon_unit":unit,"timon_api":api}))
    profile.chmod(0o644)
    manager_env=[f"XDG_RUNTIME_DIR={runtime}",f"DBUS_SESSION_BUS_ADDRESS=unix:path={bus}"]
    manager=["/usr/sbin/runuser","-u",user,"--","/usr/bin/env",*manager_env]
    started=linger=False
    try:
        cmd(["loginctl","enable-linger",user]);linger=True
        until=time.monotonic()+25
        while time.monotonic()<until:
            if bus.is_socket() and bus.stat().st_uid==uid:break
            time.sleep(.1)
        else:raise RuntimeError("receiver user manager bus unavailable")
        cmd(["systemctl","set-property","--runtime",slice_name,"IPAddressDeny=any","IPAddressAllow=localhost"])
        # Prove the enforced egress denial rather than trusting a unit option.
        # Reserved TEST-NET destination: no payload or credential is sent.
        net_probe="""
import errno,socket
s=socket.socket();s.settimeout(2)
try:s.connect(('192.0.2.1',443))
except OSError as e:
    if e.errno not in (errno.EACCES,errno.EPERM):raise RuntimeError('kernel egress denial not observed') from e
else:raise RuntimeError('external connect unexpectedly succeeded')
finally:s.close()
print('EGRESS_DENIED',flush=True)
"""
        check=cmd([*manager,"/usr/bin/systemd-run","--user","--quiet","--wait","--pipe","--collect",
            "--unit=timon-ci-egress-"+uuid.uuid4().hex[:8]+".service","/usr/bin/python3","-c",net_probe])
        if "EGRESS_DENIED" not in check.stdout.splitlines():raise RuntimeError("kernel egress proof absent")
        denv={"PATH":path,"HOME":str(daemon_home),"USER":user,"LOGNAME":user,"LANG":"C.UTF-8","PORT":str(port),
            "TIMON_HOME":str(state),"TIMON_API":api,"TIMON_ORCH_URL":api,"TIMON_STRICT_FREE_ONLY":"1",
            "TIMON_MCP_HARD_ALLOWLIST":"1","TIMON_STRICT_RETAINING_ROUTE_ROOTS":str(workspace_parent),
            "TIMON_RESOURCE_GUARD_ENABLED":"1","TIMON_AIOS_PUBLIC_FENCE_PROFILE":str(profile),
            "TIMON_TELEMETRY":"0","XDG_RUNTIME_DIR":str(runtime),"DBUS_SESSION_BUS_ADDRESS":"unix:path="+str(bus)}
        started=True
        cmd([*manager,"/usr/bin/systemd-run","--user","--quiet","--unit",unit,
            "--property=Type=exec","--property=KillMode=control-group","--property=TimeoutStopSec=8s",
            "--working-directory="+str(release/"orchestrator"),"/usr/bin/env","-i",
            *[f"{k}={v}" for k,v in denv.items()],node,release/"orchestrator/dist/index.js"])
        until=time.monotonic()+45
        while time.monotonic()<until:
            try:
                with socket.create_connection(("127.0.0.1",port),timeout=.2):pass
                if (state/"daemon-token").is_file():break
            except OSError:pass
            time.sleep(.2)
        else:raise RuntimeError("actual isolated Timon daemon not ready")
        packet={"repo":str(release),"state":str(state),"workspace":str(workspace),"home":str(home),
            "git_dir":str(source_git),"prompt_hex":prompt.hex(),"plan":plan_envelope["body"],"profile":str(profile),
            "unit":unit,"api":api,"agent":agent,"path":path,"sub":sub}
        worker_code="""
import json,sqlite3,sys
from pathlib import Path
from scripts.dr_reset_timon_backend_support import load_profile
from core.vnext_timon_writer import PublicWriterCLI
p=json.load(sys.stdin)
v=load_profile(p["profile"])
assert v["agent"]==p["agent"] and v["timon_api"]==p["api"]
client=PublicWriterCLI(p["repo"],p["state"],p["workspace"],p["home"],git_dir=p["git_dir"],plan=p["plan"],prompt=bytes.fromhex(p["prompt_hex"]))
client.source_pin=(v["timon_commit"],v["timon_tree"])
client.backend_profile=Path(p["profile"]);client.profile_agent=p["agent"];client.unit=p["unit"]
client.env["TIMON_API"]=p["api"];client.env["PATH"]=p["path"]
## prepare calls the actual preflight, exactly once.
# Actual protected agent creation, but never call spawn or a provider.
base=client.prepare(p["sub"])
ro=(Path(p["state"])/"timon.db").as_uri()+"?mode=ro"
with sqlite3.connect(ro,uri=True) as db:
    assert db.execute("SELECT count(*) FROM missions").fetchone()[0]==0
roster=json.loads(client._run([client.cli,"list"]).stdout)
assert len([a for a in roster if isinstance(a,dict) and a.get("name")==p["agent"]])==1
print(json.dumps({"protected_agent_created":True,"source_base":base,"mission_rows":0,"preflight":"PASS_ACTUAL_TIMON_DAEMON_NATIVE_PROFILE","manager_pid":client._manager_pid()}))
"""
        result=json.loads(subprocess.run(role_argv("receiver",worker_code),input=json.dumps(packet),env=ENV,
            capture_output=True,text=True,timeout=100,check=True).stdout.strip())
        if result["mission_rows"]!=0 or result["preflight"]!="PASS_ACTUAL_TIMON_DAEMON_NATIVE_PROFILE":
            raise RuntimeError("actual preflight proof missing")
        return {**result,"status":"PASS_ACTUAL_TIMON_DAEMON_PREPARE_REFERENCE","timon_daemon":"ACTUAL",
            "provider_requests":0,"timon_result":"NOT_RUN","remote_acceptance":"NOT_RUN",
            "egress_denied":True,"production":"HOLD"}
    finally:
        if started:
            subprocess.run([*manager,"/usr/bin/systemctl","--user","stop",unit],env=ENV,capture_output=True,timeout=20)
        if linger:
            subprocess.run(["loginctl","disable-linger",user],env=ENV,capture_output=True,timeout=15)
            subprocess.run(["loginctl","terminate-user",user],env=ENV,capture_output=True,timeout=15)
