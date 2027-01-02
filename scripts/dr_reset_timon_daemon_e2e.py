"""B51: actual pinned Timon daemon preflight and protected agent creation.

Only the disposable CI receiver identity. No spawn, model, provider call or
application result. A verified private loopback-only namespace isolates the manager.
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
                     plan_envelope,sub,source_git,prompt,timon_source,node_path,opencode_path,role_argv,cmd,live=False,network=False,live_output=None):
    if (os.geteuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true"
            or not re.fullmatch(r"[0-9]+",os.environ.get("GITHUB_RUN_ID",""))
            or Path("/proc/1/comm").read_text().strip()!="systemd"):
        raise RuntimeError("disposable systemd CI required")
    if live != (live_output is not None) or (live and not network):raise RuntimeError("explicit public live output and isolated network required")
    lease=None;addresses=None
    if network:
        from scripts.dr_reset_timon_live_net import ci_only,resolve_hosts,pinned_hosts_text,EgressLease
        ci_only()
        if live and (os.environ.get("GITHUB_EVENT_NAME")!="workflow_dispatch" or os.environ.get("GITHUB_RUN_ATTEMPT")!="1" or os.environ.get("GITHUB_REF")!="refs/heads/dot/aios-dr-reset"):
            raise RuntimeError("live requires first manually dispatched CI run")
        addresses=resolve_hosts()
    uid=receiver.pw_uid;gid=receiver.pw_gid;user=receiver.pw_name
    if uid<=0:raise RuntimeError("non-root receiver required")
    op=sub["operation"];agent="aios-fenced-"+op[:24]
    unit="timon-ci-"+uuid.uuid4().hex[:8]+".service"
    runtime=Path(f"/run/user/{uid}");bus=runtime/"bus"
    if runtime.exists():raise RuntimeError("receiver user manager must be fresh")
    def private_dir(p):
        p.mkdir(mode=0o700);os.chown(p,uid,gid);return p
    def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
    if network:
        hosts=disk/"pinned-hosts";hosts.write_text(pinned_hosts_text(addresses));hosts.chmod(0o444)
        guard=disk/"live-guard.py";shutil.copyfile(Path(__file__).with_name("dr_reset_timon_live_guard.py"),guard);guard.chmod(0o444)
    workspace_parent=private_dir(disk/"approved-workspaces")
    workspace=private_dir(workspace_parent/"public-fixture")
    state=private_dir(disk/"daemon-state")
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
    opencode=bindir/"opencode";shutil.copyfile(Path(opencode_path).resolve(strict=True),opencode);opencode.chmod(0o555)
    if sha(opencode)!="7df4e4136301f16589b0f30bf91a61380fca5f8ef22dd36570f5ebe1d4ec802c":raise RuntimeError("OpenCode binary digest mismatch")
    # Hosted runner /usr/local can be writable to groups or contain
    # runner-installed tools. Only the immutable copied runtime and distro
    # tool directory are needed; never relax native_cli_path validation.
    path=str(bindir)+":/usr/bin"
    shim=lib/"scripts/dr_reset_timon_backend_shim.py"
    plan=base/"daemon-plan.json";plan.write_text(json.dumps(plan_envelope));plan.chmod(0o644)
    profile=base/"daemon-profile.json"
    # Pick a free loopback port on this disposable host. Preflight subsequently
    # binds the exact daemon PID and configured URL, not a stray process.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1",0));port=probe.getsockname()[1]
    api=f"http://127.0.0.1:{port}"
    # The deployed PORT/TIMON_ORCH_URL overrides are not sufficient for
    # cli-api.isLocalDaemonUrl(): it independently resolves the home
    # configuration. Pin the same loopback host and port in the real
    # receiver-owned config, so the actual daemon doctor is authenticated.
    config_file=state/"timon.config.json"
    config_file.write_text(json.dumps({"daemon":{"listen":{"host":"127.0.0.1","port":port}}}))
    os.chown(config_file,uid,gid);config_file.chmod(0o600)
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
    manager_unit=f"user@{uid}.service"
    dropdir=Path("/run/systemd/system")/(manager_unit+".d")
    dropin=dropdir/"80-aios-ci-private-network.conf"
    configured=False
    try:
        current=cmd(["systemctl","show",manager_unit,"-p","MainPID","--value"]).stdout.strip()
        if current not in ("0","") or dropdir.exists():
            raise RuntimeError("fresh private user manager required")
        dropdir.mkdir(mode=0o755)
        extra=(f"BindReadOnlyPaths={hosts}:/etc/hosts {node}:/usr/local/bin/node\n" if network else "")
        dropin.write_text("[Service]\nPrivateNetwork=yes\n"+extra)
        dropin.chmod(0o644);configured=True
        cmd(["systemctl","daemon-reload"])
        cmd(["loginctl","enable-linger",user]);linger=True
        until=time.monotonic()+25
        while time.monotonic()<until:
            if bus.is_socket() and bus.stat().st_uid==uid:break
            time.sleep(.1)
        else:raise RuntimeError("receiver user manager bus unavailable")
        # Prove the actual user manager is in a fresh, loopback-only
        # namespace before launching any daemon or CLI.
        mpid=int(cmd(["systemctl","show",manager_unit,"-p","MainPID","--value"]).stdout.strip())
        if mpid<=1 or Path(f"/proc/{mpid}").stat().st_uid!=uid:
            raise RuntimeError("wrong actual user-manager process")
        ns=Path(f"/proc/{mpid}/ns/net")
        ns_identity=os.readlink(ns)
        if ns_identity==os.readlink("/proc/self/ns/net"):
            raise RuntimeError("user manager network namespace is not private")
        enter=["/usr/bin/nsenter","--net="+str(ns),"--"]
        links=json.loads(cmd([*enter,"/usr/sbin/ip","-j","link","show"]).stdout)
        if [v["ifname"] for v in links]!=["lo"] or "UP" not in links[0].get("flags",[]):
            raise RuntimeError("private namespace contains unexpected interface")
        for family in ("-4","-6"):
            routes=json.loads(cmd([*enter,"/usr/sbin/ip","-j",family,"route","show"]).stdout)
            if any(r.get("dev")!="lo" or r.get("dst")=="default" for r in routes):
                raise RuntimeError("private namespace contains non-loopback route")
        if network:
            # Enter the manager's mount namespace as well, so the receiver
            # uses the same pinned name resolution and exact Node interpreter.
            enter=["/usr/bin/nsenter","--net="+str(ns),"--mount="+f"/proc/{mpid}/ns/mnt","--"]
        manager=[*enter,*manager]
        # A newly provisioned system UID has no writable /home/<user>.
        # OpenCode initializes XDG paths even for --version; give the probe
        # only receiver-owned disposable directories and an empty auth config.
        version_home=private_dir(disk/"opencode-version-home")
        version_env={"HOME":str(version_home),"PATH":path,"LANG":"C.UTF-8",
                     "OPENCODE_DISABLE_AUTOUPDATE":"1","OPENCODE_DISABLE_PROJECT_CONFIG":"1",
                     "OPENCODE_AUTH_CONTENT":"{}"}
        for key,suffix in (("XDG_CONFIG_HOME","config"),("XDG_DATA_HOME","data"),
                           ("XDG_CACHE_HOME","cache"),("XDG_STATE_HOME","state")):
            version_env[key]=str(private_dir(version_home/suffix))
        check_version=subprocess.run([*manager,"/usr/bin/env","-i",
                     *[f"{k}={v}" for k,v in version_env.items()],str(opencode),"--version"],
                     env=ENV,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=15)
        version_check=check_version.stdout.strip()
        if check_version.returncode!=0 or version_check!="1.19.5":
            raise RuntimeError("immutable OpenCode CLI version refused rc="+str(check_version.returncode))
        # Verify actual kernel non-loopback refusal in this exact namespace.
        net_probe="""
import errno,socket
for family,address in ((socket.AF_INET,('192.0.2.1',443)),(socket.AF_INET6,('2001:db8::1',443,0,0))):
    try:
        with socket.socket(family) as s:
            s.settimeout(2);s.connect(address)
    except OSError as e:
        if e.errno not in (errno.EACCES,errno.EPERM,errno.ENETUNREACH,errno.EHOSTUNREACH,errno.EAFNOSUPPORT):
            raise RuntimeError('kernel non-loopback refusal not observed: errno='+str(e.errno)) from e
    else:raise RuntimeError('external connect unexpectedly succeeded')
print('EGRESS_DENIED',flush=True)
"""
        check=subprocess.run([*manager,"/usr/bin/python3","-c",net_probe],env=ENV,
            capture_output=True,text=True,timeout=10)
        if check.returncode!=0 or check.stdout.strip()!="EGRESS_DENIED":
            raise RuntimeError("private namespace egress refusal failed: "+check.stderr[-600:])
        if network:
            # Before opening the named HTTPS routes, all non-loopback probes
            # must have failed exactly as in the B51 model-free gate.
            lease=EgressLease(mpid,addresses).start()
            check=subprocess.run([*manager,"/usr/bin/python3","-c",net_probe],env=ENV,
                capture_output=True,text=True,timeout=10)
            if check.returncode!=0 or check.stdout.strip()!="EGRESS_DENIED":
                raise RuntimeError("external non-allowlisted address accepted")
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
            ready=subprocess.run([*enter,"/usr/bin/python3","-c",
                "import socket,sys; s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),timeout=.2);s.close()",str(port)],
                env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=1)
            if ready.returncode==0 and (state/"daemon-token").is_file():break
            time.sleep(.2)
        else:raise RuntimeError("actual isolated Timon daemon not ready")
        actual_pid=int(cmd([*manager,"/usr/bin/systemctl","--user","show",unit,"-p","MainPID","--value"]).stdout.strip())
        if actual_pid<=1 or Path(f"/proc/{actual_pid}").stat().st_uid!=uid or os.readlink(f"/proc/{actual_pid}/ns/net")!=ns_identity:
            raise RuntimeError("daemon not in verified private namespace")
        packet={"repo":str(release),"state":str(state),"workspace":str(workspace),"receiver_root":str(receiver_root),
            "git_dir":str(source_git),"prompt_hex":prompt.hex(),"plan":plan_envelope["body"],"profile":str(profile),
            "unit":unit,"api":api,"agent":agent,"path":path,"sub":sub}
        worker_code="""
import json,sqlite3,sys
from pathlib import Path
from scripts.dr_reset_timon_backend_support import load_profile
from scripts.dr_reset_timon_receiver import configured_writer_client
p=json.load(sys.stdin)
v=load_profile(p["profile"])
assert v["agent"]==p["agent"] and v["timon_api"]==p["api"]
client=configured_writer_client(Path(p["receiver_root"]),p["sub"]["operation"],timon_repo=Path(p["repo"]),
    timon_state=Path(p["state"]),workspace=Path(p["workspace"]),source_git_dir=Path(p["git_dir"]),
    plan=p["plan"],prompt=bytes.fromhex(p["prompt_hex"]),backend_profile=Path(p["profile"]),profile=v)
## prepare calls the actual preflight, exactly once.
# Actual protected agent creation, but never call spawn or a provider.
try:
    base=client.prepare(p["sub"])
except Exception as exc:
    print("PREPARE_EXCEPTION "+json.dumps({"type":type(exc).__name__}),file=sys.stderr,flush=True)
    # Diagnostic only: never accept a doctor nonzero exit or bypass preflight.
    doctor=client._run([client.cli,"doctor","--json"],timeout=45,allow_fail=True)
    try:
        report=json.loads(doctor.stdout)
        known=["no LLM backend installed","required","filesystem fence","sandbox","Docker"]
        categories=sorted({k for v in report.get("blockers",[]) if isinstance(v,str) for k in known if k.lower() in v.lower()})
        strict=report.get("strictHostPreflight") or {}
        host=strict.get("host") or {}
        safe={"doctor_rc":doctor.returncode,"blocker_count":len(report.get("blockers",[])),"blocker_categories":categories,
              "strict_enabled":strict.get("enabled") is True,"host_fence":host.get("fence") in ("verified","unavailable","unknown") and host.get("fence"),
              "systemd":host.get("systemd") in ("verified","unavailable","unknown") and host.get("systemd")}
        print("DOCTOR_DIAGNOSTIC "+json.dumps(safe),file=sys.stderr,flush=True)
    except (ValueError,TypeError,AttributeError):
        print("DOCTOR_DIAGNOSTIC unavailable",file=sys.stderr,flush=True)
    raise
assert client.env["PATH"]==p["path"] and client.home.parent==Path(p["state"])
ro=(Path(p["state"])/"timon.db").as_uri()+"?mode=ro"
with sqlite3.connect(ro,uri=True) as db:
    assert db.execute("SELECT count(*) FROM missions").fetchone()[0]==0
roster=json.loads(client._run([client.cli,"list"]).stdout)
assert len([a for a in roster if isinstance(a,dict) and a.get("name")==p["agent"]])==1
print(json.dumps({"protected_agent_created":True,"source_base":base,"mission_rows":0,"preflight":"PASS_ACTUAL_TIMON_DAEMON_NATIVE_PROFILE","manager_pid":client._manager_pid(),"operational_client_path_and_home":True}))
"""
        if network and not live:
            # The same receiver and namespace must read fresh public source and
            # price metadata, then perform the existing daemon-only preparation.
            packet["guard"]=str(guard)
            worker_code=worker_code.replace("v=load_profile(p[\"profile\"])", "import runpy\nmetadata=runpy.run_path(p['guard'])['preflight']()\nprint('LIVE_METADATA '+json.dumps(metadata,sort_keys=True),file=sys.stderr,flush=True)\nv=load_profile(p[\"profile\"])")
        if live:
            packet.update(config=str(config),receiver_root=str(receiver_root),receiver_key=str(receiver_dir/"key"),
                          plan_envelope=plan_envelope,guard=str(guard))
            worker_code="""
import json,runpy,sqlite3,sys,hashlib
from pathlib import Path
from core.vnext_service import load_config
from scripts.dr_reset_timon_receiver import run
p=json.load(sys.stdin)
evidence=runpy.run_path(p["guard"])["preflight"]()
print("LIVE_METADATA "+json.dumps(evidence,sort_keys=True),file=sys.stderr,flush=True)
try:
    result=run(load_config(Path(p["config"])),"receiver",Path(p["receiver_root"]),Path(p["receiver_key"]),
        p["sub"]["effect"],p["sub"]["operation"],p["plan_envelope"],timon_repo=Path(p["repo"]),
        timon_state=Path(p["state"]),workspace=Path(p["workspace"]),source_git_dir=Path(p["git_dir"]),
        prompt=bytes.fromhex(p["prompt_hex"]),backend_profile=Path(p["profile"]))
except Exception as exc:
    print("LIVE_EXCEPTION "+json.dumps({"type":type(exc).__name__}),file=sys.stderr,flush=True)
    # Retain counts and finite states only, never provider payloads, logs,
    # credentials or raw exception text. UNKNOWN remains non-retryable.
    try:
        ro=(Path(p["state"])/"timon.db").as_uri()+"?mode=ro"
        with sqlite3.connect(ro,uri=True) as db:
            missions=db.execute("SELECT count(*) FROM missions").fetchone()[0]
        receiver_db=(Path(p["receiver_root"])/"receiver.sqlite").as_uri()+"?mode=ro"
        with sqlite3.connect(receiver_db,uri=True) as db:
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            op=p["sub"]["operation"]
            attempt=db.execute("SELECT state,mission IS NOT NULL FROM public_timon_attempts WHERE operation=?",(op,)).fetchone() if "public_timon_attempts" in tables else None
            native=db.execute("SELECT count(*) FROM public_timon_backend_attempts WHERE operation=?",(op,)).fetchone()[0] if "public_timon_backend_attempts" in tables else 0
            receipts=db.execute("SELECT count(*) FROM applied WHERE operation=?",(op,)).fetchone()[0]
        allowed={"PREPARING","CLI_REQUEST_UNKNOWN","CLI_REQUEST_RETURNED","OBSERVING","UNKNOWN","OBSERVED"}
        print("LIVE_FAILURE_EVIDENCE "+json.dumps({"mission_rows":missions,"native_attempts":native,"receipts":receipts,
            "attempt_state":attempt[0] if attempt and attempt[0] in allowed else "ABSENT_OR_UNKNOWN",
            "mission_bound":bool(attempt and attempt[1]),"retry":False},sort_keys=True),file=sys.stderr,flush=True)
    except (OSError,sqlite3.Error,ValueError):
        print("LIVE_FAILURE_EVIDENCE unavailable",file=sys.stderr,flush=True)
    raise
ro=(Path(p["state"])/"timon.db").as_uri()+"?mode=ro"
with sqlite3.connect(ro,uri=True) as db:
    assert db.execute("SELECT count(*) FROM missions").fetchone()[0]==1
print(json.dumps({"result":result,"metadata":evidence,"mission_rows":1},sort_keys=True))
"""
        worker=subprocess.run([*enter,*role_argv("receiver",worker_code)],input=json.dumps(packet),env=ENV,
            capture_output=True,text=True,timeout=360 if live else 100)
        if worker.returncode:
            last=worker.stderr.strip().splitlines()[-1:] or [""]
            # Only the reviewed, static denial class can supply its reason.
            reason=last[0] if last[0].startswith("core.vnext_authority.Denied:") and len(last[0])<240 else "see worker exit status"
            for diag in worker.stderr.splitlines():
                if diag.startswith(("DOCTOR_DIAGNOSTIC ","PREPARE_EXCEPTION ","LIVE_METADATA ","LIVE_EXCEPTION ","LIVE_FAILURE_EVIDENCE ")) and len(diag)<1200:print(diag,flush=True)
            raise RuntimeError("actual daemon preflight refused: "+reason+"; rc="+str(worker.returncode))
        result=json.loads(worker.stdout.strip())
        if network:
            facts=[line for line in worker.stderr.splitlines() if line.startswith("LIVE_METADATA ")]
            if len(facts)!=1:raise RuntimeError("fresh exact public metadata missing")
            metadata=json.loads(facts[0].removeprefix("LIVE_METADATA "))
            if metadata.get("price")!="ZERO_ADVERTISED" or metadata.get("inference")!="NOT_RUN" or metadata.get("source_public_verified") is not True:
                raise RuntimeError("fresh free catalog or public source proof missing")
            result["metadata"]=metadata
        if live:
            if result["mission_rows"]!=1 or result["result"].get("status")!="PROPOSAL_OBSERVED":raise RuntimeError("actual proposal not observed")
            # Export only public candidate bytes and signed public proof. Never
            # copy the receiver DB, key, daemon token, prompt logs or private state.
            ro=(receiver_root/"receiver.sqlite").as_uri()+"?mode=ro"
            import sqlite3
            with sqlite3.connect(ro,uri=True) as db:
                row=db.execute("SELECT data,proof FROM proposal_artifacts WHERE operation=?",(op,)).fetchone()
                retained=db.execute("SELECT receipt FROM applied WHERE operation=?",(op,)).fetchone()
                if row is None or retained is None:raise RuntimeError("actual proposal missing")
                data,proof=row[0],json.loads(row[1])
                receipt=json.loads(retained[0])
            from core.vnext_authority import digest
            if digest(receipt)!=result["result"]["receipt"] or receipt["body"]["proposal"]!=proof:
                raise RuntimeError("actual retained receipt mismatch")
            if hashlib.sha256(data).hexdigest()!=proof["artifact_sha256"] or proof["mission"]!=result["result"]["mission"] or proof.get("local_stop",{}).get("status")!="LOCAL_SCOPE_EMPTY":raise RuntimeError("actual retained proposal mismatch")
            output=Path(live_output);output.mkdir(mode=0o755)
            (output/"candidate.py").write_bytes(data)
            (output/"proof.json").write_text(json.dumps(proof,sort_keys=True))
            (output/"plan.json").write_text(json.dumps(plan_envelope,sort_keys=True))
            (output/"receipt.json").write_text(json.dumps(receipt,sort_keys=True))
            for file in output.iterdir():file.chmod(0o444)
            return {**result,"status":"PROPOSAL_OBSERVED_NOT_INDEPENDENTLY_REVIEWED","artifact_sha256":proof["artifact_sha256"],
                   "timon_daemon":"ACTUAL","native_scope":"LOCAL_SCOPE_EMPTY","provider_requests":"COUNT_UNVERIFIED","production":"HOLD","retry":False}
        if result.get("operational_client_path_and_home") is not True or result["mission_rows"]!=0 or result["preflight"]!="PASS_ACTUAL_TIMON_DAEMON_NATIVE_PROFILE" or result["manager_pid"]!=actual_pid:
            raise RuntimeError("actual preflight proof missing")
        return {**result,"status":"PASS_ACTUAL_TIMON_PUBLIC_METADATA_PREPARE" if network else "PASS_ACTUAL_TIMON_DAEMON_PREPARE_REFERENCE","timon_daemon":"ACTUAL",
            "provider_requests":0,"timon_result":"NOT_RUN","remote_acceptance":"NOT_RUN",
            "egress_denied":not network,"nonallowlisted_egress_probe_denied":True,"network_namespace":"ACTUAL_PRIVATE_PINNED_IPV4_HTTPS" if network else "ACTUAL_PRIVATE_LOOPBACK_ONLY","opencode_version":version_check,"opencode_binary_sha256":sha(opencode),"production":"HOLD"}
    finally:
        cleanup_error=None
        if lease is not None:
            try:lease.close()
            except Exception as exc:cleanup_error=exc
        if started:
            subprocess.run([*manager,"/usr/bin/systemctl","--user","stop",unit],env=ENV,capture_output=True,timeout=20)
        if linger:
            subprocess.run(["loginctl","disable-linger",user],env=ENV,capture_output=True,timeout=15)
            subprocess.run(["loginctl","terminate-user",user],env=ENV,capture_output=True,timeout=15)
        if configured:
            subprocess.run(["systemctl","stop",manager_unit],env=ENV,capture_output=True,timeout=15)
            dropin.unlink();dropdir.rmdir()
            subprocess.run(["systemctl","daemon-reload"],env=ENV,capture_output=True,timeout=15)
        if cleanup_error is not None:raise RuntimeError("live network cleanup unverified") from cleanup_error
