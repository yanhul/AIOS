#!/usr/bin/env python3
"""Real Linux peer-UID and witness custody qualification, disposable CI ONLY.

No external provider, model call, Git write, or shared-host deployment. The
existing source fixture is packed into a root-owned allowlisted reference
distribution. Each role key is generated inside its actual role UID.
"""
import argparse
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import signal
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile

from core.vnext_authority import VERSION,CAPABILITY,MANIFEST,POLICY,COOPERATIVE_CAPABILITY,COOPERATIVE_MANIFEST,Kernel,digest
from core.vnext_authority import (REPO_PUBLIC_WRITER_CAPABILITY, REPO_PUBLIC_WRITER_MANIFEST,
    REPO_PUBLIC_WRITER_POLICY, REPO_PUBLIC_WRITER_NODE)
from core.vnext_timon_writer import public_writer_graph
from scripts.dr_reset_build_bundle import build
from core.vnext_mission import template
from core.vnext_ledger import Ledger
from core.vnext_graph_scheduler import next_turn
from cli.vnext import OPERATOR

ROOT=Path(__file__).resolve().parents[1]
ROLES=("owner","issuer","worker","broker","oracle","witness","receiver")
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"}


def systemd_properties(role,user,group,private_dir,socket_dir):
    """Exact transient-unit confinement; paths are provisioned by this test."""
    if role not in ("kernel","witness"):raise ValueError("unknown service role")
    return [
        "Type=exec","User="+user.pw_name,"Group="+str(user.pw_gid),"SupplementaryGroups="+group,
        "WorkingDirectory=/","UMask=0077","NoNewPrivileges=yes","ProtectSystem=strict",
        "ProtectHome=yes","PrivateTmp=yes","RestrictAddressFamilies=AF_UNIX",
        "CapabilityBoundingSet=","RestrictSUIDSGID=yes","TasksMax=64","MemoryMax=256M",
        "ReadWritePaths="+str(private_dir)+" "+str(socket_dir),
        "Restart=no","KillMode=control-group","TimeoutStopSec=8s",
    ]


def verify_systemd_process(uid,properties,status):
    """Verify actual live PID identity and effective process restrictions."""
    for key,expected in {"ActiveState":"active","SubState":"running","NoNewPrivileges":"yes",
                         "ProtectSystem":"strict","ProtectHome":"yes","PrivateTmp":"yes",
                         "RestrictAddressFamilies":"AF_UNIX","RestrictSUIDSGID":"yes",
                         "Restart":"no","KillMode":"control-group"}.items():
        if properties.get(key)!=expected:raise AssertionError("systemd property mismatch: "+key)
    if properties.get("CapabilityBoundingSet","MISSING")!="":raise AssertionError("nonempty capability bounding set")
    if not properties.get("MainPID","").isdigit() or int(properties["MainPID"])<=0:raise AssertionError("missing actual main PID")
    if status.get("Uid","").split()!=[str(uid)]*4:raise AssertionError("actual service UID mismatch")
    if status.get("NoNewPrivs")!="1" or int(status.get("CapEff","1"),16)!=0 or int(status.get("CapBnd","1"),16)!=0:
        raise AssertionError("actual process privilege gate not enforced")
    if status.get("Seccomp")!="2":raise AssertionError("actual service seccomp filter missing")


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--openduet-helper",type=Path,required=True)
    modes=ap.add_mutually_exclusive_group()
    modes.add_argument("--native-only",action="store_true")
    modes.add_argument("--shim-only",action="store_true")
    modes.add_argument("--daemon-only",action="store_true")
    modes.add_argument("--live-only",action="store_true")
    modes.add_argument("--network-only",action="store_true")
    ap.add_argument("--public-git-dir",type=Path)
    ap.add_argument("--orchestra-git-dir",type=Path)
    ap.add_argument("--oracle-deps",type=Path)
    ap.add_argument("--live-output",type=Path)
    ap.add_argument("--timon-native-source",type=Path)
    ap.add_argument("--timon-runtime-source",type=Path)
    ap.add_argument("--node-binary",type=Path)
    ap.add_argument("--opencode-binary",type=Path)
    args=ap.parse_args()
    public_mode=args.live_only or args.network_only
    daemon_mode=args.daemon_only or public_mode
    native_mode=args.native_only or args.shim_only or daemon_mode
    live_inputs=(args.public_git_dir,args.orchestra_git_dir,args.oracle_deps)
    if (public_mode and not all(live_inputs)) or (not public_mode and any(live_inputs)) or (args.live_only != (args.live_output is not None)):
        raise SystemExit("BLOCKED: exact public source, independent runner and output required for live only")
    if public_mode:
        from scripts.dr_reset_timon_live_net import ci_only
        ci_only()
        if args.live_only and (os.environ.get("GITHUB_EVENT_NAME")!="workflow_dispatch" or os.environ.get("GITHUB_RUN_ATTEMPT")!="1" or os.environ.get("GITHUB_REF")!="refs/heads/dot/aios-dr-reset"):
            raise SystemExit("BLOCKED: first manual workflow dispatch required")
    if daemon_mode != bool(args.timon_runtime_source and args.node_binary and args.opencode_binary) or (not daemon_mode and (args.timon_runtime_source or args.node_binary or args.opencode_binary)):
        raise SystemExit("BLOCKED: daemon-only requires exact built runtime and Node binary")
    if native_mode != (args.timon_native_source is not None):
        raise SystemExit("BLOCKED: native-only mode requires its exact source, ordinary reference mode does not")
    if os.geteuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true" or not re.fullmatch(r"[0-9]+",os.environ.get("GITHUB_RUN_ID","")):
        raise SystemExit("BLOCKED: only disposable GitHub Linux CI, never shared VPS")
    if sys.platform!="linux":raise SystemExit("BLOCKED: Linux required")
    if Path("/proc/1/comm").read_text().strip()!="systemd" or not shutil.which("systemd-run"):
        raise SystemExit("BLOCKED: disposable CI systemd manager required; no direct-process fallback")
    # PrivateTmp masks /tmp and /var/tmp. The service package and per-role
    # directories are under /run, never a shared-host install path.
    base=Path(tempfile.mkdtemp(prefix="aios-b20-ci-",dir="/run"))
    base.chmod(0o755)
    tag=uuid.uuid4().hex[:8];group="a5g"+tag
    users={};procs={};bridges=[];checks=[];created_group=False
    python=str(Path(sys.executable).absolute())
    lib=base/"lib"
    # Actual OpenDuet transport code, pinned out-of-band to the reviewed
    # GitHub revision. Copy bytes into the immutable disposable fixture.
    helper_bytes=args.openduet_helper.read_bytes()
    if hashlib.sha256(helper_bytes).hexdigest()!="3b48767bccb12d102f23204e960ab15e9e4e607826ef4f2b6ca11cd271cdfff6":
        raise SystemExit("BLOCKED: OpenDuet B26 helper identity mismatch")
    od_helper=base/"openduet-control.py";od_helper.write_bytes(helper_bytes);od_helper.chmod(0o444)
    def cmd(args,**kw):
        return subprocess.run(args,check=True,env=ENV,capture_output=True,text=True,timeout=40,**kw)
    def role_argv(role,source,*args):
        return ["runuser","-u",users[role].pw_name,"--",python,"-I","-c",
                "import sys;sys.path.insert(0,"+repr(str(lib))+");"+source,*map(str,args)]
    def run(role,source,*args,data=None):
        return cmd(role_argv(role,source,*args),input=data).stdout.strip()
    def sign(role,kind,body):
        code=("import json,sys;from pathlib import Path;from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey;"
              "from core.vnext_authority import VERSION,canonical;"
              "k=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(Path(sys.argv[1]).read_text()));"
              "b=json.load(sys.stdin);p={'version':VERSION,'signer':sys.argv[2],'kind':sys.argv[3],'body':b};"
              "print(json.dumps({'signer':p['signer'],'kind':p['kind'],'body':b,'signature':k.sign(canonical(p).encode()).hex()}))")
        return json.loads(run(role,code,dirs[role]/"key",role,kind,data=json.dumps(body)))
    def ask(role,message,service="kernel"):
        code="import json,sys;from core.vnext_service import request;print(json.dumps(request(sys.argv[1],int(sys.argv[2]),json.load(sys.stdin))))"
        return json.loads(run(role,code,sockets[service],users[service].pw_uid,data=json.dumps(message)))
    def product(role,route,packet,expected_rc=None):
        code="from cli.vnext import main;raise SystemExit(main())"
        try:
            output=run(role,code,*route,"--config",config,data=json.dumps(packet))
            assert expected_rc in (None,0),output
        except subprocess.CalledProcessError as exc:
            assert exc.returncode in ((2,3) if expected_rc is None else (expected_rc,)),(exc.returncode,exc.stderr,exc.stdout)
            output=exc.stdout
        return json.loads(output)
    def operator(role,command,envelope,expected_rc=0):
        route=next(k for k,v in OPERATOR.items() if v==command)
        return product(role,route,envelope,expected_rc)
    def status_envelope(n):
        return sign("owner","effect-status",{"store":store,"contract":digest(contracts[n]),"effect":effects[n]})
    def ok(reply):
        if reply.get("ok") is not True:raise AssertionError(reply)
        return reply.get("value")
    def no(reply):
        if reply.get("ok") is not False:raise AssertionError("unexpected authority: "+str(reply))
    def properties(unit):
        keys=("LoadState","MainPID","ActiveState","SubState","NoNewPrivileges","ProtectSystem","ProtectHome",
              "PrivateTmp","RestrictAddressFamilies","CapabilityBoundingSet","RestrictSUIDSGID","Restart","KillMode")
        r=subprocess.run(["systemctl","show",unit,*[f"--property={k}" for k in keys]],env=ENV,capture_output=True,text=True,timeout=15)
        p=dict(line.split("=",1) for line in r.stdout.splitlines() if "=" in line)
        if r.returncode and p.get("LoadState")!="not-found":raise RuntimeError("cannot verify unit state: "+unit)
        return p
    starts=[]
    def start(role):
        # Probe inside the same process before starting the service. A
        # configured seccomp flag alone cannot establish AF_INET denial.
        source=("import sys,socket,errno\n"
                "for family in (socket.AF_INET,socket.AF_INET6):\n"
                " try: s=socket.socket(family,socket.SOCK_STREAM)\n"
                " except OSError as e:\n  assert e.errno in (errno.EAFNOSUPPORT,errno.EPERM,errno.EACCES),e\n"
                " else:\n  s.close();raise RuntimeError('network socket permitted')\n"
                "sys.path.insert(0,"+repr(str(lib))+")\n"
                "from core.vnext_service import load_config,serve_"+role+"\nserve_"+role+"(load_config(sys.argv[1]))")
        unit="aios-b20-"+tag+"-"+role+"-"+str(len(starts)+1)+".service"
        props=systemd_properties(role,users[role],group,dirs[role],sockets[role].parent)
        procs[role]=unit # record before launch, so partial failure is cleaned
        cmd(["systemd-run","--quiet","--unit="+unit,*["--property="+p for p in props],
             "--setenv=LANG=C.UTF-8","--setenv=PYTHONDONTWRITEBYTECODE=1",python,"-I","-B","-c",source,str(config)])
        deadline=time.monotonic()+35
        while time.monotonic()<deadline:
            p=properties(unit)
            if p.get("ActiveState")=="failed":
                log=cmd(["journalctl","--no-pager","-n","25","-u",unit]).stdout
                raise RuntimeError(role+" systemd service failed: "+log[-3000:])
            if sockets[role].is_socket() and p.get("ActiveState")=="active":
                pid=int(p["MainPID"])
                status=dict((k,v.strip()) for k,v in (line.split(":",1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line))
                verify_systemd_process(users[role].pw_uid,p,status)
                root=Path(f"/proc/{pid}/root")
                # statvfs follows the live service mount namespace through
                # /proc/PID/root, not just the manager's declared properties.
                assert os.statvfs(root / str(lib).lstrip("/")).f_flag & os.ST_RDONLY
                assert not os.statvfs(root / str(dirs[role]).lstrip("/")).f_flag & os.ST_RDONLY
                assert not os.statvfs(root / str(sockets[role].parent).lstrip("/")).f_flag & os.ST_RDONLY
                # Ensure the socket and status really belong to this unit
                # (the subsequent signed SO_PEERCRED IPC also checks UID).
                starts.append({"role":role,"pid":pid,"uid":users[role].pw_uid,"no_new_privileges":True,"capabilities":0,"seccomp_filter":True,"inet_socket_denied":True,"release_readonly":True,"private_state_writable":True})
                return
            time.sleep(.1)
        raise RuntimeError(role+" systemd socket never appeared")
    def stop(role):
        unit=procs.get(role)
        if unit is not None:
            # Never remove the socket, state or UID while a unit is active.
            state=properties(unit)
            if state.get("LoadState")!="not-found":cmd(["systemctl","stop",unit])
            state=properties(unit)
            if state.get("LoadState")!="not-found" and (state.get("ActiveState") not in ("inactive","failed") or state.get("MainPID")!="0"):
                raise AssertionError("systemd unit not stopped")
            procs.pop(role)
        path=sockets.get(role)
        if path is not None and path.exists():
            if not path.is_socket():raise AssertionError("unexpected non-socket at fixture endpoint")
            path.unlink()
    def snapshot(dest):
        run("kernel","import sqlite3,sys,os;os.umask(0o077);a=sqlite3.connect(sys.argv[1]);b=sqlite3.connect(sys.argv[2]);a.backup(b);a.close();b.close()",ledger,dest)
    def restore(src):
        run("kernel","import sqlite3,sys;a=sqlite3.connect(sys.argv[1]);b=sqlite3.connect(sys.argv[2]);a.backup(b);a.close();b.close()",src,ledger)
    def actual_count():
        with sqlite3.connect(ledger.as_uri()+"?mode=ro",uri=True) as db:return db.execute("SELECT count(*) FROM fixture_sends").fetchone()[0]
    dirs={};sockets={}
    try:
        cmd(["groupadd","--system",group]);created_group=True
        gid=grp.getgrnam(group).gr_gid
        for role in (*ROLES,"kernel","intruder"):
            name="a5"+role[:3]+tag
            cmd(["useradd","--system","--user-group","--no-create-home","--shell","/usr/sbin/nologin","--groups",group,name])
            user=pwd.getpwnam(name);users[role]=user
            directory=base/role;directory.mkdir(mode=0o700)
            os.chown(directory,user.pw_uid,user.pw_gid);dirs[role]=directory
        for role in ("kernel","witness"):
            d=base/(role+"-socket");d.mkdir()
            os.chown(d,users[role].pw_uid,gid);d.chmod(0o2750)
            sockets[role]=d/"service.sock"
        build(ROOT,base/"reference.zip",native_staging=args.shim_only or daemon_mode)
        lib.mkdir()
        with zipfile.ZipFile(base/"reference.zip") as z:z.extractall(lib)
        for p in lib.rglob("*"):p.chmod(0o755 if p.is_dir() else 0o644)
        keys={}
        keygen=("import os,sys;from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey;"
                "from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption;"
                "k=Ed25519PrivateKey.generate();fd=os.open(sys.argv[1],os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);"
                "os.write(fd,k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex().encode());os.close(fd);"
                "print(k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex())")
        for role in ROLES:
            keys[role]={"role":role,"uid":users[role].pw_uid,"key":run(role,keygen,dirs[role]/"key")}
        checks.append("distinct role UIDs generated private keys")
        ledger=dirs["kernel"]/"ledger.sqlite";anchor=dirs["witness"]/"anchor.sqlite"
        genesis=json.loads(run("kernel","import json,sys;from core.vnext_service import kernel_init;print(json.dumps(kernel_init(sys.argv[1])))",ledger))
        store=genesis["store"];now=int(time.time())
        contracts=[];permits=[];grants=[];effects=[]
        for n in (1,2):
            c=dict(version=VERSION,store=store,owner="owner",tenant="public",project="fixture",
                   mission=f"m{n}",node="one",worker="worker",issuer="issuer",capability=CAPABILITY,
                   manifest=MANIFEST,policy=POLICY,receiver="local",receiver_instance=None,target="counter",
                   action="increment",source="a"*64,proposal_input=None,oracle_suite=None,oracle_runner=None,
                   cost_usd=0,max_attempts=1,expires=now+300)
            p=dict(id=f"p{n}",contract=digest(c),worker="worker",issuer_epoch=1,permit_epoch=1,expires=now+280)
            grants.append(sign("owner","witness-fixture-grant",dict(store=store,issuer="issuer",permit=p["id"],permit_digest=digest(p),expires=now+270)))
            contracts.append(c);permits.append(p);effects.append(Kernel.effect_id(c))
        # B15: provision only exact graph-bound permits before the W starts.
        graph_fixtures=[]
        for graph_name,deps in (("os-dag",{"a":[],"b":["a"],"c":["a"],"d":["b","c"]}),("os-stop",{"a":[]})):
            originals={n:{**contracts[0],"mission":graph_name,"node":"node-"+n,"source":digest({"fixture":graph_name,"node":n})} for n in deps}
            graph_plan={"store":store,"tenant":"public","project":"fixture","name":graph_name,
                        "nodes":[{"id":n,"template_sha256":template(originals[n]),"deps":deps[n]} for n in sorted(deps)],"expires":now+320}
            graph=digest(graph_plan);gcontracts={n:{**c,"graph":graph,"graph_node":n} for n,c in originals.items()};gpermits={}
            for n,c in gcontracts.items():
                p=dict(id=graph_name+"-"+n,contract=digest(c),worker="worker",issuer_epoch=1,permit_epoch=1,expires=now+280)
                grants.append(sign("owner","witness-fixture-grant",dict(store=store,issuer="issuer",permit=p["id"],permit_digest=digest(p),expires=now+270)))
                gpermits[n]=p
            graph_fixtures.append((graph,graph_plan,gcontracts,gpermits))
        config=base/"fixture.json"
        config.write_text(json.dumps({"mode":"B5_ISOLATED_FIXTURE","store":store,"initial_head":genesis["head"],
            "principals":keys,"kernel_uid":users["kernel"].pw_uid,"witness":"witness",
            "witness_key":str(dirs["witness"]/"key"),"anchor_db":str(anchor),"ledger":str(ledger),
            "kernel_socket":str(sockets["kernel"]),"witness_socket":str(sockets["witness"]),"grant":grants}))
        config.chmod(0o644)
        # Separate actual receiver owns only its private DB and key. W
        # enrollment requires both its descriptor and the owner's endorsement.
        receiver_root=dirs["receiver"]/"state";receiver_root.mkdir(mode=0o700)
        os.chown(receiver_root,users["receiver"].pw_uid,users["receiver"].pw_gid)
        rcode="from cli.vnext import main;raise SystemExit(main())"
        rargs=["--config",config,"--receiver","receiver","--state-root",receiver_root,"--key",dirs["receiver"]/"key"]
        descriptor=json.loads(run("receiver",rcode,"receiver","init",*rargs))
        rbody=descriptor["body"];assert rbody["receiver"]=="receiver" and rbody["store"]==store and rbody["receiver_key"]==keys["receiver"]["key"]
        assert json.loads(run("receiver",rcode,"receiver","describe",*rargs))==descriptor
        # Provision exact receiver grants before the
        # services start. It only permits a modeled SUBMITTING transition;
        # no receiver reservation or execution is requested.
        rc={**contracts[0],"mission":"receiver-enrolled","node":"receiver-node","capability":COOPERATIVE_CAPABILITY,
            "manifest":COOPERATIVE_MANIFEST,"receiver":"receiver","receiver_instance":rbody["instance"],"source":"e"*64}
        rg={"store":store,"tenant":rc["tenant"],"project":rc["project"],"name":"receiver-enrolled",
            "nodes":[{"id":"receiver","template_sha256":template(rc),"deps":[]}],"expires":rc["expires"]}
        rg_id=digest(rg);rc.update(graph=rg_id,graph_node="receiver")
        rp=dict(id="receiver-recovery",contract=digest(rc),worker="worker",issuer_epoch=1,permit_epoch=1,expires=now+280)
        grants.append(sign("owner","witness-fixture-grant",dict(store=store,issuer="issuer",permit=rp["id"],permit_digest=digest(rp),expires=now+270)))
        rc2={**rc,"mission":"receiver-local-effect","node":"receiver-local-node","source":"d"*64}
        rc2.pop("graph");rc2.pop("graph_node")
        rg2={**rg,"name":"receiver-local-effect","nodes":[{"id":"local","template_sha256":template(rc2),"deps":[]}]}
        rg2_id=digest(rg2);rc2.update(graph=rg2_id,graph_node="local")
        rp2=dict(id="receiver-local-effect",contract=digest(rc2),worker="worker",issuer_epoch=1,permit_epoch=1,expires=now+280)
        grants.append(sign("owner","witness-fixture-grant",dict(store=store,issuer="issuer",permit=rp2["id"],permit_digest=digest(rp2),expires=now+270)))

        assert len(grants)==9
        if native_mode:
            # B49: real signed public-writer graph, no provider. The local Git
            # fixture pins exact bytes; native executable is the reviewed Timon C.
            from core.vnext_repo_decision import ORCHESTRA_COMMIT,ORCHESTRA_TREE,ORACLE_DIGEST
            native_source=args.timon_native_source.read_bytes()
            native_source_sha=hashlib.sha256(native_source).hexdigest()
            assert native_source_sha=="6aca1c156945f04c8dd7c56c7887567ba62e54c240b1765ed32a88d912eb34fd"
            native_dir=base/"native-probe";native_dir.mkdir(mode=0o755)
            native_c=native_dir/"timon-fence.c";native_c.write_bytes(native_source)
            native=native_dir/"timon-fence"
            cmd(["/usr/bin/cc","-O2","-Wall","-Wextra","-Werror","-static","-o",native,native_c])
            native.chmod(0o555)
            assert cmd([native,"--aios-local-fence-version"]).stdout.strip()=="aios-local-fence/1"
            benign_c=native_dir/"probe.c";benign=native_dir/"probe"
            benign_c.write_text(r"""
    #include <errno.h>
    #include <fcntl.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <sys/prctl.h>
    int main(int argc,char **argv) {
        if (argc != 4) return 1;
        for (int i=1;i<argc;i++) {
            errno=0;
            if (fcntl(atoi(argv[i]),F_GETFD)!=-1 || errno!=EBADF) return 2;
        }
        if (getenv("TIMON_AIOS_LOCAL_FD1") || getenv("TIMON_AIOS_LOCAL_FD2") ||
            getenv("TIMON_AIOS_LOCAL_DEADLINE")) return 3;
        if (prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1) return 4;
        puts("ACTUAL_KW_NATIVE_EXEC_NO_AUTHORITY_FDS");
        return 0;
    }
    """)
            cmd(["/usr/bin/cc","-O2","-Wall","-Wextra","-Werror","-static","-o",benign,benign_c]);benign.chmod(0o555)
            fixture=ROOT/"tests/dr_reset/fixtures/b13_unicode"
            before=(fixture/"before.py").read_bytes();prompt=(fixture/"prompt.txt").read_bytes();suite=(fixture/"suite.json").read_bytes()
            sha=lambda raw:hashlib.sha256(raw).hexdigest()
            nr=base/"native-plan-repo";nr.mkdir()
            cmd(["git","-C",nr,"init","-q"]);(nr/"core").mkdir();(nr/"core/vnext_ipc.py").write_bytes(before)
            cmd(["git","-C",nr,"add","core/vnext_ipc.py"])
            cmd(["git","-C",nr,"-c","user.name=CI","-c","user.email=ci@example.invalid","commit","-qm","native fixture"])
            nr_sha=cmd(["git","-C",nr,"rev-parse","HEAD"]).stdout.strip()
            nr_tree=cmd(["git","-C",nr,"rev-parse","HEAD^{tree}"]).stdout.strip()
            nrunner={"orchestra_commit":ORCHESTRA_COMMIT,"orchestra_tree":ORCHESTRA_TREE,"oracle_sha256":ORACLE_DIGEST,
                "dependency_inventory_sha256":"a"*64,"adapter_sha256":"b"*64,"python_sha256":"c"*64}
            if public_mode:
                from scripts.dr_reset_timon_live_guard import BASE,TREE,SOURCE_PATH,SOURCE_SHA
                from core.vnext_git_capture import Capture
                from scripts.dr_reset_repo_verify import manifest
                # Root makes an immutable copy of public Git objects; no
                # credentials, worktree, or Git backing store enters the model workspace.
                public=base/"public-pinned.git"
                shutil.copytree(args.public_git_dir,public,symlinks=True)
                for path in [public,*public.rglob("*")]:
                    if path.is_symlink():raise RuntimeError("symlink in public Git input")
                    path.chmod(0o555 if path.is_dir() else 0o444)
                reader=Capture(public);nr_tree,_=reader.commit(BASE);nr_sha=BASE
                fact=reader.inventory(nr_tree)[SOURCE_PATH]
                if nr_tree!=TREE or fact["sha256"]!=SOURCE_SHA or reader.object(fact["blob"],"blob")!=before:
                    raise RuntimeError("historic public source differs from exact B13 input")
                orchestra=base/"oracle-pinned.git"
                shutil.copytree(args.orchestra_git_dir,orchestra,symlinks=True)
                for path in [orchestra,*orchestra.rglob("*")]:
                    if path.is_symlink():raise RuntimeError("symlink in public Orchestra Git input")
                    path.chmod(0o555 if path.is_dir() else 0o444)
                # The existing verifier intentionally refuses an empty dependency
                # inventory. Provision the actual hash-pinned CI runtime wheel
                # set separately and pin its real, immutable file inventory.
                deps=base/"oracle-deps"
                shutil.copytree(args.oracle_deps,deps,symlinks=True)
                for path in [deps,*deps.rglob("*")]:
                    st=path.lstat()
                    if not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                        raise RuntimeError("unsafe Oracle dependency input")
                    path.chmod(0o555 if stat.S_ISDIR(st.st_mode) else 0o444)
                nrunner=manifest(orchestra,deps)
            np_plan={"store":store,"tenant":"public","project":"native-fixture","repo":"yanhul/AIOS",
                "base_commit":nr_sha,"base_tree":nr_tree,"scope":[{"path":"core/vnext_ipc.py","op":"modify"}],
                "max_changed_bytes":131072,"oracle":"oracle","suite":sha(suite),"runner":digest(nrunner),"expires":now+(600 if args.live_only else 300),
                "writer":{"input_sha256":sha(before),"prompt_sha256":sha(prompt),"functions":["recv_frame","send_frame"],
                    "imports":[],"cache_policy":"reproducible-pyc-v1"}}
            nc={**contracts[0],"project":"native-fixture","mission":digest(np_plan),"node":REPO_PUBLIC_WRITER_NODE,
                "capability":REPO_PUBLIC_WRITER_CAPABILITY,"manifest":REPO_PUBLIC_WRITER_MANIFEST,"policy":REPO_PUBLIC_WRITER_POLICY,
                "receiver":"receiver","receiver_instance":rbody["instance"],"target":"candidate.py","action":"propose",
                "source":sha(suite),"proposal_input":sha(before),"oracle_suite":np_plan["suite"],"oracle_runner":np_plan["runner"],
                "expires":now+(540 if args.live_only else 300)}
            ng,nc=public_writer_graph(nc)
            npermit=dict(id="native-exec-fixture",contract=digest(nc),worker="worker",issuer_epoch=1,permit_epoch=1,expires=now+(420 if args.live_only else 280))
            native_grant=sign("owner","witness-fixture-grant",dict(store=store,issuer="issuer",permit=npermit["id"],permit_digest=digest(npermit),expires=now+(400 if args.live_only else 270)))
            cfg=json.loads(config.read_text());cfg["grant"]=[native_grant]
            cfg["public_timon_review"]=digest(np_plan);cfg["public_timon_mode"]="native-backend"
            config.write_text(json.dumps(cfg))
        else:
            cfg=json.loads(config.read_text());cfg["grant"]=grants;config.write_text(json.dumps(cfg))
        run("witness","import sys;from core.vnext_service import witness_init,load_config;witness_init(load_config(sys.argv[1]))",config)
        start("witness");start("kernel")
        checks.append("B20 actual systemd transient units with separate UID, no-new-privileges, zero capabilities and seccomp")
        assert json.loads(run("receiver",rcode,"receiver","check",*rargs))["status"]=="NOT_ENROLLED"
        endorse=sign("owner","witness-receiver-enroll",{"store":store,"receiver":"receiver","instance":rbody["instance"],"descriptor":digest(descriptor)})
        no(ask("receiver",{"op":"receiver-enroll","args":[descriptor,endorse]},"witness"))
        enroll_args=("receiver","enroll","--config",config)
        packet={"descriptor":descriptor,"owner":endorse}
        enrolled=json.loads(run("owner",rcode,*enroll_args,data=json.dumps(packet)))
        assert enrolled["status"]=="ENROLLED" and enrolled["descriptor"]==digest(descriptor) and enrolled["owner_proof"]==digest(endorse)
        assert json.loads(run("receiver",rcode,"receiver","check",*rargs))==enrolled
        try:run("owner",rcode,*enroll_args,data=json.dumps(packet))
        except subprocess.CalledProcessError as exc:assert exc.returncode==2
        else:raise AssertionError("receiver re-enrollment accepted")
        new_descriptor=sign("receiver","receiver-descriptor",{**rbody,"instance":"f"*64})
        new_owner=sign("owner","witness-receiver-enroll",{"store":store,"receiver":"receiver","instance":"f"*64,"descriptor":digest(new_descriptor)})
        no(ask("owner",{"op":"receiver-enroll","args":[new_descriptor,new_owner]},"witness"))
        no(ask("receiver",{"op":"checkpoint","args":["issuer","p1","b"*64]},"witness"))
        no(ask("receiver",{"op":"reserve_receiver","args":[store,"c"*64,"receiver",rbody["instance"],"d"*64]},"witness"))
        if native_mode:
            # Three actual OS role UIDs own the native admission. The test
            # receiver connects to the real kernel and passes its exact SCM_RIGHTS
            # grant into the pinned Timon native executable. No daemon/provider
            # or result receipt is fabricated.
            assert ok(ask("owner",{"request":sign("owner","repo-review-plan",np_plan)}))["authority"]=="NONE"
            assert ok(operator("owner","graph-plan",sign("owner","mission-graph-plan",ng)))["graph"]==digest(ng)
            assert ok(product("owner",("mission","bind"),sign("owner","contract",nc)))==digest(nc)
            neffect=Kernel.effect_id(nc)
            assert ok(product("worker",("mission","claim"),{"request":sign("worker","claim",{"contract":digest(nc),"effect":neffect}),
                "permit":sign("issuer","permit",npermit)}))=="CLAIMED"
            nsub=ok(product("broker",("mission","submit"),sign("broker","submit",{"effect":neffect})))["submission"]
            nop=nsub["operation"]
            nhandoff=sign("broker","receiver-handoff",{"effect":neffect,"operation":nop,"submission":digest(nsub)})
            assert ok(product("broker",("mission","handoff"),nhandoff))["provider_launch"]=="NOT_AUTHORIZED"
            assert json.loads(run("receiver",rcode,"receiver","accept-handoff",*rargs,"--effect",neffect,"--operation",nop))["status"]=="HANDOFF_RETAINED"
            nb={"store":store,"effect":neffect,"operation":nop,"receiver_instance":rbody["instance"],"handoff_proof":digest(nhandoff)}
            request=sign("receiver","receiver-exec-public-timon",nb)
            no(ask("worker",{"request":request}))
            no(ask("receiver",{"request":sign("receiver","receiver-start-public-timon",nb)}))
            if daemon_mode:
                from scripts.dr_reset_timon_daemon_e2e import run_daemon_probe
                terminal=False
                try:
                    daemon_result=run_daemon_probe(base=base,lib=lib,native=native,receiver=users["receiver"],
                        receiver_dir=dirs["receiver"],receiver_root=receiver_root,config=config,
                        plan_envelope=sign("owner","repo-review-plan",np_plan),sub=nsub,
                        source_git=public if public_mode else nr/".git",prompt=prompt,timon_source=args.timon_runtime_source,
                        node_path=args.node_binary,opencode_path=args.opencode_binary,role_argv=role_argv,cmd=cmd,
                        live=args.live_only,network=public_mode,live_output=args.live_output)
                    nquery=sign("receiver","receiver-reconciliation-status",{"store":store,"effect":neffect,
                        "operation":nop,"receiver_instance":rbody["instance"]})
                    nstat=ok(ask("receiver",{"request":nquery}))
                    if args.live_only:
                        assert nstat["reserved"] is True and nstat["state"]=="OBSERVED" and nstat["receipt"]==daemon_result["result"]["receipt"]
                        suite_file=base/"live-suite.json";suite_file.write_bytes(suite);suite_file.chmod(0o444)
                        candidate=dirs["oracle"]/"candidate.git"
                        capture_code="""
import json,sys,hashlib
from pathlib import Path
from core.vnext_timon_writer import assemble_public_candidate
p=json.load(sys.stdin);raw=Path(p["draft"]).read_bytes()
assert hashlib.sha256(raw).hexdigest()==p["digest"]
candidate,obs=assemble_public_candidate(Path(p["source"]),Path(p["candidate"]),p["plan"],raw)
print(json.dumps(obs,sort_keys=True))
"""
                        obs=json.loads(run("oracle",capture_code,data=json.dumps({"draft":str(args.live_output/"candidate.py"),"digest":daemon_result["artifact_sha256"],"source":str(public),"candidate":str(candidate),"plan":np_plan})))
                        observed=ok(ask("oracle",{"request":sign("oracle","repo-review-observation",obs)}))
                        review_code="""
import json,sys
from pathlib import Path
from scripts.dr_reset_repo_verify import run_review
p=json.load(sys.stdin);root=Path(p["root"]);root.mkdir(mode=0o700)
result=run_review(p["plan"],p["obs"],p["proof"],Path(p["candidate"]),Path(p["orchestra"]),Path(p["deps"]),Path(p["suite"]),root)
print(json.dumps(result,sort_keys=True))
"""
                        req={"plan":np_plan,"obs":obs,"proof":observed["proof"],"candidate":str(candidate),"orchestra":str(orchestra),
                             "deps":str(deps),"suite":str(suite_file),"root":str(dirs["oracle"]/"live-review")}
                        reviewed=subprocess.run(role_argv("oracle",review_code),input=json.dumps(req),env=ENV,capture_output=True,text=True,timeout=150,check=True)
                        decision=json.loads(reviewed.stdout.strip())
                        decision_envelope=sign("oracle","repo-review-decision",decision)
                        verdict=ok(ask("oracle",{"request":decision_envelope}))
                        result=ok(ask("oracle",{"request":sign("oracle","repo-writer-finalize",{"effect":neffect,"receipt":nstat["receipt"],"review_proof":verdict["proof"],"result":verdict["verification"]})}))
                        graph=ok(operator("owner","graph-status",sign("owner","mission-graph-status",{"store":store,"graph":digest(ng)})))
                        assert result in ("PASS","FAIL") and graph["state"]==("TERMINAL_PASS" if result=="PASS" else "HOLD_FAIL")
                        terminal=result=="PASS"
                        for name,value in (("observation.json",obs),("oracle-decision.json",decision_envelope),("graph.json",graph)):
                            dest=args.live_output/name;dest.write_text(json.dumps(value,sort_keys=True));dest.chmod(0o444)
                        assert actual_count()==0
                        print(json.dumps({**daemon_result,"status":"ACTUAL_NATIVE_WRITER_TERMINAL_"+result,"oracle_cases":len(decision["cases"]),
                            "oracle_verdict":result,"graph_state":graph["state"],"reservation":"RETAINED","receipt":"RETAINED", "production":"HOLD"},sort_keys=True))
                        if result!="PASS":raise RuntimeError("independent oracle rejected actual proposal")
                        return
                    assert nstat["reserved"] is False and nstat["state"]=="SUBMITTING" and nstat["receipt"] is None
                finally:
                    if not terminal:
                        # Includes any UNKNOWN provider or failed oracle path.
                        # No second send, no fake receipt, durable independent STOP.
                        assert ok(operator("owner","graph-stop-witness",sign("owner","mission-graph-stop",
                            {"store":store,"graph":digest(ng)})))["state"]=="STOPPED_WITNESSED"
                assert actual_count()==0
                print(json.dumps({**daemon_result,"reservation":"ABSENT","receipt":"ABSENT","stop_retained":True},sort_keys=True))
                return
            # This direct test driver is intentionally NOT the operational shim.
            # It receives the real grant and verifies its bindings before invoking
            # the harmless compiled backend. The provider and durable result path
            # are never opened.
            native_probe=r"""
    import fcntl,json,os,stat,sys,time
    from core.vnext_ipc import connect,send_frame,recv_frame,recv_fence_fds
    socket_path,kuid,wuid,launcher,backend=sys.argv[1:6]
    packet=json.load(sys.stdin)
    with connect(socket_path,int(kuid)) as sock:
        send_frame(sock,{"request":packet["request"]})
        reply=recv_frame(sock)
        assert reply["ok"] is True,reply
        v=reply["value"]
        assert v["status"]=="PUBLIC_TIMON_NATIVE_EXEC_FENCED" and v["authority"]=="NATIVE_EXEC_ONLY" and v["remote_acceptance"]=="UNKNOWN"
        assert v["submission"]==packet["submission"] and type(v["deadline"]) is int and time.time()<v["deadline"]
        fds=recv_fence_fds(sock,2)
        infos=list(map(os.fstat,fds))
        assert len({(i.st_dev,i.st_ino) for i in infos})==2
        assert all(stat.S_ISREG(i.st_mode) and stat.S_IMODE(i.st_mode)==0o600 and i.st_nlink==1 and i.st_uid==uid
                   for i,uid in zip(infos,(int(kuid),int(wuid))))
        mem=os.memfd_create("policy",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        policy=b"timon-fence/1\0unix-sockets\0deny\0ro\0"+os.fsencode(backend)+b"\0"
        os.write(mem,policy);os.lseek(mem,0,os.SEEK_SET)
        fcntl.fcntl(mem,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SEAL)
        env={"PATH":"/usr/bin:/bin","TIMON_AGENT":"aios-fenced-"+v["submission"]["operation"][:24],
             "TIMON_AIOS_LOCAL_FD1":str(fds[0]),"TIMON_AIOS_LOCAL_FD2":str(fds[1]),"TIMON_AIOS_LOCAL_DEADLINE":str(v["deadline"])}
        assert not sock.get_inheritable()
        for fd in (*fds,mem):os.set_inheritable(fd,True)
        os.execve(launcher,[launcher,"--policy",f"/proc/self/fd/{mem}","--",backend,*map(str,(*fds,mem))],env)
    """
            if args.shim_only:
                from scripts.dr_reset_native_shim_e2e import run_shim_probe
                shim_result=run_shim_probe(base=base,lib=lib,native=native,receiver=users["receiver"],
                    receiver_dir=dirs["receiver"],receiver_root=receiver_root,config=config,
                    plan_envelope=sign("owner","repo-review-plan",np_plan),sub=nsub,role_argv=role_argv,cmd=cmd)
                result=shim_result["native_marker"]
            else:
                from textwrap import dedent
                result=run("receiver",dedent(native_probe),sockets["kernel"],users["kernel"].pw_uid,users["witness"].pw_uid,native,benign,
                    data=json.dumps({"request":request,"submission":nsub}))
                assert result=="ACTUAL_KW_NATIVE_EXEC_NO_AUTHORITY_FDS",result
            no(ask("receiver",{"request":request}))
            nquery=sign("receiver","receiver-reconciliation-status",{"store":store,"effect":neffect,"operation":nop,"receiver_instance":rbody["instance"]})
            nstat=ok(ask("receiver",{"request":nquery}))
            assert nstat["reserved"] is True and nstat["state"]=="SUBMITTING" and nstat["receipt"] is None and nstat["authority"]=="NONE"
            assert ok(operator("owner","graph-stop-witness",sign("owner","mission-graph-stop",{"store":store,"graph":digest(ng)})))["state"]=="STOPPED_WITNESSED"
            no(ask("receiver",{"request":request}))
            checks.append("B49_ACTUAL_KW_TO_NATIVE_EXEC: actual signed peer-UID K/W grant, distinct-owner SCM_RIGHTS, pinned Timon C static harmless exec, authority descriptors absent in child; replay and wrong peer denied; receipt absent; STOP retained; no daemon/model/provider")
            native_result={"status":"PASS_ACTUAL_KW_TO_NATIVE_EXEC","source_sha256":native_source_sha,
                "binary_sha256":sha(native.read_bytes()),"native_child_marker":result,"role_uids":{r:users[r].pw_uid for r in ("kernel","witness","receiver")},
                "remote_acceptance":"UNKNOWN","provider_requests":0,"timon_daemon":"NOT_RUN","operational_shim":"NOT_RUN","receipt":"ABSENT","production":"HOLD"}
            assert actual_count()==0
            if args.shim_only:
                native_result={**native_result,**shim_result,"operational_shim":"ACTUAL","receipt":"ABSENT",
                               "replay_denied":True,"stop_retained":True}
            print(json.dumps(native_result,sort_keys=True))
            return
        # Kernel can bind the enrolled identity to a signed graph contract,
        # but enrollment alone does not create an effect/permit/launch.
        graph=ok(operator("owner","graph-plan",sign("owner","mission-graph-plan",rg)))["graph"]
        assert graph==rg_id
        no(ask("owner",{"request":sign("owner","contract",{**rc,"receiver_instance":"f"*64})}))
        assert ok(product("owner",("mission","bind"),sign("owner","contract",rc)))==digest(rc)
        assert actual_count()==0
        # Verify actual OS-level custody directions and DB remains unexecuted.
        for role,artifact in (("receiver",ledger),("receiver",anchor),("owner",receiver_root/"receiver.sqlite"),("kernel",dirs["receiver"]/"key")):
            try:run(role,"import sys;open(sys.argv[1],'rb').read()",artifact)
            except subprocess.CalledProcessError as exc:assert "PermissionError" in exc.stderr
            else:raise AssertionError("receiver custody bypass")
        with sqlite3.connect((receiver_root/"receiver.sqlite").as_uri()+"?mode=ro",uri=True) as db:
            assert db.execute("SELECT count(*) FROM applied").fetchone()[0]==0
        checks.append("RECEIVER_ENROLLMENT: actual ninth UID private receiver DB/key, dual signed owner endorsement W, immutable identity, kernel binds exact receiver, wrong peer/replacement denied, no execution")
        # Actual role-to-role read-only reconciliation. The broker's frozen
        # submission is real, but there is no delivery/reservation/receipt.
        # A wrong peer cannot query, and no missing receipt grants launch.
        reffect=Kernel.effect_id(rc)
        assert ok(product("worker",("mission","claim"),{"request":sign("worker","claim",{"contract":digest(rc),"effect":reffect}),"permit":sign("issuer","permit",rp)}))=="CLAIMED"
        submitted=ok(product("broker",("mission","submit"),sign("broker","submit",{"effect":reffect})))
        assert submitted["state"]=="SUBMITTING"
        rsub=submitted["submission"];rop=rsub["operation"]
        handoff=sign("broker","receiver-handoff",{"effect":reffect,"operation":rop,"submission":digest(rsub)})
        no(ask("worker",{"request":handoff}))
        prepared=ok(product("broker",("mission","handoff"),handoff))
        assert prepared=={"operation":rop,"submission":digest(rsub),"handoff_proof":digest(handoff),"status":"HANDOFF_PREPARED","authority":"NONE","provider_launch":"NOT_AUTHORIZED"}
        read=sign("receiver","receiver-handoff-read",{"store":store,"effect":reffect,"operation":rop,"receiver_instance":rbody["instance"]})
        no(ask("worker",{"request":read}))
        retained=json.loads(run("receiver",rcode,"receiver","accept-handoff",*rargs,"--effect",reffect,"--operation",rop))
        assert retained["status"]=="HANDOFF_RETAINED" and retained["handoff_proof"]==digest(handoff) and retained["provider_launch"]=="NOT_AUTHORIZED"
        assert json.loads(run("receiver",rcode,"receiver","accept-handoff",*rargs,"--effect",reffect,"--operation",rop))==retained
        with sqlite3.connect((receiver_root/"receiver.sqlite").as_uri()+"?mode=ro",uri=True) as db:
            assert db.execute("SELECT count(*) FROM handoffs").fetchone()[0]==1 and db.execute("SELECT count(*) FROM applied").fetchone()[0]==0
        # An independent STOP prevents a fresh read of the handoff; the
        # previously retained metadata is explicitly NOT a launch grant.
        rstop=sign("owner","mission-graph-stop",{"store":store,"graph":rg_id})
        assert ok(operator("owner","graph-stop-witness",rstop))["state"]=="STOPPED_WITNESSED"
        no(ask("receiver",{"request":read}));no(ask("broker",{"request":handoff}))
        checks.append("BROKER_RECEIVER_HANDOFF: actual signed broker frozen submission, separate enrolled receiver UID private durable metadata once, wrong peer/STOP denied, no reservation or launch")
        query=sign("receiver","receiver-reconciliation-status",{"store":store,"effect":reffect,"operation":rop,"receiver_instance":rbody["instance"]})
        no(ask("worker",{"request":query}))
        status=ok(ask("receiver",{"request":query}))
        assert status["reserved"] is False and status["state"]=="SUBMITTING" and status["receipt"] is None and status["submission"]==digest(rsub) and status["authority"]=="NONE"
        try:run("receiver",rcode,"receiver","reconcile",*rargs,"--effect",reffect,"--operation",rop)
        except subprocess.CalledProcessError as exc:
            hold=json.loads(exc.stdout);assert exc.returncode==2 and hold["status"]=="HOLD_MISSING_RECEIPT" and hold["provider_execution"]=="UNKNOWN" and hold["retry"] is False
        else:raise AssertionError("missing receiver receipt treated as success")
        fake_receipt=sign("receiver","receipt",{"store":store,"effect":reffect,"operation":rop,
            "submission":digest(rsub),"receiver_instance":rbody["instance"],
            "evidence":digest({"operation":rop,"submission":rsub}),"outcome":"OBSERVED_SUCCESS"})
        no(ask("receiver",{"request":fake_receipt}))
        assert ok(ask("receiver",{"request":query}))==status and actual_count()==0
        checks.append("RECEIVER_RECONCILIATION: actual broker SUBMITTING and separate receiver UID signed status, witness reservation absent, missing receipt HOLD, unreserved signed receipt and wrong peer denied, zero provider calls")
        # The stopped retained handoff can never enter the local-counter gate.
        try:run("receiver",rcode,"receiver","execute-local",*rargs,"--effect",reffect,"--operation",rop)
        except subprocess.CalledProcessError as exc:assert exc.returncode in (2,3)
        else:raise AssertionError("stopped receiver executed")
        # A distinct cooperative contract exercises the actual two-FD
        # transport and private receiver DB commit. No external provider.
        assert ok(operator("owner","graph-plan",sign("owner","mission-graph-plan",rg2)))["graph"]==rg2_id
        assert ok(product("owner",("mission","bind"),sign("owner","contract",rc2)))==digest(rc2)
        leffect=Kernel.effect_id(rc2)
        assert ok(product("worker",("mission","claim"),{"request":sign("worker","claim",{"contract":digest(rc2),"effect":leffect}),"permit":sign("issuer","permit",rp2)}))=="CLAIMED"
        lsub=ok(product("broker",("mission","submit"),sign("broker","submit",{"effect":leffect})))["submission"];lop=lsub["operation"]
        lhandoff=sign("broker","receiver-handoff",{"effect":leffect,"operation":lop,"submission":digest(lsub)})
        assert ok(product("broker",("mission","handoff"),lhandoff))["provider_launch"]=="NOT_AUTHORIZED"
        assert json.loads(run("receiver",rcode,"receiver","accept-handoff",*rargs,"--effect",leffect,"--operation",lop))["status"]=="HANDOFF_RETAINED"
        executed=json.loads(run("receiver",rcode,"receiver","execute-local",*rargs,"--effect",leffect,"--operation",lop))
        assert executed["status"]=="LOCAL_COUNTER_OBSERVED" and executed["receipt"] and executed["provider_launch"]=="NOT_AUTHORIZED"
        assert json.loads(run("receiver",rcode,"receiver","reconcile",*rargs,"--effect",leffect,"--operation",lop))["status"]=="ALREADY_RECONCILED"
        try:run("receiver",rcode,"receiver","execute-local",*rargs,"--effect",leffect,"--operation",lop)
        except subprocess.CalledProcessError as exc:assert exc.returncode==2
        else:raise AssertionError("local receiver replay accepted")
        with sqlite3.connect((receiver_root/"receiver.sqlite").as_uri()+"?mode=ro",uri=True) as db:
            assert db.execute("SELECT operation FROM applied").fetchall()==[(lop,)]
        checks.append("TRANSFERRED_LOCAL_RECEIVER_FENCE: actual two SCM_RIGHTS lock FDs across 9 UIDs, local private receiver committed once, receipt reconciled, STOP/replay denied, no provider launch")

        # The actual worker cannot read the trusted stores or any other key.
        secrets=[ledger,anchor,*(dirs[r]/"key" for r in ("owner","issuer","broker","oracle","witness","receiver"))]
        denied=json.loads(run("worker","import json,sys;r=[]\nfor p in sys.argv[1:]:\n try:\n  open(p,'rb').read();r.append(False)\n except PermissionError:r.append(True)\nprint(json.dumps(r))",*secrets))
        assert denied==[True]*len(secrets)
        checks.append("worker cannot read ledger anchor or other role keys")
        check_read="import sys;open(sys.argv[1],'rb').read()"
        for role,paths in (("kernel",[anchor,dirs["witness"]/"key"]),("witness",[ledger,dirs["owner"]/"key"]),("oracle",[ledger,dirs["broker"]/"key"])):
            for path in paths:
                try:run(role,check_read,path)
                except subprocess.CalledProcessError as exc:
                    assert "PermissionError" in exc.stderr, exc.stderr
                else:raise AssertionError("unexpected private file access")
        checks.append("kernel witness oracle have distinct key and storage custody")
        no(ask("kernel",{"op":"checkpoint","args":["issuer","unknown","b"*64]},"witness"))
        no(ask("kernel",{"op":"checkpoint","args":["issuer","p1","bad"]},"witness"))
        checks.append("unprovisioned grants and malformed challenge rejected")
        for c,p,e in zip(contracts,permits,effects):
            assert ok(ask("owner",{"request":sign("owner","contract",c)}))==digest(c)
            assert ok(ask("worker",{"request":sign("worker","claim",{"contract":digest(c),"effect":e}),
                                   "permit":sign("issuer","permit",p)}))=="CLAIMED"
        snap=dirs["kernel"]/"pre-effect.sqlite";snapshot(snap)
        send1=sign("broker","send",{"effect":effects[0]})
        status1=status_envelope(0)
        status2=status_envelope(1)
        view=ok(operator("owner","status",status1))
        assert view["state"]=="CLAIMED" and view["authority"]=="NONE" and view["result"] is None
        no(operator("worker","status",status1,expected_rc=2))
        no(ask("worker",{"request":status1}))
        checks.append("signed owner CLI status and peer UID replay refusal")
        no(ask("worker",{"request":send1}))
        no(ask("intruder",{"request":send1}))
        no(ask("worker",{"op":"checkpoint","args":["issuer","p1","b"*64]},"witness"))
        assert actual_count()==0
        checks.append("peer UID denies replay of another principal and W call")
        assert ok(ask("broker",{"request":send1}))=="OBSERVED"
        observed=ok(operator("owner","status",status1))
        assert observed["state"]=="OBSERVED" and observed["result"] is None and observed["receipt"]
        result=ok(ask("oracle",{"request":sign("oracle","evidence-read",{"store":store,"effect":effects[0]})}))
        assert result["receipt"]["observed"]=="fixture.counter.inserted" and result["authority"]=="NONE"
        decision={"effect":effects[0],"receipt":digest(result["receipt"]),"evidence":result["evidence"],"result":"PASS"}
        assert ok(ask("oracle",{"request":sign("oracle","decision",decision)}))=="PASS"
        assert ok(ask("broker",{"request":send1}))=="TERMINAL"
        assert actual_count()==1
        checks.append("actual one fixture effect and separate oracle signature")
        terminal=ok(operator("owner","status",status1))
        assert terminal["state"]=="TERMINAL" and terminal["result"]=="PASS" and terminal["decision"]
        # B7: real Git objects in a separate root-provisioned store, no
        # candidate execution. The oracle itself reads and signs the bytes,
        # not a worker-supplied observation or a process exit code.
        review_repo=base/"review-repo";review_repo.mkdir(mode=0o755)
        def git(*args):
            return cmd(["/usr/bin/git","-C",str(review_repo),*args]).stdout.strip()
        git("init","-q")
        (review_repo/"README.md").write_text("before\n")
        (review_repo/"unchanged.txt").write_text("unchanged\n")
        git("add","-A")
        git("-c","user.name=CI reviewer","-c","user.email=review@example.invalid","commit","-qm","base")
        review_base=git("rev-parse","HEAD");review_tree=git("rev-parse","HEAD^{tree}")
        (review_repo/"README.md").write_text("after\n")
        git("add","-A")
        git("-c","user.name=CI reviewer","-c","user.email=review@example.invalid","commit","-qm","candidate")
        review_sha=git("rev-parse","HEAD")
        import base64
        from core.vnext_repo_decision import ORCHESTRA_COMMIT,ORCHESTRA_TREE,ORACLE_DIGEST
        # Typed B8 IPC fixture, not a claim that Orchestra executes here.
        review_suite=json.dumps({"cases":[{"id":"fixture","argv":["/usr/bin/printf","after\n"],
                "expected_stdout":"after\n","timeout_s":10}]},sort_keys=True,separators=(",",":")).encode()
        review_runner={"orchestra_commit":ORCHESTRA_COMMIT,"orchestra_tree":ORCHESTRA_TREE,
              "oracle_sha256":ORACLE_DIGEST,"dependency_inventory_sha256":"a"*64,
              "adapter_sha256":"b"*64,"python_sha256":"c"*64}
        plan={"store":store,"tenant":"public","project":"fixture","repo":"yanhul/AIOS",
              "execution_mode":"one-shot-oracle-v1",
              "base_commit":review_base,"base_tree":review_tree,
              "scope":[{"path":"README.md","op":"modify"}],"max_changed_bytes":1024,
              "oracle":"oracle","suite":hashlib.sha256(review_suite).hexdigest(),"runner":digest(review_runner),"expires":int(time.time())+120}
        plan_envelope=sign("owner","repo-review-plan",plan)
        registered=ok(operator("owner","review-plan",plan_envelope))
        assert registered["status"]=="AWAITING_OBSERVATION" and registered["authority"]=="NONE"
        code="from cli.vnext import main;raise SystemExit(main())"
        args=("review","observe","--config",config,"--git-dir",review_repo/".git","--candidate",review_sha,
              "--oracle-key",dirs["oracle"]/"key")
        try:run("worker",code,*args,data=json.dumps(plan_envelope))
        except subprocess.CalledProcessError as exc:assert exc.returncode==2,exc.stdout
        else:raise AssertionError("worker could act as proposal oracle")
        observation=ok(json.loads(run("oracle",code,*args,data=json.dumps(plan_envelope))))
        assert observation["status"]=="OBSERVED_REVIEW_ONLY" and observation["verification"]=="NOT_RUN" and observation["authority"]=="NONE"
        assert observation["observation"]["candidate_commit"]==review_sha
        assert observation["observation"]["changes"][0]["after"]["sha256"]==hashlib.sha256(b"after\n").hexdigest()
        assert ok(operator("owner","review-status",sign("owner","repo-review-status",{"store":store,"plan":registered["review_id"]})))==observation
        checks.append("distinct oracle UID independently captures signed Git proposal; no test PASS or authority")
        # New operational gate: the independent oracle must first obtain a
        # durable one-shot admission bound to this exact real Git observation.
        admit_body={"store":store,"plan":registered["review_id"],"observation":observation["proof"],"run":"d"*64}
        admit=sign("oracle","repo-review-run-admit",admit_body)
        no(ask("worker",{"request":admit}))
        admitted=ok(ask("oracle",{"request":admit}))
        assert admitted=={"review_id":registered["review_id"],"run":"d"*64,"admission":digest(admit),"status":"ADMITTED_ONCE","authority":"NONE"}
        no(ask("oracle",{"request":admit}))
        no(ask("oracle",{"request":sign("oracle","repo-review-run-admit",{**admit_body,"run":"e"*64})}))
        held=ok(operator("owner","review-status",sign("owner","repo-review-status",{"store":store,"plan":registered["review_id"]})))
        assert held["status"]=="REVIEW_RUN_ADMITTED" and held["verification"]=="UNKNOWN" and held["run_admission"]==digest(admit)
        checks.append("OPERATIONAL_REVIEW_ADMISSION: real Git observation, actual peer oracle UID, anchored admission once; replay/new nonce denied; owner UNKNOWN before verdict")
        # Only the designated oracle role may record the typed result. Here
        # the fixture observation is derived from actual expected test bytes;
        # actual external Orchestra/runtime evidence is a separate VPS gate.
        d={"store":store,"plan":registered["review_id"],"observation":observation["proof"],
           "base_commit":review_base,"candidate_commit":review_sha,"candidate_tree":observation["observation"]["candidate_tree"],
           "suite":base64.b64encode(review_suite).decode(),"runner":review_runner,
           "evidence_id":"ev_ipc_fixture","report_sha256":"d"*64,"snapshot_sha256":"e"*64,
           "source_read_only":True,"source_unchanged":True,
           "cases":[{"id":"fixture","exit":0,"stdout_sha256":hashlib.sha256(b"after\n").hexdigest(),"sandboxed":True}],
           "verdict":"PASS","run_admission":digest(admit)}
        decision_envelope=sign("oracle","repo-review-decision",d)
        no(ask("oracle",{"request":sign("oracle","repo-review-decision",{**d,"run_admission":"f"*64})}))
        no(ask("worker",{"request":decision_envelope}))
        false={**d,"cases":[{**d["cases"][0],"stdout_sha256":"0"*64}]}
        no(ask("oracle",{"request":sign("oracle","repo-review-decision",false)}))
        reviewed=ok(product("oracle",("review","reconcile-decision"),decision_envelope))
        assert reviewed["status"]=="REVIEW_PASS_ONLY" and reviewed["authority"]=="NONE"
        assert ok(operator("owner","review-status",sign("owner","repo-review-status",{"store":store,"plan":registered["review_id"]})))==reviewed
        checks.append("distinct oracle UID typed review fixture; false PASS refused; no effect authority")

        # Stop kernel while the independent negative authority stays reachable.
        stop("kernel")
        revoke=sign("owner","revoke",{"domain":"permit","subject":"p2"})
        no(ask("worker",{"op":"negative","args":[store,"permit","p2",revoke]},"witness"))
        offline=operator("owner","status",status2,expected_rc=3)
        assert offline["status"]=="UNKNOWN" and offline["authority"]=="NONE"
        # The owner can authenticate W's exact committed/pending head while
        # kernel is stopped; observation does not resolve or reserve a head.
        ledger_query=sign("owner","witness-ledger-status",{"store":store,"challenge":os.urandom(32).hex()})
        w_status=ok(operator("owner","ledger-witness-status",ledger_query))
        assert w_status["kind"]=="witness-ledger-status-receipt" and w_status["signer"]=="witness"
        w_body=w_status["body"]
        with sqlite3.connect(ledger.as_uri()+"?mode=ro",uri=True) as db:
            expected_head=Ledger.state_digest(db)
        assert w_body["head"]==expected_head and w_body["pending"] is None and w_body["authority"]=="NONE"
        assert w_body["challenge"]==ledger_query["body"]["challenge"] and w_body["request"]==digest(ledger_query)
        no(operator("worker","ledger-witness-status",ledger_query,expected_rc=2))
        no(ask("worker",{"op":"ledger-status","args":[ledger_query]},"witness"))
        no(ask("owner",{"op":"ledger-status","args":[sign("owner","witness-ledger-status",{"store":store,"challenge":"bad"})]},"witness"))
        checks.append("W_LEDGER_STATUS: actual owner and W distinct UIDs, kernel stopped, signed fresh exact head, wrong peer and challenge denied, no authority")
        ok(operator("owner","revoke-witness",revoke))
        assert ok(ask("kernel",{"op":"is_negative","args":[store,"issuer","p2"]},"witness")) is True
        start("kernel")
        view=ok(operator("owner","status",status2))
        assert view["state"]=="CLAIMED" and view["revocation"]=="OBSERVED"
        assert view["cancellation"]=="NOT_CONFIRMED" and view["result"] is None
        assert ok(operator("owner","status",status1))==terminal
        denied_reply=ask("broker",{"request":sign("broker","send",{"effect":effects[1]})})
        no(denied_reply);assert denied_reply["reason"]=="REVOKED", denied_reply
        assert ok(ask("broker",{"request":send1}))=="TERMINAL" and actual_count()==1
        checks.append("independent owner negative while kernel down blocks second effect after restart")
        stop("witness")
        unavailable=operator("owner","ledger-witness-status",ledger_query,expected_rc=3)
        assert unavailable["status"]=="UNKNOWN" and unavailable["authority"]=="NONE"
        denied_reply=ask("broker",{"request":send1}); no(denied_reply)
        no(operator("owner","status",status1,expected_rc=2))
        no(ask("receiver",{"request":query}))
        assert denied_reply["reason"]=="ANCHOR_DENIED", denied_reply
        assert actual_count()==1
        checks.append("independent W outage fails closed")
        start("witness")
        assert json.loads(run("receiver",rcode,"receiver","check",*rargs))==enrolled
        assert ok(ask("receiver",{"request":query}))==status
        assert ok(ask("broker",{"request":send1}))=="TERMINAL"
        # B15: same actual nonroot UIDs, root-owned exact release and local
        # Unix socket transport, owner-signed graph plans. No live provider.
        def register_graph(f):
            graph,plan,cs,ps=f
            env=sign("owner","mission-graph-plan",plan)
            no(ask("worker",{"request":env}))
            no(operator("worker","graph-plan",env,expected_rc=2))
            assert ok(operator("owner","graph-plan",env))["graph"]==graph
            for c in cs.values():assert ok(product("owner",("mission","bind"),sign("owner","contract",c)))==digest(c)
        def graph_status(f):
            graph,plan,cs,ps=f
            env=sign("owner","mission-graph-status",{"store":store,"graph":graph})
            no(ask("worker",{"request":env}))
            direct=ok(ask("owner",{"request":env}));assert ok(operator("owner","graph-status",env))==direct
            tick=ok(operator("owner","graph-next",env));assert tick["snapshot"]==direct and tick["next"]==next_turn(direct) and tick["authority"]=="NONE"
            return direct
        def graph_claim(f,n):
            _,_,cs,ps=f;c=cs[n]
            return product("worker",("mission","claim"),{"request":sign("worker","claim",{"contract":digest(c),"effect":Kernel.effect_id(c)}),"permit":sign("issuer","permit",ps[n])})
        dag,stop_fixture=graph_fixtures
        register_graph(dag);no(graph_claim(dag,"d"));assert actual_count()==1
        graph_effects=[]
        for n in ("a","b","c","d"):
            gs=graph_status(dag);turn=next_turn(gs);c=dag[2][n];effect=Kernel.effect_id(c)
            assert turn["action"]=="REQUEST_CLAIM" and turn["node"]==n and turn["effect"]==effect and turn["authority"]=="NONE"
            assert ok(graph_claim(dag,n))=="CLAIMED"
            if n=="a":stop("kernel");start("kernel")
            resumed=next_turn(graph_status(dag));assert resumed["action"]=="REQUEST_DISPATCH" and resumed["effect"]==effect
            send=sign("broker","send",{"effect":effect});no(ask("worker",{"request":send}));no(product("worker",("mission","dispatch-fixture"),send))
            assert ok(product("broker",("mission","dispatch-fixture"),send))=="OBSERVED"
            if n=="a":no(graph_claim(dag,"b"))
            if n=="b":no(graph_claim(dag,"d"))
            oracle_turn=next_turn(graph_status(dag));assert oracle_turn["action"]=="REQUEST_ORACLE" and oracle_turn["effect"]==effect
            observation=ok(product("oracle",("mission","evidence"),sign("oracle","evidence-read",{"store":store,"effect":effect})))
            real_decision=sign("oracle","decision",{"effect":effect,"receipt":digest(observation["receipt"]),"evidence":observation["evidence"],"result":"PASS"})
            no(ask("worker",{"request":real_decision}))
            assert ok(product("oracle",("mission","decide"),real_decision))=="PASS"
            assert ok(product("broker",("mission","dispatch-fixture"),send))=="TERMINAL"
            graph_effects.append(effect)
        assert graph_status(dag)["state"]=="TERMINAL_PASS" and actual_count()==5
        checks.append("B15 actual distinct UID DAG four verified fixture effects; early joins and peer replay denied; process restart resumes only claimed node")
        checks.append("PRODUCT_INGRESS: packaged AIOS mission plan/bind/claim/dispatch-fixture/evidence/decide/status/next on real separated UID IPC; wrong role refused; restart resumes graph")
        # B26: a separately provisioned owner bridge allows exactly one
        # authenticated OpenDuet-role UID to register/read/STOP one signed graph.
        # No key or signed envelope is readable by the controller process.
        bridge_root=dirs["owner"]/"task-control";bridge_root.mkdir(mode=0o700)
        os.chown(bridge_root,users["owner"].pw_uid,users["owner"].pw_gid)
        bridge_config=dirs["owner"]/"task-binding.json"
        graph=stop_fixture[0];task="openduet-reference"
        body={"store":store,"graph":graph}
        binding={"schema":"aios.task-control.v1","task":task,"graph":graph,
                 "caller_uid":users["intruder"].pw_uid,"envelopes":{
                     "plan":sign("owner","mission-graph-plan",stop_fixture[1]),
                     "status":sign("owner","mission-graph-status",body),
                     "stop":sign("owner","mission-graph-stop",body)}}
        bridge_config.write_text(json.dumps(binding));os.chown(bridge_config,users["owner"].pw_uid,users["owner"].pw_gid);bridge_config.chmod(0o600)
        bs=base/"owner-task-socket";bs.mkdir();os.chown(bs,users["owner"].pw_uid,gid);bs.chmod(0o2750)
        bridge_sock=bs/"control.sock"
        bridge_code="from cli.vnext import main;raise SystemExit(main())"
        bridge_args=["--config",config,"--binding",bridge_config,"--state-root",bridge_root]
        run("owner",bridge_code,"task-control","provision",*bridge_args)
        bridge=subprocess.Popen(role_argv("owner",bridge_code,"task-control","serve",*bridge_args,"--socket",bridge_sock),
                                env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,start_new_session=True)
        bridges.append(bridge)
        deadline=time.monotonic()+15
        while not bridge_sock.is_socket():
            if bridge.poll() is not None or time.monotonic()>=deadline:raise AssertionError("B26 bridge failed to start")
            time.sleep(.05)
        def task_call(role,op,task_id=task,owner_uid=None):
            # Execute the actual pinned OpenDuet helper (not a mock client),
            # in the separate controller UID, using only its bound pin.
            pin={"schema":"aios.task-control.pin.v1","socket":str(bridge_sock),
                 "uid":users["owner"].pw_uid if owner_uid is None else owner_uid,
                 "task":task_id,"graph":graph}
            argv=["runuser","-u",users[role].pw_name,"--",python,"-I","-B",str(od_helper),op]
            return json.loads(cmd(argv,input=json.dumps(pin)).stdout)
        no(task_call("worker","plan"));no(task_call("intruder","plan","wrong-task"));no(task_call("intruder","plan",owner_uid=users["kernel"].pw_uid))
        try:
            run("intruder",check_read,bridge_config);raise AssertionError("controller read owner envelopes")
        except subprocess.CalledProcessError:pass
        started=task_call("intruder","plan")
        assert started["ok"] and started["graph"]==graph and started["value"]=={"state":"REGISTERED","authority":"NONE"}
        assert task_call("intruder","plan")["status"]=="UNKNOWN"
        assert task_call("intruder","status")["value"]["graph"]==graph
        register_graph(stop_fixture);assert ok(graph_claim(stop_fixture,"a"))=="CLAIMED"
        gstop=sign("owner","mission-graph-stop",{"store":store,"graph":stop_fixture[0]})
        no(ask("worker",{"request":gstop}));no(operator("worker","graph-stop",gstop,expected_rc=2))
        # The actual OpenDuet controller can issue STOP while kernel is
        # down. Owner bridge records the graph negative at independent W.
        stop("kernel")
        offline=task_call("intruder","stop");assert offline["status"]=="UNKNOWN" and offline["value"] is None
        assert ok(ask("kernel",{"op":"is_graph_stopped","args":[store,graph]},"witness")) is True
        no(ask("worker",{"op":"graph-stop","args":[store,graph,gstop]},"witness"))
        witnessed=ok(operator("owner","graph-stop-witness",gstop))
        assert witnessed=={"graph":graph,"state":"STOPPED_WITNESSED","proof":digest(gstop),"authority":"NONE","provider_cancel":"NOT_CONFIRMED"}
        start("kernel")
        stopped_before_local=graph_status(stop_fixture)
        assert stopped_before_local["state"]=="HOLD_UNKNOWN" and next_turn(stopped_before_local)["action"]=="WAIT_OR_TERMINAL"
        no(ask("broker",{"request":sign("broker","send",{"effect":Kernel.effect_id(stop_fixture[2]["a"])})}))
        assert actual_count()==5
        checks.append("INDEPENDENT_GRAPH_STOP: actual OpenDuet STOP while kernel down, W owner-signed negative retained, restart denies claimed send, no provider cancellation claim")
        stopped=ok(task_call("intruder","stop"));assert stopped["local_fence"]=="CONFIRMED"
        assert ok(operator("owner","graph-stop",gstop))["state"]=="STOPPED_LOCAL"
        assert stopped["state"]=="STOPPED_LOCAL" and stopped["provider_cancel"]=="NOT_CONFIRMED"
        gs=graph_status(stop_fixture);assert gs["nodes"][0]["state"]=="CANCELLED_BEFORE_SEND" and next_turn(gs)["action"]=="WAIT_OR_TERMINAL"
        assert task_call("intruder","status")["value"]==gs and task_call("intruder","plan")["status"]=="DENIED"
        cancelled_effect=Kernel.effect_id(stop_fixture[2]["a"])
        stopped_send=ask("broker",{"request":sign("broker","send",{"effect":cancelled_effect})})
        assert stopped_send.get("ok") is False or stopped_send.get("value")=="CANCELLED_BEFORE_SEND"
        assert actual_count()==5
        checks.append("B18 owner CLI graph plan/status/next/STOP over actual peer-UID IPC; claimed node cancelled, no false provider cancellation")
        checks.append("B26_ACTUAL_TASK_CONTROL: actual pinned OpenDuet helper, distinct controller and owner UID, exact one-shot plan, wrong task and worker refused, anchored STOP fences claimed node, provider cancellation not confirmed")
        stop("kernel")
        restore(snap)
        start("kernel")
        denied_reply=ask("broker",{"request":send1}); no(denied_reply)
        no(operator("owner","status",status1,expected_rc=2))
        no(ask("receiver",{"request":query}))
        assert denied_reply["reason"]=="ANCHOR_DENIED", denied_reply
        assert actual_count()==0
        checks.append("restored old ledger refused by independent retained witness head")
        result={"status":"PASS_B5_LINUX_REFERENCE","production":"HOLD","actual_distinct_uids":len(users),
                "checks":checks,"actual_effects_before_restore":5,"actual_effects_after_restore":0,"actual_graph_effects":len(graph_effects),"actual_graph_stops":1,
                "external_model_calls":0,"systemd_unit_starts":starts,"scope":"disposable CI systemd services + isolated local counter + distinct UID signed socket IPC"}
        print(json.dumps(result,sort_keys=True))
    finally:
        for child in bridges:
            if child.poll() is None:
                os.killpg(child.pid,signal.SIGTERM)
                try:child.wait(timeout=8)
                except subprocess.TimeoutExpired:os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5)
        for role in list(procs):stop(role)
        for user in reversed(list(users.values())):
            subprocess.run(["userdel",user.pw_name],env=ENV,capture_output=True,timeout=10)
        if created_group:subprocess.run(["groupdel",group],env=ENV,capture_output=True,timeout=10)
        shutil.rmtree(base)


if __name__=="__main__":
    main()
