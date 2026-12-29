#!/usr/bin/env python3
"""Actual loopback SSH and independent application signature, disposable CI only."""
import base64
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from core.vnext_authority import canonical
from core.vnext_environment import issue,ROLES
from core.vnext_environment_transport import SCHEMA,COMMAND
from scripts.dr_reset_build_bundle import build

ROOT=Path(__file__).resolve().parents[1]
ENV={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LANG":"C.UTF-8","PYTHONDONTWRITEBYTECODE":"1"}

def main():
    if (os.geteuid()!=0 or os.environ.get("GITHUB_ACTIONS")!="true" or
        not re.fullmatch("[0-9]+",os.environ.get("GITHUB_RUN_ID","")) or sys.platform!="linux"):
        raise SystemExit("BLOCKED: disposable GitHub Linux CI required")
    if not Path("/usr/sbin/sshd").is_file():raise SystemExit("BLOCKED: actual sshd required")
    base=Path(tempfile.mkdtemp(prefix="aios-b25-ci-",dir="/run"));base.chmod(0o755)
    users={};proc=None;created_run=False;lib=base/"lib";python=str(Path(sys.executable).absolute())
    def cmd(argv,**kw):return subprocess.run(argv,capture_output=True,text=True,env=ENV,timeout=30,check=True,**kw)
    def usercmd(role,argv,**kw):
        return subprocess.run(["runuser","-u",users[role].pw_name,"--",*argv],capture_output=True,text=True,env=ENV,timeout=55,**kw)
    def private_json(path,obj,user):
        path.write_text(canonical(obj));os.chown(path,user.pw_uid,user.pw_gid);path.chmod(0o600)
    def private_text(path,raw,user):
        path.write_text(raw);os.chown(path,user.pw_uid,user.pw_gid);path.chmod(0o600)
    try:
        tag=uuid.uuid4().hex[:8]
        for role in ("controller","worker"):
            home=base/role;home.mkdir(mode=0o700);name="b25"+role[:1]+tag
            password=cmd(["/usr/bin/openssl","passwd","-6","-stdin"],input=secrets.token_hex(32)+"\n").stdout.strip()
            cmd(["useradd","--system","--user-group","--no-create-home","--home-dir",str(home),"--shell","/bin/sh","--password",password,name])
            user=pwd.getpwnam(name);users[role]=user;os.chown(home,user.pw_uid,user.pw_gid)
        cdir,wdir=base/"controller",base/"worker";controller,worker=users["controller"],users["worker"]
        assert controller.pw_uid!=worker.pw_uid and controller.pw_uid and worker.pw_uid
        key=cdir/"client";hostkey=base/"hostkey"
        usercmd("controller",["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],check=True)
        cmd(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(hostkey)])
        auth=wdir/"authorized_keys";clientpub=key.with_suffix(".pub").read_text().split()[:2]
        private_text(auth,"restrict "+ " ".join(clientpub)+"\n",worker)
        hostpub=hostkey.with_suffix(".pub").read_text().split()[1]
        build(ROOT,base/"reference.zip");lib.mkdir()
        with zipfile.ZipFile(base/"reference.zip") as z:z.extractall(lib)
        for p in lib.rglob("*"):p.chmod(0o755 if p.is_dir() else 0o644)
        signer=wdir/"host-signing-key"
        keygen=("import os,sys;from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey;"
                "from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat,PrivateFormat,NoEncryption;"
                "k=Ed25519PrivateKey.generate();fd=os.open(sys.argv[1],os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);"
                "os.write(fd,k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()).hex().encode());os.close(fd);"
                "print(k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw).hex())")
        pub=usercmd("worker",[python,"-I","-c",keygen,str(signer)],check=True).stdout.strip()
        registered=cdir/"registered.pub";private_text(registered,pub,controller)
        force=base/"measure.sh"
        code="import sys;sys.path.insert(0,"+repr(str(lib))+");from scripts.dr_reset_environment import main;raise SystemExit(main())"
        command=[python,"-I","-c",code,"measure","--target","ci-ssh","--transport","ssh","--workspace",str(wdir),"--key-file",str(signer)]
        force.write_text('#!/bin/sh\nset -eu\n[ "$SSH_ORIGINAL_COMMAND" = '+shlex.quote(COMMAND)+' ] || exit 2\nexec '+shlex.join(command)+'\n');force.chmod(0o755)
        with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
        runpath=Path("/run/sshd")
        if not runpath.exists():runpath.mkdir(mode=0o755);created_run=True
        cfg=base/"sshd.conf"
        cfg.write_text("\n".join([f"Port {port}","ListenAddress 127.0.0.1",f"HostKey {hostkey}",f"PidFile {base/'sshd.pid'}",
            f"AuthorizedKeysFile {auth}",f"AllowUsers {worker.pw_name}",f"ForceCommand {force}","StrictModes yes","UsePAM no",
            "PasswordAuthentication no","KbdInteractiveAuthentication no","PubkeyAuthentication yes","AuthenticationMethods publickey",
            "PermitRootLogin no","PermitEmptyPasswords no","PermitUserEnvironment no","PermitUserRC no","DisableForwarding yes",
            "PermitTTY no","X11Forwarding no","AllowTcpForwarding no","LogLevel VERBOSE","MaxSessions 1","MaxAuthTries 1"])+"\n")
        cfg.chmod(0o600);cmd(["/usr/sbin/sshd","-t","-f",str(cfg)])
        log=base/"ssh.log"
        with log.open("w") as fd:proc=subprocess.Popen(["/usr/sbin/sshd","-D","-e","-f",str(cfg)],env=ENV,stdout=fd,stderr=fd,start_new_session=True)
        until=time.monotonic()+6
        while True:
            if proc.poll() is not None or time.monotonic()>until:raise RuntimeError("actual SSH listener not ready")
            try:
                with socket.create_connection(("127.0.0.1",port),timeout=0.25):break
            except OSError:time.sleep(0.05)
        target={"schema":SCHEMA,"target":"ci-ssh","host":"127.0.0.1","port":port,"user":worker.pw_name,"host_key":hostpub,
                "ssh_sha256":hashlib.sha256(Path("/usr/bin/ssh").read_bytes()).hexdigest(),"identity_file":str(key),
                "identity_sha256":hashlib.sha256(key.read_bytes()).hexdigest(),"timeout_seconds":15}
        target_file=cdir/"target.json";private_json(target_file,target,controller)
        challenge_file=cdir/"challenge.json"
        exchange_code="import sys;sys.path.insert(0,"+repr(str(lib))+");from scripts.dr_reset_environment_exchange import main;raise SystemExit(main())"
        argv=[python,"-I","-c",exchange_code,"--challenge-file",str(challenge_file),"--target-file",str(target_file),"--key-file",str(registered)]
        def call():
            c=issue("ci-ssh","ssh",{x:{"commit":"a"*40,"tree":"b"*40} for x in ROLES},"c"*64,1,ttl=60)
            private_json(challenge_file,c,controller)
            p=usercmd("controller",argv)
            return p.returncode,json.loads(p.stdout)
        rc,result=call()
        assert rc==3 and result["status"]=="HOLD" and result["authority"]=="NONE" and result["transport"]=="ssh",(rc,result)
        assert set(result["missing"])=={r+".missing" for r in ROLES},result # real nonroot, AF_UNIX and boot/disk
        wrong=base64.b64encode(struct.pack(">I",11)+b"ssh-ed25519"+struct.pack(">I",32)+b"x"*32).decode()
        private_json(target_file,{**target,"host_key":wrong},controller)
        rc,bad=call();assert rc==2 and bad["status"]=="DENIED",(rc,bad)
        private_json(target_file,target,controller)
        private_text(registered,"d"*64,controller)
        rc,bad=call();assert rc==2 and bad["status"]=="DENIED",(rc,bad)
        private_text(registered,pub,controller)
        assert "Accepted publickey" in log.read_text()
        print(canonical({"status":"PASS_B25_ACTUAL_LOOPBACK_SSH","native_host_observation":result["status"],
                         "scope":"disposable loopback SSH, distinct non-root operator and signer UIDs, pinned server key and application signature",
                         "checked_wrong_host_key":True,"checked_wrong_registered_key":True,"production":"HOLD","authority":"NONE","external_model_calls":0}))
    finally:
        if proc is not None and proc.poll() is None:
            os.killpg(proc.pid,signal.SIGTERM)
            try:proc.wait(timeout=5)
            except subprocess.TimeoutExpired:os.killpg(proc.pid,signal.SIGKILL);proc.wait(timeout=5)
        for user in reversed(list(users.values())):
            subprocess.run(["userdel",user.pw_name],env=ENV,capture_output=True,timeout=10)
        if created_run:
            try:Path("/run/sshd").rmdir()
            except OSError:pass
        shutil.rmtree(base)

if __name__=="__main__":main()
