"""B25 transport validation, local process bounds and no fallback."""
import base64
import hashlib
import os
from pathlib import Path
import struct
import sys
import time
import pytest
from core.vnext_authority import Denied
from core.vnext_environment import ROLES,issue
from core.vnext_environment_transport import (COMMAND,SCHEMA,_ssh_argv,validate_target,exchange_ssh,bounded_process)


def fixture():
    c=issue("lab-a","ssh",{r:{"commit":"a"*40,"tree":"b"*40} for r in ROLES},"c"*64,1,now=100,ttl=30)
    key=base64.b64encode(struct.pack(">I",11)+b"ssh-ed25519"+struct.pack(">I",32)+b"x"*32).decode()
    identity=b"test-only"
    cfg={"schema":SCHEMA,"target":"lab-a","host":"127.0.0.1","port":2222,"user":"fixture","host_key":key,
        "ssh_sha256":"d"*64,"identity_file":"/private/key","identity_sha256":hashlib.sha256(identity).hexdigest(),"timeout_seconds":10}
    return c,cfg,identity

@pytest.mark.parametrize("field,value",[
 ("host","-oProxyCommand=evil"),("host","user@example.com"),("host","169.254.169.254"),
 ("host","0.0.0.0"),("host",2130706433),("port",True),("port",0),("port",65536),
 ("user","-evil"),("user","x;echo"),("host_key","AAAA"),("target","other"),("timeout_seconds",61),
 ("identity_file","relative/key"),("identity_sha256","bad")])
def test_target_bounds_and_no_injection(field,value):
    c,cfg,_=fixture();cfg[field]=value
    with pytest.raises(Denied):validate_target(cfg,c)


def test_exact_ssh_args_no_hostkey_or_agent_fallback():
    c,cfg,_=fixture()
    a=_ssh_argv("/usr/bin/ssh",validate_target(cfg,c),Path("/private/identity"),Path("/private/known_hosts"),5)
    assert a[0:4]==["/usr/bin/ssh","-F","/dev/null","-T"] and a[-3:]==["fixture","127.0.0.1",COMMAND]
    for opt in ("StrictHostKeyChecking=yes","IdentityAgent=none","IdentitiesOnly=yes","ProxyCommand=none","ProxyJump=none",
                "ControlMaster=no","ControlPath=none","ClearAllForwardings=yes","ForwardAgent=no","GlobalKnownHostsFile=/dev/null",
                "PasswordAuthentication=no","HostKeyAlgorithms=ssh-ed25519","UserKnownHostsFile=/private/known_hosts"):
        assert opt in a


def test_exchange_one_exact_attempt_and_secret_not_in_argv(monkeypatch):
    c,cfg,key=fixture();calls=[]
    monkeypatch.setattr("core.vnext_environment_transport.verify_ssh_binary",lambda x:"/usr/bin/ssh")
    def carrier(argv,data,*,env,timeout):
        calls.append(argv)
        p=Path(argv[argv.index("-i")+1]);assert p.read_bytes()==key and p.stat().st_mode&0o077==0
        known=next(x.split("=",1)[1] for x in argv if x.startswith("UserKnownHostsFile="))
        assert Path(known).read_text()=="[127.0.0.1]:2222 ssh-ed25519 "+cfg["host_key"]+"\n"
        assert not any("test-only" in a for a in argv) and "SSH_AUTH_SOCK" not in env
        raise Denied("failure")
    monkeypatch.setattr("core.vnext_environment_transport.bounded_process",carrier)
    with pytest.raises(Denied,match="failure"):exchange_ssh(c,cfg,key,now=101)
    assert len(calls)==1
    with pytest.raises(Denied,match="stale"):exchange_ssh(c,cfg,key,now=130)
    with pytest.raises(Denied,match="digest"):exchange_ssh(c,cfg,b"wrong",now=101)
    assert len(calls)==1


def test_bounded_subprocess_actual_stdin_stdout_and_failure():
    argv=[sys.executable,"-I","-c","import sys;sys.stdout.buffer.write(sys.stdin.buffer.read())"]
    assert bounded_process(argv,b"challenge",env={},timeout=2)==b"challenge"
    with pytest.raises(Denied,match="failed"):
        bounded_process([sys.executable,"-I","-c","import sys;sys.stdin.read();sys.exit(3)"],b"x",env={},timeout=2)
    with pytest.raises(Denied,match="output exceeded"):
        bounded_process([sys.executable,"-I","-c","import sys;sys.stdin.read();print('z'*70000)"],b"x",env={},timeout=2)
    with pytest.raises(Denied,match="output exceeded"):
        bounded_process([sys.executable,"-I","-c","import sys;sys.stdin.read();sys.stderr.write('z'*70000)"],b"x",env={},timeout=2)
    start=time.monotonic()
    with pytest.raises(Denied,match="deadline"):
        bounded_process([sys.executable,"-I","-c","import sys,time;sys.stdin.read();time.sleep(15)"],b"x",env={},timeout=0.2)
    assert time.monotonic()-start<2

def test_untrusted_ssh_binary_never_runs_even_with_matching_digest(tmp_path,monkeypatch):
    from core.vnext_environment_transport import verify_ssh_binary
    binary=tmp_path/"ssh";binary.write_bytes(b"not a trusted executable");binary.chmod(0o755)
    monkeypatch.setattr("core.vnext_environment_transport.SSH",binary)
    with pytest.raises(Denied,match="trust unavailable"):
        verify_ssh_binary(hashlib.sha256(binary.read_bytes()).hexdigest())
