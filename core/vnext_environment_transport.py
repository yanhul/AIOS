"""B25 non-authorizing, one-shot SSH measurement carrier.

A controller's private target configuration picks the exact SSH host, account,
host key and client identity. The only remote command is a fixed measurement
endpoint. Native admission and production remain outside this transport.
"""
import base64
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import struct
import subprocess
import tempfile
import time
from core.vnext_authority import Denied, canonical, exact
from core.vnext_environment import MAX_BYTES, validate_challenge

SCHEMA="aios.environment.ssh-target.v1"
COMMAND="aios-environment-measure-v1"
SSH=Path("/usr/bin/ssh")


def _hex(v):
    return type(v) is str and bool(re.fullmatch("[0-9a-f]{64}",v))


def _host_key(v):
    if type(v) is not str or len(v)>128:raise Denied("invalid SSH host key")
    try:raw=base64.b64decode(v,validate=True)
    except (ValueError,TypeError) as exc:raise Denied("invalid SSH host key") from exc
    if raw[:15]!=struct.pack(">I",11)+b"ssh-ed25519" or len(raw)!=51 or raw[15:19]!=struct.pack(">I",32):
        raise Denied("only exact Ed25519 host key is supported")
    return v


def validate_target(config,challenge):
    validate_challenge(challenge)
    exact(config,"schema target host port user host_key ssh_sha256 identity_file identity_sha256 timeout_seconds")
    if config["schema"]!=SCHEMA or config["target"]!=challenge["target"] or challenge["transport"]!="ssh":
        raise Denied("target or carrier mismatch")
    host=config["host"]
    try:ip=ipaddress.IPv4Address(host)
    except (ValueError,TypeError) as exc:raise Denied("explicit IPv4 target required") from exc
    if type(host) is not str or str(ip)!=host or ip.is_unspecified or ip.is_multicast or ip.is_link_local or host=="255.255.255.255":
        raise Denied("invalid explicit SSH host")
    if type(config["port"]) is not int or not 1<=config["port"]<=65535:
        raise Denied("invalid SSH port")
    if type(config["user"]) is not str or not re.fullmatch("[a-z_][a-z0-9_-]{0,31}",config["user"]):
        raise Denied("invalid SSH user")
    _host_key(config["host_key"])
    if not _hex(config["ssh_sha256"]) or not _hex(config["identity_sha256"]):
        raise Denied("exact SSH binary and client identity digests required")
    if type(config["identity_file"]) is not str or not Path(config["identity_file"]).is_absolute():
        raise Denied("explicit private identity path required")
    if type(config["timeout_seconds"]) is not int or not 1<=config["timeout_seconds"]<=60:
        raise Denied("bounded SSH timeout required")
    return config


def verify_ssh_binary(expected):
    """No PATH search, untrusted symlink, group/world-writable binary/ancestor."""
    try:
        actual=SSH.resolve(strict=True)
        if actual!=SSH:raise OSError("symbolic executable")
        for p in (actual,*actual.parents):
            st=p.lstat()
            if st.st_uid!=0 or st.st_mode&0o022 or stat.S_ISLNK(st.st_mode):raise OSError("unsafe executable chain")
        st=actual.stat()
        if not stat.S_ISREG(st.st_mode) or not os.access(actual,os.X_OK) or not 0<st.st_size<=16*1024*1024:
            raise OSError("unsafe executable")
        raw=actual.read_bytes()
        if hashlib.sha256(raw).hexdigest()!=expected:raise OSError("binary digest drift")
    except OSError as exc:raise Denied("SSH executable trust unavailable") from exc
    return str(actual)


def _ssh_argv(binary,config,identity,known_hosts,timeout):
    opts={
        "BatchMode":"yes","IdentitiesOnly":"yes","IdentityAgent":"none",
        "StrictHostKeyChecking":"yes","UpdateHostKeys":"no",
        "GlobalKnownHostsFile":"/dev/null","UserKnownHostsFile":str(known_hosts),
        "HostKeyAlgorithms":"ssh-ed25519","PubkeyAcceptedAlgorithms":"ssh-ed25519",
        "PreferredAuthentications":"publickey","PasswordAuthentication":"no","KbdInteractiveAuthentication":"no",
        "ProxyCommand":"none","ProxyJump":"none","PermitLocalCommand":"no",
        "ClearAllForwardings":"yes","ForwardAgent":"no","ForwardX11":"no","RequestTTY":"no",
        "ControlMaster":"no","ControlPath":"none","LogLevel":"ERROR",
        "ConnectTimeout":str(max(1,min(5,int(timeout)))),
    }
    return [binary,"-F","/dev/null","-T","-i",str(identity),"-p",str(config["port"]),
            *[s for k,v in opts.items() for s in ("-o",k+"="+v)],
            "-l",config["user"],config["host"],COMMAND]


def bounded_process(argv,data,*,env,timeout):
    """Bound stdin/stdout/stderr and supervisor lifetime; never expose remote logs."""
    if not 0<len(data)<=MAX_BYTES or not 0<timeout<=60:raise Denied("invalid transport bound")
    p=subprocess.Popen(argv,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                       env=env,start_new_session=True)
    deadline=time.monotonic()+timeout;outs={"out":bytearray(),"err":bytearray()};position=0;success=False
    try:
        with selectors.DefaultSelector() as sel:
            for pipe,mode,tag in ((p.stdin,selectors.EVENT_WRITE,"in"),(p.stdout,selectors.EVENT_READ,"out"),(p.stderr,selectors.EVENT_READ,"err")):
                os.set_blocking(pipe.fileno(),False);sel.register(pipe,mode,tag)
            while sel.get_map():
                remaining=deadline-time.monotonic()
                if remaining<=0:raise Denied("transport deadline exceeded")
                events=sel.select(remaining)
                if not events:raise Denied("transport deadline exceeded")
                for k,_ in events:
                    stream,tag=k.fileobj,k.data
                    if tag=="in":
                        try:position+=os.write(stream.fileno(),data[position:position+4096])
                        except (BrokenPipeError,OSError) as exc:raise Denied("transport closed input") from exc
                        if position==len(data):sel.unregister(stream);stream.close()
                    else:
                        try:chunk=os.read(stream.fileno(),4096)
                        except BlockingIOError:continue
                        if not chunk:sel.unregister(stream);stream.close();continue
                        outs[tag].extend(chunk)
                        if len(outs[tag])>MAX_BYTES:raise Denied("transport output exceeded bound")
        remaining=deadline-time.monotonic()
        if remaining<=0:raise Denied("transport deadline exceeded")
        if p.wait(timeout=remaining)!=0:raise Denied("transport failed")
        if not outs["out"] or time.monotonic()>deadline:raise Denied("invalid transport response")
        success=True
        return bytes(outs["out"])
    except (OSError,subprocess.TimeoutExpired) as exc:raise Denied("transport failed or expired") from exc
    finally:
        # Local SSH process group only; no claim of remote cancellation.
        if not success and p.poll() is None:
            try:os.killpg(p.pid,signal.SIGKILL)
            except ProcessLookupError:pass
        for pipe in (p.stdin,p.stdout,p.stderr):
            if not pipe.closed:pipe.close()
        try:p.wait(timeout=5)
        except subprocess.TimeoutExpired as exc:raise Denied("local transport cleanup unconfirmed") from exc


def exchange_ssh(challenge,config,identity_bytes,*,now=None):
    """Exactly one read-only attempt, no fallback and no command from caller."""
    config=validate_target(config,challenge);now=int(time.time()) if now is None else now
    if type(now) is not int or not challenge["issued_at"]<=now<challenge["expires_at"]:
        raise Denied("stale challenge before transport")
    if type(identity_bytes) is not bytes or not 0<len(identity_bytes)<=MAX_BYTES or hashlib.sha256(identity_bytes).hexdigest()!=config["identity_sha256"]:
        raise Denied("SSH identity digest mismatch")
    binary=verify_ssh_binary(config["ssh_sha256"])
    timeout=min(config["timeout_seconds"],challenge["expires_at"]-now)
    with tempfile.TemporaryDirectory(prefix="aios-ssh-") as tmp:
        root=Path(tmp);key=root/"identity";known_hosts=root/"known_hosts"
        # TemporaryDirectory is 0700; create credentials owner-only from outset.
        fd=os.open(key,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,"wb") as f:f.write(identity_bytes)
        name=config["host"] if config["port"]==22 else f'[{config["host"]}]:{config["port"]}'
        known_hosts.write_text(name+" ssh-ed25519 "+config["host_key"]+"\n");known_hosts.chmod(0o600)
        argv=_ssh_argv(binary,config,key,known_hosts,timeout)
        return bounded_process(argv,canonical(challenge).encode(),env={"HOME":tmp,"PATH":"/usr/bin:/bin","LANG":"C.UTF-8"},
                               timeout=timeout)
