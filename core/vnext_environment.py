"""B24: portable, read-only environment capability observations.

A registered host operator signs a challenge-bound observation. It is never an
execution permit, runtime attestation against a malicious host, or substitute for
the three native enforcement paths. Local/SSH/cloud-exec are carriers, not proof.
"""
from pathlib import Path
import hashlib
import os
import platform
import re
import secrets
import shutil
import socket
import stat
import struct
import tempfile
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from core.vnext_authority import Denied, canonical, digest, exact

CHALLENGE="aios.environment.challenge.v1"
REPORT="aios.environment.report.v1"
ROLE="aios.environment.role.v1"
TRANSPORTS=frozenset(("local","ssh","cloud-exec"))
ROLES={
    "timon":frozenset(("native_fence","unix_socket_denial","strict_enabled")),
    "openduet":frozenset(("native_launcher","strict_probe","broker_boundary","stop_tracking")),
    "orchestra":frozenset(("kernel_sandbox","privilege_drop","readonly_oracle")),
}
PROFILES=frozenset(("native-strict","lab","development","unsupported"))
STATES=frozenset(("PASS","FAIL","UNKNOWN"))
MAX_TTL=120
MAX_BYTES=65536


def _hex(v,n=64):
    return type(v) is str and bool(re.fullmatch("[0-9a-f]{"+str(n)+"}",v))


def _token(v):
    return type(v) is str and bool(re.fullmatch("[a-z0-9][a-z0-9-]{0,63}",v))


def _positive(v,ceiling):
    return type(v) is int and 0<v<=ceiling


def _pins(pins):
    if type(pins) is not dict or set(pins)!=set(ROLES):raise Denied("exact role pins required")
    for item in pins.values():
        exact(item,"commit tree")
        if not _hex(item["commit"],40) or not _hex(item["tree"],40):raise Denied("invalid role release")


def validate_challenge(c):
    if type(c) is not dict:raise Denied("invalid environment challenge")
    exact(c,"schema target transport nonce issued_at expires_at policy_sha256 pins minimum_free_bytes expected_boot")
    if (c["schema"]!=CHALLENGE or not _token(c["target"]) or type(c["transport"]) is not str or c["transport"] not in TRANSPORTS or
        not _hex(c["nonce"]) or not _hex(c["policy_sha256"]) or
        not _positive(c["issued_at"],2**63-1) or not _positive(c["expires_at"],2**63-1) or
        not 0<c["expires_at"]-c["issued_at"]<=MAX_TTL or
        not _positive(c["minimum_free_bytes"],2**40) or
        (c["expected_boot"] is not None and not _hex(c["expected_boot"]))):
        raise Denied("invalid environment challenge scope or freshness")
    _pins(c["pins"])
    return c


def issue(target,transport,pins,policy_sha256,minimum_free_bytes,*,expected_boot=None,now=None,ttl=60):
    now=int(time.time()) if now is None else now
    if not _positive(now,2**63-1) or not _positive(ttl,MAX_TTL):raise Denied("invalid challenge lifetime")
    return validate_challenge({"schema":CHALLENGE,"target":target,"transport":transport,"nonce":secrets.token_hex(32),
        "issued_at":now,"expires_at":now+ttl,"policy_sha256":policy_sha256,"pins":pins,
        "minimum_free_bytes":minimum_free_bytes,"expected_boot":expected_boot})


def _validate_role(name,r):
    if type(r) is not dict:raise Denied("invalid role report")
    exact(r,"schema component profile status checks authority")
    if (r["schema"]!=ROLE or r["component"]!=name or type(r["profile"]) is not str or r["profile"] not in PROFILES or
        type(r["status"]) is not str or r["status"] not in STATES or r["authority"]!="NONE" or type(r["checks"]) is not dict or
        not 0<len(r["checks"])<=32):
        raise Denied("invalid role report")
    for k,v in r["checks"].items():
        if type(k) is not str or not re.fullmatch("[a-z][a-z0-9_]{0,47}",k) or type(v) is not str or v not in STATES:raise Denied("invalid role check")
    if r["status"]=="PASS" and (r["profile"]!="native-strict" or "FAIL" in r["checks"].values() or any(r["checks"].get(k)!="PASS" for k in ROLES[name])):
        raise Denied("role PASS is not supported by required checks")
    return r


def _validate_host(h):
    if type(h) is not dict:raise Denied("invalid host report")
    exact(h,"platform architecture kernel boot_digest uid_class unix_peer procfs disk_free_bytes")
    if (h["platform"] not in ("linux","darwin","windows","other") or
        type(h["architecture"]) is not str or not re.fullmatch("[A-Za-z0-9_.-]{1,32}",h["architecture"]) or
        type(h["kernel"]) is not str or not re.fullmatch("[A-Za-z0-9_.+-]{1,128}",h["kernel"]) or
        (h["boot_digest"] is not None and not _hex(h["boot_digest"])) or
        h["uid_class"] not in ("nonroot","root","unknown") or type(h["unix_peer"]) is not str or h["unix_peer"] not in STATES or type(h["procfs"]) is not str or h["procfs"] not in STATES or
        (h["disk_free_bytes"] is not None and (type(h["disk_free_bytes"]) is not int or not 0<=h["disk_free_bytes"]<=2**63-1))):
        raise Denied("invalid host evidence")
    return h


def _unix_probe():
    """Probe an actual private AF_UNIX connection and Linux peer credentials."""
    if not hasattr(socket,"AF_UNIX") or not hasattr(socket,"SO_PEERCRED"):return "UNKNOWN"
    try:
        with tempfile.TemporaryDirectory(prefix="aios-env-") as tmp:
            sockpath=str(Path(tmp)/"peer")
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener, socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as client:
                listener.settimeout(1);client.settimeout(1)
                listener.bind(sockpath);listener.listen(1);client.connect(sockpath)
                peer,_=listener.accept()
                with peer:
                    peer.settimeout(1)
                    pid,uid,_gid=struct.unpack("3i",peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i")))
                    client.sendall(b"AIOS")
                    return "PASS" if (pid,uid,peer.recv(4))==(os.getpid(),os.getuid(),b"AIOS") else "FAIL"
    except (OSError,AttributeError,ValueError):return "FAIL"


def observe_host(target,workspace):
    """No model, network or host allocation; no raw hostname/path/key exported."""
    if not _token(target):raise Denied("invalid environment target")
    kind={"Linux":"linux","Darwin":"darwin","Windows":"windows"}.get(platform.system(),"other")
    arch=platform.machine() or "unknown";kernel=platform.release() or "unknown"
    if not re.fullmatch("[A-Za-z0-9_.-]{1,32}",arch):arch="unknown"
    if not re.fullmatch("[A-Za-z0-9_.+-]{1,128}",kernel):kernel="unknown"
    boot=None;proc="UNKNOWN"
    if kind=="linux":
        try:
            raw=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            if not re.fullmatch("[0-9a-f-]{36}",raw) or not Path("/proc/self/status").is_file():raise OSError("bad procfs")
            boot=hashlib.sha256(("aios-env-boot-v1:"+target+":"+raw).encode()).hexdigest();proc="PASS"
        except OSError:proc="FAIL"
    uid="unknown" if not hasattr(os,"getuid") else ("root" if os.getuid()==0 else "nonroot")
    free=None
    try:
        path=Path(workspace)
        if not path.is_absolute() or path.resolve(strict=True)!=path or not path.is_dir():raise OSError("unsafe workspace")
        free=shutil.disk_usage(path).free
    except (OSError,ValueError):pass
    return _validate_host({"platform":kind,"architecture":arch,"kernel":kernel,"boot_digest":boot,"uid_class":uid,
                "unix_peer":_unix_probe() if kind=="linux" else "UNKNOWN","procfs":proc,"disk_free_bytes":free})


def _role_records(records,c):
    if type(records) is not dict or set(records)!=set(ROLES):raise Denied("exact role observation slots required")
    for name,item in records.items():
        if item is None:continue
        if type(item) is not dict:raise Denied("invalid role observation")
        exact(item,"release report")
        if item["release"]!=c["pins"][name]:raise Denied("role release mismatch")
        _validate_role(name,item["report"])
    return records


def sign_observation(c,*,target,transport,host,records,key,now=None):
    validate_challenge(c);now=int(time.time()) if now is None else now
    if c["target"]!=target or c["transport"]!=transport or type(now) is not int or not c["issued_at"]<=now<=c["expires_at"]:
        raise Denied("challenge target, carrier or time mismatch")
    _validate_host(host);_role_records(records,c)
    body={"schema":REPORT,"challenge":digest(c),"target":target,"transport":transport,"observed_at":now,
          "host":host,"roles":records,"authority":"NONE"}
    raw=canonical(body).encode()
    if len(raw)>MAX_BYTES:raise Denied("oversized environment observation")
    return {"body":body,"signature":key.sign(raw).hex()}


def evaluate(c,envelope,*,registered_key,now=None):
    """Verify registered host signature and freshness. Never creates a permit."""
    validate_challenge(c);now=int(time.time()) if now is None else now
    if type(envelope) is not dict:raise Denied("invalid signed observation")
    exact(envelope,"body signature")
    b=envelope["body"]
    if type(b) is not dict or not _hex(envelope["signature"],128):raise Denied("invalid signed observation")
    exact(b,"schema challenge target transport observed_at host roles authority")
    raw=canonical(b).encode()
    if len(raw)>MAX_BYTES:raise Denied("oversized environment observation")
    try:Ed25519PublicKey.from_public_bytes(registered_key).verify(bytes.fromhex(envelope["signature"]),raw)
    except (ValueError,TypeError,InvalidSignature) as exc:raise Denied("untrusted environment signature") from exc
    if (b["schema"]!=REPORT or b["challenge"]!=digest(c) or b["target"]!=c["target"] or b["transport"]!=c["transport"] or
        b["authority"]!="NONE" or type(now) is not int or type(b["observed_at"]) is not int or
        not c["issued_at"]<=b["observed_at"]<=now<=c["expires_at"]):
        raise Denied("stale or rebound environment observation")
    h=_validate_host(b["host"]);roles=_role_records(b["roles"],c)
    if c["expected_boot"] is not None and h["boot_digest"]!=c["expected_boot"]:raise Denied("environment boot changed")
    missing=[]
    if h["platform"]!="linux":missing.append("host.native_linux_unqualified")
    if h["uid_class"]!="nonroot":missing.append("host.nonroot_unqualified")
    if h["procfs"]!="PASS" or h["boot_digest"] is None:missing.append("host.boot_unqualified")
    if h["unix_peer"]!="PASS":missing.append("host.unix_peer_unqualified")
    if h["disk_free_bytes"] is None or h["disk_free_bytes"]<c["minimum_free_bytes"]:missing.append("host.disk_unqualified")
    for name in sorted(ROLES):
        if roles[name] is None:missing.append(name+".missing")
        elif roles[name]["report"]["profile"]!="native-strict" or roles[name]["report"]["status"]!="PASS":
            missing.append(name+".native_preflight_unqualified")
    return {"schema":"aios.environment.decision.v1","target":c["target"],"transport":c["transport"],
            "status":"HOLD" if missing else "READY_FOR_NATIVE_RECHECK","missing":missing,"observed_at":b["observed_at"],
            "expires_at":c["expires_at"],"observation_sha256":digest(b),"authority":"NONE","production":"HOLD"}
