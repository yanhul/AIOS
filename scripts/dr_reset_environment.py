#!/usr/bin/env python3
"""B24 portable environment observation via bounded JSON stdio (no execution).

The existing trusted operator can carry the challenge and report over an
authorized SSH/cloud command channel or local process. This module opens no
network connection, allocates no machine, and accepts no arbitrary command.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core.vnext_authority import Denied, canonical, exact
from core.vnext_environment import MAX_BYTES, ROLES, issue, observe_host, sign_observation, evaluate, validate_challenge
from core.vnext_ipc import _object, _nonfinite


def decode(raw):
    if not 0<len(raw)<=MAX_BYTES:raise Denied("bounded environment JSON required")
    return json.loads(raw.decode(),object_pairs_hook=_object,parse_constant=_nonfinite)


def bounded_file(path,*,private=False):
    path=Path(path)
    if not path.is_absolute() or path.resolve(strict=True)!=path:raise Denied("absolute non-symlink input required")
    if private:
        parent=path.parent.stat()
        if parent.st_uid!=os.getuid() or parent.st_mode&0o077:raise Denied("private operator directory required")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or not 0<st.st_size<=MAX_BYTES:
            raise Denied("bounded regular input required")
        if private and (st.st_uid!=os.getuid() or st.st_mode&0o077):raise Denied("private operator input required")
        with os.fdopen(fd,"rb",closefd=False) as stream:raw=stream.read(MAX_BYTES+1)
        after=os.fstat(fd)
        if len(raw)!=st.st_size or (st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)!=(after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns):
            raise Denied("operator input changed during read")
        return raw
    finally:os.close(fd)


def key_file(path,*,private=False):
    raw=bounded_file(path,private=private).decode("ascii").strip()
    if len(raw)!=64 or any(c not in "0123456789abcdef" for c in raw):raise Denied("exact key format required")
    return bytes.fromhex(raw)


def checkout_pin(path):
    p=Path(path)
    if not p.is_absolute() or p.resolve(strict=True)!=p or not p.is_dir():raise Denied("invalid operator checkout")
    env={"PATH":"/usr/bin:/bin","HOME":"/nonexistent","GIT_CONFIG_GLOBAL":"/dev/null",
         "GIT_CONFIG_NOSYSTEM":"1","GIT_TERMINAL_PROMPT":"0","LANG":"C.UTF-8"}
    def git(*args):
        q=subprocess.run(["/usr/bin/git","-c","core.hooksPath=/dev/null","-c","core.fsmonitor=false","-C",str(p),*args],
                         env=env,capture_output=True,timeout=15)
        if q.returncode:raise Denied("checkout source pin or cleanliness unavailable")
        return q.stdout.decode().strip()
    commit=git("rev-parse","HEAD");tree=git("rev-parse","HEAD^{tree}")
    git("diff","--no-ext-diff","--no-textconv","--quiet","HEAD","--")
    if git("rev-parse","HEAD")!=commit or git("rev-parse","HEAD^{tree}")!=tree:raise Denied("checkout changed")
    return {"commit":commit,"tree":tree}


def records(config,challenge):
    """Only operator-provided native diagnostics; signing is not a runtime probe."""
    result={name:None for name in ROLES}
    if config is None:return result
    document=decode(bounded_file(config,private=True))
    if type(document) is not dict or not set(document)<=set(ROLES):raise Denied("invalid role sources")
    for name,item in document.items():
        exact(item,"checkout report_file report_sha256")
        release=checkout_pin(item["checkout"])
        if release!=challenge["pins"][name]:raise Denied("role exact source mismatch")
        raw=bounded_file(item["report_file"],private=True)
        if hashlib.sha256(raw).hexdigest()!=item["report_sha256"]:raise Denied("role diagnostic digest mismatch")
        result[name]={"release":release,"report":decode(raw)}
    return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("issue")
    for k in ("target","transport","pins-file","policy-sha256"):a.add_argument("--"+k,required=True)
    a.add_argument("--minimum-free-bytes",type=int,required=True);a.add_argument("--expected-boot");a.add_argument("--ttl",type=int,default=60)
    a=sub.add_parser("measure")
    for k in ("target","transport","workspace","key-file"):a.add_argument("--"+k,required=True)
    a.add_argument("--roles-file")
    a=sub.add_parser("evaluate");a.add_argument("--challenge-file",required=True);a.add_argument("--key-file",required=True)
    a=p.parse_args(argv)
    try:
        if a.command=="issue":
            out=issue(a.target,a.transport,decode(bounded_file(a.pins_file,private=True)),a.policy_sha256,a.minimum_free_bytes,
                      expected_boot=a.expected_boot,ttl=a.ttl)
        elif a.command=="measure":
            challenge=validate_challenge(decode(sys.stdin.buffer.read(MAX_BYTES+1)))
            if (challenge["target"]!=a.target or challenge["transport"]!=a.transport or
                not challenge["issued_at"]<=int(time.time())<=challenge["expires_at"]):
                raise Denied("challenge outside local operator scope")
            out=sign_observation(challenge,target=a.target,transport=a.transport,host=observe_host(a.target,a.workspace),
                                  records=records(a.roles_file,challenge),
                                  key=Ed25519PrivateKey.from_private_bytes(key_file(a.key_file,private=True)))
        else:
            # Challenge and public key are operator-local, never sourced from the response.
            out=evaluate(decode(bounded_file(a.challenge_file,private=True)),decode(sys.stdin.buffer.read(MAX_BYTES+1)),
                         registered_key=key_file(a.key_file,private=True))
        print(canonical(out))
        return 0 if out.get("status")!="HOLD" else 3
    except (Denied,OSError,ValueError,TypeError,KeyError,AttributeError,RecursionError,subprocess.TimeoutExpired):
        # Do not export paths, input content or keys.
        print(canonical({"status":"DENIED","authority":"NONE","production":"HOLD"}))
        return 2


if __name__=="__main__":sys.exit(main())
