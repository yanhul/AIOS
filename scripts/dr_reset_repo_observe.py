#!/usr/bin/env python3
"""Trusted oracle's B7 capture client. No model, checkout, test or publication.

Read owner-signed plan on stdin; oracle operator separately provisions the
trusted immutable Git directory and private key. The signed observation
travels directly to AIOS, never via the worker. No fallback or retry.
"""
import argparse
import json
import os
from pathlib import Path
import stat
import sys
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Denied,canonical
from core.vnext_anchor import AnchorDenied
from core.vnext_git_capture import capture
from core.vnext_ipc import MAX_FRAME,IPCError,_object,_nonfinite
from core.vnext_repo_review import validate_plan,oid
from core.vnext_service import load_config,registry,request
from core.vnext_witness_ipc import verify_envelope


def sign_observation(cfg,owner_envelope,git_dir,candidate,key_path):
    principals,uids=registry(cfg)
    plan=validate_plan(verify_envelope(principals,owner_envelope,{"owner"},"repo-review-plan"))
    oracle=plan["oracle"]
    role=principals.get(oracle)
    if role is None or role.role!="oracle" or uids[oracle]!=os.getuid():
        raise Denied("independent oracle UID required")
    if plan["store"]!=cfg["store"] or plan["expires"]<=int(time.time()):
        raise Denied("wrong or expired review plan")
    p=Path(key_path)
    if not p.is_absolute() or p.resolve(strict=True)!=p:
        raise Denied("unsafe oracle key path")
    # Validate the opened file, not only a prior path lookup.
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW)
    try:
        info=os.fstat(fd)
        if info.st_uid!=os.getuid() or not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode)!=0o600 or info.st_size!=64:
            raise Denied("oracle key must be private hex Ed25519 key")
        raw=os.read(fd,65)
    finally:
        os.close(fd)
    key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw.decode("ascii")))
    if key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=role.key:
        raise Denied("oracle key does not match pinned registry")
    facts=capture(git_dir,plan,candidate)
    if plan["expires"]<=int(time.time()):raise Denied("review plan expired during capture")
    body={"kind":"repo-review-observation","signer":oracle,"body":facts}
    return {**body,"signature":key.sign(canonical({"version":VERSION,**body}).encode()).hex()}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True,type=Path)
    p.add_argument("--git-dir",required=True,type=Path)
    p.add_argument("--candidate",required=True)
    p.add_argument("--oracle-key",required=True,type=Path)
    a=p.parse_args(argv)
    try:
        raw=sys.stdin.buffer.read(MAX_FRAME+1)
        if not 0<len(raw)<=MAX_FRAME:raise Denied("bounded plan required")
        plan=json.loads(raw.decode("utf-8"),object_pairs_hook=_object,parse_constant=_nonfinite)
        cfg=load_config(a.config);oid(a.candidate)
        signed=sign_observation(cfg,plan,a.git_dir,a.candidate,a.oracle_key)
    except (OSError,ValueError,TypeError,KeyError,RecursionError,AnchorDenied):
        print(json.dumps({"ok":False,"status":"DENIED","authority":"NONE","reason":"invalid plan, oracle or immutable capture"}))
        return 2
    try:
        reply=request(cfg["kernel_socket"],cfg["kernel_uid"],{"request":signed})
        if type(reply) is not dict or type(reply.get("ok")) is not bool:
            raise IPCError("unrecognized service reply")
        print(json.dumps(reply,sort_keys=True))
        return 0 if reply["ok"] else 2
    except (OSError,IPCError):
        print(json.dumps({"ok":False,"status":"UNKNOWN","authority":"NONE","reason":"reply unavailable; reconcile owner status, no retry"}))
        return 3


if __name__=="__main__":
    sys.exit(main())
