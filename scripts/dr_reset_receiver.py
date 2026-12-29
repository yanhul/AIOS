#!/usr/bin/env python3
"""Product receiver enrollment: independent private DB + owner-endorsed identity.

No kernel/anchor DB access, provider credentials, command dispatch or effect
authority. The receiver creates its own instance; the owner separately signs
the exact descriptor, and W records both immutable proofs.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Denied,canonical,digest,exact,hex_digest,identifier
from core.vnext_anchor import AnchorDenied
from core.vnext_ipc import MAX_FRAME,IPCError,_object,_nonfinite
from core.vnext_service import load_config,registry,request
from core.vnext_witness_ipc import receiver_descriptor,receiver_endorsement

SCHEMA="aios.receiver-store.v1"


def own_key(cfg,receiver,path):
    principals,uids=registry(cfg);identifier(receiver)
    role=principals.get(receiver)
    if role is None or role.role!="receiver" or uids[receiver]!=os.getuid():raise Denied("registered receiver UID required")
    p=Path(path)
    if not p.is_absolute() or p.resolve(strict=True)!=p:raise Denied("noncanonical receiver key")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if st.st_uid!=os.getuid() or not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or st.st_size!=64:
            raise Denied("private single-link receiver key required")
        raw=os.read(fd,65)
        if len(raw)!=64:raise Denied("receiver key changed")
    finally:os.close(fd)
    key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw.decode("ascii")))
    if key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=role.key:
        raise Denied("receiver key differs from pinned registry")
    return principals,key


def state_dir(value):
    p=Path(value);st=p.lstat()
    if not p.is_absolute() or p.resolve()!=p or not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
        raise Denied("private receiver state directory required")
    return p


def sign(key,receiver,kind,body):
    env={"signer":receiver,"kind":kind,"body":body}
    return {**env,"signature":key.sign(canonical({"version":VERSION,**env}).encode()).hex()}


def _db_check(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1:
            raise Denied("unsafe receiver database")
    finally:os.close(fd)


def local_descriptor(cfg,receiver,root,key_path,*,initialize=False):
    principals,key=own_key(cfg,receiver,key_path)
    root=state_dir(root);path=root/"receiver.sqlite"
    hex_digest(cfg["store"])
    # No accidental alias or overlap with authority paths; the receiver may
    # not read or open these stores, even for identity discovery.
    for k in ("ledger","anchor_db"):
        reserved=Path(cfg[k])
        if not reserved.is_absolute() or root==reserved or root in reserved.parents or reserved in root.parents:
            raise Denied("receiver state overlaps authority storage")
    if initialize:
        if list(root.iterdir()):raise Denied("fresh private receiver root required")
        fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:os.fchmod(fd,0o600);os.fsync(fd)
        finally:os.close(fd)
        body={"store":cfg["store"],"receiver":receiver,"instance":secrets.token_hex(32),"receiver_key":principals[receiver].key.hex()}
        with sqlite3.connect(path) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE metadata(instance TEXT PRIMARY KEY)")
            db.execute("CREATE TABLE receiver_identity(schema TEXT PRIMARY KEY,body TEXT NOT NULL)")
            db.execute("CREATE TABLE applied(operation TEXT PRIMARY KEY,submission TEXT NOT NULL,receipt TEXT NOT NULL)")
            db.execute("INSERT INTO metadata VALUES(?)",(body["instance"],))
            db.execute("INSERT INTO receiver_identity VALUES(?,?)",(SCHEMA,canonical(body)))
        d=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)
    _db_check(path)
    with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
        row=db.execute("SELECT schema,body FROM receiver_identity").fetchall()
        ids=db.execute("SELECT instance FROM metadata").fetchall()
    if len(row)!=1 or row[0][0]!=SCHEMA or len(ids)!=1:raise Denied("invalid receiver database identity")
    body=json.loads(row[0][1],object_pairs_hook=_object,parse_constant=_nonfinite)
    exact(body,"store receiver instance receiver_key")
    if (body["store"],body["receiver"],body["instance"],body["receiver_key"])!=(cfg["store"],receiver,ids[0][0],principals[receiver].key.hex()):
        raise Denied("receiver store identity mismatch")
    env=sign(key,receiver,"receiver-descriptor",body)
    receiver_descriptor(principals,cfg["store"],env)
    return env,key


def _wrequest(cfg,op,args):
    principals,uids=registry(cfg);w=cfg["witness"]
    if principals[w].role!="witness":raise Denied("wrong witness registry")
    reply=request(cfg["witness_socket"],uids[w],{"op":op,"args":args})
    if type(reply) is not dict or type(reply.get("ok")) is not bool:raise IPCError("unrecognized W reply")
    if not reply["ok"]:raise Denied("witness denied enrollment operation")
    return reply.get("value")


def enroll(cfg,packet):
    exact(packet,"descriptor owner")
    principals,uids=registry(cfg);owner=packet["owner"];descriptor=packet["descriptor"]
    body=receiver_endorsement(principals,cfg["store"],descriptor,owner)
    if uids[owner["signer"]]!=os.getuid():raise Denied("owner enrollment UID required")
    expected={"status":"ENROLLED","store":cfg["store"],"receiver":body["receiver"],"instance":body["instance"],
              "descriptor":digest(descriptor),"owner_proof":digest(owner),"authority":"NONE"}
    value=_wrequest(cfg,"receiver-enroll",[descriptor,owner])
    if value!=expected:raise IPCError("unexpected enrollment acknowledgment")
    return value


def check(cfg,receiver,root,key_path):
    descriptor,key=local_descriptor(cfg,receiver,root,key_path)
    body={k:descriptor["body"][k] for k in ("store","receiver","instance")}
    env=sign(key,receiver,"receiver-enrollment-status",body)
    value=_wrequest(cfg,"receiver-status",[env])
    if type(value) is not dict or any(value.get(k)!=v for k,v in body.items()) or value.get("authority")!="NONE":
        raise IPCError("wrong enrollment status binding")
    if value.get("status")=="ENROLLED":
        exact(value,"store receiver instance status authority descriptor owner_proof")
        if value["descriptor"]!=digest(descriptor):raise IPCError("descriptor proof differs from local identity")
        hex_digest(value["owner_proof"])
    elif value.get("status")=="NOT_ENROLLED":
        exact(value,"store receiver instance status authority")
    else:raise IPCError("unrecognized enrollment status")
    return value


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("init","describe","enroll","check"))
    p.add_argument("--config",required=True,type=Path)
    p.add_argument("--receiver");p.add_argument("--state-root",type=Path);p.add_argument("--key",type=Path)
    a=p.parse_args(argv)
    try:
        cfg=load_config(a.config)
        if a.command=="enroll":
            if any(x is not None for x in (a.receiver,a.state_root,a.key)):raise Denied("enrollment takes signed packet only")
            raw=sys.stdin.buffer.read(MAX_FRAME+1)
            if not 0<len(raw)<=MAX_FRAME:raise Denied("bounded endorsement packet required")
            value=enroll(cfg,json.loads(raw.decode("utf-8"),object_pairs_hook=_object,parse_constant=_nonfinite))
        else:
            if None in (a.receiver,a.state_root,a.key):raise Denied("receiver identity and private state/key required")
            if a.command=="check":value=check(cfg,a.receiver,a.state_root,a.key)
            else:value,_=local_descriptor(cfg,a.receiver,a.state_root,a.key,initialize=a.command=="init")
        print(json.dumps(value,sort_keys=True));return 0
    except (OSError,IPCError):
        print(json.dumps({"status":"UNKNOWN","authority":"NONE","reason":"local storage or W reply unavailable; inspect existing identity, no auto retry"}));return 3
    except (Denied,AnchorDenied,ValueError,TypeError,KeyError,sqlite3.Error,RecursionError):
        print(json.dumps({"status":"DENIED","authority":"NONE","reason":"invalid receiver identity, owner endorsement or immutable W enrollment"}));return 2

if __name__=="__main__":raise SystemExit(main())
