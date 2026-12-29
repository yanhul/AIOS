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
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from core.vnext_authority import VERSION,Denied,canonical,digest,exact,hex_digest,identifier,COOPERATIVE_CAPABILITY
from core.vnext_anchor import AnchorDenied
from core.vnext_ipc import MAX_FRAME,IPCError,_object,_nonfinite,connect,send_frame,recv_frame,recv_fence_fds
from core.vnext_service import load_config,registry,request
from core.vnext_witness_ipc import receiver_descriptor,receiver_endorsement,verify_envelope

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


def retained_receipt(cfg,receiver,root,operation,view):
    """Only read the exact retained receipt; never generate/sign an effect."""
    path=state_dir(root)/"receiver.sqlite";_db_check(path)
    with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
        # Reject oversized or malformed rows before relaying to the kernel.
        row=db.execute("SELECT submission,receipt FROM applied WHERE operation=? "
                       "AND length(CAST(submission AS BLOB))<=? AND length(CAST(receipt AS BLOB))<=?",
                       (operation,MAX_FRAME,MAX_FRAME)).fetchone()
        if row is None:
            if db.execute("SELECT 1 FROM applied WHERE operation=?",(operation,)).fetchone():
                raise Denied("oversized retained receiver record")
            return None
    sub,receipt=(json.loads(raw,object_pairs_hook=_object,parse_constant=_nonfinite) for raw in row)
    if (canonical(sub),canonical(receipt))!=tuple(row):
        raise Denied("noncanonical retained receiver record")
    principals,_=registry(cfg)
    b=verify_envelope(principals,receipt,{"receiver"},"receipt")
    exact(b,"store effect operation submission evidence outcome receiver_instance"+(" proposal" if "proposal" in b else ""))
    for field in ("store","effect","operation","submission","evidence","receiver_instance"):hex_digest(b[field])
    if (receipt["signer"],b["store"],b["effect"],b["operation"],b["receiver_instance"],b["submission"],b["outcome"])!=(
            receiver,view["store"],view["effect"],operation,view["receiver_instance"],view["submission"],"OBSERVED_SUCCESS"):
        raise Denied("retained receipt does not bind authoritative submission")
    if digest(sub)!=view["submission"] or (sub["store"],sub["effect"],sub["operation"],sub["receiver"],sub["receiver_instance"])!=(
            view["store"],view["effect"],operation,receiver,view["receiver_instance"]):
        raise Denied("retained submission differs from authority")
    return receipt


def reconcile(cfg,receiver,root,key_path,effect,operation):
    hex_digest(effect);hex_digest(operation)
    descriptor,key=local_descriptor(cfg,receiver,root,key_path)
    body={"store":cfg["store"],"effect":effect,"operation":operation,
          "receiver_instance":descriptor["body"]["instance"]}
    env=sign(key,receiver,"receiver-reconciliation-status",body)
    def call(envelope):
        return request(cfg["kernel_socket"],cfg["kernel_uid"],{"request":envelope})
    reply=call(env)
    if type(reply) is not dict or reply.get("ok") is not True:
        raise IPCError("receiver operation status unavailable or denied")
    view=reply.get("value")
    exact(view,"store effect operation receiver_instance state submission receipt reserved authority")
    if any(view[k]!=v for k,v in body.items()) or view["authority"]!="NONE" or type(view["reserved"]) is not bool:
        raise IPCError("unexpected receiver reconciliation status")
    hex_digest(view["submission"])
    if view["state"] not in ("SUBMITTING","UNKNOWN_AFTER_SEND","OBSERVED","TERMINAL"):
        raise IPCError("unexpected historical receiver state")
    committed=view["state"] in ("OBSERVED","TERMINAL")
    if committed:
        hex_digest(view["receipt"])
        if not view["reserved"]:raise IPCError("historical receipt lacks reservation")
    elif view["receipt"] is not None:raise IPCError("unexpected committed receipt")
    out={**body,"kernel_state":view["state"],"reserved":view["reserved"],"authority":"NONE","retry":False}
    receipt=retained_receipt(cfg,receiver,root,operation,view)
    if receipt is None:
        return {**out,"status":"HOLD_MISSING_RECEIPT","provider_execution":"UNKNOWN"}
    if not view["reserved"]:raise Denied("retained receipt lacks witness reservation")
    proof=digest(receipt)
    if committed:
        if view["receipt"]!=proof:raise Denied("conflicting retained receipt")
        return {**out,"status":"ALREADY_RECONCILED","receipt":proof}
    # One explicit historical receipt delivery. No provider call. If response
    # is lost or denied, do not fabricate success or retry automatically.
    reply=call(receipt)
    if type(reply) is not dict or reply.get("ok") is not True or reply.get("value") not in ("OBSERVED","TERMINAL"):
        raise IPCError("receipt delivery uncertain; check status")
    return {**out,"status":"RECONCILED","receipt":proof,"kernel_state":reply["value"]}


def accept_handoff(cfg,receiver,root,key_path,effect,operation):
    """Retain authenticated submission metadata, no provider launch authority."""
    hex_digest(effect);hex_digest(operation)
    descriptor,key=local_descriptor(cfg,receiver,root,key_path)
    body={"store":cfg["store"],"effect":effect,"operation":operation,
          "receiver_instance":descriptor["body"]["instance"]}
    query=sign(key,receiver,"receiver-handoff-read",body)
    reply=request(cfg["kernel_socket"],cfg["kernel_uid"],{"request":query})
    if type(reply) is not dict or reply.get("ok") is not True:raise IPCError("handoff unavailable or denied")
    value=reply.get("value");exact(value,"status submission broker_request handoff_proof authority provider_launch")
    sub=value["submission"];broker=value["broker_request"]
    if value["status"]!="HANDOFF_PREPARED" or value["authority"]!="NONE" or value["provider_launch"]!="NOT_AUTHORIZED":
        raise Denied("unexpected handoff authority")
    if type(sub) is not dict or any(sub.get(k)!=v for k,v in body.items()) or sub.get("receiver")!=receiver:
        raise Denied("handoff submission receiver binding")
    if digest({k:v for k,v in sub.items() if k!="operation"})!=operation or sub.get("version")!=VERSION:
        raise Denied("handoff immutable operation mismatch")
    principals,_=registry(cfg)
    b=verify_envelope(principals,broker,{"broker"},"receiver-handoff")
    if broker["signer"]!=sub["broker"] or b!={"effect":effect,"operation":operation,"submission":digest(sub)} or value["handoff_proof"]!=digest(broker):
        raise Denied("handoff signed broker binding")
    path=state_dir(root)/"receiver.sqlite";_db_check(path)
    row=(canonical(sub),canonical(broker),canonical(query))
    with sqlite3.connect(path,isolation_level=None,timeout=15) as db:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        try:
            db.execute("CREATE TABLE IF NOT EXISTS handoffs(operation TEXT PRIMARY KEY,submission TEXT NOT NULL,broker TEXT NOT NULL,receiver_read TEXT NOT NULL)")
            previous=db.execute("SELECT submission,broker,receiver_read FROM handoffs WHERE operation=?",(operation,)).fetchone()
            if previous is None:db.execute("INSERT INTO handoffs VALUES(?,?,?,?)",(operation,*row))
            elif previous!=row:raise Denied("conflicting retained handoff")
            db.commit()
        except BaseException:
            db.rollback();raise
    return {**body,"status":"HANDOFF_RETAINED","submission":digest(sub),"handoff_proof":digest(broker),
            "authority":"NONE","provider_launch":"NOT_AUTHORIZED","retry":False}


def execute_local(cfg,receiver,root,key_path,effect,operation):
    """Commit exactly one private local counter receipt under transferred fences."""
    hex_digest(effect);hex_digest(operation)
    descriptor,key=local_descriptor(cfg,receiver,root,key_path)
    path=state_dir(root)/"receiver.sqlite";_db_check(path)
    with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
        row=db.execute("SELECT submission,broker FROM handoffs WHERE operation=?",(operation,)).fetchone()
        if row is None or db.execute("SELECT 1 FROM applied WHERE operation=?",(operation,)).fetchone():
            raise Denied("no unconsumed retained handoff; reconcile only")
    sub,broker=(json.loads(raw,object_pairs_hook=_object,parse_constant=_nonfinite) for raw in row)
    if (canonical(sub),canonical(broker))!=tuple(row):raise Denied("noncanonical retained handoff")
    principals,uids=registry(cfg)
    broker_body=verify_envelope(principals,broker,{"broker"},"receiver-handoff")
    body={"store":cfg["store"],"effect":effect,"operation":operation,
          "receiver_instance":descriptor["body"]["instance"],"handoff_proof":digest(broker)}
    if any(sub.get(k)!=v for k,v in body.items() if k!="handoff_proof") or sub.get("receiver")!=receiver or sub.get("capability")!=COOPERATIVE_CAPABILITY:
        raise Denied("only exact local counter handoff is qualified")
    if broker_body!={"effect":effect,"operation":operation,"submission":digest(sub)} or broker["signer"]!=sub["broker"]:
        raise Denied("local execution broker binding")
    query=sign(key,receiver,"receiver-execute-local",body)
    with connect(cfg["kernel_socket"],cfg["kernel_uid"]) as sock:
        send_frame(sock,{"request":query})
        reply=recv_frame(sock)
        if type(reply) is not dict or reply.get("ok") is not True:raise IPCError("local execution admission denied or unavailable")
        value=reply.get("value");exact(value,"status submission deadline authority")
        if value["status"]!="LOCAL_COUNTER_FENCED" or value["submission"]!=sub or value["authority"]!="LOCAL_COUNTER_ONLY" or type(value["deadline"]) is not int:
            raise Denied("local counter fence binding")
        fds=recv_fence_fds(sock,2)
        try:
            infos=[os.fstat(fd) for fd in fds]
            if len({(st.st_dev,st.st_ino) for st in infos})!=2 or any(
                not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode)!=0o600 or st.st_nlink!=1 or st.st_uid!=uid
                for st,uid in zip(infos,(cfg["kernel_uid"],uids[cfg["witness"]]))):
                raise Denied("wrong transferred authority descriptors")
            receipt=sign(key,receiver,"receipt",{"store":sub["store"],"effect":effect,"operation":operation,
                "submission":digest(sub),"receiver_instance":sub["receiver_instance"],
                "evidence":digest({"operation":operation,"submission":sub}),"outcome":"OBSERVED_SUCCESS"})
            with sqlite3.connect(path,isolation_level=None,timeout=5) as db:
                db.execute("PRAGMA synchronous=FULL");db.execute("BEGIN IMMEDIATE")
                try:
                    if db.execute("SELECT 1 FROM applied WHERE operation=?",(operation,)).fetchone():
                        raise Denied("local operation already committed; reconcile only")
                    db.execute("INSERT INTO applied VALUES(?,?,?)",(operation,canonical(sub),canonical(receipt)))
                    if time.time()>=value["deadline"]:raise Denied("receiver deadline expired")
                    db.commit()
                except BaseException:db.rollback();raise
        finally:
            # Close, never explicitly unlock shared open descriptions. The
            # lock remains inherited even if either origin process died.
            for fd in fds:os.close(fd)
        send_frame(sock,{"finish":"commit","receipt":receipt})
        reply=recv_frame(sock)
        if type(reply) is not dict or reply.get("ok") is not True or reply.get("value") not in ("OBSERVED","TERMINAL"):
            raise IPCError("local receipt acknowledgement uncertain; reconcile")
        return {**body,"status":"LOCAL_COUNTER_OBSERVED","receipt":digest(receipt),"kernel_state":reply["value"],
                "authority":"NONE","provider_launch":"NOT_AUTHORIZED","retry":False}


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("command",choices=("init","describe","enroll","check","reconcile","accept-handoff","execute-local"))
    p.add_argument("--config",required=True,type=Path)
    p.add_argument("--receiver");p.add_argument("--state-root",type=Path);p.add_argument("--key",type=Path)
    p.add_argument("--effect");p.add_argument("--operation")
    a=p.parse_args(argv)
    try:
        cfg=load_config(a.config)
        if a.command not in ("reconcile","accept-handoff","execute-local") and (a.effect is not None or a.operation is not None):raise Denied("operation arguments only for reconciliation")
        if a.command=="enroll":
            if any(x is not None for x in (a.receiver,a.state_root,a.key)):raise Denied("enrollment takes signed packet only")
            raw=sys.stdin.buffer.read(MAX_FRAME+1)
            if not 0<len(raw)<=MAX_FRAME:raise Denied("bounded endorsement packet required")
            value=enroll(cfg,json.loads(raw.decode("utf-8"),object_pairs_hook=_object,parse_constant=_nonfinite))
        else:
            if None in (a.receiver,a.state_root,a.key):raise Denied("receiver identity and private state/key required")
            if a.command in ("reconcile","accept-handoff","execute-local"):
                if a.effect is None or a.operation is None:raise Denied("exact effect and operation required")
                fn={"reconcile":reconcile,"accept-handoff":accept_handoff,"execute-local":execute_local}[a.command]
                value=fn(cfg,a.receiver,a.state_root,a.key,a.effect,a.operation)
            elif a.command=="check":value=check(cfg,a.receiver,a.state_root,a.key)
            else:value,_=local_descriptor(cfg,a.receiver,a.state_root,a.key,initialize=a.command=="init")
        print(json.dumps(value,sort_keys=True));return 2 if a.command=="reconcile" and value.get("status")=="HOLD_MISSING_RECEIPT" else 0
    except (OSError,IPCError):
        print(json.dumps({"status":"UNKNOWN","authority":"NONE","retry":False,"reason":"local storage or authenticated service reply unavailable; inspect existing evidence, no auto retry"}));return 3
    except (Denied,AnchorDenied,ValueError,TypeError,KeyError,sqlite3.Error,RecursionError):
        print(json.dumps({"status":"DENIED","authority":"NONE","reason":"invalid receiver identity, enrollment or retained receipt binding"}));return 2

if __name__=="__main__":raise SystemExit(main())
