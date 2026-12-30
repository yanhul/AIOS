"""Separate-UID W/anchor reference IPC. No production witness is provisioned.

The W service owns its local commitment and negative journal. Kernel clients
authenticate the server UID; the server checks kernel/operator UID and signed
negative facts. Fences are held over a live local socket connection. A lost W
process/lock is NOT a globally atomic provider revocation proof.
"""
from contextlib import contextmanager
import socketserver
import os
import re
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from core.vnext_anchor import AnchorDenied
from core.vnext_authority import VERSION,canonical,digest,hex_digest,identifier,exact
from core.vnext_ipc import IPCError,LocalServer,connect,peer_uid,recv_frame,send_frame,send_fence_fds,recv_fence_fds

SIMPLE={"verify":2,"reserve":3,"receiver_identity":2,"reserve_receiver":5,
        "receiver_reservation":5,"is_negative":3,"record_negative":4,"is_graph_stopped":2}
FENCE={"fence":4,"receiver_fence":9,"receiver_fence_fd":9}


def verify_envelope(principals,envelope,roles,kind):
    exact(envelope,"signer kind body signature")
    p=principals.get(envelope["signer"])
    if p is None or p.role not in roles or envelope["kind"]!=kind:
        raise AnchorDenied("negative/grant signer not trusted")
    try:
        if type(envelope["signature"]) is not str or not re.fullmatch("[0-9a-f]{128}",envelope["signature"]):
            raise ValueError("signature encoding")
        sig=bytes.fromhex(envelope["signature"])
        body=envelope["body"]
        Ed25519PublicKey.from_public_bytes(p.key).verify(sig,canonical(
            {"version":VERSION,"kind":kind,"signer":envelope["signer"],"body":body}).encode())
    except (InvalidSignature,ValueError,TypeError) as exc:
        raise AnchorDenied("invalid W envelope") from exc
    return body


LEDGER_STATUS_REQUEST="witness-ledger-status"
LEDGER_STATUS_RECEIPT="witness-ledger-status-receipt"
LEDGER_STATUS_MAX_AGE=30


def verify_ledger_status(principals,request,reply,witness,*,now=None):
    """Bind an observation to an owner-signed fresh challenge and the pinned W.

    The observation is not a fence. A later cutover must compare-and-reserve
    the exact predecessor independently; no execution is authorized here.
    """
    q=verify_envelope(principals,request,{"owner"},LEDGER_STATUS_REQUEST)
    exact(q,"store challenge");hex_digest(q["store"]);hex_digest(q["challenge"])
    b=verify_envelope(principals,reply,{"witness"},LEDGER_STATUS_RECEIPT)
    exact(b,"store owner challenge request head pending observed_at authority")
    if reply["signer"]!=witness or (b["store"],b["owner"],b["challenge"],b["request"],b["authority"])!=(
            q["store"],request["signer"],q["challenge"],digest(request),"NONE"):
        raise AnchorDenied("W ledger status binding mismatch")
    hex_digest(b["head"])
    if b["pending"] is not None:
        hex_digest(b["pending"])
        if b["pending"]==b["head"]:raise AnchorDenied("invalid pending head")
    now=int(time.time()) if now is None else now
    if type(now) is not int or type(b["observed_at"]) is not int or not 0<=now-b["observed_at"]<=LEDGER_STATUS_MAX_AGE:
        raise AnchorDenied("stale or future W ledger observation")
    return b


CUTOVER_APPROVAL="ledger-cutover-approval"
CUTOVER_RESERVED="ledger-cutover-reserved"
CUTOVER_FINISHED="ledger-cutover-finished"
CUTOVER_RESERVATION="ledger-cutover-reservation"
CUTOVER_MODES=("offline-reference","production")
# The only stop-proof kind this release can evaluate. It is a LOCAL observation
# (exclusive ledger fence + no other open handle), valid for a disposable
# offline reference copy only. A production stop proof needs an independent
# verifier that does not exist yet, so production approvals fail closed.
REFERENCE_STOP_PROOF={"kind":"offline-reference-local-scan","independent":False}


def verify_cutover_approval(principals,envelope,*,store,now=None,require_unexpired=True):
    """Owner approval binding one exact v2->v3 cutover. Never a lease.

    Binds release identity, store, exact predecessor and new head, candidate
    and manifest byte hashes, cutoff, target identity, mode and stop proof.
    `expires` is chosen by the owner; this code supplies no default.
    """
    b=verify_envelope(principals,envelope,{"owner"},CUTOVER_APPROVAL)
    exact(b,"store release predecessor new_head candidate_sha256 manifest_sha256 launch_mode_cutoff mode stop_proof target expires")
    for k in ("store","release","predecessor","new_head","candidate_sha256","manifest_sha256","target"):hex_digest(b[k])
    if b["store"]!=store:raise AnchorDenied("cutover approval for another store")
    if b["predecessor"]==b["new_head"]:raise AnchorDenied("cutover does not advance the head")
    if type(b["launch_mode_cutoff"]) is not int or b["launch_mode_cutoff"]<0:raise AnchorDenied("invalid cutoff")
    if b["mode"] not in CUTOVER_MODES:raise AnchorDenied("unknown cutover mode")
    if type(b["expires"]) is not int:raise AnchorDenied("owner-chosen expiry required")
    if b["mode"]!="offline-reference" or b["stop_proof"]!=REFERENCE_STOP_PROOF:
        raise AnchorDenied("production exclusive-stop proof and custody are not qualified; HOLD")
    if require_unexpired:
        now=int(time.time()) if now is None else now
        if type(now) is not int or now>=b["expires"]:raise AnchorDenied("cutover approval expired")
    return b


def receiver_descriptor(principals,store,envelope):
    """Validate a receiver's proof of possession and exact immutable store identity."""
    body=verify_envelope(principals,envelope,{"receiver"},"receiver-descriptor")
    exact(body,"store receiver instance receiver_key")
    hex_digest(body["store"]);hex_digest(body["instance"]);hex_digest(body["receiver_key"]);identifier(body["receiver"])
    if (body["store"],body["receiver"],body["receiver_key"])!=(store,envelope["signer"],principals[envelope["signer"]].key.hex()):
        raise AnchorDenied("receiver descriptor binding")
    return body


def receiver_endorsement(principals,store,descriptor,owner):
    body=receiver_descriptor(principals,store,descriptor)
    endorsement=verify_envelope(principals,owner,{"owner"},"witness-receiver-enroll")
    exact(endorsement,"store receiver instance descriptor")
    if endorsement!={"store":store,"receiver":body["receiver"],"instance":body["instance"],"descriptor":digest(descriptor)}:
        raise AnchorDenied("owner receiver endorsement binding")
    return body


class RemoteAnchor:
    def __init__(self,path,witness_uid):
        self.path=path;self.uid=witness_uid

    def _rpc(self,op,*args):
        try:
            with connect(self.path,self.uid) as s:
                send_frame(s,{"op":op,"args":list(args)})
                reply=recv_frame(s)
                if reply.get("ok") is not True:raise AnchorDenied("witness operation denied")
                return reply.get("value")
        except (OSError,IPCError) as exc:raise AnchorDenied("witness IPC unavailable") from exc

    def verify(self,*args):return self._rpc("verify",*args)
    def reserve(self,*args):return self._rpc("reserve",*args)
    def receiver_identity(self,*args):return self._rpc("receiver_identity",*args)
    def reserve_receiver(self,*args):return self._rpc("reserve_receiver",*args)
    def receiver_reservation(self,*args):return self._rpc("receiver_reservation",*args)
    def is_negative(self,*args):return self._rpc("is_negative",*args)
    def record_negative(self,*args):return self._rpc("record_negative",*args)
    def is_graph_stopped(self,*args):return self._rpc("is_graph_stopped",*args)
    def record_graph_stop(self,store,graph,envelope):
        return self._rpc("graph-stop",store,graph,envelope)
    def checkpoint(self,issuer,permit,challenge):return self._rpc("checkpoint",issuer,permit,challenge)

    @contextmanager
    def _fence(self,op,*args):
        try:s=connect(self.path,self.uid)
        except (OSError,IPCError) as exc:raise AnchorDenied("witness fence unavailable") from exc
        try:
            send_frame(s,{"op":op,"args":list(args)})
            ack=recv_frame(s)
            if ack.get("ok") is not True:raise AnchorDenied("witness fence denied")
            transferred=None
            if op=="receiver_fence_fd":
                if ack!={"ok":True,"transfer":True}:raise AnchorDenied("witness transfer denied")
                transferred=recv_fence_fds(s,1)[0]
            # Server holds the independent SQLite lock until explicit finish
            # or disconnect; no server-side timeout releases an active fence.
            try:yield transferred
            except BaseException:
                # Local transaction aborted. Closing without commit signal
                # retains the durable pending reservation.
                raise
            send_frame(s,{"finish":"commit"})
            if recv_frame(s).get("ok") is not True:raise AnchorDenied("witness finalize uncertain")
        except (IPCError,OSError) as exc:raise AnchorDenied("witness fence IPC failed") from exc
        finally:
            s.close()
            if "transferred" in locals() and transferred is not None:os.close(transferred)

    def fence(self,*args):return self._fence("fence",*args)
    def receiver_fence(self,*args,transferable=False):return self._fence("receiver_fence_fd" if transferable else "receiver_fence",*args)


class WitnessService:
    def __init__(self,anchor,store,principals,uids,kernel_uid,witness,signing_key,grant,*,cutover_mode="disabled"):
        if cutover_mode not in ("disabled","offline-reference"):
            raise AnchorDenied("W cutover mode must be disabled or offline-reference")
        self.cutover_mode=cutover_mode
        self.anchor=anchor;self.store=store;self.principals=principals;self.uids=uids
        self.kernel_uid=kernel_uid;self.witness=witness;self.signing_key=signing_key
        if type(grant) is not list or not 1<=len(grant)<=9:
            raise AnchorDenied("bounded fixture grant list required")
        self.grants={}
        for envelope in grant:
            g=verify_envelope(principals,envelope,{"owner"},"witness-fixture-grant")
            exact(g,"store issuer permit permit_digest expires")
            if g["store"]!=store:raise AnchorDenied("wrong W grant")
            for k in ("store","permit_digest"):hex_digest(g[k])
            for k in ("issuer","permit"):identifier(g[k])
            if type(g["expires"]) is not int:raise AnchorDenied("grant expiry")
            ident=(g["issuer"],g["permit"])
            if ident in self.grants:raise AnchorDenied("duplicate grant")
            self.grants[ident]=g
        if principals[witness].role!="witness":raise AnchorDenied("wrong witness role")
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        if signing_key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)!=principals[witness].key:
            raise AnchorDenied("wrong witness private key")

    def _enrolled(self,receiver,instance=None):
        identifier(receiver)
        p=self.principals.get(receiver)
        if p is None or p.role!="receiver":raise AnchorDenied("unknown receiver")
        row=self.anchor.receiver_enrollment(self.store,receiver)
        if row is None:return None
        body=receiver_endorsement(self.principals,self.store,row["descriptor"],row["owner"])
        if body["receiver"]!=receiver or body["instance"]!=row["instance"] or (instance is not None and instance!=body["instance"]):
            raise AnchorDenied("enrolled receiver mismatch")
        return row

    def _enroll(self,descriptor,owner,uid):
        body=receiver_endorsement(self.principals,self.store,descriptor,owner)
        if self.uids.get(owner["signer"])!=uid or self.principals[owner["signer"]].role!="owner":
            raise AnchorDenied("owner enrollment peer required")
        self.anchor.enroll_receiver(self.store,body["receiver"],body["instance"],descriptor,owner)
        return {"status":"ENROLLED","store":self.store,"receiver":body["receiver"],"instance":body["instance"],
                "descriptor":digest(descriptor),"owner_proof":digest(owner),"authority":"NONE"}

    def _receiver_status(self,envelope,uid):
        body=verify_envelope(self.principals,envelope,{"receiver","owner"},"receiver-enrollment-status")
        exact(body,"store receiver instance")
        if body["store"]!=self.store or self.uids.get(envelope["signer"])!=uid:
            raise AnchorDenied("receiver status peer/store mismatch")
        identifier(body["receiver"]);hex_digest(body["instance"])
        if self.principals[envelope["signer"]].role=="receiver" and envelope["signer"]!=body["receiver"]:
            raise AnchorDenied("receiver may inspect only its own instance")
        row=self._enrolled(body["receiver"],body["instance"])
        result={**body,"status":"NOT_ENROLLED" if row is None else "ENROLLED","authority":"NONE"}
        if row is not None:result.update(descriptor=digest(row["descriptor"]),owner_proof=digest(row["owner"]))
        return result

    def _require_enrolled(self,receiver,instance):
        hex_digest(instance)
        if self._enrolled(receiver,instance) is None:raise AnchorDenied("receiver not enrolled")


    def _graph_stop(self,store,graph,envelope,uid):
        body=verify_envelope(self.principals,envelope,{"owner"},"mission-graph-stop")
        exact(body,"store graph");hex_digest(graph)
        if store!=self.store or body!={"store":store,"graph":graph} or uid not in (self.kernel_uid,self.uids[envelope["signer"]]):
            raise AnchorDenied("graph STOP peer/store binding")
        proof=self.anchor.record_graph_stop(store,graph,envelope)
        if verify_envelope(self.principals,proof,{"owner"},"mission-graph-stop")!=body:
            raise AnchorDenied("retained graph STOP proof mismatch")
        return {"graph":graph,"state":"STOPPED_WITNESSED","proof":digest(proof),"authority":"NONE","provider_cancel":"NOT_CONFIRMED"}

    def _negative(self,domain,subject,envelope):
        if not any((domain,subject) in (("permit",g["permit"]),("issuer",g["issuer"])) for g in self.grants.values()):
            raise AnchorDenied("negative outside provisioned grant")
        if envelope.get("kind")=="revoke":
            b=verify_envelope(self.principals,envelope,{"owner","witness"},"revoke")
            if b!={"domain":domain,"subject":subject}:raise AnchorDenied("negative binding")
        else:
            b=verify_envelope(self.principals,envelope,{"witness"},"checkpoint")
            g=self.grants.get((b.get("issuer"),b.get("permit")))
            if g is None or (b.get("status"),b.get(domain))!=(
                    "PERMIT_REVOKED" if domain=="permit" else "ISSUER_REVOKED",subject):
                raise AnchorDenied("checkpoint negative binding")
        self.anchor.record_negative(self.store,domain,subject,envelope)

    def _ledger_status(self,envelope,uid):
        q=verify_envelope(self.principals,envelope,{"owner"},LEDGER_STATUS_REQUEST)
        exact(q,"store challenge");hex_digest(q["store"]);hex_digest(q["challenge"])
        if q["store"]!=self.store or self.uids.get(envelope["signer"])!=uid:
            raise AnchorDenied("owner ledger status peer/store mismatch")
        state=self.anchor.head_status(self.store)
        body={"store":self.store,"owner":envelope["signer"],"challenge":q["challenge"],
              "request":digest(envelope),"head":state["head"],"pending":state["pending"],
              "observed_at":int(time.time()),"authority":"NONE"}
        payload={"version":VERSION,"kind":LEDGER_STATUS_RECEIPT,"signer":self.witness,"body":body}
        return {k:v for k,v in payload.items() if k!="version"}|{"signature":self.signing_key.sign(canonical(payload).encode()).hex()}

    def _signed_reply(self,kind,body):
        payload={"version":VERSION,"kind":kind,"signer":self.witness,"body":body}
        return {"kind":kind,"signer":self.witness,"body":body,
                "signature":self.signing_key.sign(canonical(payload).encode()).hex()}

    def _cutover_owner(self,approval,uid,*,require_unexpired):
        if self.cutover_mode!="offline-reference":
            raise AnchorDenied("W cutover disabled")
        a=verify_cutover_approval(self.principals,approval,store=self.store,require_unexpired=require_unexpired)
        if self.uids.get(approval["signer"])!=uid:raise AnchorDenied("cutover owner peer required")
        return a

    @staticmethod
    def _cutover_binding(approval):
        """Exact approval digest + the whole cutover identity, persisted at reserve."""
        return digest(approval),canonical(approval["body"])

    def _cutover_reserve(self,approval,uid):
        """Atomic compare-and-reserve of the exact predecessor -> new head, with the
        exact approval binding persisted in the same anchor transaction.
        Never clears, never rebootstraps, never moves a committed head backwards."""
        a=self._cutover_owner(approval,uid,require_unexpired=True)
        appr,identity=self._cutover_binding(approval)
        self.anchor.reserve_cutover(self.store,a["predecessor"],a["new_head"],appr,identity)
        return self._signed_reply(CUTOVER_RESERVED,{"store":self.store,"approval":appr,
            "predecessor":a["predecessor"],"new_head":a["new_head"],"observed_at":int(time.time()),"authority":"NONE"})

    def _cutover_reservation(self,approval,uid):
        """Signed observation of the reserved binding; resolves nothing."""
        self._cutover_owner(approval,uid,require_unexpired=False)
        r=self.anchor.cutover_reservation(self.store)
        if r is None:raise AnchorDenied("no ledger cutover reserved")
        return self._signed_reply(CUTOVER_RESERVATION,{"store":self.store,"approval":r["approval"],
            "identity":digest(r["identity"]),"predecessor":r["predecessor"],"new_head":r["new_head"],
            "head":r["head"],"pending":r["pending"],"observed_at":int(time.time()),"authority":"NONE"})

    def _cutover_finish(self,approval,resulting_head,uid):
        """Finish only the exact reserved binding; idempotent after lost ACK.
        A different approval (even a valid signature, other expiry/target) is refused."""
        a=self._cutover_owner(approval,uid,require_unexpired=False)
        hex_digest(resulting_head)
        if resulting_head!=a["new_head"]:raise AnchorDenied("resulting commitment differs from approved head")
        appr,identity=self._cutover_binding(approval)
        outcome=self.anchor.finish_cutover(self.store,appr,identity,resulting_head)
        return self._signed_reply(CUTOVER_FINISHED,{"store":self.store,"approval":appr,
            "head":resulting_head,"outcome":outcome,"observed_at":int(time.time()),"authority":"NONE"})

    def _checkpoint(self,issuer,permit,challenge):
        g=self.grants.get((issuer,permit))
        if g is None:raise AnchorDenied("unknown W grant")
        hex_digest(challenge)
        now=int(time.time())
        if now>=g["expires"]:raise AnchorDenied("W grant expired")
        negative=self.anchor.is_negative(self.store,issuer,permit)
        b={"issuer":issuer,"permit":permit,"issuer_epoch":1,"permit_epoch":1,
           "permit_digest":g["permit_digest"],"status":"PERMIT_REVOKED" if negative else "ACTIVE",
           "observed_at":now,"challenge":challenge}
        payload={"version":VERSION,"kind":"checkpoint","signer":self.witness,"body":b}
        return {"kind":"checkpoint","signer":self.witness,"body":b,
                "signature":self.signing_key.sign(canonical(payload).encode()).hex()}

    def handler(self):
        service=self
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                s=self.request;s.settimeout(10)
                try:
                    uid=peer_uid(s)
                    # Reject arbitrary local users before processing any request.
                    trusted_negative={service.uids[name] for name,p in service.principals.items() if p.role in ("owner","witness")}
                    trusted_receivers={service.uids[name] for name,p in service.principals.items() if p.role=="receiver"}
                    if uid!=service.kernel_uid and uid not in trusted_negative and uid not in trusted_receivers:raise AnchorDenied("untrusted W caller")
                    raw=recv_frame(s)
                    exact(raw,"op args")
                    op,args=raw["op"],raw["args"]
                    if type(args) is not list:raise AnchorDenied("bad W arguments")
                    if op=="ledger-status" and len(args)==1:
                        send_frame(s,{"ok":True,"value":service._ledger_status(args[0],uid)});return
                    if op=="ledger-cutover-reserve" and len(args)==1:
                        send_frame(s,{"ok":True,"value":service._cutover_reserve(args[0],uid)});return
                    if op=="ledger-cutover-reservation" and len(args)==1:
                        send_frame(s,{"ok":True,"value":service._cutover_reservation(args[0],uid)});return
                    if op=="ledger-cutover-finish" and len(args)==2:
                        send_frame(s,{"ok":True,"value":service._cutover_finish(args[0],args[1],uid)});return
                    if op=="receiver-enroll" and len(args)==2:
                        send_frame(s,{"ok":True,"value":service._enroll(args[0],args[1],uid)});return
                    if op=="receiver-status" and len(args)==1:
                        send_frame(s,{"ok":True,"value":service._receiver_status(args[0],uid)});return
                    if op=="negative":
                        if len(args)!=4 or args[0]!=service.store or args[3].get("signer") not in service.uids or service.uids[args[3]["signer"]]!=uid:
                            raise AnchorDenied("negative peer binding")
                        service._negative(args[1],args[2],args[3])
                        send_frame(s,{"ok":True,"value":None});return
                    if op=="graph-stop" and len(args)==3:
                        send_frame(s,{"ok":True,"value":service._graph_stop(*args,uid)});return
                    if uid!=service.kernel_uid:raise AnchorDenied("kernel-only W operation")
                    if op=="checkpoint" and len(args)==3:
                        send_frame(s,{"ok":True,"value":service._checkpoint(*args)});return
                    if op in FENCE and len(args)==FENCE[op] and args[0]==service.store:
                        if op.startswith("receiver_fence"):service._require_enrolled(args[5],args[6])
                        fn=service.anchor.fence if op=="fence" else service.anchor.receiver_fence
                        transfer=op=="receiver_fence_fd"
                        cm=fn(*args,transferable=True) if transfer else fn(*args)
                        with cm as fence_fd:
                            if transfer:
                                send_frame(s,{"ok":True,"transfer":True})
                                send_fence_fds(s,[fence_fd])
                            else:send_frame(s,{"ok":True})
                            s.settimeout(None)
                            if recv_frame(s)!={"finish":"commit"}:raise AnchorDenied("fence aborted")
                        send_frame(s,{"ok":True});return
                    if op not in SIMPLE or len(args)!=SIMPLE[op] or args[0]!=service.store:
                        raise AnchorDenied("unavailable W operation")
                    if op=="record_negative":
                        service._negative(args[1],args[2],args[3]);value=None
                    elif op=="receiver_identity":
                        row=service._enrolled(args[1]);value=None if row is None else row["instance"]
                    else:
                        if op in ("reserve_receiver","receiver_reservation"):service._require_enrolled(args[2],args[3])
                        funcs={"verify":service.anchor.verify,"reserve":service.anchor.reserve,
                               "reserve_receiver":service.anchor.reserve_receiver,
                               "receiver_reservation":service.anchor.receiver_reservation,
                               "is_negative":service.anchor.is_negative,"is_graph_stopped":service.anchor.is_graph_stopped}
                        value=funcs[op](*args)
                    send_frame(s,{"ok":True,"value":value})
                except (ValueError,TypeError,KeyError,AttributeError,OSError):
                    try:send_frame(s,{"ok":False,"error":"W request denied"})
                    except (IPCError,OSError):pass
        return Handler

    def serve(self,path):
        with LocalServer(path,self.handler()) as server:server.serve_forever(poll_interval=.25)
