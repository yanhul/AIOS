"""Separate-UID W/anchor reference IPC. No production witness is provisioned.

The W service owns its local commitment and negative journal. Kernel clients
authenticate the server UID; the server checks kernel/operator UID and signed
negative facts. Fences are held over a live local socket connection. A lost W
process/lock is NOT a globally atomic provider revocation proof.
"""
from contextlib import contextmanager
import socketserver
import re
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from core.vnext_anchor import AnchorDenied
from core.vnext_authority import VERSION,canonical,hex_digest,identifier,exact
from core.vnext_ipc import IPCError,LocalServer,connect,peer_uid,recv_frame,send_frame

SIMPLE={"verify":2,"reserve":3,"receiver_identity":2,"reserve_receiver":5,
        "receiver_reservation":5,"is_negative":3,"record_negative":4}
FENCE={"fence":4,"receiver_fence":8}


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
    def checkpoint(self,issuer,permit,challenge):return self._rpc("checkpoint",issuer,permit,challenge)

    @contextmanager
    def _fence(self,op,*args):
        try:s=connect(self.path,self.uid)
        except (OSError,IPCError) as exc:raise AnchorDenied("witness fence unavailable") from exc
        try:
            send_frame(s,{"op":op,"args":list(args)})
            if recv_frame(s).get("ok") is not True:raise AnchorDenied("witness fence denied")
            # Server holds the independent SQLite lock until explicit finish
            # or disconnect; no server-side timeout releases an active fence.
            try:yield
            except BaseException:
                # Local transaction aborted. Closing without commit signal
                # retains the durable pending reservation.
                raise
            send_frame(s,{"finish":"commit"})
            if recv_frame(s).get("ok") is not True:raise AnchorDenied("witness finalize uncertain")
        except (IPCError,OSError) as exc:raise AnchorDenied("witness fence IPC failed") from exc
        finally:s.close()

    def fence(self,*args):return self._fence("fence",*args)
    def receiver_fence(self,*args):return self._fence("receiver_fence",*args)


class WitnessService:
    def __init__(self,anchor,store,principals,uids,kernel_uid,witness,signing_key,grant):
        self.anchor=anchor;self.store=store;self.principals=principals;self.uids=uids
        self.kernel_uid=kernel_uid;self.witness=witness;self.signing_key=signing_key
        if type(grant) is not list or not 1<=len(grant)<=8:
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
                    if uid!=service.kernel_uid and uid not in trusted_negative:raise AnchorDenied("untrusted W caller")
                    raw=recv_frame(s)
                    exact(raw,"op args")
                    op,args=raw["op"],raw["args"]
                    if type(args) is not list:raise AnchorDenied("bad W arguments")
                    if op=="negative":
                        if len(args)!=4 or args[0]!=service.store or args[3].get("signer") not in service.uids or service.uids[args[3]["signer"]]!=uid:
                            raise AnchorDenied("negative peer binding")
                        service._negative(args[1],args[2],args[3])
                        send_frame(s,{"ok":True,"value":None});return
                    if uid!=service.kernel_uid:raise AnchorDenied("kernel-only W operation")
                    if op=="checkpoint" and len(args)==3:
                        send_frame(s,{"ok":True,"value":service._checkpoint(*args)});return
                    if op in FENCE and len(args)==FENCE[op] and args[0]==service.store:
                        fn=service.anchor.fence if op=="fence" else service.anchor.receiver_fence
                        with fn(*args):
                            send_frame(s,{"ok":True})
                            s.settimeout(None)
                            if recv_frame(s)!={"finish":"commit"}:raise AnchorDenied("fence aborted")
                        send_frame(s,{"ok":True});return
                    if op not in SIMPLE or len(args)!=SIMPLE[op] or args[0]!=service.store:
                        raise AnchorDenied("unavailable W operation")
                    if op=="record_negative":
                        service._negative(args[1],args[2],args[3]);value=None
                    else:
                        funcs={"verify":service.anchor.verify,"reserve":service.anchor.reserve,
                               "receiver_identity":service.anchor.receiver_identity,
                               "reserve_receiver":service.anchor.reserve_receiver,
                               "receiver_reservation":service.anchor.receiver_reservation,
                               "is_negative":service.anchor.is_negative}
                        value=funcs[op](*args)
                    send_frame(s,{"ok":True,"value":value})
                except (ValueError,TypeError,KeyError,AttributeError,OSError):
                    try:send_frame(s,{"ok":False,"error":"W request denied"})
                    except (IPCError,OSError):pass
        return Handler

    def serve(self,path):
        with LocalServer(path,self.handler()) as server:server.serve_forever(poll_interval=.25)
