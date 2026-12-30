"""B5 Linux *reference fixture* service with distinct authenticated peers.

No production deployment or arbitrary provider is enabled by this harness.
"""
import json
import os
from pathlib import Path
import socketserver
import stat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from core.vnext_authority import Kernel,Principal,Denied,canonical,digest,exact,hex_digest
from core.vnext_ledger import Ledger
from core.vnext_endpoint import ReferenceEndpoint
from core.vnext_ipc import LocalServer,IPCError,connect,peer_uid,recv_frame,send_frame,send_fence_fds
from core.vnext_anchor import FixtureAnchor
from core.vnext_witness_ipc import RemoteAnchor,WitnessService

MODE="B5_ISOLATED_FIXTURE"


def load_config(path):
    path=Path(path)
    info=path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_mode&0o022 or info.st_uid not in (0,os.getuid())
        or path.resolve()!=path or info.st_size>65536):
        raise Denied("unsafe fixture config")
    cfg=json.loads(path.read_text())
    if cfg.get("mode")!=MODE:raise Denied("production service not configured")
    return cfg


def registry(cfg):
    principals={n:Principal(p["role"],bytes.fromhex(p["key"])) for n,p in cfg["principals"].items()}
    uids={n:p["uid"] for n,p in cfg["principals"].items()}
    if any(type(v) is not int or v<=0 for v in uids.values()) or len(set(uids.values()))!=len(uids):
        raise Denied("distinct nonroot principal UIDs required")
    if type(cfg["kernel_uid"]) is not int or cfg["kernel_uid"]<=0 or cfg["kernel_uid"] in uids.values():
        raise Denied("separate kernel UID required")
    return principals,uids


def denial_reason(message):
    # Return only a stable public classification, never claim revocation from
    # a stale/mismatched receipt or an unavailable independent journal.
    if message in ("revoked","independent revocation"):
        return "REVOKED"
    if "anchor" in message or message in ("independent revocation journal unavailable","witness unavailable"):
        return "ANCHOR_DENIED"
    return "DENIED"


class KernelService:
    def __init__(self,kernel,uids,*,public_timon_review=None,public_timon_mode="local-cli"):
        if public_timon_review is not None:hex_digest(public_timon_review)
        if public_timon_mode not in ("local-cli","native-backend"):raise Denied("unknown public Timon profile mode")
        self.public_timon_review=public_timon_review
        self.public_timon_mode=public_timon_mode
        self.kernel=kernel
        self.uids=dict(uids)

    def handler(self):
        service=self
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                s=self.request;s.settimeout(10)
                try:
                    uid=peer_uid(s)
                    if uid not in service.uids.values():raise Denied("untrusted local caller")
                    raw=recv_frame(s)
                    if type(raw) is not dict or type(raw.get("request")) is not dict:
                        raise Denied("invalid request")
                    signer=raw["request"].get("signer")
                    if type(signer) is not str or service.uids.get(signer)!=uid:
                        raise Denied("signer not bound to peer UID")
                    # Signature/contract/permit validation remains in the one kernel.
                    if raw["request"].get("kind")=="receiver-execute-local":
                        exact(raw,"request")
                        service.execute_local(s,raw["request"])
                        return
                    if raw["request"].get("kind") in ("receiver-start-public-timon","receiver-exec-public-timon","receiver-watch-public-timon"):
                        exact(raw,"request")
                        if service.public_timon_review is None:raise Denied("public Timon profile disabled")
                        native=service.public_timon_mode=="native-backend"
                        kind=raw["request"]["kind"]
                        if kind!="receiver-watch-public-timon":
                            if (kind=="receiver-exec-public-timon")!=native:raise Denied("wrong configured launch boundary")
                            service.start_public_timon(s,raw["request"],native=native)
                            return
                        result=service.kernel.timon_observation_status(raw["request"],service.public_timon_review,native=native)
                    elif raw["request"].get("kind")=="evidence-read":
                        exact(raw,"request")
                        result=service.evidence(raw["request"])
                    else:
                        if raw["request"].get("kind")=="receipt" and service.public_timon_mode=="native-backend":
                            body=raw["request"].get("body");proposal=body.get("proposal") if isinstance(body,dict) else None
                            if isinstance(proposal,dict) and proposal.get("review_id")==service.public_timon_review and "local_stop" not in proposal:
                                raise Denied("native public proposal lacks confirmed local scope exit")
                        result=ReferenceEndpoint(service.kernel).handle(canonical(raw).encode())
                    send_frame(s,{"ok":True,"value":result})
                except Denied as exc:
                    message=str(exc)
                    reason=denial_reason(message)
                    try:send_frame(s,{"ok":False,"error":"kernel request denied","reason":reason})
                    except (IPCError,OSError):pass
                except (ValueError,TypeError,KeyError,AttributeError,OSError):
                    try:send_frame(s,{"ok":False,"error":"kernel request denied","reason":"DENIED"})
                    except (IPCError,OSError):pass
        return Handler

    def execute_local(self,s,envelope):
        """Scope is the enrolled receiver's local counter, never a provider."""
        with self.kernel.cooperative_transfer_gate(envelope) as (sub,deadline,fds):
            send_frame(s,{"ok":True,"value":{"status":"LOCAL_COUNTER_FENCED","submission":sub,
                        "deadline":deadline,"authority":"LOCAL_COUNTER_ONLY"}})
            send_fence_fds(s,fds)
            finish=recv_frame(s);exact(finish,"finish receipt")
            if finish["finish"]!="commit":raise Denied("receiver did not confirm local commit")
            receiver,body,_=self.kernel._signed(finish["receipt"],"receiver","receipt")
            expected={"store":sub["store"],"effect":sub["effect"],"operation":sub["operation"],
                "submission":digest(sub),"receiver_instance":sub["receiver_instance"],
                "evidence":digest({"operation":sub["operation"],"submission":sub}),"outcome":"OBSERVED_SUCCESS"}
            if receiver!=sub["receiver"] or body!=expected:raise Denied("local counter receipt binding")
        # Receipt observation is a separate anchored historical transaction,
        # and may be explicitly reconciled if this acknowledgement is lost.
        result=self.kernel.receive_cooperative(finish["receipt"])
        send_frame(s,{"ok":True,"value":result})

    def start_public_timon(self,s,envelope,*,native=False):
        """Fence only local CLI or final native exec, not Internet acceptance."""
        body=envelope.get("body") if isinstance(envelope,dict) else None
        cf_route=self.kernel.timon_cf_route(body.get("effect")) if native and isinstance(body,dict) else None
        with self.kernel.timon_transfer_gate(envelope,self.public_timon_review,native=native) as (sub,deadline,fds):
            value={"status":"PUBLIC_TIMON_NATIVE_EXEC_FENCED" if native else "PUBLIC_TIMON_LOCAL_START_FENCED",
                   "submission":sub,"deadline":deadline,"authority":"NATIVE_EXEC_ONLY" if native else "LOCAL_START_ONLY","remote_acceptance":"UNKNOWN"}
            if self.kernel._is_cf(sub):
                # B30: the trusted shim needs the admitted route for its final
                # environment check (broker capability only). Legacy replies
                # are byte-identical to before.
                if cf_route is None:raise Denied("CF grant without admitted route")
                value["cf_route"]=cf_route
            send_frame(s,{"ok":True,"value":value})
            send_fence_fds(s,fds)
            if native:
                # CLOEXEC socket EOF is not proof of exec success. The
                # recipient retains both lock descriptions across native
                # launcher setup; its one-shot reservation remains durable.
                if s.recv(1)!=b"":raise Denied("native receipt not a launch acknowledgement")
                return
            finish=recv_frame(s);exact(finish,"finish")
            if finish["finish"]!="release":raise Denied("invalid local fence release")
        send_frame(s,{"ok":True,"value":{"status":"LOCAL_FENCE_RELEASED","authority":"NONE","remote_acceptance":"UNKNOWN"}})

    def evidence(self,envelope):
        """Read-only signed oracle view of the actual local counter fixture."""
        _,body,_=self.kernel._signed(envelope,"oracle","evidence-read")
        exact(body,"store effect")
        hex_digest(body["effect"])
        if body["store"]!=self.kernel.ledger.store_id:raise Denied("wrong evidence store")
        with self.kernel._transaction() as db:
            row=db.execute("SELECT state,receipt FROM effects WHERE id=?",(body["effect"],)).fetchone()
            actual=db.execute("SELECT request FROM fixture_sends WHERE effect=?",(body["effect"],)).fetchone()
            if row is None or row["state"] not in ("OBSERVED","TERMINAL") or actual is None:
                raise Denied("missing observed local effect")
            req=json.loads(actual["request"]);receipt=json.loads(row["receipt"])
            if receipt!={"request":req,"observed":"fixture.counter.inserted"} or req["effect"]!=body["effect"]:
                raise Denied("wrong observed fixture")
            return {"effect":body["effect"],"receipt":receipt,"evidence":digest(req),"authority":"NONE"}

    def serve(self,path):
        with LocalServer(path,self.handler()) as server:server.serve_forever(poll_interval=.25)


def kernel_init(path):
    path=Path(path)
    if path.exists():raise Denied("ledger already exists; no rebootstrap")
    l=Ledger(path)
    with l.transaction() as db:
        return {"store":l.store_id,"head":l.state_digest(db)}


def witness_init(cfg):
    principals,uids=registry(cfg)
    if os.getuid()!=uids[cfg["witness"]] or os.path.lexists(cfg["anchor_db"]):
        raise Denied("no witness rebootstrap")
    a=FixtureAnchor(Path(cfg["anchor_db"]))
    a.bootstrap(cfg["store"],cfg["initial_head"])


def serve_witness(cfg):
    principals,uids=registry(cfg)
    witness=cfg["witness"]
    if os.getuid()!=uids[witness] or not Path(cfg["anchor_db"]).is_file():
        raise Denied("witness runs only as provisioned independent UID")
    path=Path(cfg["witness_key"])
    info=path.lstat()
    if path.resolve()!=path or not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or stat.S_IMODE(info.st_mode)!=0o600:
        raise Denied("unsafe witness key")
    key=Ed25519PrivateKey.from_private_bytes(bytes.fromhex(path.read_text().strip()))
    anchor=FixtureAnchor(Path(cfg["anchor_db"]))
    # Never open an unprovisioned store or recreate grant state silently.
    with anchor._transaction() as db:
        anchor._get(db,cfg["store"])
    # Cutover is disabled unless the reference config explicitly opts in.
    WitnessService(anchor,cfg["store"],principals,uids,cfg["kernel_uid"],witness,key,cfg["grant"],
                   cutover_mode=cfg.get("witness_cutover_mode","disabled")).serve(cfg["witness_socket"])


def serve_kernel(cfg):
    principals,uids=registry(cfg)
    if os.getuid()!=cfg["kernel_uid"] or not Path(cfg["ledger"]).is_file():
        raise Denied("kernel runs only as provisioned service UID")
    anchor=RemoteAnchor(cfg["witness_socket"],uids[cfg["witness"]])
    ledger=Ledger(Path(cfg["ledger"]))
    if ledger.store_id!=cfg["store"]:raise Denied("wrong provisioned store")
    kernel=Kernel(ledger,principals,anchor.checkpoint,anchor=anchor)
    KernelService(kernel,uids,public_timon_review=cfg.get("public_timon_review"),public_timon_mode=cfg.get("public_timon_mode","local-cli")).serve(cfg["kernel_socket"])


def request(path,server_uid,value):
    with connect(path,server_uid) as client:
        send_frame(client,value)
        return recv_frame(client)


def stop_witness(cfg,envelope,send=None):
    """Owner's monotonic graph negative, independent of the kernel socket."""
    principals,uids=registry(cfg)
    name=cfg["witness"]
    if principals[name].role!="witness":raise Denied("invalid witness principal")
    body=envelope["body"];exact(body,"store graph")
    if body["store"]!=cfg["store"]:raise Denied("wrong graph STOP store")
    hex_digest(body["graph"])
    reply=(request if send is None else send)(cfg["witness_socket"],uids[name],
            {"op":"graph-stop","args":[body["store"],body["graph"],envelope]})
    expected={"graph":body["graph"],"state":"STOPPED_WITNESSED","proof":digest(envelope),
              "authority":"NONE","provider_cancel":"NOT_CONFIRMED"}
    if type(reply) is not dict or reply.get("ok") is not True or reply.get("value")!=expected:
        raise IPCError("independent graph STOP not confirmed")
    return reply
