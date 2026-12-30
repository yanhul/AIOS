"""AIOS product ingress: explicit role-bound operations, no generic executor.

The six-layer kernel remains the sole source of authority. Each action uses
one existing signed message over authenticated local IPC or a reviewed
independent oracle entrypoint; no owner/worker/issuer key is minted here.
"""
import argparse
import json
import os
from pathlib import Path
import sys
from types import MappingProxyType

# The command names are stable product ingress; old script names remain
# compatibility entrypoints. Routes that execute an adapter are not generic.
OPERATOR=MappingProxyType({
    ("mission","plan"):"graph-plan", ("mission","status"):"graph-status",
    ("mission","next"):"graph-next", ("mission","stop"):"graph-stop",
    ("mission","stop-witness"):"graph-stop-witness",
    ("review","plan"):"review-plan", ("review","status"):"review-status",
    ("experiment","plan"):"experiment-plan", ("experiment","status"):"experiment-status",
    ("experiment","freeze"):"experiment-freeze", ("experiment","stage"):"experiment-stage",
    ("experiment","exposure"):"experiment-exposure", ("experiment","coverage"):"experiment-coverage",
    ("authority","status"):"status", ("authority","revoke-kernel"):"revoke-kernel",
    ("authority","revoke-witness"):"revoke-witness",
    ("authority","ledger-witness-status"):"ledger-witness-status",
})
RELAY=MappingProxyType({
    ("mission","bind"):("owner","contract"),
    ("mission","claim"):("worker","claim"),
    ("mission","submit"):("broker","submit"),
    ("mission","handoff"):("broker","receiver-handoff"),
    ("mission","dispatch-fixture"):("broker","send"),
    ("mission","unknown"):("broker","unknown"),
    ("mission","receipt"):("receiver","receipt"),
    ("mission","evidence"):("oracle","evidence-read"),
    ("mission","decide"):("oracle","decision"),
    ("mission","decide-artifact"):("oracle","artifact-decision"),
    ("review","finalize-writer"):("oracle","repo-writer-finalize"),
    ("review","reconcile-decision"):("oracle","repo-review-decision"),
    ("memory","promote"):("owner","memory-promote"),
    ("memory","read"):("worker","memory-read"),
})
LOCAL=MappingProxyType({
    ("review","observe"):"review-observe",
    ("review","manifest"):"review-manifest",
    ("review","verify"):"review-verify",
    ("review","run"):"review-run",
    ("task-control","provision"):"task-provision",
    ("task-control","serve"):"task-serve",
    ("receiver","init"):"receiver-init", ("receiver","describe"):"receiver-describe",
    ("receiver","enroll"):"receiver-enroll", ("receiver","check"):"receiver-check",
    ("receiver","reconcile"):"receiver-reconcile",
    ("receiver","accept-handoff"):"receiver-accept-handoff",
    ("receiver","execute-local"):"receiver-execute-local",
})
ROUTES=tuple(sorted((*OPERATOR,*RELAY,*LOCAL)))


def route_inventory():
    return {"entrypoint":"aios","authority":"NONE","production":"HOLD",
            "routes":[{"command":" ".join(k),"class":"signed-ipc" if k in OPERATOR or k in RELAY else "explicit-trusted-local"}
                      for k in ROUTES]}


def relay(cfg, route, packet):
    """Validate role/peer and exact signed message shape before one transport.

    Contract/permit state, witness checks, scope and terminal decisions are
    still enforced in the existing kernel; this relay never authorizes itself.
    """
    from core.vnext_authority import Denied, exact, hex_digest
    from core.vnext_service import registry,request
    from core.vnext_witness_ipc import verify_envelope
    if route not in RELAY:raise Denied("unlisted role route")
    role,kind=RELAY[route]
    principals,uids=registry(cfg)
    if kind=="claim":
        exact(packet,"request permit")
        envelope=packet["request"]
        verify_envelope(principals,packet["permit"],{"issuer"},"permit")
    else:
        envelope=packet
        packet={"request":envelope}
    exact(envelope,"signer kind body signature")
    signer=envelope["signer"]
    if type(signer) is not str or signer not in uids or uids[signer]!=os.getuid():
        raise Denied("configured caller UID required")
    body=verify_envelope(principals,envelope,{role},kind)
    if type(body) is not dict:raise Denied("signed body must be an object")
    if "store" in body and body["store"]!=cfg["store"]:raise Denied("wrong store")
    if route==("mission","bind"):
        # The product mission path never creates unbound legacy effects.
        if body.get("store")!=cfg["store"] or "graph" not in body or "graph_node" not in body:
            raise Denied("graph-bound signed contract required")
        hex_digest(body["graph"])
    return request(cfg["kernel_socket"],cfg["kernel_uid"],packet)


def _relay_main(route,argv):
    from core.vnext_authority import Denied
    from core.vnext_anchor import AnchorDenied
    from core.vnext_ipc import MAX_FRAME,IPCError,_object,_nonfinite
    from core.vnext_service import load_config
    p=argparse.ArgumentParser(prog="aios "+" ".join(route),
        description="One signed role operation. No automatic resend or fallback.")
    p.add_argument("--config",required=True,type=Path)
    a=p.parse_args(argv)
    try:
        raw=sys.stdin.buffer.read(MAX_FRAME+1)
        if not 0<len(raw)<=MAX_FRAME:raise Denied("bounded signed packet required")
        packet=json.loads(raw.decode("utf-8"),object_pairs_hook=_object,parse_constant=_nonfinite)
        cfg=load_config(a.config)
    except (OSError,ValueError,TypeError,KeyError,RecursionError):
        print(json.dumps({"ok":False,"status":"DENIED","authority":"NONE","reason":"invalid input or config"}))
        return 2
    try:
        reply=relay(cfg,route,packet)
        if type(reply) is not dict or type(reply.get("ok")) is not bool:
            raise IPCError("unrecognized service reply")
        print(json.dumps(reply,sort_keys=True))
        return 0 if reply["ok"] else 2
    except (OSError,IPCError):
        print(json.dumps({"ok":False,"status":"UNKNOWN","authority":"NONE","reason":"transport/reply unavailable; reconcile exact operation, never retry automatically"}))
        return 3
    except (AnchorDenied,ValueError,TypeError,KeyError,RecursionError):
        print(json.dumps({"ok":False,"status":"DENIED","authority":"NONE","reason":"wrong signed role, message or binding"}))
        return 2


def _help(group=None):
    groups=sorted({k[0] for k in ROUTES})
    if group:
        print("Usage: aios "+group+" {"+",".join(k[1] for k in ROUTES if k[0]==group)+"} [options]")
    else:
        print("Usage: aios {"+",".join(groups+["routes","inspect","snapshot"])+"} [command] [options]")
        print("Signed vNext actions; production HOLD. Use 'aios <group> --help'.")
        print("Historical inspect is advisory in the source checkout; snapshot is retired.")


def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    if not args or args in (["-h"],["--help"]):_help();return 0
    if args[0]=="snapshot":
        from core.vnext_retirement import blocked
        return blocked("aios.py:snapshot")
    if args==["routes"]:
        print(json.dumps(route_inventory(),sort_keys=True));return 0
    if len(args)==2 and args[1] in ("-h","--help") and args[0] in {k[0] for k in ROUTES}:
        _help(args[0]);return 0
    route=tuple(args[:2])
    if route in OPERATOR:
        from scripts.dr_reset_operator import main as operator
        return operator([OPERATOR[route],*args[2:]])
    if route in RELAY:return _relay_main(route,args[2:])
    if route in LOCAL:
        command=LOCAL[route]
        if command.startswith("receiver-"):
            from scripts.dr_reset_receiver import main as receiver
            return receiver([command.split("-",1)[1],*args[2:]])
        if command=="review-run":
            from scripts.dr_reset_review_run import main as run
            return run(args[2:])
        if command=="review-observe":
            from scripts.dr_reset_repo_observe import main as observe
            return observe(args[2:])
        if command=="review-verify":
            from scripts.dr_reset_review_run import legacy_verify_main
            return legacy_verify_main(args[2:])
        if command=="review-manifest":
            from scripts.dr_reset_repo_verify import main as verify
            return verify(["manifest",*args[2:]])
        if command in ("task-provision","task-serve"):
            from scripts.dr_reset_task_control import main as control
            return control([command.split("-",1)[1],*args[2:]])
    print(json.dumps({"ok":False,"status":"DENIED","authority":"NONE","reason":"unlisted product command"}))
    return 2


if __name__=="__main__":raise SystemExit(main())
