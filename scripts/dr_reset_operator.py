#!/usr/bin/env python3
"""B6 bounded signed operator client for the isolated reference service.

Input is an already-signed owner or designated oracle envelope via stdin. No key loading, signer,
model, retries, automatic fallback, or general command forwarding.
"""
import argparse
import json
import os
from pathlib import Path
import sys
from core.vnext_authority import Denied, exact, hex_digest, identifier
from core.vnext_ipc import MAX_FRAME, IPCError, _object, _nonfinite
from core.vnext_service import load_config, registry, request, stop_witness
from core.vnext_graph_scheduler import next_turn
from core.vnext_witness_ipc import LEDGER_STATUS_REQUEST, verify_envelope, verify_ledger_status


def invoke(config, command, envelope):
    principals, uids = registry(config)
    exact(envelope, "signer kind body signature")
    signer = envelope["signer"]
    identifier(signer)
    role="oracle" if command in ("experiment-stage","experiment-exposure","experiment-coverage") else "owner"
    if signer not in principals or principals[signer].role != role or uids[signer] != os.getuid():
        raise Denied(role+" UID required")
    body = envelope["body"]
    if command=="ledger-witness-status":
        q=verify_envelope(principals,envelope,{"owner"},LEDGER_STATUS_REQUEST)
        exact(q,"store challenge");hex_digest(q["store"]);hex_digest(q["challenge"])
        if q["store"]!=config["store"]:raise Denied("wrong store")
        witness=config["witness"]
        if principals[witness].role!="witness":raise Denied("wrong witness")
        reply=request(config["witness_socket"],uids[witness],{"op":"ledger-status","args":[envelope]})
        if type(reply) is not dict or reply.get("ok") is not True or "value" not in reply:
            raise IPCError("W ledger status unavailable")
        verify_ledger_status(principals,envelope,reply["value"],witness)
        return {"ok":True,"value":reply["value"]}
    if command == "status":
        if envelope["kind"] != "effect-status":
            raise Denied("wrong operator message")
        exact(body, "store contract effect")
        for key in ("store", "contract", "effect"):
            hex_digest(body[key])
        if body["store"] != config["store"]:
            raise Denied("wrong store")
        return request(config["kernel_socket"], config["kernel_uid"], {"request": envelope})
    operations={"review-plan":"repo-review-plan","review-status":"repo-review-status", "graph-plan":"mission-graph-plan",
                "graph-status":"mission-graph-status","graph-next":"mission-graph-status","graph-stop":"mission-graph-stop",
                "experiment-plan":"experiment-plan","experiment-status":"experiment-status","experiment-freeze":"experiment-freeze","experiment-stage":"experiment-stage","experiment-exposure":"experiment-exposure","experiment-coverage":"experiment-coverage"}
    if command=="graph-stop-witness":
        if envelope["kind"]!="mission-graph-stop" or type(body) is not dict or body.get("store")!=config["store"]:
            raise Denied("wrong signed graph STOP")
        return stop_witness(config,envelope,send=request)
    if command in operations:
        if envelope["kind"]!=operations[command] or type(body) is not dict or body.get("store")!=config["store"]:
            raise Denied("wrong signed operator message")
        if command=="graph-stop":
            observed=stop_witness(config,envelope,send=request)
            try:reply=request(config["kernel_socket"],config["kernel_uid"],{"request":envelope})
            except (OSError,IPCError):return observed
            expected={"graph":body["graph"],"state":"STOPPED_LOCAL","authority":"NONE","provider_cancel":"NOT_CONFIRMED"}
            if type(reply) is not dict or reply.get("ok") is not True or reply.get("value")!=expected:return observed
            return reply
        reply=request(config["kernel_socket"],config["kernel_uid"],{"request":envelope})
        if command=="graph-next" and type(reply) is dict and reply.get("ok") is True:
            snapshot=reply.get("value")
            try:turn=next_turn(snapshot)
            except (ValueError,TypeError,AttributeError,KeyError) as exc:raise IPCError("invalid graph status reply") from exc
            return {"ok":True,"value":{"snapshot":snapshot,"next":turn,"authority":"NONE"}}
        return reply
    if command not in ("revoke-kernel", "revoke-witness") or envelope["kind"] != "revoke":
        raise Denied("wrong operator message")
    exact(body, "domain subject")
    identifier(body["subject"])
    if body["domain"] not in ("permit", "issuer"):
        raise Denied("wrong revocation domain")
    if command == "revoke-kernel":
        return request(config["kernel_socket"], config["kernel_uid"], {"request": envelope})
    return request(config["witness_socket"], uids[config["witness"]],
                   {"op": "negative", "args": [config["store"], body["domain"], body["subject"], envelope]})


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=("status", "ledger-witness-status", "revoke-kernel", "revoke-witness", "review-plan", "review-status", "graph-plan", "graph-status", "graph-next", "graph-stop", "graph-stop-witness", "experiment-plan", "experiment-status", "experiment-freeze", "experiment-stage", "experiment-exposure", "experiment-coverage"))
    p.add_argument("--config", required=True, type=Path)
    a = p.parse_args(argv)
    try:
        raw = sys.stdin.buffer.read(MAX_FRAME + 1)
        if not 0 < len(raw) <= MAX_FRAME:
            raise Denied("bounded signed input required")
        envelope = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_nonfinite)
        cfg = load_config(a.config)
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        print(json.dumps({"ok":False,"status":"DENIED","authority":"NONE",
                          "reason":"invalid operator request or config"}))
        return 2
    try:
        # No second send on lost reply, timeout or endpoint failure.
        reply = invoke(cfg, a.command, envelope)
        if type(reply) is not dict or type(reply.get("ok")) is not bool:
            raise IPCError("unrecognized service reply")
        print(json.dumps(reply, sort_keys=True))
        return 0 if reply["ok"] else 2
    except (OSError, IPCError):
        print(json.dumps({"ok":False, "status":"UNKNOWN", "authority":"NONE",
                          "reason":"transport or reply unavailable; reconcile, do not retry automatically"}))
        return 3
    except (ValueError, TypeError, KeyError, RecursionError):
        print(json.dumps({"ok":False,"status":"DENIED","authority":"NONE",
                          "reason":"invalid operator request or config"}))
        return 2


if __name__ == "__main__":
    sys.exit(main())
