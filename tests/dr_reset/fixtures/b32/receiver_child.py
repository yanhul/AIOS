"""B32 fixture runner for the ACTUAL AIOS bridge receiver (core.vnext_cf_bridge).

Production wiring is HOLD (scripts/dr_reset_cf_bridge_receiver.py). This runner adds only fixture
inputs: the Kernel socket of the test's KernelService, a synthetic FREE evidence source (test key,
fixture clock) and crash/ACK-loss injection around the Kernel call. It never contacts a network.
"""
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from core.vnext_authority import VERSION, canonical  # noqa: E402
from core import vnext_cf_bridge as bridge  # noqa: E402

cfg = json.loads(Path(sys.argv[1]).read_text())
faults = cfg.get("faults", {})
clock = cfg["clock"]


def fixture_ms():
    import time
    return clock["base"] + (time.time_ns() // 1_000_000 - clock["epoch"])


def say(*parts):
    sys.stdout.write(" ".join(str(p) for p in parts) + "\n"); sys.stdout.flush()


kernel = bridge.socket_kernel(cfg["kernel_socket"], cfg["kernel_uid"])
import inspect  # noqa: E402
BOUNDED = len(inspect.signature(kernel).parameters) > 1  # R3 clients take the connection deadline


def kernel_call(envelope, deadline=None):
    import time
    kind = envelope["kind"]
    if faults.get("before:" + kind) == "crash":
        say("CRASH before", kind); os._exit(9)
    value = kernel(envelope, deadline) if BOUNDED else kernel(envelope)
    if "delay-after:" + kind in faults:  # the Kernel committed; its answer reaches the receiver late
        time.sleep(float(faults["delay-after:" + kind]))
    act = faults.get("after:" + kind)
    if act == "crash":  # the Kernel committed; the receiver dies before any ACK is signed
        say("CRASH after", kind); os._exit(9)
    if act == "refuse":  # the Kernel committed; the ACK is lost on the way back
        raise bridge.BridgeRefused("fixture: ACK lost after the Kernel commit")
    return value


source_key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(Path(cfg["evidence"]["key"]).read_text().strip()))
last = {}


def evidence(seq, started_ms):
    ev = cfg["evidence"]
    mode = ev.get("mode", "good")
    if ev.get("ask"):
        say("EVIDENCE", seq)
        mode = json.loads(sys.stdin.readline())["mode"]
    if mode == "none":
        raise bridge.BridgeRefused("no evidence source answered")
    if mode == "reuse" and "env" in last:
        return last["env"]
    body = {"version": "cloudflare-free-evidence.v1", "source": ev["source"], "authoritative": True,
            "account_id": ev["account"], "token_id": ev["token_id"], "model": ev["model"], "plan": "workers-free",
            "provider_hard_cap": True, "paid_models_accessible": False, "observed_at": fixture_ms()}
    if mode == "paid":
        body.update(plan="workers-paid", paid_models_accessible=True)
    if mode == "stale":
        body["observed_at"] = started_ms - 1
    if mode == "not-authoritative":
        body["authoritative"] = False
    signer = "unknown-source" if mode == "unknown-source" else ev["source"]
    payload = {"version": VERSION, "kind": "cf-free-evidence", "signer": signer, "body": body}
    sig = source_key.sign(canonical(payload).encode()).hex()
    if mode == "bad-signature":
        sig = ("0" if sig[0] != "0" else "1") + sig[1:]
    env = {"signer": signer, "kind": "cf-free-evidence", "body": body, "signature": sig}
    last["env"] = env
    return env


def audit(event, detail):
    say("AUDIT", event, json.dumps(detail, sort_keys=True))


key = bridge.load_signing_key(Path(cfg["key"]))
receiver = bridge.BridgeReceiver(cfg["binding"], kernel_call, evidence, key, signer=cfg["signer"],
                                 profile_path=Path(cfg["profile"]), profile_owners=cfg["profile_owners"])
server = bridge.BridgeServer(receiver, Path(cfg["socket"]), gid=cfg["gid"], timon_uid=cfg["timon_uid"],
                             io_deadline_ms=cfg["io_deadline_ms"], audit=audit,
                             same_uid_fixture=cfg.get("same_uid_fixture"))
say("READY", bridge.public_key_hex(key))
try:
    server.serve_forever(poll_interval=0.05)
finally:
    server.server_close()
