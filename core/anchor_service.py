"""Reference anchor service (D8b-C). NOT deployed by this repository.

Run it as a DIFFERENT principal from the AIOS runtime (another UID, host or an
HSM-backed service), with ``--state`` on storage the runtime UID can neither
read nor write. Only then is it independent of the state it protects. Run
under the runtime's own UID (as the test suite does) it demonstrates the
protocol but protects nothing against a same-UID attacker.

State: one JSON file (atomic replace + fsync) holding, per namespace, the
enrolled authority store id and, per execution, a monotonic counter, the
committed point and at most one pending point. Every answer is signed with the
service's Ed25519 key over the client's nonce.

    python -m core.anchor_service init   --state DIR            # prints public key hex
    python -m core.anchor_service enroll --state DIR --namespace NS --store-id AS-...
    python -m core.anchor_service serve  --state DIR --socket PATH [--auto-enroll]

``--auto-enroll`` enrolls an unknown namespace on first use, and
``--allow-socket-adopt`` lets a client re-baseline an execution to its current
local state (operator adoption). Both exist for the test suite only and must
never be used in a deployment: either one lets the runtime defeat the anchor.
"""
from __future__ import annotations

import argparse
import json
import os
import socketserver
import sys
import threading

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .anchor import ANCHOR_DOMAIN, RESPONSE_TYPE, ZERO_DIGEST, _HEX64, _NAMESPACE, _strict_json, canonical

_KEY_FILE = "anchor.key"
_STATE_FILE = "anchor-state.json"


def _write_private(path: str, data: bytes) -> None:
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    dfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def init(state_dir: str) -> str:
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    key_path = os.path.join(state_dir, _KEY_FILE)
    if not os.path.exists(key_path):
        _write_private(key_path, Ed25519PrivateKey.generate().private_bytes_raw())
    if not os.path.exists(os.path.join(state_dir, _STATE_FILE)):
        _write_private(os.path.join(state_dir, _STATE_FILE), canonical({"namespaces": {}}))
    return public_key_hex(state_dir)


def _private_key(state_dir: str) -> Ed25519PrivateKey:
    with open(os.path.join(state_dir, _KEY_FILE), "rb") as fh:
        return Ed25519PrivateKey.from_private_bytes(fh.read())


def public_key_hex(state_dir: str) -> str:
    return _private_key(state_dir).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


class AnchorState:
    def __init__(self, state_dir: str, *, auto_enroll: bool = False, socket_adopt: bool = False):
        self.dir = state_dir
        self.auto_enroll = auto_enroll
        self.socket_adopt = socket_adopt
        self.key = _private_key(state_dir)
        pub = self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        import hashlib
        self.key_id = "ed25519:" + hashlib.sha256(pub).hexdigest()[:32]
        self.lock = threading.Lock()

    def _load(self) -> dict:
        with open(os.path.join(self.dir, _STATE_FILE), "rb") as fh:
            return _strict_json(fh.read())

    def _save(self, data: dict) -> None:
        _write_private(os.path.join(self.dir, _STATE_FILE), canonical(data))

    def enroll(self, namespace: str, store_id: str) -> None:
        with self.lock:
            data = self._load()
            ns = data["namespaces"].get(namespace)
            if ns is not None and ns["store_id"] != store_id:
                raise ValueError("namespace is already enrolled with another store")
            data["namespaces"].setdefault(namespace, {"store_id": store_id, "executions": {}})
            self._save(data)

    def handle(self, request: dict) -> dict:
        op = request.get("op")
        body = {"type": RESPONSE_TYPE, "v": 1, "op": op, "namespace": request.get("namespace"),
                "execution_id": request.get("execution_id"), "nonce": request.get("nonce"),
                "ok": False, "error": None, "enrolled_store_id": None, "record": None}
        with self.lock:
            data = self._load()
            try:
                changed = self._apply(data, request, body)
                if changed:
                    self._save(data)  # durable before the answer leaves the service
                body["ok"] = True
            except ValueError as exc:
                body["error"] = str(exc)
                body["record"] = self._record(data, request)
        return {"body": body, "key_id": self.key_id,
                "signature": self.key.sign(ANCHOR_DOMAIN + canonical(body)).hex()}

    @staticmethod
    def _record(data, request):
        ns = data["namespaces"].get(request.get("namespace"))
        if ns is None:
            return None
        return ns["executions"].get(request.get("execution_id"))

    def _apply(self, data: dict, req: dict, body: dict) -> bool:
        op, namespace, store_id, execution_id = (req.get(k) for k in ("op", "namespace", "store_id", "execution_id"))
        if not isinstance(namespace, str) or not _NAMESPACE.fullmatch(namespace):
            raise ValueError("bad namespace")
        if not isinstance(req.get("nonce"), str) or not isinstance(execution_id, str) or not isinstance(store_id, str):
            raise ValueError("bad request")
        changed = False
        ns = data["namespaces"].get(namespace)
        if ns is None and self.auto_enroll:
            ns = data["namespaces"][namespace] = {"store_id": store_id, "executions": {}}
            changed = True
        body["enrolled_store_id"] = None if ns is None else ns["store_id"]
        if op == "read":
            body["record"] = None if ns is None else ns["executions"].get(execution_id)
            return changed
        if ns is None:
            raise ValueError("namespace is not enrolled")
        if ns["store_id"] != store_id:
            raise ValueError("namespace is bound to another store")
        rec = ns["executions"].get(execution_id)
        if op == "adopt":
            # Operator adoption of existing local state. Over the socket only
            # with --allow-socket-adopt (TEST ONLY): it can re-baseline, i.e.
            # accept a rollback, so a deployment must never expose it to the runtime.
            if not self.socket_adopt:
                raise ValueError("adoption is an operator action, not available over the socket")
            point = req.get("committed")
            if not isinstance(point, dict) or set(point) != {"version", "digest", "wal_id", "generation",
                                                             "terminal_status", "terminal_decision_digest"}:
                raise ValueError("bad adoption point")
            rec = ns["executions"][execution_id] = {
                "counter": 0 if rec is None else rec["counter"] + 1, "pending": None, "committed": point}
            body["record"] = rec
            return True
        if op == "begin":
            if rec is not None:
                raise ValueError("execution already recorded")
            rec = ns["executions"][execution_id] = {
                "counter": 0, "pending": None,
                "committed": {"version": 0, "digest": ZERO_DIGEST, "wal_id": None, "generation": None,
                              "terminal_status": None, "terminal_decision_digest": None}}
            body["record"] = rec
            return True
        if rec is None:
            raise ValueError("execution is not recorded")
        if req.get("expected_counter") != rec["counter"] or type(req.get("expected_counter")) is not int:
            raise ValueError("counter mismatch (concurrent writer)")
        if op == "prepare":
            pending = req.get("pending")
            if rec["pending"] is not None:
                raise ValueError("a write is already pending")
            if (not isinstance(pending, dict) or set(pending) != {"version", "digest", "terminal_status",
                                                                  "terminal_decision_digest"}
                    or type(pending["version"]) is not int or pending["version"] != rec["committed"]["version"] + 1
                    or not isinstance(pending["digest"], str) or not _HEX64.fullmatch(pending["digest"])):
                raise ValueError("pending point must be the committed successor")
            if rec["committed"]["terminal_status"] is not None:
                raise ValueError("execution is terminal; no further writes")
            rec["pending"] = pending
        elif op == "confirm":
            pending = rec["pending"]
            if pending is None or req.get("version") != pending["version"]:
                raise ValueError("nothing pending at that version")
            rec["committed"] = {**pending, "wal_id": req.get("wal_id"), "generation": req.get("generation")}
            rec["pending"] = None
        elif op == "abort":
            if rec["pending"] is None:
                raise ValueError("nothing pending")
            rec["pending"] = None
        else:
            raise ValueError("unknown operation")
        rec["counter"] += 1
        body["record"] = rec
        return True


def serve(state_dir: str, socket_path: str, *, auto_enroll: bool = False, socket_adopt: bool = False) -> None:
    state = AnchorState(state_dir, auto_enroll=auto_enroll, socket_adopt=socket_adopt)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            line = self.rfile.readline(1 << 20)
            try:
                request = _strict_json(line)
                if not isinstance(request, dict):
                    raise ValueError("request must be an object")
            except ValueError:
                request = {}
            self.wfile.write(canonical(state.handle(request)) + b"\n")

    if os.path.lexists(socket_path):
        os.unlink(socket_path)
    old = os.umask(0o077)
    try:
        server = socketserver.ThreadingUnixStreamServer(socket_path, Handler)
    finally:
        os.umask(old)
    print("ready", flush=True)
    server.serve_forever()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m core.anchor_service")
    parser.add_argument("command", choices=["init", "enroll", "serve"])
    parser.add_argument("--state", required=True)
    parser.add_argument("--socket")
    parser.add_argument("--namespace")
    parser.add_argument("--store-id")
    parser.add_argument("--auto-enroll", action="store_true")
    parser.add_argument("--allow-socket-adopt", action="store_true")
    args = parser.parse_args(argv)
    if args.command == "init":
        print(init(args.state))
    elif args.command == "enroll":
        AnchorState(args.state).enroll(args.namespace, args.store_id)
    else:
        serve(args.state, args.socket, auto_enroll=args.auto_enroll, socket_adopt=args.allow_socket_adopt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
