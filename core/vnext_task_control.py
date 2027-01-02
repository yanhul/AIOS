"""B26: one pre-authorized task graph over peer-authenticated local IPC.

No key loading, arbitrary command, permit, provider, or external endpoint. The
owner UID serves only three exact signed envelopes for one immutable binding.
A durable intent fences plan sends across lost responses and process restart.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import socketserver
import stat
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from core.vnext_authority import VERSION, Denied, canonical, digest, exact, hex_digest, identifier
from core.vnext_ipc import IPCError, LocalServer, peer_uid, recv_frame, send_frame, _object, _nonfinite
from core.vnext_mission import validate_plan
from core.vnext_service import load_config, registry, request, stop_witness

SCHEMA = "aios.task-control.v1"
OPERATIONS = {"plan": "mission-graph-plan", "status": "mission-graph-status", "stop": "mission-graph-stop"}
MAX_CONFIG = 131072


def read_private(path, limit=MAX_CONFIG):
    path = Path(path)
    if not path.is_absolute() or path.resolve() != path:
        raise Denied("noncanonical private path")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1 or not 0 < s.st_size <= limit:
            raise Denied("unsafe private file")
        with os.fdopen(os.dup(fd), "rb") as f:
            raw = f.read(limit + 1)
        if len(raw) > limit:
            raise Denied("oversize private file")
        return json.loads(raw, object_pairs_hook=_object, parse_constant=_nonfinite)
    finally:
        os.close(fd)


def private_dir(path):
    p = Path(path)
    s = p.lstat()
    if not p.is_absolute() or p.resolve() != p or not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o700:
        raise Denied("private owner state directory required")
    return p


def checked_binding(cfg, binding):
    principals, uids = registry(cfg)
    exact(binding, "schema task graph caller_uid envelopes")
    if binding["schema"] != SCHEMA:
        raise Denied("wrong task control version")
    identifier(binding["task"]); hex_digest(binding["graph"])
    uid = binding["caller_uid"]
    if type(uid) is not int or uid <= 0 or uid in (*uids.values(), cfg["kernel_uid"]):
        raise Denied("distinct nonroot controller UID required")
    exact(binding["envelopes"], "plan status stop")
    signer = None
    for op, kind in OPERATIONS.items():
        e = binding["envelopes"][op]
        exact(e, "signer kind body signature")
        name = e["signer"]; identifier(name)
        if e["kind"] != kind or name not in principals or principals[name].role != "owner" or uids[name] != os.getuid():
            raise Denied("owner signed binding required")
        if signer is not None and signer != name:
            raise Denied("mixed owner signer")
        signer = name
        body = e["body"]
        if op == "plan":
            validate_plan(body)
            if body["store"] != cfg["store"] or digest(body) != binding["graph"]:
                raise Denied("wrong task graph")
        elif body != {"store": cfg["store"], "graph": binding["graph"]}:
            raise Denied("wrong task graph")
        sig = e["signature"]
        payload = canonical({"version": VERSION, "kind": kind, "signer": name, "body": body}).encode()
        if type(sig) is not str or not re.fullmatch(r"[0-9a-f]{128}", sig) or len(payload) > 65536:
            raise Denied("invalid binding signature")
        try:
            Ed25519PublicKey.from_public_bytes(principals[name].key).verify(bytes.fromhex(sig), payload)
        except InvalidSignature as exc:
            raise Denied("invalid binding signature") from exc
    # Detached exact bytes rather than mutable caller objects.
    return json.loads(canonical(binding))


def _sync_dir(root):
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class TaskControl:
    def __init__(self, cfg, binding, state_root):
        self.cfg = cfg
        self.binding = checked_binding(cfg, binding)
        self.root = private_dir(state_root)
        self.bound = digest(self.binding)
        self.state = self.root / "task-state.json"
        self.lock = self.root / "task.lock"

    def provision(self):
        # Separate explicit initialization only; ordinary serve never uses it.
        fd = os.open(self.lock, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.fchmod(fd, 0o600); os.fsync(fd)
            state = {"binding": self.bound, "plan_attempted": False, "stop_requested": False}
            fd2 = os.open(self.state, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                os.fchmod(fd2, 0o600)
                with os.fdopen(os.dup(fd2), "w") as out:
                    out.write(canonical(state)); out.flush(); os.fsync(out.fileno())
            finally:
                os.close(fd2)
            _sync_dir(self.root)
        finally:
            os.close(fd)

    def _open_lock(self):
        fd = os.open(self.lock, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or stat.S_IMODE(s.st_mode) != 0o600 or s.st_nlink != 1:
            os.close(fd); raise Denied("unsafe task lock")
        return fd

    def _load(self):
        state = read_private(self.state, 4096)
        exact(state, "binding plan_attempted stop_requested")
        if state["binding"] != self.bound or type(state["plan_attempted"]) is not bool or type(state["stop_requested"]) is not bool:
            raise Denied("wrong durable task binding")
        return state

    def _save(self, state):
        fd, name = tempfile.mkstemp(prefix=".task-state-", dir=self.root)
        try:
            with os.fdopen(fd, "w") as out:
                out.write(canonical(state)); out.flush(); os.fsync(out.fileno())
            os.replace(name, self.state); _sync_dir(self.root)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def result(self, op, status, value=None):
        return {"ok": status == "OK", "task": self.binding["task"], "operation": op,
                "graph": self.binding["graph"], "status": status, "value": value, "authority": "NONE"}

    def invoke(self, message, uid):
        # No user-supplied envelope, graph, signer or destination.
        exact(message, "schema task operation")
        op = message["operation"]
        if uid != self.binding["caller_uid"] or message["schema"] != SCHEMA or message["task"] != self.binding["task"] or type(op) is not str or op not in OPERATIONS:
            raise Denied("unbound task request")
        # Authenticated owner STOP records its negative at W independently
        # of the local lock/state, including a damaged or missing lock.
        # The existing OpenDuet reply remains UNKNOWN until local ACK.
        witnessed=False
        if op=="stop":
            try:stop_witness(self.cfg,self.binding["envelopes"]["stop"],send=request);witnessed=True
            except (OSError,IPCError,ValueError,TypeError,KeyError):pass
        try:
            fd = self._open_lock()
        except (OSError,ValueError,TypeError,KeyError):
            if op=="stop":return self.result(op,"UNKNOWN")
            raise
        try:
            # Non-blocking interprocess lock prevents unbounded queues.
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return self.result(op, "UNKNOWN")
            state = self._load()
            if op == "plan":
                if state["stop_requested"]:
                    return self.result(op, "DENIED")
                if state["plan_attempted"]:
                    return self.result(op, "UNKNOWN")
                state["plan_attempted"] = True
                self._save(state)  # durable before first send; never automatic replay
            if op == "stop" and not state["stop_requested"]:
                state["stop_requested"] = True
                self._save(state)  # fences all later plans even if kernel unavailable
            if op=="stop" and not witnessed:
                return self.result(op,"UNKNOWN")
            try:
                reply = request(self.cfg["kernel_socket"], self.cfg["kernel_uid"], {"request": self.binding["envelopes"][op]})
                if type(reply) is not dict or type(reply.get("ok")) is not bool:
                    return self.result(op, "UNKNOWN")
                if not reply["ok"]:
                    return self.result(op, "DENIED")
                value = reply.get("value")
                if type(value) is not dict or value.get("graph") != self.binding["graph"] or value.get("authority") != "NONE":
                    return self.result(op, "UNKNOWN")
                if op == "plan":
                    if value.get("plan") != self.binding["envelopes"]["plan"]["body"]:
                        return self.result(op, "UNKNOWN")
                    value = {"state": "REGISTERED", "authority": "NONE"}
                elif op == "stop":
                    if value != {"graph": self.binding["graph"], "state": "STOPPED_LOCAL", "authority": "NONE", "provider_cancel": "NOT_CONFIRMED"}:
                        return self.result(op, "UNKNOWN")
                    value = {"state": "STOPPED_LOCAL", "local_fence": "CONFIRMED", "provider_cancel": "NOT_CONFIRMED"}
                elif value.get("provider_cancel") != "NOT_CONFIRMED" or type(value.get("nodes")) is not list:
                    return self.result(op, "UNKNOWN")
                return self.result(op, "OK", value)
            except (OSError, IPCError, ValueError, TypeError, KeyError):
                return self.result(op, "UNKNOWN")
        except (OSError, IPCError, ValueError, TypeError, KeyError):
            # Local state/readback failure must never imply a local STOP ACK.
            # Other operations keep their original fail-closed behavior.
            if op=="stop":return self.result(op,"UNKNOWN")
            raise
        finally:
            os.close(fd)

    def serve(self, socket_path):
        self._load(); fd = self._open_lock(); os.close(fd)
        bridge = self
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                sock = self.request; sock.settimeout(10)
                try:
                    uid = peer_uid(sock)
                    if uid != bridge.binding["caller_uid"]:
                        return
                    msg = recv_frame(sock)
                    result = bridge.invoke(msg, uid)
                    send_frame(sock, result)
                except (OSError, ValueError, TypeError, KeyError):
                    return
        with LocalServer(socket_path, Handler, max_clients=4) as server:
            server.serve_forever(poll_interval=.25)


def from_files(config, binding, state_root):
    return TaskControl(load_config(config), read_private(binding), state_root)
