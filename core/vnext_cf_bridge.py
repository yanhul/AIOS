"""B32: the AIOS receiver for the Timon B31 bridge `timon.cf-bridge.v1` (L2 transport/adapter).

Wire truth is the pinned Timon source (6df0fe0) `orchestrator/src/cloudflare-bridge.ts`. This module
grants nothing itself: every decision is a signed request to the one Kernel (L6), which commits it
(SQLite FULL + W fence) BEFORE this receiver signs any ACK. Production stays HOLD: the Kernel's
qualification registry, Timon's vouched authority keys and every evidence source are EMPTY, and the
operational entry point (scripts/dr_reset_cf_bridge_receiver.py) refuses before binding.

Fail-closed invariants:
  R1 Transport: Unix stream socket, ONE request per connection, 4-byte big-endian length 1..131072
     (= vnext_ipc.MAX_FRAME, reused), canonical ASCII strict JSON only (no float/NaN, no duplicate key,
     no non-ASCII or invalid UTF-8, no lone surrogate, integers within 2**53-1, byte-identical to its
     canonical form, nothing after the frame); exact kinds and field sets; per-connection I/O deadline
     is an OWNER value (no default here).
  R2 Peer: SO_PEERCRED uid must equal the configured Timon daemon uid T exactly; group membership is
     never enough; the receiver's own uid R is refused (a TEST-ONLY fixture flag aside, never set by
     the operational entry point). Directory R:G 0750, socket R:G 0660, signing key R 0600.
  R3 Binding: every request must equal this receiver's own trusted bridge profile (operation, mission,
     agent, admission, fence digest) and the profile bytes may not change while serving.
  R4 Authority: hello -> Kernel `cf-bridge-session` (one per operation, ever); admit -> Kernel
     `cf-send-open` v2 (binds session/ordinal/request digest+bytes) THEN evidence THEN `cf-send-admit`
     v2 (all B30 gates again); outcome -> `cf-send-outcome` v2; delivery -> `cf-send-delivery`.
     A refusal or uncertainty anywhere is `{"ok":false}`; nothing is retried.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import stat
import struct
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.vnext_authority import VERSION, Denied, canonical
from core.vnext_ipc import MAX_FRAME, IPCError, LocalServer, peer_uid
from core import vnext_cf_admission as cf

BRIDGE_VERSION = cf.BRIDGE_VERSION
PROFILE_VERSION = "timon.cf-bridge-profile.v1"
PROFILE_KEYS = ("version", "operation", "mission", "agent", "admission", "fence_profile_sha256", "authority_signer",
                "authority_key", "authority_socket", "authority_uid", "authority_gid")
# Same bound as the pinned Timon readTrustedProfile (maxBytes 4096); reused, not chosen here.
MAX_PROFILE_BYTES = 4096
SAFE_INT = 2**53 - 1
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z")
SIGNER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}\Z")
TEST_ONLY_SAME_UID = "TEST-ONLY-fixture"
REQUEST_FIELDS = {
    "cf-bridge-hello": "version operation mission agent admission fence_profile_sha256 bridge_profile_sha256 binding_sha256 model broker_instance nonce",
    "cf-bridge-admit": "version session operation mission admission ordinal request_sha256 request_bytes nonce",
    "cf-bridge-outcome": "version session operation mission ordinal request_sha256 outcome upstream status code response_sha256 phase nonce",
    "cf-bridge-delivery": "version session operation mission ordinal request_sha256 response_sha256 delivered nonce",
}
STATES = frozenset(("VALIDATED", "TERMINAL_REFUSED", "UNKNOWN", "STOPPED_NO_SEND", "COMPLETED"))


class BridgeRefused(ValueError):
    """A refused or malformed bridge request; nothing was granted or acknowledged."""


def _refuse(message):
    raise BridgeRefused(message)


def _hex(value, what):
    if type(value) is not str or not HEX64.fullmatch(value):
        _refuse(what + " is not a sha256/key hex")


def _int(value, what, minimum):
    if type(value) is not int or not minimum <= value <= SAFE_INT:
        _refuse(what + " is not a bounded integer")


# ------------------------------------------------------------------ codec (R1)

def decode_frame_body(raw):
    """The value of one frame body iff it is canonical ASCII strict JSON; else BridgeRefused."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_FRAME:
        _refuse("frame bound")
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        _refuse("frame is not ASCII canonical JSON (non-ASCII or invalid UTF-8)")

    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                _refuse("duplicate JSON key")
            out[key] = value
        return out

    def no_float(_):
        _refuse("floats are not canonical")

    def no_constant(_):
        _refuse("non-finite JSON")
    try:
        value = json.loads(text, object_pairs_hook=pairs, parse_float=no_float, parse_constant=no_constant)
    except BridgeRefused:
        raise
    except (ValueError, RecursionError):
        _refuse("frame is not strict JSON")

    def check(v):
        if type(v) is int:
            if not -SAFE_INT <= v <= SAFE_INT:
                _refuse("integer outside the safe range")
        elif type(v) is str:
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in v):
                _refuse("lone surrogate")
        elif type(v) is list:
            for x in v:
                check(x)
        elif type(v) is dict:
            for k, x in v.items():
                check(k); check(x)
        elif v is not None and type(v) is not bool:
            _refuse("value is not canonical JSON")
    check(value)
    if canonical(value).encode() != raw:
        _refuse("frame is not in canonical form")
    return value


def parse_request(raw):
    value = decode_frame_body(raw)
    if type(value) is not dict or set(value) != {"kind", "body"}:
        _refuse("request is not exactly {kind, body}")
    kind, body = value["kind"], value["body"]
    fields = REQUEST_FIELDS.get(kind) if type(kind) is str else None
    if fields is None:
        _refuse("unknown bridge request kind")
    if type(body) is not dict or set(body) != set(fields.split()):
        _refuse(kind + ": fields are not exactly the contract's")
    if body["version"] != BRIDGE_VERSION:
        _refuse(kind + ": bridge version is not supported")
    _hex(body["nonce"], kind + " nonce")
    return kind, body


def encode_frame(value):
    raw = canonical(value).encode()
    if not 0 < len(raw) <= MAX_FRAME:
        _refuse("frame bound")
    return struct.pack("!I", len(raw)) + raw


def sign_ack(key, signer, kind, body):
    """Timon X1 envelope: Ed25519 over canonical({version: timon.cf-bridge.v1, signer, kind, body})."""
    payload = canonical({"version": BRIDGE_VERSION, "signer": signer, "kind": kind, "body": body}).encode()
    return {"signer": signer, "kind": kind, "body": body, "signature": key.sign(payload).hex()}


def public_key_hex(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


# ------------------------------------------------------------------ custody (R2, R3)

def _read_private(path, *, owners, max_bytes, exact_mode=None, no_group_other_write=True):
    path = Path(path)
    if not path.is_absolute() or os.path.normpath(str(path)) != str(path) or os.path.realpath(path) != str(path):
        _refuse("path is not canonical, absolute and link-free")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid not in owners:
            _refuse("not a single-link regular file of the expected owner")
        mode = stat.S_IMODE(info.st_mode)
        if (exact_mode is not None and mode != exact_mode) or (no_group_other_write and mode & 0o022):
            _refuse("permissions are not the required ones")
        if not 1 <= info.st_size <= max_bytes:
            _refuse("size out of bounds")
        data = os.read(fd, max_bytes + 1)
        if len(data) != info.st_size:
            _refuse("changed while read")
        return data
    finally:
        os.close(fd)


def load_signing_key(path):
    """The receiver signing key: owned by this uid, mode exactly 0600, hex of 32 raw bytes."""
    raw = _read_private(path, owners=(os.getuid(),), max_bytes=256, exact_mode=0o600)
    try:
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(raw.decode("ascii").strip()))
    except (ValueError, UnicodeDecodeError) as exc:
        raise BridgeRefused("signing key is not 32 bytes of hex") from exc


def validate_profile(p):
    if type(p) is not dict or set(p) != set(PROFILE_KEYS):
        _refuse("bridge profile fields are not exactly the pinned ones")
    if p["version"] != PROFILE_VERSION:
        _refuse("bridge profile version")
    for k in ("operation", "admission", "fence_profile_sha256", "authority_key"):
        _hex(p[k], "bridge profile " + k)
    if type(p["mission"]) is not str or not UUID.fullmatch(p["mission"]):
        _refuse("bridge profile mission")
    if type(p["agent"]) is not str or not 1 <= len(p["agent"]) <= 200:
        _refuse("bridge profile agent")
    if type(p["authority_signer"]) is not str or not SIGNER.fullmatch(p["authority_signer"]):
        _refuse("bridge profile signer")
    s = p["authority_socket"]
    if type(s) is not str or "\0" in s or not os.path.isabs(s) or os.path.normpath(s) != s:
        _refuse("bridge profile socket path")
    for k in ("authority_uid", "authority_gid"):
        _int(p[k], "bridge profile " + k, 0)
    return p


def write_bridge_profile(path, fields):
    """Emit the `timon.cf-bridge-profile.v1` file (canonical bytes, O_EXCL, fsync'd). Returns sha256."""
    validate_profile(fields)
    raw = canonical(fields).encode()
    if len(raw) > MAX_PROFILE_BYTES:
        _refuse("bridge profile too large")
    path = Path(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640)
    try:
        os.write(fd, raw); os.fsync(fd)
    finally:
        os.close(fd)
    dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return hashlib.sha256(raw).hexdigest()


def load_bridge_profile(path, owners):
    raw = _read_private(path, owners=tuple(owners), max_bytes=MAX_PROFILE_BYTES)
    profile = validate_profile(decode_frame_body(raw))
    return profile, raw, hashlib.sha256(raw).hexdigest()


# ------------------------------------------------------------------ Kernel clients

class _DeadlineSocket:
    """recv bounded by one absolute deadline (vnext_ipc.recv_frame reads through .recv)."""
    def __init__(self, sock, deadline):
        self.sock, self.deadline = sock, deadline

    def recv(self, n):
        self.sock.settimeout(_remaining(self.deadline))
        return self.sock.recv(n)


def socket_kernel(path, server_uid):
    """The operational Kernel socket (SO_PEERCRED == the Kernel uid), every step inside the caller's
    absolute deadline (R3 F2). After the request is written the Kernel may have committed: a missed
    deadline is then an UNCERTAIN answer (no ACK, reconcile; never retried, never cancelled)."""
    from core.vnext_ipc import recv_frame, send_frame

    def call(envelope, deadline):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sent = False
        try:
            sock.settimeout(_remaining(deadline))
            sock.connect(str(path))
            if peer_uid(sock) != server_uid:
                raise Denied("unexpected Kernel server UID")
            sock.settimeout(_remaining(deadline))
            send_frame(sock, {"request": envelope})
            sent = True
            reply = recv_frame(_DeadlineSocket(sock, deadline))
        except (OSError, IPCError, BridgeRefused) as exc:
            raise BridgeRefused("Kernel answer UNCERTAIN within the connection deadline; no ACK, reconcile, no retry"
                                if sent else "Kernel not reached within the connection deadline") from exc
        finally:
            sock.close()
        if type(reply) is not dict or reply.get("ok") is not True or "value" not in reply:
            raise Denied("Kernel refused or uncertain: " + str((reply or {}).get("reason", "DENIED"))[:80])
        return reply["value"]
    return call


def endpoint_kernel(kernel):
    """In-process Kernel through the same strict L2 endpoint (fixtures only; not deadline-bounded:
    the in-process call cannot be abandoned safely)."""
    from core.vnext_endpoint import ReferenceEndpoint

    def call(envelope, deadline=None):
        return ReferenceEndpoint(kernel).handle(canonical({"request": envelope}).encode())
    return call


def _bounded(fn, deadline, *args):
    """fn(*args) only if it returns before the deadline; a late answer is discarded (side-effect-free
    callers only: the evidence read)."""
    box = {}

    def run():
        try:
            box["value"] = fn(*args)
        except BaseException as exc:  # noqa: BLE001 - re-raised in the caller's thread
            box["error"] = exc
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(_remaining(deadline))
    if t.is_alive():
        _refuse("evidence source did not answer within the connection deadline")
    if "error" in box:
        raise box["error"]
    return box["value"]


# ------------------------------------------------------------------ receiver (R3, R4)

class BridgeReceiver:
    """Translates the four bridge requests into Kernel decisions, one at a time, then signs."""

    BINDING = "store effect operation submission admission mission agent route"

    def __init__(self, binding, kernel_call, evidence, key, *, signer, profile_path, profile_owners):
        if type(binding) is not dict or set(binding) != set(self.BINDING.split()):
            _refuse("receiver binding fields")
        for k in ("store", "effect", "operation", "submission", "admission"):
            _hex(binding[k], "binding " + k)
        if type(signer) is not str or not SIGNER.fullmatch(signer) or not callable(kernel_call) or not callable(evidence):
            _refuse("receiver wiring")
        self.binding, self.kernel, self.evidence, self.key, self.signer = dict(binding), kernel_call, evidence, key, signer
        self.profile_path, self.profile_owners = Path(profile_path), tuple(profile_owners)
        self.profile, _, self.profile_sha = load_bridge_profile(self.profile_path, self.profile_owners)
        p, b = self.profile, self.binding
        if (p["operation"], p["mission"], p["agent"], p["admission"]) != (b["operation"], b["mission"], b["agent"], b["admission"]):
            _refuse("bridge profile is for another operation, mission, agent or admission")
        if (p["authority_signer"], p["authority_key"], p["authority_uid"]) != (signer, public_key_hex(key), os.getuid()):
            _refuse("bridge profile names another authority signer, key or uid")
        self.lock = threading.Lock()

    def _trusted_profile(self):
        profile, _, sha = load_bridge_profile(self.profile_path, self.profile_owners)
        if sha != self.profile_sha or profile != self.profile:
            _refuse("bridge profile changed while serving; HOLD")
        return profile

    def _kernel(self, kind, body, deadline):
        _remaining(deadline)  # never start an authority decision after the connection deadline
        payload = {"version": VERSION, "kind": kind, "signer": self.signer, "body": body}
        envelope = {"signer": self.signer, "kind": kind, "body": body,
                    "signature": self.key.sign(canonical(payload).encode()).hex()}
        return self.kernel(envelope, deadline)  # returns only after the Kernel committed (FULL + W fence)

    def _same(self, body, want, kind):
        for k, v in want.items():
            if body[k] != v:
                _refuse(f"{kind}: {k} is not this receiver's bound value")

    def handle(self, kind, body, deadline):
        """One decision at a time, all inside the connection's absolute monotonic deadline (R3 F2):
        the lock wait, every Kernel call and the evidence read. The Kernel serializes again."""
        if not self.lock.acquire(timeout=_remaining(deadline)):
            _refuse("receiver busy beyond the connection deadline")
        try:
            _remaining(deadline)
            p = self._trusted_profile()
            return {"cf-bridge-hello": self._hello, "cf-bridge-admit": self._admit, "cf-bridge-outcome": self._outcome,
                    "cf-bridge-delivery": self._delivery}[kind](p, body, deadline)
        finally:
            self.lock.release()

    def _base(self, body):
        b = self.binding
        return {"api": cf.API_V2, "store": b["store"], "effect": b["effect"], "operation": b["operation"], "session": body["session"]}

    def _hello(self, p, body, deadline):
        self._same(body, {"operation": p["operation"], "mission": p["mission"], "agent": p["agent"], "admission": p["admission"],
                          "fence_profile_sha256": p["fence_profile_sha256"], "bridge_profile_sha256": self.profile_sha}, "hello")
        for k in ("binding_sha256", "broker_instance"):
            _hex(body[k], "hello " + k)
        if type(body["model"]) is not str:
            _refuse("hello model")
        b = self.binding
        v = self._kernel("cf-bridge-session", {
            "api": cf.API_V2, "store": b["store"], "effect": b["effect"], "operation": b["operation"], "admission": b["admission"],
            "mission": b["mission"], "agent": b["agent"], "submission": b["submission"], "broker_instance": body["broker_instance"],
            "hello_nonce": body["nonce"], "model": body["model"], "binding_sha256": body["binding_sha256"],
            "fence_profile_sha256": body["fence_profile_sha256"], "bridge_profile_sha256": body["bridge_profile_sha256"]}, deadline)
        if type(v) is not dict or set(v) != {"status", "session", "max_sends", "not_after_ms", "authority"} \
                or v["status"] != "CF_BRIDGE_SESSION_OPEN":
            _refuse("Kernel did not open the bridge session")
        _hex(v["session"], "Kernel session"); _int(v["max_sends"], "Kernel max_sends", 1); _int(v["not_after_ms"], "Kernel not_after_ms", 1)
        ack = {k: body[k] for k in ("operation", "mission", "agent", "admission", "fence_profile_sha256", "bridge_profile_sha256",
                                    "binding_sha256", "model", "nonce")}
        ack.update(session=v["session"], max_sends=v["max_sends"], not_after_ms=v["not_after_ms"])
        return sign_ack(self.key, self.signer, "cf-bridge-hello-ack", ack)

    def _admit(self, p, body, deadline):
        self._same(body, {"operation": p["operation"], "mission": p["mission"], "admission": p["admission"]}, "admit")
        _hex(body["session"], "admit session"); _hex(body["request_sha256"], "admit request digest")
        _int(body["ordinal"], "admit ordinal", 1); _int(body["request_bytes"], "admit request bytes", 1)
        b = self.binding
        # 1. Bind session/ordinal/exact bytes in the Kernel BEFORE any evidence await or send.
        opened = self._kernel("cf-send-open", {**self._base(body), "admission": b["admission"], "seq": body["ordinal"],
                                               "mission": b["mission"], "observed": b["route"],
                                               "request_sha256": body["request_sha256"], "request_bytes": body["request_bytes"]},
                              deadline)
        if type(opened) is not dict or opened.get("status") != "CF_SEND_GATE_OPEN" or opened.get("seq") != body["ordinal"]:
            _refuse("Kernel did not open this ordinal")
        # 2. Fresh FREE hard-cap evidence for THIS gate (raises: the open gate latches the route).
        _remaining(deadline)
        evidence = _bounded(self.evidence, deadline, body["ordinal"], opened["started_ms"])
        # 3. Every B30 gate again, then ONE admitted provider send.
        v = self._kernel("cf-send-admit", {**self._base(body), "seq": body["ordinal"], "opened": opened["opened"],
                                           "observed": b["route"], "evidence": evidence, "request_sha256": body["request_sha256"]},
                          deadline)  # re-checks the deadline first: no late admission
        if type(v) is not dict or v.get("status") != "CF_SEND_ADMITTED" or v.get("seq") != body["ordinal"] \
                or v.get("expires_at_ms") != opened.get("expires_at_ms"):
            _refuse("Kernel did not admit this ordinal")
        _int(v["expires_at_ms"], "Kernel expiry", 1)
        ack = {k: body[k] for k in ("session", "operation", "mission", "admission", "ordinal", "request_sha256", "request_bytes", "nonce")}
        ack["expires_at_ms"] = v["expires_at_ms"]
        return sign_ack(self.key, self.signer, "cf-bridge-admit-ack", ack)

    def _outcome(self, p, body, deadline):
        self._same(body, {"operation": p["operation"], "mission": p["mission"]}, "outcome")
        _hex(body["session"], "outcome session"); _hex(body["request_sha256"], "outcome request digest")
        _int(body["ordinal"], "outcome ordinal", 1)
        fields = {k: body[k] for k in cf.OUTCOME_FIELDS}
        state = self._kernel("cf-send-outcome", {**self._base(body), "seq": body["ordinal"], "request_sha256": body["request_sha256"], **fields},
                             deadline)
        if state not in STATES - {"COMPLETED"}:
            _refuse("Kernel outcome state")
        ack = {k: body[k] for k in ("session", "operation", "mission", "ordinal", "request_sha256", *cf.OUTCOME_FIELDS, "nonce")}
        ack["state"] = state
        return sign_ack(self.key, self.signer, "cf-bridge-outcome-ack", ack)

    def _delivery(self, p, body, deadline):
        self._same(body, {"operation": p["operation"], "mission": p["mission"]}, "delivery")
        _hex(body["session"], "delivery session"); _hex(body["request_sha256"], "delivery request digest")
        _hex(body["response_sha256"], "delivery response digest"); _int(body["ordinal"], "delivery ordinal", 1)
        if type(body["delivered"]) is not bool:
            _refuse("delivery flag")
        state = self._kernel("cf-send-delivery", {**self._base(body), "seq": body["ordinal"], "request_sha256": body["request_sha256"],
                                                  "response_sha256": body["response_sha256"], "delivered": body["delivered"]},
                             deadline)
        if state != ("COMPLETED" if body["delivered"] else "UNKNOWN"):
            _refuse("Kernel delivery state")
        ack = {k: body[k] for k in ("session", "operation", "mission", "ordinal", "request_sha256", "response_sha256", "delivered", "nonce")}
        ack["state"] = state
        return sign_ack(self.key, self.signer, "cf-bridge-delivery-ack", ack)


# ------------------------------------------------------------------ server (R1, R2)

def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        _refuse("connection exceeded the owner I/O deadline")
    return left


def _read_exact(sock, n, deadline):
    """n bytes before ONE absolute monotonic deadline for the whole connection (R2 F2: a per-recv
    timeout let a slow drip hold the connection arbitrarily long)."""
    data = bytearray()
    while len(data) < n:
        sock.settimeout(_remaining(deadline))
        part = sock.recv(n - len(data))
        if not part:
            raise IPCError("peer closed before the whole frame")
        data.extend(part)
    return bytes(data)


def group_members_problem(gid, allowed_uids):
    """G must hold only R and T. Checked against the local user/group database where G is listed;
    a numeric-only group cannot be enumerated here (operator duty, reported by the caller), and the
    exact SO_PEERCRED uid check holds either way."""
    import grp
    import pwd
    try:
        group = grp.getgrgid(gid)
    except KeyError:
        return None
    uids = set()
    for name in group.gr_mem:
        try:
            uids.add(pwd.getpwnam(name).pw_uid)
        except KeyError:
            return "receiver group lists an unknown member"
    uids |= {entry.pw_uid for entry in pwd.getpwall() if entry.pw_gid == gid}
    return "receiver group has members other than the receiver and the Timon daemon" if uids - set(allowed_uids) else None


class BridgeServer(LocalServer):
    """The receiver socket: R:G 0660 in an R:G 0750 directory; serves only SO_PEERCRED uid == T."""

    def __init__(self, receiver, path, *, gid, timon_uid, io_deadline_ms, audit=None, same_uid_fixture=None):
        if type(receiver) is not BridgeReceiver:
            raise Denied("bridge receiver required")
        for value in (gid, timon_uid):
            if type(value) is not int or value < 0:
                raise Denied("invalid peer/group binding")
        # Owner value, no default: the bound on one connection's reads (B32 values are owner-supplied).
        if type(io_deadline_ms) is not int or not 1 <= io_deadline_ms <= SAFE_INT:
            raise Denied("receiver I/O deadline is not owner-bound")
        if same_uid_fixture not in (None, TEST_ONLY_SAME_UID):
            raise Denied("unknown same-uid flag")
        own = os.getuid()
        if timon_uid == own and same_uid_fixture is None:
            raise Denied("HOLD: the receiver must not run as the Timon daemon uid")
        path = Path(path)
        p = receiver.profile
        if (p["authority_socket"], p["authority_gid"], p["authority_uid"]) != (str(path), gid, own):
            raise Denied("bridge profile names another socket, group or uid")
        problem = group_members_problem(gid, {own, timon_uid})
        if problem:
            raise Denied(problem)
        info = path.parent.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != own or info.st_gid != gid
                or stat.S_IMODE(info.st_mode) != 0o750 or os.path.realpath(path.parent) != str(path.parent)):
            raise Denied("receiver socket directory must be R:G 0750, link-free")
        self.receiver, self.timon_uid, self.own_uid = receiver, timon_uid, own
        self.same_uid = same_uid_fixture == TEST_ONLY_SAME_UID
        self.deadline_s = io_deadline_ms / 1000
        self.audit = audit or (lambda event, detail: None)
        super().__init__(path, self._handler())
        os.chown(path, own, gid)
        os.chmod(path, 0o660)
        s = path.lstat()
        if not stat.S_ISSOCK(s.st_mode) or (s.st_uid, s.st_gid, stat.S_IMODE(s.st_mode)) != (own, gid, 0o660):
            self.server_close()
            raise Denied("receiver socket is not R:G 0660")

    def _handler(self):
        server = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                s = self.request
                kind = None
                committed = False
                # One absolute deadline from accept: header, body, the checks and the ACK write.
                deadline = time.monotonic() + server.deadline_s
                try:
                    s.settimeout(_remaining(deadline))
                    uid = peer_uid(s)
                    if uid != server.timon_uid or (uid == server.own_uid and not server.same_uid):
                        server.audit("peer-refused", {"uid": uid})
                        _refuse("peer uid is not the Timon daemon")
                    n = struct.unpack("!I", _read_exact(s, 4, deadline))[0]
                    if not 0 < n <= MAX_FRAME:
                        _refuse("frame bound")
                    raw = _read_exact(s, n, deadline)
                    s.setblocking(False)  # a timeout socket would wait for readability before a DONTWAIT peek
                    try:  # one request per connection: nothing may follow the frame
                        extra = s.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
                    except (BlockingIOError, InterruptedError):
                        extra = b""
                    finally:
                        s.settimeout(None)
                    if extra:
                        _refuse("bytes after the request frame")
                    kind, body = parse_request(raw)
                    _remaining(deadline)  # re-checked before any authority decision
                    # The Kernel enforces the owner authority deadlines itself (gate timeout, ACK
                    # expiry, admission deadline); its socket keeps vnext_ipc's existing bound.
                    ack = server.receiver.handle(kind, body, deadline)
                    committed = True
                    # Committed in the Kernel: from here a missed deadline or a slow reader loses the
                    # ACK. Timon then reads UNKNOWN and latches; the Kernel record stands and the
                    # one-shot rules (one session, next ordinal only after COMPLETED, one outcome,
                    # one delivery) refuse any second call. Never re-signed, never retried.
                    frame = encode_frame(ack)
                    s.settimeout(_remaining(deadline))
                    s.sendall(frame)
                    server.audit("ack", {"kind": kind})
                except (BridgeRefused, Denied, IPCError, ValueError, KeyError, TypeError, OSError) as exc:
                    reason = str(exc)[:200] if isinstance(exc, (BridgeRefused, Denied)) else f"refused ({type(exc).__name__})"
                    if committed:
                        server.audit("ack-lost-after-commit", {"kind": kind, "reason": reason})
                        return
                    server.audit("refused", {"kind": kind, "reason": reason})
                    try:  # the refusal too is written only within the same absolute deadline
                        s.settimeout(_remaining(deadline))
                        s.sendall(encode_frame({"ok": False, "reason": reason}))
                    except (OSError, BridgeRefused):
                        pass
        return Handler
